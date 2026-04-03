"""
Phase 2 Integration Bridge - Distributed Task Orchestration
==========================================================

This module extends Phase 1 integration bridge with Celery-based
distributed task capabilities. It provides a unified interface for:

- Submitting tasks to distributed worker pool
- Aggregating results from multiple workers
- Task status tracking and monitoring
- Graceful fallback to local execution if Celery unavailable
- Worker pool health monitoring

Usage:
    from phase2_integration_bridge import get_phase2_bridge
    
    bridge = await get_phase2_bridge()
    
    # Submit distributed task
    task = await bridge.submit_distributed_task(
        'google_dork_search',
        dork='site:example.com inurl:admin',
        priority='high',
    )
    
    # Get result
    result = await bridge.get_task_result(task['task_id'])
    
    # Get worker status
    stats = await bridge.get_worker_stats()
"""

import asyncio
import time
import json
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, asdict, field
from enum import Enum
from datetime import datetime
from loguru import logger

# Try to import Celery
try:
    from celery.result import AsyncResult
    from celery_config import app as celery_app
    HAS_CELERY = True
except ImportError:
    HAS_CELERY = False
    logger.warning("⚠️  Celery not available, using local async fallback")

# Import Phase 1 bridge as foundation
try:
    from phase1_integration_bridge import Phase1IntegrationBridge, get_phase1_bridge
    HAS_PHASE1 = True
except ImportError:
    HAS_PHASE1 = False
    logger.warning("⚠️  Phase 1 bridge not available")


# ============================================================================
# DATA STRUCTURES
# ============================================================================

class TaskPriority(Enum):
    """Task priority levels."""
    LOW = 1
    NORMAL = 2
    HIGH = 3
    CRITICAL = 4


class TaskState(Enum):
    """Task execution states."""
    PENDING = 'pending'
    STARTED = 'started'
    RETRY = 'retry'
    SUCCESS = 'success'
    FAILURE = 'failure'
    REVOKED = 'revoked'


@dataclass
class DistributedTask:
    """Distributed task definition."""
    task_id: str
    name: str
    args: tuple = field(default_factory=tuple)
    kwargs: dict = field(default_factory=dict)
    priority: TaskPriority = TaskPriority.NORMAL
    queue: str = 'default'
    created_at: float = field(default_factory=time.time)
    state: TaskState = TaskState.PENDING
    result: Optional[Any] = None
    error: Optional[str] = None
    worker_id: Optional[str] = None
    attempts: int = 0


@dataclass
class WorkerStats:
    """Worker pool statistics."""
    total_workers: int = 0
    healthy_workers: int = 0
    active_tasks: int = 0
    processed_tasks: int = 0
    failed_tasks: int = 0
    avg_task_duration: float = 0.0
    queue_depth: Dict[str, int] = field(default_factory=dict)
    timestamp: float = field(default_factory=time.time)


@dataclass
class Phase2Status:
    """Phase 2 system status."""
    enabled: bool = False
    has_celery: bool = False
    has_phase1: bool = False
    workers_healthy: bool = False
    broker_connected: bool = False
    tasks_total: int = 0
    tasks_pending: int = 0
    tasks_running: int = 0
    tasks_completed: int = 0
    tasks_failed: int = 0
    errors: List[str] = field(default_factory=list)
    last_checked: float = field(default_factory=time.time)


# ============================================================================
# PHASE 2 INTEGRATION BRIDGE
# ============================================================================

class Phase2IntegrationBridge:
    """
    Distributed task orchestration bridge extending Phase 1.
    
    Provides unified interface for:
    - Local async execution (Phase 1 fallback)
    - Distributed Celery task submission
    - Result aggregation from workers
    - Worker pool monitoring
    """
    
    def __init__(self, phase1_bridge: Optional[Phase1IntegrationBridge] = None):
        self.phase1_bridge = phase1_bridge
        self.tasks_registry: Dict[str, DistributedTask] = {}
        self.celery_enabled = HAS_CELERY
        self.phase1_enabled = phase1_bridge is not None
        self.initialized = False
        self.status = Phase2Status(
            has_celery=HAS_CELERY,
            has_phase1=bool(phase1_bridge),
        )
    
    async def initialize(self) -> bool:
        """Initialize Phase 2 bridge."""
        try:
            logger.info("🚀 Initializing Phase 2 Integration Bridge...")
            
            # Test Celery connection if available
            if self.celery_enabled:
                await self._test_celery_connection()
            
            # Initialize Phase 1 if available
            if self.phase1_bridge and not self.phase1_bridge.initialized:
                await self.phase1_bridge.initialize()
            
            self.initialized = True
            self.status.enabled = True
            logger.success("✅ Phase 2 bridge initialized successfully")
            return True
        
        except Exception as e:
            logger.error(f"❌ Phase 2 initialization failed: {e}")
            self.status.errors.append(str(e))
            # Don't fail completely - Phase 2 is optional
            if self.phase1_enabled:
                logger.info("⚠️  Falling back to Phase 1 (local async)")
                return True
            return False
    
    async def _test_celery_connection(self, timeout: int = 10) -> bool:
        """Test connection to Celery broker."""
        try:
            logger.debug("Testing Celery connection...")
            
            # Test with health check task
            from celery_tasks import health_check
            
            result = health_check.apply_async(
                queue='default',
                priority=0,
            )
            
            # Wait for result with timeout
            status = await asyncio.wait_for(
                self._wait_for_result(result.id),
                timeout=timeout,
            )
            
            if status == 'success':
                self.status.broker_connected = True
                logger.success("✅ Celery broker connected")
                return True
            else:
                logger.warning("⚠️  Celery health check pending")
                return False
        
        except asyncio.TimeoutError:
            logger.warning("⚠️  Celery health check timeout")
            return False
        except Exception as e:
            logger.warning(f"⚠️  Celery connection test failed: {e}")
            return False
    
    async def submit_distributed_task(
        self,
        task_name: str,
        args: tuple = (),
        kwargs: Optional[Dict] = None,
        priority: TaskPriority = TaskPriority.NORMAL,
        queue: str = 'default',
        timeout: Optional[int] = None,
    ) -> Dict[str, Any]:
        """
        Submit task to distributed worker pool.
        
        Falls back to local Phase 1 execution if Celery unavailable.
        
        Args:
            task_name: Name of task (e.g., 'sqli_scan')
            args: Positional arguments
            kwargs: Keyword arguments
            priority: Task priority level
            queue: Target queue
            timeout: Task timeout in seconds
        
        Returns:
            Task info dict with task_id, status, queue, etc.
        """
        if kwargs is None:
            kwargs = {}
        
        try:
            # Use Celery if available
            if self.celery_enabled and self.status.broker_connected:
                return await self._submit_celery_task(
                    task_name, args, kwargs, priority, queue, timeout
                )
            
            # Fall back to Phase 1 async execution
            elif self.phase1_enabled:
                logger.info(f"📤 Submitting task locally (Phase 1): {task_name}")
                return await self._submit_local_task(
                    task_name, args, kwargs, priority
                )
            
            else:
                raise RuntimeError(
                    "No task execution backend available "
                    "(Celery or Phase 1 required)"
                )
        
        except Exception as e:
            logger.error(f"❌ Task submission failed: {e}")
            return {
                'status': 'error',
                'error': str(e),
                'task_name': task_name,
            }
    
    async def _submit_celery_task(
        self,
        task_name: str,
        args: tuple,
        kwargs: Dict,
        priority: TaskPriority,
        queue: str,
        timeout: Optional[int],
    ) -> Dict[str, Any]:
        """Submit task via Celery."""
        try:
            # Get task function
            task_full_name = f'celery_tasks.{task_name}'
            task_func = celery_app.tasks.get(task_full_name)
            
            if not task_func:
                raise ValueError(f"Unknown task: {task_full_name}")
            
            # Submit with priority
            celery_result = task_func.apply_async(
                args=args,
                kwargs=kwargs,
                queue=queue,
                priority=priority.value,
                time_limit=timeout or 600,
            )
            
            # Register task
            task_obj = DistributedTask(
                task_id=celery_result.id,
                name=task_name,
                args=args,
                kwargs=kwargs,
                priority=priority,
                queue=queue,
            )
            self.tasks_registry[celery_result.id] = task_obj
            self.status.tasks_total += 1
            self.status.tasks_pending += 1
            
            logger.info(
                f"📤 Task submitted to Celery: "
                f"{task_name} (ID: {celery_result.id}, "
                f"queue: {queue}, priority: {priority.name})"
            )
            
            return {
                'task_id': celery_result.id,
                'status': 'submitted',
                'task_name': task_name,
                'queue': queue,
                'priority': priority.name,
                'backend': 'celery',
            }
        
        except Exception as e:
            logger.error(f"❌ Celery task submission failed: {e}")
            raise
    
    async def _submit_local_task(
        self,
        task_name: str,
        args: tuple,
        kwargs: Dict,
        priority: TaskPriority,
    ) -> Dict[str, Any]:
        """Submit task to Phase 1 async queue."""
        try:
            # Create local async task wrapper
            task_id = f"local_{int(time.time() * 1000)}"
            
            task_obj = DistributedTask(
                task_id=task_id,
                name=task_name,
                args=args,
                kwargs=kwargs,
                priority=priority,
                queue='local',
            )
            self.tasks_registry[task_id] = task_obj
            self.status.tasks_total += 1
            self.status.tasks_pending += 1
            
            # Submit to Phase 1 queue
            if task_name == 'fetch_page_content':
                await self.phase1_bridge.fetch_page_cached(args[0])
            elif task_name == 'google_dork_search':
                await self.phase1_bridge.search_google_dork(args[0])
            
            logger.info(f"📤 Local task queued: {task_name} (ID: {task_id})")
            
            return {
                'task_id': task_id,
                'status': 'queued_locally',
                'task_name': task_name,
                'backend': 'phase1_local',
            }
        
        except Exception as e:
            logger.error(f"❌ Local task submission failed: {e}")
            raise
    
    async def get_task_result(
        self,
        task_id: str,
        timeout: float = 30.0,
        poll_interval: float = 0.5,
    ) -> Optional[Dict[str, Any]]:
        """
        Get result of a distributed task.
        
        Args:
            task_id: Task ID returned by submit_distributed_task
            timeout: Maximum time to wait in seconds
            poll_interval: How often to check status
        
        Returns:
            Task result dict or None if timeout
        """
        start_time = time.time()
        
        try:
            while time.time() - start_time < timeout:
                
                # Check Phase 1 local task
                if task_id.startswith('local_'):
                    task = self.tasks_registry.get(task_id)
                    if task and task.state == TaskState.SUCCESS:
                        return task.result
                    await asyncio.sleep(poll_interval)
                    continue
                
                # Check Celery task
                if self.celery_enabled:
                    result = AsyncResult(task_id, app=celery_app)
                    
                    if result.ready():
                        if result.successful():
                            # Update registry
                            if task_id in self.tasks_registry:
                                self.tasks_registry[task_id].state = TaskState.SUCCESS
                                self.tasks_registry[task_id].result = result.result
                                self.status.tasks_pending -= 1
                                self.status.tasks_completed += 1
                            
                            return result.result
                        
                        else:
                            # Task failed
                            if task_id in self.tasks_registry:
                                self.tasks_registry[task_id].state = TaskState.FAILURE
                                self.status.tasks_pending -= 1
                                self.status.tasks_failed += 1
                            
                            return None
                
                await asyncio.sleep(poll_interval)
            
            # Timeout
            logger.warning(f"⏱️  Task {task_id} result timeout after {timeout}s")
            return None
        
        except Exception as e:
            logger.error(f"❌ Error retrieving task result: {e}")
            return None
    
    async def get_worker_stats(self) -> WorkerStats:
        """Get current worker pool statistics."""
        try:
            if not self.celery_enabled or not self.status.broker_connected:
                return WorkerStats()
            
            # Get active workers
            inspect = celery_app.control.inspect()
            stats = inspect.stats()
            active = inspect.active()
            
            if not stats:
                return WorkerStats()
            
            total_workers = len(stats)
            active_tasks = sum(len(tasks) for tasks in active.values())
            
            return WorkerStats(
                total_workers=total_workers,
                healthy_workers=total_workers,
                active_tasks=active_tasks,
                processed_tasks=sum(
                    s.get('total', 0) for s in stats.values()
                ),
            )
        
        except Exception as e:
            logger.warning(f"Could not get worker stats: {e}")
            return WorkerStats()
    
    async def revoke_task(self, task_id: str, terminate: bool = False) -> bool:
        """
        Revoke/cancel a running task.
        
        Args:
            task_id: Task ID to revoke
            terminate: Whether to force terminate
        
        Returns:
            True if revoked successfully
        """
        try:
            if self.celery_enabled:
                celery_app.control.revoke(task_id, terminate=terminate)
                
                if task_id in self.tasks_registry:
                    self.tasks_registry[task_id].state = TaskState.REVOKED
                
                logger.info(f"🛑 Task {task_id} revoked")
                return True
            
            return False
        
        except Exception as e:
            logger.error(f"❌ Failed to revoke task: {e}")
            return False
    
    async def _wait_for_result(
        self,
        task_id: str,
        timeout: int = 30,
    ) -> str:
        """Wait for Celery task result (internal use)."""
        result = AsyncResult(task_id, app=celery_app)
        result.get(timeout=timeout)
        return 'success' if result.successful() else 'failure'
    
    async def get_status(self) -> Phase2Status:
        """Get current Phase 2 status."""
        self.status.last_checked = time.time()
        self.status.tasks_pending = sum(
            1 for t in self.tasks_registry.values()
            if t.state == TaskState.PENDING
        )
        self.status.tasks_running = sum(
            1 for t in self.tasks_registry.values()
            if t.state == TaskState.STARTED
        )
        
        return self.status
    
    async def shutdown(self) -> bool:
        """Gracefully shutdown Phase 2 bridge."""
        try:
            logger.info("Shutting down Phase 2 bridge...")
            
            if self.phase1_bridge:
                await self.phase1_bridge.shutdown()
            
            self.initialized = False
            logger.success("✅ Phase 2 bridge shutdown complete")
            return True
        
        except Exception as e:
            logger.error(f"❌ Phase 2 shutdown failed: {e}")
            return False


# ============================================================================
# SINGLETON AND FACTORY
# ============================================================================

_phase2_bridge_instance: Optional[Phase2IntegrationBridge] = None


async def get_phase2_bridge(
    phase1_bridge: Optional[Phase1IntegrationBridge] = None,
) -> Phase2IntegrationBridge:
    """
    Get or create Phase 2 bridge instance.
    
    Args:
        phase1_bridge: Phase 1 bridge instance (auto-retrieved if not provided)
    
    Returns:
        Phase2IntegrationBridge singleton instance
    """
    global _phase2_bridge_instance
    
    if _phase2_bridge_instance is None:
        # Get Phase 1 bridge if not provided
        if phase1_bridge is None and HAS_PHASE1:
            try:
                from phase1_integration_bridge import get_phase1_bridge
                phase1_bridge = await get_phase1_bridge()
            except Exception as e:
                logger.warning(f"Could not initialize Phase 1 bridge: {e}")
        
        # Create bridge instance
        _phase2_bridge_instance = Phase2IntegrationBridge(phase1_bridge)
        
        # Initialize
        await _phase2_bridge_instance.initialize()
    
    return _phase2_bridge_instance


def get_phase2_bridge_sync() -> Phase2IntegrationBridge:
    """Get Phase 2 bridge (synchronous, must call initialize() separately)."""
    global _phase2_bridge_instance
    
    if _phase2_bridge_instance is None:
        _phase2_bridge_instance = Phase2IntegrationBridge()
    
    return _phase2_bridge_instance
