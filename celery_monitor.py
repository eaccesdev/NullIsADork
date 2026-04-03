"""
Celery Task Monitoring and Dashboard for Phase 2
================================================

Real-time monitoring of distributed task execution with:
- Task status tracking
- Worker pool health monitoring
- Performance metrics
- Queue depth monitoring
- Event streaming and updates

Usage:
    from celery_monitor import CeleryMonitor
    
    monitor = CeleryMonitor()
    monitor.start()
    
    # Get live status
    status = monitor.get_status()
    print(f"Active tasks: {status['active_count']}")
    
    # Get detailed task info
    task_info = monitor.get_task_info(task_id)
    print(task_info)
"""

import time
import json
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, asdict, field
from collections import defaultdict, deque
from datetime import datetime, timedelta
from threading import Thread, Event
from loguru import logger

# Try to import Celery
try:
    from celery_config import app as celery_app
    from celery.events.state import State
    HAS_CELERY = True
except ImportError:
    HAS_CELERY = False


# ============================================================================
# DATA STRUCTURES
# ============================================================================

@dataclass
class TaskMetrics:
    """Metrics for a single task."""
    task_id: str
    task_name: str
    state: str = 'PENDING'
    worker: Optional[str] = None
    submitted_at: Optional[float] = None
    started_at: Optional[float] = None
    completed_at: Optional[float] = None
    result: Optional[Any] = None
    exception: Optional[str] = None
    retries: int = 0
    
    def duration(self) -> Optional[float]:
        """Task execution duration in seconds."""
        if self.started_at and self.completed_at:
            return self.completed_at - self.started_at
        return None
    
    def wait_time(self) -> Optional[float]:
        """Time from submission to start in seconds."""
        if self.submitted_at and self.started_at:
            return self.started_at - self.submitted_at
        return None


@dataclass
class WorkerMetrics:
    """Metrics for a single worker."""
    worker_name: str
    status: str = 'offline'
    active_tasks: int = 0
    processed_tasks: int = 0
    failed_tasks: int = 0
    rejected_tasks: int = 0
    last_heartbeat: Optional[float] = None
    uptime_seconds: Optional[float] = None
    
    def is_healthy(self) -> bool:
        """Check if worker is healthy."""
        if self.status != 'online':
            return False
        
        # Check if heartbeat is recent (within 60 seconds)
        if self.last_heartbeat:
            return time.time() - self.last_heartbeat < 60
        
        return False


@dataclass
class QueueMetrics:
    """Metrics for a task queue."""
    queue_name: str
    depth: int = 0
    priority: int = 0
    messages_in: int = 0
    messages_out: int = 0


@dataclass
class PoolMetrics:
    """Overall pool metrics."""
    timestamp: float = field(default_factory=time.time)
    total_workers: int = 0
    healthy_workers: int = 0
    total_tasks: int = 0
    pending_tasks: int = 0
    active_tasks: int = 0
    completed_tasks: int = 0
    failed_tasks: int = 0
    avg_task_duration: float = 0.0
    avg_wait_time: float = 0.0
    queues: Dict[str, QueueMetrics] = field(default_factory=dict)
    workers: Dict[str, WorkerMetrics] = field(default_factory=dict)


# ============================================================================
# CELERY MONITOR
# ============================================================================

class CeleryMonitor:
    """
    Real-time monitoring of Celery task execution.
    
    Features:
    - Live task status tracking
    - Worker health monitoring
    - Performance metrics collection
    - Event streaming
    """
    
    def __init__(self, history_size: int = 1000):
        self.history_size = history_size
        self.tasks: Dict[str, TaskMetrics] = {}
        self.workers: Dict[str, WorkerMetrics] = {}
        self.queues: Dict[str, QueueMetrics] = {}
        
        # History for performance tracking
        self.task_durations: deque = deque(maxlen=history_size)
        self.task_wait_times: deque = deque(maxlen=history_size)
        
        # Status tracking
        self.monitoring = False
        self.monitor_thread: Optional[Thread] = None
        self.stop_event = Event()
        
        # Statistics
        self.stats_window: timedelta = timedelta(hours=1)
        self.last_stats_reset = time.time()
    
    def start(self) -> None:
        """Start the monitoring service."""
        if self.monitoring:
            logger.warning("Monitor already running")
            return
        
        self.monitoring = True
        self.stop_event.clear()
        
        logger.info("🚀 Starting Celery Monitor...")
        
        # Start event consumer thread
        if HAS_CELERY:
            self.monitor_thread = Thread(
                target=self._consume_events,
                daemon=True,
            )
            self.monitor_thread.start()
            logger.success("✅ Event consumer started")
        
        logger.success("✅ Celery Monitor started")
    
    def stop(self) -> None:
        """Stop the monitoring service."""
        if not self.monitoring:
            return
        
        logger.info("🛑 Stopping Celery Monitor...")
        
        self.monitoring = False
        self.stop_event.set()
        
        if self.monitor_thread:
            self.monitor_thread.join(timeout=5)
        
        logger.success("✅ Celery Monitor stopped")
    
    def _consume_events(self) -> None:
        """Consume Celery events for task tracking."""
        try:
            with celery_app.connection() as connection:
                recv = connection.default_channel.basic_consume
                
                # Use event state machine to track all events
                state = State()
                
                def event_handler(body, message):
                    """Handle incoming Celery event."""
                    try:
                        event = json.loads(body.decode('utf-8'))
                        state.event(event)
                        
                        # Track task
                        if 'task-id' in event:
                            task_id = event['task-id']
                            event_type = body.decode('utf-8').split('"')[1]
                            self._update_task_metrics(task_id, event, event_type)
                        
                        # Track worker
                        if 'hostname' in event:
                            self._update_worker_metrics(event['hostname'], event)
                    
                    except Exception as e:
                        logger.debug(f"Event handler error: {e}")
                    
                    finally:
                        message.ack()
                
                # Start consuming
                logger.info("Consuming Celery events...")
                
                # Listen for events on the topic exchange
                with connection.Consumer(
                    queues=[celery_app.conf.task_default_queue],
                    callbacks=[event_handler],
                    accept=['json'],
                ) as consumer:
                    
                    while self.monitoring and not self.stop_event.is_set():
                        try:
                            connection.drain_events(timeout=1)
                        except (socket.timeout, TimeoutError):
                            continue
        
        except Exception as e:
            logger.error(f"Event consumer error: {e}")
    
    def _update_task_metrics(
        self,
        task_id: str,
        event: Dict,
        event_type: str,
    ) -> None:
        """Update metrics for a task."""
        try:
            if task_id not in self.tasks:
                self.tasks[task_id] = TaskMetrics(
                    task_id=task_id,
                    task_name=event.get('name', 'unknown'),
                    submitted_at=time.time(),
                )
            
            metrics = self.tasks[task_id]
            
            # Update based on event type
            if event_type == 'task-sent':
                metrics.submitted_at = event.get('timestamp')
            
            elif event_type == 'task-received':
                metrics.state = 'RECEIVED'
            
            elif event_type == 'task-started':
                metrics.state = 'STARTED'
                metrics.started_at = event.get('timestamp')
                metrics.worker = event.get('hostname')
            
            elif event_type == 'task-succeeded':
                metrics.state = 'SUCCESS'
                metrics.completed_at = event.get('timestamp')
                metrics.result = event.get('result')
                
                # Track duration
                if duration := metrics.duration():
                    self.task_durations.append(duration)
                
                if wait_time := metrics.wait_time():
                    self.task_wait_times.append(wait_time)
            
            elif event_type == 'task-failed':
                metrics.state = 'FAILURE'
                metrics.completed_at = event.get('timestamp')
                metrics.exception = event.get('exception')
                metrics.retries = event.get('retries', 0)
            
            elif event_type == 'task-revoked':
                metrics.state = 'REVOKED'
            
            elif event_type == 'task-retried':
                metrics.state = 'RETRY'
                metrics.retries = event.get('retries', 0)
        
        except Exception as e:
            logger.debug(f"Failed to update task metrics: {e}")
    
    def _update_worker_metrics(
        self,
        worker_name: str,
        event: Dict,
    ) -> None:
        """Update metrics for a worker."""
        try:
            if worker_name not in self.workers:
                self.workers[worker_name] = WorkerMetrics(
                    worker_name=worker_name,
                )
            
            metrics = self.workers[worker_name]
            metrics.last_heartbeat = time.time()
            
            # Update from stats event
            if 'total' in event:
                metrics.processed_tasks = event['total']
                metrics.status = 'online'
            
            # Update from online event
            if 'online' in event:
                metrics.status = 'online'
        
        except Exception as e:
            logger.debug(f"Failed to update worker metrics: {e}")
    
    def get_status(self) -> PoolMetrics:
        """Get current monitoring status."""
        # Calculate metrics
        total_workers = len(self.workers)
        healthy_workers = sum(
            1 for w in self.workers.values()
            if w.is_healthy()
        )
        
        total_tasks = len(self.tasks)
        pending_tasks = sum(
            1 for t in self.tasks.values()
            if t.state == 'PENDING'
        )
        active_tasks = sum(
            1 for t in self.tasks.values()
            if t.state in ('STARTED', 'RETRY')
        )
        completed_tasks = sum(
            1 for t in self.tasks.values()
            if t.state == 'SUCCESS'
        )
        failed_tasks = sum(
            1 for t in self.tasks.values()
            if t.state == 'FAILURE'
        )
        
        # Calculate averages
        avg_duration = (
            sum(self.task_durations) / len(self.task_durations)
            if self.task_durations else 0.0
        )
        avg_wait = (
            sum(self.task_wait_times) / len(self.task_wait_times)
            if self.task_wait_times else 0.0
        )
        
        return PoolMetrics(
            total_workers=total_workers,
            healthy_workers=healthy_workers,
            total_tasks=total_tasks,
            pending_tasks=pending_tasks,
            active_tasks=active_tasks,
            completed_tasks=completed_tasks,
            failed_tasks=failed_tasks,
            avg_task_duration=avg_duration,
            avg_wait_time=avg_wait,
            workers={name: w for name, w in self.workers.items()},
        )
    
    def get_task_info(self, task_id: str) -> Optional[Dict[str, Any]]:
        """Get detailed info for a task."""
        if task_id not in self.tasks:
            return None
        
        metrics = self.tasks[task_id]
        return asdict(metrics)
    
    def get_worker_info(self, worker_name: str) -> Optional[Dict[str, Any]]:
        """Get detailed info for a worker."""
        if worker_name not in self.workers:
            return None
        
        metrics = self.workers[worker_name]
        return asdict(metrics)
    
    def get_recent_tasks(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get recently completed tasks."""
        completed = [
            t for t in self.tasks.values()
            if t.state == 'SUCCESS'
        ]
        
        # Sort by completion time (most recent first)
        completed.sort(
            key=lambda t: t.completed_at or 0,
            reverse=True,
        )
        
        return [asdict(t) for t in completed[:limit]]
    
    def get_failed_tasks(self, limit: int = 10) -> List[Dict[str, Any]]:
        """Get recently failed tasks."""
        failed = [
            t for t in self.tasks.values()
            if t.state == 'FAILURE'
        ]
        
        # Sort by completion time (most recent first)
        failed.sort(
            key=lambda t: t.completed_at or 0,
            reverse=True,
        )
        
        return [asdict(t) for t in failed[:limit]]
    
    def get_performance_report(self) -> Dict[str, Any]:
        """Get performance report."""
        status = self.get_status()
        
        return {
            'timestamp': status.timestamp,
            'summary': {
                'total_workers': status.total_workers,
                'healthy_workers': status.healthy_workers,
                'total_tasks': status.total_tasks,
                'active_tasks': status.active_tasks,
                'completed_tasks': status.completed_tasks,
                'failed_tasks': status.failed_tasks,
                'failure_rate': (
                    status.failed_tasks / status.total_tasks
                    if status.total_tasks > 0 else 0
                ),
            },
            'performance': {
                'avg_task_duration_sec': status.avg_task_duration,
                'avg_wait_time_sec': status.avg_wait_time,
                'tasks_per_second': (
                    len(self.task_durations) / max(
                        sum(self.task_durations), 1
                    )
                ),
            },
            'recent_tasks': self.get_recent_tasks(5),
            'failed_tasks': self.get_failed_tasks(5),
        }
    
    def reset_history(self) -> None:
        """Reset historical data."""
        self.task_durations.clear()
        self.task_wait_times.clear()
        self.last_stats_reset = time.time()
        logger.info("History reset")


# ============================================================================
# CLI DASHBOARD
# ============================================================================

def print_dashboard(monitor: CeleryMonitor):
    """Print live monitoring dashboard."""
    import os
    import curses
    
    def update_display(stdscr):
        """Update curses display."""
        curses.curs_set(False)  # Hide cursor
        stdscr.nodelay(True)  # Non-blocking input
        
        while True:
            try:
                # Clear screen
                stdscr.clear()
                
                # Get status
                status = monitor.get_status()
                
                # Print header
                stdscr.addstr("CELERY MONITORING DASHBOARD\n")
                stdscr.addstr("=" * 80 + "\n\n")
                
                # Print pool info
                stdscr.addstr(f"Workers: {status.healthy_workers}/{status.total_workers}\n")
                stdscr.addstr(f"Tasks: {status.total_tasks} total | ")
                stdscr.addstr(f"{status.active_tasks} active | ")
                stdscr.addstr(f"{status.completed_tasks} completed | ")
                stdscr.addstr(f"{status.failed_tasks} failed\n\n")
                
                # Print performance
                stdscr.addstr(f"Avg Duration: {status.avg_task_duration:.2f}s\n")
                stdscr.addstr(f"Avg Wait Time: {status.avg_wait_time:.2f}s\n\n")
                
                # Print workers
                stdscr.addstr("WORKERS:\n")
                stdscr.addstr("-" * 80 + "\n")
                for name, worker in status.workers.items():
                    health = "✅" if worker.is_healthy() else "❌"
                    stdscr.addstr(
                        f"{health} {name} | "
                        f"Status: {worker.status} | "
                        f"Active: {worker.active_tasks} | "
                        f"Processed: {worker.processed_tasks}\n"
                    )
                
                stdscr.refresh()
                time.sleep(1)
                
                # Check for quit
                if stdscr.getch() == ord('q'):
                    break
            
            except KeyboardInterrupt:
                break
            except Exception as e:
                logger.error(f"Display error: {e}")
                break
    
    try:
        curses.wrapper(update_display)
    except Exception as e:
        logger.error(f"Dashboard error: {e}")


# ============================================================================
# MAIN
# ============================================================================

if __name__ == '__main__':
    if not HAS_CELERY:
        print("❌ Celery not installed")
        exit(1)
    
    monitor = CeleryMonitor()
    monitor.start()
    
    try:
        print_dashboard(monitor)
    except KeyboardInterrupt:
        pass
    finally:
        monitor.stop()
