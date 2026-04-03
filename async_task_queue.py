"""
Async Task Queue - Non-blocking job scheduling and execution

Provides:
- Priority-based task queuing (HIGH, NORMAL, LOW)
- Configurable worker pools
- Task retry logic with exponential backoff
- Progress tracking and callbacks
- Per-scanner operation isolation
- Memory-efficient batch processing
"""

import asyncio
from typing import Callable, Optional, Any, List, Dict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from loguru import logger
import uuid


class TaskPriority(Enum):
    """Task priority levels."""
    HIGH = 0
    NORMAL = 1
    LOW = 2


@dataclass
class Task:
    """Async task representation."""
    
    id: str = field(default_factory=lambda: str(uuid.uuid4())[:12])
    func: Callable = None
    args: tuple = field(default_factory=tuple)
    kwargs: dict = field(default_factory=dict)
    priority: TaskPriority = TaskPriority.NORMAL
    retries: int = 3
    timeout: Optional[float] = 30.0
    scanner: str = "default"
    
    created_at: datetime = field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    
    result: Any = None
    error: Optional[Exception] = None
    retry_count: int = 0
    status: str = "pending"  # pending, running, completed, failed, retrying
    
    callback: Optional[Callable] = None
    
    def __lt__(self, other):
        """Enable priority queue sorting."""
        if self.priority.value != other.priority.value:
            return self.priority.value < other.priority.value
        return self.created_at < other.created_at
    
    def __repr__(self):
        return (
            f"Task(id={self.id}, func={self.func.__name__ if self.func else 'None'}, "
            f"status={self.status}, priority={self.priority.name})"
        )


class AsyncTaskQueue:
    """Manages async task execution with priority queue."""
    
    def __init__(
        self,
        max_workers: int = 10,
        max_queue_size: int = 1000,
        retry_base_delay: float = 1.0,
        retry_multiplier: float = 2.0,
    ):
        """
        Initialize task queue.
        
        Args:
            max_workers: Number of concurrent workers
            max_queue_size: Max pending tasks
            retry_base_delay: Base delay for retries (seconds)
            retry_multiplier: Exponential backoff multiplier
        """
        self.max_workers = max_workers
        self.max_queue_size = max_queue_size
        self.retry_base_delay = retry_base_delay
        self.retry_multiplier = retry_multiplier
        
        # Priority queue for tasks
        self.queue: asyncio.PriorityQueue = asyncio.PriorityQueue(maxsize=max_queue_size)
        
        # Task tracking
        self.tasks: Dict[str, Task] = {}
        self.completed_tasks: List[Task] = []
        self.failed_tasks: List[Task] = []
        
        # Worker management
        self.workers: List[asyncio.Task] = []
        self.running = False
        self.lock = asyncio.Lock()
        
        logger.info(
            f"[AsyncTaskQueue] Initialized (workers={max_workers}, "
            f"queue_size={max_queue_size})"
        )
    
    async def start(self):
        """Start worker pool."""
        if self.running:
            logger.warning("[AsyncTaskQueue] Already running")
            return
        
        self.running = True
        
        # Spawn workers
        for i in range(self.max_workers):
            worker = asyncio.create_task(self._worker(i))
            self.workers.append(worker)
        
        logger.info(f"[AsyncTaskQueue] Started {self.max_workers} workers")
    
    async def stop(self):
        """Stop worker pool gracefully."""
        if not self.running:
            return
        
        self.running = False
        
        # Wait for queue to empty
        while not self.queue.empty():
            await asyncio.sleep(0.1)
        
        # Cancel workers
        for worker in self.workers:
            worker.cancel()
        
        # Wait for workers to finish
        await asyncio.gather(*self.workers, return_exceptions=True)
        
        self.workers = []
        logger.info("[AsyncTaskQueue] Stopped")
    
    async def _worker(self, worker_id: int):
        """Worker coroutine — processes tasks from queue."""
        logger.debug(f"[AsyncTaskQueue] Worker {worker_id} started")
        
        try:
            while self.running:
                try:
                    # Get task from queue (timeout to allow checking running flag)
                    priority_val, task = await asyncio.wait_for(
                        self.queue.get(), 
                        timeout=1.0
                    )
                    
                    await self._execute_task(task)
                
                except asyncio.TimeoutError:
                    continue
                except asyncio.CancelledError:
                    break
        
        except Exception as e:
            logger.error(f"[AsyncTaskQueue] Worker {worker_id} error: {e}")
        
        finally:
            logger.debug(f"[AsyncTaskQueue] Worker {worker_id} stopped")
    
    async def _execute_task(self, task: Task):
        """Execute single task with error handling."""
        try:
            task.status = "running"
            task.started_at = datetime.now()
            
            logger.debug(f"[AsyncTaskQueue] Executing: {task}")
            
            # Execute with timeout
            if asyncio.iscoroutinefunction(task.func):
                result = await asyncio.wait_for(
                    task.func(*task.args, **task.kwargs),
                    timeout=task.timeout
                )
            else:
                result = task.func(*task.args, **task.kwargs)
            
            task.result = result
            task.status = "completed"
            task.completed_at = datetime.now()
            
            async with self.lock:
                self.completed_tasks.append(task)
            
            logger.info(f"[AsyncTaskQueue] Completed: {task.id}")
            
            # Run callback
            if task.callback:
                try:
                    if asyncio.iscoroutinefunction(task.callback):
                        await task.callback(task)
                    else:
                        task.callback(task)
                except Exception as e:
                    logger.error(f"[AsyncTaskQueue] Callback error: {e}")
        
        except asyncio.TimeoutError:
            logger.warning(f"[AsyncTaskQueue] Timeout: {task.id}")
            task.error = TimeoutError(f"Task timed out after {task.timeout}s")
            await self._retry_task(task)
        
        except Exception as e:
            logger.error(f"[AsyncTaskQueue] Task error: {task.id}: {e}")
            task.error = e
            await self._retry_task(task)
    
    async def _retry_task(self, task: Task):
        """Retry failed task with exponential backoff."""
        if task.retry_count < task.retries:
            task.retry_count += 1
            task.status = "retrying"
            
            # Exponential backoff delay
            delay = self.retry_base_delay * (self.retry_multiplier ** (task.retry_count - 1))
            
            logger.warning(
                f"[AsyncTaskQueue] Retrying {task.id} in {delay:.1f}s "
                f"(attempt {task.retry_count}/{task.retries})"
            )
            
            # Re-queue after delay
            await asyncio.sleep(delay)
            await self.queue.put((task.priority.value, task))
        
        else:
            task.status = "failed"
            task.completed_at = datetime.now()
            
            async with self.lock:
                self.failed_tasks.append(task)
            
            logger.error(f"[AsyncTaskQueue] Failed after retries: {task.id}")
    
    async def submit(
        self,
        func: Callable,
        *args,
        priority: TaskPriority = TaskPriority.NORMAL,
        timeout: Optional[float] = 30.0,
        retries: int = 3,
        scanner: str = "default",
        callback: Optional[Callable] = None,
        **kwargs,
    ) -> Task:
        """
        Submit task to queue.
        
        Args:
            func: Async or sync callable
            args: Positional arguments
            priority: Task priority
            timeout: Execution timeout
            retries: Max retry attempts
            scanner: Source scanner name
            callback: Optional completion callback
            kwargs: Keyword arguments
        
        Returns:
            Task object (can track completion)
        """
        if not self.running:
            raise RuntimeError("Queue not running — call start() first")
        
        task = Task(
            func=func,
            args=args,
            kwargs=kwargs,
            priority=priority,
            timeout=timeout,
            retries=retries,
            scanner=scanner,
            callback=callback,
        )
        
        self.tasks[task.id] = task
        task.status = "pending"
        
        # Add to queue
        await self.queue.put((priority.value, task))
        
        logger.debug(f"[AsyncTaskQueue] Submitted: {task} (queue_size={self.queue.qsize()})")
        
        return task
    
    async def wait_for_task(self, task_id: str, timeout: Optional[float] = None) -> Task:
        """Wait for specific task to complete."""
        task = self.tasks.get(task_id)
        if not task:
            raise ValueError(f"Task not found: {task_id}")
        
        start = datetime.now()
        
        while task.status in ["pending", "running", "retrying"]:
            if timeout and (datetime.now() - start).total_seconds() > timeout:
                raise asyncio.TimeoutError(f"Waiting for task {task_id} timed out")
            
            await asyncio.sleep(0.1)
        
        return task
    
    async def wait_all(self, timeout: Optional[float] = None) -> List[Task]:
        """Wait for all tasks to complete."""
        start = datetime.now()
        
        while any(t.status in ["pending", "running", "retrying"] for t in self.tasks.values()):
            if timeout and (datetime.now() - start).total_seconds() > timeout:
                raise asyncio.TimeoutError("Waiting for all tasks timed out")
            
            await asyncio.sleep(0.5)
        
        return list(self.tasks.values())
    
    def get_stats(self) -> Dict[str, Any]:
        """Get queue statistics."""
        all_tasks = list(self.tasks.values())
        
        stats = {
            "total_tasks": len(all_tasks),
            "pending": sum(1 for t in all_tasks if t.status == "pending"),
            "running": sum(1 for t in all_tasks if t.status == "running"),
            "retrying": sum(1 for t in all_tasks if t.status == "retrying"),
            "completed": len(self.completed_tasks),
            "failed": len(self.failed_tasks),
            "queue_size": self.queue.qsize(),
            "workers": self.max_workers,
            "running": self.running,
        }
        
        return stats
    
    def print_stats(self):
        """Print formatted statistics."""
        stats = self.get_stats()
        
        logger.info(
            f"[AsyncTaskQueue] Stats: "
            f"Total={stats['total_tasks']}, "
            f"Pending={stats['pending']}, "
            f"Running={stats['running']}, "
            f"Retrying={stats['retrying']}, "
            f"Completed={stats['completed']}, "
            f"Failed={stats['failed']}, "
            f"Queue={stats['queue_size']}/1000"
        )


# Global queue instance
_task_queue: Optional[AsyncTaskQueue] = None


async def get_task_queue(max_workers: int = 10) -> AsyncTaskQueue:
    """Get or create global task queue."""
    global _task_queue
    
    if _task_queue is None:
        _task_queue = AsyncTaskQueue(max_workers=max_workers)
        await _task_queue.start()
    
    return _task_queue


# Example usage
if __name__ == "__main__":
    async def example_task(name: str, delay: float):
        """Example async task."""
        await asyncio.sleep(delay)
        return f"Task {name} completed after {delay}s"
    
    async def main():
        queue = AsyncTaskQueue(max_workers=5)
        await queue.start()
        
        try:
            # Submit multiple tasks
            tasks = []
            for i in range(10):
                task = await queue.submit(
                    example_task,
                    f"Task{i}",
                    0.5 + (i * 0.1),
                    priority=TaskPriority.NORMAL if i % 2 == 0 else TaskPriority.HIGH,
                    timeout=10.0,
                )
                tasks.append(task)
            
            # Wait for all
            await queue.wait_all(timeout=60)
            
            # Print results
            print("\n=== Results ===")
            for task in queue.completed_tasks:
                print(f"✓ {task.id}: {task.result}")
            
            # Print stats
            queue.print_stats()
        
        finally:
            await queue.stop()
    
    asyncio.run(main())
