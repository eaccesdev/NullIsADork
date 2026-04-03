"""
Celery Workers Manager for Phase 2
===================================

This module provides worker pool initialization, health monitoring,
and auto-scaling capabilities for distributed scanning operations.

Usage:
    # Start worker
    python celery_workers.py --queue default,priority,scanning,dumps
    
    # Start worker with specific concurrency
    python celery_workers.py --concurrency 8 --queue scanning,dumps
    
    # Standalone worker management
    from celery_workers import setup_worker_signals, start_worker
    
    start_worker(
        queues=['default', 'priority'],
        concurrency=4,
        autoscale=None,  # No autoscale
    )
"""

import os
import sys
import signal
import time
from typing import List, Optional, Dict, Any
from multiprocessing import Process
from loguru import logger

# Configure logging
logger.remove()  # Remove default handler
logger.add(
    sys.stderr,
    format="<level>{level: <8}</level> | <cyan>{name}</cyan>:<cyan>{function}</cyan>:<cyan>{line}</cyan> - <level>{message}</level>",
    level="INFO",
)

# Also log to file
log_dir = '/home/null/Music/NullIsADork/logs'
os.makedirs(log_dir, exist_ok=True)
logger.add(
    f"{log_dir}/celery_worker.log",
    format="{time:YYYY-MM-DD HH:mm:ss} | <level>{level: <8}</level> | {name}:{function}:{line} - {message}",
    rotation="500 MB",
    retention="7 days",
    level="DEBUG",
)


# ============================================================================
# WORKER INITIALIZATION
# ============================================================================

def setup_worker_signals():
    """Setup signal handlers for graceful shutdown."""
    def sigterm_handler(signum, frame):
        logger.info("🛑 SIGTERM received, initiating graceful shutdown...")
        sys.exit(0)
    
    def sigint_handler(signum, frame):
        logger.info("🛑 SIGINT received, initiating graceful shutdown...")
        sys.exit(0)
    
    signal.signal(signal.SIGTERM, sigterm_handler)
    signal.signal(signal.SIGINT, sigint_handler)
    logger.info("✅ Signal handlers installed")


def start_worker(
    queues: Optional[List[str]] = None,
    concurrency: Optional[int] = None,
    autoscale: Optional[str] = None,
    loglevel: str = 'info',
    worker_name: Optional[str] = None,
    pool: str = 'prefork',
) -> None:
    """
    Start a Celery worker process.
    
    Args:
        queues: List of queues to consume from
        concurrency: Number of concurrent workers
        autoscale: Auto-scaling range (e.g., '2,8' for 2-8 workers)
        loglevel: Logging level
        worker_name: Custom worker name
        pool: Pool type ('prefork', 'solo', 'threads')
    """
    try:
        from celery_config import app as celery_app
        
        # Default queues
        if queues is None:
            queues = ['default', 'priority', 'scanning', 'dumps']
        
        # Default concurrency
        if concurrency is None:
            concurrency = int(os.getenv('CELERY_WORKER_CONCURRENCY', 4))
        
        # Worker name
        if worker_name is None:
            hostname = os.getenv('HOSTNAME', 'unknown')
            worker_name = f'worker_{hostname}_{os.getpid()}'
        
        logger.info(f"🚀 Starting Celery worker: {worker_name}")
        logger.info(f"📋 Queues: {queues}")
        logger.info(f"🔢 Concurrency: {concurrency}")
        
        # Build worker arguments
        worker_kwargs = {
            'queues': queues,
            'concurrency': concurrency,
            'loglevel': loglevel.upper(),
            'logformat': '[%(levelname)s/%(processName)s] %(message)s',
            'pool': pool,
            'hostname': worker_name,
            'without_gossip': False,
            'without_mingle': False,
            'without_heartbeat': False,
            'max_tasks_per_child': 1000,
        }
        
        # Add autoscaling if specified
        if autoscale:
            worker_kwargs['autoscale'] = autoscale
            logger.info(f"📊 Autoscaling enabled: {autoscale}")
        
        # Start worker
        celery_app.worker_main(**worker_kwargs)
    
    except Exception as e:
        logger.error(f"❌ Worker failed to start: {e}")
        sys.exit(1)


# ============================================================================
# WORKER POOL MANAGEMENT
# ============================================================================

class WorkerPool:
    """Manage pool of worker processes."""
    
    def __init__(self, num_workers: int = 1):
        self.num_workers = num_workers
        self.workers: List[Process] = []
        self.running = False
    
    def start(
        self,
        queues: Optional[List[str]] = None,
        concurrency_per_worker: int = 4,
    ) -> None:
        """Start worker pool."""
        try:
            logger.info(f"🚀 Starting worker pool ({self.num_workers} workers)...")
            
            for i in range(self.num_workers):
                worker_name = f'pool_worker_{i}'
                
                process = Process(
                    target=start_worker,
                    kwargs={
                        'queues': queues or ['default', 'priority', 'scanning'],
                        'concurrency': concurrency_per_worker,
                        'worker_name': worker_name,
                        'loglevel': 'info',
                    },
                    name=worker_name,
                    daemon=False,
                )
                
                process.start()
                self.workers.append(process)
                logger.info(f"✅ Worker {i+1}/{self.num_workers} started (PID: {process.pid})")
                time.sleep(1)  # Stagger startup
            
            self.running = True
            logger.success(f"✅ Worker pool started successfully")
        
        except Exception as e:
            logger.error(f"❌ Failed to start worker pool: {e}")
            self.stop()
            raise
    
    def stop(self, timeout: int = 30) -> None:
        """Stop worker pool gracefully."""
        if not self.workers:
            return
        
        logger.info(f"🛑 Stopping worker pool ({len(self.workers)} workers)...")
        
        # Terminate all workers
        for i, worker in enumerate(self.workers):
            if worker.is_alive():
                worker.terminate()
                logger.info(f"Stopping worker {i+1}/{len(self.workers)}")
        
        # Wait for graceful shutdown
        for i, worker in enumerate(self.workers):
            worker.join(timeout=timeout)
            
            if worker.is_alive():
                logger.warning(f"⚠️  Worker {i+1} did not stop gracefully, killing...")
                worker.kill()
                worker.join()
        
        self.workers.clear()
        self.running = False
        logger.success("✅ Worker pool stopped")
    
    def restart(self) -> None:
        """Restart worker pool."""
        logger.info("🔄 Restarting worker pool...")
        self.stop()
        time.sleep(2)
        self.start()
    
    def monitor(self, interval: int = 10) -> None:
        """Monitor worker health and restart dead workers."""
        logger.info(f"📊 Worker pool monitor started (interval: {interval}s)")
        
        try:
            while self.running:
                dead_workers = []
                
                for i, worker in enumerate(self.workers):
                    if not worker.is_alive():
                        dead_workers.append(i)
                        logger.warning(f"⚠️  Worker {i+1} is dead")
                
                # Restart dead workers
                if dead_workers:
                    logger.info(f"🔄 Restarting {len(dead_workers)} dead workers...")
                    for i in dead_workers:
                        # Start replacement worker
                        process = Process(
                            target=start_worker,
                            kwargs={'worker_name': f'pool_worker_{i}_restart'},
                            daemon=False,
                        )
                        process.start()
                        self.workers[i] = process
                        logger.info(f"✅ Worker {i+1} restarted (PID: {process.pid})")
                
                time.sleep(interval)
        
        except KeyboardInterrupt:
            logger.info("Monitor stopped by user")


# ============================================================================
# HEALTH CHECK
# ============================================================================

def health_check() -> Dict[str, Any]:
    """Check worker health and Celery connectivity."""
    try:
        from celery_config import app as celery_app
        
        # Try to connect to broker
        try:
            with celery_app.connection() as conn:
                conn.connect()
            broker_ok = True
        except Exception as e:
            logger.error(f"Broker connection failed: {e}")
            broker_ok = False
        
        # Check active workers
        try:
            inspect = celery_app.control.inspect()
            stats = inspect.stats()
            workers_count = len(stats) if stats else 0
        except Exception as e:
            logger.error(f"Failed to get worker stats: {e}")
            workers_count = 0
        
        return {
            'status': 'healthy' if (broker_ok and workers_count > 0) else 'degraded',
            'broker_ok': broker_ok,
            'workers_count': workers_count,
            'timestamp': time.time(),
        }
    
    except Exception as e:
        logger.error(f"Health check failed: {e}")
        return {'status': 'unhealthy', 'error': str(e)}


# ============================================================================
# CLI INTERFACE
# ============================================================================

def main():
    """CLI entry point for worker management."""
    import argparse
    
    parser = argparse.ArgumentParser(
        description='Celery Worker Manager for MadyDorker Phase 2'
    )
    
    parser.add_argument(
        '--mode',
        choices=['single', 'pool', 'monitor'],
        default='single',
        help='Worker mode',
    )
    parser.add_argument(
        '--workers',
        type=int,
        default=1,
        help='Number of workers in pool mode',
    )
    parser.add_argument(
        '--queues',
        type=str,
        default='default,priority,scanning,dumps',
        help='Comma-separated list of queues to consume',
    )
    parser.add_argument(
        '--concurrency',
        type=int,
        default=4,
        help='Worker concurrency',
    )
    parser.add_argument(
        '--autoscale',
        type=str,
        help='Autoscale range (e.g., 2,8)',
    )
    parser.add_argument(
        '--loglevel',
        choices=['debug', 'info', 'warning', 'error'],
        default='info',
        help='Logging level',
    )
    
    args = parser.parse_args()
    
    # Setup signal handlers
    setup_worker_signals()
    
    # Parse queues
    queues = [q.strip() for q in args.queues.split(',')]
    
    logger.info("="*80)
    logger.info("🚀 MADYDORKER CELERY WORKER")
    logger.info("="*80)
    
    try:
        if args.mode == 'single':
            logger.info(f"Starting single worker mode")
            start_worker(
                queues=queues,
                concurrency=args.concurrency,
                autoscale=args.autoscale,
                loglevel=args.loglevel,
            )
        
        elif args.mode == 'pool':
            logger.info(f"Starting worker pool mode ({args.workers} workers)")
            pool = WorkerPool(num_workers=args.workers)
            pool.start(queues=queues, concurrency_per_worker=args.concurrency)
            
            # Monitor pool
            pool.monitor(interval=10)
        
        elif args.mode == 'monitor':
            logger.info("Starting health check monitor")
            while True:
                status = health_check()
                logger.info(f"Health: {status}")
                time.sleep(10)
    
    except KeyboardInterrupt:
        logger.info("Shutdown requested")
        sys.exit(0)
    except Exception as e:
        logger.error(f"Fatal error: {e}")
        sys.exit(1)


if __name__ == '__main__':
    main()
