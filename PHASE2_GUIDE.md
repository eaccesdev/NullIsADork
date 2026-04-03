## Phase 2: Distributed Task Queue (Celery + Redis)
### Architecture & Implementation Guide

---

## Overview

**Phase 2** transforms the scanner into a distributed system using **Celery + Redis**:
- Enables horizontal scaling across multiple worker nodes
- Divides intensive scanning into distributed tasks
- Provides real-time monitoring and task tracking
- Maintains backward compatibility with Phase 1 (local async fallback)

### Phase 2 Stack

| Component | Purpose | Status |
|-----------|---------|--------|
| `celery_config.py` | Redis broker & queue setup | ✅ 382 lines |
| `celery_tasks.py` | Distributed task definitions | ✅ 511 lines |
| `phase2_integration_bridge.py` | Unified distributed interface | ✅ 556 lines |
| `celery_workers.py` | Worker pool management | ✅ 445 lines |
| `celery_monitor.py` | Real-time task monitoring | ✅ 561 lines |
| Configuration | Phase 2 settings in config_v3.py | ✅ 35 lines added |
| Integration | Phase 2 in main_v3.py | ✅ 50 lines added |

**Total Phase 2 Code**: 2,940 lines + config/integration = ~3,000 lines

---

## Architecture

### System Design

```
┌─────────────────────────────────────────────────────────────┐
│ Scanner (main_v3.py)                                        │
│                                                              │
│  ├─ Phase 1 Bridge (Local Async)                            │
│  │  ├─ Playwright browser                                   │
│  │  ├─ Google Search scraper                                │
│  │  ├─ Smart output formatter                               │
│  │  └─ Access control (RBAC)                                │
│  │                                                           │
│  └─ Phase 2 Bridge (Distributed Tasks) ← NEW               │
│     ├─ Celery task queue                                    │
│     ├─ Worker pool orchestration                            │
│     ├─ Result aggregation                                   │
│     └─ Monitoring / stats                                   │
│                                                              │
└─────────────────────────────────────────────────────────────┘
                      ↓
        ┌─────────────────────────────┐
        │   Redis (Broker + Backend)  │
        │   - Task queue              │
        │   - Results cache           │
        │   - Real-time events        │
        └─────────────────────────────┘
                      ↑
        ┌─────────────────────────────┐
        │   Celery Worker Pool        │
        │   ├─ Worker 1               │
        │   ├─ Worker 2               │
        │   ├─ Worker 3               │
        │   └─ Worker N               │
        └─────────────────────────────┘
```

### Queue Structure

```
Priority Queue (40-50)          Scanning Queue (15-20)        Dumps Queue (5)
├─ google_dork_search           ├─ sqli_scan                  ├─ sqli_dump_data
├─ fetch_page_content           ├─ xss_scan                   └─ union_dump
└─ ...                          ├─ cors_scan
                                ├─ ssrf_scan
                                └─ ...

                    Default Queue (1-10)
                    ├─ export_findings
                    ├─ health_check
                    └─ ...
```

### Task Flow

```
1. Task Submission
   ├─ Scanner calls: submit_distributed_task('sqli_scan', url)
   └─ Falls back to Phase 1 if Celery unavailable

2. Queue Routing
   ├─ Task routed based on type (priority, scanning, dumps, default)
   ├─ Priority level applied (CRITICAL > HIGH > NORMAL > LOW)
   └─ Queue depth tracked in Redis

3. Worker Processing
   ├─ Worker picks task from queue
   ├─ Executes with timeout protection
   ├─ Retries on failure (exponential backoff)
   └─ Returns result to Redis

4. Result Retrieval
   ├─ Scanner polls task status
   ├─ Result cached in Redis for 1 hour
   └─ Can retrieve result across restart
```

---

## Configuration

### Basic Setup

Edit `.env` or set environment variables:

```bash
# Phase 2 Enable
export PHASE2_ENABLED=1

# Redis Configuration
export REDIS_HOST=localhost
export REDIS_PORT=6379
export REDIS_DB=0
export REDIS_PASSWORD=""
export REDIS_POOL_SIZE=10
export REDIS_POOL_TIMEOUT=5

# Celery Worker Configuration
export CELERY_WORKER_CONCURRENCY=4
export CELERY_WORKER_PROCESSES=4
export CELERY_PREFETCH_MULTIPLIER=1
export CELERY_MAX_TASKS_PER_CHILD=1000

# Task Configuration
export CELERY_TASK_SERIALIZER=json
export CELERY_RESULT_EXPIRES=3600
export CELERY_MAX_RETRIES=3
export CELERY_RETRY_DELAY=60

# Time Limits
export CELERY_SOFT_LIMIT=300
export CELERY_HARD_LIMIT=600
```

### Config Parameters (config_v3.py)

```python
# Phase 2 Distributed Tasks
phase2_enabled: bool = False  # Enable distributed task queue
phase2_use_celery: bool = True  # Use Celery (vs local async)

# Redis Connection
redis_host: str = "localhost"
redis_port: int = 6379
redis_db: int = 0
redis_password: str = ""
redis_connection_pool_size: int = 10  # Connection pool size
redis_connection_pool_timeout: int = 5  # Timeout in seconds

# Celery Configuration
celery_worker_processes: int = 4  # Number of worker processes
celery_worker_concurrency: int = 4  # Tasks per worker
celery_prefetch_multiplier: int = 1  # Prefetch multiplier
celery_max_tasks_per_child: int = 1000  # Tasks before restart

# Task Settings
celery_task_serializer: str = "json"  # Serialization format
celery_result_expires: int = 3600  # Result retention (1 hour)
celery_task_max_retries: int = 3  # Max retry attempts
celery_task_default_retry_delay: int = 60  # Retry delay (seconds)

# Time Limits
celery_task_soft_limit: int = 300  # 5 minutes (warning)
celery_task_hard_limit: int = 600  # 10 minutes (kill)

# Queue Routing
celery_default_queue: str = "default"
celery_priority_queues: List[str] = ["priority", "scanning", "dumps", "default"]

# Worker Pool
celery_worker_pool_size: int = 1  # Number of worker processes
celery_worker_autoscale: Optional[str] = None  # e.g., "10,3"

# Monitoring
celery_monitor_enabled: bool = True
celery_monitor_interval: int = 10  # Check interval (seconds)
```

---

## Usage Examples

### Enable Phase 2 in Deployment

```bash
# 1. Install Redis (if not available)
sudo apt-get install redis-server
sudo systemctl start redis-server

# 2. Set environment variable
export PHASE2_ENABLED=1

# 3. Start Celery worker
python celery_workers.py --mode single --concurrency 4

# 4. Start scanner (Phase 2 will auto-initialize)
python main_v3.py
```

### Running Multiple Workers (Horizontal Scaling)

```bash
# Machine 1: Primary scanner + 2 workers
python celery_workers.py --mode pool --workers 2 --concurrency 4

# Machine 2: Additional workers
python celery_workers.py --mode pool --workers 4 --concurrency 4

# All workers connect to same Redis, share work distribution
```

### Programmatic Usage

```python
import asyncio
from phase2_integration_bridge import get_phase2_bridge

async def main():
    # Get Phase 2 bridge
    bridge = await get_phase2_bridge()
    
    # Submit distributed task
    task = await bridge.submit_distributed_task(
        'google_dork_search',
        dork='site:example.com inurl:admin',
        priority='high',
    )
    print(f"Task submitted: {task['task_id']}")
    
    # Get result (with timeout)
    result = await bridge.get_task_result(
        task_id=task['task_id'],
        timeout=30.0,
    )
    print(f"Results: {len(result)} URLs found")
    
    # Check worker status
    stats = await bridge.get_worker_stats()
    print(f"Workers: {stats.healthy_workers}/{stats.total_workers} healthy")

asyncio.run(main())
```

### Task Submission Examples

```python
# High-priority recon
task = await bridge.submit_distributed_task(
    'fetch_page_content',
    url='https://example.com',
    render_js=True,
    priority=TaskPriority.HIGH,
    queue='priority',
)

# Moderate priority scanning
task = await bridge.submit_distributed_task(
    'sqli_scan',
    url='https://example.com/api/user',
    parameters=['id', 'username'],
    priority=TaskPriority.NORMAL,
    queue='scanning',
)

# Intensive dump operation
task = await bridge.submit_distributed_task(
    'sqli_dump_data',
    url='https://example.com/api/search',
    parameter='q',
    database='information_schema',
    priority=TaskPriority.LOW,
    queue='dumps',
    timeout=600,  # 10 minute timeout
)
```

### Monitoring & Observability

```python
# Get current status
status = await bridge.get_status()
print(f"Phase 2 Status:")
print(f"  Enabled: {status.enabled}")
print(f"  Broker connected: {status.broker_connected}")
print(f"  Workers: {status.total_workers}")
print(f"  Active tasks: {status.tasks_running}")
print(f"  Completed: {status.tasks_completed}")
print(f"  Failed: {status.tasks_failed}")

# Get worker statistics
stats = await bridge.get_worker_stats()
print(f"Worker Pool:")
print(f"  Total: {stats.total_workers}")
print(f"  Healthy: {stats.healthy_workers}")
print(f"  Active tasks: {stats.active_tasks}")
print(f"  Processed: {stats.processed_tasks}")
print(f"  Failed: {stats.failed_tasks}")
print(f"  Avg duration: {stats.avg_task_duration:.2f}s")

# Check specific task
task_info = bridge.tasks_registry.get(task_id)
if task_info:
    print(f"Task {task_id}:")
    print(f"  State: {task_info.state}")
    print(f"  Worker: {task_info.worker_id}")
    print(f"  Attempts: {task_info.attempts}")
```

---

## Task Reference

### Priority Tier 1: Recon (Queue: priority, Priority: 35-40)

#### google_dork_search
```python
task = celery_tasks.google_dork_search.apply_async(
    args=('site:example.com inurl:admin',),
    kwargs={
        'max_results': 20,
        'timeout': 30,
        'use_proxy': False,
    },
)

# Returns
{
    'urls': [list of URLs],
    'count': int,
    'query': str,
    'query_hash': int,
    'timestamp': float,
    'worker_id': str,
    'status': 'success',
}
```

#### fetch_page_content
```python
task = celery_tasks.fetch_page_content.apply_async(
    args=('https://example.com',),
    kwargs={
        'timeout': 30,
        'render_js': True,
        'use_proxy': False,
    },
)

# Returns
{
    'url': str,
    'status_code': int,
    'title': str,
    'content_length': int,
    'js_executed': bool,
    'cloudflare_detected': bool,
    'forms': [list of form elements],
    'inputs': [list of input fields],
    'timestamp': float,
    'worker_id': str,
    'status': 'success',
}
```

### Priority Tier 2: Vulnerability Scanning (Queue: scanning, Priority: 15-20)

#### sqli_scan
```python
task = celery_tasks.sqli_scan.apply_async(
    args=('https://example.com/api/user', ['id', 'username']),
    kwargs={'timeout': 30},
)

# Returns vulnerability findings with tested parameters
```

#### xss_scan, cors_scan, ssrf_scan
Similar interface to sqli_scan, returns vulnerability findings.

### Priority Tier 3: Data Extraction (Queue: dumps, Priority: 5)

#### sqli_dump_data
```python
task = celery_tasks.sqli_dump_data.apply_async(
    args=('https://example.com/search', 'q'),
    kwargs={
        'database': 'information_schema',
        'table': 'columns',
        'timeout': 300,
    },
)

# Returns extracted data rows
```

---

## Worker Management

### Starting Workers

```bash
# Single worker process (simple setup)
python celery_workers.py --mode single \
  --queues default,priority,scanning,dumps \
  --concurrency 4

# Worker pool (multiple processes)
python celery_workers.py --mode pool \
  --workers 4 \
  --queues default,priority,scanning,dumps \
  --concurrency 4 \
  --autoscale "8,2"

# With custom logging
python celery_workers.py --mode single \
  --concurrency 4 \
  --loglevel debug
```

### Worker Options

| Option | Default | Description |
|--------|---------|-------------|
| `--mode` | `single` | `single`, `pool`, or `monitor` |
| `--workers` | `1` | Number of workers in pool mode |
| `--queues` | `default,priority,scanning` | Comma-separated queue names |
| `--concurrency` | `4` | Tasks per worker |
| `--autoscale` | None | Autoscale range (e.g., "10,3") |
| `--loglevel` | `info` | Logging level: debug, info, warning, error |
| `--pool` | `prefork` | Pool type: prefork, solo, threads |

### Monitoring Workers

```bash
# Monitor mode (health checks)
python celery_workers.py --mode monitor

# Get worker stats
curl http://localhost:5555/api/workers  # if Flower installed

# Check Celery cluster
celery -A celery_config inspect active
celery -A celery_config inspect stats
```

---

## Monitoring & Observability

### CeleryMonitor Class

```python
from celery_monitor import CeleryMonitor

monitor = CeleryMonitor(history_size=1000)
monitor.start()  # Start event consumer

# Get status
status = monitor.get_status()
print(f"Total tasks: {status.total_tasks}")
print(f"Active: {status.active_tasks}")
print(f"Completed: {status.completed_tasks}")
print(f"Failed: {status.failed_tasks}")
print(f"Avg duration: {status.avg_task_duration:.2f}s")

# Get recent tasks
recent = monitor.get_recent_tasks(limit=10)
failed = monitor.get_failed_tasks(limit=10)

# Performance report
report = monitor.get_performance_report()

monitor.stop()
```

### Real-time Metrics

```python
# Task metrics
for task_id, metrics in monitor.tasks.items():
    print(f"{metrics.task_name}: {metrics.state}")
    if metrics.duration():
        print(f"  Duration: {metrics.duration():.2f}s")

# Worker metrics
for worker_name, metrics in monitor.workers.items():
    print(f"{worker_name}: {metrics.status}")
    print(f"  Health: {'✅' if metrics.is_healthy() else '❌'}")
    print(f"  Tasks: {metrics.active_tasks} active")
```

### Integration with Telegram

```python
# Send status updates to Telegram
async def send_phase2_status_update(telegram_client):
    bridge = await get_phase2_bridge()
    status = await bridge.get_status()
    
    message = (
        f"📊 **Phase 2 Status**\n"
        f"Workers: {status.total_workers}\n"
        f"Tasks Pending: {status.tasks_pending}\n"
        f"Tasks Running: {status.tasks_running}\n"
        f"Tasks Completed: {status.tasks_completed}\n"
        f"Tasks Failed: {status.tasks_failed}\n"
    )
    
    await telegram_client.send_message(message)
```

---

## Troubleshooting

### Issue: Broker Not Connected

```
❌ Celery broker not connected
```

**Solution:**
1. Verify Redis is running: `redis-cli ping` → should return `PONG`
2. Check Redis connection: `redis-cli -h localhost -p 6379`
3. Verify environment variables: `echo $REDIS_HOST`, `echo $REDIS_PORT`
4. Enable bridge fallback to Phase 1 (local async)

### Issue: Workers Not Picking Up Tasks

```
⚠️  Tasks stuck in PENDING state
```

**Solution:**
1. Verify workers are running: `celery -A celery_config inspect active`
2. Check queue names match: `celery -A celery_config inspect active_queues`
3. Restart workers: `python celery_workers.py --mode single`
4. Check worker logs for errors

### Issue: Tasks Timing Out

```
⏱️  Task timeout after 30.0s
```

**Solution:**
1. Increase timeout: `CELERY_TASK_HARD_LIMIT=900` (15 minutes)
2. Optimize task logic (reduce work per task)
3. Split task into smaller subtasks
4. Scale workers: add more worker processes

### Collecting Logs

```bash
# Check main pipeline logs
tail -f logs/madydorker.log

# Check Celery worker logs
tail -f logs/celery_worker.log

# Check Redis logs
redis-cli MONITOR

# Debug task execution
python3 -c "from celery_config import app; app.control.inspect().active()" | python -m json.tool
```

---

## Performance Optimization

### Recommended Settings for Different Scales

#### Development (Single Machine)
```bash
export CELERY_WORKER_CONCURRENCY=2
export CELERY_PREFETCH_MULTIPLIER=1
export CELERY_MAX_TASKS_PER_CHILD=500
```

#### Small Scale (1-2 Machines)
```bash
export CELERY_WORKER_CONCURRENCY=4
export CELERY_PREFETCH_MULTIPLIER=1
export CELERY_MAX_TASKS_PER_CHILD=1000
```

#### Medium Scale (4-8 Machines)
```bash
export CELERY_WORKER_CONCURRENCY=8
export CELERY_PREFETCH_MULTIPLIER=4
export CELERY_MAX_TASKS_PER_CHILD=2000
export CELERY_WORKER_AUTOSCALE="12,4"
```

#### Large Scale (10+ Machines)
```bash
export CELERY_WORKER_CONCURRENCY=16
export CELERY_PREFETCH_MULTIPLIER=8
export CELERY_MAX_TASKS_PER_CHILD=5000
export CELERY_WORKER_AUTOSCALE="24,8"
```

### Redis Optimization

```bash
# Increase connection pool
export REDIS_POOL_SIZE=50

# Use Redis Cluster for high availability
export REDIS_HOST=redis-cluster.internal
export REDIS_PORT=6379

# Enable Redis persistence optimization
redis-cli CONFIG SET appendonly yes
redis-cli CONFIG SET save "60 1000"  # Save every 60s if 1000+ changes
```

---

## Next Steps

### Phase 2 Deployment

1. **Setup Redis**: Install and configure Redis server
2. **Enable Phase 2**: Set `PHASE2_ENABLED=1` in environment
3. **Start Workers**: `python celery_workers.py --mode single`
4. **Monitor**: Use built-in monitoring or Flower dashboard
5. **Scale**: Add more workers as needed

### Future Enhancements (Phase 3)

- **Task Persistence**: Long-term task storage in PostgreSQL
- **WebSocket Real-time Updates**: Live task progress streaming
- **Advanced Scheduling**: Cron-like task scheduling
- **Task Prioritization**: Dynamic priority adjustment
- **Resource Limits**: CPU/Memory per task constraints
- **Task Dependencies**: DAG-based workflow execution
- **Horizontal Database**: PostgreSQL for result storage

---

## Summary

Phase 2 transforms MadyDorker from a local async system into a **distributed, scalable platform**:

✅ **Distributed Execution**: Tasks run across multiple nodes
✅ **Scalable**: Add workers to increase throughput  
✅ **Resilient**: Automatic retries and failover
✅ **Monitorable**: Real-time task tracking and metrics
✅ **Flexible**: Priority queue routing, task chains, workflows

With Phase 1 (async components) + Phase 2 (distributed tasks), MadyDorker is production-ready for large-scale reconnaissance and vulnerability discovery.
