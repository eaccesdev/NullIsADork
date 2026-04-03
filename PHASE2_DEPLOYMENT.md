## Phase 2 Quick Start & Deployment
### Fast Reference for Running Distributed Tasks

---

## ⚡ 5-Minute Setup

### 1. Install Redis (Ubuntu/Debian)
```bash
sudo apt-get install redis-server
sudo systemctl start redis-server
sudo systemctl enable redis-server
```

### 2. Enable Phase 2
```bash
# Set environment variable
export PHASE2_ENABLED=1
export REDIS_HOST=localhost
export REDIS_PORT=6379
```

### 3. Start Celery Worker
```bash
cd /home/null/Music/NullIsADork
python celery_workers.py --mode single --concurrency 4
```

### 4. Start Scanner
```bash
python main_v3.py
# Phase 2 auto-initializes if PHASE2_ENABLED=1
```

---

## 📋 Common Commands

### Check Redis Status
```bash
redis-cli ping                    # Should return: PONG
redis-cli INFO stats              # See connections, keys, etc.
redis-cli DBSIZE                  # Size of current database
```

### Worker Management
```bash
# List all workers
celery -A celery_config inspect active

# Get worker stats
celery -A celery_config inspect stats

# Revoke a task
celery -A celery_config revoke TASK_ID --terminate

# Purge all pending tasks
celery -A celery_config purge
```

### Queue Monitoring
```bash
# Get queue lengths
celery -A celery_config inspect reserved

# See active tasks
celery -A celery_config inspect active -c 10

# Monitor in real-time
watch -n 1 'celery -A celery_config inspect active'
```

---

## 🚀 Deployment Modes

### Single Machine (Development)
```bash
# Terminal 1: Redis
redis-server

# Terminal 2: Worker
python celery_workers.py --mode single --concurrency 4

# Terminal 3: Scanner
python main_v3.py
```

### Multiple Machines (Horizontal Scaling)
```bash
# Machine 1 (Central Redis)
redis-server --bind 0.0.0.0 --port 6379

# Machine 2 (Scanner + Workers)
export REDIS_HOST=<machine1_ip>
python celery_workers.py --mode pool --workers 4 --concurrency 4
python main_v3.py

# Machine 3 (Additional Workers)
export REDIS_HOST=<machine1_ip>
python celery_workers.py --mode pool --workers 4 --concurrency 4

# Machine N (More Workers as Needed)
export REDIS_HOST=<machine1_ip>
python celery_workers.py --mode pool --workers 4 --concurrency 4
```

---

## 🔧 Configuration Quick Reference

### .env File
```bash
# Phase 2 Enable
PHASE2_ENABLED=1

# Redis (local)
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_DB=0
REDIS_PASSWORD=

# Workers (1 worker = 1 process)
CELERY_WORKER_PROCESSES=4
CELERY_WORKER_CONCURRENCY=4

# Monitoring
CELERY_MONITOR_ENABLED=1
```

### Remote Redis
```bash
# Point to remote Redis server
REDIS_HOST=redis.example.com
REDIS_PORT=6379
REDIS_PASSWORD=your_password_here
```

---

## 📊 Task Submission

### Via Bridge (Recommended)
```python
import asyncio
from phase2_integration_bridge import get_phase2_bridge

async def scan_target():
    bridge = await get_phase2_bridge()
    
    # Submit task
    task = await bridge.submit_distributed_task(
        'fetch_page_content',
        url='https://example.com',
        render_js=True,
        priority='high',
    )
    
    # Get result
    result = await bridge.get_task_result(task['task_id'], timeout=30)
    print(f"Page title: {result['title']}")

asyncio.run(scan_target())
```

### Direct Task Submission
```python
from celery_tasks import google_dork_search

# Submit
result = google_dork_search.delay(
    dork='site:example.com inurl:admin',
    max_results=50,
)

# Get result
print(result.get(timeout=60))
```

---

## 📈 Monitoring

### Real-time Dashboard (via Monitor)
```bash
python celery_monitor.py
# Shows live workers, tasks, and statistics
```

### Via Celery
```bash
# Active tasks
celery -A celery_config inspect active

# Worker health
celery -A celery_config inspect ping

# Queue status
celery -A celery_config inspect active_queues
```

### Via Code
```python
from phase2_integration_bridge import get_phase2_bridge
import asyncio

async def show_status():
    bridge = await get_phase2_bridge()
    status = await bridge.get_status()
    
    print(f"Broker connected: {status.broker_connected}")
    print(f"Workers: {status.total_workers}")
    print(f"Tasks pending: {status.tasks_pending}")
    print(f"Tasks running: {status.tasks_running}")
    print(f"Tasks completed: {status.tasks_completed}")

asyncio.run(show_status())
```

---

## 🐛 Troubleshooting

### Workers Not Processing Tasks
```bash
# 1. Check worker is running
ps aux | grep celery

# 2. Verify it sees tasks
celery -A celery_config inspect active

# 3. Check for errors
tail -f logs/celery_worker.log

# 4. Restart worker
pkill -f celery
python celery_workers.py --mode single --concurrency 4
```

### Broker Connection Failed
```bash
# 1. Check Redis running
redis-cli ping

# 2. Verify connection
redis-cli -h <REDIS_HOST> -p <REDIS_PORT> ping

# 3. Check environment
echo $REDIS_HOST
echo $REDIS_PORT

# 4. Try default
export REDIS_HOST=localhost
export REDIS_PORT=6379
```

### Tasks Stuck in PENDING
```bash
# Check if workers available
celery -A celery_config inspect active

# Revoke stuck task
celery -A celery_config revoke <task_id> --terminate

# Check queue
celery -A celery_config inspect reserved

# Clear queue
redis-cli FLUSHDB
```

### High Memory Usage
```bash
# Reduce worker concurrency
export CELERY_WORKER_CONCURRENCY=2

# Reduce prefetch
export CELERY_PREFETCH_MULTIPLIER=1

# Limit result retention
export CELERY_RESULT_EXPIRES=1800  # 30 minutes instead of 1 hour

# Restart workers to clear memory
pkill -f celery
python celery_workers.py --mode single --concurrency 2
```

---

## 📊 Performance Tuning

### For High Throughput (Scanning)
```bash
export CELERY_WORKER_CONCURRENCY=8
export CELERY_PREFETCH_MULTIPLIER=4
export CELERY_MAX_TASKS_PER_CHILD=1000
```

### For Memory Efficiency
```bash
export CELERY_WORKER_CONCURRENCY=2
export CELERY_PREFETCH_MULTIPLIER=1
export CELERY_MAX_TASKS_PER_CHILD=500
```

### For Network-Bound Tasks
```bash
export CELERY_WORKER_CONCURRENCY=16
export CELERY_PREFETCH_MULTIPLIER=8
```

---

## 🔄 Scaling Up

### Add Another Worker Node
```bash
# On new machine
export REDIS_HOST=<central_redis_ip>
export REDIS_PORT=6379

# Start workers (same Redis connection)
python celery_workers.py --mode pool --workers 4 --concurrency 4

# Or pool mode with autoscaling
python celery_workers.py --mode single --concurrency 8 --autoscale "16,4"
```

### Expected Scaling
| Workers | Concurrency | Throughput |
|---------|------------|-----------|
| 1 | 4 | ~100 tasks/min |
| 2 | 4 each | ~200 tasks/min |
| 4 | 4 each | ~400 tasks/min |
| 8 | 4 each | ~800 tasks/min |

---

## 📝 Task Queue Reference

### Priority Queues
| Queue | Priority | Tasks | Use Case |
|-------|----------|-------|----------|
| `priority` | 40-50 | Dorking, page fetch | Recon |
| `scanning` | 15-20 | SQLi, XSS, CORS, SSRF | Vuln scanning |
| `dumps` | 5 | Data extraction | Intensive ops |
| `default` | 1-10 | Export, health | Utility |

### Queue Naming
```python
await bridge.submit_distributed_task(
    'sqli_scan',
    url='https://example.com',
    queue='scanning',        # Queue name
    priority='high',         # Priority level
    timeout=300,            # Task timeout
)
```

---

## 💾 Persistence & Failover

### Enable Task Persistence (optional)
```bash
# Use PostgreSQL instead of Redis for durable results
# Requires: pip install sqlalchemy psycopg2-binary
export CELERY_RESULT_BACKEND="db+postgresql://user:pass@localhost/celery"
```

### Redis Persistence
```bash
# Enable Redis RDB snapshots
redis-cli CONFIG SET save "60 1000"

# Enable AOF (Append-Only File)
redis-cli CONFIG SET appendonly yes
```

---

## 🎯 Example: Full Scan Workflow

```python
import asyncio
from phase2_integration_bridge import get_phase2_bridge, TaskPriority

async def full_scan_workflow(target_domain):
    bridge = await get_phase2_bridge()
    
    # 1. Recon (priority queue)
    print("1️⃣  Starting recon...")
    dork_task = await bridge.submit_distributed_task(
        'google_dork_search',
        dork=f'site:{target_domain}',
        max_results=50,
        priority=TaskPriority.HIGH,
        queue='priority',
    )
    
    dork_result = await bridge.get_task_result(dork_task['task_id'])
    urls = dork_result['urls']
    print(f"Found {len(urls)} URLs")
    
    # 2. Fetch pages (priority queue)
    print("2️⃣  Fetching pages...")
    fetch_tasks = []
    for url in urls[:10]:
        task = await bridge.submit_distributed_task(
            'fetch_page_content',
            url=url,
            render_js=True,
            priority=TaskPriority.NORMAL,
            queue='priority',
        )
        fetch_tasks.append(task)
    
    # 3. Scan for vulnerabilities (scanning queue)
    print("3️⃣  Scanning for vulnerabilities...")
    scan_tasks = []
    for url in urls[:10]:
        # SQLi test
        task = await bridge.submit_distributed_task(
            'sqli_scan',
            url=url,
            priority=TaskPriority.NORMAL,
            queue='scanning',
        )
        scan_tasks.append(task)
        
        # XSS test
        task = await bridge.submit_distributed_task(
            'xss_scan',
            url=url,
            priority=TaskPriority.NORMAL,
            queue='scanning',
        )
        scan_tasks.append(task)
    
    # 4. Collect results
    print("4️⃣  Collecting results...")
    results = []
    for task in scan_tasks:
        result = await bridge.get_task_result(task['task_id'])
        if result:
            results.append(result)
    
    # 5. Export findings
    print("5️⃣  Exporting findings...")
    export_task = await bridge.submit_distributed_task(
        'export_findings',
        findings=results,
        format='json',
    )
    
    print(f"✅ Scan complete! {len(results)} findings")

# Run
asyncio.run(full_scan_workflow('example.com'))
```

---

## 📞 Support

For issues or questions:
1. Check logs: `tail -f logs/celery_worker.log`
2. Run diagnostics: `celery -A celery_config inspect active`
3. Verify Redis: `redis-cli ping`
4. Review errors in `madydorker_errors.log`

---

**Phase 2 is now operational! 🚀**
