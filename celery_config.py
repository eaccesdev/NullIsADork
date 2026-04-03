"""
Celery Configuration for Phase 2 Distributed Task Queue
=========================================================

This module sets up Celery with Redis as message broker and result backend.
Enables distributed scanning across multiple worker nodes with:
- Task persistence and retry logic
- Result caching and retrieval
- Worker pool management
- Real-time task monitoring

Usage:
    from celery_config import app
    
    @app.task(bind=True)
    def scan_target(self, target_url):
        # Distributed task implementation
        pass
    
    # Submit task
    result = scan_target.delay(target_url)
    
    # Check result
    if result.ready():
        print(result.get())
"""

import os
from celery import Celery
from kombu import Exchange, Queue
from loguru import logger

# ============================================================================
# REDIS CONFIGURATION
# ============================================================================

REDIS_HOST = os.getenv('REDIS_HOST', 'localhost')
REDIS_PORT = int(os.getenv('REDIS_PORT', 6379))
REDIS_DB = int(os.getenv('REDIS_DB', 0))
REDIS_PASSWORD = os.getenv('REDIS_PASSWORD', None)
REDIS_URL = (
    f"redis://:{REDIS_PASSWORD}@{REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}"
    if REDIS_PASSWORD
    else f"redis://{REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}"
)

# Connection pool settings
REDIS_CONNECTION_POOL_SIZE = int(os.getenv('REDIS_CONNECTION_POOL_SIZE', 10))
REDIS_CONNECTION_POOL_TIMEOUT = int(os.getenv('REDIS_CONNECTION_POOL_TIMEOUT', 5))

logger.info(f"🔗 Celery Redis URL: redis://{REDIS_HOST}:{REDIS_PORT}/{REDIS_DB}")

# ============================================================================
# CELERY APP INITIALIZATION
# ============================================================================

app = Celery('madydorker')

# Load configuration from this module
app.config_from_object('celery_config')

# ============================================================================
# CELERY BROKER SETTINGS
# ============================================================================

# Redis as message broker (tasks queued here)
app.conf.broker_url = REDIS_URL
app.conf.broker_connection_retry_on_startup = True
app.conf.broker_connection_retry = True
app.conf.broker_connection_max_retries = 10
app.conf.broker_pool_limit = REDIS_CONNECTION_POOL_SIZE

# Connection pool optimization
app.conf.broker_connection_kwargs = {
    'socket_connect_timeout': REDIS_CONNECTION_POOL_TIMEOUT,
    'socket_timeout': REDIS_CONNECTION_POOL_TIMEOUT,
    'retry_on_timeout': True,
    'socket_keepalive': True,
}

# ============================================================================
# CELERY RESULT BACKEND SETTINGS
# ============================================================================

# Redis as result backend (results cached here)
app.conf.result_backend = REDIS_URL
app.conf.result_expires = int(os.getenv('CELERY_RESULT_EXPIRES', 3600))  # 1 hour default
app.conf.result_backend_transport_options = {
    'socket_connect_timeout': REDIS_CONNECTION_POOL_TIMEOUT,
    'socket_timeout': REDIS_CONNECTION_POOL_TIMEOUT,
    'retry_on_timeout': True,
    'socket_keepalive': True,
    'master_name': os.getenv('REDIS_SENTINEL_MASTER', None),
}

# ============================================================================
# TASK SETTINGS
# ============================================================================

# Task configuration
app.conf.task_serializer = os.getenv('CELERY_TASK_SERIALIZER', 'json')
app.conf.result_serializer = os.getenv('CELERY_RESULT_SERIALIZER', 'json')
app.conf.accept_content = ['json', 'pickle', 'msgpack']
app.conf.timezone = os.getenv('CELERY_TIMEZONE', 'UTC')
app.conf.enable_utc = True

# Task acknowledgment settings
app.conf.task_acks_late = True  # Acknowledge after task completes successfully
app.conf.worker_prefetch_multiplier = int(os.getenv('CELERY_PREFETCH_MULTIPLIER', 1))
app.conf.worker_max_tasks_per_child = int(os.getenv('CELERY_MAX_TASKS_PER_CHILD', 1000))

# Default retry settings for all tasks
app.conf.task_autoretry_for = (Exception,)
app.conf.task_max_retries = int(os.getenv('CELERY_MAX_RETRIES', 3))
app.conf.task_default_retry_delay = int(os.getenv('CELERY_RETRY_DELAY', 60))

# Task time limits
app.conf.task_soft_time_limit = int(os.getenv('CELERY_SOFT_TIME_LIMIT', 300))  # 5 min soft limit
app.conf.task_time_limit = int(os.getenv('CELERY_TIME_LIMIT', 600))  # 10 min hard limit

# ============================================================================
# QUEUE CONFIGURATION
# ============================================================================

# Priority routing for different task types
default_exchange = Exchange('celery', type='direct')
priority_exchange = Exchange('priority', type='direct')
scanning_exchange = Exchange('scanning', type='direct')

app.conf.task_queues = (
    # Normal priority tasks
    Queue(
        'default',
        exchange=default_exchange,
        routing_key='default',
        queue_arguments={'x-max-priority': 10},
    ),
    # High priority tasks (crawling, recon)
    Queue(
        'priority',
        exchange=priority_exchange,
        routing_key='priority',
        queue_arguments={'x-max-priority': 50},
    ),
    # Intensive scanning tasks
    Queue(
        'scanning',
        exchange=scanning_exchange,
        routing_key='scanning',
        queue_arguments={'x-max-priority': 20},
    ),
    # One-off intensive dumps
    Queue(
        'dumps',
        exchange=default_exchange,
        routing_key='dumps',
    ),
)

# Default queue
app.conf.task_default_queue = 'default'
app.conf.task_default_exchange = 'celery'
app.conf.task_default_routing_key = 'default'

# Task routing rules
app.conf.task_routes = {
    # Priority tier 1 - Fast recon tasks
    'celery_tasks.google_dork_search': {
        'queue': 'priority',
        'routing_key': 'priority',
        'priority': 40,
    },
    'celery_tasks.fetch_page_content': {
        'queue': 'priority',
        'routing_key': 'priority',
        'priority': 35,
    },
    
    # Priority tier 2 - Moderate scanning
    'celery_tasks.sqli_scan': {
        'queue': 'scanning',
        'routing_key': 'scanning',
        'priority': 20,
    },
    'celery_tasks.xss_scan': {
        'queue': 'scanning',
        'routing_key': 'scanning',
        'priority': 15,
    },
    'celery_tasks.cors_scan': {
        'queue': 'scanning',
        'routing_key': 'scanning',
        'priority': 15,
    },
    'celery_tasks.ssrf_scan': {
        'queue': 'scanning',
        'routing_key': 'scanning',
        'priority': 15,
    },
    
    # Priority tier 3 - Intensive operations
    'celery_tasks.sqli_dump_data': {
        'queue': 'dumps',
        'routing_key': 'dumps',
        'priority': 5,
    },
    'celery_tasks.union_dump': {
        'queue': 'dumps',
        'routing_key': 'dumps',
        'priority': 5,
    },
}

# ============================================================================
# WORKER SETTINGS
# ============================================================================

# Worker configuration
app.conf.worker_processes = int(os.getenv('CELERY_WORKER_PROCESSES', 4))
app.conf.worker_concurrency = int(os.getenv('CELERY_WORKER_CONCURRENCY', 4))
app.conf.worker_disable_rate_limits = False

# Worker heartbeat and health check
app.conf.worker_heartbeat_interval = int(os.getenv('CELERY_HEARTBEAT_INTERVAL', 10))
app.conf.broker_heartbeat = int(os.getenv('CELERY_BROKER_HEARTBEAT', 10))

# ============================================================================
# MONITORING AND LOGGING
# ============================================================================

app.conf.worker_log_format = '[%(asctime)s: %(levelname)s/%(processName)s] %(message)s'
app.conf.worker_task_log_format = (
    '[%(asctime)s: %(levelname)s/%(processName)s][%(task_name)s(%(task_id)s)] %(message)s'
)

# Request monitoring
app.conf.task_track_started = True
app.conf.task_send_sent_event = True

# ============================================================================
# AUTODISCOVERY AND MODULE LOADING
# ============================================================================

# Auto-discover tasks from modules
app.autodiscover_tasks(
    ['celery_tasks'],
    related_name='tasks',
    force=True,
)

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def get_celery_app():
    """Get the Celery app instance."""
    return app

def test_redis_connection():
    """Test connection to Redis broker."""
    try:
        connection = app.connection_or_acquire()
        connection.connect()
        logger.success(f"✅ Redis connection OK: {REDIS_URL}")
        return True
    except Exception as e:
        logger.error(f"❌ Redis connection failed: {e}")
        return False

def get_redis_info():
    """Get Redis server info."""
    from redis import Redis
    try:
        r = Redis(host=REDIS_HOST, port=REDIS_PORT, db=REDIS_DB, password=REDIS_PASSWORD)
        info = r.info()
        return {
            'redis_version': info.get('redis_version'),
            'connected_clients': info.get('connected_clients'),
            'used_memory_mb': info.get('used_memory') / (1024 * 1024),
            'total_commands_processed': info.get('total_commands_processed'),
        }
    except Exception as e:
        logger.error(f"Failed to get Redis info: {e}")
        return None

# ============================================================================
# ON-DEMAND IMPORTS (avoid circular dependencies)
# ============================================================================

def import_celery_tasks():
    """Import all celery tasks (called after app initialization)."""
    try:
        import celery_tasks  # noqa
        logger.info("✅ Celery tasks imported successfully")
    except ImportError as e:
        logger.warning(f"⚠️  Could not import celery_tasks: {e}")
