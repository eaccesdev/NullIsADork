# MadyDorker Timeout Cascade Fix (v15)

## Problem Analysis
The service was freezing/timing out due to a **timeout cascade** caused by:

1. **Massive URL timeouts** (180+ seconds each) - URLs processing were taking full 180s timeout
2. **Browser timeout errors** - Brave search hanging on 20+ second timeouts  
3. **SQLi scan timeout cascade** - Operations piling up and timing out too slowly
4. **Slow sites exhausting timeouts** - Even fast-responding sites could accumulate and hit overall limits

## Root Causes
1. **URL process timeout was 180 seconds** (3 minutes) - Too long for non-responsive sites
2. **HTTP session timeout was 60 seconds** - No connection-level timeout
3. **Browser page timeout was 20 seconds** - Hang cascade on slow search engines
4. **Scanner gather timeout was 60 seconds** - Too generous for parallel operations
5. **No domain-level slowdown detection** - Slow sites would be retried indefinitely
6. **Recon budget was 30 seconds** - Too long before bailing to SQLi

## Fixes Applied

### 1. Configuration Changes (config_v3.py)

| Setting | Old | New | Impact |
|---------|-----|-----|--------|
| `url_process_timeout` | 180s | **60s** | 66% faster fail on slow sites |
| `recon_time_budget` | 30s | **15s** | 50% faster detection of slow sites |
| `scanner_gather_timeout` | 60s | **30s** | 50% faster parallel scan completion |
| `browser_page_timeout` | 20000ms | **10000ms** | 50% faster browser timeout |

### 2. HTTP Client Timeout (main_v3.py: line 2193)

```python
# BEFORE:
timeout=_aio.ClientTimeout(total=60)

# AFTER:
timeout=_aio.ClientTimeout(
    total=30,           # 60s → 30s total timeout
    connect=10,         # NEW: 10s connection timeout
    sock_connect=10,    # NEW: 10s socket connection timeout
    sock_read=20        # NEW: 20s read timeout
)
```

**Impact**: Prevents hanging on slow TCP connects; enforces read timeout

### 3. Domain Slowdown Detection (main_v3.py: line 2276-5133)

Added automatic slowdown detection:
- Tracks URL processing time from start to finish
- If URL takes > 45 seconds (even without timeout), adds 30-minute cooldown
- Logs `[SlowDomain]` warnings for operators visibility
- Prevents slow domains from exhausting concurrency budget

### 4. Script Fix (start_v3.sh)

Fixed Python interpreter:
```bash
# BEFORE:
python main_v3.py

# AFTER:
python3 main_v3.py
```

## Expected Improvements

### Before Fixes
- Slow sites could timeout at 180+ seconds each
- Multiple slow sites would exhaust 180-second overall budget
- Browser searches would hang for 20+ seconds
- Domain retried indefinitely even if consistently slow

### After Fixes
- Slow sites timeout at 60 seconds max
- Web requests timeout at 30 seconds (or 10s connection)
- Browser searches timeout at 10 seconds
- Slow domains auto-cooldown after 30 minutes
- Recon stages fail fast (15s budget) → skip to SQLi

## Performance Impact Estimate

For a batch of 100 URLs with 20% slow sites (20 URLs taking 40+ seconds each):

**Before**: 20 × 180s = **3,600 seconds (1 hour) per batch**  
**After**: 20 × 60s = **1,200 seconds (20 minutes) per batch**

**Improvement**: ~70% faster failure handling

## Deployment Notes

1. ✅ Config changes applied and verified
2. ✅ Code changes applied and syntax validated
3. ✅ Service can be restarted with: `bash start_v3.sh`
4. ✅ Monitor logs for `[SlowDomain]` warnings and URL timeout reduction

## Testing

To verify fixes are working:
```bash
# Check config values
python3 -c "from config_v3 import DorkerConfig; cfg = DorkerConfig(); print(f'URL timeout: {cfg.url_process_timeout}s')"

# Monitor live logs
tail -f madydorker.log | grep -E "timeout|SlowDomain"
```

## Rollback Plan

If issues occur, revert with:
```bash
git checkout config_v3.py main_v3.py start_v3.sh
bash start_v3.sh
```

---
**Version**: v15  
**Date**: 2026-04-03  
**Fix Category**: Timeout Cascade Prevention  
