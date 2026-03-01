#!/usr/bin/env bash
# ──────────────────────────────────────────────────────────────────
# MadyDorker — Blue/Green Zero-Downtime Deploy
# ──────────────────────────────────────────────────────────────────
# Usage: ./scripts/deploy_blue_green.sh [branch]
#
# Pulls the latest code into a NEW container, verifies health, then
# swaps traffic from the old container to the new one.  If the new
# container fails health checks, it is torn down and the old one
# keeps running — zero downtime guaranteed.
# ──────────────────────────────────────────────────────────────────
set -euo pipefail

BRANCH="${1:-cards-priority-update}"
IMAGE="madydorker"
HEALTH_URL="http://localhost:__PORT__/health"
HEALTH_RETRIES=10
HEALTH_DELAY=3

# Detect which slot is live
if docker ps --format '{{.Names}}' | grep -q "^${IMAGE}-blue$"; then
    LIVE="blue"
    NEXT="green"
    LIVE_PORT=8443
    NEXT_PORT=8444
else
    LIVE="green"
    NEXT="blue"
    LIVE_PORT=8444
    NEXT_PORT=8443
fi

echo "▶ Current live slot: ${LIVE} (port ${LIVE_PORT})"
echo "▶ Deploying to slot: ${NEXT} (port ${NEXT_PORT})"

# 1. Pull latest code & build image
echo "── Step 1: Pull & build ──"
git pull origin "${BRANCH}"
docker build -t "${IMAGE}:${NEXT}" .

# 2. Start the new container on the NEXT port
echo "── Step 2: Start ${NEXT} container ──"
docker rm -f "${IMAGE}-${NEXT}" 2>/dev/null || true
docker run -d \
    --name "${IMAGE}-${NEXT}" \
    --env-file .env \
    -p "${NEXT_PORT}:8443" \
    -v "$(pwd)/data:/data" \
    --restart unless-stopped \
    "${IMAGE}:${NEXT}"

# 3. Health check the new container
echo "── Step 3: Health check ──"
URL="${HEALTH_URL/__PORT__/${NEXT_PORT}}"
HEALTHY=false
for i in $(seq 1 ${HEALTH_RETRIES}); do
    if curl -sf "${URL}" >/dev/null 2>&1; then
        echo "  ✓ Health check passed (attempt ${i}/${HEALTH_RETRIES})"
        HEALTHY=true
        break
    fi
    echo "  … Waiting (attempt ${i}/${HEALTH_RETRIES})"
    sleep "${HEALTH_DELAY}"
done

if [ "${HEALTHY}" = false ]; then
    echo "✗ New container failed health checks — rolling back"
    docker logs "${IMAGE}-${NEXT}" --tail 30
    docker rm -f "${IMAGE}-${NEXT}"
    exit 1
fi

# 4. Swap traffic (update nginx upstream or iptables — example uses nginx)
echo "── Step 4: Swap traffic ──"
NGINX_CONF="/etc/nginx/conf.d/madydorker.conf"
if [ -f "${NGINX_CONF}" ]; then
    sed -i "s/localhost:${LIVE_PORT}/localhost:${NEXT_PORT}/g" "${NGINX_CONF}"
    nginx -t && nginx -s reload
    echo "  ✓ Nginx updated to port ${NEXT_PORT}"
else
    echo "  ⚠ No nginx config found — update your reverse proxy manually"
    echo "    New container is available at port ${NEXT_PORT}"
fi

# 5. Tear down the old container
echo "── Step 5: Remove old ${LIVE} container ──"
docker rm -f "${IMAGE}-${LIVE}" 2>/dev/null || true
docker rmi "${IMAGE}:${LIVE}" 2>/dev/null || true

echo ""
echo "═══════════════════════════════════════════"
echo "  ✓ Deploy complete  •  Live: ${NEXT}:${NEXT_PORT}"
echo "═══════════════════════════════════════════"
