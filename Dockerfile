FROM python:3.11-slim

WORKDIR /app

# System dependencies for Playwright and crypto
RUN apt-get update && apt-get install -y --no-install-recommends \
    libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
    libxkbcommon0 libxcomposite1 libxdamage1 libxrandr2 libgbm1 \
    libpango-1.0-0 libcairo2 libasound2 libxshmfence1 \
    && rm -rf /var/lib/apt/lists/*

# Install dependencies  
COPY requirements_v3.txt .
RUN pip install --no-cache-dir -r requirements_v3.txt

# Install Playwright Chromium
RUN playwright install chromium

# Copy source
COPY . .

# Create data directory
RUN mkdir -p /data

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV DORKER_BOT_TOKEN=""
ENV DORKER_CHAT_ID=""
ENV DORKER_GROUP_ID=""
ENV DORKER_OWNER_ID=""
ENV NOPECHA_API_KEY=""

# Data persistence
VOLUME ["/data"]

# Health check — hit the webapp /health endpoint every 30s
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -sf http://localhost:8443/health || exit 1

# Default command (M7: was dorker.py, now main_v3.py)
CMD ["python", "main_v3.py"]
