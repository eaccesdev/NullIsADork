FROM python:3.11-slim

WORKDIR /app

# System dependencies for Playwright and crypto
RUN apt-get update && apt-get install -y --no-install-recommends \
    libnss3 libnspr4 libatk1.0-0 libatk-bridge2.0-0 libcups2 libdrm2 \
    libxkbcommon0 libxcomposite1 libxdamage1 libxrandr2 libgbm1 \
    libpango-1.0-0 libcairo2 libasound2 libxshmfence1 \
    && rm -rf /var/lib/apt/lists/*

# Install dependencies (use consolidated file with all required packages)
COPY requirements_consolidated.txt .
RUN pip install --no-cache-dir -r requirements_consolidated.txt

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

# Default command (M7: was dorker.py, now main_v3.py)
CMD ["python", "main_v3.py"]
