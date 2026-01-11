FROM python:3.11-slim-bookworm

# Install dependencies for Chrome / Chromium
# nodriver needs a browser to drive. Chromium is easiest on Linux containers.
RUN apt-get update && apt-get install -y \
    chromium \
    chromium-driver \
    wget \
    gnupg \
    && rm -rf /var/lib/apt/lists/*

# Set env for nodriver to find chromium
# Usually nodriver finds it automatically, but explicit is better in docker
ENV NODRIVER_BROWSER_PATH=/usr/bin/chromium

WORKDIR /app

# Copy python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code
COPY main.py .

# Expose port (Host <-> Container)
EXPOSE 5959

# Run FastAPI
CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "5959"]
