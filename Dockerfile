FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        lua5.3 \
        openjdk-17-jre-headless \
        curl \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /opt/unluac.jar \
    https://github.com/HansWessels/unluac/releases/latest/download/unluac.jar \
    || echo "unluac download failed - will fall back to disassembly only"

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PORT=8000
EXPOSE 8000

CMD gunicorn --bind 0.0.0.0:$PORT --timeout 180 --workers 1 api.index:app
