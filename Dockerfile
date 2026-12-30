FROM python:3.11-slim

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
        lua5.3 \
        openjdk-17-jdk-headless \
        git \
        ca-certificates \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 https://github.com/HansWessels/unluac.git /opt/unluac-src \
    && cd /opt/unluac-src \
    && mkdir -p build \
    && find src -name "*.java" > sources.txt \
    && javac -d build @sources.txt \
    && jar cfe /opt/unluac.jar unluac.Main -C build . \
    && rm -rf /opt/unluac-src

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

ENV PORT=8000
EXPOSE 8000

CMD gunicorn --bind 0.0.0.0:$PORT --timeout 180 --workers 1 api.index:app
