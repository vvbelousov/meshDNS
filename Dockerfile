FROM python:3.12-slim-trixie
LABEL org.opencontainers.image.source="https://github.com/vvbelousov/meshDNS" org.opencontainers.image.licenses="Apache-2.0" org.opencontainers.image.version="1.0.0"
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends unbound dns-root-data ca-certificates && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY LICENSE *.py *.conf dashboard.html ./
USER 10001:10001
CMD ["python","-u","mesh.py"]
