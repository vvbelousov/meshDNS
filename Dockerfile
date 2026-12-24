FROM python:3.12-slim-trixie
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends unbound dns-root-data ca-certificates && rm -rf /var/lib/apt/lists/*
COPY requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY LICENSE routing.py test_routing.py mesh.py smoke.py validate.py unbound.conf ./
USER 10001:10001
CMD ["python","-u","mesh.py"]
