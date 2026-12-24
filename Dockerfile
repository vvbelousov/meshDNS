FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt ./
RUN pip install --require-hashes --no-cache-dir --only-binary=:all: -r requirements.txt && mkdir /data && chown 10001:10001 /data
COPY mesh.py smoke.py .
USER 10001:10001
CMD ["python","-u","mesh.py"]
