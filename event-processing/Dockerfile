FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir psycopg[binary]==3.2.4

COPY event-processing /app/event-processing
COPY database /app/database

ENTRYPOINT ["python3", "/app/event-processing/collector/ingest.py"]

