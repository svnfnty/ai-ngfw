FROM python:3.12-slim

WORKDIR /app

COPY ai-engine/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY ai-engine /app/ai-engine
COPY ai-defense /app/ai-defense
COPY policy-engine /app/policy-engine
COPY datasets /app/datasets

EXPOSE 8001

