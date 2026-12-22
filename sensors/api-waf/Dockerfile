FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi==0.168.1 starlette==1.10.0 uvicorn==0.34.0 cryptography==46.0.2

COPY sensors/waf-proxy/inspector.py /app/inspector.py
COPY sensors/api-waf/app.py /app/app.py
COPY ai-defense/secure_messaging /app/secure_messaging

RUN useradd --system --no-create-home --uid 10001 wafuser && chown -R wafuser /app
USER wafuser

EXPOSE 8080

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080"]
