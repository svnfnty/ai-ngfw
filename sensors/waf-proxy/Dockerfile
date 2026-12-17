FROM python:3.12-slim

WORKDIR /app

RUN pip install --no-cache-dir fastapi==0.168.1 starlette==1.10.0 uvicorn==0.34.0

COPY sensors/waf-proxy/inspector.py /app/inspector.py
COPY sensors/waf-proxy/app.py /app/app.py

EXPOSE 8090

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8090"]

