FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends curl && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir fastapi==0.168.1 starlette==1.10.0 uvicorn==0.34.0 pydantic==2.9.2

COPY sensors/taskmanager/app.py /app/app.py
COPY sensors/taskmanager/template.html /app/template.html

EXPOSE 8000

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
