"""TaskManager — Demo REST API with Modern UI."""

from __future__ import annotations

import html
import ipaddress
import os
import uuid
from pathlib import Path
from typing import Any, Literal

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

CONTROL_PLANE_URL = os.environ.get("CONTROL_PLANE_URL", "http://control-plane-api:8080").rstrip("/")
GATEWAY_TOKEN = os.environ.get("GATEWAY_TOKEN", "")

app = FastAPI(
    title="TaskManager — AI-NGFW Demo API",
    version="1.0.0",
    openapi_url=None,
    docs_url=None,
    redoc_url=None,
)

# In-memory task store (demo only)
TASKS: dict[str, dict[str, Any]] = {
    "1": {"id": "1", "title": "Deploy AI-NGFW", "description": "Roll out control plane + App WAFs", "status": "done", "priority": "high"},
    "2": {"id": "2", "title": "Configure threat intel", "description": "Add abuse.ch + firehol feeds", "status": "in_progress", "priority": "high"},
    "3": {"id": "3", "title": "Test WAF rules", "description": "Verify SQLi/XSS/path traversal blocks", "status": "todo", "priority": "medium"},
    "4": {"id": "4", "title": "Seed threat intelligence", "description": "Add IPs, domains, user-agents to watchlist", "status": "done", "priority": "medium"},
    "5": {"id": "5", "title": "Document App WAF template", "description": "Write README for sensors/app-waf/", "status": "todo", "priority": "low"},
}

PRIORITY_ORDER = {"high": 0, "medium": 1, "low": 2}
STATUS_ORDER = {"todo": 0, "in_progress": 1, "done": 2}


class TaskCreate(BaseModel):
    title: str
    description: str = ""
    priority: Literal["low", "medium", "high"] = "medium"


class TaskUpdate(BaseModel):
    title: str | None = None
    description: str | None = None
    status: Literal["todo", "in_progress", "done"] | None = None
    priority: Literal["low", "medium", "high"] | None = None


TRUSTED_PROXY_HOSTS = frozenset(
    host.strip()
    for host in os.environ.get("AI_NGFW_TRUSTED_PROXY_HOSTS", "").split(",")
    if host.strip()
)


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client else "127.0.0.1"
    forwarded = request.headers.get("x-forwarded-for", "").split(",")[0].strip()
    candidate = forwarded if peer in TRUSTED_PROXY_HOSTS and forwarded else peer
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return peer


def _sort_tasks(tasks: list[dict]) -> list[dict]:
    return sorted(tasks, key=lambda t: (STATUS_ORDER.get(t["status"], 99), PRIORITY_ORDER.get(t["priority"], 99)))


# Load HTML template from file
TEMPLATE_PATH = Path(__file__).with_name("template.html")
HTML_TEMPLATE = TEMPLATE_PATH.read_text(encoding="utf-8")


@app.get("/health")
def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "service": "taskmanager"})


@app.get("/", response_class=HTMLResponse)
def index(request: Request) -> HTMLResponse:
    ip = _client_ip(request)
    return HTMLResponse(HTML_TEMPLATE.replace("{client_ip}", html.escape(ip)))


@app.get("/api/tasks")
def list_tasks(request: Request, status: str | None = None) -> JSONResponse:
    tasks = list(TASKS.values())
    if status:
        tasks = [t for t in tasks if t["status"] == status]
    return JSONResponse({"tasks": _sort_tasks(tasks), "client_ip": _client_ip(request)})


@app.get("/api/tasks/{task_id}")
def get_task(task_id: str, request: Request) -> JSONResponse:
    task = TASKS.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    return JSONResponse({"task": task, "client_ip": _client_ip(request)})


@app.post("/api/tasks", status_code=201)
def create_task(task: TaskCreate, request: Request) -> JSONResponse:
    task_id = str(uuid.uuid4())[:8]
    new_task = {
        "id": task_id,
        "title": task.title,
        "description": task.description,
        "status": "todo",
        "priority": task.priority,
    }
    TASKS[task_id] = new_task
    return JSONResponse({"task": new_task, "client_ip": _client_ip(request)})


@app.patch("/api/tasks/{task_id}")
def update_task(task_id: str, update: TaskUpdate, request: Request) -> JSONResponse:
    task = TASKS.get(task_id)
    if not task:
        raise HTTPException(status_code=404, detail="Task not found")
    if update.title is not None:
        task["title"] = update.title
    if update.description is not None:
        task["description"] = update.description
    if update.status is not None:
        task["status"] = update.status
    if update.priority is not None:
        task["priority"] = update.priority
    return JSONResponse({"task": task, "client_ip": _client_ip(request)})


@app.delete("/api/tasks/{task_id}", status_code=204)
def delete_task(task_id: str, request: Request) -> JSONResponse:
    if task_id not in TASKS:
        raise HTTPException(status_code=404, detail="Task not found")
    del TASKS[task_id]
    return JSONResponse({"deleted": task_id, "client_ip": _client_ip(request)})


@app.get("/api/search")
def search(request: Request, q: str = "") -> JSONResponse:
    results = [t for t in TASKS.values() if q.lower() in t["title"].lower() or q.lower() in t["description"].lower()]
    return JSONResponse({"query": q, "results": _sort_tasks(results), "client_ip": _client_ip(request)})


@app.get("/admin/{path:path}")
def admin_panel(path: str) -> JSONResponse:
    return JSONResponse({"message": f"Admin panel: /{path}", "note": "Protected by WAF path traversal rules"})


@app.get("/debug/auth")
def debug_auth(request: Request) -> JSONResponse:
    has_auth = bool(request.headers.get("authorization", ""))
    return JSONResponse({"authorization_present": has_auth, "note": "Raw authorization headers are redacted"})


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
