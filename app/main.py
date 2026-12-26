import asyncio
import os
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import auth, db
from .routers import (
    alerts,
    auth_routes,
    backends,
    certs,
    clusters,
    frontends,
    keepalived,
    ldaprouter,
    logs,
    stats,
    tools,
    users,
    versions,
)
from .services import alerting
from .services import certs as certsvc
from .services import history as historysvc

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

api_docs_enabled = os.environ.get("ENABLE_API_DOCS", "").lower() == "true"
app = FastAPI(
    title="HAProxy GUI",
    docs_url="/docs" if api_docs_enabled else None,
    redoc_url="/redoc" if api_docs_enabled else None,
    openapi_url="/openapi.json" if api_docs_enabled else None,
)

app.include_router(auth_routes.router)
for r in (users.router, alerts.router, ldaprouter.router):
    app.include_router(r, dependencies=[Depends(auth.require_role("admin"))])
# MFA-Selbstverwaltung für alle Rollen; die Endpunkte tragen ihre eigene
# Dependency (require_self), die Viewern Self-Service erlaubt.
app.include_router(users.mfa_router)
for r in (
    clusters.router,
    frontends.router,
    backends.router,
    certs.router,
    stats.router,
    versions.router,
    logs.router,
    tools.router,
    keepalived.router,
):
    app.include_router(r, dependencies=[Depends(auth.require_auth)])


@app.on_event("startup")
async def startup():
    db.init_db()
    auth.seed_admin()
    asyncio.create_task(certsvc.renewal_loop())
    asyncio.create_task(alerting.alert_loop())
    asyncio.create_task(historysvc.sampling_loop())


@app.get("/", include_in_schema=False)
async def index():
    return FileResponse(STATIC_DIR / "index.html")


app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")
