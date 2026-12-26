from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .. import auth
from ..db import audit
from ..services import alerting

router = APIRouter(prefix="/api/alerts", tags=["alerts"])


class AlertSettingsIn(BaseModel):
    enabled: bool = False
    webhook_url: str = ""
    webhook_type: str = "generic"
    webhook_channel: str = ""
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_pass: str = ""
    smtp_from: str = ""
    smtp_to: str = ""
    alert_node_down: bool = True
    alert_server_down: bool = True
    alert_cert_expiry: bool = True
    alert_deploy_fail: bool = True


@router.get("/settings")
def get_settings(user=Depends(auth.require_role("admin"))):
    st = alerting.get_settings()
    st["smtp_pass"] = "***" if st.get("smtp_pass") else ""
    st["webhook_url"] = "***" if st.get("webhook_url") else ""
    return st


@router.put("/settings")
def put_settings(body: AlertSettingsIn, user=Depends(auth.require_role("admin"))):
    data = body.model_dump()
    if data.get("smtp_pass") == "***":
        data["smtp_pass"] = ""
    # Maskierte Webhook-URL (enthält i. d. R. Credentials) nicht überschreiben
    if data.get("webhook_url") == "***":
        data["webhook_url"] = alerting.get_settings().get("webhook_url", "")
    try:
        alerting.save_settings(data)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit(user["username"], "alerts.settings", "")
    return {"ok": True}


@router.post("/test")
def test_alert(user=Depends(auth.require_role("admin"))):
    errors = alerting.send("Test-Alarm von HAProxy-GUI ✅")
    return {"ok": not errors, "errors": errors}
