"""JSON API used by the Jersey Auto desktop app. Errors are always {"error": "message"}."""
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import services as svc
from ..config import settings
from ..db import get_db
from ..deps import api_user, client_ip
from ..models import License, User
from ..security import DUMMY_HASH, make_jwt, read_jwt, verify_password
from datetime import timedelta

router = APIRouter(prefix="/api")


class LoginIn(BaseModel):
    email: str
    password: str
    machine: str = ""


class RefreshIn(BaseModel):
    refresh_token: str


class LicIn(BaseModel):
    key: str = ""
    machine: str = ""
    count: Any = None


def _pub(u: User) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email}


@router.post("/auth/login")
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)):
    email = svc.norm_email(body.email)
    if not svc.limiter.allow(f"login|{client_ip(request)}|{email}", 5, 60):
        raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
    user = db.scalar(select(User).where(User.email == email))
    good = verify_password(body.password, user.password_hash if user else DUMMY_HASH)  # same work either way
    if not user or not good:
        raise HTTPException(401, "Wrong email or password.")
    if not user.is_active or user.deleted_at:
        raise HTTPException(403, "This account is blocked. Contact support.")
    if settings.require_email_verification and not user.email_verified_at:
        raise HTTPException(403, "Verify your email first. Check your inbox for the link.")
    return {
        "ok": True,
        "access_token": make_jwt("access", user.id, user.token_version, timedelta(minutes=settings.access_ttl_min)),
        "refresh_token": make_jwt("refresh", user.id, user.token_version, timedelta(days=settings.refresh_ttl_days)),
        "user": _pub(user),
    }


@router.post("/auth/refresh")
def refresh(body: RefreshIn, db: Session = Depends(get_db)):
    p = read_jwt(body.refresh_token, "refresh")
    user = db.get(User, int(p["sub"])) if p else None
    if not user or not user.is_active or user.deleted_at or user.token_version != p.get("tv"):
        raise HTTPException(401, "Session expired. Please log in again.")
    return {"ok": True, "access_token": make_jwt("access", user.id, user.token_version, timedelta(minutes=settings.access_ttl_min))}


@router.get("/me")
def me(user: User = Depends(api_user)):
    return {"ok": True, "user": _pub(user)}


@router.get("/my-licenses")
def my_licenses(user: User = Depends(api_user), db: Session = Depends(get_db)):
    rows = db.scalars(select(License).where(License.user_id == user.id).order_by(License.created_at.desc())).all()
    return {"ok": True, "licenses": [svc.license_dict(l) for l in rows]}


@router.post("/activate")
def activate(b: LicIn, user: User = Depends(api_user), db: Session = Depends(get_db)):
    if not svc.limiter.allow(f"activate|{user.id}", 20, 60):
        raise HTTPException(429, "Too many attempts. Wait a minute and try again.")
    lic = svc.desktop_activate(db, user, b.key, b.machine)
    return {"ok": True, "credits": lic.credits}


@router.post("/status")
def status(b: LicIn, user: User = Depends(api_user), db: Session = Depends(get_db)):
    lic = svc.desktop_status(db, user, b.key, b.machine)
    return {"ok": True, "credits": lic.credits, "note": lic.note}


@router.post("/consume")
def consume(b: LicIn, user: User = Depends(api_user), db: Session = Depends(get_db)):
    lic = svc.desktop_consume(db, user, b.key, b.machine, b.count)
    return {"ok": True, "credits": lic.credits}


@router.post("/refund")
def refund(b: LicIn, user: User = Depends(api_user), db: Session = Depends(get_db)):
    lic = svc.desktop_refund(db, user, b.key, b.machine, b.count)
    return {"ok": True, "credits": lic.credits}
