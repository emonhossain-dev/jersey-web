"""Logged-in user area: dashboard, buy credits (bKash / Nagad), licenses, payments, profile."""
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import services as svc
from ..db import get_db
from ..deps import client_ip, csrf_protect, go, require_user, set_session
from ..models import License, Package, PaymentMethod, PaymentRequest, User
from ..security import hash_password, verify_password
from ..templating import render

router = APIRouter(prefix="/dashboard")


def _my_licenses(db, user):
    return db.scalars(select(License).where(License.user_id == user.id).order_by(License.created_at.desc())).all()


def _my_payments(db, user, limit=None):
    stmt = select(PaymentRequest).where(PaymentRequest.user_id == user.id).order_by(PaymentRequest.created_at.desc())
    return db.scalars(stmt.limit(limit) if limit else stmt).all()


@router.get("", response_class=HTMLResponse)
def dashboard(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    lics = _my_licenses(db, user)
    pending = db.scalar(select(func.count()).select_from(PaymentRequest).where(PaymentRequest.user_id == user.id, PaymentRequest.status == "pending"))
    stats = {"purchased": sum(l.credits_total for l in lics), "remaining": sum(l.credits for l in lics if not l.disabled),
             "active": sum(1 for l in lics if not l.disabled), "pending": pending}
    return render(request, "user/dashboard.html", db, licenses=lics, payments=_my_payments(db, user, 5), stats=stats)


@router.get("/licenses", response_class=HTMLResponse)
def licenses(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "user/licenses.html", db, licenses=_my_licenses(db, user))


@router.get("/payments", response_class=HTMLResponse)
def payments(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "user/payments.html", db, payments=_my_payments(db, user))


@router.post("/payments/{req_id}/cancel", dependencies=[Depends(csrf_protect)])
def payment_cancel(req_id: int, user: User = Depends(require_user), db: Session = Depends(get_db)):
    try:
        svc.cancel_payment(db, user, req_id)
    except svc.ServiceError as e:
        return go("/dashboard/payments", e.message, "bad")
    return go("/dashboard/payments", "Request cancelled.")


# ------------------------------------------------------------------ buy
def _packages(db):
    return db.scalars(select(Package).where(Package.deleted_at.is_(None), Package.is_active.is_(True)).order_by(Package.sort_order, Package.id)).all()


def _package(db, pid: int) -> Package:
    p = db.get(Package, pid)
    if not p or p.deleted_at or not p.is_active:
        raise HTTPException(404, "This package is not available.")
    return p


def _methods(db):
    return db.scalars(select(PaymentMethod).where(PaymentMethod.is_active.is_(True), PaymentMethod.receiver_number != "").order_by(PaymentMethod.id)).all()


@router.get("/buy", response_class=HTMLResponse)
def buy(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "user/buy.html", db, packages=_packages(db))


@router.get("/buy/{package_id}", response_class=HTMLResponse)
def pay_form(package_id: int, request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "user/pay.html", db, package=_package(db, package_id), methods=_methods(db), form={})


@router.post("/buy/{package_id}", response_class=HTMLResponse, dependencies=[Depends(csrf_protect)])
def pay(package_id: int, request: Request, method: str = Form(""), sender_number: str = Form(""), trx_id: str = Form(""),
        note: str = Form(""), user: User = Depends(require_user), db: Session = Depends(get_db)):
    package = _package(db, package_id)
    if request.state.imp:
        return go("/dashboard", "Admins cannot submit payments while viewing as a user.", "bad")
    try:
        pr = svc.submit_payment(db, user, package, method, sender_number, trx_id, note)
    except svc.ServiceError as e:
        return render(request, "user/pay.html", db, status_code=e.status, package=package, methods=_methods(db), error=e.message,
                      form={"method": method, "sender_number": sender_number, "trx_id": trx_id, "note": note})
    return go("/dashboard/payments", f"Request received for {pr.package_name}. Your license key appears here after the admin confirms the payment.")


# ------------------------------------------------------------------ profile
@router.get("/profile", response_class=HTMLResponse)
def profile(request: Request, user: User = Depends(require_user), db: Session = Depends(get_db)):
    return render(request, "user/profile.html", db)


@router.post("/profile", dependencies=[Depends(csrf_protect)])
def profile_save(name: str = Form(""), phone: str = Form(""), user: User = Depends(require_user), db: Session = Depends(get_db)):
    name = name.strip()
    if len(name) < 2 or len(name) > 120:
        return go("/dashboard/profile", "Enter your name (2-120 characters).", "bad")
    p = ""
    if phone.strip():
        p = svc.norm_phone(phone)
        if not p:
            return go("/dashboard/profile", "Enter a valid Bangladeshi mobile number, e.g. 01712345678.", "bad")
    user.name, user.phone = name, p
    db.commit()
    return go("/dashboard/profile", "Profile saved.")


@router.post("/password", dependencies=[Depends(csrf_protect)])
def password(request: Request, current: str = Form(""), new: str = Form(""), confirm: str = Form(""),
             user: User = Depends(require_user), db: Session = Depends(get_db)):
    if request.state.imp:
        return go("/dashboard/profile", "Not allowed while viewing as a user.", "bad")
    if not svc.limiter.allow(f"pw|{user.id}", 5, 300):
        return go("/dashboard/profile", "Too many attempts. Wait a few minutes.", "bad")
    try:
        if not verify_password(current, user.password_hash):
            raise svc.ServiceError("Your current password is wrong.")
        if new != confirm:
            raise svc.ServiceError("The two new passwords do not match.")
        svc.check_password(new)
    except svc.ServiceError as e:
        return go("/dashboard/profile", e.message, "bad")
    user.password_hash = hash_password(new)
    user.token_version += 1  # logs out every other browser and the desktop app
    svc.audit(db, user.id, "user.password_change", "user", user.id, ip=client_ip(request))
    db.commit()
    r = go("/dashboard/profile", "Password changed. Log in again in the desktop app.")
    set_session(r, user)  # keep this browser logged in
    return r
