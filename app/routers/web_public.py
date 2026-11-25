"""Public pages: landing, register, login, logout, forgot/reset password, e-mail verification."""
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from .. import services as svc
from ..config import settings
from ..db import get_db
from ..deps import (SESSION_COOKIE, client_ip, csrf_protect, go, optional_user, safe_next, set_session)
from ..models import Package, User, now
from ..security import DUMMY_HASH, hash_password, verify_password
from ..templating import render

router = APIRouter()


def _home(user: User) -> str:
    return "/admin" if user.is_admin else "/dashboard"


@router.get("/health")
def health(db: Session = Depends(get_db)):
    db.execute(text("select 1"))
    return {"ok": True}


@router.get("/", response_class=HTMLResponse)
def landing(request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    packages = db.scalars(select(Package).where(Package.deleted_at.is_(None), Package.is_active.is_(True))
                          .order_by(Package.sort_order, Package.id)).all()
    return render(request, "landing.html", db, packages=packages)


# ------------------------------------------------------------------ register
@router.get("/register", response_class=HTMLResponse)
def register_form(request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    if user:
        return go(_home(user))
    return render(request, "auth/register.html", db, form={})


@router.post("/register", response_class=HTMLResponse, dependencies=[Depends(csrf_protect)])
def register(request: Request, name: str = Form(""), email: str = Form(""), phone: str = Form(""),
             password: str = Form(""), confirm: str = Form(""), db: Session = Depends(get_db)):
    form = {"name": name, "email": email, "phone": phone}

    def fail(msg: str, code: int = 400):
        return render(request, "auth/register.html", db, status_code=code, form=form, error=msg)

    if not svc.limiter.allow(f"register|{client_ip(request)}", 10, 3600):
        return fail("Too many sign-ups from this network. Try again later.", 429)
    if password != confirm:
        return fail("The two passwords do not match.")
    try:
        user = svc.create_user(db, name=name, email=email, phone=phone, password=password,
                               verified=not settings.require_email_verification)
        svc.audit(db, user.id, "user.register", "user", user.id, ip=client_ip(request))
        db.commit()
    except svc.ServiceError as e:
        db.rollback()
        return fail(e.message, e.status)
    if settings.require_email_verification:
        svc.send_verify_mail(db, user)
        return go("/login", "Account created. Open the link we e-mailed you to verify your address, then log in.")
    r = go("/dashboard", "Account created. In the Jersey Auto app, log in with this same email and password.")
    set_session(r, user)
    return r


# ------------------------------------------------------------------ login / logout
@router.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "", db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    if user:
        return go(safe_next(next, _home(user)))
    return render(request, "auth/login.html", db, form={}, next=next)


@router.post("/login", response_class=HTMLResponse, dependencies=[Depends(csrf_protect)])
def login(request: Request, email: str = Form(""), password: str = Form(""), remember: str = Form(""),
          next: str = Form(""), db: Session = Depends(get_db)):
    em = svc.norm_email(email)

    def fail(msg: str, code: int = 401, need_verify: bool = False):
        return render(request, "auth/login.html", db, status_code=code, form={"email": email}, error=msg, next=next, need_verify=need_verify)

    if not svc.limiter.allow(f"login|{client_ip(request)}|{em}", 5, 60):
        return fail("Too many attempts. Wait a minute and try again.", 429)
    user = db.scalar(select(User).where(User.email == em))
    good = verify_password(password, user.password_hash if user else DUMMY_HASH)
    if not user or not good:
        return fail("Wrong email or password.")
    if not user.is_active or user.deleted_at:
        return fail("This account is blocked. Contact support.", 403)
    if settings.require_email_verification and not user.email_verified_at:
        return fail("Verify your email first. Open the link we sent you.", 403, True)
    r = go(safe_next(next, _home(user)))
    set_session(r, user, remember=bool(remember))
    return r


@router.post("/logout", dependencies=[Depends(csrf_protect)])
def logout():
    r = go("/login", "You are logged out.")
    r.delete_cookie(SESSION_COOKIE, path="/")
    return r


# ------------------------------------------------------------------ e-mail verification
@router.get("/verify/{token}", response_class=HTMLResponse)
def verify(token: str, request: Request, db: Session = Depends(get_db)):
    t = svc.find_email_token(db, token, "verify")
    if not t:
        return render(request, "error.html", db, status_code=400, code=400, message="This verification link is invalid or has expired. Log in to get a new one.")
    u = db.get(User, t.user_id)
    if u and not u.email_verified_at:
        u.email_verified_at = now()
    t.used_at = now()
    db.commit()
    return go("/login", "Email verified. You can log in now.")


@router.post("/verify/resend", dependencies=[Depends(csrf_protect)])
def verify_resend(request: Request, email: str = Form(""), db: Session = Depends(get_db)):
    em = svc.norm_email(email)
    if svc.limiter.allow(f"resend|{client_ip(request)}", 5, 3600):
        u = db.scalar(select(User).where(User.email == em))
        if u and u.is_active and not u.deleted_at and not u.email_verified_at:
            svc.send_verify_mail(db, u)
    return go("/login", "If that address needs verification, a new link is on its way.")


# ------------------------------------------------------------------ forgot / reset password
@router.get("/forgot", response_class=HTMLResponse)
def forgot_form(request: Request, db: Session = Depends(get_db), user: User | None = Depends(optional_user)):
    return render(request, "auth/forgot.html", db)


@router.post("/forgot", dependencies=[Depends(csrf_protect)])
def forgot(request: Request, email: str = Form(""), db: Session = Depends(get_db)):
    em = svc.norm_email(email)
    if svc.limiter.allow(f"forgot|{client_ip(request)}", 5, 3600):
        u = db.scalar(select(User).where(User.email == em))
        if u and u.is_active and not u.deleted_at:
            svc.send_reset_mail(db, u)
    # same answer whether or not the address exists
    return go("/login", "If an account uses that address, we sent a link to reset the password.")


@router.get("/reset/{token}", response_class=HTMLResponse)
def reset_form(token: str, request: Request, db: Session = Depends(get_db)):
    if not svc.find_email_token(db, token, "reset"):
        return render(request, "error.html", db, status_code=400, code=400, message="This reset link is invalid or has expired. Ask for a new one.")
    return render(request, "auth/reset.html", db, token=token)


@router.post("/reset/{token}", response_class=HTMLResponse, dependencies=[Depends(csrf_protect)])
def reset(token: str, request: Request, password: str = Form(""), confirm: str = Form(""), db: Session = Depends(get_db)):
    t = svc.find_email_token(db, token, "reset")
    if not t:
        return render(request, "error.html", db, status_code=400, code=400, message="This reset link is invalid or has expired. Ask for a new one.")
    try:
        if password != confirm:
            raise svc.ServiceError("The two passwords do not match.")
        svc.check_password(password)
    except svc.ServiceError as e:
        return render(request, "auth/reset.html", db, status_code=400, token=token, error=e.message)
    u = db.get(User, t.user_id)
    u.password_hash = hash_password(password)
    u.token_version += 1  # every old login and desktop token stops working
    t.used_at = now()
    svc.audit(db, u.id, "user.password_reset", "user", u.id, ip=client_ip(request))
    db.commit()
    return go("/login", "Password changed. Log in with the new password (also in the desktop app).")


# ------------------------------------------------------------------ admin "view as user" -> back to admin
@router.post("/impersonate/stop", dependencies=[Depends(csrf_protect)])
def impersonate_stop(request: Request, user: User | None = Depends(optional_user), db: Session = Depends(get_db)):
    imp = request.state.imp
    if not imp:
        return go("/dashboard")
    svc.audit(db, imp.id, "impersonate.stop", "user", user.id if user else "", ip=client_ip(request))
    db.commit()
    r = go("/admin/users", "Back in the admin panel.")
    set_session(r, imp)
    return r
