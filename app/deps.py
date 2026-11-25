"""Request helpers: session user, admin guard, CSRF, client IP, API bearer user."""
import re
from datetime import timedelta
from urllib.parse import quote

from fastapi import Depends, Form, HTTPException, Request
from sqlalchemy.orm import Session

from .config import settings
from .db import get_db
from .models import User
from .security import make_jwt, read_jwt, same

SESSION_COOKIE = "ja_session"
CSRF_COOKIE = "ja_csrf"
FLASH_COOKIE = "ja_flash"


class Redirect(Exception):
    def __init__(self, url: str):
        self.url = url


def client_ip(request: Request) -> str:
    if settings.trust_proxy:
        xff = request.headers.get("x-forwarded-for", "")
        if xff:
            return xff.split(",")[0].strip()[:64]
    return (request.client.host if request.client else "")[:64]


def _live(db: Session, uid: str, tv) -> User | None:
    try:
        u = db.get(User, int(uid))
    except (TypeError, ValueError):
        return None
    if not u or not u.is_active or u.deleted_at or u.token_version != tv:
        return None
    return u


def load_session(request: Request, db: Session) -> tuple[User | None, User | None]:
    p = read_jwt(request.cookies.get(SESSION_COOKIE), "session")
    if not p:
        return None, None
    user = _live(db, p["sub"], p.get("tv"))
    if not user:
        return None, None
    imp = None
    if p.get("imp"):  # admin viewing the site as this user
        imp = db.get(User, int(p["imp"]))
        if not imp or not imp.is_admin or not imp.is_active or imp.deleted_at:
            return None, None
    return user, imp


def set_session(response, user: User, remember: bool = False, imp: User | None = None) -> None:
    ttl = timedelta(hours=2) if imp else (timedelta(days=settings.remember_days) if remember else timedelta(hours=settings.session_hours))
    extra = {"imp": imp.id} if imp else {}
    response.set_cookie(SESSION_COOKIE, make_jwt("session", user.id, user.token_version, ttl, **extra), httponly=True,
                        samesite="lax", secure=settings.cookie_secure, path="/",
                        max_age=int(ttl.total_seconds()) if (remember or imp) else None)


def set_flash(response, message: str, kind: str = "ok") -> None:
    response.set_cookie(FLASH_COOKIE, make_jwt("flash", 0, 0, timedelta(minutes=5), m=message[:300], k=kind),
                        httponly=True, samesite="lax", secure=settings.cookie_secure, path="/")


def safe_next(url: str | None, default: str) -> str:
    u = (url or "").strip()
    return u if u.startswith("/") and not u.startswith("//") and "\\" not in u else default


def optional_user(request: Request, db: Session = Depends(get_db)) -> User | None:
    user, imp = load_session(request, db)
    request.state.user, request.state.imp = user, imp
    return user


def require_user(request: Request, user: User | None = Depends(optional_user)) -> User:
    if not user:
        raise Redirect(f"/login?next={quote(request.url.path)}")
    return user


def require_admin(user: User = Depends(require_user)) -> User:
    if not user.is_admin:
        raise HTTPException(403, "This page is for administrators only.")
    return user


async def csrf_protect(request: Request, csrf: str = Form("")) -> None:
    cookie = request.cookies.get(CSRF_COOKIE) or ""
    if not cookie or not csrf or not same(cookie, csrf):
        raise HTTPException(403, "Security check failed. Reload the page and try again.")


def api_user(request: Request, db: Session = Depends(get_db)) -> User:
    m = re.match(r"Bearer\s+(.+)", request.headers.get("authorization", ""), re.I)
    p = read_jwt(m.group(1).strip() if m else None, "access")
    user = _live(db, p["sub"], p.get("tv")) if p else None
    if not user:
        raise HTTPException(401, "Please log in.")
    return user


def go(url: str, message: str | None = None, kind: str = "ok"):
    """303 redirect, optionally with a one-time message shown on the next page."""
    from fastapi.responses import RedirectResponse
    r = RedirectResponse(url, status_code=303)
    if message:
        set_flash(r, message, kind)
    return r
