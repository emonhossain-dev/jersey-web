import logging
import secrets
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import models  # noqa: F401  (registers the tables)
from .config import settings
from .db import Base, SessionLocal, engine
from .deps import CSRF_COOKIE, FLASH_COOKIE, Redirect
from .routers import api_desktop, web_admin, web_public, web_user
from .security import read_jwt
from .seed import seed
from .services import ServiceError
from .templating import render

logging.basicConfig(level=logging.INFO)


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed(db)
    yield


# no public /docs: the API is only for the desktop app
app = FastAPI(title=settings.app_name, lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")


@app.middleware("http")
async def base_middleware(request: Request, call_next):
    tok = request.cookies.get(CSRF_COOKIE) or ""
    fresh = len(tok) < 20
    if fresh:
        tok = secrets.token_urlsafe(24)
    request.state.csrf = tok
    request.state.user = request.state.imp = None
    fl = read_jwt(request.cookies.get(FLASH_COOKIE), "flash")
    request.state.flash = {"m": fl["m"], "k": fl["k"]} if fl else None
    response = await call_next(request)
    if fresh:
        response.set_cookie(CSRF_COOKIE, tok, httponly=True, samesite="lax", secure=settings.cookie_secure, path="/")
    if fl and not 300 <= response.status_code < 400:
        response.delete_cookie(FLASH_COOKIE, path="/")  # a message is shown once
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "same-origin")
    if settings.cookie_secure:
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
    if not request.url.path.startswith("/static"):
        response.headers.setdefault("Cache-Control", "no-store")
    return response


def _is_api(request: Request) -> bool:
    return request.url.path.startswith("/api/")


def _error(request: Request, status: int, message: str):
    if _is_api(request):
        return JSONResponse({"error": message}, status_code=status)
    return render(request, "error.html", None, status_code=status, code=status, message=message)


@app.exception_handler(Redirect)
async def _redirect(request: Request, exc: Redirect):
    from fastapi.responses import RedirectResponse
    return RedirectResponse(exc.url, status_code=303)


@app.exception_handler(StarletteHTTPException)
async def _http(request: Request, exc: StarletteHTTPException):
    msg = exc.detail if isinstance(exc.detail, str) else "Error"
    if exc.status_code == 404 and msg == "Not Found":
        msg = "This page does not exist."
    if exc.status_code == 405:
        msg = "This action is not allowed here."
    r = _error(request, exc.status_code, msg)
    for k, v in (getattr(exc, "headers", None) or {}).items():
        r.headers[k] = v
    return r


@app.exception_handler(RequestValidationError)
async def _validation(request: Request, exc: RequestValidationError):
    return _error(request, 400, "Invalid request. Check the values and try again.")


@app.exception_handler(ServiceError)
async def _service(request: Request, exc: ServiceError):
    return _error(request, exc.status, exc.message)


@app.exception_handler(Exception)
async def _boom(request: Request, exc: Exception):
    logging.getLogger("jersey").exception("Unhandled error on %s", request.url.path)
    return _error(request, 500, "Something went wrong on our side. Try again in a moment.")


app.include_router(api_desktop.router)
app.include_router(web_public.router)
app.include_router(web_user.router)
app.include_router(web_admin.router)
