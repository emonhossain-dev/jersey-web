from datetime import timedelta, timezone
from pathlib import Path
from urllib.parse import urlencode

from fastapi import Request
from fastapi.templating import Jinja2Templates

from .config import settings
from .services import site

BASE = Path(__file__).parent
templates = Jinja2Templates(directory=str(BASE / "templates"))
BD = timezone(timedelta(hours=6))  # Bangladesh has no daylight saving


def _money(n) -> str:
    try:
        return f"{int(n):,}"
    except (TypeError, ValueError):
        return str(n)


def _dt(d, fmt="%d %b %Y, %I:%M %p") -> str:
    if not d:
        return "-"
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(BD).strftime(fmt)


templates.env.filters["money"] = _money
templates.env.filters["dt"] = _dt
templates.env.globals["app_name"] = settings.app_name


def url_with(request: Request, **kw) -> str:
    """Current URL with some query values replaced (used by filters and pagination links)."""
    q = dict(request.query_params)
    q.update(kw)
    q = {k: v for k, v in q.items() if v not in (None, "")}
    return request.url.path + ("?" + urlencode(q) if q else "")


templates.env.globals["url_with"] = url_with


def render(request: Request, name: str, db=None, status_code: int = 200, **ctx):
    st = request.state
    ctx.update(user=getattr(st, "user", None), imp=getattr(st, "imp", None), csrf=getattr(st, "csrf", ""),
               flash=getattr(st, "flash", None), site=site(db), path=request.url.path)
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
