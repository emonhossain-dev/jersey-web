import os
import re
import tempfile

_tmp = tempfile.mkdtemp(prefix="jweb-")
os.environ.setdefault("DATABASE_URL", f"sqlite:///{_tmp}/test.db")
os.environ["SECRET_KEY"] = "test-secret-key-for-pytest-only-0123456789"
os.environ["BASE_URL"] = "http://testserver"
os.environ["ADMIN_EMAIL"] = "admin@example.com"
os.environ["ADMIN_PASSWORD"] = "admin-pass-123"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

from app import mailer, services  # noqa: E402
from app.db import Base, SessionLocal, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.seed import seed  # noqa: E402


@pytest.fixture(autouse=True)
def fresh_db():
    Base.metadata.drop_all(engine)
    Base.metadata.create_all(engine)
    with SessionLocal() as db:
        seed(db)
    services.limiter.hits.clear()
    mailer.OUTBOX.clear()
    yield


class Browser(TestClient):
    """A browser with its own cookie jar that adds the CSRF token to form posts."""

    def token(self) -> str:
        if not self.cookies.get("ja_csrf"):
            self.get("/login")
        return self.cookies.get("ja_csrf")

    def form(self, url: str, data: dict | None = None, **kw):
        return self.post(url, data={"csrf": self.token(), **(data or {})}, follow_redirects=False, **kw)


def new_browser() -> Browser:
    return Browser(app, base_url="http://testserver")


@pytest.fixture
def anon():
    return new_browser()


def register(b: Browser, email="rakib@example.com", name="Rakibul Islam", password="secret-pass-1", phone="01712345678"):
    return b.form("/register", {"name": name, "email": email, "phone": phone, "password": password, "confirm": password})


def login(b: Browser, email, password):
    return b.form("/login", {"email": email, "password": password})


@pytest.fixture
def admin():
    b = new_browser()
    assert login(b, "admin@example.com", "admin-pass-123").status_code == 303
    return b


@pytest.fixture
def user():
    b = new_browser()
    assert register(b).status_code == 303
    return b


def enable_payments(admin: Browser):
    r = admin.form("/admin/settings", {"bkash_number": "01811111111", "bkash_active": "1", "nagad_number": "01911111111",
                                       "nagad_active": "1", "support_contact": "WhatsApp 01700000000", "download_url": "https://example.com/app.exe"})
    assert r.status_code == 303


def flash_of(b: Browser, url: str | None = None) -> str:
    """Follow to the page that shows the one-time message and return its text."""
    html = b.get(url).text if url else ""
    m = re.search(r'class="flash[^"]*"[^>]*>([^<]*)<', html)
    return m.group(1) if m else ""


def pay(user: Browser, package_id=1, method="bkash", sender="01722222222", trx="TRX12345AB"):
    return user.form(f"/dashboard/buy/{package_id}", {"method": method, "sender_number": sender, "trx_id": trx})


def make_license(user: Browser, admin: Browser, package_id=1, trx="TRX12345AB") -> str:
    enable_payments(admin)
    assert pay(user, package_id, trx=trx).status_code == 303
    from app.models import PaymentRequest
    with SessionLocal() as db:
        rid = db.query(PaymentRequest).filter_by(trx_id=trx).one().id
    assert admin.form(f"/admin/payments/{rid}/approve", {}).status_code == 303
    from app.models import License
    with SessionLocal() as db:
        return db.query(License).filter_by(payment_request_id=rid).one().key


def api_login(email="rakib@example.com", password="secret-pass-1"):
    c = new_browser()
    r = c.post("/api/auth/login", json={"email": email, "password": password, "machine": "m1"})
    assert r.status_code == 200, r.text
    return r.json(), {"authorization": "Bearer " + r.json()["access_token"]}
