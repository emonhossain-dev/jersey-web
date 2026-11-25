from datetime import timedelta

from conftest import (api_login, enable_payments, flash_of, login, make_license, new_browser, pay, register)

from app import mailer
from app.config import settings
from app.db import SessionLocal
from app.models import AuditLog, License, Package, PaymentRequest, User
from app.security import make_jwt


# ------------------------------------------------------------------ auth (website)
def test_register_login_logout(anon):
    r = register(anon)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    assert "Hello, Rakibul" in anon.get("/dashboard").text
    # duplicate email, mismatch, weak password
    other = new_browser()
    assert register(other).status_code == 409
    assert other.form("/register", {"name": "A B", "email": "x@y.com", "password": "abcdefgh", "confirm": "different1"}).status_code == 400
    assert other.form("/register", {"name": "A B", "email": "x@y.com", "password": "short", "confirm": "short"}).status_code == 400
    # logout
    assert anon.form("/logout").status_code == 303
    assert anon.get("/dashboard", follow_redirects=False).headers["location"].startswith("/login")
    # login: wrong then right
    assert login(anon, "rakib@example.com", "nope").status_code == 401
    r = login(anon, "RAKIB@example.com", "secret-pass-1")
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"


def test_csrf_is_required(anon):
    anon.get("/login")
    assert anon.post("/login", data={"email": "a@b.c", "password": "x"}).status_code == 403
    assert anon.post("/login", data={"email": "a@b.c", "password": "x", "csrf": "forged"}).status_code == 403


def test_login_rate_limit(anon):
    for _ in range(5):
        assert login(anon, "nobody@example.com", "bad").status_code == 401
    assert login(anon, "nobody@example.com", "bad").status_code == 429


def test_open_redirect_is_blocked(anon):
    register(anon)
    anon.form("/logout")
    r = anon.form("/login", {"email": "rakib@example.com", "password": "secret-pass-1", "next": "//evil.com"})
    assert r.headers["location"] == "/dashboard"


def test_password_reset(anon):
    register(anon)
    _, hdr = api_login()
    guest = new_browser()
    assert guest.form("/forgot", {"email": "rakib@example.com"}).status_code == 303
    assert guest.form("/forgot", {"email": "ghost@example.com"}).status_code == 303  # same answer for unknown address
    assert len(mailer.OUTBOX) == 1
    link = [w for w in mailer.OUTBOX[0]["body"].split() if "/reset/" in w][0]
    path = link.replace("http://testserver", "")
    assert guest.get(path).status_code == 200
    assert guest.form(path, {"password": "brand-new-pass", "confirm": "brand-new-pass"}).status_code == 303
    assert guest.get(path).status_code == 400  # one use only
    assert new_browser().post("/api/auth/login", json={"email": "rakib@example.com", "password": "secret-pass-1"}).status_code == 401
    assert new_browser().post("/api/auth/login", json={"email": "rakib@example.com", "password": "brand-new-pass"}).status_code == 200
    assert new_browser().get("/api/me", headers=hdr).status_code == 401  # old desktop token died


def test_email_verification_flag(anon, monkeypatch):
    monkeypatch.setattr(settings, "require_email_verification", True)
    r = register(anon)
    assert r.headers["location"] == "/login"
    assert anon.get("/dashboard", follow_redirects=False).status_code == 303  # not logged in
    assert login(anon, "rakib@example.com", "secret-pass-1").status_code == 403
    assert new_browser().post("/api/auth/login", json={"email": "rakib@example.com", "password": "secret-pass-1"}).status_code == 403
    link = [w for w in mailer.OUTBOX[-1]["body"].split() if "/verify/" in w][0].replace("http://testserver", "")
    assert anon.get(link, follow_redirects=False).status_code == 303
    assert login(anon, "rakib@example.com", "secret-pass-1").status_code == 303


# ------------------------------------------------------------------ desktop API: login / tokens
def test_desktop_login_refresh_me(user):
    tok, hdr = api_login()
    c = new_browser()
    assert c.get("/api/me", headers=hdr).json()["user"]["email"] == "rakib@example.com"
    assert tok["user"]["name"] == "Rakibul Islam"
    bad = c.post("/api/auth/login", json={"email": "rakib@example.com", "password": "wrong"})
    assert bad.status_code == 401 and bad.json() == {"error": "Wrong email or password."}
    assert c.get("/api/me").status_code == 401 and "error" in c.get("/api/me").json()
    r = c.post("/api/auth/refresh", json={"refresh_token": tok["refresh_token"]})
    assert r.status_code == 200 and r.json()["access_token"]
    assert c.post("/api/auth/refresh", json={"refresh_token": tok["access_token"]}).status_code == 401  # wrong token type
    assert c.post("/api/auth/refresh", json={"refresh_token": "junk"}).status_code == 401
    assert c.post("/api/auth/login", json={"email": "x"}).json() == {"error": "Invalid request. Check the values and try again."}
    expired = make_jwt("access", 1, 0, timedelta(seconds=-5))
    assert c.get("/api/me", headers={"authorization": "Bearer " + expired}).status_code == 401


# ------------------------------------------------------------------ buying
def test_buy_approve_and_use_license(user, admin):
    # nothing on sale until the admin sets a number
    assert "not set up" in user.get("/dashboard/buy/1").text
    enable_payments(admin)
    page = user.get("/dashboard/buy/1")
    assert "01811111111" in page.text and "01911111111" in page.text and "100" in page.text

    # validation
    assert pay(user, sender="123").status_code == 400
    assert pay(user, trx="no").status_code == 400
    assert pay(user, method="paypal").status_code == 400
    assert pay(user, package_id=999).status_code == 404
    r = pay(user)
    assert r.status_code == 303 and r.headers["location"] == "/dashboard/payments"
    assert "waiting" in user.get("/dashboard").text or "pending" in user.get("/dashboard/payments").text.lower()

    # same TrxID cannot be used twice, not even by another customer
    assert pay(user).status_code == 409
    other = new_browser(); register(other, email="other@example.com")
    assert pay(other).status_code == 409
    assert pay(other, method="nagad").status_code == 303  # same id on another method is a different payment

    # admin approves (twice) -> exactly one key
    with SessionLocal() as db:
        rid = db.query(PaymentRequest).filter_by(method_code="bkash").one().id
    assert admin.form(f"/admin/payments/{rid}/approve", {"next": "/admin/payments"}).status_code == 303
    msg = flash_of(admin, "/admin/payments")
    assert "Approved" in msg
    assert admin.form(f"/admin/payments/{rid}/approve", {}).status_code == 303
    assert "already" in flash_of(admin, "/admin/payments")
    with SessionLocal() as db:
        keys = db.query(License).filter_by(payment_request_id=rid).all()
        assert len(keys) == 1 and keys[0].credits == 1000 and keys[0].devices == 1 and keys[0].user.email == "rakib@example.com"
        key = keys[0].key
    assert key in user.get("/dashboard/licenses").text and key in user.get("/dashboard").text
    assert any("license key" in m["subject"].lower() for m in mailer.OUTBOX)

    # the same key works in the desktop API
    _, hdr = api_login()
    c = new_browser()
    mine = c.get("/api/my-licenses", headers=hdr).json()["licenses"]
    assert mine[0]["key"] == key and mine[0]["credits"] == 1000 and mine[0]["activated_devices"] == 0
    assert c.post("/api/activate", headers=hdr, json={"key": key.lower(), "machine": "pc-1"}).json() == {"ok": True, "credits": 1000}
    assert c.post("/api/status", headers=hdr, json={"key": key, "machine": "pc-1"}).json()["credits"] == 1000
    assert c.post("/api/consume", headers=hdr, json={"key": key, "machine": "pc-1", "count": 10}).json()["credits"] == 990
    assert c.post("/api/refund", headers=hdr, json={"key": key, "machine": "pc-1", "count": 4}).json()["credits"] == 994
    assert c.post("/api/refund", headers=hdr, json={"key": key, "machine": "pc-1", "count": 500}).json()["credits"] == 1000  # capped at what was used


def test_reject_shows_reason_and_cancel(user, admin):
    enable_payments(admin)
    pay(user)
    pay(user, trx="TRXSECOND99")
    with SessionLocal() as db:
        first, second = [p.id for p in db.query(PaymentRequest).order_by(PaymentRequest.id)]
    assert admin.form(f"/admin/payments/{first}/reject", {"reason": ""}).status_code == 303
    assert "reason" in flash_of(admin, "/admin/payments").lower()
    assert admin.form(f"/admin/payments/{first}/reject", {"reason": "TrxID not found in bKash"}).status_code == 303
    page = user.get("/dashboard/payments").text
    assert "Rejected" in page and "TrxID not found in bKash" in page
    assert admin.form(f"/admin/payments/{first}/approve", {}).status_code == 303
    assert "already rejected" in flash_of(admin, "/admin/payments")
    # user cancels the other one; then it cannot be approved
    assert user.form(f"/dashboard/payments/{second}/cancel").status_code == 303
    admin.form(f"/admin/payments/{second}/approve", {})
    assert "already cancelled" in flash_of(admin, "/admin/payments")
    with SessionLocal() as db:
        assert db.query(License).count() == 0


def test_max_five_pending(user, admin):
    enable_payments(admin)
    for i in range(5):
        assert pay(user, trx=f"TRXAAAA{i}0").status_code == 303
    assert pay(user, trx="TRXAAAA990").status_code == 400


def test_package_edit_does_not_change_old_requests(user, admin):
    enable_payments(admin)
    pay(user)
    r = admin.form("/admin/packages/1", {"name": "Starter", "credits": "2000", "price_bdt": "300", "devices": "1", "sort_order": "1", "is_active": "1"})
    assert r.status_code == 303
    with SessionLocal() as db:
        rid = db.query(PaymentRequest).one().id
    admin.form(f"/admin/payments/{rid}/approve", {})
    with SessionLocal() as db:
        lic = db.query(License).one()
        assert lic.credits == 1000 and db.query(PaymentRequest).one().amount_bdt == 100


# ------------------------------------------------------------------ desktop API: license rules
def test_license_rules(user, admin):
    key = make_license(user, admin)
    _, hdr = api_login()
    c = new_browser()
    j = lambda p, **b: c.post("/api/" + p, headers=hdr, json=b)  # noqa: E731
    assert j("activate", key="AAAA-BBBB-CCCC-DDDD", machine="pc-1").status_code == 404
    assert j("consume", key=key, machine="pc-1", count=1).status_code == 403          # not activated yet
    assert j("activate", key=key, machine="").status_code == 400
    assert j("activate", key=key, machine="pc-1").status_code == 200
    assert j("activate", key=key, machine="pc-1").status_code == 200                  # same computer again is fine
    r = j("activate", key=key, machine="pc-2")
    assert r.status_code == 403 and "Device limit reached (1)" in r.json()["error"]
    assert j("consume", key=key, machine="pc-1", count=0).json() == {"error": "Bad count."}
    assert j("consume", key=key, machine="pc-1", count="abc").status_code == 400
    r = j("consume", key=key, machine="pc-1", count=1001)
    assert r.status_code == 402 and "Not enough credits" in r.json()["error"]
    # another account
    other = new_browser(); register(other, email="other@example.com")
    _, hdr2 = api_login("other@example.com")
    assert c.post("/api/activate", headers=hdr2, json={"key": key, "machine": "x"}).json() == {"error": "This license belongs to another account."}
    assert c.get("/api/my-licenses", headers=hdr2).json()["licenses"] == []
    # admin disables, then resets devices
    with SessionLocal() as db:
        lid = db.query(License).one().id
    admin.form(f"/admin/licenses/{lid}/toggle")
    assert j("status", key=key, machine="pc-1").json() == {"error": "This license is disabled."}
    admin.form(f"/admin/licenses/{lid}/toggle")
    assert j("status", key=key, machine="pc-1").status_code == 200
    admin.form(f"/admin/licenses/{lid}/reset-devices")
    assert j("status", key=key, machine="pc-1").status_code == 403
    assert j("activate", key=key, machine="pc-2").status_code == 200
    # no token
    assert c.post("/api/consume", json={"key": key, "machine": "pc-2", "count": 1}).status_code == 401


def test_unowned_key_is_claimed_on_first_activation(user, admin):
    admin.form("/admin/licenses/new", {"user_email": "", "credits": "50", "devices": "1", "note": "cash"})
    with SessionLocal() as db:
        key = db.query(License).one().key
        assert db.query(License).one().user_id is None
    _, hdr = api_login()
    c = new_browser()
    assert c.post("/api/activate", headers=hdr, json={"key": key, "machine": "pc"}).status_code == 200
    other = new_browser(); register(other, email="other@example.com")
    _, hdr2 = api_login("other@example.com")
    assert c.post("/api/activate", headers=hdr2, json={"key": key, "machine": "pc2"}).status_code == 403


# ------------------------------------------------------------------ admin
def test_admin_area_is_protected(user, anon):
    assert user.get("/admin").status_code == 403
    assert user.get("/admin/users").status_code == 403
    assert user.form("/admin/users/1/impersonate").status_code == 403
    r = anon.get("/admin", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/login")
    assert anon.get("/docs").status_code == 404


def test_admin_user_crud(admin):
    r = admin.form("/admin/users/new", {"name": "Karim", "email": "karim@example.com", "phone": "01755555555", "password": "karim-pass-1", "role": "user", "is_active": "1", "verified": "1"})
    assert r.status_code == 303
    uid = int(r.headers["location"].rsplit("/", 1)[1])
    assert "Karim" in admin.get("/admin/users?q=karim").text
    assert admin.form("/admin/users/new", {"name": "K", "email": "karim@example.com", "password": "karim-pass-1"}).status_code == 400
    assert new_browser().post("/api/auth/login", json={"email": "karim@example.com", "password": "karim-pass-1"}).status_code == 200
    # edit + block (blocking kills the login)
    _, hdr = api_login("karim@example.com", "karim-pass-1")
    r = admin.form(f"/admin/users/{uid}/edit", {"name": "Karim Uddin", "email": "karim@example.com", "phone": "01755555555", "password": "", "role": "user"})
    assert r.status_code == 303
    assert new_browser().get("/api/me", headers=hdr).status_code == 401
    assert new_browser().post("/api/auth/login", json={"email": "karim@example.com", "password": "karim-pass-1"}).status_code == 403
    assert "blocked" in admin.get("/admin/users?status=blocked").text.lower() and "Karim Uddin" in admin.get("/admin/users?status=blocked").text
    # delete frees the email
    assert admin.form(f"/admin/users/{uid}/delete").status_code == 303
    assert admin.get(f"/admin/users/{uid}").status_code == 404
    assert admin.form("/admin/users/new", {"name": "Karim Again", "email": "karim@example.com", "password": "karim-pass-2", "is_active": "1"}).status_code == 303
    # an admin cannot delete or demote himself
    with SessionLocal() as db:
        me = db.query(User).filter_by(email="admin@example.com").one().id
    admin.form(f"/admin/users/{me}/delete")
    admin.form(f"/admin/users/{me}/edit", {"name": "Admin", "email": "admin@example.com", "role": "user"})
    assert admin.get("/admin").status_code == 200


def test_login_as_user(admin, user):
    with SessionLocal() as db:
        uid = db.query(User).filter_by(email="rakib@example.com").one().id
        aid = db.query(User).filter_by(email="admin@example.com").one().id
    assert "Login as user" in admin.get("/admin/users").text
    r = admin.form(f"/admin/users/{uid}/impersonate")
    assert r.status_code == 303 and r.headers["location"] == "/dashboard"
    page = admin.get("/dashboard").text
    assert "You are viewing the site as" in page and "rakib@example.com" in page and "Return to admin" in page
    assert admin.get("/admin", follow_redirects=False).status_code == 403          # the admin powers are off while viewing as the user
    assert "Not available while an administrator" in admin.get("/dashboard/profile").text
    assert admin.form("/dashboard/password", {"current": "x", "new": "yyyyyyyy", "confirm": "yyyyyyyy"}).status_code == 303
    assert new_browser().post("/api/auth/login", json={"email": "rakib@example.com", "password": "secret-pass-1"}).status_code == 200  # untouched
    assert admin.form("/impersonate/stop").status_code == 303
    assert admin.get("/admin/users").status_code == 200 and "viewing the site as" not in admin.get("/admin/users").text
    with SessionLocal() as db:
        actions = [(a.action, a.actor_id) for a in db.query(AuditLog).order_by(AuditLog.id)]
    assert ("impersonate.start", aid) in actions and ("impersonate.stop", aid) in actions
    # administrators cannot be impersonated; the plain user cannot start it
    assert "cannot log in as an administrator" in flash_of(admin, (admin.form(f"/admin/users/{aid}/impersonate").headers["location"]))
    assert user.form(f"/admin/users/{uid}/impersonate").status_code == 403
    assert "Return" not in user.get("/dashboard").text


def test_package_crud(admin, user):
    enable_payments(admin)
    assert admin.form("/admin/packages/new", {"name": "", "credits": "5", "price_bdt": "5", "devices": "1"}).status_code == 400
    assert admin.form("/admin/packages/new", {"name": "Mini", "credits": "0", "price_bdt": "5", "devices": "1"}).status_code == 400
    r = admin.form("/admin/packages/new", {"name": "Mini", "credits": "200", "price_bdt": "30", "devices": "1", "sort_order": "0", "is_active": "1", "description": "tiny"})
    assert r.status_code == 303
    with SessionLocal() as db:
        pid = db.query(Package).filter_by(name="Mini").one().id
    assert "Mini" in user.get("/dashboard/buy").text
    admin.form(f"/admin/packages/{pid}", {"name": "Mini", "credits": "200", "price_bdt": "30", "devices": "1", "sort_order": "0", "description": "tiny"})  # off sale
    assert "Mini" not in user.get("/dashboard/buy").text and user.get(f"/dashboard/buy/{pid}").status_code == 404
    admin.form(f"/admin/packages/{pid}/delete")
    assert f"/admin/packages/{pid}" not in admin.get("/admin/packages").text  # gone from the list (the flash message still names it once)
    with SessionLocal() as db:
        assert db.get(Package, pid).deleted_at is not None  # soft delete keeps history


def test_license_admin_actions(admin, user):
    key = make_license(user, admin)
    with SessionLocal() as db:
        lid = db.query(License).one().id
    assert admin.form(f"/admin/licenses/{lid}/topup", {"credits": "500"}).status_code == 303
    assert admin.form(f"/admin/licenses/{lid}/topup", {"credits": "-100"}).status_code == 303
    assert admin.form(f"/admin/licenses/{lid}/topup", {"credits": "-99999"}).status_code == 303
    assert "negative" in flash_of(admin, f"/admin/licenses/{lid}")
    with SessionLocal() as db:
        l = db.get(License, lid)
        assert (l.credits, l.credits_total) == (1400, 1500)
    admin.form(f"/admin/licenses/{lid}/setcredits", {"credits": "7"})
    admin.form(f"/admin/licenses/{lid}/devices", {"devices": "3"})
    with SessionLocal() as db:
        l = db.get(License, lid)
        assert (l.credits, l.devices) == (7, 3)
    page = admin.get(f"/admin/licenses/{lid}").text
    assert key in page
    assert key in admin.get("/admin/licenses?q=" + key[:9]).text
    assert "payments" in admin.get("/admin/audit?action=license").text.lower() or "license." in admin.get("/admin/audit?action=license").text


def test_settings_validation(admin):
    assert admin.form("/admin/settings", {"bkash_number": "123", "support_contact": ""}).status_code == 303
    assert "11-digit" in flash_of(admin, "/admin/settings")
    assert admin.form("/admin/settings", {"bkash_active": "1"}).status_code == 303
    assert "Enter the bKash number" in flash_of(admin, "/admin/settings")
    assert admin.form("/admin/settings", {"download_url": "ftp://x"}).status_code == 303
    assert "http" in flash_of(admin, "/admin/settings")


def test_pages_render(admin, user, anon):
    enable_payments(admin)
    make_license(user, admin)
    for url in ["/", "/login", "/register", "/forgot", "/health"]:
        assert anon.get(url).status_code == 200, url
    for url in ["/dashboard", "/dashboard/buy", "/dashboard/buy/1", "/dashboard/licenses", "/dashboard/payments", "/dashboard/profile"]:
        assert user.get(url).status_code == 200, url
    for url in ["/admin", "/admin/payments", "/admin/payments?status=all&q=TRX", "/admin/users", "/admin/users/new", "/admin/users/1", "/admin/users/1/edit",
                "/admin/packages", "/admin/packages/new", "/admin/packages/1", "/admin/licenses", "/admin/licenses/1", "/admin/settings", "/admin/audit"]:
        assert admin.get(url).status_code == 200, url
    assert anon.get("/nope").status_code == 404
    assert "Packages" in anon.get("/").text and "1,000" in anon.get("/").text


def test_cli_import_legacy(tmp_path, user):
    import json
    from app.cli import main
    f = tmp_path / "licenses.json"
    f.write_text(json.dumps({"licenses": {"AAAA-1111-2222-3333": {"credits": 40, "devices": 2, "machines": ["m-old"], "owner": "rakib@example.com", "used": 10, "note": "old", "created": "2026-01-02T03:04:05.000Z", "disabled": False}}}))
    assert main(["import-legacy", str(f)]) == 0
    assert main(["import-legacy", str(f)]) == 0  # second run skips it
    with SessionLocal() as db:
        l = db.query(License).one()
        assert (l.key, l.credits, l.credits_total, l.devices, len(l.machines), l.user.email) == ("AAAA-1111-2222-3333", 40, 50, 2, 1, "rakib@example.com")
    assert main(["create-admin", "boss@example.com", "--password", "boss-password-1"]) == 0
    assert new_browser().post("/api/auth/login", json={"email": "boss@example.com", "password": "boss-password-1"}).status_code == 200


# ------------------------------------------------------------------ real-browser behaviour: the token comes from the page, not from the cookie jar
import re  # noqa: E402


def _hidden_tokens(html: str) -> list[tuple[str, str | None]]:
    """For every POST form on the page: (action, value of its hidden csrf field)."""
    out = []
    for block in html.split("<form")[1:]:
        head = block.split(">", 1)[0]
        if 'method="post"' not in head:
            continue
        action = re.search(r'action="([^"]*)"', head)
        m = re.search(r'name="csrf" value="([^"]*)"', block.split("</form>")[0])
        out.append((action.group(1) if action else "", m.group(1) if m else None))
    return out


def test_register_works_with_the_token_printed_in_the_page(anon):
    html = anon.get("/register").text
    token = re.search(r'name="csrf" value="([^"]+)"', html).group(1)
    assert token == anon.cookies.get("ja_csrf") and "Macro" not in token
    r = anon.post("/register", data={"csrf": token, "name": "Browser User", "email": "b@example.com", "phone": "",
                                     "password": "browser-pass-1", "confirm": "browser-pass-1"}, follow_redirects=False)
    assert r.status_code == 303


def test_every_form_on_every_page_has_the_right_token(admin, user, anon):
    enable_payments(admin)
    make_license(user, admin)
    pages = {
        anon: ["/login", "/register", "/forgot"],
        user: ["/dashboard", "/dashboard/buy/1", "/dashboard/payments", "/dashboard/profile"],
        admin: ["/admin", "/admin/payments?status=all", "/admin/users", "/admin/users/new", "/admin/users/1", "/admin/users/1/edit",
                "/admin/packages", "/admin/packages/new", "/admin/packages/1", "/admin/licenses", "/admin/licenses/1", "/admin/settings"],
    }
    seen = 0
    for browser, urls in pages.items():
        cookie = browser.cookies.get("ja_csrf") or (browser.get("/login") and browser.cookies.get("ja_csrf"))
        for url in urls:
            for action, tok in _hidden_tokens(browser.get(url).text):
                assert tok == cookie, f"{url} -> form {action!r} has token {tok!r}"
                seen += 1
    assert seen > 30
