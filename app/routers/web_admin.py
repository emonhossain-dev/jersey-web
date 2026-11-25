"""Admin panel: packages, users (+ "login as user"), payment requests, licenses, settings, audit log."""
from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import HTMLResponse
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from .. import services as svc
from ..db import get_db
from ..deps import client_ip, csrf_protect, go, require_admin, safe_next, set_session
from ..models import (AuditLog, License, LicenseDevice, Package, PaymentMethod, PaymentRequest, User, now)
from ..security import hash_password
from ..templating import render
from ..util import paginate, to_int

router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin)])
CSRF = [Depends(csrf_protect)]


def _live_users(stmt):
    return stmt.where(User.deleted_at.is_(None))


# ------------------------------------------------------------------ dashboard
@router.get("", response_class=HTMLResponse)
def dashboard(request: Request, db: Session = Depends(get_db)):
    one = lambda stmt: db.scalar(stmt) or 0  # noqa: E731
    stats = {
        "users": one(select(func.count()).select_from(User).where(User.deleted_at.is_(None), User.role == "user")),
        "pending": one(select(func.count()).select_from(PaymentRequest).where(PaymentRequest.status == "pending")),
        "revenue": one(select(func.sum(PaymentRequest.amount_bdt)).where(PaymentRequest.status == "approved")),
        "licenses": one(select(func.count()).select_from(License).where(License.disabled.is_(False))),
        "credits": one(select(func.sum(License.credits)).where(License.disabled.is_(False))),
    }
    pending = db.scalars(select(PaymentRequest).options(selectinload(PaymentRequest.user)).where(PaymentRequest.status == "pending")
                         .order_by(PaymentRequest.created_at).limit(8)).all()
    no_methods = one(select(func.count()).select_from(PaymentMethod).where(PaymentMethod.is_active.is_(True), PaymentMethod.receiver_number != "")) == 0
    return render(request, "admin/dashboard.html", db, stats=stats, pending=pending, no_methods=no_methods)


# ------------------------------------------------------------------ packages
def _pkg_fields(name, credits, price, devices, description, sort_order):
    name = name.strip()
    c, p, d = to_int(credits, -1), to_int(price, -1), to_int(devices, 0)
    if not name or len(name) > 120:
        raise svc.ServiceError("Enter a package name.")
    if c < 1:
        raise svc.ServiceError("Credits must be 1 or more.")
    if p < 0:
        raise svc.ServiceError("Price must be 0 or more (whole taka).")
    if not 1 <= d <= 100:
        raise svc.ServiceError("Devices must be between 1 and 100.")
    return dict(name=name, credits=c, price_bdt=p, devices=d, description=description.strip()[:2000], sort_order=to_int(sort_order, 0))


@router.get("/packages", response_class=HTMLResponse)
def packages(request: Request, db: Session = Depends(get_db)):
    rows = db.scalars(select(Package).where(Package.deleted_at.is_(None)).order_by(Package.sort_order, Package.id)).all()
    sold = dict(db.execute(select(PaymentRequest.package_id, func.count()).where(PaymentRequest.status == "approved").group_by(PaymentRequest.package_id)).all())
    return render(request, "admin/packages.html", db, packages=rows, sold=sold)


@router.get("/packages/new", response_class=HTMLResponse)
def package_new(request: Request, db: Session = Depends(get_db)):
    return render(request, "admin/package_form.html", db, p=None, form={"devices": 1, "is_active": True, "sort_order": 0})


@router.post("/packages/new", response_class=HTMLResponse, dependencies=CSRF)
def package_create(request: Request, name: str = Form(""), credits: str = Form(""), price_bdt: str = Form(""), devices: str = Form("1"),
                   description: str = Form(""), sort_order: str = Form("0"), is_active: str = Form(""),
                   admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    try:
        f = _pkg_fields(name, credits, price_bdt, devices, description, sort_order)
    except svc.ServiceError as e:
        return render(request, "admin/package_form.html", db, status_code=400, p=None, error=e.message,
                      form=dict(name=name, credits=credits, price_bdt=price_bdt, devices=devices, description=description, sort_order=sort_order, is_active=bool(is_active)))
    p = Package(**f, is_active=bool(is_active))
    db.add(p)
    db.flush()
    svc.audit(db, admin.id, "package.create", "package", p.id, {"name": p.name}, client_ip(request))
    db.commit()
    return go("/admin/packages", f"Package {p.name} created.")


def _pkg(db, pid):
    p = db.get(Package, pid)
    if not p or p.deleted_at:
        raise HTTPException(404, "Package not found.")
    return p


@router.get("/packages/{pid}", response_class=HTMLResponse)
def package_edit(pid: int, request: Request, db: Session = Depends(get_db)):
    p = _pkg(db, pid)
    return render(request, "admin/package_form.html", db, p=p, form=dict(name=p.name, credits=p.credits, price_bdt=p.price_bdt, devices=p.devices,
                                                                          description=p.description, sort_order=p.sort_order, is_active=p.is_active))


@router.post("/packages/{pid}", response_class=HTMLResponse, dependencies=CSRF)
def package_update(pid: int, request: Request, name: str = Form(""), credits: str = Form(""), price_bdt: str = Form(""), devices: str = Form("1"),
                   description: str = Form(""), sort_order: str = Form("0"), is_active: str = Form(""),
                   admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    p = _pkg(db, pid)
    try:
        f = _pkg_fields(name, credits, price_bdt, devices, description, sort_order)
    except svc.ServiceError as e:
        return render(request, "admin/package_form.html", db, status_code=400, p=p, error=e.message,
                      form=dict(name=name, credits=credits, price_bdt=price_bdt, devices=devices, description=description, sort_order=sort_order, is_active=bool(is_active)))
    for k, v in f.items():
        setattr(p, k, v)
    p.is_active = bool(is_active)
    svc.audit(db, admin.id, "package.update", "package", p.id, f, client_ip(request))
    db.commit()
    return go("/admin/packages", "Package saved. Old payment requests keep the price and credits they were made with.")


@router.post("/packages/{pid}/delete", dependencies=CSRF)
def package_delete(pid: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    p = _pkg(db, pid)
    p.deleted_at, p.is_active = now(), False  # soft delete: history of payments and licenses stays intact
    svc.audit(db, admin.id, "package.delete", "package", p.id, {"name": p.name}, client_ip(request))
    db.commit()
    return go("/admin/packages", f"Package {p.name} deleted.")


# ------------------------------------------------------------------ users
@router.get("/users", response_class=HTMLResponse)
def users(request: Request, q: str = "", status: str = "", page: int = 1, db: Session = Depends(get_db)):
    stmt = _live_users(select(User))
    if q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(User.name.ilike(like), User.email.ilike(like), User.phone.ilike(like)))
    if status == "active":
        stmt = stmt.where(User.is_active.is_(True))
    elif status == "blocked":
        stmt = stmt.where(User.is_active.is_(False))
    elif status == "admin":
        stmt = stmt.where(User.role == "admin")
    rows, pg = paginate(db, stmt.order_by(User.id.desc()), page)
    credits = dict(db.execute(select(License.user_id, func.sum(License.credits)).where(License.user_id.in_([u.id for u in rows] or [0])).group_by(License.user_id)).all())
    return render(request, "admin/users.html", db, users=rows, pg=pg, q=q, status=status, credits=credits)


@router.get("/users/new", response_class=HTMLResponse)
def user_new(request: Request, db: Session = Depends(get_db)):
    return render(request, "admin/user_form.html", db, u=None, form={"role": "user", "is_active": True, "verified": True})


@router.post("/users/new", response_class=HTMLResponse, dependencies=CSRF)
def user_create(request: Request, name: str = Form(""), email: str = Form(""), phone: str = Form(""), password: str = Form(""),
                role: str = Form("user"), is_active: str = Form(""), verified: str = Form(""),
                admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    form = dict(name=name, email=email, phone=phone, role=role, is_active=bool(is_active), verified=bool(verified))
    try:
        u = svc.create_user(db, name=name, email=email, phone=phone, password=password, role=role, verified=bool(verified), active=bool(is_active))
        svc.audit(db, admin.id, "user.create", "user", u.id, {"email": u.email, "role": u.role}, client_ip(request))
        db.commit()
    except svc.ServiceError as e:
        db.rollback()
        return render(request, "admin/user_form.html", db, status_code=e.status, u=None, error=e.message, form=form)
    return go(f"/admin/users/{u.id}", f"User {u.email} created.")


def _user(db, uid) -> User:
    u = db.get(User, uid)
    if not u or u.deleted_at:
        raise HTTPException(404, "User not found.")
    return u


@router.get("/users/{uid}", response_class=HTMLResponse)
def user_detail(uid: int, request: Request, db: Session = Depends(get_db)):
    u = _user(db, uid)
    lics = db.scalars(select(License).where(License.user_id == u.id).order_by(License.created_at.desc())).all()
    pays = db.scalars(select(PaymentRequest).where(PaymentRequest.user_id == u.id).order_by(PaymentRequest.created_at.desc()).limit(30)).all()
    return render(request, "admin/user_detail.html", db, u=u, licenses=lics, payments=pays)


@router.get("/users/{uid}/edit", response_class=HTMLResponse)
def user_edit(uid: int, request: Request, db: Session = Depends(get_db)):
    u = _user(db, uid)
    return render(request, "admin/user_form.html", db, u=u, form=dict(name=u.name, email=u.email, phone=u.phone, role=u.role,
                                                                       is_active=u.is_active, verified=bool(u.email_verified_at)))


@router.post("/users/{uid}/edit", response_class=HTMLResponse, dependencies=CSRF)
def user_update(uid: int, request: Request, name: str = Form(""), email: str = Form(""), phone: str = Form(""), password: str = Form(""),
                role: str = Form("user"), is_active: str = Form(""), verified: str = Form(""),
                admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _user(db, uid)
    form = dict(name=name, email=email, phone=phone, role=role, is_active=bool(is_active), verified=bool(verified))
    try:
        em, nm = svc.norm_email(email), name.strip()
        if len(nm) < 2 or len(nm) > 120:
            raise svc.ServiceError("Enter a name (2-120 characters).")
        if not svc.EMAIL_RE.match(em):
            raise svc.ServiceError("Enter a valid email address.")
        if em != u.email and db.scalar(select(User.id).where(User.email == em)):
            raise svc.ServiceError("Another account already uses this email.", 409)
        ph = ""
        if phone.strip():
            ph = svc.norm_phone(phone)
            if not ph:
                raise svc.ServiceError("Enter a valid Bangladeshi mobile number, e.g. 01712345678.")
        if role not in ("user", "admin"):
            raise svc.ServiceError("Bad role.")
        if password:
            svc.check_password(password)
    except svc.ServiceError as e:
        return render(request, "admin/user_form.html", db, status_code=e.status, u=u, error=e.message, form=form)
    kill_sessions = False
    if u.id == admin.id:  # an admin cannot lock himself out
        role, is_active = "admin", True
    if u.is_active and not is_active:
        kill_sessions = True
    u.name, u.email, u.phone, u.role, u.is_active = nm, em, ph, role, bool(is_active)
    if verified and not u.email_verified_at:
        u.email_verified_at = now()
    elif not verified:
        u.email_verified_at = None
    if password:
        u.password_hash = hash_password(password)
        kill_sessions = True
    if kill_sessions:
        u.token_version += 1
    svc.audit(db, admin.id, "user.update", "user", u.id, {"email": em, "role": role, "active": bool(is_active), "password_changed": bool(password)}, client_ip(request))
    db.commit()
    return go(f"/admin/users/{u.id}", "User saved.")


@router.post("/users/{uid}/delete", dependencies=CSRF)
def user_delete(uid: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _user(db, uid)
    if u.id == admin.id:
        return go(f"/admin/users/{u.id}", "You cannot delete your own account.", "bad")
    email = u.email
    svc.soft_delete_user(db, u)
    svc.audit(db, admin.id, "user.delete", "user", u.id, {"email": email}, client_ip(request))
    db.commit()
    return go("/admin/users", f"User {email} deleted. Their licenses and payment history are kept.")


@router.post("/users/{uid}/impersonate", dependencies=CSRF)
def user_impersonate(uid: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    u = _user(db, uid)
    if u.id == admin.id or u.is_admin:
        return go(f"/admin/users/{u.id}", "You cannot log in as an administrator.", "bad")
    if not u.is_active:
        return go(f"/admin/users/{u.id}", "This account is blocked. Unblock it first.", "bad")
    svc.audit(db, admin.id, "impersonate.start", "user", u.id, {"email": u.email}, client_ip(request))
    db.commit()
    r = go("/dashboard", f"You are now viewing the site as {u.email}.")
    set_session(r, u, imp=admin)
    return r


# ------------------------------------------------------------------ payment requests
@router.get("/payments", response_class=HTMLResponse)
def payments(request: Request, status: str = "pending", q: str = "", page: int = 1, db: Session = Depends(get_db)):
    stmt = select(PaymentRequest).options(selectinload(PaymentRequest.user)).join(User, User.id == PaymentRequest.user_id)
    if status in ("pending", "approved", "rejected", "cancelled"):
        stmt = stmt.where(PaymentRequest.status == status)
    if q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(PaymentRequest.trx_id.ilike(like), PaymentRequest.sender_number.ilike(like), User.email.ilike(like), User.name.ilike(like)))
    order = PaymentRequest.created_at.asc() if status == "pending" else PaymentRequest.created_at.desc()
    rows, pg = paginate(db, stmt.order_by(order), page)
    keys = dict(db.execute(select(License.payment_request_id, License.key).where(License.payment_request_id.in_([r.id for r in rows] or [0]))).all())
    return render(request, "admin/payments.html", db, rows=rows, pg=pg, status=status, q=q, keys=keys)


@router.post("/payments/{rid}/approve", dependencies=CSRF)
def payment_approve(rid: int, request: Request, next: str = Form(""), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    back = safe_next(next, "/admin/payments")
    try:
        pr, lic = svc.approve_payment(db, rid, admin, client_ip(request))
    except svc.ServiceError as e:
        return go(back, e.message, "bad")
    return go(back, f"Approved. License key {lic.key} ({lic.credits} credits) is now in the user's dashboard.")


@router.post("/payments/{rid}/reject", dependencies=CSRF)
def payment_reject(rid: int, request: Request, reason: str = Form(""), next: str = Form(""), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    back = safe_next(next, "/admin/payments")
    try:
        svc.reject_payment(db, rid, admin, reason, client_ip(request))
    except svc.ServiceError as e:
        return go(back, e.message, "bad")
    return go(back, "Request rejected. The user can see your reason.")


# ------------------------------------------------------------------ licenses
@router.get("/licenses", response_class=HTMLResponse)
def licenses(request: Request, q: str = "", status: str = "", page: int = 1, db: Session = Depends(get_db)):
    stmt = select(License).options(selectinload(License.user), selectinload(License.machines)).outerjoin(User, User.id == License.user_id)
    if q.strip():
        like = f"%{q.strip()}%"
        stmt = stmt.where(or_(License.key.ilike(like), User.email.ilike(like), User.name.ilike(like), License.note.ilike(like)))
    if status == "active":
        stmt = stmt.where(License.disabled.is_(False), License.credits > 0)
    elif status == "disabled":
        stmt = stmt.where(License.disabled.is_(True))
    elif status == "empty":
        stmt = stmt.where(License.credits <= 0)
    rows, pg = paginate(db, stmt.order_by(License.id.desc()), page)
    return render(request, "admin/licenses.html", db, rows=rows, pg=pg, q=q, status=status)


@router.post("/licenses/new", dependencies=CSRF)
def license_create(request: Request, user_email: str = Form(""), credits: str = Form(""), devices: str = Form("1"), note: str = Form(""),
                   admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    c, d = to_int(credits, 0), to_int(devices, 1)
    if c < 0 or c > 10_000_000 or not 1 <= d <= 100:
        return go("/admin/licenses", "Credits must be 0 or more and devices between 1 and 100.", "bad")
    owner = None
    if user_email.strip():
        owner = db.scalar(select(User).where(User.email == svc.norm_email(user_email), User.deleted_at.is_(None)))
        if not owner:
            return go("/admin/licenses", "No user has that email. Leave it empty to create a key without an owner.", "bad")
    lic = svc.create_license(db, user_id=owner.id if owner else None, credits=c, devices=d, note=note.strip() or "Created by admin")
    svc.audit(db, admin.id, "license.create", "license", lic.id, {"key": lic.key, "credits": c, "owner": owner.email if owner else ""}, client_ip(request))
    db.commit()
    return go(f"/admin/licenses/{lic.id}", f"License {lic.key} created.")


def _lic(db, lid) -> License:
    l = db.scalar(select(License).where(License.id == lid).with_for_update())
    if not l:
        raise HTTPException(404, "License not found.")
    return l


@router.get("/licenses/{lid}", response_class=HTMLResponse)
def license_detail(lid: int, request: Request, db: Session = Depends(get_db)):
    l = _lic(db, lid)
    pr = db.get(PaymentRequest, l.payment_request_id) if l.payment_request_id else None
    return render(request, "admin/license_detail.html", db, l=l, pr=pr)


@router.post("/licenses/{lid}/topup", dependencies=CSRF)
def license_topup(lid: int, request: Request, credits: str = Form(""), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    l, n = _lic(db, lid), to_int(credits, 0)
    if n == 0 or abs(n) > 10_000_000:
        return go(f"/admin/licenses/{lid}", "Enter a number of credits to add (use a minus sign to remove).", "bad")
    if l.credits + n < 0:
        return go(f"/admin/licenses/{lid}", "That would make the credits negative.", "bad")
    l.credits += n
    if n > 0:
        l.credits_total += n
    svc.audit(db, admin.id, "license.topup", "license", l.id, {"key": l.key, "delta": n}, client_ip(request))
    db.commit()
    return go(f"/admin/licenses/{lid}", f"Credits are now {l.credits}.")


@router.post("/licenses/{lid}/setcredits", dependencies=CSRF)
def license_setcredits(lid: int, request: Request, credits: str = Form(""), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    l, n = _lic(db, lid), to_int(credits, -1)
    if n < 0 or n > 10_000_000:
        return go(f"/admin/licenses/{lid}", "Enter 0 or a positive number.", "bad")
    old, l.credits = l.credits, n
    l.credits_total = max(l.credits_total, n)
    svc.audit(db, admin.id, "license.setcredits", "license", l.id, {"key": l.key, "from": old, "to": n}, client_ip(request))
    db.commit()
    return go(f"/admin/licenses/{lid}", f"Credits set to {n}.")


@router.post("/licenses/{lid}/devices", dependencies=CSRF)
def license_devices(lid: int, request: Request, devices: str = Form(""), admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    l, n = _lic(db, lid), to_int(devices, 0)
    if not 1 <= n <= 100:
        return go(f"/admin/licenses/{lid}", "Devices must be between 1 and 100.", "bad")
    l.devices = n
    svc.audit(db, admin.id, "license.devices", "license", l.id, {"key": l.key, "devices": n}, client_ip(request))
    db.commit()
    return go(f"/admin/licenses/{lid}", f"Device limit is now {n}.")


@router.post("/licenses/{lid}/reset-devices", dependencies=CSRF)
def license_reset(lid: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    l = _lic(db, lid)
    l.machines.clear()
    svc.audit(db, admin.id, "license.reset_devices", "license", l.id, {"key": l.key}, client_ip(request))
    db.commit()
    return go(f"/admin/licenses/{lid}", "All computers were released. The user can activate again.")


@router.post("/licenses/{lid}/devices/{did}/delete", dependencies=CSRF)
def license_device_delete(lid: int, did: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    l = _lic(db, lid)
    d = db.get(LicenseDevice, did)
    if d and d.license_id == l.id:
        l.machines.remove(d)
        svc.audit(db, admin.id, "license.device_remove", "license", l.id, {"key": l.key}, client_ip(request))
        db.commit()
    return go(f"/admin/licenses/{lid}", "Computer removed.")


@router.post("/licenses/{lid}/toggle", dependencies=CSRF)
def license_toggle(lid: int, request: Request, admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    l = _lic(db, lid)
    l.disabled = not l.disabled
    svc.audit(db, admin.id, "license.disable" if l.disabled else "license.enable", "license", l.id, {"key": l.key}, client_ip(request))
    db.commit()
    return go(f"/admin/licenses/{lid}", "License disabled." if l.disabled else "License enabled.")


# ------------------------------------------------------------------ settings
@router.get("/settings", response_class=HTMLResponse)
def settings_page(request: Request, db: Session = Depends(get_db)):
    methods = {m.code: m for m in db.scalars(select(PaymentMethod))}
    return render(request, "admin/settings.html", db, methods=methods)


@router.post("/settings", dependencies=CSRF)
def settings_save(request: Request, bkash_number: str = Form(""), bkash_active: str = Form(""), bkash_instructions: str = Form(""),
                  nagad_number: str = Form(""), nagad_active: str = Form(""), nagad_instructions: str = Form(""),
                  support_contact: str = Form(""), download_url: str = Form(""),
                  admin: User = Depends(require_admin), db: Session = Depends(get_db)):
    data = {"bkash": (bkash_number, bkash_active, bkash_instructions), "nagad": (nagad_number, nagad_active, nagad_instructions)}
    methods = {m.code: m for m in db.scalars(select(PaymentMethod))}
    for code, (num, active, ins) in data.items():
        num = num.strip()
        if num:
            n = svc.norm_phone(num)
            if not n:
                return go("/admin/settings", f"{methods[code].label} number must be an 11-digit mobile number like 01712345678.", "bad")
            num = n
        if active and not num:
            return go("/admin/settings", f"Enter the {methods[code].label} number before turning it on.", "bad")
        m = methods[code]
        m.receiver_number, m.is_active, m.instructions = num, bool(active), ins.strip()[:1000]
    if download_url.strip() and not download_url.strip().lower().startswith(("http://", "https://")):
        return go("/admin/settings", "The download link must start with http:// or https://", "bad")
    svc.set_setting(db, "support_contact", support_contact.strip()[:200])
    svc.set_setting(db, "download_url", download_url.strip()[:500])
    svc.audit(db, admin.id, "settings.update", "settings", "", {"bkash": data["bkash"][0], "nagad": data["nagad"][0]}, client_ip(request))
    db.commit()
    return go("/admin/settings", "Settings saved.")


# ------------------------------------------------------------------ audit log
@router.get("/audit", response_class=HTMLResponse)
def audit_page(request: Request, action: str = "", page: int = 1, db: Session = Depends(get_db)):
    stmt = select(AuditLog)
    if action.strip():
        stmt = stmt.where(AuditLog.action.like(f"{action.strip()}%"))
    rows, pg = paginate(db, stmt.order_by(AuditLog.id.desc()), page, 50)
    ids = {r.actor_id for r in rows if r.actor_id}
    who = {u.id: u.email for u in db.scalars(select(User).where(User.id.in_(ids or {0})))}
    return render(request, "admin/audit.html", db, rows=rows, pg=pg, action=action, who=who)
