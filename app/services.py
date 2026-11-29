"""Business rules. Routers stay thin and call these functions."""
import re
import time
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from . import mailer
from .config import settings
from .models import (AuditLog, EmailToken, License, LicenseDevice, PaymentMethod,
                     PaymentRequest, Package, Setting, User, now)
from .security import new_license_key, new_token, sha256


class ServiceError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.message, self.status = message, status


# ------------------------------------------------------------------ rate limit (in memory, per process)
class RateLimiter:
    def __init__(self) -> None:
        self.hits: dict[str, deque] = defaultdict(deque)

    def allow(self, key: str, limit: int, window: int) -> bool:
        t = time.monotonic()
        q = self.hits[key]
        while q and t - q[0] > window:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(t)
        if len(self.hits) > 5000:  # forget idle keys
            for k in [k for k, v in self.hits.items() if not v or t - v[-1] > window]:
                self.hits.pop(k, None)
        return True


limiter = RateLimiter()

# ------------------------------------------------------------------ validation
EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
BD_PHONE_RE = re.compile(r"^(?:\+?88)?(01[3-9]\d{8})$")
TRX_RE = re.compile(r"^[A-Za-z0-9]{6,20}$")


def norm_email(e: str) -> str:
    return (e or "").strip().lower()


def norm_phone(p: str) -> str | None:
    """'+8801712345678' / '8801712345678' / '01712345678' -> '01712345678'; None if not a BD mobile number."""
    m = BD_PHONE_RE.match((p or "").strip().replace(" ", "").replace("-", ""))
    return m.group(1) if m else None


def check_password(pw: str) -> None:
    if len(pw or "") < 8:
        raise ServiceError("Password must be at least 8 characters.")
    if len(pw) > 128:
        raise ServiceError("Password is too long (max 128 characters).")


# ------------------------------------------------------------------ audit + settings
def audit(db: Session, actor_id, action: str, target_type: str = "", target_id="", meta: dict | None = None, ip: str = "") -> None:
    db.add(AuditLog(actor_id=actor_id, action=action, target_type=target_type, target_id=str(target_id), meta=meta or {}, ip=ip))


def site(db: Session | None) -> dict:
    s = {"support_contact": settings.support_contact, "download_url": settings.download_url}
    if db is not None:
        try:
            for r in db.scalars(select(Setting)):
                # a blank value saved in Admin Settings must not hide the value from .env
                if r.key in ("support_contact", "download_url") and not (r.value or "").strip():
                    continue
                s[r.key] = r.value
        except Exception:
            pass
    s["app_name"] = settings.app_name
    return s


def set_setting(db: Session, key: str, value: str) -> None:
    row = db.get(Setting, key)
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))


# ------------------------------------------------------------------ e-mail tokens (verify / reset)
def make_email_token(db: Session, user: User, kind: str, minutes: int) -> str:
    raw = new_token()
    db.add(EmailToken(user_id=user.id, kind=kind, token_hash=sha256(raw), expires_at=now() + timedelta(minutes=minutes)))
    db.flush()
    return raw


def find_email_token(db: Session, raw: str, kind: str) -> EmailToken | None:
    t = db.scalar(select(EmailToken).where(EmailToken.token_hash == sha256(raw or ""), EmailToken.kind == kind))
    if not t or t.used_at is not None:
        return None
    exp = t.expires_at if t.expires_at.tzinfo else t.expires_at.replace(tzinfo=timezone.utc)
    return t if exp > now() else None


def send_verify_mail(db: Session, user: User) -> None:
    raw = make_email_token(db, user, "verify", 60 * 48)
    db.commit()
    mailer.send_mail(user.email, f"Verify your {settings.app_name} account",
                     f"Hi {user.name},\n\nConfirm your e-mail address:\n{settings.base_url}/verify/{raw}\n\nThe link works for 48 hours.")


def send_reset_mail(db: Session, user: User) -> None:
    raw = make_email_token(db, user, "reset", 30)
    db.commit()
    mailer.send_mail(user.email, f"Reset your {settings.app_name} password",
                     f"Hi {user.name},\n\nChoose a new password:\n{settings.base_url}/reset/{raw}\n\nThe link works for 30 minutes. If you did not ask for this, ignore this e-mail.")


# ------------------------------------------------------------------ users
def create_user(db: Session, *, name: str, email: str, phone: str, password: str, role: str = "user",
                verified: bool = True, active: bool = True) -> User:
    from .security import hash_password
    email = norm_email(email)
    name = (name or "").strip()
    if len(name) < 2 or len(name) > 120:
        raise ServiceError("Enter your name (2-120 characters).")
    if not EMAIL_RE.match(email) or len(email) > 255:
        raise ServiceError("Enter a valid email address.")
    p = ""
    if (phone or "").strip():
        p = norm_phone(phone)
        if not p:
            raise ServiceError("Enter a valid Bangladeshi mobile number, e.g. 01712345678.")
    check_password(password)
    if role not in ("user", "admin"):
        raise ServiceError("Bad role.")
    if db.scalar(select(User.id).where(User.email == email)):
        raise ServiceError("An account with this email already exists.", 409)
    u = User(name=name, email=email, phone=p, password_hash=hash_password(password), role=role,
             is_active=active, email_verified_at=now() if verified else None)
    db.add(u)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ServiceError("An account with this email already exists.", 409)
    return u


def soft_delete_user(db: Session, user: User) -> None:
    user.deleted_at = now()
    user.is_active = False
    user.token_version += 1
    user.email = f"deleted-{user.id}-{user.email}"[:255]  # frees the address for a new sign-up


# ------------------------------------------------------------------ licenses
def create_license(db: Session, *, user_id: int | None, credits: int, devices: int, note: str = "",
                   package_id: int | None = None, payment_request_id: int | None = None) -> License:
    for _ in range(10):
        key = new_license_key()
        if not db.scalar(select(License.id).where(License.key == key)):
            break
    lic = License(key=key, user_id=user_id, package_id=package_id, payment_request_id=payment_request_id,
                  credits=credits, credits_total=credits, devices=max(1, devices), note=note[:255])
    db.add(lic)
    db.flush()
    return lic


def license_dict(l: License) -> dict:
    return {"key": l.key, "credits": l.credits, "used": l.used, "devices": l.devices,
            "activated_devices": len(l.machines), "disabled": bool(l.disabled), "note": l.note or "",
            "created": l.created_at.isoformat() if l.created_at else ""}


def _norm_key(k) -> str:
    return str(k or "").strip().upper()[:32]


def _locked_license(db: Session, user: User, key) -> License:
    lic = db.scalar(select(License).where(License.key == _norm_key(key)).with_for_update())
    if not lic:
        raise ServiceError("Invalid license key.", 404)
    if lic.disabled:
        raise ServiceError("This license is disabled.", 403)
    if lic.user_id is not None and lic.user_id != user.id:
        raise ServiceError("This license belongs to another account.", 403)
    return lic


def _machine(m) -> str:
    m = str(m or "").strip()
    if not m or len(m) > 64:
        raise ServiceError("Missing machine id.", 400)
    return m


def _count(c) -> int:
    try:
        n = int(c)
    except (TypeError, ValueError):
        raise ServiceError("Bad count.", 400)
    if n <= 0 or n > 100000:
        raise ServiceError("Bad count.", 400)
    return n


def _bound(lic: License, machine: str) -> bool:
    return any(d.machine == machine for d in lic.machines)


def desktop_activate(db: Session, user: User, key, machine) -> License:
    machine = _machine(machine)
    lic = _locked_license(db, user, key)
    if not _bound(lic, machine):
        if len(lic.machines) >= lic.devices:
            raise ServiceError(f"Device limit reached ({lic.devices}). Ask the seller to reset your devices.", 403)
        lic.machines.append(LicenseDevice(machine=machine))
    if lic.user_id is None:  # a key sold outside the website is claimed by the first account that activates it
        lic.user_id = user.id
    db.commit()
    return lic


def desktop_status(db: Session, user: User, key, machine) -> License:
    machine = _machine(machine)
    lic = _locked_license(db, user, key)
    if not _bound(lic, machine):
        raise ServiceError("This computer is not activated.", 403)
    return lic


def desktop_consume(db: Session, user: User, key, machine, count) -> License:
    machine, n = _machine(machine), _count(count)
    lic = _locked_license(db, user, key)
    if not _bound(lic, machine):
        raise ServiceError("This computer is not activated.", 403)
    if lic.credits < n:
        raise ServiceError(f"Not enough credits. Need {n}, have {lic.credits}.", 402)
    lic.credits -= n
    lic.used += n
    db.commit()
    return lic


def desktop_refund(db: Session, user: User, key, machine, count) -> License:
    machine, n = _machine(machine), _count(count)
    lic = _locked_license(db, user, key)
    if not _bound(lic, machine):
        raise ServiceError("This computer is not activated.", 403)
    n = min(n, lic.used)  # can never refund more than was consumed
    lic.credits += n
    lic.used -= n
    db.commit()
    return lic


# ------------------------------------------------------------------ payments
def submit_payment(db: Session, user: User, package: Package, method_code: str, sender: str, trx: str, note: str) -> PaymentRequest:
    method = db.scalar(select(PaymentMethod).where(PaymentMethod.code == method_code, PaymentMethod.is_active.is_(True)))
    if not method or not method.receiver_number:
        raise ServiceError("Choose a payment method.")
    phone = norm_phone(sender)
    if not phone:
        raise ServiceError("Enter the 11-digit number you paid from, e.g. 01712345678.")
    trx = (trx or "").strip().upper()
    if not TRX_RE.match(trx):
        raise ServiceError("Enter the TrxID from your payment message (6-20 letters and digits).")
    pending = db.scalar(select(func.count()).select_from(PaymentRequest).where(PaymentRequest.user_id == user.id, PaymentRequest.status == "pending"))
    if pending >= 5:
        raise ServiceError("You already have 5 requests waiting for approval. Wait for the admin to check them first.")
    if db.scalar(select(PaymentRequest.id).where(PaymentRequest.method_code == method.code, PaymentRequest.trx_id == trx)):
        raise ServiceError("This TrxID was already submitted. Check the number or contact support.", 409)
    pr = PaymentRequest(user_id=user.id, package_id=package.id, package_name=package.name, credits=package.credits,
                        devices=package.devices, amount_bdt=package.price_bdt,  # amount always comes from the package, never from the browser
                        method_code=method.code, sender_number=phone, trx_id=trx, note=(note or "").strip()[:500])
    db.add(pr)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise ServiceError("This TrxID was already submitted. Check the number or contact support.", 409)
    audit(db, user.id, "payment.submit", "payment", pr.id, {"package": package.name, "trx": trx, "method": method.code})
    db.commit()
    return pr


def cancel_payment(db: Session, user: User, req_id: int) -> None:
    pr = db.scalar(select(PaymentRequest).where(PaymentRequest.id == req_id, PaymentRequest.user_id == user.id).with_for_update())
    if not pr:
        raise ServiceError("Request not found.", 404)
    if pr.status != "pending":
        raise ServiceError(f"This request is already {pr.status}.", 409)
    pr.status = "cancelled"
    audit(db, user.id, "payment.cancel", "payment", pr.id)
    db.commit()


def approve_payment(db: Session, req_id: int, admin: User, ip: str = "") -> tuple[PaymentRequest, License]:
    pr = db.scalar(select(PaymentRequest).where(PaymentRequest.id == req_id).with_for_update())
    if not pr:
        raise ServiceError("Payment request not found.", 404)
    if pr.status != "pending":
        raise ServiceError(f"This request is already {pr.status}.", 409)
    try:
        lic = create_license(db, user_id=pr.user_id, credits=pr.credits, devices=pr.devices,
                             note=f"{pr.package_name} (payment #{pr.id})", package_id=pr.package_id, payment_request_id=pr.id)
        pr.status, pr.reviewed_by, pr.reviewed_at = "approved", admin.id, now()
        audit(db, admin.id, "payment.approve", "payment", pr.id, {"license": lic.key, "credits": pr.credits}, ip)
        db.commit()
    except IntegrityError:  # a second click / second admin got here first: still only one key
        db.rollback()
        raise ServiceError("This request was already processed.", 409)
    user = db.get(User, pr.user_id)
    if user:
        mailer.send_mail(user.email, f"Your {settings.app_name} license key",
                         f"Hi {user.name},\n\nYour payment ({pr.amount_bdt} BDT, TrxID {pr.trx_id}) is confirmed.\n"
                         f"License key: {lic.key}\nCredits: {lic.credits}\n\nOpen {settings.app_name}, log in, and press Activate on this key.")
    return pr, lic


def reject_payment(db: Session, req_id: int, admin: User, reason: str, ip: str = "") -> PaymentRequest:
    reason = (reason or "").strip()
    if len(reason) < 3:
        raise ServiceError("Write a short reason so the user knows what to fix.")
    pr = db.scalar(select(PaymentRequest).where(PaymentRequest.id == req_id).with_for_update())
    if not pr:
        raise ServiceError("Payment request not found.", 404)
    if pr.status != "pending":
        raise ServiceError(f"This request is already {pr.status}.", 409)
    pr.status, pr.admin_note, pr.reviewed_by, pr.reviewed_at = "rejected", reason[:500], admin.id, now()
    audit(db, admin.id, "payment.reject", "payment", pr.id, {"reason": reason[:200]}, ip)
    db.commit()
    user = db.get(User, pr.user_id)
    if user:
        mailer.send_mail(user.email, f"Your {settings.app_name} payment request",
                         f"Hi {user.name},\n\nWe could not confirm your payment (TrxID {pr.trx_id}).\nReason: {pr.admin_note}\n\nYou can submit it again from your dashboard.")
    return pr
