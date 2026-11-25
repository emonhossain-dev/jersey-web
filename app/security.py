import hashlib
import hmac
import secrets
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from .config import settings

_ph = PasswordHasher()


def hash_password(pw: str) -> str:
    return _ph.hash(pw)


def verify_password(pw: str, stored: str) -> bool:
    try:
        return _ph.verify(stored, pw)
    except (VerificationError, InvalidHashError):
        return False


# a hash to spend time on when the e-mail does not exist (login timing does not reveal accounts)
DUMMY_HASH = _ph.hash("not-a-real-password")


def make_jwt(typ: str, sub: int, tv: int, ttl: timedelta, **extra) -> str:
    now = datetime.now(timezone.utc)
    payload = {"typ": typ, "sub": str(sub), "tv": tv, "iat": now, "exp": now + ttl, **extra}
    return jwt.encode(payload, settings.secret_key, algorithm="HS256")


def read_jwt(token: str | None, typ: str) -> dict | None:
    if not token:
        return None
    try:
        p = jwt.decode(token, settings.secret_key, algorithms=["HS256"])
    except jwt.PyJWTError:
        return None
    return p if p.get("typ") == typ else None


def new_license_key() -> str:
    return "-".join(secrets.token_hex(8).upper()[i:i + 4] for i in range(0, 16, 4))


def new_token() -> str:
    return secrets.token_urlsafe(32)


def sha256(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())
