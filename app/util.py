from math import ceil

from sqlalchemy import func, select


def paginate(db, stmt, page: int, per: int = 20):
    total = db.scalar(select(func.count()).select_from(stmt.order_by(None).subquery()))
    pages = max(1, ceil(total / per))
    page = min(max(1, page), pages)
    items = db.scalars(stmt.limit(per).offset((page - 1) * per)).all()
    return items, {"page": page, "pages": pages, "total": total}


def to_int(v, default: int = 0) -> int:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return default
