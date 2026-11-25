from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import settings
from .models import Package, PaymentMethod, User
from .services import ServiceError, create_user


def seed(db: Session) -> None:
    for code, label in (("bkash", "bKash"), ("nagad", "Nagad")):
        if not db.scalar(select(PaymentMethod.id).where(PaymentMethod.code == code)):
            db.add(PaymentMethod(code=code, label=label, receiver_number="", is_active=False,
                                 instructions="Open the app, choose Send Money, send the exact amount, then enter your number and the TrxID."))
    if not db.scalar(select(func.count()).select_from(Package)):
        db.add_all([
            Package(name="Starter", credits=1000, price_bdt=100, devices=1, sort_order=1, description="1,000 jerseys. Good to try the software on real orders."),
            Package(name="Pro", credits=5000, price_bdt=450, devices=1, sort_order=2, description="5,000 jerseys at a lower price per jersey."),
            Package(name="Business", credits=10000, price_bdt=800, devices=2, sort_order=3, description="10,000 jerseys, usable on 2 computers."),
        ])
    db.commit()
    if settings.admin_email and settings.admin_password and not db.scalar(select(User.id).where(User.role == "admin")):
        try:
            create_user(db, name=settings.admin_name, email=settings.admin_email, phone="", password=settings.admin_password, role="admin")
            db.commit()
        except ServiceError as e:
            db.rollback()
            print("Could not create the first admin:", e.message)
