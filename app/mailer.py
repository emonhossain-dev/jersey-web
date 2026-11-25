"""E-mail sending. Without SMTP_HOST the message is only logged (and kept in OUTBOX for tests)."""
import logging
import smtplib
import ssl
from email.message import EmailMessage

from .config import settings

log = logging.getLogger("jersey.mail")
OUTBOX: list[dict] = []  # only filled when SMTP is not configured


def send_mail(to: str, subject: str, body: str) -> None:
    if not settings.smtp_host:
        OUTBOX.append({"to": to, "subject": subject, "body": body})
        del OUTBOX[:-50]
        log.warning("SMTP not configured. E-mail to %s | %s\n%s", to, subject, body)
        return
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = settings.smtp_from, to, subject
    msg.set_content(body)
    try:
        if settings.smtp_ssl:
            server = smtplib.SMTP_SSL(settings.smtp_host, settings.smtp_port, context=ssl.create_default_context(), timeout=15)
        else:
            server = smtplib.SMTP(settings.smtp_host, settings.smtp_port, timeout=15)
            server.starttls(context=ssl.create_default_context())
        with server:
            if settings.smtp_user:
                server.login(settings.smtp_user, settings.smtp_password)
            server.send_message(msg)
    except Exception:  # a mail problem must never break a page
        log.exception("Could not send e-mail to %s", to)
