import logging
import smtplib
import ssl
from email.message import EmailMessage
from email.utils import make_msgid

from sqlalchemy.orm import Session

from app.config import get_settings
from app.email.templates import render
from app.models import EmailOutbox

log = logging.getLogger(__name__)


def enqueue(db: Session, to: str, template: str, locale: str = "vi", **ctx: object) -> EmailOutbox:
    """Queue an email in the same transaction as the business change."""
    subject, body = render(template, locale, **ctx)
    msg = EmailOutbox(to_addr=to, subject=subject, body_text=body, template=template)
    db.add(msg)
    db.flush()
    return msg


def send_message(to: str, subject: str, body: str) -> None:
    s = get_settings()
    msg = EmailMessage()
    msg["From"] = s.smtp_from
    msg["To"] = to
    msg["Subject"] = subject
    msg["Message-ID"] = make_msgid(domain=s.smtp_from.rsplit("@", 1)[-1].strip("> "))
    msg.set_content(body)

    context = ssl.create_default_context()
    if s.smtp_security == "ssl":
        smtp: smtplib.SMTP = smtplib.SMTP_SSL(
            s.smtp_host, s.smtp_port, timeout=s.smtp_timeout, context=context
        )
    else:
        smtp = smtplib.SMTP(s.smtp_host, s.smtp_port, timeout=s.smtp_timeout)
    with smtp:
        if s.smtp_security == "starttls":
            smtp.starttls(context=context)
        if s.smtp_user:
            smtp.login(s.smtp_user, s.smtp_password.get_secret_value())
        smtp.send_message(msg)
    log.info("email sent", extra={"to_domain": to.rsplit("@", 1)[-1]})
