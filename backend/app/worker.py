"""Background worker: sends queued email and runs periodic cleanup.

Run with: python -m app.worker
"""

import logging
import signal
import time
from datetime import timedelta

from sqlalchemy import delete, select

from app.config import get_settings
from app.db import new_session
from app.email.sender import send_message
from app.logging import configure_logging
from app.models import EmailOutbox, UserSession, UserToken
from app.models.base import utcnow
from app.security import ratelimit

log = logging.getLogger("app.worker")

MAX_ATTEMPTS = 8
BATCH = 20
_running = True


def _stop(*_: object) -> None:
    global _running
    _running = False


def process_outbox() -> int:
    """Send due emails. Returns number processed."""
    with new_session() as db:
        rows = db.scalars(
            select(EmailOutbox)
            .where(EmailOutbox.status == "pending", EmailOutbox.next_attempt_at <= utcnow())
            .order_by(EmailOutbox.created_at)
            .limit(BATCH)
            .with_for_update(skip_locked=True)
        ).all()
        for msg in rows:
            try:
                send_message(msg.to_addr, msg.subject, msg.body_text)
            except Exception as exc:  # noqa: BLE001
                msg.attempts += 1
                msg.last_error = f"{type(exc).__name__}: {exc}"[:500]
                if msg.attempts >= MAX_ATTEMPTS:
                    msg.status = "failed"
                    msg.body_text = ""
                    log.error("email failed permanently", extra={"outbox_id": str(msg.id)})
                else:
                    msg.next_attempt_at = utcnow() + timedelta(seconds=30 * 2**msg.attempts)
                    log.warning("email send failed", extra={"outbox_id": str(msg.id)})
            else:
                msg.status = "sent"
                msg.sent_at = utcnow()
                # Bodies may contain one-time links: do not keep them around.
                msg.body_text = ""
        db.commit()
        return len(rows)


def cleanup() -> None:
    now = utcnow()
    with new_session() as db:
        db.execute(delete(UserToken).where(UserToken.expires_at < now - timedelta(days=7)))
        db.execute(
            delete(UserSession).where(
                UserSession.absolute_expires_at < now - timedelta(days=30)
            )
        )
        db.execute(
            delete(EmailOutbox).where(
                EmailOutbox.status.in_(("sent", "failed")),
                EmailOutbox.created_at < now - timedelta(days=30),
            )
        )
        db.commit()
    ratelimit.purge_expired()


def main() -> None:
    configure_logging(get_settings().log_level)
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    log.info("worker started")
    last_cleanup = 0.0
    while _running:
        try:
            n = process_outbox()
            if time.monotonic() - last_cleanup > 300:
                cleanup()
                last_cleanup = time.monotonic()
        except Exception:  # noqa: BLE001
            log.exception("worker iteration failed")
            n = 0
        if n < BATCH:
            time.sleep(2)
    log.info("worker stopped")


if __name__ == "__main__":
    main()
