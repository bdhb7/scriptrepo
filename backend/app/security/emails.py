from typing import Annotated

import email_validator
from email_validator import EmailNotValidError, validate_email
from pydantic import AfterValidator

# Internal Active Directory / mail domains such as corp.local are common for IT teams.
# email-validator documents this list as user-modifiable.
if "local" in email_validator.SPECIAL_USE_DOMAIN_NAMES:
    email_validator.SPECIAL_USE_DOMAIN_NAMES.remove("local")


def normalize_email(value: str) -> str:
    """Validate syntax (no DNS lookups) and lower-case."""
    try:
        result = validate_email(
            value.strip(), check_deliverability=False, globally_deliverable=False
        )
    except EmailNotValidError as exc:
        raise ValueError("invalid email address") from exc
    return result.normalized.lower()


Email = Annotated[str, AfterValidator(normalize_email)]
