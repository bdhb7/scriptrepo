from typing import Any

from fastapi import HTTPException


class ApiError(HTTPException):
    """Error with a machine-readable code; the SPA maps codes to i18n messages."""

    def __init__(
        self,
        status_code: int,
        code: str,
        headers: dict[str, str] | None = None,
        **extra: Any,
    ):
        super().__init__(status_code, detail={"code": code, **extra}, headers=headers)
