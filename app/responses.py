"""Réponses d'erreur JSON communes."""

from fastapi.responses import JSONResponse


def error_response(
    code: str,
    message: str,
    status_code: int,
    request_id: str | None,
    details: dict | None = None,
) -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={
            "error": {
                "code": code,
                "message": message,
                "request_id": request_id,
                "details": details or {},
            }
        },
    )
