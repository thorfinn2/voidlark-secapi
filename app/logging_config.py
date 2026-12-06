"""Journaux JSON lus par un pipeline Datadog."""

import json
import logging
from datetime import UTC, datetime
from typing import Any

from app.config import Settings

_RESERVED = {
    "name",
    "msg",
    "args",
    "levelname",
    "levelno",
    "pathname",
    "filename",
    "module",
    "exc_info",
    "exc_text",
    "stack_info",
    "lineno",
    "funcName",
    "created",
    "msecs",
    "relativeCreated",
    "thread",
    "threadName",
    "processName",
    "process",
    "message",
    "taskName",
    "asctime",
    "color_message",
}


class JsonFormatter(logging.Formatter):
    """Une ligne JSON par événement, avec les attributs réservés Datadog."""

    def __init__(self, settings: Settings) -> None:
        super().__init__()
        self._settings = settings

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            key: value
            for key, value in record.__dict__.items()
            if key not in _RESERVED and not key.startswith("_")
        }
        payload.update(
            {
                "timestamp": datetime.now(UTC)
                .isoformat(timespec="milliseconds")
                .replace("+00:00", "Z"),
                "status": record.levelname.lower(),
                "level": record.levelname.lower(),
                "message": record.getMessage(),
                "logger": {"name": record.name},
                "service": self._settings.service_name,
                "env": self._settings.environment,
                "ddsource": "python",
            }
        )
        if record.exc_info:
            payload["error"] = {
                "kind": record.exc_info[0].__name__ if record.exc_info[0] else "Exception",
                "stack": self.formatException(record.exc_info),
            }
        return json.dumps(payload, default=str, ensure_ascii=False)


def configure_logging(settings: Settings) -> None:
    """Configure le logger `voidlark` sans toucher au root logger."""
    logger = logging.getLogger("voidlark")
    logger.handlers.clear()
    logger.setLevel(settings.log_level)
    logger.propagate = False
    handler = logging.StreamHandler()
    if settings.log_format == "json":
        handler.setFormatter(JsonFormatter(settings))
    else:
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s %(message)s"))
    logger.addHandler(handler)


def get_logger(name: str) -> logging.Logger:
    return logging.getLogger(f"voidlark.{name}")
