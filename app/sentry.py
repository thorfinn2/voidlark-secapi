"""Initialisation Sentry. Seuls les DSN d'une organisation UE sont acceptés."""

import logging
from urllib.parse import urlsplit

import sentry_sdk
from sentry_sdk.integrations.fastapi import FastApiIntegration
from sentry_sdk.integrations.logging import LoggingIntegration

from app.config import Settings
from app.logging_config import get_logger

logger = get_logger("sentry")


def is_eu_sentry_host(hostname: str) -> bool:
    host = hostname.lower().rstrip(".")
    return host.endswith(".de.sentry.io") or host.endswith(".eu.sentry.io")


def init_sentry(settings: Settings) -> bool:
    """Active le SDK si le DSN pointe vers l'UE. Ne journalise jamais le DSN."""
    if not settings.sentry_dsn:
        logger.info("Sentry désactivé")
        return False
    hostname = (urlsplit(settings.sentry_dsn).hostname or "").lower()
    if not is_eu_sentry_host(hostname):
        logger.error("SENTRY_DSN refusé : l'hôte n'appartient pas à une organisation Sentry UE")
        return False
    sentry_sdk.init(
        dsn=settings.sentry_dsn,
        environment=settings.resolved_sentry_environment,
        traces_sample_rate=settings.sentry_traces_sample_rate,
        send_default_pii=False,
        max_request_body_size="never",
        include_local_variables=False,
        integrations=[
            FastApiIntegration(),
            LoggingIntegration(level=logging.INFO, event_level=logging.ERROR),
        ],
    )
    logger.info("Sentry initialisé", extra={"sentry_host": hostname})
    return True
