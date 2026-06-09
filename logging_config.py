from __future__ import annotations

import logging


class RedactionFilter(logging.Filter):
    """Redacts common secret markers from log messages."""

    REDACTION_MARKERS = (
        "authorization",
        "api-key",
        "pat",
        "token",
        "secret",
    )

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.getMessage()
        lowered = message.lower()
        if any(marker in lowered for marker in self.REDACTION_MARKERS):
            record.msg = "[redacted sensitive log message]"
            record.args = ()
        return True


def configure_logging(level: str = "INFO") -> None:
    logger = logging.getLogger()
    if not logger.handlers:
        logging.basicConfig(
            level=getattr(logging, level.upper(), logging.INFO),
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    if not any(isinstance(existing, RedactionFilter) for existing in logger.filters):
        logger.addFilter(RedactionFilter())
