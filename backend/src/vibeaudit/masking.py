"""Secret masking helpers used before persistence, logging, or display."""

from __future__ import annotations

import logging
import re
from typing import TypeVar

from pydantic import BaseModel


SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_-]{30,}\b"),
    re.compile(r"\bsk_live_[0-9A-Za-z]{12,}\b"),
    re.compile(r"\bghp_[0-9A-Za-z]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bsk-ant-[0-9A-Za-z_-]{10,}\b"),
    re.compile(r"\bsk-[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"(?i)(api[_-]?key|secret|token|password)\s*([=:])\s*[\"']?([^\s,;\"']+)"),
)
JWT_PATTERN = re.compile(r"\b[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")
ModelT = TypeVar("ModelT", bound=BaseModel)


def mask_secret(value: str) -> str:
    """Keep at most the first and last four characters, masking the middle."""
    if not value:
        return value
    if len(value) <= 8:
        return "*" * len(value)
    return f"{value[:4]}{'*' * min(len(value) - 8, 24)}{value[-4:]}"


def mask_text(value: str) -> str:
    masked = value
    for pattern in SECRET_PATTERNS:
        if pattern.groups >= 3:
            masked = pattern.sub(lambda match: f"{match.group(1)}{match.group(2)}{mask_secret(match.group(3))}", masked)
        else:
            masked = pattern.sub(lambda match: mask_secret(match.group(0)), masked)
    masked = JWT_PATTERN.sub(lambda match: mask_secret(match.group(0)), masked)
    return masked


def mask_model(model: ModelT) -> ModelT:
    """Return a validated model copy with every string field masked."""
    return type(model).model_validate_json(mask_text(model.model_dump_json()))


class SecretMaskingFilter(logging.Filter):
    """Mask secrets in log messages before a logging handler formats them."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            record.msg = mask_text(record.getMessage())
            record.args = ()
        except (TypeError, ValueError):
            record.msg = "[log message omitted because it could not be masked]"
            record.args = ()
        return True


def install_masking_filter() -> None:
    root_logger = logging.getLogger()
    masking_filter = next((item for item in root_logger.filters if isinstance(item, SecretMaskingFilter)), None)
    if masking_filter is None:
        masking_filter = SecretMaskingFilter()
        root_logger.addFilter(masking_filter)
    for handler in root_logger.handlers:
        if not any(isinstance(item, SecretMaskingFilter) for item in handler.filters):
            handler.addFilter(masking_filter)
