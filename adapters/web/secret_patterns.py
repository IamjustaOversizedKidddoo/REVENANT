"""
REVENANT — Shared Secret / PII Content Patterns
Single source of truth for "does this blob of fetched content actually contain
credential material or PII", used by any adapter that verifies file/response bodies
(ffuf sensitive-file checks, JSluice JS-bundle secret mining, etc.) so severity
classification and redaction stay consistent across tools.
"""

from __future__ import annotations

import re

# Patterns for real credential/secret material. Matching here is what justifies CRITICAL —
# reachability alone (HTTP 200) only proves a path exists, never that it holds a secret.
CREDENTIAL_CONTENT_PATTERNS = [
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),                                # AWS access key ID
    re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*\S+"),
    re.compile(r"(?i)client_secret\s*[=:]\s*\S+"),
    re.compile(r"(?i)(password|passwd|pwd)\s*[=:,]\s*\S+"),
    re.compile(r"(?i)api[_-]?key\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"(?i)DefaultEndpointsProtocol=.*AccountKey=\S+"),    # Azure storage conn string
    re.compile(r"(?i)bearer\s+[A-Za-z0-9_\-\.]{20,}"),               # Bearer token literal
    re.compile(r"sk_live_[0-9a-zA-Z]{16,}"),                         # Stripe live secret key
]

PII_CONTENT_PATTERNS = [
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),                           # SSN-shaped
    re.compile(r"\b(?:\d[ -]*?){13,16}\b"),                         # card-number-shaped
    re.compile(r"(?i)\b(email|e-mail)\b\s*[,:]"),
]

SOFT_404_MARKERS = ["<html", "page not found", "404 not found", "<!doctype html"]


def redact(text: str) -> str:
    """Mask likely secret/PII values inside a snippet before it's ever written to a report."""
    masked = text
    for pat in CREDENTIAL_CONTENT_PATTERNS:
        masked = pat.sub(lambda m: m.group(0)[:6] + "…[REDACTED]", masked)
    for pat in PII_CONTENT_PATTERNS:
        masked = pat.sub("[REDACTED]", masked)
    return masked


def has_credential(text: str) -> bool:
    return any(p.search(text) for p in CREDENTIAL_CONTENT_PATTERNS)


def has_pii(text: str) -> bool:
    return any(p.search(text) for p in PII_CONTENT_PATTERNS)


def is_soft_404(text: str) -> bool:
    lower = text.lower()
    return any(m in lower for m in SOFT_404_MARKERS)
