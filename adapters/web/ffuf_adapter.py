"""
REVENANT — Ffuf (Fast Web Fuzzer) Tool Adapter
Discovers hidden endpoints, directories, files, and administrative panels.
Parses Ffuf JSON output into structured EndpointInfo and Finding records.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Dict, List, Tuple

import requests

from adapters.base import BaseAdapter
from control_plane.schemas.models import EndpointInfo, Finding, HostAsset, Severity

SENSITIVE_PATHS = [
    "admin", "api", "config", "backup", "db", "swagger", "openapi",
    "actuator", ".env", ".git", "v1", "v2", "graphql", "console", "dashboard"
]

# Extensions worth fetching to verify actual content (credential/data files), vs. paths
# that are just "interesting" (admin panels, APIs) where reachability itself is the finding.
CONTENT_VERIFIABLE_EXTENSIONS = (
    ".csv", ".docx", ".doc", ".xls", ".xlsx", ".env", ".pem", ".key", ".sql",
    ".bak", ".config", ".conf", ".json", ".yml", ".yaml", ".txt", ".log",
)

# Patterns for real credential/secret material. Matching here is what justifies CRITICAL —
# an HTTP 200 on one of the extensions above only proves reachability (see directive #1).
CREDENTIAL_CONTENT_PATTERNS = [
    re.compile(r"-----BEGIN (RSA |EC |OPENSSH |)PRIVATE KEY-----"),
    re.compile(r"AKIA[0-9A-Z]{16}"),                              # AWS access key ID
    re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*\S+"),
    re.compile(r"(?i)client_secret\s*[=:]\s*\S+"),
    re.compile(r"(?i)(password|passwd|pwd)\s*[=:,]\s*\S+"),
    re.compile(r"(?i)api[_-]?key\s*[=:]\s*['\"]?[A-Za-z0-9_\-]{12,}"),
    re.compile(r"(?i)DefaultEndpointsProtocol=.*AccountKey=\S+"),  # Azure storage conn string
]

PII_CONTENT_PATTERNS = [
    re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),                         # SSN-shaped
    re.compile(r"\b(?:\d[ -]*?){13,16}\b"),                       # card-number-shaped
    re.compile(r"(?i)\b(email|e-mail)\b\s*[,:]"),
]

SOFT_404_MARKERS = ["<html", "page not found", "404 not found", "<!doctype html"]

MAX_FETCH_BYTES = 8192  # small bounded read — this is verification, not exfiltration


def _redact(text: str) -> str:
    """Mask likely secret values inside a snippet before it's ever written to a report."""
    masked = text
    for pat in CREDENTIAL_CONTENT_PATTERNS:
        masked = pat.sub(lambda m: m.group(0)[:6] + "…[REDACTED]", masked)
    for pat in PII_CONTENT_PATTERNS:
        masked = pat.sub("[REDACTED]", masked)
    return masked


class FfufAdapter(BaseAdapter):
    """Adapter for Ffuf web directory & endpoint fuzzer."""

    def __init__(self, binary_override: str | None = None):
        super().__init__(
            name="ffuf",
            category="web",
            version="2.1.0+",
            binary_override=binary_override,
        )

    def build_command(self, target: str, params: Dict[str, Any]) -> List[str]:
        from pathlib import Path
        base_url = target.rstrip("/")
        fuzz_url = f"{base_url}/FUZZ"
        default_wl = Path(__file__).resolve().parent.parent.parent / "wordlists" / "common.txt"
        wordlist = params.get("wordlist") or (str(default_wl) if default_wl.is_file() else "/opt/revenant/wordlists/common.txt")

        cmd = [
            self.binary_path or "ffuf",
            "-u", fuzz_url,
            "-w", wordlist,
            "-json",
            "-s",  # silent
            "-mc", "200,204,301,302,307,401,403",
        ]
        if params.get("threads"):
            cmd.extend(["-t", str(params["threads"])])
        if params.get("rate"):
            cmd.extend(["-rate", str(params["rate"])])
        return cmd

    def parse_output(
        self, stdout: str, stderr: str, target: str
    ) -> Tuple[List[Finding], List[HostAsset]]:
        findings: List[Finding] = []
        endpoints: List[EndpointInfo] = []

        cleaned_stdout = stdout.strip()
        if not cleaned_stdout:
            return [], []

        results: List[Dict[str, Any]] = []
        # Attempt 1: Wrapped JSON object
        try:
            data = json.loads(cleaned_stdout)
            if isinstance(data, dict):
                results = data.get("results", [])
            elif isinstance(data, list):
                results = data
        except json.JSONDecodeError:
            # Attempt 2: JSON lines
            for line in cleaned_stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    continue

        import base64
        for res in results:
            url = res.get("url") or f"{target.rstrip('/')}/{res.get('input', {}).get('FUZZ', '')}"
            status = res.get("status")
            raw_fuzz = (res.get("input") or {}).get("FUZZ", "")
            try:
                # ffuf encodes FUZZ values in base64 in json output mode
                fuzz_word = base64.b64decode(raw_fuzz).decode("utf-8", errors="ignore").lower()
            except Exception:
                fuzz_word = str(raw_fuzz).lower()
            if not fuzz_word or fuzz_word.startswith("http"):
                fuzz_word = url.split("?")[0].rstrip("/").split("/")[-1].lower()

            endpoints.append(
                EndpointInfo(
                    url=url,
                    method="GET",
                    status_code=status,
                )
            )

            is_sensitive = any(s in fuzz_word for s in SENSITIVE_PATHS)
            looks_like_data_file = fuzz_word.endswith(CONTENT_VERIFIABLE_EXTENSIONS)
            if (is_sensitive or looks_like_data_file) and status in [200, 204, 301, 302]:
                findings.append(self._build_sensitive_finding(url, fuzz_word, status, res, target))

        discovered_assets: List[HostAsset] = []
        if endpoints:
            discovered_assets.append(
                HostAsset(
                    hostname=target,
                    endpoints=endpoints,
                )
            )

        return findings, discovered_assets

    def _build_sensitive_finding(
        self, url: str, fuzz_word: str, status: int, res: Dict[str, Any], target: str
    ) -> Finding:
        """
        Build a finding whose severity reflects VERIFIED file content, not the filename.
        Reachability (HTTP 200) proves exposure of a *path*, never "credentials present" —
        that claim requires reading the body. Default posture is conservative: unverified
        content is capped at LOW and explicitly labeled, never upgraded on a guess.
        """
        length = res.get("length")
        looks_like_data_file = fuzz_word.endswith(CONTENT_VERIFIABLE_EXTENSIONS)
        base_evidence = f"URL: {url}, HTTP Status: {status}, Response Size: {length} bytes"

        if status != 200 or not looks_like_data_file:
            # Non-200 (redirect/auth-gated) or a plain "interesting path" (e.g. /admin) —
            # reachability of the path itself is the finding; there's no body to verify.
            return Finding(
                title=f"Reachable — content unverified: /{fuzz_word}",
                description=f"Web fuzzing found path '{url}' responding HTTP {status}. No file content was fetched/verified for this path type.",
                severity=Severity.LOW,
                target=target,
                tool=self.name,
                endpoint=url,
                evidence=base_evidence,
                raw_data=res,
                verified=False,
            )

        # One bounded, single GET to verify actual content — not hammering, just confirming.
        snippet, sha256, byte_size, fetch_ok = self._fetch_and_hash(url)

        if not fetch_ok:
            return Finding(
                title=f"Reachable — content unverified: /{fuzz_word}",
                description=f"Web fuzzing found '{url}' (HTTP {status}) but the file body could not be fetched for verification.",
                severity=Severity.LOW,
                target=target,
                tool=self.name,
                endpoint=url,
                evidence=base_evidence,
                raw_data=res,
                verified=False,
            )

        lower_snippet = snippet.lower()
        is_soft_404 = any(m in lower_snippet for m in SOFT_404_MARKERS)
        if is_soft_404 or not snippet.strip():
            return Finding(
                title=f"Empty / soft-404 response: /{fuzz_word}",
                description=f"'{url}' returned HTTP {status} but the body is empty or an HTML error page rendered as text/plain — not an actual data exposure.",
                severity=Severity.INFO,
                target=target,
                tool=self.name,
                endpoint=url,
                evidence=f"{base_evidence}\nSHA-256: {sha256}\nSnippet: {_redact(snippet[:200])}",
                raw_data=res,
                verified=True,
                verified_valid=False,
            )

        has_credential = any(p.search(snippet) for p in CREDENTIAL_CONTENT_PATTERNS)
        has_pii = any(p.search(snippet) for p in PII_CONTENT_PATTERNS)

        if has_credential:
            severity = Severity.CRITICAL
            title = f"Credential Material Exposed: /{fuzz_word}"
            desc = f"Fetched content of '{url}' contains live-looking credential material (key/secret/password pattern matched)."
        elif has_pii:
            severity = Severity.HIGH
            title = f"Possible PII/Sensitive Data Exposed: /{fuzz_word}"
            desc = f"Fetched content of '{url}' matches PII-shaped data (SSN/card-number/email pattern)."
        else:
            severity = Severity.MEDIUM
            title = f"Sensitive File Reachable With Readable Content: /{fuzz_word}"
            desc = f"'{url}' is reachable and returned readable content, but no credential/PII pattern was confirmed in the fetched sample."

        return Finding(
            title=title,
            description=desc,
            severity=severity,
            target=target,
            tool=self.name,
            endpoint=url,
            evidence=(
                f"{base_evidence}\nSHA-256: {sha256}\nFetched bytes: {byte_size}\n"
                f"Redacted snippet (first 200 chars): {_redact(snippet[:200])}"
            ),
            raw_data=res,
            verified=True,
            verified_valid=has_credential or has_pii,
        )

    def _fetch_and_hash(self, url: str) -> Tuple[str, str, int, bool]:
        """Single bounded GET to verify file content. Returns (text, sha256, size, ok)."""
        try:
            resp = requests.get(url, timeout=5, stream=True)
            raw = resp.raw.read(MAX_FETCH_BYTES, decode_content=True) if hasattr(resp.raw, "read") else None
            chunk = raw if raw else resp.content[:MAX_FETCH_BYTES]
            text = chunk.decode("utf-8", errors="ignore") if isinstance(chunk, bytes) else str(chunk)
            digest = hashlib.sha256(chunk if isinstance(chunk, bytes) else chunk.encode()).hexdigest()
            return text, digest, len(chunk), True
        except Exception:
            return "", "", 0, False
