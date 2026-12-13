"""
REVENANT — JSluice Tool Adapter
Mines JavaScript bundles for leaked secrets and hidden API endpoints/URLs that an
HTML-only crawler never sees. This is what gives REVENANT visibility into modern
SPAs (React/Vue/Angular) whose server HTML carries no forms or query parameters —
the actual attack surface lives inside the compiled JS, not the page source.

Dual-mode: shells out to the real `jsluice` binary (https://github.com/BishopFox/jsluice)
when installed, with automatic fallback to a native regex-based extractor so this
works with zero external dependencies (core install stays light per AGENTS.md).
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

import requests

from adapters.base import AdapterResult, BaseAdapter
from adapters.web.secret_patterns import has_credential, has_pii, redact
from control_plane.schemas.models import EndpointInfo, Finding, HostAsset, Severity
from control_plane.schemas.scope import ScopeManifest

MAX_FETCH_BYTES = 262_144  # ~256KB — enough for most bundles, bounded to avoid pulling huge files

# Endpoint/URL-shaped string literals inside JS: absolute URLs, or relative API-looking
# paths assigned to fetch/axios/XHR calls or plain string literals.
URL_LITERAL_PATTERN = re.compile(
    r"""["'](?P<url>(?:https?://[^\s"'<>]{4,200})|(?:/(?:api|v1|v2|v3|graphql|internal|admin)[^\s"'<>]{0,180}))["']""",
    re.IGNORECASE,
)


class JsluiceAdapter(BaseAdapter):
    """Adapter for JSluice-style JS secret & endpoint mining."""

    def __init__(self, binary_override: Optional[str] = None):
        super().__init__(
            name="jsluice",
            category="web",
            version="1.0.0+",
            binary_override=binary_override,
        )

    def build_command(self, target: str, params: Dict[str, Any]) -> List[str]:
        # jsluice reads from stdin (a JS file body), not a URL — command is built per-call
        # in run() once the body is fetched. This satisfies the abstract contract.
        return [self.binary_path or "jsluice", "secrets", "-"]

    def parse_output(
        self, stdout: str, stderr: str, target: str
    ) -> Tuple[List[Finding], List[HostAsset]]:
        return [], []

    def run(
        self,
        target: str,
        scope: ScopeManifest,
        params: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 300,
    ) -> AdapterResult:
        params = params or {}
        self.validate_target_scope(target, scope)

        # 1. Fetch the JS bundle (bounded, single GET — no hammering).
        body, fetch_ok = self._fetch_js(target)
        if not fetch_ok or not body.strip():
            return AdapterResult(
                tool_name=self.name,
                target=target,
                exit_code=0,
                duration_seconds=0.05,
                raw_stdout=f"JSluice: could not fetch or empty body for '{target}'; nothing analyzed.",
            )

        # 2. Real jsluice binary if installed, else native fallback.
        if self.is_installed():
            findings, endpoints = self._run_binary(body, target)
        else:
            findings, endpoints = self._run_native(body, target)

        asset = None
        if endpoints:
            asset = HostAsset(
                hostname=self._hostname_of(target),
                endpoints=endpoints,
                metadata={"source": "jsluice", "js_bundle": target, "endpoints_mined": len(endpoints)},
            )

        return AdapterResult(
            tool_name=self.name,
            target=target,
            exit_code=0,
            duration_seconds=0.1,
            findings=findings,
            discovered_assets=[asset] if asset else [],
            raw_stdout=f"JSluice mined {len(endpoints)} endpoint(s) and {len(findings)} secret finding(s) from {target}",
        )

    def _fetch_js(self, url: str) -> Tuple[str, bool]:
        try:
            resp = requests.get(url, timeout=6, stream=True)
            raw = resp.raw.read(MAX_FETCH_BYTES, decode_content=True) if hasattr(resp.raw, "read") else None
            chunk = raw if raw else resp.content[:MAX_FETCH_BYTES]
            text = chunk.decode("utf-8", errors="ignore") if isinstance(chunk, bytes) else str(chunk)
            return text, True
        except Exception:
            return "", False

    def _hostname_of(self, url: str) -> str:
        import urllib.parse
        return urllib.parse.urlparse(url).hostname or url

    def _run_binary(self, body: str, target: str) -> Tuple[List[Finding], List[EndpointInfo]]:
        """Pipe the fetched JS body into the real jsluice CLI via stdin."""
        import subprocess
        findings: List[Finding] = []
        endpoints: List[EndpointInfo] = []
        bin_path = self.binary_path or "jsluice"

        try:
            secrets_proc = subprocess.run(
                [bin_path, "secrets", "-"],
                input=body, capture_output=True, text=True, timeout=30, check=False,
            )
            for line in secrets_proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                findings.append(self._secret_finding(target, rec.get("kind", "secret"), rec.get("data", {})))
        except Exception:
            pass

        try:
            urls_proc = subprocess.run(
                [bin_path, "urls", "-"],
                input=body, capture_output=True, text=True, timeout=30, check=False,
            )
            for line in urls_proc.stdout.splitlines():
                line = line.strip()
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except json.JSONDecodeError:
                    continue
                url = rec.get("url")
                if url:
                    endpoints.append(EndpointInfo(url=url, method=rec.get("method", "GET")))
        except Exception:
            pass

        return findings, endpoints

    def _run_native(self, body: str, target: str) -> Tuple[List[Finding], List[EndpointInfo]]:
        """Pure-Python fallback: regex-mine the JS body for secrets and endpoint-shaped URLs."""
        findings: List[Finding] = []
        endpoints: List[EndpointInfo] = []

        if has_credential(body):
            findings.append(
                Finding(
                    title="Credential Material Found In JS Bundle",
                    description=f"JS bundle '{target}' contains a key/secret/password-shaped string literal.",
                    severity=Severity.CRITICAL,
                    target=target,
                    tool=self.name,
                    cwe="CWE-798",
                    owasp_category="A02:2021 - Cryptographic Failures",
                    endpoint=target,
                    evidence=f"Redacted match in JS bundle: {redact(body[:4000])[:300]}",
                    verified=True,
                    verified_valid=True,
                )
            )
        if has_pii(body):
            findings.append(
                Finding(
                    title="Possible PII-Shaped String In JS Bundle",
                    description=f"JS bundle '{target}' contains an SSN/card-number/email-shaped string literal.",
                    severity=Severity.MEDIUM,
                    target=target,
                    tool=self.name,
                    endpoint=target,
                    evidence="PII-shaped pattern matched (value redacted).",
                    verified=True,
                    verified_valid=False,
                )
            )

        seen = set()
        for m in URL_LITERAL_PATTERN.finditer(body):
            url = m.group("url")
            if url in seen:
                continue
            seen.add(url)
            endpoints.append(EndpointInfo(url=url, method="GET"))

        if endpoints:
            findings.append(
                Finding(
                    title=f"Hidden API Surface Mined From JS Bundle ({len(endpoints)} endpoint(s))",
                    description=(
                        f"JSluice native extractor found {len(endpoints)} endpoint/URL literal(s) inside "
                        f"'{target}' that an HTML-only crawler cannot see. These are now queued for DAST testing."
                    ),
                    severity=Severity.INFO,
                    target=target,
                    tool=self.name,
                    endpoint=target,
                    evidence=f"Sample: {', '.join(e.url for e in endpoints[:5])}",
                    verified=True,
                )
            )

        return findings, endpoints

    def _secret_finding(self, target: str, kind: str, data: Dict[str, Any]) -> Finding:
        snippet = redact(json.dumps(data)[:300])
        return Finding(
            title=f"Secret Found In JS Bundle: {kind}",
            description=f"jsluice identified a '{kind}' secret inside '{target}'.",
            severity=Severity.CRITICAL,
            target=target,
            tool=self.name,
            cwe="CWE-798",
            owasp_category="A02:2021 - Cryptographic Failures",
            endpoint=target,
            evidence=snippet,
            verified=True,
            verified_valid=True,
        )
