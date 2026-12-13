"""
REVENANT — Specialist Web Crawling & Endpoint Mapping Agent
Triggers on TARGET_REGISTERED (web URLs) or HTTP_ENDPOINT events, executes
Katana deep crawler, extracts links, forms, and parameter surfaces, mines JS
bundles for hidden endpoints/secrets (JSluice), captures a visual-recon
screenshot (GoWitness), and publishes CRAWL_COMPLETED / PARAMETER_DISCOVERED /
VULNERABILITY_CANDIDATE events.
"""

from __future__ import annotations

import logging
import re
from typing import List, Optional, Tuple
import urllib.parse

import requests

from adapters.web.gowitness_adapter import GowitnessAdapter
from adapters.web.jsluice_adapter import JsluiceAdapter
from adapters.web.katana_adapter import KatanaAdapter
from adapters.web.secret_patterns import has_credential, has_pii, is_soft_404, redact
from control_plane.schemas.models import Finding, Severity
from control_plane.schemas.scope import ScopeManifest
from orchestrator.agents.base_agent import BaseAgent
from orchestrator.blackboard import Blackboard, BlackboardEvent, EventType

logger = logging.getLogger("revenant.agents.crawl")

# --- Sensitive-file-exposure detector -------------------------------------
# A publicly reachable (HTTP 200) file whose name/path looks like "secret", "backup"
# or "data dump" is WORTH CHECKING — but per the content-verification rule, the path
# alone only decides whether to fetch and verify it, never the severity. Severity is
# always set from the actually-fetched body (see _build_exposure_finding below).

# File extensions that indicate a downloadable document / data / archive / config,
# as opposed to an ordinary HTML page or static asset.
_DOC_EXT = {
    ".csv", ".tsv", ".sql", ".sqlite", ".db", ".dump", ".bak", ".backup", ".old",
    ".xls", ".xlsx", ".xlsm", ".doc", ".docx", ".ppt", ".pptx", ".pdf",
    ".json", ".yml", ".yaml", ".xml", ".ini", ".conf", ".cfg", ".config", ".log",
    ".env", ".pem", ".ppk", ".key", ".kdbx", ".pfx", ".p12", ".crt", ".keystore",
    ".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".war", ".jar",
}
# Directories that are sensitive even when the leaf has no extension (e.g. a listing).
_SENSITIVE_DIR = re.compile(
    r"/(?:documents?|internal|private|confidential|secret|secrets|backup|backups|"
    r"dumps?|exports?|credentials?|employees?|company|finance|payroll|hr|admin|"
    r"\.git|\.svn|\.aws|\.ssh|config)(?:/|$)",
    re.I,
)
# Binary/archive extensions we flag as "reachable" but never attempt to fetch as text
# (fetching a .zip/.pdf as text would not usefully verify content anyway).
_BINARY_EXT = {".zip", ".tar", ".gz", ".tgz", ".7z", ".rar", ".war", ".jar", ".pdf",
               ".xlsx", ".xlsm", ".docx", ".pptx", ".pfx", ".p12", ".keystore"}

# Statuses that mean the content was actually served (not protected / missing).
_SERVED = {200, 206}

MAX_FETCH_BYTES = 8192  # bounded verification read — this is confirmation, not exfiltration


def _is_worth_checking(url: str) -> bool:
    """Decide whether a URL's path/extension is interesting enough to fetch & verify.
    This never decides severity — only whether the body is worth reading at all."""
    try:
        path = urllib.parse.urlparse(url).path or "/"
    except Exception:
        return False
    leaf = path.rsplit("/", 1)[-1]
    ext = ("." + leaf.rsplit(".", 1)[-1].lower()) if "." in leaf else ""
    return ext in _DOC_EXT or bool(_SENSITIVE_DIR.search(path))


class CrawlAgent(BaseAgent):
    """Specialist agent for deep web application crawling and attack surface discovery."""

    def __init__(
        self,
        katana_adapter: Optional[KatanaAdapter] = None,
        jsluice_adapter: Optional[JsluiceAdapter] = None,
        gowitness_adapter: Optional[GowitnessAdapter] = None,
    ):
        super().__init__(name="crawl-agent", role="Web Crawling & Attack Surface Mapping")
        self.katana = katana_adapter or KatanaAdapter()
        self.jsluice = jsluice_adapter or JsluiceAdapter()
        self.gowitness = gowitness_adapter or GowitnessAdapter()
        self._crawled_urls: set[str] = set()
        self._screenshotted_targets: set[str] = set()
        self._mined_js_urls: set[str] = set()

    def can_handle(self, event: BlackboardEvent) -> bool:
        if event.target in self._crawled_urls:
            return False

        if event.event_type == EventType.HTTP_ENDPOINT:
            return True

        if event.event_type == EventType.TARGET_REGISTERED:
            target = event.target
            # Check if target is an HTTP/HTTPS web target
            if target.startswith("http://") or target.startswith("https://"):
                return True
            if event.payload.get("target_type") in ["DOMAIN", "URL"]:
                return True

        return False

    def handle(
        self,
        event: BlackboardEvent,
        blackboard: Blackboard,
        scope: ScopeManifest,
    ) -> List[BlackboardEvent]:
        new_events: List[BlackboardEvent] = []
        target = event.target
        if target in self._crawled_urls:
            return []
        self._crawled_urls.add(target)

        # Execute deep crawling with Katana
        crawl_res = self.katana.run(target, scope)

        # One visual-recon screenshot per target (not per endpoint — avoid hammering).
        if target not in self._screenshotted_targets:
            self._screenshotted_targets.add(target)
            try:
                gw_res = self.gowitness.run(target, scope)
                for finding in gw_res.findings:
                    new_events.append(self._finding_event(finding))
                for asset in gw_res.discovered_assets:
                    blackboard.add_asset(asset)
            except Exception:
                logger.debug("GoWitness screenshot step failed; continuing without it.", exc_info=True)

        for asset in crawl_res.discovered_assets:
            blackboard.add_asset(asset)

            # Check all endpoints discovered
            all_endpoints = asset.endpoints or []
            parameterized_endpoints = [
                ep for ep in all_endpoints if ep.parameters or ep.forms
            ]

            # Emit CRAWL_COMPLETED event
            new_events.append(
                BlackboardEvent(
                    event_type=EventType.CRAWL_COMPLETED,
                    source_agent=self.name,
                    target=target,
                    payload={
                        "total_endpoints": len(all_endpoints),
                        "parameterized_count": len(parameterized_endpoints),
                        "endpoints": [ep.model_dump(mode="json") for ep in all_endpoints],
                    },
                )
            )

            # Emit PARAMETER_DISCOVERED for endpoints with attack surfaces
            for ep in parameterized_endpoints:
                new_events.append(
                    BlackboardEvent(
                        event_type=EventType.PARAMETER_DISCOVERED,
                        source_agent=self.name,
                        target=ep.url,
                        payload={"endpoint": ep.model_dump(mode="json")},
                    )
                )

            host_target = getattr(asset, "hostname", None) or target

            for ep in all_endpoints:
                status = ep.status_code

                # JSluice: mine JS bundles for hidden endpoints/secrets an HTML-only
                # crawler can't see. This is what gives REVENANT visibility into SPAs.
                if ep.url not in self._mined_js_urls and self._looks_like_js(ep):
                    self._mined_js_urls.add(ep.url)
                    new_events.extend(self._mine_js_bundle(ep.url, target, scope, blackboard))

                # Sensitive-file-exposure: fetch & verify content before promoting to a
                # finding; severity always comes from the body, never the filename alone.
                if status is not None and status not in _SERVED:
                    continue
                if not _is_worth_checking(ep.url):
                    continue
                finding = self._build_exposure_finding(ep.url, status, host_target)
                if finding:
                    new_events.append(self._finding_event(finding, target_override=ep.url))

        return new_events

    def _finding_event(self, finding: Finding, target_override: Optional[str] = None) -> BlackboardEvent:
        return BlackboardEvent(
            event_type=EventType.VULNERABILITY_CANDIDATE,
            source_agent=self.name,
            target=target_override or finding.target,
            payload={"finding": finding.model_dump(mode="json")},
        )

    def _looks_like_js(self, ep) -> bool:
        ct = (ep.content_type or "").lower()
        return "javascript" in ct or ep.url.lower().split("?")[0].endswith(".js")

    def _mine_js_bundle(self, js_url: str, target: str, scope: ScopeManifest, blackboard: Blackboard) -> List[BlackboardEvent]:
        events: List[BlackboardEvent] = []
        try:
            res = self.jsluice.run(js_url, scope)
        except Exception:
            logger.debug("JSluice mining failed for %s; continuing.", js_url, exc_info=True)
            return events

        for finding in res.findings:
            events.append(self._finding_event(finding, target_override=js_url))

        for asset in res.discovered_assets:
            blackboard.add_asset(asset)
            for mined_ep in asset.endpoints or []:
                # Feed hidden endpoints straight into the DAST pipeline.
                events.append(
                    BlackboardEvent(
                        event_type=EventType.PARAMETER_DISCOVERED,
                        source_agent=self.name,
                        target=mined_ep.url,
                        payload={"endpoint": mined_ep.model_dump(mode="json")},
                    )
                )
        return events

    def _build_exposure_finding(self, url: str, status: Optional[int], host_target: str) -> Optional[Finding]:
        """
        Fetch and verify the file's actual content before deciding severity. A path that
        merely LOOKS sensitive (filename/extension/directory) only earns a LOW "reachable,
        content unverified" finding unless the body is actually fetched and confirmed to
        hold credential material, PII, or at minimum non-trivial readable content.
        """
        ext = ("." + url.rsplit(".", 1)[-1].lower()) if "." in url.rsplit("/", 1)[-1] else ""
        leaf = urllib.parse.urlparse(url).path.rsplit("/", 1)[-1] or url
        base_evidence = f"HTTP {status if status is not None else '200 (assumed)'} at {url}"

        if ext in _BINARY_EXT:
            # Don't fetch binaries as text; reachability of a sensitive-looking binary
            # file is still worth flagging, capped conservatively.
            return Finding(
                title=f"Reachable — binary file not content-verified: {leaf}",
                description=f"'{url}' is reachable (HTTP {status}) and looks sensitive by name, but binary files are not fetched/verified as text.",
                severity=Severity.LOW,
                target=host_target,
                tool="revenant-crawl:exposure-detector",
                endpoint=url,
                evidence=base_evidence,
                verified=False,
            )

        snippet, fetch_ok = self._fetch_snippet(url)
        if not fetch_ok:
            return Finding(
                title=f"Reachable — content unverified: {leaf}",
                description=f"'{url}' is reachable (HTTP {status}) and looks sensitive by name, but the body could not be fetched for verification.",
                severity=Severity.LOW,
                target=host_target,
                tool="revenant-crawl:exposure-detector",
                endpoint=url,
                evidence=base_evidence,
                verified=False,
            )

        if is_soft_404(snippet) or not snippet.strip():
            return Finding(
                title=f"Empty / soft-404 response: {leaf}",
                description=f"'{url}' returned HTTP {status} but the body is empty or an HTML error page — not an actual data exposure.",
                severity=Severity.INFO,
                target=host_target,
                tool="revenant-crawl:exposure-detector",
                endpoint=url,
                evidence=f"{base_evidence}\nSnippet: {redact(snippet[:200])}",
                verified=True,
                verified_valid=False,
            )

        found_credential = has_credential(snippet)
        found_pii = has_pii(snippet)

        if found_credential:
            severity, title, cat = Severity.CRITICAL, f"Credential Material Exposed: {leaf}", "Exposed credentials / secret material"
        elif found_pii:
            severity, title, cat = Severity.HIGH, f"Possible PII Exposed: {leaf}", "Exposed PII-shaped data"
        else:
            severity, title, cat = Severity.MEDIUM, f"Sensitive File Reachable With Readable Content: {leaf}", "Exposed internal document"

        return Finding(
            title=title,
            description=(
                f"{cat}. The file '{leaf}' is reachable without authentication at {url} "
                f"and its fetched content {'contains a credential/PII pattern' if (found_credential or found_pii) else 'was readable but no credential/PII pattern was confirmed'}."
            ),
            severity=severity,
            target=host_target,
            tool="revenant-crawl:exposure-detector",
            cwe="CWE-200",
            owasp_category="A01:2021 - Broken Access Control",
            endpoint=url,
            secret_type="credential-file" if found_credential else ("pii" if found_pii else "document"),
            evidence=f"{base_evidence}\nRedacted snippet (first 200 chars): {redact(snippet[:200])}",
            reproduction_steps=f"Request the URL directly with no credentials:\n  curl -s '{url}'",
            remediation=(
                "Remove the file from the web root or place it behind authentication / "
                "an allow-list. Rotate any credentials or secrets it exposed, and audit "
                "access logs for prior downloads."
            ),
            verified=True,
            verified_valid=found_credential or found_pii,
        )

    def _fetch_snippet(self, url: str) -> Tuple[str, bool]:
        try:
            resp = requests.get(url, timeout=5, stream=True)
            raw = resp.raw.read(MAX_FETCH_BYTES, decode_content=True) if hasattr(resp.raw, "read") else None
            chunk = raw if raw else resp.content[:MAX_FETCH_BYTES]
            text = chunk.decode("utf-8", errors="ignore") if isinstance(chunk, bytes) else str(chunk)
            return text, True
        except Exception:
            return "", False
