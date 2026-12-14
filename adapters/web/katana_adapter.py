"""
REVENANT — Katana Crawler Tool Adapter
Deep recursive web crawling, endpoint discovery, HTML form extraction,
and parameter surface mapping for web applications and APIs.
Dual-mode engine: executes Katana CLI when available with automatic fallback
to high-performance native asynchronous/recursive DOM & link crawler.
"""

from __future__ import annotations

import json
import logging
import re
import socket
import urllib.parse
from html.parser import HTMLParser
from typing import Any, Dict, List, Optional, Set, Tuple

import requests

from adapters.base import AdapterResult, BaseAdapter
from adapters.api.openapi_discovery import discover_api_endpoints
from control_plane.schemas.models import EndpointInfo, Finding, HostAsset, Severity
from control_plane.schemas.scope import ScopeEngine, ScopeManifest

# Markers that a page is a client-rendered SPA shell (its real routes/endpoints
# are built by JavaScript at runtime, so link-scraping finds only JS bundles).
_SPA_MARKERS = (
    "ng-version",            # Angular
    "<app-root",             # Angular
    "data-reactroot",        # React
    "__next_data__",         # Next.js
    "window.__nuxt__",       # Nuxt
    "id=\"root\"></div>",    # generic React/Vue mount
    "id=\"app\"></div>",     # generic Vue mount
)
_SPA_BUNDLE_HINTS = ("runtime.js", "polyfills.js", "vendor.js", "main.js", "main.bundle.js")

# Common REST endpoints to probe directly when a target is an SPA. Each entry is
# (path, method); login-style paths are registered as POST so the DAST fuzzer
# sends a JSON body.
_SPA_API_PROBES = (
    ("/rest/user/login", "POST"),
    ("/rest/user/whoami", "GET"),
    ("/rest/products/search?q=test", "GET"),
    ("/api/users", "GET"),
    ("/api/login", "POST"),
    ("/graphql", "POST"),
)

logger = logging.getLogger("revenant.adapters.katana")

_LOOPBACK_HOSTNAMES = ("localhost", "127.0.0.1", "::1")


def _local_machine_ips() -> Set[str]:
    """Every address this machine answers to, so a loopback crawl can
    recognize its own LAN IP in a self-referential link and normalize it
    back to the authorized loopback host instead of tripping the scope
    guard on an address that is, in fact, the same box."""
    ips: Set[str] = set(_LOOPBACK_HOSTNAMES)
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None):
            ips.add(info[4][0])
    except Exception:
        pass
    try:
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            probe.connect(("8.8.8.8", 80))
            ips.add(probe.getsockname()[0])
        finally:
            probe.close()
    except Exception:
        pass
    return ips


def _loopback_link_normalizer(target: str):
    """Build a `(url) -> url` fixer for Rule 8 (scope honesty): when the
    authorized target is a loopback host, any discovered link whose host is
    actually this same machine (its LAN IP, picked up by an external tool
    like the real katana binary — observed under WSL2, which resolves
    "127.0.0.1" to its own VM loopback rather than the Windows host's, so it
    reports crawl records against the host's routable LAN address instead)
    is rewritten back to the authorized loopback host before scope-checking
    or being handed to the DAST fuzzer. A non-loopback target is returned
    unchanged — this never widens scope for a real remote engagement."""
    parsed_target = urllib.parse.urlparse(target if "://" in target else f"http://{target}")
    target_netloc = parsed_target.netloc
    is_loopback = (parsed_target.hostname or "").lower() in _LOOPBACK_HOSTNAMES
    local_ips = _local_machine_ips() if is_loopback else set()

    def _fix(link: str) -> str:
        if not is_loopback or not link:
            return link
        parsed_link = urllib.parse.urlparse(link)
        if parsed_link.hostname and parsed_link.hostname.lower() in local_ips:
            return urllib.parse.urlunparse(parsed_link._replace(netloc=target_netloc))
        return link

    return _fix


class _HTMLFormAndLinkParser(HTMLParser):
    """HTML parser to extract hyperlinks, forms, inputs, and script sources."""

    def __init__(self, base_url: str):
        super().__init__()
        self.base_url = base_url
        self.links: Set[str] = set()
        self.forms: List[Dict[str, Any]] = []
        self._current_form: Optional[Dict[str, Any]] = None

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]):
        attr_dict = {k.lower(): (v or "") for k, v in attrs}

        # 1. Extract Links (a, link, iframe)
        if tag in ["a", "link", "iframe"]:
            href = attr_dict.get("href") or attr_dict.get("src")
            if href:
                resolved = urllib.parse.urljoin(self.base_url, href.strip())
                self.links.add(resolved)

        # 2. Extract Script Sources
        elif tag == "script":
            src = attr_dict.get("src")
            if src:
                resolved = urllib.parse.urljoin(self.base_url, src.strip())
                self.links.add(resolved)

        # 3. Extract Forms and Form Inputs
        elif tag == "form":
            action = attr_dict.get("action", "")
            method = attr_dict.get("method", "GET").upper()
            resolved_action = urllib.parse.urljoin(self.base_url, action.strip()) if action else self.base_url
            self._current_form = {
                "action": resolved_action,
                "method": method,
                "inputs": [],
            }

        elif tag in ["input", "textarea", "select"] and self._current_form is not None:
            name = attr_dict.get("name")
            if name:
                self._current_form["inputs"].append({
                    "name": name,
                    "type": attr_dict.get("type", "text"),
                    "value": attr_dict.get("value", ""),
                })

    def handle_endtag(self, tag: str):
        if tag == "form" and self._current_form is not None:
            self.forms.append(self._current_form)
            self._current_form = None


class KatanaAdapter(BaseAdapter):
    """Adapter for Katana deep crawler and dynamic endpoint mapping engine."""

    def __init__(self, binary_override: Optional[str] = None, use_wsl: bool = False):
        super().__init__(
            name="katana",
            category="web",
            version="1.7.0",
            binary_override=binary_override,
            use_wsl=use_wsl,
        )

    def is_installed(self) -> bool:
        if self.use_wsl:
            return True
        return self.binary_path is not None

    def build_command(self, target: str, params: Dict[str, Any]) -> List[str]:
        cmd = [
            self.binary_path or "katana",
            "-u", target,
            "-j",                    # JSON-lines output
            "-jc",                   # JavaScript crawling
            "-d", str(params.get("depth", 3)),
            "-ct", f"{params.get('timeout', 10)}s",
            "-silent",
            "-aff",                  # Automatic form-fill simulation
            "-duc",                  # Disable update check
        ]
        if params.get("no_color", True):
            cmd.append("-nc")
        return cmd

    def run(
        self,
        target: str,
        scope: ScopeManifest,
        params: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 300,
    ) -> AdapterResult:
        params = params or {}

        # 1. Layer 3 Scope Enforcement Gate
        self.validate_target_scope(target, scope)

        # 2. Try official Katana binary (WSL2 Linux or native)
        if self.is_installed():
            try:
                res = super().run(target, scope, params=params, timeout_seconds=timeout_seconds)
                if res.exit_code == 0 and res.discovered_assets:
                    return res
            except Exception as e:
                logger.debug(f"Katana binary invocation fallback: {e}")

        # 3. Fallback to resilient native crawler
        if not self.is_installed():
            logger.warning(
                "Katana binary not found on PATH — using the weaker native crawler "
                "(no real JavaScript rendering). Install katana + chromium in this "
                "environment for full SPA coverage (see scripts/install-kali-tools.sh)."
            )
        return self._run_builtin_crawler(target, scope, params)

    def parse_output(
        self, stdout: str, stderr: str, target: str
    ) -> Tuple[List[Finding], List[HostAsset]]:
        """Parse Katana JSON-lines crawl records into HostAsset and EndpointInfo models."""
        endpoints: List[EndpointInfo] = []
        findings: List[Finding] = []
        parsed_target = urllib.parse.urlparse(target)
        host = parsed_target.hostname or target
        normalize_link = _loopback_link_normalizer(target)

        for line in stdout.strip().splitlines():
            line = line.strip()
            if not line or not line.startswith("{"):
                continue

            try:
                data = json.loads(line)
            except json.JSONDecodeError:
                continue

            req_data = data.get("request", {})
            url = normalize_link(req_data.get("endpoint") or data.get("url") or "")
            if not url:
                continue

            method = req_data.get("method") or data.get("method") or "GET"
            resp_data = data.get("response", {})
            status_code = resp_data.get("status_code")
            headers = resp_data.get("headers", {})
            content_type = headers.get("content_type") or headers.get("content-type")

            # Extract URL query parameters
            parsed_url = urllib.parse.urlparse(url)
            query_params = list(urllib.parse.parse_qs(parsed_url.query).keys())

            # Extract forms from JSON record or response body
            forms = data.get("forms") or req_data.get("forms") or []
            body = resp_data.get("body", "")
            if body and "form" in body.lower():
                parser = _HTMLFormAndLinkParser(base_url=url)
                try:
                    parser.feed(body)
                    forms.extend(parser.forms)
                except Exception:
                    pass

            endpoints.append(
                EndpointInfo(
                    url=url,
                    method=method.upper(),
                    status_code=status_code,
                    content_type=content_type,
                    headers=headers if isinstance(headers, dict) else {},
                    parameters=query_params,
                    forms=forms,
                )
            )

        # Ensure forms are extracted from the target page if Katana JSON didn't include them
        if endpoints and not any(ep.forms for ep in endpoints):
            try:
                resp = requests.get(target, timeout=5)
                if "html" in resp.headers.get("Content-Type", ""):
                    parser = _HTMLFormAndLinkParser(base_url=target)
                    parser.feed(resp.text)
                    if parser.forms:
                        endpoints[0].forms = parser.forms
            except Exception:
                pass

        # A form's action is its own attack-surface endpoint (the DAST fuzzer
        # posts to it directly), not just a sub-record of the page that linked
        # to it. Surface each one as a standalone EndpointInfo so it shows up
        # in the flattened endpoint list exactly as the native crawler already
        # does, instead of being reachable only by digging into ep.forms.
        existing_urls = {ep.url for ep in endpoints}
        for ep in list(endpoints):
            for form in ep.forms:
                action = normalize_link(form.get("action") or ep.url)
                if action in existing_urls:
                    continue
                form_params = [i["name"] for i in form.get("inputs", []) if i.get("name")]
                endpoints.append(
                    EndpointInfo(
                        url=action,
                        method=form.get("method", "GET").upper(),
                        parameters=form_params,
                        forms=[form],
                    )
                )
                existing_urls.add(action)

        asset = HostAsset(
            hostname=host,
            endpoints=endpoints,
            metadata={"source": "katana", "crawled_urls_count": len(endpoints)},
        )
        return findings, [asset] if endpoints else []

    def _run_builtin_crawler(
        self,
        target: str,
        scope: ScopeManifest,
        params: Dict[str, Any],
    ) -> AdapterResult:
        """
        Native recursive web crawler with HTML form extraction, link resolution,
        and Layer 3 scope boundary enforcement per hop.
        """
        scope_engine = ScopeEngine(scope)
        max_depth = int(params.get("depth", 3))
        max_pages = int(params.get("max_pages", 40))
        timeout = int(params.get("timeout", 5))

        normalized_target = target if "://" in target else f"http://{target}"
        visited_urls: Set[str] = set()
        queue: List[Tuple[str, int]] = [(normalized_target, 0)]

        discovered_endpoints: Dict[str, EndpointInfo] = {}
        findings: List[Finding] = []
        root_html: str = ""

        _normalize_self_referential_link = _loopback_link_normalizer(normalized_target)

        headers = {
            "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) REVENANT-Katana-Crawler/1.0",
            "Accept": "text/html,application/xhtml+xml,application/json,*/*",
        }

        while queue and len(visited_urls) < max_pages:
            current_url, depth = queue.pop(0)
            if current_url in visited_urls:
                continue

            # Layer 3 Scope check per URL hop
            allowed, _ = scope_engine.is_allowed(current_url)
            if not allowed:
                continue

            visited_urls.add(current_url)

            fetch_url = current_url.replace("://localhost:", "://127.0.0.1:").replace("://localhost/", "://127.0.0.1/")
            try:
                resp = requests.get(fetch_url, headers=headers, timeout=timeout, allow_redirects=True)
            except Exception:
                continue

            content_type = resp.headers.get("Content-Type", "").lower()
            status_code = resp.status_code

            # Parse query parameters from current URL
            parsed_curr = urllib.parse.urlparse(current_url)
            query_params = list(urllib.parse.parse_qs(parsed_curr.query).keys())

            endpoint_info = EndpointInfo(
                url=current_url,
                method="GET",
                status_code=status_code,
                content_type=content_type,
                parameters=query_params,
                headers=dict(resp.headers),
            )

            # If response is HTML, parse links and forms
            if "html" in content_type:
                if current_url == normalized_target and not root_html:
                    root_html = resp.text
                parser = _HTMLFormAndLinkParser(base_url=current_url)
                try:
                    parser.feed(resp.text)
                except Exception:
                    pass

                # Record extracted forms
                endpoint_info.forms = parser.forms

                # Also extract parameters declared inside form inputs
                for form in parser.forms:
                    form_action = _normalize_self_referential_link(form.get("action", current_url))
                    form_method = form.get("method", "GET").upper()
                    form_params = [inp["name"] for inp in form.get("inputs", []) if inp.get("name")]

                    # Add form action as a discovered endpoint
                    if form_action not in discovered_endpoints:
                        discovered_endpoints[form_action] = EndpointInfo(
                            url=form_action,
                            method=form_method,
                            parameters=form_params,
                            forms=[form],
                        )
                    else:
                        discovered_endpoints[form_action].parameters = list(
                            set(discovered_endpoints[form_action].parameters + form_params)
                        )
                        discovered_endpoints[form_action].forms.append(form)

                # Enqueue child links if depth allows
                if depth < max_depth:
                    for link in parser.links:
                        # Normalize and clean link
                        link_clean = _normalize_self_referential_link(link.split("#")[0].strip())
                        if link_clean and link_clean not in visited_urls:
                            # Pre-check scope before queueing
                            is_in_scope, _ = scope_engine.is_allowed(link_clean)
                            if is_in_scope:
                                queue.append((link_clean, depth + 1))

            # Store current endpoint info
            discovered_endpoints[current_url] = endpoint_info

        # SPA fallback: link-scraping a client-rendered app only yields JS
        # bundles, so recover the real surface from its API schema + probes.
        spa = self._looks_like_spa(root_html, discovered_endpoints)
        if spa:
            for ep in self._probe_api_surface(normalized_target, scope, scope_engine, headers, timeout):
                existing = discovered_endpoints.get(ep.url)
                if existing is None:
                    discovered_endpoints[ep.url] = ep
                else:
                    existing.parameters = list(set(existing.parameters + ep.parameters))

        # Convert discovered endpoints into HostAsset
        parsed_target = urllib.parse.urlparse(normalized_target)
        host = parsed_target.hostname or target
        asset = HostAsset(
            hostname=host,
            endpoints=list(discovered_endpoints.values()),
            metadata={
                "source": "katana-builtin",
                "crawled_urls_count": len(discovered_endpoints),
                "forms_discovered": sum(len(ep.forms) for ep in discovered_endpoints.values()),
                "spa_detected": spa,
            },
        )

        return AdapterResult(
            tool_name=self.name,
            target=target,
            exit_code=0,
            duration_seconds=0.1,
            findings=findings,
            discovered_assets=[asset],
            raw_stdout=f"Katana crawler mapped {len(discovered_endpoints)} endpoints across {len(visited_urls)} pages"
            + (" (SPA surface recovered via API schema/probes)" if spa else ""),
        )

    def _looks_like_spa(
        self, root_html: str, discovered: Dict[str, EndpointInfo]
    ) -> bool:
        """Heuristic SPA detection: explicit framework markers, or a page whose
        only real content is JS bundles (classic link-scrape dead end)."""
        low = (root_html or "").lower()
        if any(marker in low for marker in _SPA_MARKERS):
            return True
        if any(bundle in low for bundle in _SPA_BUNDLE_HINTS):
            # A shell that references framework bundles and exposed almost no
            # non-asset endpoints is a client-rendered app.
            non_asset = [
                u for u in discovered
                if not u.lower().split("?")[0].endswith((".js", ".css", ".map", ".ico", ".png", ".svg", ".woff", ".woff2"))
            ]
            if len(non_asset) <= 2:
                return True
        return False

    def _probe_api_surface(
        self,
        base_url: str,
        scope: ScopeManifest,
        scope_engine: "ScopeEngine",
        headers: Dict[str, str],
        timeout: int,
    ) -> List[EndpointInfo]:
        """Recover an SPA's real attack surface: ingest its OpenAPI schema when
        present, then fall back to probing conventional REST endpoints. Every
        probe is scope-checked and network errors are swallowed."""
        recovered: Dict[str, EndpointInfo] = {}

        # 1. OpenAPI/Swagger schema → precise endpoints + JSON body field names.
        try:
            _spec_url, spec_endpoints = discover_api_endpoints(base_url, scope=scope, timeout=timeout)
        except Exception:
            spec_endpoints = []
        for ep in spec_endpoints:
            allowed, _ = scope_engine.is_allowed(ep.url)
            if allowed:
                recovered[ep.url] = ep

        # 2. Direct probes of conventional REST paths (reachable, non-404 only).
        parsed = urllib.parse.urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"
        for path, method in _SPA_API_PROBES:
            url = origin + path
            if url in recovered:
                continue
            allowed, _ = scope_engine.is_allowed(url)
            if not allowed:
                continue
            fetch_url = url.replace("://localhost:", "://127.0.0.1:").replace("://localhost/", "://127.0.0.1/")
            try:
                resp = requests.get(fetch_url, headers=headers, timeout=timeout, allow_redirects=True)
            except Exception:
                continue
            if resp.status_code == 404:
                continue
            clean = url.split("?")[0]
            query_params = list(urllib.parse.parse_qs(urllib.parse.urlparse(url).query).keys())
            recovered[clean] = EndpointInfo(
                url=clean,
                method=method,
                status_code=resp.status_code,
                content_type=resp.headers.get("Content-Type", ""),
                parameters=query_params,
            )
        return list(recovered.values())
