"""
Tests for the JSluice and GoWitness adapters, and their wiring into CrawlAgent.
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from adapters.web.gowitness_adapter import GowitnessAdapter
from adapters.web.jsluice_adapter import JsluiceAdapter
from control_plane.schemas.models import EndpointInfo, HostAsset, Severity
from control_plane.schemas.scope import ScopeManifest


@pytest.fixture
def lab_scope() -> ScopeManifest:
    return ScopeManifest(allowed_domains=["lab.local", "127.0.0.1", "localhost"])


class TestJsluiceAdapter:
    def test_native_fallback_mines_secret_and_endpoints(self, lab_scope):
        adapter = JsluiceAdapter()
        js_body = (
            "const cfg = { password: 'sup3rSecretValue', };\n"
            "fetch('/api/internal/users');\n"
            "fetch('/api/v2/admin/export');\n"
        )

        with patch.object(JsluiceAdapter, "is_installed", return_value=False), \
             patch.object(adapter, "_fetch_js", return_value=(js_body, True)):
            res = adapter.run("http://127.0.0.1:3000/assets/main.js", lab_scope)

        titles = [f.title for f in res.findings]
        assert any("Credential" in t for t in titles)
        assert any("Hidden API Surface" in t for t in titles)

        # Mined endpoints should be returned as a discovered asset for DAST to fuzz.
        assert len(res.discovered_assets) == 1
        mined_urls = {ep.url for ep in res.discovered_assets[0].endpoints}
        assert "/api/internal/users" in mined_urls
        assert "/api/v2/admin/export" in mined_urls

    def test_native_fallback_redacts_secret_in_evidence(self, lab_scope):
        adapter = JsluiceAdapter()
        js_body = "const pwd = 'TotallyRealSecret123';"

        with patch.object(JsluiceAdapter, "is_installed", return_value=False), \
             patch.object(adapter, "_fetch_js", return_value=(js_body, True)):
            res = adapter.run("http://127.0.0.1:3000/app.js", lab_scope)

        secret_finding = next(f for f in res.findings if f.severity == Severity.CRITICAL)
        assert "TotallyRealSecret123" not in secret_finding.evidence

    def test_unreachable_bundle_returns_no_findings(self, lab_scope):
        adapter = JsluiceAdapter()
        with patch.object(adapter, "_fetch_js", return_value=("", False)):
            res = adapter.run("http://127.0.0.1:3000/missing.js", lab_scope)
        assert res.findings == []
        assert res.discovered_assets == []

    def test_scope_enforcement(self):
        adapter = JsluiceAdapter()
        manifest = ScopeManifest(allowed_domains=["lab.local"])
        from control_plane.schemas.scope import ScopeViolationError
        with pytest.raises(ScopeViolationError):
            adapter.run("https://attacker.org/app.js", manifest)


class TestGowitnessAdapter:
    def test_graceful_skip_when_not_installed(self, lab_scope):
        adapter = GowitnessAdapter()
        with patch.object(GowitnessAdapter, "is_installed", return_value=False):
            res = adapter.run("http://127.0.0.1:3000", lab_scope)

        assert res.exit_code == 0
        assert res.error is None
        assert "not installed" in res.raw_stdout.lower()
        assert res.findings == []

    def test_scope_enforcement(self):
        adapter = GowitnessAdapter()
        manifest = ScopeManifest(allowed_domains=["lab.local"])
        from control_plane.schemas.scope import ScopeViolationError
        with pytest.raises(ScopeViolationError):
            adapter.run("https://attacker.org", manifest)
