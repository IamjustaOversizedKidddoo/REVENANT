"""Regression test for root-cause finding deduplication in ReportGenerator.

A DAST fuzzer that re-confirms the same unescaped-output sink on every
query-string variant a crawler discovered must not inflate the report's
finding count — one vulnerable code path is one finding, with an instance
count, not N findings.
"""
from __future__ import annotations

from control_plane.schemas.models import Finding, HostAsset, Severity
from reporting.generator import ReportGenerator


def _xss_finding(param: str, id_value: str) -> Finding:
    url = f"https://example.test/view_source.php?id={id_value}&security=low"
    return Finding(
        title=f"Reflected Cross-Site Scripting (XSS) in Parameter '{param}'",
        description=f"Unescaped reflection of script payload in parameter '{param}' on endpoint '{url}'.",
        severity=Severity.HIGH,
        target=url,
        tool="dast-fuzzer",
        cwe="CWE-79",
        endpoint=f"{url}?{param}=",
    )


def test_same_sink_different_query_values_collapse_to_one_finding():
    findings = [_xss_finding("id", v) for v in ("sqli", "xss_r", "upload", "csrf")] + [
        _xss_finding("security", v) for v in ("sqli", "xss_r", "upload")
    ]
    gen = ReportGenerator(
        campaign_id="test",
        target="https://example.test",
        assets=[HostAsset(hostname="example.test")],
        findings=findings,
    )
    # 4 'id' instances -> 1 finding, 3 'security' instances -> 1 finding.
    assert len(gen.findings) == 2
    by_param = {f.title.split("'")[1]: f for f in gen.findings}
    assert by_param["id"].instance_count == 4
    assert by_param["security"].instance_count == 3
    assert "4 endpoints" in by_param["id"].evidence
    assert "root-cause finding" in by_param["id"].evidence


def test_distinct_sinks_are_not_merged():
    findings = [
        _xss_finding("id", "sqli"),
        Finding(
            title="Reflected Cross-Site Scripting (XSS) in Parameter 'include'",
            description="Unescaped reflection in csp page.",
            severity=Severity.HIGH,
            target="https://example.test/csp/?include=",
            tool="dast-fuzzer",
            cwe="CWE-79",
            endpoint="https://example.test/csp/?include=",
        ),
    ]
    gen = ReportGenerator(
        campaign_id="test",
        target="https://example.test",
        assets=[HostAsset(hostname="example.test")],
        findings=findings,
    )
    assert len(gen.findings) == 2
    assert all(f.instance_count == 1 for f in gen.findings)
