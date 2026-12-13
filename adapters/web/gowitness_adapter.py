"""
REVENANT — GoWitness Tool Adapter
Headless-Chrome visual recon: captures a screenshot of a discovered endpoint so an
operator can see what's actually rendered (login pages, admin panels, error pages,
tech-stack tells) without manually opening every URL.

GoWitness needs a real headless-Chrome/Chromium runtime, so there is no meaningful
pure-Python fallback (unlike JSluice/Katana). When the binary isn't installed this
adapter degrades gracefully: it returns cleanly with a note, never an error, and
never blocks the rest of the scan — mirroring the native-fuzzer / LLM-fallback
pattern required by AGENTS.md.
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from adapters.base import AdapterResult, BaseAdapter
from control_plane.schemas.models import Finding, HostAsset, Severity
from control_plane.schemas.scope import ScopeManifest


class GowitnessAdapter(BaseAdapter):
    """Adapter for GoWitness headless-browser screenshot capture."""

    def __init__(self, binary_override: Optional[str] = None, screenshot_dir: Optional[str] = None):
        super().__init__(
            name="gowitness",
            category="web",
            version="3.0.0+",
            binary_override=binary_override,
        )
        self.screenshot_dir = screenshot_dir

    def build_command(self, target: str, params: Dict[str, Any]) -> List[str]:
        out_dir = params.get("screenshot_dir") or self.screenshot_dir or "evidence/screenshots"
        return [
            self.binary_path or "gowitness",
            "scan", "single",
            "--url", target,
            "--screenshot-path", out_dir,
            "--no-http",
        ]

    def parse_output(
        self, stdout: str, stderr: str, target: str
    ) -> Tuple[List[Finding], List[HostAsset]]:
        return [], []

    def run(
        self,
        target: str,
        scope: ScopeManifest,
        params: Optional[Dict[str, Any]] = None,
        timeout_seconds: int = 60,
    ) -> AdapterResult:
        params = params or {}
        self.validate_target_scope(target, scope)

        if not self.is_installed():
            # Graceful skip — not an error. REVENANT keeps working without this tool;
            # the operator just doesn't get a screenshot for this run.
            return AdapterResult(
                tool_name=self.name,
                target=target,
                exit_code=0,
                duration_seconds=0.0,
                raw_stdout=(
                    "GoWitness is not installed; visual recon screenshot skipped for "
                    f"'{target}'. Install gowitness (https://github.com/sensepost/gowitness) "
                    "to enable screenshot capture."
                ),
            )

        out_dir = params.get("screenshot_dir") or self.screenshot_dir or "evidence/screenshots"
        Path(out_dir).mkdir(parents=True, exist_ok=True)
        cmd = self.build_command(target, {**params, "screenshot_dir": out_dir})

        try:
            before = {p.name for p in Path(out_dir).glob("*.png")}
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout_seconds, check=False,
            )
            after = {p.name for p in Path(out_dir).glob("*.png")}
            new_files = after - before
            screenshot_path = str(Path(out_dir) / sorted(new_files)[0]) if new_files else None
        except Exception as e:
            return AdapterResult(
                tool_name=self.name,
                target=target,
                exit_code=1,
                error=f"GoWitness execution error: {e}",
            )

        findings: List[Finding] = []
        asset = None
        if screenshot_path:
            findings.append(
                Finding(
                    title="Visual Recon Screenshot Captured",
                    description=f"GoWitness captured a screenshot of '{target}' for manual visual review.",
                    severity=Severity.INFO,
                    target=target,
                    tool=self.name,
                    endpoint=target,
                    evidence=f"Screenshot saved to: {screenshot_path}",
                    verified=True,
                )
            )
            asset = HostAsset(
                hostname=self._hostname_of(target),
                metadata={"source": "gowitness", "screenshot_path": screenshot_path},
            )

        return AdapterResult(
            tool_name=self.name,
            target=target,
            exit_code=proc.returncode,
            findings=findings,
            discovered_assets=[asset] if asset else [],
            raw_stdout=proc.stdout,
            raw_stderr=proc.stderr,
        )

    def _hostname_of(self, url: str) -> str:
        import urllib.parse
        return urllib.parse.urlparse(url).hostname or url
