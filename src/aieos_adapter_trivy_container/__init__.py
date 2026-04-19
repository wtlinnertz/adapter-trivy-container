"""AIEOS adapter: security.container-scan via trivy.

Invokes `trivy image --format json <image-ref>` and normalizes the output
to the AIEOS CycloneDX 1.6 findings subset. trivy can emit CycloneDX
directly (`--format cyclonedx`), but its shape differs from the AIEOS
subset (wraps vulnerabilities in a nested dependencies structure); the
adapter prefers the native JSON format and normalizes explicitly.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from typing import Any

__version__ = "1.0.0"

# trivy severity strings -> AIEOS severity
_TRIVY_TO_AIEOS = {
    "UNKNOWN": "none",
    "LOW": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
}


@dataclass
class AdapterResult:
    findings: dict[str, Any] | None
    evidence: list[str]
    exit_code: int


class TrivyContainerAdapter:
    def __init__(self, trivy_binary: str = "trivy") -> None:
        self._trivy = trivy_binary

    def execute(self, inputs: dict[str, Any]) -> AdapterResult:
        image_ref = inputs["image_ref"]
        cmd = [self._trivy, "image", "--format", "json", "--quiet", image_ref]
        if "severity_threshold" in inputs:
            cmd.extend(["--severity", inputs["severity_threshold"].upper()])
        if "ignore_list" in inputs:
            cmd.extend(["--ignorefile", inputs["ignore_list"]])

        try:
            proc = subprocess.run(cmd, check=False, capture_output=True, text=True)
        except FileNotFoundError:
            return AdapterResult(
                findings=None,
                evidence=["exit-code:127", "stderr:trivy not on $PATH"],
                exit_code=127,
            )

        if not proc.stdout.strip():
            return AdapterResult(
                findings=None,
                evidence=[
                    f"exit-code:{proc.returncode}",
                    "stderr:" + (proc.stderr[:500] or ""),
                ],
                exit_code=proc.returncode if proc.returncode != 0 else 3,
            )

        try:
            raw = json.loads(proc.stdout)
        except json.JSONDecodeError as exc:
            return AdapterResult(
                findings=None,
                evidence=[f"exit-code:{proc.returncode}", f"stderr:json: {exc}"],
                exit_code=3,
            )

        findings = normalize_trivy_to_cyclonedx(raw, image_ref)
        return AdapterResult(
            findings=findings,
            evidence=[
                "cyclonedx-findings:inline",
                f"image-ref:{image_ref}",
                f"vuln-count:{len(findings['vulnerabilities'])}",
                f"exit-code:{proc.returncode}",
            ],
            exit_code=0,
        )


def normalize_trivy_to_cyclonedx(trivy_doc: dict[str, Any], image_ref: str) -> dict[str, Any]:
    """Flatten trivy's Results[] into AIEOS CycloneDX findings shape."""
    vulnerabilities: list[dict[str, Any]] = []
    for result in trivy_doc.get("Results", []) or []:
        for v in result.get("Vulnerabilities", []) or []:
            score = _extract_cvss_score(v)
            sev = _TRIVY_TO_AIEOS.get(str(v.get("Severity", "")).upper(), "medium")
            ref = v.get("PkgIdentifier", {}).get("PURL") or (
                f"{v.get('PkgName', '?')}@{v.get('InstalledVersion', '?')}"
            )
            vulnerabilities.append(
                {
                    "id": v.get("VulnerabilityID", "UNKNOWN"),
                    "source": {"name": v.get("DataSource", {}).get("Name", "trivy")},
                    "ratings": [{"method": "CVSSv31", "score": score, "severity": sev}],
                    "affects": [{"ref": ref}],
                }
            )
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:aieos:trivy:{image_ref}",
        "vulnerabilities": vulnerabilities,
    }


def _extract_cvss_score(vuln: dict[str, Any]) -> float:
    """Trivy reports CVSS scores under CVSS.{vendor}.V3Score. Pick the max."""
    best = 0.0
    cvss = vuln.get("CVSS", {}) or {}
    for _vendor, scores in cvss.items():
        v3 = scores.get("V3Score")
        if isinstance(v3, (int, float)):
            best = max(best, float(v3))
    return best
