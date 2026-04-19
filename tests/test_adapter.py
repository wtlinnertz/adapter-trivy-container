"""Unit tests for adapter-trivy-container."""

from __future__ import annotations

import json
from unittest.mock import patch

from aieos_adapter_trivy_container import (
    TrivyContainerAdapter,
    _extract_cvss_score,
    normalize_trivy_to_cyclonedx,
)


class _Proc:
    def __init__(self, rc: int, stdout: str = "", stderr: str = "") -> None:
        self.returncode = rc
        self.stdout = stdout
        self.stderr = stderr


TRIVY_SAMPLE = {
    "Results": [
        {
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2024-12345",
                    "PkgName": "openssl",
                    "InstalledVersion": "1.1.1",
                    "Severity": "HIGH",
                    "CVSS": {"nvd": {"V3Score": 7.5}, "redhat": {"V3Score": 7.8}},
                    "DataSource": {"Name": "nvd"},
                    "PkgIdentifier": {"PURL": "pkg:deb/openssl@1.1.1"},
                }
            ]
        }
    ]
}


def test_extract_cvss_score_takes_max_across_vendors():
    score = _extract_cvss_score(TRIVY_SAMPLE["Results"][0]["Vulnerabilities"][0])
    assert score == 7.8


def test_extract_cvss_score_missing_returns_zero():
    assert _extract_cvss_score({}) == 0.0
    assert _extract_cvss_score({"CVSS": {"nvd": {"V2Score": 5.0}}}) == 0.0


def test_normalize_maps_severity_vocabulary():
    out = normalize_trivy_to_cyclonedx(TRIVY_SAMPLE, "ghcr.io/x:1.0")
    v = out["vulnerabilities"][0]
    assert v["id"] == "CVE-2024-12345"
    assert v["ratings"][0]["severity"] == "high"
    assert v["ratings"][0]["method"] == "CVSSv31"
    assert v["ratings"][0]["score"] == 7.8
    assert v["affects"][0]["ref"] == "pkg:deb/openssl@1.1.1"


def test_execute_happy_path():
    with patch("subprocess.run", return_value=_Proc(0, json.dumps(TRIVY_SAMPLE))):
        result = TrivyContainerAdapter().execute({"image_ref": "ghcr.io/x:1.0"})
    assert result.exit_code == 0
    assert result.findings["specVersion"] == "1.6"
    assert any("image-ref:ghcr.io/x:1.0" in e for e in result.evidence)
    assert any("vuln-count:1" in e for e in result.evidence)


def test_execute_severity_threshold_forwarded():
    captured = {}

    def _cap(cmd, **kw):
        captured["cmd"] = cmd
        return _Proc(0, json.dumps({"Results": []}))

    with patch("subprocess.run", side_effect=_cap):
        TrivyContainerAdapter().execute({"image_ref": "x:1", "severity_threshold": "high"})
    assert "--severity" in captured["cmd"]
    assert "HIGH" in captured["cmd"]


def test_execute_missing_binary():
    with patch("subprocess.run", side_effect=FileNotFoundError):
        result = TrivyContainerAdapter().execute({"image_ref": "x:1"})
    assert result.exit_code == 127


def test_execute_zero_exit_empty_output_fails():
    with patch("subprocess.run", return_value=_Proc(0, "")):
        result = TrivyContainerAdapter().execute({"image_ref": "x:1"})
    assert result.findings is None and result.exit_code == 3


def test_normalize_unknown_severity_defaults_to_medium():
    doc = {
        "Results": [
            {
                "Vulnerabilities": [
                    {
                        "VulnerabilityID": "X",
                        "Severity": "BOGUS",
                        "PkgName": "p",
                        "InstalledVersion": "1",
                    }
                ]
            }
        ]
    }
    out = normalize_trivy_to_cyclonedx(doc, "img:1")
    assert out["vulnerabilities"][0]["ratings"][0]["severity"] == "medium"
