# MAPPING — adapter-trivy-container

## Tool

`trivy image --format json --quiet <image-ref>` with optional `--severity`
and `--ignorefile`.

## Normalization

Trivy reports vulnerabilities under `Results[].Vulnerabilities[]` with
per-vendor CVSS scores. The adapter:

- Flattens into a CycloneDX 1.6 findings vulnerabilities[] array.
- Takes the MAX CVSS V3Score across vendors (NVD, Red Hat, Debian, etc.)
  as the canonical score. This is intentional — AIEOS's severity
  thresholds are applied against the most conservative finding.
- Maps trivy's severity strings (UNKNOWN/LOW/MEDIUM/HIGH/CRITICAL) to
  AIEOS's vocabulary (none/low/medium/high/critical). UNKNOWN -> none
  (not medium); unrecognized strings fall through to medium.
- Uses PkgIdentifier.PURL as the affects.ref where available, else
  `<PkgName>@<InstalledVersion>`.

## Evidence

`cyclonedx-findings:inline`, `image-ref:<ref>`, `vuln-count:<N>`,
`exit-code:<N>`.

## Exit code

0 on parsed output; 127 binary missing; 3 malformed JSON or zero-exit
empty output.
