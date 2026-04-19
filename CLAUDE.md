# AIEOS Adapter — security.container-scan via trivy

Claims: `security.container-scan` at 1.0.0. Findings schema:
`findings/schemas/cyclonedx-1.6-findings.schema.json`.

Inputs: image_ref (required), severity_threshold, ignore_list (optional).
Unit tests mock subprocess. Real conformance requires trivy on $PATH.
