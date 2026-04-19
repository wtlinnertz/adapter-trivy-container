# adapter-trivy-container

AIEOS adapter: `security.container-scan` via trivy. Normalizes trivy's
native JSON output to the AIEOS CycloneDX 1.6 findings subset with CVSSv31
ratings and AIEOS severity vocabulary.

```bash
pip install -e '.[dev]' && pytest
```

MIT.
