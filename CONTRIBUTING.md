# Contributing to `mainframe-ops-python`

Contributions are welcome under [LEGAL_CONTRACT.md](LEGAL_CONTRACT.md).

1. **Mature Wheels & Full-Word Identifiers:** Build on FastAPI, SQLAlchemy, `cryptography`, `webauthn`, `runpod`, and `asn1tools` with descriptive full-word identifiers (`0` hand-rolled HTTP servers or codecs).
2. **Pre-Submit Verification:**
   ```bash
   python3 -m pip install -e ".[development]"
   pytest -v
   open-contract-verifier check-publish-readiness --repo-root .
   python3 guards/verify_clean_repository_perimeter.py .
   ```
