# Security Policy — `mainframe-ops-python`

1. **Zero-Plaintext Passkey Vault (`AES-256-GCM` + `ASN.1 DER`):** Secrets are sealed under a 32-byte Key-Encryption Key derived via `HKDF-SHA-256` from WebAuthn Level 3 PRF output (`AAD = secretIdentifier:secretScope`). Zero plaintext tokens ever touch SQLite, PostgreSQL, or application logs.
2. **Constrained `pathlen:0, serverAuth` Pod PKI:** `issue_constrained_pod_server_only_intermediate` mints an intermediate certificate strictly bounded to `BasicConstraints(ca=True, path_length=0)` and `ExtendedKeyUsage([SERVER_AUTH])`, structurally incapable of signing `clientAuth` certificates.
3. **Closed-Contract Broker & `5s` Plugin Circuit Breaker:** Third-party plugins never receive `DATABASE_URL` or vault keys; Tier-2 Unix-socket plugins are bounded by a 5-second timeout and `64 KiB` frame cap.

Report vulnerabilities via a GitHub Security Advisory on this repository with zero live secrets.
