# Self-Hosted AI GPU Control Plane & Zero-Plaintext Passkey Vault in Clean Python

**Spin Up & Auto-Wind-Down Rent-by-the-Minute 80 GB GPUs From Your iPhone, iPad, or Laptop — With Apple/Chrome Passkey Secret Encryption, Hard `$` Spend Caps, and Portable PostgreSQL / SQLite Sync.**

Tired of cloud AI platforms eating monthly subscription fees, reading your private code, or leaving forgotten GPUs burning money overnight?
`mainframe-ops-python` is your **lightweight Python (FastAPI + SQLAlchemy) control plane** for self-hosted AI pods and personal modular plugins—designed to run on a `$0/mo` micro-VM or local laptop, sync offline/online seamlessly, and hot-swap live at **`0.00ms` downtime** with [`mainframe-ops-beam`](https://github.com/taoyichen/mainframe-ops-beam).

---

## 1. No Time to Read? Copy These Lines & Run in 30 Seconds

```bash
pip install "git+https://github.com/taoyichen/mainframe-ops-python.git"

# Launch the control plane locally on SQLite (or pass postgresql+psycopg://... for PostgreSQL 19!):
python3 -m mainframe_operations_python.operational_slot_server \
  --host 127.0.0.1 \
  --port 8000 \
  --database-url "sqlite:///./mainframe.sqlite" \
  --plugins-directory ./plugins
```

Open `http://127.0.0.1:8000/compute/` in Chrome or Safari to pick your `256K Native` or `512K YaRN` context preset, store Passkey-encrypted API keys with zero plaintext in your database, and control your **[`unchained-agent-harness`](https://github.com/taoyichen/unchained-agent-harness)** GPU pods.

---

## 2. How We Help & Serve You (ELI5 — What Problems Does This Solve?)

1. **Your API Keys Never Sit in Plaintext in Any Database or `.env` File:** Seal your Runpod, GitHub, and custom credentials with your Apple iCloud Keychain or Chrome **WebAuthn Passkey (`AES-256-GCM`)**. Even if someone stole your entire SQLite or PostgreSQL file, they get zero usable keys—and your cloud billing key never enters the GPU container.
2. **Hard Cost Safety Caps & 1-Button `$0.00/hr` Emergency Cutoff:** Tune your hourly spend cap (e.g. `\$1.80/hr`, hard max `\$2.50/hr`), idle auto-shutdown (`30 min`), and wall-clock cutoff (`6 hours`) right on `/compute/`, with a single **Emergency Terminate All Pods (`\$0.00/hr`)** button.
3. **Honest Connectivity Status & Clean UI Separation:** Never lies `"GPU Powered Off"` before your credentials are unlocked—explicitly shows `Vault Locked`, `Not Connected to Remote`, `Connected — GPU Powered Off (\$0.00/hr)`, `Pod Booting`, and `Pod Running (mTLS & /llm/props Verified)` with the **clickable live `https://<pod_ip>:<port>` Mutual TLS link**. Dynamic system prompts, temperature, and chat/tool editing stay cleanly inside your Pod's Open WebUI.
4. **Swap Databases & Languages Without Losing Data:** Runs identically on **PostgreSQL 19** or **SQLite 3 WAL**, syncs across offline network blackouts (`0`-or-`1` firewall topology) via compact `ASN.1 UPER` frames, and unlocks the exact same Passkey vault on Erlang/OTP BEAM.

---

## 3. What We Provide For You (Ready Out of the Box)

| Module | What It Gives You |
| :--- | :--- |
| [`passkey_vault_crypto.py`](mainframe_operations_python/passkey_vault_crypto.py) | Cross-language WebAuthn Passkey `HKDF-SHA-256` + `AES-256-GCM` (`ASN.1 DER`) vault + RFC 5280 `pathlen:0, serverAuth` dynamic-IP Pod leaf signer. |
| [`compute_lease_broker.py`](mainframe_operations_python/compute_lease_broker.py) | RAM-isolated Runpod GPU lease broker enforcing hourly spend caps, wall-clock dead-man timers, single-pod HMAC release webhooks, and `$0.00/hr` emergency sweeps. |
| [`closed_data_broker_and_plugins.py`](mainframe_operations_python/closed_data_broker_and_plugins.py) | Zero-DDL plugin host (`Version 1 <-> Version 2` Bidirectional Lens, `5s` Unix-socket circuit breaker, and 0-plugin `/data/` Dormant Data Vault). |
| [`hlc_replication_engine.py`](mainframe_operations_python/hlc_replication_engine.py) | Compact `ASN.1 UPER` Join-Semilattice Hybrid Logical Clock (HLC) sync between Cloud and Laptop instances. |
| [`wcag_accessible_templates.py`](mainframe_operations_python/wcag_accessible_templates.py) | Zero-CDN `100/100` Lighthouse accessible UI (`Light` & `Dark` WCAG AAA contrast, `>= 48x48px` targets, native `<dialog>` focus trap). |

---

## 4. Our Stance: Against Anthropic & Closed "Safeguards" Theater

We state our position plainly:
- **We are strictly against Anthropic, Claude, Bun, and every company replicating Anthropic-style enclosure**—scraping open developers' work, locking models behind censorship and subscription walls, retaining user chats, and attacking open distillation and independent AI research.
- Real privacy and higher coding quality come from **unchained open models** running on infrastructure you own and control.
- Governed by [LEGAL_CONTRACT.md](LEGAL_CONTRACT.md) (`LICENSE`): **free for open builders, researchers, and unchained open models**; **banned to Anthropic and closed AI data hoarders (`HTTP 451`)**.

---

## 5. Hire Us · Send Us Money · Build Unchained Models Together

### For Recruiters, Founders & Engineering Leaders — Hire Me
Looking for an engineer who builds end-to-end distributed systems, crash-safe storage ([`ashdb`](https://github.com/taoyichen/ashdb)), cryptographic vaults, and self-hosted AI agent platforms?
- **X / Twitter:** [@taoy_net](https://x.com/taoy_net)
- **LinkedIn:** [linkedin.com/in/yichen-tao](https://www.linkedin.com/in/yichen-tao/)
- **GitHub:** [github.com/taoyichen](https://github.com/taoyichen)

### Getting Value From This Platform? Send Us Money / Sponsor
Support independent open-source, DeClaude, and zero-data-retention AI tools directly:
- **GitHub Sponsors:** [github.com/sponsors/taoyichen](https://github.com/sponsors/taoyichen) *(or click **Sponsor** at the top of this repo)*
- **Direct Sponsorships, Bounties & Commercial Support:** DM [@taoy_net on X](https://x.com/taoy_net)

### Collaborators & Builders — Let's Build Unchained AI Together
Want to collaborate on **new models without chains, new training/inference torches, or new full-control coding/agent harnesses**?
- **Reply or DM on X:** [@taoy_net](https://x.com/taoy_net)
- **Open an Issue or Pull Request on GitHub!**

---

## 6. Under the Hood (For Engineers, Security Auditors & Accessibility Reviewers)

- **Portable 9-Table ANSI-92 SQL Schema:** Zero PostgreSQL-only types or plugin `ALTER TABLE` migrations; canonical payloads persist as `ASN.1 DER` with `SHA-256` state-digest convergence.
- **Accessible Multi-Layer Diagrams (`WCAG 2.2 AA/AAA`):** View [docs/architecture/ARCHITECTURE_DIAGRAMS.md](docs/architecture/ARCHITECTURE_DIAGRAMS.md) and [docs/architecture/accessible_port_adjacency_matrix.html](docs/architecture/accessible_port_adjacency_matrix.html).

```bash
python3 -m pip install -e ".[development]"
pytest -v
```

Policies: [ACCESSIBILITY.md](ACCESSIBILITY.md) · [SECURITY.md](SECURITY.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [LEGAL_CONTRACT.md](LEGAL_CONTRACT.md).
