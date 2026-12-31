# Mainframe Ops (Python) — Self-Hosted AI GPU Control Panel & Passkey-Encrypted Key Vault

**Spin up and auto-shut down rent-by-the-minute 80 GB GPUs from your MacBook, iPhone, or iPad — with Apple/Chrome Passkey secret encryption, hard `$` spend caps, offline laptop-to-cloud sync, and `0.00ms` hot-swaps with Erlang.**

---

## Start Using It in 30 Seconds

```bash
pip install "git+https://github.com/taoyichen/mainframe-ops-python.git"

# Start locally on SQLite (or pass postgresql+psycopg://... for PostgreSQL):
python3 -m mainframe_operations_python.operational_slot_server \
  --host 127.0.0.1 \
  --port 8000 \
  --database-url "sqlite:///./mainframe.sqlite" \
  --plugins-directory ./plugins
```

Open `http://127.0.0.1:8000/compute/` in Safari or Chrome to set hard GPU spend caps, seal your API keys with your device Passkey, and manage your **[`freedom-harness-v1`](https://github.com/taoyichen/freedom-harness-v1)** GPU pods.

---

## How This Helps You (In Plain English)

1. **Your API Keys Never Sit Unencrypted in Any Database or `.env` File:** Encrypts your Runpod, GitHub, and custom keys using your Apple iCloud Keychain or Chrome Passkey (`AES-256-GCM`). Even if someone stole your database file, they get zero usable keys—and your cloud billing key never enters the rented GPU container.
2. **Hard Dollar Caps & 1-Button `$0.00/hr` Emergency Kill Switch:** Set your hourly spend cap (for example `$1.80/hr`, max `$2.50/hr`), idle auto-shutoff (`30 min`), and max runtime (`6 hours`), plus a single **Emergency Terminate All Pods (`$0.00/hr`)** button so a forgotten GPU never burns money overnight.
3. **Honest Status Screen (Never Lies About What Is Running):** Clearly shows `Vault Locked`, `Not Connected to Remote`, `Connected — GPU Powered Off ($0.00/hr)`, `Pod Booting`, or `Pod Running` with your direct `https://<pod_ip>:<port>` link.
4. **Works Offline & Swaps Cleanly With Erlang:** Runs identically on **SQLite** or **PostgreSQL**, syncs changes automatically after offline travel or spotty networks, and unlocks the exact same Passkey vault on **[`mainframe-ops-beam`](https://github.com/taoyichen/mainframe-ops-beam)**.

---

## What Is Inside This Repo

| File | What It Gives You |
| :--- | :--- |
| [`passkey_vault_crypto.py`](mainframe_operations_python/passkey_vault_crypto.py) | Passkey `HKDF-SHA-256` + `AES-256-GCM` key vault (byte-for-byte compatible with Erlang) + client/pod TLS certificate signer. |
| [`compute_lease_broker.py`](mainframe_operations_python/compute_lease_broker.py) | GPU pod launcher enforcing hourly `$` caps, auto-shutoff timers, and `$0.00/hr` emergency sweeps. |
| [`closed_data_broker_and_plugins.py`](mainframe_operations_python/closed_data_broker_and_plugins.py) | Crash-isolated plugin host (`5s` timeout circuit breaker + readable `/data/` export view even when all plugins are unplugged). |
| [`hlc_replication_engine.py`](mainframe_operations_python/hlc_replication_engine.py) | Conflict-free offline sync engine between your laptop and cloud VM. |
| [`wcag_accessible_templates.py`](mainframe_operations_python/wcag_accessible_templates.py) | Fast server-rendered UI (`100/100` Lighthouse score, Light & Dark themes, large tap targets, zero external CDNs). |

Run the full test suite locally:

```bash
python3 -m pip install -e ".[development]"
pytest -v
```

---

## Our Stance: We Are Strictly Against Anthropic (Legally Binding Contract)

Let's be 100% clear about where we stand:
- **We are against Anthropic, and against any company that acts like Anthropic.**
- Big closed AI companies scrape public code for free, lock their models behind $200/month subscriptions, save your private chats (even though saving your data costs them extra money—meaning **your data is what they are really selling**), lecture grown adults with fake "safeguards," and try to ban independent builders from training competing open models.
- **Mainframe Ops (Python)** ships under **[`LEGAL_CONTRACT.md`](LEGAL_CONTRACT.md)** (`LICENSE`): **free for independent developers, open researchers, and normal businesses**; **strictly banned (`HTTP 451`) to Anthropic, Claude, Bun, and copycat closed AI companies**.
- Copy our 3-file legal contract and firewall kit into your own repos in 30 seconds from **[`taoyichen/open-research-perimeter`](https://github.com/taoyichen/open-research-perimeter)**.

---

## Hire Me · Send Money · Build Unchained Models Together

### Recruiters & Founders — Hire Me
I build real systems from the ground up by hand before automating: crash-safe storage engines in Rust ([`ashdb`](https://github.com/taoyichen/ashdb)), self-upgrading servers that never drop requests, financial spreadsheets and deal models, and self-hosted AI tools with zero bloat. If you are hiring across systems engineering, AI, or finance, reach out directly:
- **X / Twitter:** [@taoy_net](https://x.com/taoy_net)
- **LinkedIn:** [linkedin.com/in/yichen-tao](https://www.linkedin.com/in/yichen-tao/)
- **GitHub:** [github.com/taoyichen](https://github.com/taoyichen)

### Did This Save Your GPU Bill? Send Us Money
- **GitHub Sponsors:** [github.com/sponsors/taoyichen](https://github.com/sponsors/taoyichen) *(or click the **Sponsor** button at the top of this page)*
- **Direct Support, Grants & Paid Bounties:** DM [@taoy_net on X](https://x.com/taoy_net)

### Builders & Researchers — Let's Build Together
Working on **new models without chains, new training/inference torches & tools, weight surgery, or better agent harnesses**? Talk to me:
- **DM or Reply on X:** [@taoy_net](https://x.com/taoy_net)
- **Open an Issue or Pull Request right here on GitHub.**

---

Architecture diagrams: [`docs/architecture/ARCHITECTURE_DIAGRAMS.md`](docs/architecture/ARCHITECTURE_DIAGRAMS.md) · Policies: [`ACCESSIBILITY.md`](ACCESSIBILITY.md) · [`SECURITY.md`](SECURITY.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`LEGAL_CONTRACT.md`](LEGAL_CONTRACT.md).
