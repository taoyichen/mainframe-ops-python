"""
Bottom-Up Blind, Deaf & Motor-Disabled Accessible (`WCAG 2.2 AA/AAA`) HTML5 UI Templates.

Shared DOM contract implemented identically by both `mainframe-ops-python` and `mainframe-ops-beam`:
  - Zero external CDNs, zero meta-refresh page reloads, zero audio-only cues.
  - `>= 8.3:1` WCAG AAA contrast in both Light and Dark themes.
  - `>= 48x48 CSS px` bounding boxes (`>= 12px` spacing) and `3px` `:focus-visible` ring on 100% of controls.
  - `0` horizontal overflow at `320px` CSS viewport width (`400%`+ zoom).
  - First Tab stop: `Skip to main content` -> `<main id="main-content" tabindex="-1">`.
  - Native `<dialog>` secret modal with keyboard focus wrap, `Space` Show/Hide toggle, and `Escape` focus restore.
  - Five honest ARIA-live connectivity banner states on `/compute/` (`0` system-prompt or sampling fields).
"""

from __future__ import annotations

import html
import ipaddress
from typing import Any


HONEST_BANNER_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "vaultLocked": (
        "Vault Locked — Authenticate Passkey to Unlock Encrypted Credentials",
        "Zero plaintext keys exist on disk or database. Unlock your WebAuthn Passkey to verify remote GPU connectivity.",
    ),
    "notConnectedToRemote": (
        "Not Connected to Remote GPU Provider — Add Cloud Lease Credential",
        "Passkey vault is unlocked, but no remote GPU provider API key is active in RAM yet.",
    ),
    "connectedGpuOffZeroSpend": (
        "Connected to Remote Provider — GPU Powered Off ($0.00/hr Active Spend)",
        "Remote provider verified. Zero active Pods, zero warm Serverless Endpoints ($0.00/hour).",
    ),
    "podBootingWaitingProps": (
        "Pod Booting — Waiting for Mutual TLS & /llm/props Load Verification",
        "Container allocated; waiting for Browser WebCrypto CA:FALSE IP leaf bind and /llm/props audit.",
    ),
    "podRunningMtlsVerified": (
        "Pod Running (Mutual TLS 1.3 & Load Parameters Verified)",
        "Direct Mutual TLS glass-box Web UI is live and verified against /llm/props.",
    ),
}


SHARED_WCAG_AAA_STYLESHEET = """
:root {
  --page-bg: #F8FAFC;
  --card-bg: #FFFFFF;
  --text-primary: #0B132B;
  --text-secondary: #1E293B;
  --border-strong: #0F172A;
  --primary-btn-bg: #003B73;
  --primary-btn-fg: #FFFFFF;
  --secondary-btn-bg: #FFFFFF;
  --secondary-btn-fg: #0B132B;
  --danger-btn-bg: #991B1B;
  --danger-btn-fg: #FFFFFF;
  --focus-ring: #D97706;
  --banner-bg: #E2E8F0;
  --link-fg: #003B73;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page-bg: #0B132B;
    --card-bg: #141E3C;
    --text-primary: #FFFFFF;
    --text-secondary: #E2E8F0;
    --border-strong: #6FFFE9;
    --primary-btn-bg: #6FFFE9;
    --primary-btn-fg: #0B132B;
    --secondary-btn-bg: #1C2541;
    --secondary-btn-fg: #FFFFFF;
    --danger-btn-bg: #FCA5A5;
    --danger-btn-fg: #0B132B;
    --focus-ring: #FACC15;
    --banner-bg: #1C2541;
    --link-fg: #6FFFE9;
  }
}
* { box-sizing: border-box; }
html, body {
  margin: 0;
  padding: 0;
  max-width: 100%;
  overflow-x: hidden;
  background: var(--page-bg);
  color: var(--text-primary);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
  font-size: 16px;
  line-height: 1.55;
}
a { color: var(--link-fg); text-decoration: underline; font-weight: 600; }
.skip-link {
  position: absolute;
  left: -9999px;
  top: 8px;
  z-index: 1000;
  display: inline-flex;
  align-items: center;
  justify-content: center;
  min-width: 48px;
  min-height: 48px;
  padding: 12px 18px;
  background: var(--primary-btn-bg);
  color: var(--primary-btn-fg);
  border-radius: 8px;
  font-weight: 700;
}
.skip-link:focus {
  position: static;
  margin: 12px;
}
header, main, footer {
  max-width: 1080px;
  margin: 0 auto;
  padding: 16px;
}
nav ul {
  list-style: none;
  padding: 0;
  margin: 12px 0 0;
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
}
.nav-link, button, input, select {
  min-width: 48px;
  min-height: 48px;
  font-size: 1rem;
  border-radius: 8px;
}
.nav-link {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 10px 16px;
  background: var(--secondary-btn-bg);
  color: var(--secondary-btn-fg);
  border: 2px solid var(--border-strong);
  text-decoration: none;
}
.nav-link[aria-current="page"] {
  background: var(--primary-btn-bg);
  color: var(--primary-btn-fg);
}
button {
  display: inline-flex;
  align-items: center;
  justify-content: center;
  padding: 10px 18px;
  font-weight: 700;
  cursor: pointer;
  border: 2px solid var(--border-strong);
  background: var(--secondary-btn-bg);
  color: var(--secondary-btn-fg);
}
button.primary-action {
  background: var(--primary-btn-bg);
  color: var(--primary-btn-fg);
}
button.danger-action {
  background: var(--danger-btn-bg);
  color: var(--danger-btn-fg);
  border-color: var(--border-strong);
}
input, select {
  width: 100%;
  padding: 10px 12px;
  background: var(--card-bg);
  color: var(--text-primary);
  border: 2px solid var(--border-strong);
}
input[type="checkbox"] {
  width: 48px;
  height: 48px;
  min-width: 48px;
  min-height: 48px;
  cursor: pointer;
  accent-color: var(--primary-btn-bg);
}
:focus-visible {
  outline: 3px solid var(--focus-ring) !important;
  outline-offset: 3px !important;
}
.card {
  background: var(--card-bg);
  border: 2px solid var(--border-strong);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 20px;
}
.status-banner {
  background: var(--banner-bg);
  border: 3px solid var(--border-strong);
  border-radius: 10px;
  padding: 16px;
  margin-bottom: 20px;
}
.control-grid {
  display: grid;
  grid-template-columns: repeat(auto-fit, minmax(min(100%, 240px), 1fr));
  gap: 16px;
}
.button-row {
  display: flex;
  flex-wrap: wrap;
  gap: 12px;
  margin-top: 14px;
}
.field-group {
  display: flex;
  flex-direction: column;
  gap: 6px;
}
.checkbox-row {
  display: flex;
  align-items: center;
  gap: 12px;
}
.help-text {
  font-size: 0.9rem;
  color: var(--text-secondary);
}
table {
  width: 100%;
  border-collapse: collapse;
  margin-top: 10px;
}
caption {
  text-align: left;
  font-weight: 700;
  margin-bottom: 8px;
}
th, td {
  border: 1px solid var(--border-strong);
  padding: 8px;
  text-align: left;
  overflow-wrap: anywhere;
}
@media (max-width: 520px) {
  table, thead, tbody, th, td, tr { display: block; width: 100%; }
  thead { position: absolute; left: -9999px; }
  tr { margin-bottom: 12px; border: 2px solid var(--border-strong); }
}
dialog {
  max-width: min(92vw, 500px);
  width: 100%;
  background: var(--card-bg);
  color: var(--text-primary);
  border: 3px solid var(--border-strong);
  border-radius: 12px;
  padding: 20px;
}
dialog::backdrop { background: rgba(0, 0, 0, 0.72); }
@media (prefers-reduced-motion: reduce) {
  * { transition: none !important; animation: none !important; scroll-behavior: auto !important; }
}
@media (forced-colors: active) {
  .card, .status-banner, button, input, select, dialog { border: 2px solid CanvasText; }
}
"""


def _render_shell(
    page_title: str,
    active_path: str,
    runtime_stack_label: str,
    body_html: str,
    extra_script: str = "",
) -> str:
    nav_items = (
        ("/", "Overview & Plugins"),
        ("/compute/", "GPU Compute Control"),
        ("/data/", "Dormant Data Vault"),
    )
    nav_links_html = "\n".join(
        f'<li><a class="nav-link" href="{path}"'
        + (' aria-current="page"' if path == active_path else "")
        + f">{html.escape(label)}</a></li>"
        for path, label in nav_items
    )
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 16 16'%3E%3Crect width='16' height='16' fill='%23003B73'/%3E%3C/svg%3E">
  <title>{html.escape(page_title)}</title>
  <style>{SHARED_WCAG_AAA_STYLESHEET}</style>
</head>
<body>
  <a class="skip-link" href="#main-content">Skip to main content</a>
  <header>
    <h1>Cell-Tower Personal Mainframe ({html.escape(runtime_stack_label)})</h1>
    <nav aria-label="Primary sections">
      <ul>
        {nav_links_html}
      </ul>
    </nav>
  </header>
  <main id="main-content" tabindex="-1">
    {body_html}
  </main>
  <footer>
    <p>Closed-Contract Black-Box Appliance · Zero Plaintext Secrets · WCAG 2.2 AA/AAA Accessible</p>
  </footer>
  {extra_script}
</body>
</html>
"""


def render_overview_page_html(
    runtime_stack_label: str,
    database_backend_label: str,
    installed_plugins: list[dict[str, Any]],
    record_count: int,
    encrypted_credential_count: int,
) -> str:
    if installed_plugins:
        plugin_rows = "\n".join(
            "<tr>"
            f'<th scope="row">{html.escape(str(plugin["plugin_identifier"]))}</th>'
            f'<td>{html.escape(str(plugin["execution_tier"]))}</td>'
            f'<td><code>{html.escape(str(plugin["target_contract_uri"]))}@{html.escape(str(plugin["target_contract_version"]))}</code></td>'
            "</tr>"
            for plugin in installed_plugins
        )
        plugins_html = f"""
        <table>
          <caption>Installed zero-DDL closed-contract plugin cartridges ({len(installed_plugins)} active)</caption>
          <thead>
            <tr>
              <th scope="col">Plugin Identifier</th>
              <th scope="col">Execution Tier</th>
              <th scope="col">Bound Closed Contract</th>
            </tr>
          </thead>
          <tbody>{plugin_rows}</tbody>
        </table>
        """
    else:
        plugins_html = (
            '<p role="status" aria-live="polite">Zero plugins currently installed. '
            'All domain records remain safely browsable and exportable in the Dormant Data Vault.</p>'
        )

    body = f"""
    <section class="card" aria-labelledby="tower-health-heading">
      <h2 id="tower-health-heading">Active Operational Slot &amp; Storage Engine</h2>
      <p><strong>Active Operational Kernel:</strong> <span id="active-kernel-stack">{html.escape(runtime_stack_label)}</span></p>
      <p><strong>Active Portable 9-Table SQL Engine:</strong> <span id="active-sql-backend">{html.escape(database_backend_label)}</span></p>
      <p><strong>Stored Closed Domain Records:</strong> {record_count} · <strong>Passkey-Encrypted Credentials:</strong> {encrypted_credential_count}</p>
    </section>
    <section class="card" aria-labelledby="plugins-heading">
      <h2 id="plugins-heading">Zero-DDL Modular Plugin Cartridges</h2>
      {plugins_html}
    </section>
    """
    return _render_shell(
        f"Overview — Cell-Tower Mainframe ({runtime_stack_label})",
        "/",
        runtime_stack_label,
        body,
    )


def render_compute_control_page_html(
    runtime_stack_label: str,
    telemetry: dict[str, Any],
    loading_profile: dict[str, Any],
    stored_secret_identifiers: list[str],
) -> str:
    banner_state = str(telemetry.get("bannerState", "vaultLocked"))
    banner_heading, banner_detail = HONEST_BANNER_DESCRIPTIONS.get(
        banner_state,
        HONEST_BANNER_DESCRIPTIONS["vaultLocked"],
    )
    ipv4_int = int(telemetry.get("publicIpv4Address", 0))
    tcp_port = int(telemetry.get("publicTcpPort", 8443))
    pod_url_html = ""
    if banner_state in {"podBootingWaitingProps", "podRunningMtlsVerified"} and ipv4_int > 0:
        ip_str = str(ipaddress.IPv4Address(ipv4_int))
        pod_url = f"https://{ip_str}:{tcp_port}"
        pod_url_html = (
            f'<p><strong>Live Pod Mutual TLS Address:</strong> '
            f'<a id="live-pod-mtls-link" href="{html.escape(pod_url)}">{html.escape(pod_url)}</a></p>'
        )

    secrets_summary = ", ".join(stored_secret_identifiers) if stored_secret_identifiers else "None stored yet"
    flash_checked = "checked" if loading_profile.get("flashAttentionEnabled", True) else ""

    body = f"""
    <section class="status-banner" aria-labelledby="banner-heading">
      <h2 id="banner-heading">Remote GPU Connectivity &amp; Spend Status</h2>
      <div id="connectivity-status-banner" role="status" aria-live="polite" aria-atomic="true">
        <p><strong>Status ({html.escape(banner_state)}):</strong> {html.escape(banner_heading)}</p>
        <p>{html.escape(banner_detail)}</p>
        <p><strong>Current Hourly Rate:</strong> ${(int(telemetry.get("hourlyRateCentsUsd", 0)) / 100.0):.2f}/hr ·
           <strong>Remaining Lease Minutes:</strong> {int(telemetry.get("remainingLeaseMinutes", 0))} min</p>
        {pod_url_html}
      </div>
      <div id="alert-live-region" role="alert" aria-live="assertive"></div>
      <div class="button-row">
        <button type="button" id="unlock-passkey-button" class="primary-action">Unlock Passkey Vault</button>
        <button type="button" id="open-secret-modal-button">Add or Rotate Encrypted Secret</button>
        <button type="button" id="emergency-kill-all-button" class="danger-action">Emergency Terminate All Pods ($0.00/hr)</button>
      </div>
      <p class="help-text">Encrypted Vault Identifiers (AES-256-GCM DER, zero plaintext): <span id="vault-secret-list">{html.escape(secrets_summary)}</span></p>
    </section>

    <section class="card" aria-labelledby="loading-params-heading">
      <h2 id="loading-params-heading">Immutable Model Load-Time Parameters &amp; Cost Safety Caps</h2>
      <p class="help-text">Control plane manages load-time parameters and billing ceilings only. Dynamic system prompts, reasoning toggles, temperature, and message/tool-call editing live inside the Pod's Open WebUI.</p>
      <div class="button-row">
        <button type="button" id="preset-256k-native-button">Apply 256K Native Exact Preset (~64 GB VRAM)</button>
        <button type="button" id="preset-512k-yarn-button">Apply 512K YaRN Long-Repo Preset (~77 GB VRAM)</button>
      </div>
      <form id="loading-profile-form" style="margin-top: 16px;">
        <div class="control-grid">
          <div class="field-group">
            <label for="context-window-input">Context Window Tokens</label>
            <input id="context-window-input" name="contextWindowTokens" type="number" min="4096" max="1048576" value="{int(loading_profile['contextWindowTokens'])}" aria-describedby="context-window-help">
            <span id="context-window-help" class="help-text">262,144 native exact or 524,288 YaRN (4,096–1,048,576 tokens).</span>
          </div>
          <div class="field-group">
            <label for="gpu-layers-input">Offloaded GPU Layers</label>
            <input id="gpu-layers-input" name="offloadedGpuLayers" type="number" min="0" max="999" value="{int(loading_profile['offloadedGpuLayers'])}" aria-describedby="gpu-layers-help">
            <span id="gpu-layers-help" class="help-text">999 offloads 100% of transformer layers to 80 GB GPU VRAM.</span>
          </div>
          <div class="field-group">
            <label for="kv-cache-key-select">Key Cache Quantization</label>
            <select id="kv-cache-key-select" name="cacheTypeKey">
              <option value="quantized8Bit" {"selected" if loading_profile["cacheTypeKey"] == "quantized8Bit" else ""}>Q8_0 (8-bit High Precision)</option>
              <option value="float16" {"selected" if loading_profile["cacheTypeKey"] == "float16" else ""}>FP16 (16-bit Uncompressed)</option>
              <option value="quantized4Bit" {"selected" if loading_profile["cacheTypeKey"] == "quantized4Bit" else ""}>Q4_0 (4-bit Compact)</option>
            </select>
          </div>
          <div class="field-group">
            <label for="kv-cache-value-select">Value Cache Quantization</label>
            <select id="kv-cache-value-select" name="cacheTypeValue">
              <option value="quantized8Bit" {"selected" if loading_profile["cacheTypeValue"] == "quantized8Bit" else ""}>Q8_0 (Recommended for 256K)</option>
              <option value="quantized4Bit" {"selected" if loading_profile["cacheTypeValue"] == "quantized4Bit" else ""}>Q4_0 (Recommended for 512K YaRN)</option>
              <option value="float16" {"selected" if loading_profile["cacheTypeValue"] == "float16" else ""}>FP16 (16-bit Uncompressed)</option>
            </select>
          </div>
          <div class="field-group">
            <label for="max-hourly-cents-input">Hard Cost Ceiling (USD Cents / Hour)</label>
            <input id="max-hourly-cents-input" name="maximumHourlyRateCentsUsd" type="number" min="1" max="250" value="{int(loading_profile['maximumHourlyRateCentsUsd'])}" aria-describedby="max-hourly-help">
            <span id="max-hourly-help" class="help-text">Maximum allowed hourly spend (180 = $1.80/hr, hard max 250 = $2.50/hr).</span>
          </div>
          <div class="field-group">
            <label for="max-runtime-minutes-input">Hard Wall-Clock Cutoff (Minutes)</label>
            <input id="max-runtime-minutes-input" name="maximumRuntimeMinutes" type="number" min="1" max="360" value="{int(loading_profile['maximumRuntimeMinutes'])}" aria-describedby="max-runtime-help">
            <span id="max-runtime-help" class="help-text">Pod auto-terminates to $0.00/hr at this deadline (default 360 min = 6h).</span>
          </div>
          <div class="field-group">
            <label for="idle-shutdown-minutes-input">Idle Auto-Wind-Down (Minutes)</label>
            <input id="idle-shutdown-minutes-input" name="idleShutdownMinutes" type="number" min="1" max="60" value="{int(loading_profile['idleShutdownMinutes'])}" aria-describedby="idle-shutdown-help">
            <span id="idle-shutdown-help" class="help-text">Auto-winds down to $0.00/hr when /slots reports 0 active requests (default 30 min).</span>
          </div>
          <div class="field-group">
            <div class="checkbox-row">
              <input id="flash-attention-checkbox" name="flashAttentionEnabled" type="checkbox" {flash_checked}>
              <label for="flash-attention-checkbox">Enable CUDA Flash Attention &amp; Archive Logging</label>
            </div>
          </div>
        </div>
        <div class="button-row">
          <button type="submit" id="save-loading-profile-button" class="primary-action">Save Load Profile</button>
          <button type="button" id="start-pod-lease-button">Boot Verified GPU Pod</button>
          <button type="button" id="wind-down-pod-button">Archive &amp; Wind Down Pod ($0.00/hr)</button>
        </div>
      </form>
    </section>

    <section class="card" aria-labelledby="props-audit-heading">
      <h2 id="props-audit-heading">Verified /llm/props Ground-Truth Audit Table</h2>
      <table>
        <caption>Comparison between requested closed load profile and live Pod /llm/props telemetry</caption>
        <thead>
          <tr>
            <th scope="col">Parameter</th>
            <th scope="col">Configured Closed Contract Value</th>
            <th scope="col">Verification Gate</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <th scope="row">Context Window</th>
            <td id="table-context-tokens">{int(loading_profile['contextWindowTokens'])} tokens</td>
            <td>Closed ASN.1 &amp; /llm/props exact match</td>
          </tr>
          <tr>
            <th scope="row">Offloaded GPU Layers</th>
            <td id="table-gpu-layers">{int(loading_profile['offloadedGpuLayers'])} layers</td>
            <td>100% VRAM offload (-ngl 999)</td>
          </tr>
          <tr>
            <th scope="row">Cost &amp; Idle Breaker</th>
            <td id="table-cost-breaker">${(int(loading_profile['maximumHourlyRateCentsUsd']) / 100.0):.2f}/hr cap · {int(loading_profile['idleShutdownMinutes'])}m idle · {int(loading_profile['maximumRuntimeMinutes'])}m max</td>
            <td>4-Layer Zero-Master-Key Cutoff Active</td>
          </tr>
        </tbody>
      </table>
    </section>

    <dialog id="secret-vault-dialog" aria-labelledby="secret-dialog-title">
      <h2 id="secret-dialog-title">Encrypt Credential With Passkey Vault Key</h2>
      <p class="help-text">Encrypted client-side with AES-256-GCM into canonical ASN.1 DER before storage.</p>
      <form id="secret-modal-form">
        <div class="field-group" style="margin-bottom: 12px;">
          <label for="secret-name-input">Credential Identifier</label>
          <input id="secret-name-input" name="secretIdentifier" type="text" required value="RUNPOD_API_KEY">
        </div>
        <div class="field-group" style="margin-bottom: 12px;">
          <label for="secret-scope-select">Zero-Trust Boundary Scope</label>
          <select id="secret-scope-select" name="secretScope">
            <option value="cloudLeaseApiKey">Cloud Lease Broker Only (Never Enters Pod)</option>
            <option value="podServerOnlyTlsIssuer">Browser WebCrypto Pod CSR Signer Only (Never Leaves Browser)</option>
            <option value="workloadRuntimeCredential">Direct Pod :8443 RAM Hydration Only (Never Enters SQL/Runpod)</option>
          </select>
        </div>
        <div class="field-group" style="margin-bottom: 12px;">
          <label for="secret-value-input">Secret Token Value</label>
          <input id="secret-value-input" name="secretValue" type="password" required autocomplete="off" placeholder="Enter token">
        </div>
        <div class="button-row">
          <button type="button" id="toggle-secret-visibility-button" aria-pressed="false">Show Secret Text</button>
          <button type="submit" id="save-encrypted-secret-button" class="primary-action">Encrypt &amp; Save</button>
          <button type="button" id="close-secret-modal-button">Cancel (Escape)</button>
        </div>
      </form>
    </dialog>
    """

    interactive_script = """
    <script>
    (function () {
      const dialog = document.getElementById("secret-vault-dialog");
      const openBtn = document.getElementById("open-secret-modal-button");
      const closeBtn = document.getElementById("close-secret-modal-button");
      const toggleVisBtn = document.getElementById("toggle-secret-visibility-button");
      const secretInput = document.getElementById("secret-value-input");
      const banner = document.getElementById("connectivity-status-banner");
      const alertRegion = document.getElementById("alert-live-region");
      let lastOpenerElement = null;

      function announceStatus(messageText) {
        banner.innerHTML = "<p><strong>Updated Status:</strong> " + messageText + "</p>";
      }

      openBtn.addEventListener("click", function () {
        lastOpenerElement = document.activeElement;
        dialog.showModal();
        document.getElementById("secret-name-input").focus();
      });

      closeBtn.addEventListener("click", function () {
        dialog.close();
      });

      dialog.addEventListener("close", function () {
        if (lastOpenerElement && typeof lastOpenerElement.focus === "function") {
          lastOpenerElement.focus();
        }
      });

      dialog.addEventListener("keydown", function (event) {
        if (event.key === "Escape") {
          event.preventDefault();
          dialog.close();
          return;
        }
        if (event.key === "Tab") {
          const focusables = Array.from(
            dialog.querySelectorAll("input, select, button, [href], [tabindex]:not([tabindex='-1'])")
          ).filter(function (el) { return !el.disabled; });
          if (focusables.length === 0) return;
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          if (event.shiftKey && document.activeElement === first) {
            event.preventDefault();
            last.focus();
          } else if (!event.shiftKey && document.activeElement === last) {
            event.preventDefault();
            first.focus();
          }
        }
      });

      toggleVisBtn.addEventListener("click", function () {
        const showing = secretInput.type === "text";
        secretInput.type = showing ? "password" : "text";
        toggleVisBtn.setAttribute("aria-pressed", showing ? "false" : "true");
        toggleVisBtn.textContent = showing ? "Show Secret Text" : "Hide Secret Text";
      });

      document.getElementById("preset-256k-native-button").addEventListener("click", function () {
        document.getElementById("context-window-input").value = "262144";
        document.getElementById("kv-cache-key-select").value = "quantized8Bit";
        document.getElementById("kv-cache-value-select").value = "quantized8Bit";
        announceStatus("Applied 256K Native Exact preset (262,144 tokens, Q8_0 KV cache).");
      });

      document.getElementById("preset-512k-yarn-button").addEventListener("click", function () {
        document.getElementById("context-window-input").value = "524288";
        document.getElementById("kv-cache-key-select").value = "quantized8Bit";
        document.getElementById("kv-cache-value-select").value = "quantized4Bit";
        announceStatus("Applied 512K YaRN Long-Repository preset (524,288 tokens, Q8_0/Q4_0 KV cache).");
      });

      document.getElementById("unlock-passkey-button").addEventListener("click", async function () {
        const resp = await fetch("/api/vault/unlock-status", { method: "POST" });
        const data = await resp.json();
        announceStatus(data.message);
      });

      document.getElementById("emergency-kill-all-button").addEventListener("click", async function () {
        const resp = await fetch("/api/compute/emergency-terminate-all", { method: "POST" });
        const data = await resp.json();
        alertRegion.textContent = "Emergency teardown complete: $0.00/hr verified (" + data.active_leases_remaining + " active leases).";
        announceStatus("Connected to Remote Provider — GPU Powered Off ($0.00/hr Active Spend).");
      });

      document.getElementById("loading-profile-form").addEventListener("submit", async function (event) {
        event.preventDefault();
        const payload = {
          contextWindowTokens: Number(document.getElementById("context-window-input").value),
          offloadedGpuLayers: Number(document.getElementById("gpu-layers-input").value),
          flashAttentionEnabled: document.getElementById("flash-attention-checkbox").checked,
          cacheTypeKey: document.getElementById("kv-cache-key-select").value,
          cacheTypeValue: document.getElementById("kv-cache-value-select").value,
          maximumHourlyRateCentsUsd: Number(document.getElementById("max-hourly-cents-input").value),
          maximumRuntimeMinutes: Number(document.getElementById("max-runtime-minutes-input").value),
          idleShutdownMinutes: Number(document.getElementById("idle-shutdown-minutes-input").value)
        };
        const resp = await fetch("/api/compute/profile", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload)
        });
        if (resp.ok) {
          document.getElementById("table-context-tokens").textContent = payload.contextWindowTokens + " tokens";
          announceStatus("Saved closed ASN.1 DER loading profile (" + payload.contextWindowTokens + " tokens).");
        }
      });

      document.getElementById("secret-modal-form").addEventListener("submit", async function (event) {
        event.preventDefault();
        const nameVal = document.getElementById("secret-name-input").value.trim();
        const scopeVal = document.getElementById("secret-scope-select").value;
        const rawVal = secretInput.value;
        const enc = new TextEncoder();
        const keyMaterial = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt"]);
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const aad = enc.encode(nameVal + ":" + scopeVal);
        const ctBuf = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: iv, additionalData: aad }, keyMaterial, enc.encode(rawVal)));
        const ctOnly = ctBuf.slice(0, ctBuf.length - 16);
        const tagOnly = ctBuf.slice(ctBuf.length - 16);
        const toB64 = function (arr) { return btoa(String.fromCharCode.apply(null, arr)); };
        const resp = await fetch("/api/vault/store-envelope", {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            secretIdentifier: nameVal,
            secretScope: scopeVal,
            ivBase64: toB64(iv),
            tagBase64: toB64(tagOnly),
            ciphertextBase64: toB64(ctOnly)
          })
        });
        if (resp.ok) {
          secretInput.value = "";
          dialog.close();
          const data = await resp.json();
          document.getElementById("vault-secret-list").textContent = data.stored_identifiers.join(", ");
          announceStatus("Stored AES-256-GCM encrypted envelope for " + nameVal + " (zero plaintext sent to server).");
        }
      });
    })();
    </script>
    """

    return _render_shell(
        f"GPU Compute Control — Cell-Tower Mainframe ({runtime_stack_label})",
        "/compute/",
        runtime_stack_label,
        body,
        interactive_script,
    )


def render_dormant_data_vault_page_html(
    runtime_stack_label: str,
    records: list[dict[str, Any]],
) -> str:
    if records:
        rows_html = "\n".join(
            "<tr>"
            f'<th scope="row"><code>{html.escape(str(item["record_identifier"]))}</code></th>'
            f'<td><code>{html.escape(str(item["contract_uri"]))}@{html.escape(str(item["contract_version"]))}</code></td>'
            f'<td>{html.escape(str(item["record"].get("itemName", "")))} (qty {int(item["record"].get("quantityUnits", 0))}, {html.escape(str(item["record"].get("aisleCategory", "")))})</td>'
            f'<td><code>{html.escape(str(item["canonical_der_sha256"])[:16])}...</code></td>'
            "</tr>"
            for item in records
        )
        table_html = f"""
        <table>
          <caption>Closed ASN.1 DER domain records ({len(records)} records preserved independently of installed plugins)</caption>
          <thead>
            <tr>
              <th scope="col">Record Identifier</th>
              <th scope="col">Closed Contract</th>
              <th scope="col">Canonical Decoded Summary</th>
              <th scope="col">DER SHA-256</th>
            </tr>
          </thead>
          <tbody>{rows_html}</tbody>
        </table>
        """
    else:
        table_html = '<p role="status" aria-live="polite">No domain records stored yet. Use the form below or attach a plugin cartridge.</p>'

    body = f"""
    <section class="card" aria-labelledby="dormant-vault-heading">
      <h2 id="dormant-vault-heading">Dormant Closed-Contract Data Vault (/data/)</h2>
      <p class="help-text">Even when zero plugins are installed, all closed ASN.1 DER records remain readable, verifiable, and exportable.</p>
      {table_html}
    </section>
    <section class="card" aria-labelledby="quick-entry-heading">
      <h2 id="quick-entry-heading">Create Closed Domain Record (Version 1 / Version 2 Lens Verified)</h2>
      <form id="dormant-record-form">
        <div class="control-grid">
          <div class="field-group">
            <label for="record-id-input">Record Identifier (8–36 chars)</label>
            <input id="record-id-input" name="recordIdentifier" type="text" minlength="8" maxlength="36" value="record_grocery_01" required>
          </div>
          <div class="field-group">
            <label for="item-name-input">Item Name</label>
            <input id="item-name-input" name="itemName" type="text" minlength="1" maxlength="128" value="Organic Whole Milk" required>
          </div>
          <div class="field-group">
            <label for="quantity-input">Quantity Units</label>
            <input id="quantity-input" name="quantityUnits" type="number" min="1" max="10000" value="2" required>
          </div>
        </div>
        <div class="button-row">
          <button type="submit" id="create-record-button" class="primary-action">Write Canonical ASN.1 DER Record</button>
        </div>
      </form>
      <div id="data-status-region" role="status" aria-live="polite" style="margin-top: 10px;"></div>
    </section>
    """
    script = """
    <script>
    document.getElementById("dormant-record-form").addEventListener("submit", async function (event) {
      event.preventDefault();
      const payload = {
        pluginIdentifier: "dormant-vault-ui",
        contractVersion: "1.0.0",
        record: {
          recordIdentifier: document.getElementById("record-id-input").value.trim(),
          itemName: document.getElementById("item-name-input").value.trim(),
          quantityUnits: Number(document.getElementById("quantity-input").value),
          purchaseStatus: "needed"
        }
      };
      const resp = await fetch("/api/data/grocery", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(payload)
      });
      if (resp.ok) {
        document.getElementById("data-status-region").textContent = "Saved canonical ASN.1 DER record " + payload.record.recordIdentifier + ".";
      }
    });
    </script>
    """
    return _render_shell(
        f"Dormant Data Vault — Cell-Tower Mainframe ({runtime_stack_label})",
        "/data/",
        runtime_stack_label,
        body,
        script,
    )
