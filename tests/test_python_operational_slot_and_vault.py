"""Standalone verification suite for `mainframe-ops-python` (Passkey vault, V1<->V2 Lens, UPER HLC sync, HTTP 451, WCAG UI)."""

from __future__ import annotations

import base64
from pathlib import Path
from starlette.testclient import TestClient

from mainframe_operations_python.hlc_replication_engine import DualTowerHlcReplicationEngine
from mainframe_operations_python.operational_slot_server import create_operational_slot_application
from mainframe_operations_python.passkey_vault_crypto import (
    decrypt_closed_der_secret_envelope,
    derive_passkey_key_encryption_key,
    encrypt_secret_into_closed_der_envelope,
)
from mainframe_operations_python.portable_sql_schema import (
    compute_canonical_database_state_sha256,
    create_and_initialize_portable_sql_engine,
)
from open_contract_verifier import CanonicalBijectionCodec

REPO_ROOT = Path(__file__).resolve().parents[1]
ASN1_PATH = REPO_ROOT / "contracts" / "MainframeClosedSystemContracts.asn"
ASN1_SOURCE = ASN1_PATH.read_text(encoding="utf-8")


def test_passkey_aes256_gcm_der_vault_and_zero_sqlite_plaintext(tmp_path: Path) -> None:
    sqlite_file = tmp_path / "vault.sqlite"
    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()

    der_codec = CanonicalBijectionCodec(ASN1_SOURCE, "der")
    kek = derive_passkey_key_encryption_key(b"\x33" * 32, b"\x77" * 32)
    raw_secret = b"rp_unit_test_secret_never_stored_in_plaintext"
    envelope_der = encrypt_secret_into_closed_der_envelope(
        der_codec,
        kek,
        "RUNPOD_API_KEY",
        "cloudLeaseApiKey",
        raw_secret,
    )
    sec_id, scope, recovered = decrypt_closed_der_secret_envelope(der_codec, kek, envelope_der)
    assert sec_id == "RUNPOD_API_KEY" and scope == "cloudLeaseApiKey" and recovered == raw_secret

    app = create_operational_slot_application(f"sqlite:///{sqlite_file}", plugins_dir, ASN1_PATH)
    with TestClient(app) as client:
        assert client.get("/api/health", headers={"user-agent": "ClaudeBot/1.0"}).status_code == 451
        assert client.get("/LEGAL_CONTRACT.md", headers={"user-agent": "ClaudeBot/1.0"}).status_code == 200

        store = client.post(
            "/api/vault/store-envelope",
            json={"envelopeDerBase64": base64.b64encode(envelope_der).decode("ascii")},
        )
        assert store.status_code == 200
        assert raw_secret not in sqlite_file.read_bytes()

        # Verify V1 <-> V2 Bidirectional Lens preserves V2 aisleCategory when edited by V1!
        client.post(
            "/api/data/grocery",
            json={
                "pluginIdentifier": "v2-plugin",
                "contractVersion": "2.0.0",
                "record": {
                    "recordIdentifier": "record_lens_check",
                    "itemName": "Greek Yogurt",
                    "quantityUnits": 2,
                    "purchaseStatus": "needed",
                    "aisleCategory": "refrigeratedDairy",
                },
            },
        )
        v1_resp = client.post(
            "/api/data/grocery",
            json={
                "pluginIdentifier": "v1-plugin",
                "contractVersion": "1.0.0",
                "record": {
                    "recordIdentifier": "record_lens_check",
                    "itemName": "Greek Yogurt",
                    "quantityUnits": 6,
                    "purchaseStatus": "purchased",
                },
            },
        )
        assert v1_resp.status_code == 200
        assert v1_resp.json()["saved_v2"]["aisleCategory"] == "refrigeratedDairy"

        for route in ("/", "/compute/", "/data/"):
            html_resp = client.get(route)
            assert html_resp.status_code == 200
            assert "Skip to main content" in html_resp.text


def test_dual_sqlite_uper_hlc_join_semilattice_convergence(tmp_path: Path) -> None:
    eng_a = create_and_initialize_portable_sql_engine(f"sqlite:///{tmp_path / 'tower_a.sqlite'}")
    eng_b = create_and_initialize_portable_sql_engine(f"sqlite:///{tmp_path / 'tower_b.sqlite'}")

    rep_a = DualTowerHlcReplicationEngine(eng_a, ASN1_SOURCE)
    rep_b = DualTowerHlcReplicationEngine(eng_b, ASN1_SOURCE)

    plugins_dir = tmp_path / "plugins"
    plugins_dir.mkdir()
    app_a = create_operational_slot_application(f"sqlite:///{tmp_path / 'tower_a.sqlite'}", plugins_dir, ASN1_PATH)
    with TestClient(app_a) as client_a:
        client_a.post(
            "/api/data/grocery",
            json={
                "pluginIdentifier": "offline-laptop",
                "contractVersion": "2.0.0",
                "record": {
                    "recordIdentifier": "record_sync_01",
                    "itemName": "Sourdough Loaf",
                    "quantityUnits": 1,
                    "purchaseStatus": "needed",
                    "aisleCategory": "bakery",
                },
            },
        )

    frames = rep_a.export_uper_replication_frames()
    assert len(frames) == 1
    rep_b.apply_incoming_uper_replication_frames(frames)
    assert compute_canonical_database_state_sha256(eng_a) == compute_canonical_database_state_sha256(eng_b)
