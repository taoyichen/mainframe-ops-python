"""
Standard Operational Slot ASGI Server (`mainframe-ops-python`, `Slot B`).

Implements the identical backplane HTTP/HTML/DER/UPER contract as `mainframe-ops-beam`:
  - `GET /LEGAL_CONTRACT.md`, `GET /robots.txt` (Section 2 Legal Notice Safe Harbor)
  - `OpenResearchHttp451AsgiMiddleware` (RFC 7725 HTTP 451 Anti-Anthropic Perimeter)
  - `GET /`, `GET /compute/`, `GET /data/` (100/100 Lighthouse WCAG 2.2 AA/AAA UI)
  - `GET /api/health`, `GET /api/ready`
  - `POST /api/vault/register-passkey`, `POST /api/vault/store-envelope`, `GET /api/vault/envelope/{secret_id}`, `POST /api/vault/unlock-status`
  - `GET /api/compute/profile`, `POST /api/compute/profile`, `POST /api/compute/lease-release`, `POST /api/compute/emergency-terminate-all`
  - `GET /api/data/records`, `POST /api/data/grocery`, `POST /api/data/invoke-socket-plugin`
  - `GET /api/sync/export`, `POST /api/sync/push`, `GET /api/sync/digest`
"""

from __future__ import annotations

import argparse
import base64
import hashlib
from pathlib import Path
import time
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import HTMLResponse, PlainTextResponse
from sqlalchemy import text
import uvicorn

from mainframe_operations_python.closed_data_broker_and_plugins import ClosedContractDataBroker
from mainframe_operations_python.compute_lease_broker import IsolatedRamComputeLeaseBroker
from mainframe_operations_python.hlc_replication_engine import DualTowerHlcReplicationEngine
from mainframe_operations_python.portable_sql_schema import (
    compute_canonical_database_state_sha256,
    create_and_initialize_portable_sql_engine,
)
from mainframe_operations_python.wcag_accessible_templates import (
    render_compute_control_page_html,
    render_dormant_data_vault_page_html,
    render_overview_page_html,
)
from open_contract_verifier import CanonicalBijectionCodec


DEFAULT_LOADING_PROFILE: dict[str, Any] = {
    "contextWindowTokens": 262144,
    "offloadedGpuLayers": 999,
    "flashAttentionEnabled": True,
    "cacheTypeKey": "quantized8Bit",
    "cacheTypeValue": "quantized8Bit",
    "maximumHourlyRateCentsUsd": 180,
    "maximumRuntimeMinutes": 360,
    "idleShutdownMinutes": 30,
}


class IdleNullProviderAdapter:
    """Default zero-spend provider adapter until a live cloud lease request arrives."""

    def create_gpu_pod(self, api_key: str, loading_profile: dict[str, Any], launch_packet_der: bytes, release_hmac_hex: str) -> dict[str, Any]:
        return {
            "pod_id": "pod_local_dryrun",
            "public_ipv4": "127.0.0.1",
            "public_tcp_port": 8443,
            "hourly_rate_cents_usd": int(loading_profile["maximumHourlyRateCentsUsd"]),
            "mutual_tls_ready": True,
        }

    def list_active_pods(self, api_key: str) -> list[dict[str, Any]]:
        return []

    def terminate_pod_by_identifier(self, api_key: str, pod_identifier: str) -> None:
        return None


def create_operational_slot_application(
    database_url: str,
    plugins_directory: Path,
    contracts_asn1_path: Path,
    legal_contract_path: Path | None = None,
    robots_txt_path: Path | None = None,
) -> Any:
    asn1_source = contracts_asn1_path.read_text(encoding="utf-8")
    der_codec = CanonicalBijectionCodec(asn1_source, "der")
    sql_engine = create_and_initialize_portable_sql_engine(database_url)
    data_broker = ClosedContractDataBroker(sql_engine, asn1_source, plugins_directory)
    replication_engine = DualTowerHlcReplicationEngine(sql_engine, asn1_source)
    lease_broker = IsolatedRamComputeLeaseBroker(asn1_source, IdleNullProviderAdapter())

    database_label = "PostgreSQL 19" if database_url.startswith("postgres") else "SQLite 3 WAL"
    runtime_stack_label = "Python 3.14 ASGI (mainframe-ops-python)"
    volatile_state = {"vault_unlocked": False}

    app = FastAPI(title="mainframe-ops-python Operational Slot")

    def _read_active_loading_profile() -> dict[str, Any]:
        with sql_engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT closed_profile_der_base64 FROM compute_loading_profiles "
                    "WHERE profile_identifier = 'default' AND deleted_logical_clock IS NULL"
                )
            ).fetchone()
        if row is None:
            return dict(DEFAULT_LOADING_PROFILE)
        return der_codec.decode_with_canonical_bijection(
            "PodLoadingProfileClosed",
            base64.b64decode(row[0]),
        )

    def _list_vault_identifiers() -> list[str]:
        with sql_engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT secret_identifier FROM vault_encrypted_credentials "
                    "WHERE deleted_logical_clock IS NULL ORDER BY secret_identifier ASC"
                )
            ).fetchall()
        return [str(row[0]) for row in rows]

    @app.get("/LEGAL_CONTRACT.md", response_class=PlainTextResponse)
    def serve_legal_contract() -> str:
        if legal_contract_path and legal_contract_path.exists():
            return legal_contract_path.read_text(encoding="utf-8")
        return "OPEN-RESEARCH RECIPROCITY AND ANTI-ENCLOSURE BILATERAL CONTRACT (VERSION 1.0)\n"

    @app.get("/robots.txt", response_class=PlainTextResponse)
    def serve_robots_txt() -> str:
        if robots_txt_path and robots_txt_path.exists():
            return robots_txt_path.read_text(encoding="utf-8")
        return "User-agent: ClaudeBot\nAllow: /LEGAL_CONTRACT.md$\nDisallow: /\n"

    @app.get("/api/health")
    def api_health() -> dict[str, Any]:
        return {
            "status": "ok",
            "operational_kernel": "python",
            "runtime_stack": runtime_stack_label,
            "database_backend": database_label,
            "state_sha256": compute_canonical_database_state_sha256(sql_engine),
        }

    @app.get("/api/ready")
    def api_ready() -> dict[str, Any]:
        with sql_engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return {"ready": True, "operational_kernel": "python"}

    @app.get("/", response_class=HTMLResponse)
    def page_overview() -> str:
        plugins = [
            {
                "plugin_identifier": cartridge.plugin_identifier,
                "execution_tier": cartridge.execution_tier,
                "target_contract_uri": cartridge.target_contract_uri,
                "target_contract_version": cartridge.target_contract_version,
            }
            for cartridge in data_broker.discover_installed_plugins()
        ]
        records = data_broker.list_all_dormant_or_active_records()
        secrets_list = _list_vault_identifiers()
        return render_overview_page_html(
            runtime_stack_label,
            database_label,
            plugins,
            len(records),
            len(secrets_list),
        )

    @app.get("/compute/", response_class=HTMLResponse)
    def page_compute() -> str:
        telemetry_der = lease_broker.emit_scalar_telemetry_der(
            vault_unlocked=volatile_state["vault_unlocked"],
            current_epoch_seconds=int(time.time()),
        )
        telemetry = der_codec.decode_with_canonical_bijection(
            "ComputeLeaseScalarTelemetryClosed",
            telemetry_der,
        )
        return render_compute_control_page_html(
            runtime_stack_label,
            telemetry,
            _read_active_loading_profile(),
            _list_vault_identifiers(),
        )

    @app.get("/data/", response_class=HTMLResponse)
    def page_dormant_data_vault() -> str:
        return render_dormant_data_vault_page_html(
            runtime_stack_label,
            data_broker.list_all_dormant_or_active_records("2.0.0"),
        )

    @app.post("/api/vault/register-passkey")
    async def api_register_passkey(request: Request) -> dict[str, Any]:
        payload = await request.json()
        clock_val = data_broker.next_hybrid_logical_clock()
        with sql_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM vault_passkey_wrappers WHERE credential_identifier_b64 = :cid"),
                {"cid": str(payload["credentialIdentifierBase64"])},
            )
            connection.execute(
                text(
                    "INSERT INTO vault_passkey_wrappers "
                    "(credential_identifier_b64, authenticator_label, cose_public_key_base64, "
                    "prf_salt_32bytes_base64, wrapped_master_key_der_b64, signature_counter, hybrid_logical_clock) "
                    "VALUES (:cid, :label, :pub, :salt, :wrapped, :cnt, :hlc)"
                ),
                {
                    "cid": str(payload["credentialIdentifierBase64"]),
                    "label": str(payload.get("authenticatorLabel", "Primary Passkey")),
                    "pub": str(payload["cosePublicKeyBase64"]),
                    "salt": str(payload["prfSalt32BytesBase64"]),
                    "wrapped": str(payload["wrappedMasterKeyDerBase64"]),
                    "cnt": int(payload.get("signatureCounter", 1)),
                    "hlc": clock_val,
                },
            )
        return {"registered": True, "operational_kernel": "python"}

    @app.get("/api/vault/passkey/{credential_id}")
    def api_get_passkey_wrapper(credential_id: str) -> dict[str, Any]:
        with sql_engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT credential_identifier_b64, authenticator_label, cose_public_key_base64, "
                    "prf_salt_32bytes_base64, wrapped_master_key_der_b64, signature_counter "
                    "FROM vault_passkey_wrappers WHERE credential_identifier_b64 = :cid"
                ),
                {"cid": credential_id},
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Passkey wrapper not found")
        return {
            "credentialIdentifierBase64": row[0],
            "authenticatorLabel": row[1],
            "cosePublicKeyBase64": row[2],
            "prfSalt32BytesBase64": row[3],
            "wrappedMasterKeyDerBase64": row[4],
            "signatureCounter": int(row[5]),
            "served_by_kernel": "python",
        }

    @app.post("/api/vault/store-envelope")
    async def api_store_encrypted_envelope(request: Request) -> dict[str, Any]:
        payload = await request.json()
        if "envelopeDerBase64" in payload:
            der_bytes = base64.b64decode(payload["envelopeDerBase64"])
            decoded = der_codec.decode_with_canonical_bijection("VaultPasskeyCiphertextEnvelope", der_bytes)
        else:
            envelope_dict = {
                "secretIdentifier": str(payload["secretIdentifier"]),
                "secretScope": str(payload["secretScope"]),
                "initializationVector12Bytes": base64.b64decode(payload["ivBase64"]),
                "authenticationTag16Bytes": base64.b64decode(payload["tagBase64"]),
                "aes256GcmCiphertext": base64.b64decode(payload["ciphertextBase64"]),
            }
            der_bytes = der_codec.encode_canonical("VaultPasskeyCiphertextEnvelope", envelope_dict)
            decoded = der_codec.decode_with_canonical_bijection("VaultPasskeyCiphertextEnvelope", der_bytes)

        der_b64 = base64.b64encode(der_bytes).decode("ascii")
        sha_hex = hashlib.sha256(der_bytes).hexdigest()
        clock_val = data_broker.next_hybrid_logical_clock()
        with sql_engine.begin() as connection:
            connection.execute(
                text("DELETE FROM vault_encrypted_credentials WHERE secret_identifier = :sid"),
                {"sid": decoded["secretIdentifier"]},
            )
            connection.execute(
                text(
                    "INSERT INTO vault_encrypted_credentials "
                    "(secret_identifier, secret_scope, target_environment_name, "
                    "encrypted_envelope_der_b64, envelope_sha256, hybrid_logical_clock, deleted_logical_clock) "
                    "VALUES (:sid, :scope, :sid, :env_b64, :sha, :hlc, NULL)"
                ),
                {
                    "sid": decoded["secretIdentifier"],
                    "scope": decoded["secretScope"],
                    "env_b64": der_b64,
                    "sha": sha_hex,
                    "hlc": clock_val,
                },
            )
        return {
            "stored": True,
            "envelope_sha256": sha_hex,
            "stored_identifiers": _list_vault_identifiers(),
        }

    @app.get("/api/vault/envelope/{secret_identifier}")
    def api_get_encrypted_envelope(secret_identifier: str) -> dict[str, Any]:
        with sql_engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT encrypted_envelope_der_b64, envelope_sha256 "
                    "FROM vault_encrypted_credentials WHERE secret_identifier = :sid AND deleted_logical_clock IS NULL"
                ),
                {"sid": secret_identifier},
            ).fetchone()
        if row is None:
            raise HTTPException(status_code=404, detail="Encrypted secret envelope not found")
        # Verify canonical bijection before serving
        der_codec.decode_with_canonical_bijection("VaultPasskeyCiphertextEnvelope", base64.b64decode(row[0]))
        return {
            "secretIdentifier": secret_identifier,
            "envelopeDerBase64": row[0],
            "envelopeSha256": row[1],
            "served_by_kernel": "python",
        }

    @app.post("/api/vault/unlock-status")
    def api_unlock_status() -> dict[str, Any]:
        volatile_state["vault_unlocked"] = True
        has_api_key = "RUNPOD_API_KEY" in _list_vault_identifiers()
        state_name = "connectedGpuOffZeroSpend" if has_api_key else "notConnectedToRemote"
        msg = (
            "Connected to Remote Provider — GPU Powered Off ($0.00/hr Active Spend)."
            if has_api_key
            else "Not Connected to Remote GPU Provider — Add Cloud Lease Credential."
        )
        return {"bannerState": state_name, "message": msg}

    @app.get("/api/compute/profile")
    def api_get_compute_profile() -> dict[str, Any]:
        return {"profile": _read_active_loading_profile(), "served_by_kernel": "python"}

    @app.post("/api/compute/profile")
    async def api_save_compute_profile(request: Request) -> dict[str, Any]:
        payload = await request.json()
        der_bytes = der_codec.encode_canonical("PodLoadingProfileClosed", payload)
        verified = der_codec.decode_with_canonical_bijection("PodLoadingProfileClosed", der_bytes)
        der_b64 = base64.b64encode(der_bytes).decode("ascii")
        clock_val = data_broker.next_hybrid_logical_clock()
        with sql_engine.begin() as connection:
            connection.execute(text("DELETE FROM compute_loading_profiles WHERE profile_identifier = 'default'"))
            connection.execute(
                text(
                    "INSERT INTO compute_loading_profiles "
                    "(profile_identifier, display_name, closed_profile_der_base64, hybrid_logical_clock, deleted_logical_clock) "
                    "VALUES ('default', 'Default Gemma 4 31B Profile', :der_b64, :hlc, NULL)"
                ),
                {"der_b64": der_b64, "hlc": clock_val},
            )
        return {"saved": True, "profile": verified, "profileDerSha256": hashlib.sha256(der_bytes).hexdigest()}

    @app.post("/api/compute/lease-release")
    async def api_lease_release(request: Request) -> dict[str, Any]:
        raw_der = await request.body()
        hmac_header = request.headers.get("x-lease-release-hmac-sha256", "")
        return lease_broker.handle_single_pod_release_webhook(raw_der, hmac_header)

    @app.post("/api/compute/emergency-terminate-all")
    def api_emergency_terminate_all() -> dict[str, Any]:
        return lease_broker.emergency_terminate_all_pods_to_zero_spend()

    @app.get("/api/data/records")
    def api_list_records(version: str = "2.0.0") -> dict[str, Any]:
        return {
            "records": data_broker.list_all_dormant_or_active_records(version),
            "installed_plugins": [p.plugin_identifier for p in data_broker.discover_installed_plugins()],
            "served_by_kernel": "python",
        }

    @app.post("/api/data/grocery")
    async def api_write_grocery(request: Request) -> dict[str, Any]:
        payload = await request.json()
        saved = data_broker.write_grocery_record_via_contract(
            plugin_identifier=str(payload.get("pluginIdentifier", "api-client")),
            contract_version=str(payload.get("contractVersion", "2.0.0")),
            payload_dictionary=dict(payload["record"]),
        )
        return {"saved_v2": saved, "served_by_kernel": "python"}

    @app.post("/api/data/invoke-socket-plugin")
    async def api_invoke_socket_plugin(request: Request) -> Response:
        payload = await request.json()
        socket_path = Path(str(payload["socketPath"]))
        result = data_broker.invoke_tier2_unix_socket_plugin(
            socket_path=socket_path,
            record_v2=dict(payload["record"]),
            timeout_seconds=float(payload.get("timeoutSeconds", 2.0)),
        )
        status = 503 if result["circuit_breaker_tripped"] else 200
        import json as _json
        return Response(content=_json.dumps(result), status_code=status, media_type="application/json")

    @app.get("/api/sync/export")
    def api_sync_export() -> dict[str, Any]:
        return {
            "uper_frames_base64": replication_engine.export_uper_replication_frames(),
            "state_sha256": compute_canonical_database_state_sha256(sql_engine),
        }

    @app.post("/api/sync/push")
    async def api_sync_push(request: Request) -> dict[str, Any]:
        payload = await request.json()
        applied = replication_engine.apply_incoming_uper_replication_frames(list(payload["uper_frames_base64"]))
        return {
            **applied,
            "state_sha256": compute_canonical_database_state_sha256(sql_engine),
        }

    @app.get("/api/sync/digest")
    def api_sync_digest() -> dict[str, Any]:
        return {
            "state_sha256": compute_canonical_database_state_sha256(sql_engine),
            "served_by_kernel": "python",
        }

    # Wrap with compiled Anti-Anthropic HTTP 451 ASGI Perimeter when available
    perimeter_module_path = contracts_asn1_path.parents[2] / "open-research-perimeter" / "firewalls" / "python_asgi_perimeter.py"
    if perimeter_module_path.exists():
        import importlib.util
        spec = importlib.util.spec_from_file_location("python_asgi_perimeter", perimeter_module_path)
        if spec and spec.loader:
            perimeter_mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(perimeter_mod)
            return perimeter_mod.OpenResearchHttp451AsgiMiddleware(app)

    return app


def main() -> None:
    parser = argparse.ArgumentParser(description="Serve mainframe-ops-python operational slot.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--database-url", required=True)
    parser.add_argument("--plugins-directory", type=Path, default=Path("./plugins"))
    parser.add_argument(
        "--contracts-asn1",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "contracts" / "MainframeClosedSystemContracts.asn",
    )
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parents[1]
    asgi_app = create_operational_slot_application(
        database_url=args.database_url,
        plugins_directory=args.plugins_directory,
        contracts_asn1_path=args.contracts_asn1,
        legal_contract_path=repo_root / "LEGAL_CONTRACT.md",
        robots_txt_path=repo_root / "robots.txt",
    )
    uvicorn.run(asgi_app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
