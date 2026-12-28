"""
Dual-Tower Hostile-Network (`0`-or-`1` Partition) Join-Semilattice HLC Replication Engine (`Node T6`).

Transmits compact 5G-style `ASN.1 UPER` `DualTowerHlcReplicationFrameClosed` packets and merges
concurrent offline edits deterministically via `(hybrid_logical_clock, canonical_der_sha256)`
Join-Semilattice ordering across heterogeneous SQL engines (`PostgreSQL 19 <-> SQLite 3 WAL`).
"""

from __future__ import annotations

import base64
import hashlib
from typing import Any

from sqlalchemy import text
from sqlalchemy.engine import Engine

from open_contract_verifier import CanonicalBijectionCodec


class DualTowerHlcReplicationEngine:
    """Engine-agnostic Join-Semilattice HLC replicator over `ASN.1 UPER`."""

    def __init__(self, sql_engine: Engine, asn1_contract_source: str) -> None:
        self.sql_engine = sql_engine
        self.der_codec = CanonicalBijectionCodec(asn1_contract_source, "der")
        self.uper_codec = CanonicalBijectionCodec(asn1_contract_source, "uper")
        self.jer_codec = CanonicalBijectionCodec(asn1_contract_source, "jer")

    def export_uper_replication_frames(self) -> list[str]:
        """Exports current domain and encrypted vault state as base64-encoded `ASN.1 UPER` wire frames."""
        dummy_record = {
            "recordIdentifier": "vault_only_frame",
            "itemName": "VaultEnvelopeSync",
            "quantityUnits": 1,
            "purchaseStatus": "needed",
            "aisleCategory": "uncategorized",
        }
        dummy_vault = {
            "secretIdentifier": "domain_only_frame",
            "secretScope": "workloadRuntimeCredential",
            "initializationVector12Bytes": b"\x00" * 12,
            "authenticationTag16Bytes": b"\x00" * 16,
            "aes256GcmCiphertext": b"\x00",
        }

        frames_b64: list[str] = []
        with self.sql_engine.connect() as connection:
            domain_rows = connection.execute(
                text(
                    "SELECT canonical_der_base64, hybrid_logical_clock, deleted_logical_clock "
                    "FROM core_domain_records ORDER BY hybrid_logical_clock ASC"
                )
            ).fetchall()
            for der_b64, clock_val, deleted_clock in domain_rows:
                decoded_domain = self.der_codec.decode_with_canonical_bijection(
                    "ClosedDomainRecordV2",
                    base64.b64decode(der_b64),
                )
                uper_bytes = self.uper_codec.encode_canonical(
                    "DualTowerHlcReplicationFrameClosed",
                    {
                        "hybridLogicalClock": int(deleted_clock or clock_val),
                        "isTombstoneDelete": deleted_clock is not None,
                        "domainRecord": decoded_domain,
                        "encryptedVaultEnvelope": dummy_vault,
                    },
                )
                frames_b64.append(base64.b64encode(uper_bytes).decode("ascii"))

            vault_rows = connection.execute(
                text(
                    "SELECT encrypted_envelope_der_b64, hybrid_logical_clock, deleted_logical_clock "
                    "FROM vault_encrypted_credentials ORDER BY hybrid_logical_clock ASC"
                )
            ).fetchall()
            for env_b64, clock_val, deleted_clock in vault_rows:
                decoded_env = self.der_codec.decode_with_canonical_bijection(
                    "VaultPasskeyCiphertextEnvelope",
                    base64.b64decode(env_b64),
                )
                uper_bytes = self.uper_codec.encode_canonical(
                    "DualTowerHlcReplicationFrameClosed",
                    {
                        "hybridLogicalClock": int(deleted_clock or clock_val),
                        "isTombstoneDelete": deleted_clock is not None,
                        "domainRecord": dummy_record,
                        "encryptedVaultEnvelope": decoded_env,
                    },
                )
                frames_b64.append(base64.b64encode(uper_bytes).decode("ascii"))

        return frames_b64

    def apply_incoming_uper_replication_frames(self, uper_frames_base64: list[str]) -> dict[str, int]:
        """Applies incoming `ASN.1 UPER` frames via the Z3-proven Join-Semilattice `(hlc, sha256)` rule."""
        applied_domain = 0
        applied_vault = 0

        with self.sql_engine.begin() as connection:
            for frame_b64 in uper_frames_base64:
                uper_bytes = base64.b64decode(frame_b64)
                frame = self.uper_codec.decode_with_canonical_bijection(
                    "DualTowerHlcReplicationFrameClosed",
                    uper_bytes,
                )
                incoming_clock = int(frame["hybridLogicalClock"])
                is_tombstone = bool(frame["isTombstoneDelete"])
                domain_rec: dict[str, Any] = frame["domainRecord"]
                vault_env: dict[str, Any] = frame["encryptedVaultEnvelope"]

                if domain_rec["recordIdentifier"] != "vault_only_frame":
                    der_bytes = self.der_codec.encode_canonical("ClosedDomainRecordV2", domain_rec)
                    incoming_sha = hashlib.sha256(der_bytes).hexdigest()
                    current = connection.execute(
                        text(
                            "SELECT hybrid_logical_clock, canonical_der_sha256, deleted_logical_clock "
                            "FROM core_domain_records WHERE record_identifier = :rid"
                        ),
                        {"rid": domain_rec["recordIdentifier"]},
                    ).fetchone()

                    should_win = False
                    if current is None:
                        should_win = True
                    else:
                        local_clock = int(current[2] or current[0])
                        local_sha = str(current[1])
                        if (incoming_clock, incoming_sha) > (local_clock, local_sha):
                            should_win = True

                    if should_win:
                        applied_domain += 1
                        der_b64 = base64.b64encode(der_bytes).decode("ascii")
                        jer_text = self.jer_codec.encode_canonical("ClosedDomainRecordV2", domain_rec).decode("utf-8")
                        deleted_val = incoming_clock if is_tombstone else None
                        params = {
                            "rid": domain_rec["recordIdentifier"],
                            "title": f"{domain_rec['itemName']} ({domain_rec['quantityUnits']})",
                            "status": domain_rec["purchaseStatus"],
                            "der_b64": der_b64,
                            "jer_json": jer_text,
                            "sha": incoming_sha,
                            "hlc": incoming_clock,
                            "del_hlc": deleted_val,
                        }
                        if current is None:
                            connection.execute(
                                text(
                                    "INSERT INTO core_domain_records "
                                    "(record_identifier, tenant_identifier, contract_uri, contract_version, "
                                    "title_summary, status_facet, canonical_der_base64, closed_jer_json_view, "
                                    "canonical_der_sha256, last_modified_by_plugin, hybrid_logical_clock, deleted_logical_clock) "
                                    "VALUES (:rid, 'primary', 'urn:cell-tower:contract:grocery-item', '2.0.0', "
                                    ":title, :status, :der_b64, :jer_json, :sha, 'hlc-peer-sync', :hlc, :del_hlc)"
                                ),
                                params,
                            )
                        else:
                            connection.execute(
                                text(
                                    "UPDATE core_domain_records SET title_summary = :title, status_facet = :status, "
                                    "canonical_der_base64 = :der_b64, closed_jer_json_view = :jer_json, "
                                    "canonical_der_sha256 = :sha, hybrid_logical_clock = :hlc, "
                                    "deleted_logical_clock = :del_hlc WHERE record_identifier = :rid"
                                ),
                                params,
                            )

                if vault_env["secretIdentifier"] != "domain_only_frame":
                    env_der = self.der_codec.encode_canonical("VaultPasskeyCiphertextEnvelope", vault_env)
                    incoming_env_sha = hashlib.sha256(env_der).hexdigest()
                    current_v = connection.execute(
                        text(
                            "SELECT hybrid_logical_clock, envelope_sha256, deleted_logical_clock "
                            "FROM vault_encrypted_credentials WHERE secret_identifier = :sid"
                        ),
                        {"sid": vault_env["secretIdentifier"]},
                    ).fetchone()
                    win_v = current_v is None or (incoming_clock, incoming_env_sha) > (
                        int(current_v[2] or current_v[0]),
                        str(current_v[1]),
                    )
                    if win_v:
                        applied_vault += 1
                        env_b64 = base64.b64encode(env_der).decode("ascii")
                        del_v = incoming_clock if is_tombstone else None
                        v_params = {
                            "sid": vault_env["secretIdentifier"],
                            "scope": vault_env["secretScope"],
                            "env_b64": env_b64,
                            "sha": incoming_env_sha,
                            "hlc": incoming_clock,
                            "del_hlc": del_v,
                        }
                        if current_v is None:
                            connection.execute(
                                text(
                                    "INSERT INTO vault_encrypted_credentials "
                                    "(secret_identifier, secret_scope, target_environment_name, "
                                    "encrypted_envelope_der_b64, envelope_sha256, hybrid_logical_clock, deleted_logical_clock) "
                                    "VALUES (:sid, :scope, :sid, :env_b64, :sha, :hlc, :del_hlc)"
                                ),
                                v_params,
                            )
                        else:
                            connection.execute(
                                text(
                                    "UPDATE vault_encrypted_credentials SET secret_scope = :scope, "
                                    "encrypted_envelope_der_b64 = :env_b64, envelope_sha256 = :sha, "
                                    "hybrid_logical_clock = :hlc, deleted_logical_clock = :del_hlc "
                                    "WHERE secret_identifier = :sid"
                                ),
                                v_params,
                            )

        return {
            "applied_domain_records": applied_domain,
            "applied_vault_envelopes": applied_vault,
        }
