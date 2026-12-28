"""
Closed-Contract Data Broker, SMT-Verified Bidirectional `V1 <-> V2` Lens Engine,
Tier-1 Declarative + Tier-2 Unix-Socket Polyglot Plugin Host (`5s` Circuit Breaker),
and Dormant `/data/` Collection Vault (`Node T5`).
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import socket
import time
from typing import Any

import lxml.etree as xml_element_tree
from sqlalchemy import text
from sqlalchemy.engine import Engine

from open_contract_verifier import (
    CanonicalBijectionCodec,
    ClosedContractViolationError,
    verify_plugin_manifest_and_contracts,
)


GROCERY_CONTRACT_URI = "urn:cell-tower:contract:grocery-item"
PERSONAL_NOTE_CONTRACT_URI = "urn:cell-tower:contract:personal-note"
APPLICATION_CONTRACT_URI = "urn:cell-tower:contract:application-record"


@dataclass(frozen=True)
class LoadedPluginCartridge:
    plugin_identifier: str
    execution_tier: str
    target_contract_uri: str
    target_contract_version: str
    access_mode: str
    unix_socket_path: Path | None = None


class ClosedContractDataBroker:
    """Mediates 100% of plugin reads and writes without exposing `DATABASE_URL` or SQL DDL."""

    def __init__(self, sql_engine: Engine, asn1_contract_source: str, plugins_directory: Path) -> None:
        self.sql_engine = sql_engine
        self.asn1_source = asn1_contract_source
        self.der_codec = CanonicalBijectionCodec(asn1_contract_source, "der")
        self.uper_codec = CanonicalBijectionCodec(asn1_contract_source, "uper")
        self.jer_codec = CanonicalBijectionCodec(asn1_contract_source, "jer")
        self.plugins_directory = plugins_directory
        self._logical_clock = int(time.time() * 1000)

    def next_hybrid_logical_clock(self, observed_peer_clock: int = 0) -> int:
        wall_ms = int(time.time() * 1000)
        self._logical_clock = max(self._logical_clock, observed_peer_clock, wall_ms) + 1
        return self._logical_clock

    def discover_installed_plugins(self) -> list[LoadedPluginCartridge]:
        """Hot-discovers zero-DDL plugin manifests in `plugins_directory` without restarting or editing kernel code."""
        if not self.plugins_directory.exists():
            return []
        discovered: list[LoadedPluginCartridge] = []
        namespace_map = {"pm": "urn:cell-tower:contract:plugin-manifest:1.0"}
        for manifest_path in sorted(self.plugins_directory.glob("*.xml")):
            verify_plugin_manifest_and_contracts(manifest_path)
            root = xml_element_tree.parse(str(manifest_path)).getroot()
            plugin_id = str(root.attrib["pluginIdentifier"])
            tier = str(root.attrib["executionTier"])
            grants = root.xpath("pm:CapabilityGrant", namespaces=namespace_map)
            first_grant = grants[0]
            socket_candidate = self.plugins_directory / f"{plugin_id}.sock"
            discovered.append(
                LoadedPluginCartridge(
                    plugin_identifier=plugin_id,
                    execution_tier=tier,
                    target_contract_uri=str(first_grant.attrib["targetContractUri"]),
                    target_contract_version=str(first_grant.attrib["targetContractVersion"]),
                    access_mode=str(first_grant.attrib["accessMode"]),
                    unix_socket_path=socket_candidate if tier == "tier2_polyglot_unix_socket" else None,
                )
            )
        return discovered

    @staticmethod
    def lens_upcast_grocery_v1_to_v2(record_v1: dict[str, Any]) -> dict[str, Any]:
        return {
            "recordIdentifier": str(record_v1["recordIdentifier"]),
            "itemName": str(record_v1["itemName"]),
            "quantityUnits": int(record_v1["quantityUnits"]),
            "purchaseStatus": str(record_v1["purchaseStatus"]),
            "aisleCategory": "uncategorized",
        }

    @staticmethod
    def lens_get_grocery_v1(stored_v2: dict[str, Any]) -> dict[str, Any]:
        return {
            "recordIdentifier": str(stored_v2["recordIdentifier"]),
            "itemName": str(stored_v2["itemName"]),
            "quantityUnits": int(stored_v2["quantityUnits"]),
            "purchaseStatus": str(stored_v2["purchaseStatus"]),
        }

    @staticmethod
    def lens_put_grocery_v1(stored_v2: dict[str, Any], edited_v1: dict[str, Any]) -> dict[str, Any]:
        return {
            "recordIdentifier": str(edited_v1["recordIdentifier"]),
            "itemName": str(edited_v1["itemName"]),
            "quantityUnits": int(edited_v1["quantityUnits"]),
            "purchaseStatus": str(edited_v1["purchaseStatus"]),
            "aisleCategory": str(stored_v2["aisleCategory"]),
        }

    def write_grocery_record_via_contract(
        self,
        plugin_identifier: str,
        contract_version: str,
        payload_dictionary: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Writes a Grocery record through either `1.0.0` (`GroceryItemClosedVersion1` via Bidirectional Lens)
        or `2.0.0` (`ClosedDomainRecordV2`), persisting canonical `ASN.1 DER` + `UPER` replication outbox.
        """
        if contract_version == "1.0.0":
            # Verify incoming payload obeys closed Version 1 contract (`0` unknown fields!)
            v1_der = self.der_codec.encode_canonical("GroceryItemClosedVersion1", payload_dictionary)
            verified_v1 = self.der_codec.decode_with_canonical_bijection("GroceryItemClosedVersion1", v1_der)
            existing_v2 = self.read_grocery_record_v2(str(verified_v1["recordIdentifier"]))
            if existing_v2 is None:
                canonical_v2 = self.lens_upcast_grocery_v1_to_v2(verified_v1)
            else:
                canonical_v2 = self.lens_put_grocery_v1(existing_v2, verified_v1)
        elif contract_version == "2.0.0":
            canonical_v2 = payload_dictionary
        else:
            raise ClosedContractViolationError(f"Unsupported grocery contract version: {contract_version}")

        canonical_der = self.der_codec.encode_canonical("ClosedDomainRecordV2", canonical_v2)
        verified_v2 = self.der_codec.decode_with_canonical_bijection("ClosedDomainRecordV2", canonical_der)
        closed_jer_text = self.jer_codec.encode_canonical("ClosedDomainRecordV2", verified_v2).decode("utf-8")
        der_base64 = base64.b64encode(canonical_der).decode("ascii")
        der_sha256 = hashlib.sha256(canonical_der).hexdigest()
        clock_value = self.next_hybrid_logical_clock()

        dummy_envelope = {
            "secretIdentifier": "domain_sync_marker",
            "secretScope": "workloadRuntimeCredential",
            "initializationVector12Bytes": b"\x00" * 12,
            "authenticationTag16Bytes": b"\x00" * 16,
            "aes256GcmCiphertext": b"\x00",
        }
        uper_frame_bytes = self.uper_codec.encode_canonical(
            "DualTowerHlcReplicationFrameClosed",
            {
                "hybridLogicalClock": clock_value,
                "isTombstoneDelete": False,
                "domainRecord": verified_v2,
                "encryptedVaultEnvelope": dummy_envelope,
            },
        )
        uper_base64 = base64.b64encode(uper_frame_bytes).decode("ascii")
        uper_sha256 = hashlib.sha256(uper_frame_bytes).hexdigest()

        with self.sql_engine.begin() as connection:
            existing_row = connection.execute(
                text("SELECT record_identifier FROM core_domain_records WHERE record_identifier = :rid"),
                {"rid": verified_v2["recordIdentifier"]},
            ).fetchone()
            parameters = {
                "rid": verified_v2["recordIdentifier"],
                "curi": GROCERY_CONTRACT_URI,
                "cver": "2.0.0",
                "title": f"{verified_v2['itemName']} ({verified_v2['quantityUnits']})",
                "status": verified_v2["purchaseStatus"],
                "der_b64": der_base64,
                "jer_json": closed_jer_text,
                "sha": der_sha256,
                "plugin": plugin_identifier,
                "hlc": clock_value,
            }
            if existing_row is None:
                connection.execute(
                    text(
                        "INSERT INTO core_domain_records "
                        "(record_identifier, tenant_identifier, contract_uri, contract_version, title_summary, "
                        "status_facet, canonical_der_base64, closed_jer_json_view, canonical_der_sha256, "
                        "last_modified_by_plugin, hybrid_logical_clock, deleted_logical_clock) "
                        "VALUES (:rid, 'primary', :curi, :cver, :title, :status, :der_b64, :jer_json, :sha, :plugin, :hlc, NULL)"
                    ),
                    parameters,
                )
            else:
                connection.execute(
                    text(
                        "UPDATE core_domain_records SET contract_version = :cver, title_summary = :title, "
                        "status_facet = :status, canonical_der_base64 = :der_b64, closed_jer_json_view = :jer_json, "
                        "canonical_der_sha256 = :sha, last_modified_by_plugin = :plugin, hybrid_logical_clock = :hlc, "
                        "deleted_logical_clock = NULL WHERE record_identifier = :rid"
                    ),
                    parameters,
                )

            connection.execute(
                text(
                    "INSERT INTO core_replication_outbox "
                    "(hybrid_logical_clock, target_table_name, record_primary_key, uper_wire_frame_base64, wire_frame_sha256) "
                    "VALUES (:hlc, 'core_domain_records', :rid, :uper_b64, :wsha)"
                ),
                {"hlc": clock_value, "rid": verified_v2["recordIdentifier"], "uper_b64": uper_base64, "wsha": uper_sha256},
            )

        return verified_v2

    def read_grocery_record_v2(self, record_identifier: str) -> dict[str, Any] | None:
        with self.sql_engine.connect() as connection:
            row = connection.execute(
                text(
                    "SELECT canonical_der_base64 FROM core_domain_records "
                    "WHERE record_identifier = :rid AND deleted_logical_clock IS NULL"
                ),
                {"rid": record_identifier},
            ).fetchone()
        if row is None:
            return None
        der_bytes = base64.b64decode(row[0])
        return self.der_codec.decode_with_canonical_bijection("ClosedDomainRecordV2", der_bytes)

    def list_all_dormant_or_active_records(self, view_version: str = "2.0.0") -> list[dict[str, Any]]:
        """Lists all non-deleted closed records (powering both plugins and the 0-plugin `/data/` Dormant Vault)."""
        with self.sql_engine.connect() as connection:
            rows = connection.execute(
                text(
                    "SELECT record_identifier, contract_uri, contract_version, canonical_der_base64, "
                    "canonical_der_sha256, last_modified_by_plugin, hybrid_logical_clock "
                    "FROM core_domain_records WHERE deleted_logical_clock IS NULL ORDER BY record_identifier ASC"
                )
            ).fetchall()

        records: list[dict[str, Any]] = []
        for row in rows:
            der_bytes = base64.b64decode(row[3])
            decoded_v2 = self.der_codec.decode_with_canonical_bijection("ClosedDomainRecordV2", der_bytes)
            projected = self.lens_get_grocery_v1(decoded_v2) if view_version == "1.0.0" else decoded_v2
            records.append(
                {
                    "record_identifier": row[0],
                    "contract_uri": row[1],
                    "contract_version": row[2],
                    "canonical_der_sha256": row[4],
                    "last_modified_by_plugin": row[5],
                    "hybrid_logical_clock": int(row[6]),
                    "record": projected,
                }
            )
        return records

    @staticmethod
    def _connect_unix_domain_socket_safely(client_socket: socket.socket, socket_path: Path) -> None:
        resolved_socket_path = socket_path.resolve()
        raw_path_text = str(resolved_socket_path)
        if len(raw_path_text.encode("utf-8")) <= 100:
            client_socket.connect(raw_path_text)
            return
        if not resolved_socket_path.parent.exists():
            raise FileNotFoundError(f"Socket parent directory missing: {resolved_socket_path.parent}")
        directory_descriptor = os.open(str(resolved_socket_path.parent), os.O_RDONLY)
        try:
            short_fd_path = f"/proc/self/fd/{directory_descriptor}/{resolved_socket_path.name}"
            if Path("/proc/self/fd").exists():
                client_socket.connect(short_fd_path)
            else:
                previous_working_directory = os.getcwd()
                try:
                    os.chdir(str(resolved_socket_path.parent))
                    client_socket.connect(resolved_socket_path.name)
                finally:
                    os.chdir(previous_working_directory)
        finally:
            os.close(directory_descriptor)

    def invoke_tier2_unix_socket_plugin(
        self,
        socket_path: Path,
        record_v2: dict[str, Any],
        timeout_seconds: float = 5.0,
    ) -> dict[str, Any]:
        """
        Communicates with a sandboxed Tier-2 polyglot daemon over `4-byte big-endian length + ASN.1 DER`
        with a strict 5-second circuit breaker so a crashed/`SIGKILL`ed plugin never hangs the Cell Tower!
        """
        request_der = self.der_codec.encode_canonical("ClosedDomainRecordV2", record_v2)
        framed_request = len(request_der).to_bytes(4, "big") + request_der

        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client_socket:
                client_socket.settimeout(timeout_seconds)
                self._connect_unix_domain_socket_safely(client_socket, socket_path)
                client_socket.sendall(framed_request)

                header_bytes = self._receive_exact_bytes(client_socket, 4)
                response_length = int.from_bytes(header_bytes, "big")
                if response_length == 0 or response_length > 65536:
                    raise ClosedContractViolationError(f"Invalid Tier-2 frame size: {response_length}")
                response_der = self._receive_exact_bytes(client_socket, response_length)
        except (OSError, EOFError, TimeoutError, ClosedContractViolationError) as socket_failure:
            return {
                "circuit_breaker_tripped": True,
                "error_summary": f"Tier-2 plugin isolated by circuit breaker: {socket_failure}",
            }

        decoded_response = self.der_codec.decode_with_canonical_bijection("ClosedDomainRecordV2", response_der)
        saved_v2 = self.write_grocery_record_via_contract(
            plugin_identifier=socket_path.stem,
            contract_version="2.0.0",
            payload_dictionary=decoded_response,
        )
        return {
            "circuit_breaker_tripped": False,
            "record": saved_v2,
        }

    @staticmethod
    def _receive_exact_bytes(connected_socket: socket.socket, byte_count: int) -> bytes:
        chunks: list[bytes] = []
        remaining = byte_count
        while remaining > 0:
            piece = connected_socket.recv(remaining)
            if not piece:
                raise EOFError("Tier-2 plugin socket closed mid-frame (process crashed or SIGKILLed).")
            chunks.append(piece)
            remaining -= len(piece)
        return b"".join(chunks)
