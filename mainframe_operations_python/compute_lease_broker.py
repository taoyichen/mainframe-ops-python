"""
Layer-3 Isolated RAM-Only Compute Lease Broker (`Node T3`, `Gate G1.3`).

Holds active lease capabilities strictly in volatile Python process RAM (`0` SQL edges,
`0` Plugin edges, `0` TLS signing keys). Enforces:
  - Hard hourly cost ceiling (`maximumHourlyRateCentsUsd <= 250`) via `CanonicalBijectionCodec`,
  - Single-pod HMAC-verified `SinglePodLeaseReleaseWebhookClosed` termination from Pod `Node P4`,
  - External autonomous wall-clock & idle lease expiration sweeper (terminates hung Pods from outside),
  - Emergency one-click `emergency_terminate_all_pods_to_zero_spend` (`$0.00/hour` kill switch),
  - Scalar-only `ComputeLeaseScalarTelemetryClosed` (`66.79` Shannon bits) emission to Kernels `T4A`/`T4B`.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import ipaddress
import secrets
from typing import Any, Protocol

from open_contract_verifier import CanonicalBijectionCodec, ClosedContractViolationError


class CloudPodProviderAdapter(Protocol):
    """Thin protocol implemented by `RunpodSdkProviderAdapter` and deterministic local test doubles."""

    def create_gpu_pod(self, api_key: str, loading_profile: dict[str, Any], launch_packet_der: bytes, release_hmac_hex: str) -> dict[str, Any]: ...

    def list_active_pods(self, api_key: str) -> list[dict[str, Any]]: ...

    def terminate_pod_by_identifier(self, api_key: str, pod_identifier: str) -> None: ...


@dataclass
class VolatileLeaseEntry:
    lease_slot_index: int
    pod_identifier: str
    volatile_cloud_api_key: str
    release_hmac_secret: bytes
    public_ipv4_integer: int
    public_tcp_port: int
    hourly_rate_cents_usd: int
    started_epoch_seconds: int
    lease_expiration_epoch_seconds: int
    idle_shutdown_seconds: int
    pod_mutual_tls_verified: bool = False


class IsolatedRamComputeLeaseBroker:
    """Isolated Node T3 actor storing zero secrets on disk or SQL."""

    def __init__(self, asn1_contract_source: str, provider_adapter: CloudPodProviderAdapter) -> None:
        self.der_codec = CanonicalBijectionCodec(asn1_contract_source, "der")
        self.provider_adapter = provider_adapter
        self._leases_by_slot: dict[int, VolatileLeaseEntry] = {}
        self._last_verified_api_key: str | None = None

    def provision_compute_lease(
        self,
        provision_packet_der_bytes: bytes,
        current_epoch_seconds: int,
    ) -> tuple[int, bytes, bytes]:
        """
        Decodes `ComputeLeaseProvisionPacket`, enforces `<= 250 cents/hr` and `<= 360 min`
        at the closed ASN.1 boundary, emits `PodContainerLaunchPacketClosed` (`60.48 bits`)
        without the cloud API key, and registers the external deadline timer in volatile RAM.
        """
        provision_packet = self.der_codec.decode_with_canonical_bijection(
            "ComputeLeaseProvisionPacket",
            provision_packet_der_bytes,
        )
        cloud_api_key = str(provision_packet["cloudProviderApiKey"])
        loading_profile_der = bytes(provision_packet["loadingProfileDer"])
        loading_profile = dict(
            self.der_codec.decode_with_canonical_bijection(
                "PodLoadingProfileClosed",
                loading_profile_der,
            )
        )
        self._last_verified_api_key = cloud_api_key

        allocated_slot: int | None = None
        for candidate_slot in range(16):
            if candidate_slot not in self._leases_by_slot:
                allocated_slot = candidate_slot
                break
        if allocated_slot is None:
            raise ClosedContractViolationError("All 16 volatile lease slots are currently occupied.")

        launch_packet_dict = {
            "leaseSlotIndex": allocated_slot,
            "loadingProfileDer": loading_profile_der,
            "enforcedLeafRole": "serverAuthNonCaLeafOnly",
        }
        launch_packet_der = self.der_codec.encode_canonical(
            "PodContainerLaunchPacketClosed",
            launch_packet_dict,
        )
        release_hmac_secret = secrets.token_bytes(32)

        created_pod = self.provider_adapter.create_gpu_pod(
            api_key=cloud_api_key,
            loading_profile=loading_profile,
            launch_packet_der=launch_packet_der,
            release_hmac_hex=release_hmac_secret.hex(),
        )
        quoted_rate_cents = int(created_pod["hourly_rate_cents_usd"])
        if quoted_rate_cents > int(loading_profile["maximumHourlyRateCentsUsd"]):
            self.provider_adapter.terminate_pod_by_identifier(cloud_api_key, str(created_pod["pod_id"]))
            raise ClosedContractViolationError(
                f"Provider rate {quoted_rate_cents}c/hr exceeded ceiling {loading_profile['maximumHourlyRateCentsUsd']}c/hr; terminated immediately."
            )

        ipv4_int = int(ipaddress.IPv4Address(str(created_pod["public_ipv4"])))
        maximum_runtime_seconds = int(loading_profile["maximumRuntimeMinutes"]) * 60
        self._leases_by_slot[allocated_slot] = VolatileLeaseEntry(
            lease_slot_index=allocated_slot,
            pod_identifier=str(created_pod["pod_id"]),
            volatile_cloud_api_key=cloud_api_key,
            release_hmac_secret=release_hmac_secret,
            public_ipv4_integer=ipv4_int,
            public_tcp_port=int(created_pod["public_tcp_port"]),
            hourly_rate_cents_usd=quoted_rate_cents,
            started_epoch_seconds=current_epoch_seconds,
            lease_expiration_epoch_seconds=current_epoch_seconds + maximum_runtime_seconds,
            idle_shutdown_seconds=int(loading_profile["idleShutdownMinutes"]) * 60,
            pod_mutual_tls_verified=bool(created_pod.get("mutual_tls_ready", False)),
        )
        return allocated_slot, launch_packet_der, release_hmac_secret

    def handle_single_pod_release_webhook(
        self,
        webhook_der_bytes: bytes,
        provided_hmac_hex: str,
    ) -> dict[str, Any]:
        """Validates `SinglePodLeaseReleaseWebhookClosed` (`6.00 bits`) + constant-time HMAC and terminates that Pod."""
        decoded_webhook = self.der_codec.decode_with_canonical_bijection(
            "SinglePodLeaseReleaseWebhookClosed",
            webhook_der_bytes,
        )
        slot_index = int(decoded_webhook["leaseSlotIndex"])
        lease_entry = self._leases_by_slot.get(slot_index)
        if lease_entry is None:
            raise ClosedContractViolationError(f"No active lease in slot {slot_index}.")

        expected_hmac = hmac.new(
            lease_entry.release_hmac_secret,
            webhook_der_bytes,
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(expected_hmac, provided_hmac_hex):
            raise ClosedContractViolationError("Invalid single-pod lease release HMAC signature.")

        self.provider_adapter.terminate_pod_by_identifier(
            lease_entry.volatile_cloud_api_key,
            lease_entry.pod_identifier,
        )
        del self._leases_by_slot[slot_index]
        return {
            "terminated_pod_identifier": lease_entry.pod_identifier,
            "lease_slot_index": slot_index,
            "exit_reason": decoded_webhook["exitReason"],
            "active_leases_remaining": len(self._leases_by_slot),
        }

    def enforce_external_deadlines_and_idle_caps(
        self,
        current_epoch_seconds: int,
        observed_idle_seconds_by_slot: dict[int, int] | None = None,
    ) -> list[str]:
        """External dead-man sweeper: terminates expired or idle Pods even if the Pod itself hung or lost network."""
        idle_map = observed_idle_seconds_by_slot or {}
        terminated_ids: list[str] = []
        for slot_index, lease_entry in list(self._leases_by_slot.items()):
            observed_idle = idle_map.get(slot_index, 0)
            if (
                current_epoch_seconds >= lease_entry.lease_expiration_epoch_seconds
                or observed_idle >= lease_entry.idle_shutdown_seconds
            ):
                self.provider_adapter.terminate_pod_by_identifier(
                    lease_entry.volatile_cloud_api_key,
                    lease_entry.pod_identifier,
                )
                terminated_ids.append(lease_entry.pod_identifier)
                del self._leases_by_slot[slot_index]
        return terminated_ids

    def emergency_terminate_all_pods_to_zero_spend(self, explicit_api_key: str | None = None) -> dict[str, Any]:
        """Red `$0.00/hr` Emergency Kill Switch: terminates all tracked AND provider-listed Pods and wipes RAM keys."""
        terminated_ids: list[str] = []
        candidate_api_key = explicit_api_key or self._last_verified_api_key

        for slot_index, lease_entry in list(self._leases_by_slot.items()):
            self.provider_adapter.terminate_pod_by_identifier(
                lease_entry.volatile_cloud_api_key,
                lease_entry.pod_identifier,
            )
            terminated_ids.append(lease_entry.pod_identifier)
            del self._leases_by_slot[slot_index]

        if candidate_api_key:
            for remote_pod in self.provider_adapter.list_active_pods(candidate_api_key):
                remote_id = str(remote_pod.get("id", "")).strip()
                if remote_id and remote_id not in terminated_ids:
                    self.provider_adapter.terminate_pod_by_identifier(candidate_api_key, remote_id)
                    terminated_ids.append(remote_id)

        self._leases_by_slot.clear()
        return {
            "terminated_pod_identifiers": terminated_ids,
            "active_leases_remaining": 0,
            "hourly_rate_cents_usd": 0,
        }

    def emit_scalar_telemetry_der(
        self,
        vault_unlocked: bool,
        current_epoch_seconds: int,
    ) -> bytes:
        """Emits `ComputeLeaseScalarTelemetryClosed` (`66.79 bits < 128 bits`) with honest 5-state banner status."""
        if not vault_unlocked:
            banner_state = "vaultLocked"
            ipv4_value, tcp_port, rate_cents, remaining_minutes = 0, 1, 0, 0
        elif self._last_verified_api_key is None:
            banner_state = "notConnectedToRemote"
            ipv4_value, tcp_port, rate_cents, remaining_minutes = 0, 1, 0, 0
        elif not self._leases_by_slot:
            banner_state = "connectedGpuOffZeroSpend"
            ipv4_value, tcp_port, rate_cents, remaining_minutes = 0, 1, 0, 0
        else:
            active_lease = next(iter(self._leases_by_slot.values()))
            banner_state = (
                "podRunningMtlsVerified"
                if active_lease.pod_mutual_tls_verified
                else "podBootingWaitingProps"
            )
            ipv4_value = active_lease.public_ipv4_integer
            tcp_port = active_lease.public_tcp_port
            rate_cents = active_lease.hourly_rate_cents_usd
            remaining_seconds = max(0, active_lease.lease_expiration_epoch_seconds - current_epoch_seconds)
            remaining_minutes = min(360, remaining_seconds // 60)

        return self.der_codec.encode_canonical(
            "ComputeLeaseScalarTelemetryClosed",
            {
                "bannerState": banner_state,
                "publicIpv4Address": ipv4_value,
                "publicTcpPort": tcp_port,
                "hourlyRateCentsUsd": rate_cents,
                "remainingLeaseMinutes": remaining_minutes,
            },
        )
