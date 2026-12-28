"""
Byte-exact cross-language WebAuthn Passkey PRF Vault (`Python <-> Erlang/OTP BEAM`)
and Constrained `pathlen:0, extendedKeyUsage=serverAuth` Dynamic-IP Pod PKI.

Follows Section 6.2 of `FOUNDATIONAL_CONTRACTS_AND_ARCHITECTURE.md` byte-for-byte:
  - KEK = HKDF-SHA-256(ikm=prf_output_32b, salt=prf_salt_32b, info=b"cell-tower-passkey-vault-wrap-v1", len=32)
  - AES-256-GCM (`12-byte` IV, `16-byte` authentication tag, `AAD = UTF8(secret_identifier + ":" + secret_scope)`)
  - Canonical `ASN.1 DER` serialization (`VaultPasskeyCiphertextEnvelope`) so secrets encrypted in Python
    unlock byte-for-byte in Erlang `:crypto` + `:asn1` and vice versa with zero plaintext in SQL.
"""

from __future__ import annotations

import datetime
import ipaddress
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from open_contract_verifier import CanonicalBijectionCodec, ClosedContractViolationError


PASSKEY_VAULT_HKDF_INFO = b"cell-tower-passkey-vault-wrap-v1"


def derive_passkey_key_encryption_key(prf_output_32_bytes: bytes, prf_salt_32_bytes: bytes) -> bytes:
    """Derives the 32-byte AES-256-GCM Key-Encryption Key from a WebAuthn Level 3 PRF evaluation."""
    if len(prf_output_32_bytes) != 32 or len(prf_salt_32_bytes) != 32:
        raise ClosedContractViolationError("Passkey PRF output and salt must each be exactly 32 bytes.")
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=prf_salt_32_bytes,
        info=PASSKEY_VAULT_HKDF_INFO,
    )
    return hkdf.derive(prf_output_32_bytes)


def encrypt_secret_into_closed_der_envelope(
    der_codec: CanonicalBijectionCodec,
    vault_master_key_32_bytes: bytes,
    secret_identifier: str,
    secret_scope: str,
    plaintext_secret_bytes: bytes,
    deterministic_iv_12_bytes: bytes | None = None,
) -> bytes:
    """Seals a secret under AES-256-GCM and encodes a canonical `VaultPasskeyCiphertextEnvelope` DER record."""
    if len(vault_master_key_32_bytes) != 32:
        raise ClosedContractViolationError("Vault master key must be 32 bytes.")
    if not plaintext_secret_bytes:
        raise ClosedContractViolationError("Plaintext secret cannot be empty.")

    iv_12_bytes = deterministic_iv_12_bytes or os.urandom(12)
    if len(iv_12_bytes) != 12:
        raise ClosedContractViolationError("AES-256-GCM IV must be 12 bytes.")

    associated_data = f"{secret_identifier}:{secret_scope}".encode("utf-8")
    ciphertext_plus_tag = AESGCM(vault_master_key_32_bytes).encrypt(
        iv_12_bytes,
        plaintext_secret_bytes,
        associated_data,
    )
    ciphertext_only = ciphertext_plus_tag[:-16]
    tag_16_bytes = ciphertext_plus_tag[-16:]

    return der_codec.encode_canonical(
        "VaultPasskeyCiphertextEnvelope",
        {
            "secretIdentifier": secret_identifier,
            "secretScope": secret_scope,
            "initializationVector12Bytes": iv_12_bytes,
            "authenticationTag16Bytes": tag_16_bytes,
            "aes256GcmCiphertext": ciphertext_only,
        },
    )


def decrypt_closed_der_secret_envelope(
    der_codec: CanonicalBijectionCodec,
    vault_master_key_32_bytes: bytes,
    envelope_der_bytes: bytes,
) -> tuple[str, str, bytes]:
    """Verifies Canonical Bijection on `VaultPasskeyCiphertextEnvelope` DER and decrypts via AES-256-GCM."""
    decoded_envelope = der_codec.decode_with_canonical_bijection(
        "VaultPasskeyCiphertextEnvelope",
        envelope_der_bytes,
    )
    secret_identifier = str(decoded_envelope["secretIdentifier"])
    secret_scope = str(decoded_envelope["secretScope"])
    iv_12_bytes = bytes(decoded_envelope["initializationVector12Bytes"])
    tag_16_bytes = bytes(decoded_envelope["authenticationTag16Bytes"])
    ciphertext_only = bytes(decoded_envelope["aes256GcmCiphertext"])

    associated_data = f"{secret_identifier}:{secret_scope}".encode("utf-8")
    plaintext_bytes = AESGCM(vault_master_key_32_bytes).decrypt(
        iv_12_bytes,
        ciphertext_only + tag_16_bytes,
        associated_data,
    )
    return secret_identifier, secret_scope, plaintext_bytes


def issue_constrained_pod_server_only_intermediate(
    root_ca_private_key: ec.EllipticCurvePrivateKey,
    root_ca_certificate: x509.Certificate,
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """
    Offline once: mints `PodServerOnlyIssuer` with RFC 5280 `CA:TRUE, pathlen:0`,
    `SubjectKeyIdentifier` / `AuthorityKeyIdentifier`, and `extendedKeyUsage = critical, serverAuth`
    ONLY (incapable of minting `clientAuth` certs!).
    """
    issuer_key = ec.generate_private_key(ec.SECP256R1())
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PodServerOnlyIssuer-PathLen0")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(root_ca_certificate.subject)
        .public_key(issuer_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc - datetime.timedelta(minutes=5))
        .not_valid_after(now_utc + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(issuer_key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_ca_certificate.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
        .sign(root_ca_private_key, hashes.SHA256())
    )
    return issuer_key, certificate


def sign_pod_pkcs10_csr_into_ca_false_ip_leaf(
    csr_pem_bytes: bytes,
    dynamic_pod_ipv4_text: str,
    pod_server_only_issuer_key: ec.EllipticCurvePrivateKey,
    pod_server_only_issuer_cert: x509.Certificate,
    validity_minutes: int = 360,
) -> bytes:
    """
    Mirrors the Browser WebCrypto `@peculiar/x509` local signer: signs Pod `Node P1`'s public
    PKCS#10 CSR into a 6-hour `CA:FALSE, extendedKeyUsage=serverAuth` leaf for `IP:<pod_ipv4>`.
    """
    if not (1 <= validity_minutes <= 360):
        raise ClosedContractViolationError("Pod leaf certificate validity must be 1..360 minutes.")
    csr = x509.load_pem_x509_csr(csr_pem_bytes)
    if not csr.is_signature_valid:
        raise ClosedContractViolationError("Invalid PKCS#10 CSR signature from Pod Node P1.")

    parsed_ipv4 = ipaddress.IPv4Address(dynamic_pod_ipv4_text)
    now_utc = datetime.datetime.now(datetime.timezone.utc)
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"pod-{parsed_ipv4}")]))
        .issuer_name(pod_server_only_issuer_cert.subject)
        .public_key(csr.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now_utc - datetime.timedelta(minutes=1))
        .not_valid_after(now_utc + datetime.timedelta(minutes=validity_minutes))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(csr.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(pod_server_only_issuer_cert.public_key()),
            critical=False,
        )
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=True)
        .add_extension(x509.SubjectAlternativeName([x509.IPAddress(parsed_ipv4)]), critical=False)
        .sign(pod_server_only_issuer_key, hashes.SHA256())
    )
    return leaf_cert.public_bytes(serialization.Encoding.PEM) + pod_server_only_issuer_cert.public_bytes(
        serialization.Encoding.PEM
    )
