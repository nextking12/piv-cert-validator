"""Generate a reproducible, 100% synthetic X.509 PKI for PIV/PIV-I validation tests.

Creates an offline, clean-room 3-tier hierarchy:
  - Synthetic Root CA (RSA-4096, BasicConstraints ca=True, path_length=1)
  - Synthetic Issuing CA (RSA-2048, BasicConstraints ca=True, path_length=0)
  - Synthetic Rogue CA (untrusted, omitted from the trust store)
  - Valid PIV Auth, PIV-I Auth, and Card Auth leaf certificates
  - Negative / attack-vector certificates (expired, not-yet-valid, weak RSA-1024,
    wrong EKU, missing SAN, revoked, untrusted CA, tampered signature)
  - Fresh and expired Issuing CA CRLs (PEM and DER)
  - manifest.json recording serials and paths for tests and the mock responder

Usage:
    uv run python scripts/generate_test_pki.py
    uv run python scripts/generate_test_pki.py --output-dir artifacts/pki --base-url http://127.0.0.1:8080
"""

from __future__ import annotations

import argparse
import base64
import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import (
    AuthorityInformationAccessOID,
    ExtendedKeyUsageOID,
    NameOID,
    ObjectIdentifier,
)

# Public NIST CSOR / FIPS 201 / Federal PKI OIDs (from public specifications)
OID_PIV_FASC_N = ObjectIdentifier("2.16.840.1.101.3.6.6")
OID_PIV_CARD_AUTH_EKU = ObjectIdentifier("2.16.840.1.101.3.6.8")
OID_FPKI_COMMON_AUTHENTICATION = ObjectIdentifier("2.16.840.1.101.3.2.1.3.13")
OID_FPKI_COMMON_CARD_AUTH = ObjectIdentifier("2.16.840.1.101.3.2.1.3.17")
OID_FPKI_PIVI_HARDWARE = ObjectIdentifier("2.16.840.1.101.3.2.1.3.18")

PrivateKey = rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey


@dataclass(frozen=True)
class GeneratedPKI:
    """Paths and metadata returned by `generate_pki` for CLI or pytest reuse."""

    root_dir: Path
    trust_dir: Path
    ca_dir: Path
    certs_dir: Path
    crl_dir: Path
    manifest_path: Path
    manifest: dict[str, Any]


def _encode_der_octet_string(payload: bytes) -> bytes:
    """Encode raw bytes as an ASN.1 DER OCTET STRING (tag 0x04).

    `cryptography.x509.OtherName` expects a DER-encoded ASN.1 value.
    For PIV FASC-N (OID 2.16.840.1.101.3.6.6), the value is a 25-byte OCTET STRING.
    """
    length = len(payload)
    if length < 0x80:
        header = bytes([0x04, length])
    else:
        length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([0x04, 0x80 | len(length_bytes)]) + length_bytes
    return header + payload


def _build_synthetic_fasc_n(seed_byte: int = 0x5A) -> bytes:
    """Return a 25-byte synthetic FASC-N placeholder (non-real, deterministic)."""
    # 25 bytes (200 bits) matches the FIPS 201 FASC-N container length without
    # encoding any real agency or person identifier.
    return bytes((seed_byte + i) % 256 for i in range(25))


def _write_pem_cert(path: Path, cert: x509.Certificate) -> None:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def _write_pem_key(path: Path, key: PrivateKey) -> None:
    path.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )


def _write_crl(pem_path: Path, der_path: Path, crl: x509.CertificateRevocationList) -> None:
    pem_path.write_bytes(crl.public_bytes(serialization.Encoding.PEM))
    der_path.write_bytes(crl.public_bytes(serialization.Encoding.DER))


def _der_to_pem_cert(der_bytes: bytes) -> bytes:
    """Wrap raw DER certificate bytes in standard PEM armor."""
    b64 = base64.encodebytes(der_bytes).decode("ascii")
    return f"-----BEGIN CERTIFICATE-----\n{b64}-----END CERTIFICATE-----\n".encode("ascii")


def _build_ca_cert(
    *,
    common_name: str,
    subject_key: PrivateKey,
    issuer_name: x509.Name | None,
    issuer_key: PrivateKey,
    issuer_cert: x509.Certificate | None,
    now: datetime,
    validity_days: int,
    path_length: int,
) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic PIV Lab"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )
    resolved_issuer = issuer_name if issuer_name is not None else subject

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(resolved_issuer)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=validity_days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=path_length), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=False,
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()),
            critical=False,
        )
    )

    if issuer_cert is not None:
        ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski),
            critical=False,
        )
    else:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()),
            critical=False,
        )

    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _build_leaf_cert(
    *,
    common_name: str,
    subject_key: PrivateKey,
    issuer_cert: x509.Certificate,
    issuer_key: PrivateKey,
    not_before: datetime,
    not_after: datetime,
    ekus: list[ObjectIdentifier],
    policy_oids: list[ObjectIdentifier],
    san_entries: list[x509.GeneralName] | None,
    ocsp_url: str,
    crl_url: str,
) -> x509.Certificate:
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Synthetic PIV Lab"),
            x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "Synthetic Subscribers"),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name),
        ]
    )

    issuer_ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value

    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer_cert.subject)
        .public_key(subject_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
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
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(subject_key.public_key()),
            critical=False,
        )
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.OCSP,
                        x509.UniformResourceIdentifier(ocsp_url),
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(crl_url)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
    )

    if ekus:
        builder = builder.add_extension(x509.ExtendedKeyUsage(ekus), critical=False)

    if policy_oids:
        builder = builder.add_extension(
            x509.CertificatePolicies(
                [x509.PolicyInformation(oid, policy_qualifiers=None) for oid in policy_oids]
            ),
            critical=False,
        )

    if san_entries:
        builder = builder.add_extension(x509.SubjectAlternativeName(san_entries), critical=False)

    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _build_crl(
    *,
    issuer_cert: x509.Certificate,
    issuer_key: PrivateKey,
    revoked_serials: list[tuple[int, datetime]],
    last_update: datetime,
    next_update: datetime,
    crl_number: int,
) -> x509.CertificateRevocationList:
    issuer_ski = issuer_cert.extensions.get_extension_for_class(x509.SubjectKeyIdentifier).value
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(last_update)
        .next_update(next_update)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(issuer_ski),
            critical=False,
        )
        .add_extension(x509.CRLNumber(crl_number), critical=False)
    )

    for serial, rev_date in revoked_serials:
        revoked = (
            x509.RevokedCertificateBuilder()
            .serial_number(serial)
            .revocation_date(rev_date)
            .add_extension(
                x509.CRLReason(x509.ReasonFlags.key_compromise),
                critical=False,
            )
            .build()
        )
        builder = builder.add_revoked_certificate(revoked)

    return builder.sign(private_key=issuer_key, algorithm=hashes.SHA256())


def _tamper_cert_signature(cert: x509.Certificate) -> bytes:
    """Flip one bit in the final signature byte so DER parses but signature fails.

    In X.509 DER encoding, the certificate is a SEQUENCE of
    (tbsCertificate, signatureAlgorithm, signatureValue BIT STRING), so the very
    last byte of the DER structure belongs to the cryptographic signature bits.
    """
    raw_der = bytearray(cert.public_bytes(serialization.Encoding.DER))
    raw_der[-1] ^= 0x01
    # Sanity check: mutated bytes must still parse as a syntactically valid X.509 cert
    x509.load_der_x509_certificate(bytes(raw_der))
    return _der_to_pem_cert(bytes(raw_der))


def generate_pki(
    output_dir: Path,
    *,
    base_url: str = "http://127.0.0.1:8080",
    now: datetime | None = None,
) -> GeneratedPKI:
    """Generate the complete synthetic PKI artifact tree under `output_dir`."""
    eval_now = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    base_url = base_url.rstrip("/")
    ocsp_url = f"{base_url}/ocsp"
    crl_url = f"{base_url}/crl/issuing_ca.der.crl"

    trust_dir = output_dir / "trust"
    ca_dir = output_dir / "ca"
    certs_dir = output_dir / "certs"
    crl_dir = output_dir / "crl"
    for directory in (trust_dir, ca_dir, certs_dir, crl_dir):
        directory.mkdir(parents=True, exist_ok=True)

    # 1. Generate CA key pairs and certificates
    root_key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    root_cert = _build_ca_cert(
        common_name="Synthetic PIV Lab Root CA",
        subject_key=root_key,
        issuer_name=None,
        issuer_key=root_key,
        issuer_cert=None,
        now=eval_now,
        validity_days=3650,
        path_length=1,
    )

    issuing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuing_cert = _build_ca_cert(
        common_name="Synthetic PIV Lab Issuing CA",
        subject_key=issuing_key,
        issuer_name=root_cert.subject,
        issuer_key=root_key,
        issuer_cert=root_cert,
        now=eval_now,
        validity_days=1825,
        path_length=0,
    )

    rogue_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rogue_cert = _build_ca_cert(
        common_name="Synthetic Rogue Untrusted CA",
        subject_key=rogue_key,
        issuer_name=None,
        issuer_key=rogue_key,
        issuer_cert=None,
        now=eval_now,
        validity_days=1825,
        path_length=0,
    )

    _write_pem_cert(trust_dir / "root_ca.pem", root_cert)
    _write_pem_cert(trust_dir / "issuing_ca.pem", issuing_cert)

    _write_pem_cert(ca_dir / "root_ca.pem", root_cert)
    _write_pem_key(ca_dir / "root_ca.key", root_key)
    _write_pem_cert(ca_dir / "issuing_ca.pem", issuing_cert)
    _write_pem_key(ca_dir / "issuing_ca.key", issuing_key)
    _write_pem_cert(ca_dir / "rogue_ca.pem", rogue_cert)
    _write_pem_key(ca_dir / "rogue_ca.key", rogue_key)

    valid_not_before = eval_now - timedelta(days=30)
    valid_not_after = eval_now + timedelta(days=365)

    piv_ekus = [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SMARTCARD_LOGON]
    piv_fasc_n_san: list[x509.GeneralName] = [
        x509.OtherName(OID_PIV_FASC_N, _encode_der_octet_string(_build_synthetic_fasc_n(0x41))),
        x509.RFC822Name("alice.synthetic@lab.example"),
    ]

    # 2. Generate valid leaf certificates
    valid_piv_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    valid_piv_cert = _build_leaf_cert(
        common_name="Alice Synthetic (PIV Auth)",
        subject_key=valid_piv_key,
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    valid_pivi_key = ec.generate_private_key(ec.SECP256R1())
    pivi_uuid = uuid.uuid5(uuid.NAMESPACE_DNS, "bob.synthetic.lab.example")
    valid_pivi_cert = _build_leaf_cert(
        common_name="Bob Synthetic (PIV-I Auth)",
        subject_key=valid_pivi_key,
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_PIVI_HARDWARE],
        san_entries=[
            x509.UniformResourceIdentifier(f"urn:uuid:{pivi_uuid}"),
            x509.RFC822Name("bob.synthetic@lab.example"),
        ],
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    valid_card_auth_key = ec.generate_private_key(ec.SECP256R1())
    valid_card_auth_cert = _build_leaf_cert(
        common_name="Alice Synthetic (Card Auth)",
        subject_key=valid_card_auth_key,
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=[OID_PIV_CARD_AUTH_EKU],
        policy_oids=[OID_FPKI_COMMON_CARD_AUTH],
        san_entries=[
            x509.OtherName(OID_PIV_FASC_N, _encode_der_octet_string(_build_synthetic_fasc_n(0x42)))
        ],
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    # 3. Generate negative / attack-vector leaf certificates
    expired_cert = _build_leaf_cert(
        common_name="Expired Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=eval_now - timedelta(days=400),
        not_after=eval_now - timedelta(days=10),
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    not_yet_valid_cert = _build_leaf_cert(
        common_name="Future Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=eval_now + timedelta(days=10),
        not_after=eval_now + timedelta(days=375),
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    weak_key_cert = _build_leaf_cert(
        common_name="Weak RSA-1024 Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=1024),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    wrong_eku_cert = _build_leaf_cert(
        common_name="Wrong EKU Subscriber (serverAuth)",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=[ExtendedKeyUsageOID.SERVER_AUTH],
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    missing_san_cert = _build_leaf_cert(
        common_name="Missing SAN Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=None,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    revoked_cert = _build_leaf_cert(
        common_name="Revoked Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    untrusted_ca_cert = _build_leaf_cert(
        common_name="Untrusted CA Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=rogue_cert,
        issuer_key=rogue_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    tampered_source_cert = _build_leaf_cert(
        common_name="Tampered Signature Subscriber",
        subject_key=rsa.generate_private_key(public_exponent=65537, key_size=2048),
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        not_before=valid_not_before,
        not_after=valid_not_after,
        ekus=piv_ekus,
        policy_oids=[OID_FPKI_COMMON_AUTHENTICATION],
        san_entries=piv_fasc_n_san,
        ocsp_url=ocsp_url,
        crl_url=crl_url,
    )

    leaf_certs: dict[str, x509.Certificate] = {
        "valid_piv_auth.pem": valid_piv_cert,
        "valid_piv_i_auth.pem": valid_pivi_cert,
        "valid_card_auth.pem": valid_card_auth_cert,
        "expired_cert.pem": expired_cert,
        "not_yet_valid_cert.pem": not_yet_valid_cert,
        "weak_key_cert.pem": weak_key_cert,
        "wrong_eku_cert.pem": wrong_eku_cert,
        "missing_san_cert.pem": missing_san_cert,
        "revoked_cert.pem": revoked_cert,
        "untrusted_ca_cert.pem": untrusted_ca_cert,
    }
    for filename, cert in leaf_certs.items():
        _write_pem_cert(certs_dir / filename, cert)

    tampered_pem = _tamper_cert_signature(tampered_source_cert)
    (certs_dir / "tampered_signature_cert.pem").write_bytes(tampered_pem)

    # 4. Generate fresh and expired Issuing CA CRLs
    revocation_time = eval_now - timedelta(hours=2)
    fresh_crl = _build_crl(
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        revoked_serials=[(revoked_cert.serial_number, revocation_time)],
        last_update=eval_now - timedelta(hours=1),
        next_update=eval_now + timedelta(days=7),
        crl_number=1,
    )
    _write_crl(crl_dir / "issuing_ca.crl", crl_dir / "issuing_ca.der.crl", fresh_crl)

    expired_crl = _build_crl(
        issuer_cert=issuing_cert,
        issuer_key=issuing_key,
        revoked_serials=[(revoked_cert.serial_number, revocation_time)],
        last_update=eval_now - timedelta(days=14),
        next_update=eval_now - timedelta(days=1),
        crl_number=1,
    )
    _write_crl(
        crl_dir / "expired_issuing_ca.crl",
        crl_dir / "expired_issuing_ca.der.crl",
        expired_crl,
    )

    # 5. Write manifest.json for test suites and the local mock OCSP/CRL server
    manifest: dict[str, Any] = {
        "generated_at_utc": eval_now.isoformat(),
        "base_url": base_url,
        "ocsp_url": ocsp_url,
        "crl_url": crl_url,
        "cas": {
            "root_ca": {"serial": str(root_cert.serial_number), "path": "ca/root_ca.pem"},
            "issuing_ca": {"serial": str(issuing_cert.serial_number), "path": "ca/issuing_ca.pem"},
            "rogue_ca": {"serial": str(rogue_cert.serial_number), "path": "ca/rogue_ca.pem"},
        },
        "certificates": {
            name: {
                "serial": str(cert.serial_number),
                "serial_hex": format(cert.serial_number, "x"),
                "path": f"certs/{name}",
            }
            for name, cert in {
                **leaf_certs,
                "tampered_signature_cert.pem": tampered_source_cert,
            }.items()
        },
        "revoked_serials": [
            {
                "serial": str(revoked_cert.serial_number),
                "serial_hex": format(revoked_cert.serial_number, "x"),
                "revoked_at_utc": revocation_time.isoformat(),
                "reason": "key_compromise",
            }
        ],
    }

    manifest_path = output_dir / "manifest.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    return GeneratedPKI(
        root_dir=output_dir,
        trust_dir=trust_dir,
        ca_dir=ca_dir,
        certs_dir=certs_dir,
        crl_dir=crl_dir,
        manifest_path=manifest_path,
        manifest=manifest,
    )


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Generate a synthetic X.509 PKI for PIV/PIV-I certificate validation tests."
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("artifacts/pki"),
        help="Destination directory for generated PKI artifacts (default: artifacts/pki).",
    )
    parser.add_argument(
        "--base-url",
        default="http://127.0.0.1:8080",
        help="Base URL embedded in AIA (OCSP) and CDP (CRL) extensions.",
    )
    return parser.parse_args()


def main() -> None:
    args = _parse_args()
    pki = generate_pki(args.output_dir, base_url=args.base_url)
    print(f"Generated synthetic PKI in {pki.root_dir}/")
    print(f"  Trust store : {pki.trust_dir}/ (root_ca.pem, issuing_ca.pem)")
    print(f"  Leaf certs  : {len(pki.manifest['certificates'])} certificates in {pki.certs_dir}/")
    print(f"  CRLs        : fresh + expired in {pki.crl_dir}/")
    print(f"  Manifest    : {pki.manifest_path}")


if __name__ == "__main__":
    main()
