from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple, List

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID

UTC = timezone.utc


class PKIModule:
    """
    PKI module:
    - Generates a Root CA
    - Issues end-entity certificates
    - Stores user keys in PKCS#12
    - Maintains a CA CRL for revocation
    """

    def generate_ca(self) -> Tuple[rsa.RSAPrivateKey, x509.Certificate]:
        private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

        subject = issuer = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "NP"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CrypLearn CA"),
                x509.NameAttribute(NameOID.COMMON_NAME, "CrypLearn Root CA"),
            ]
        )

        now = datetime.now(UTC)

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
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
            .sign(private_key, hashes.SHA256())
        )

        return private_key, cert

    def issue_certificate(
        self, ca_private_key, ca_cert: x509.Certificate, username: str
    ) -> Tuple[rsa.RSAPrivateKey, x509.Certificate]:
        user_private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

        subject = x509.Name(
            [
                x509.NameAttribute(NameOID.COUNTRY_NAME, "NP"),
                x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CrypLearn User"),
                x509.NameAttribute(NameOID.COMMON_NAME, username),
            ]
        )

        now = datetime.now(UTC)

        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(ca_cert.subject)
            .public_key(user_private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(minutes=1))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=True,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(ca_private_key, hashes.SHA256())
        )

        return user_private_key, cert

    # ---------- Secure storage helpers ----------
    def save_encrypted_private_key_pem(self, private_key, password: str, path: str) -> None:
        pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
        )
        with open(path, "wb") as f:
            f.write(pem)

    def load_encrypted_private_key_pem(self, path: str, password: str):
        with open(path, "rb") as f:
            return serialization.load_pem_private_key(f.read(), password=password.encode("utf-8"))

    # ---------- PKCS#12 keystore ----------
    def save_keystore(
        self,
        private_key,
        certificate: x509.Certificate,
        ca_chain: Optional[List[x509.Certificate]],
        password: str,
        filename: str,
        friendly_name: bytes = b"crypLearnUser",
    ) -> None:
        p12 = pkcs12.serialize_key_and_certificates(
            name=friendly_name,
            key=private_key,
            cert=certificate,
            cas=ca_chain,
            encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
        )
        with open(filename, "wb") as f:
            f.write(p12)

    def load_keystore(self, filename: str, password: str):
        with open(filename, "rb") as f:
            p12_data = f.read()
        private_key, cert, cas = pkcs12.load_key_and_certificates(
            p12_data, password.encode("utf-8"), backend=default_backend()
        )
        return private_key, cert, cas

    # ---------- CRL (revocation) ----------
    def create_empty_crl(self, ca_private_key, ca_cert: x509.Certificate) -> x509.CertificateRevocationList:
        now = datetime.now(UTC)
        crl = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(ca_cert.subject)
            .last_update(now)
            .next_update(now + timedelta(days=7))
            .sign(private_key=ca_private_key, algorithm=hashes.SHA256())
        )
        return crl

    def load_crl(self, crl_path: str) -> Optional[x509.CertificateRevocationList]:
        if not os.path.exists(crl_path):
            return None
        with open(crl_path, "rb") as f:
            return x509.load_pem_x509_crl(f.read())

    def save_crl(self, crl: x509.CertificateRevocationList, crl_path: str) -> None:
        with open(crl_path, "wb") as f:
            f.write(crl.public_bytes(serialization.Encoding.PEM))

    def revoke_to_crl(
        self,
        ca_private_key,
        ca_cert: x509.Certificate,
        crl_path: str,
        cert_to_revoke: x509.Certificate,
        reason: x509.ReasonFlags = x509.ReasonFlags.key_compromise,
    ) -> None:
    
        now = datetime.now(UTC)
        existing = self.load_crl(crl_path)

        builder = x509.CertificateRevocationListBuilder().issuer_name(ca_cert.subject)

        if existing is None:
            builder = builder.last_update(now).next_update(now + timedelta(days=7))
            revoked_list = []
        else:
            if hasattr(existing, "last_update_utc"):
                last_update = existing.last_update_utc
            else:
                last_update = existing.last_update.replace(tzinfo=UTC)

            if hasattr(existing, "next_update_utc"):
                next_update = existing.next_update_utc
            else:
                next_update = existing.next_update.replace(tzinfo=UTC)

            builder = builder.last_update(last_update).next_update(next_update)
            revoked_list = list(existing)

        for revoked in revoked_list:
            builder = builder.add_revoked_certificate(revoked)

        revoked_cert = (
            x509.RevokedCertificateBuilder()
            .serial_number(cert_to_revoke.serial_number)
            .revocation_date(now)
            .add_extension(x509.CRLReason(reason), critical=False)
            .build()
        )

        builder = builder.add_revoked_certificate(revoked_cert)
        new_crl = builder.sign(private_key=ca_private_key, algorithm=hashes.SHA256())
        self.save_crl(new_crl, crl_path)

    def is_revoked(self, certificate: x509.Certificate, crl_path: str) -> bool:
        crl = self.load_crl(crl_path)
        if crl is None:
            return False
        return crl.get_revoked_certificate_by_serial_number(certificate.serial_number) is not None

    # ---------- Certificate validation ----------
    def validate_certificate(self, certificate: x509.Certificate, ca_cert: x509.Certificate) -> Tuple[bool, str]:
        # issuer check
        if certificate.issuer != ca_cert.subject:
            return False, "Issuer mismatch (not issued by this CA)"

        # time validity (no deprecation warnings)
        # time validity (no deprecation warnings)
        now = datetime.now(UTC)

        if hasattr(certificate, "not_valid_before_utc"):
            not_before = certificate.not_valid_before_utc
        else:
            not_before = certificate.not_valid_before.replace(tzinfo=UTC)

        if hasattr(certificate, "not_valid_after_utc"):
            not_after = certificate.not_valid_after_utc
        else:
            not_after = certificate.not_valid_after.replace(tzinfo=UTC)

        if now < not_before or now > not_after:
            return False, "Certificate expired or not yet valid"

        # basic constraints (end-entity should not be CA)
        try:
            bc = certificate.extensions.get_extension_for_class(x509.BasicConstraints).value
            if bc.ca:
                return False, "Invalid end-entity certificate (is a CA)"
        except x509.ExtensionNotFound:
            return False, "Missing BasicConstraints"

        # signature verification
        try:
            ca_public_key = ca_cert.public_key()
            ca_public_key.verify(
                certificate.signature,
                certificate.tbs_certificate_bytes,
                padding.PKCS1v15(),
                certificate.signature_hash_algorithm,
            )
        except InvalidSignature:
            return False, "CA signature invalid"
        except Exception as e:
            return False, f"Certificate validation error: {e}"

        return True, "OK"