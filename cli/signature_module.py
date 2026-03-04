import base64
import json
import os
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding


UTC = timezone.utc


class SignatureModule:
    def _sha256_file(self, file_path: str) -> bytes:
        digest = hashes.Hash(hashes.SHA256())
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                digest.update(chunk)
        return digest.finalize()

    def _load_nonce_cache(self, cache_path: str) -> set[str]:
        if not os.path.exists(cache_path):
            return set()
        with open(cache_path, "r") as f:
            return set(json.load(f))

    def _save_nonce_cache(self, cache_path: str, nonces: set[str]) -> None:
        os.makedirs(os.path.dirname(cache_path) or ".", exist_ok=True)
        with open(cache_path, "w") as f:
            json.dump(sorted(list(nonces)), f)

    def sign_file(self, private_key, certificate, file_path: str, *, ttl_minutes: int = 5) -> str:
        file_hash = self._sha256_file(file_path)

        issued_at = datetime.now(UTC).isoformat()
        expires_at = (datetime.now(UTC) + timedelta(minutes=ttl_minutes)).isoformat()

        nonce = os.urandom(16)

        payload = {
            "file_name": os.path.basename(file_path),
            "file_hash_sha256": base64.b64encode(file_hash).decode(),
            "issued_at": issued_at,
            "expires_at": expires_at,
            "nonce": base64.b64encode(nonce).decode(),
        }

        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")

        signature = private_key.sign(
            payload_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

        signed_package = {
            "payload": payload,
            "signature": base64.b64encode(signature).decode(),
            "certificate": base64.b64encode(
                certificate.public_bytes(encoding=serialization.Encoding.PEM)
            ).decode(),
        }

        output_file = file_path + ".signed.json"
        with open(output_file, "w") as f:
            json.dump(signed_package, f, indent=2)

        return output_file

    def verify_file(
        self,
        signed_file_path: str,
        original_file_path: str,
        pki_module,
        ca_cert,
        *,
        crl_path: str = "certs/ca_crl.pem",
        nonce_cache_path: str = "certs/seen_nonces.json",
    ):
        with open(signed_file_path, "r") as f:
            signed_package = json.load(f)

        payload = signed_package["payload"]
        signature = base64.b64decode(signed_package["signature"])
        cert_bytes = base64.b64decode(signed_package["certificate"])
        certificate = x509.load_pem_x509_certificate(cert_bytes)

        # cert validation
        ok, msg = pki_module.validate_certificate(certificate, ca_cert)
        if not ok:
            return False, msg

        # revocation check
        if pki_module.is_revoked(certificate, crl_path):
            return False, "Certificate revoked (CRL)"

        # expiry / replay checks
        now = datetime.now(UTC)
        expires_at = datetime.fromisoformat(payload["expires_at"]).astimezone(UTC)
        if now > expires_at:
            return False, "Signature expired (possible replay)"

        nonce_b64 = payload["nonce"]
        seen = self._load_nonce_cache(nonce_cache_path)
        if nonce_b64 in seen:
            return False, "Replay detected (nonce already used)"
        # Only mark nonce as used AFTER all checks pass:
        # (so failures don't poison cache)

        # verify file hash matches original file
        expected_hash = base64.b64decode(payload["file_hash_sha256"])
        actual_hash = self._sha256_file(original_file_path)
        if actual_hash != expected_hash:
            return False, "File hash mismatch (file changed / tampered)"

        # verify signature over canonical payload
        payload_bytes = json.dumps(payload, sort_keys=True).encode("utf-8")
        public_key = certificate.public_key()

        try:
            public_key.verify(
                signature,
                payload_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )
        except InvalidSignature:
            return False, "Invalid signature"

        # mark nonce used
        seen.add(nonce_b64)
        self._save_nonce_cache(nonce_cache_path, seen)

        return True, "OK"