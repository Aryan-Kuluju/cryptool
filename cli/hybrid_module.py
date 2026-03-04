import base64
import json
import os
from typing import Dict

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class HybridEncryption:
    def encrypt_file(self, recipients: Dict[str, object], file_path: str) -> str:
        """
        recipients: dict mapping recipient_id -> recipient_public_key
        """
        # choose streaming for large files, single-shot for small files (backward compatibility)
        aes_key = AESGCM.generate_key(bit_length=256)
        aesgcm = AESGCM(aes_key)
        chunk_size = 64 * 1024
        file_size = os.path.getsize(file_path)
        use_streaming = file_size > 256 * 1024

        chunks = []
        nonce = None
        ciphertext = None
        if not use_streaming:
            # small file: single-shot (legacy format)
            with open(file_path, "rb") as f:
                data = f.read()
            nonce = os.urandom(12)
            ciphertext = aesgcm.encrypt(nonce, data, None)
        else:
            # stream file in chunks and encrypt each chunk with its own nonce
            with open(file_path, "rb") as f:
                while True:
                    block = f.read(chunk_size)
                    if not block:
                        break
                    n = os.urandom(12)
                    ct = aesgcm.encrypt(n, block, None)
                    chunks.append({"nonce": base64.b64encode(n).decode(), "ciphertext": base64.b64encode(ct).decode()})
        encrypted_keys = {}
        for rid, pub in recipients.items():
            encrypted_key = pub.encrypt(
                aes_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            encrypted_keys[rid] = base64.b64encode(encrypted_key).decode()

        if not use_streaming:
            package = {
                "version": 1,
                "alg": "AES-256-GCM+RSA-OAEP-SHA256",
                "nonce": base64.b64encode(nonce).decode(),
                "ciphertext": base64.b64encode(ciphertext).decode(),
                "encrypted_keys": encrypted_keys,
                "original_name": os.path.basename(file_path),
            }
        else:
            package = {
                "version": 2,
                "alg": "AES-256-GCM+RSA-OAEP-SHA256",
                "chunks": chunks,
                "encrypted_keys": encrypted_keys,
                "original_name": os.path.basename(file_path),
            }

        out = file_path + ".encrypted.json"
        with open(out, "w") as f:
            json.dump(package, f, indent=2)
        return out

    def decrypt_file(self, private_key, encrypted_file_path: str, recipient_id: str) -> str:
        with open(encrypted_file_path, "r") as f:
            package = json.load(f)
        encrypted_keys = package["encrypted_keys"]
        if recipient_id not in encrypted_keys:
            raise ValueError("Recipient not found in encrypted package")

        encrypted_key = base64.b64decode(encrypted_keys[recipient_id])

        aes_key = private_key.decrypt(
            encrypted_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )

        aesgcm = AESGCM(aes_key)
        out = encrypted_file_path.replace(".encrypted.json", ".decrypted")
        # legacy single-shot format
        if "ciphertext" in package and "nonce" in package:
            nonce = base64.b64decode(package["nonce"])
            ciphertext = base64.b64decode(package["ciphertext"])
            plaintext = aesgcm.decrypt(nonce, ciphertext, None)
            with open(out, "wb") as f:
                f.write(plaintext)
            return out

        # chunked format
        with open(out, "wb") as outf:
            for c in package.get("chunks", []):
                nonce = base64.b64decode(c["nonce"])
                ct = base64.b64decode(c["ciphertext"])
                pt = aesgcm.decrypt(nonce, ct, None)
                outf.write(pt)
        return out