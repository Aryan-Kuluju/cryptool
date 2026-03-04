import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class AESModule:
    def __init__(self):
        self.key_size = 32  # 256-bit

    def generate_key(self):
        return AESGCM.generate_key(bit_length=256)

    def encrypt(self, key, plaintext: str):
        aesgcm = AESGCM(key)
        nonce = os.urandom(12)
        ciphertext = aesgcm.encrypt(nonce, plaintext.encode(), None)
        return nonce, ciphertext

    def decrypt(self, key, nonce: bytes, ciphertext: bytes):
        aesgcm = AESGCM(key)
        decrypted = aesgcm.decrypt(nonce, ciphertext, None)
        return decrypted.decode()

    # Helpers to package encrypted data into a JSON-friendly dict
    def package_encrypt(self, key, plaintext: str) -> dict:
        nonce, ciphertext = self.encrypt(key, plaintext)
        return {
            "alg": "AES-256-GCM",
            "version": 1,
            "nonce": base64.b64encode(nonce).decode(),
            "ciphertext": base64.b64encode(ciphertext).decode(),
        }

    def package_decrypt(self, key, pkg: dict) -> str:
        if pkg.get("alg") != "AES-256-GCM":
            raise ValueError("Unsupported algorithm")
        nonce = base64.b64decode(pkg["nonce"])
        ciphertext = base64.b64decode(pkg["ciphertext"])
        return self.decrypt(key, nonce, ciphertext)

    def derive_key_from_passphrase(self, passphrase: str, salt: bytes | None = None, iterations: int = 200000) -> tuple[bytes, bytes, int]:
        """Derive a 32-byte AES key from a passphrase using PBKDF2-HMAC-SHA256.

        Returns (key, salt, iterations). If salt is None a random 16-byte salt is generated.
        """
        if salt is None:
            salt = os.urandom(16)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=iterations,
        )
        key = kdf.derive(passphrase.encode())
        return key, salt, iterations

    def encrypt_file_stream(self, key: bytes, in_path: str, out_path: str | None = None, chunk_size: int = 64 * 1024) -> str:
        """Encrypt a file in chunks. Each chunk is encrypted independently with its own nonce.

        Output is a JSON file with 'alg', 'version', 'chunks' where each chunk has base64 nonce and ciphertext.
        Returns the output path.
        """
        import json

        if out_path is None:
            out_path = in_path + ".encrypted.json"

        chunks = []
        aesgcm = AESGCM(key)
        with open(in_path, "rb") as inf:
            while True:
                block = inf.read(chunk_size)
                if not block:
                    break
                nonce = os.urandom(12)
                ct = aesgcm.encrypt(nonce, block, None)
                chunks.append({"nonce": base64.b64encode(nonce).decode(), "ciphertext": base64.b64encode(ct).decode()})

        pkg = {"alg": "AES-256-GCM", "version": 2, "chunks": chunks, "original_name": os.path.basename(in_path)}
        with open(out_path, "w") as outf:
            json.dump(pkg, outf)
        return out_path

    def decrypt_file_stream(self, key: bytes, in_path: str, out_path: str | None = None) -> str:
        import json

        if out_path is None:
            out_path = in_path.replace(".encrypted.json", ".decrypted")

        with open(in_path, "r") as inf:
            pkg = json.load(inf)

        if pkg.get("alg") != "AES-256-GCM":
            raise ValueError("Unsupported algorithm")

        chunks = pkg.get("chunks")
        if not chunks:
            raise ValueError("No chunks in package")

        aesgcm = AESGCM(key)
        with open(out_path, "wb") as outf:
            for c in chunks:
                nonce = base64.b64decode(c["nonce"])
                ct = base64.b64decode(c["ciphertext"])
                pt = aesgcm.decrypt(nonce, ct, None)
                outf.write(pt)

        return out_path