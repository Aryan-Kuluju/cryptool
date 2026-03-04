from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend
import os

class DESModule:
    """
    WARNING:
    DES is cryptographically insecure.
    Implemented for educational demonstration only.
    """

    def generate_key(self):
        return os.urandom(8)  # 56-bit key (8 bytes)

    def encrypt(self, key, plaintext):
        iv = os.urandom(8)
        cipher = Cipher(algorithms.TripleDES(key*3), modes.CFB(iv), backend=default_backend())
        encryptor = cipher.encryptor()
        ciphertext = encryptor.update(plaintext.encode()) + encryptor.finalize()
        return iv, ciphertext

    def decrypt(self, key, iv, ciphertext):
        cipher = Cipher(algorithms.TripleDES(key*3), modes.CFB(iv), backend=default_backend())
        decryptor = cipher.decryptor()
        decrypted = decryptor.update(ciphertext) + decryptor.finalize()
        return decrypted.decode()
