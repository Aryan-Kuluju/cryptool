import base64
import json
from cli.pki_module import PKIModule
from cli.hybrid_module import HybridEncryption
from cryptography.exceptions import InvalidTag

def test_encrypt_decrypt_ok(tmp_path):
    pki = PKIModule()
    hybrid = HybridEncryption()

    ca_key, ca_cert = pki.generate_ca()
    bob_key, bob_cert = pki.issue_certificate(ca_key, ca_cert, "bob")

    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("secret")

    enc_path = hybrid.encrypt_file({"bob": bob_cert.public_key()}, str(msg_path))
    out = hybrid.decrypt_file(bob_key, enc_path, recipient_id="bob")

    assert (tmp_path / "msg.txt.encrypted.decrypted").exists() or out  # out path returned
    with open(out, "rb") as f:
        assert f.read() == b"secret"

def test_wrong_recipient_fails(tmp_path):
    pki = PKIModule()
    hybrid = HybridEncryption()

    ca_key, ca_cert = pki.generate_ca()
    bob_key, bob_cert = pki.issue_certificate(ca_key, ca_cert, "bob")
    alice_key, alice_cert = pki.issue_certificate(ca_key, ca_cert, "alice")

    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("secret")

    enc_path = hybrid.encrypt_file({"bob": bob_cert.public_key()}, str(msg_path))

    try:
        hybrid.decrypt_file(alice_key, enc_path, recipient_id="alice")
        assert False, "Expected ValueError for wrong recipient"
    except ValueError as e:
        assert "Recipient not found" in str(e)

def test_tamper_ciphertext_fails(tmp_path):
    pki = PKIModule()
    hybrid = HybridEncryption()

    ca_key, ca_cert = pki.generate_ca()
    bob_key, bob_cert = pki.issue_certificate(ca_key, ca_cert, "bob")

    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("secret")

    enc_path = hybrid.encrypt_file({"bob": bob_cert.public_key()}, str(msg_path))

    with open(enc_path, "r") as f:
        pkg = json.load(f)

    ct = bytearray(base64.b64decode(pkg["ciphertext"]))
    ct[0] ^= 1
    pkg["ciphertext"] = base64.b64encode(bytes(ct)).decode()

    with open(enc_path, "w") as f:
        json.dump(pkg, f)

    try:
        hybrid.decrypt_file(bob_key, enc_path, recipient_id="bob")
        assert False, "Expected InvalidTag due to tampering"
    except InvalidTag:
        pass