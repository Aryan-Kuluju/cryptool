import json
import os
import tempfile
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cli.pki_module import PKIModule
from cli.signature_module import SignatureModule
from cli.hybrid_module import HybridEncryption


@pytest.fixture()
def workdir(tmp_path: Path):
    (tmp_path / "certs").mkdir()
    (tmp_path / "keystore").mkdir()
    return tmp_path


def test_sign_verify_multi_user_with_crl_and_replay(workdir: Path):
    pki = PKIModule()
    sig = SignatureModule()

    ca_key, ca_cert = pki.generate_ca()
    ca_crl_path = str(workdir / "certs" / "ca_crl.pem")
    pki.save_crl(pki.create_empty_crl(ca_key, ca_cert), ca_crl_path)

    # issue alice
    alice_key, alice_cert = pki.issue_certificate(ca_key, ca_cert, "alice")

    # sign a file
    doc = workdir / "doc.txt"
    doc.write_text("hello")
    signed = sig.sign_file(alice_key, alice_cert, str(doc), ttl_minutes=5)

    # verify ok
    ok, msg = sig.verify_file(
        signed,
        str(doc),
        pki,
        ca_cert,
        crl_path=ca_crl_path,
        nonce_cache_path=str(workdir / "certs" / "seen_nonces.json"),
    )
    assert ok, msg

    # replay should fail (same signed package re-used)
    ok2, msg2 = sig.verify_file(
        signed,
        str(doc),
        pki,
        ca_cert,
        crl_path=ca_crl_path,
        nonce_cache_path=str(workdir / "certs" / "seen_nonces.json"),
    )
    assert not ok2
    assert "Replay" in msg2

    # revoke alice and verify should fail on a NEW signature
    doc.write_text("hello2")
    signed2 = sig.sign_file(alice_key, alice_cert, str(doc), ttl_minutes=5)
    pki.revoke_to_crl(ca_key, ca_cert, ca_crl_path, alice_cert)

    ok3, msg3 = sig.verify_file(
        signed2,
        str(doc),
        pki,
        ca_cert,
        crl_path=ca_crl_path,
        nonce_cache_path=str(workdir / "certs" / "seen2.json"),
    )
    assert not ok3
    assert "revoked" in msg3.lower()


def test_hybrid_encrypt_decrypt_and_tamper(workdir: Path):
    pki = PKIModule()
    hy = HybridEncryption()

    ca_key, ca_cert = pki.generate_ca()
    bob_key, bob_cert = pki.issue_certificate(ca_key, ca_cert, "bob")
    alice_key, alice_cert = pki.issue_certificate(ca_key, ca_cert, "alice")

    secret = workdir / "secret.txt"
    secret.write_text("top secret")

    encrypted = hy.encrypt_file({"bob": bob_cert.public_key()}, str(secret))

    # Bob can decrypt
    out = hy.decrypt_file(bob_key, encrypted, recipient_id="bob")
    assert Path(out).read_text() == "top secret"

    # Alice cannot decrypt (no recipient entry)
    with pytest.raises(ValueError):
        hy.decrypt_file(alice_key, encrypted, recipient_id="alice")

    # Tamper ciphertext -> AESGCM should fail
    pkg = json.loads(Path(encrypted).read_text())
    ct = bytearray(__import__("base64").b64decode(pkg["ciphertext"]))
    ct[0] ^= 0x01
    pkg["ciphertext"] = __import__("base64").b64encode(bytes(ct)).decode()
    Path(encrypted).write_text(json.dumps(pkg))

    with pytest.raises(Exception):
        hy.decrypt_file(bob_key, encrypted, recipient_id="bob")