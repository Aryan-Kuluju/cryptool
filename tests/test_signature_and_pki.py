import os
import tempfile
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from cli.pki_module import PKIModule
from cli.signature_module import SignatureModule

def test_sign_verify_ok(tmp_path):
    pki = PKIModule()
    signer = SignatureModule()

    ca_key, ca_cert = pki.generate_ca()
    crl_path = tmp_path / "ca_crl.pem"
    pki.save_crl(pki.create_empty_crl(ca_key, ca_cert), str(crl_path))

    user_key, user_cert = pki.issue_certificate(ca_key, ca_cert, "alice")

    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("hello")

    signed = signer.sign_file(user_key, user_cert, str(msg_path), ttl_minutes=5)

    ok, msg = signer.verify_file(
        signed,
        str(msg_path),
        pki,
        ca_cert,
        crl_path=str(crl_path),
        nonce_cache_path=str(tmp_path / "seen_nonces.json"),
    )
    assert ok, msg

def test_replay_detected(tmp_path):
    pki = PKIModule()
    signer = SignatureModule()

    ca_key, ca_cert = pki.generate_ca()
    crl_path = tmp_path / "ca_crl.pem"
    pki.save_crl(pki.create_empty_crl(ca_key, ca_cert), str(crl_path))

    user_key, user_cert = pki.issue_certificate(ca_key, ca_cert, "alice")

    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("hello")

    signed = signer.sign_file(user_key, user_cert, str(msg_path), ttl_minutes=5)

    nonce_cache = str(tmp_path / "seen_nonces.json")
    ok1, _ = signer.verify_file(signed, str(msg_path), pki, ca_cert, crl_path=str(crl_path), nonce_cache_path=nonce_cache)
    ok2, msg2 = signer.verify_file(signed, str(msg_path), pki, ca_cert, crl_path=str(crl_path), nonce_cache_path=nonce_cache)

    assert ok1 is True
    assert ok2 is False
    assert "Replay detected" in msg2

def test_revoked_cert_fails(tmp_path):
    pki = PKIModule()
    signer = SignatureModule()

    ca_key, ca_cert = pki.generate_ca()
    crl_path = tmp_path / "ca_crl.pem"
    pki.save_crl(pki.create_empty_crl(ca_key, ca_cert), str(crl_path))

    user_key, user_cert = pki.issue_certificate(ca_key, ca_cert, "alice")

    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("hello")

    signed = signer.sign_file(user_key, user_cert, str(msg_path), ttl_minutes=5)

    # revoke alice cert
    pki.revoke_to_crl(ca_key, ca_cert, str(crl_path), user_cert)

    ok, msg = signer.verify_file(
        signed,
        str(msg_path),
        pki,
        ca_cert,
        crl_path=str(crl_path),
        nonce_cache_path=str(tmp_path / "seen_nonces.json"),
    )
    assert ok is False
    assert "revoked" in msg.lower()