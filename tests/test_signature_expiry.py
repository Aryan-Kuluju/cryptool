from cli.pki_module import PKIModule
from cli.signature_module import SignatureModule

def test_signature_expired_fails(tmp_path):
    pki = PKIModule()
    signer = SignatureModule()
    ca_key, ca_cert = pki.generate_ca()
    crl_path = tmp_path / "ca_crl.pem"
    pki.save_crl(pki.create_empty_crl(ca_key, ca_cert), str(crl_path))

    user_key, user_cert = pki.issue_certificate(ca_key, ca_cert, "alice")
    msg_path = tmp_path / "msg.txt"
    msg_path.write_text("hello")

    signed = signer.sign_file(user_key, user_cert, str(msg_path), ttl_minutes=0)

    ok, msg = signer.verify_file(
        signed,
        str(msg_path),
        pki,
        ca_cert,
        crl_path=str(crl_path),
        nonce_cache_path=str(tmp_path / "seen.json"),
    )
    assert ok is False
    assert "expired" in msg.lower()