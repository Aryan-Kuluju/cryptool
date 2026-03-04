import json
from cli.aes_module import AESModule


def test_package_encrypt_decrypt_roundtrip():
    am = AESModule()
    key = am.generate_key()
    plaintext = "The quick brown fox jumps over the lazy dog"

    pkg = am.package_encrypt(key, plaintext)
    assert isinstance(pkg, dict)
    assert pkg.get("alg") == "AES-256-GCM"
    assert "nonce" in pkg and "ciphertext" in pkg

    out = am.package_decrypt(key, pkg)
    assert out == plaintext


def test_package_invalid_alg():
    am = AESModule()
    key = am.generate_key()
    pkg = {"alg": "UNKNOWN", "nonce": "", "ciphertext": ""}
    try:
        am.package_decrypt(key, pkg)
        assert False, "Expected ValueError for unsupported alg"
    except ValueError:
        assert True
