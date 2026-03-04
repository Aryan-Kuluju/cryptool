from cli.aes_module import AESModule


def test_derive_and_use_key():
    am = AESModule()
    passphrase = "correct horse battery staple"
    key, salt, iterations = am.derive_key_from_passphrase(passphrase)
    assert isinstance(key, bytes) and len(key) == 32

    plaintext = "hello kdf"
    pkg = am.package_encrypt(key, plaintext)
    out = am.package_decrypt(key, pkg)
    assert out == plaintext
