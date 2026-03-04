from cli.aes_module import AESModule
from cli.rsa_module import RSAModule


def test_aes_encrypt_decrypt():
    m = AESModule()
    key = m.generate_key()
    nonce, cipher = m.encrypt(key, "hello world")
    assert m.decrypt(key, nonce, cipher) == "hello world"


def test_rsa_encrypt_decrypt():
    r = RSAModule()
    priv, pub = r.generate_keys()
    cipher = r.encrypt(pub, "secretmsg")
    assert r.decrypt(priv, cipher) == "secretmsg"
