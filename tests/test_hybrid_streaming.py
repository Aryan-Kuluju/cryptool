import os
from cli.hybrid_module import HybridEncryption
from cli.rsa_module import RSAModule



def test_hybrid_streaming_roundtrip(tmp_path):
    # create a sample file >256KB so streaming mode is used
    data = b"0123456789ABCDEF" * 20000  # ~320KB
    in_file = tmp_path / "sample.bin"
    in_file.write_bytes(data)

    rsa = RSAModule()
    priv, pub = rsa.generate_keys()

    he = HybridEncryption()
    out_pkg = he.encrypt_file({"bob": pub}, str(in_file))
    assert os.path.exists(out_pkg)

    out_dec = he.decrypt_file(priv, out_pkg, "bob")
    assert os.path.exists(out_dec)
    assert open(out_dec, "rb").read() == data