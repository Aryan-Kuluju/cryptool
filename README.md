# CrypLearn-PKI Cryptographic Toolkit

## Features
- PKI: Root CA generation, certificate issuance, PKCS#12 keystores, CRL revocation
- Digital signatures: RSA-PSS + SHA-256, certificate validation, replay protection (nonce + expiry)
- Hybrid encryption: AES-256-GCM + RSA-OAEP-SHA256 (multi-recipient)
- Hashing: SHA-256 / SHA-512 (text + file)

## Install
```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Run

Run the GUI (recommended):
```bash
# From the repository root
source .venv/bin/activate
python main.py gui
```

Run the CLI:
```bash
python main.py cli generate-ca
python main.py cli issue-cert --user alice
```

If running on a headless server, use `xvfb-run` or SSH X forwarding.

## Tests

Run the test suite with pytest:
```bash
pytest -q
```

## UX Notes

- The GUI now shows a status bar at the bottom with operation messages.
- AES: generated key is displayed in hex in the AES tab and can be copied to clipboard.
- RSA: you can save/load private keys in PEM format and save/load ciphertext files.

## Developer notes

- Standardized AES encrypted package format: JSON with fields `alg`, `version`, `nonce` and `ciphertext` (both base64). The GUI and `cli/aes_module.py` support this format via `package_encrypt` / `package_decrypt` helpers.
- A basic pytest (`tests/test_aes_module.py`) validates AES package roundtrip and algorithm checks.

- PBKDF2 passphrase-derived keys: use `cli/aes_module.AESModule.derive_key_from_passphrase(passphrase)` to derive a 32-byte key and salt. The GUI exposes a "Derive Key" button under the AES tab which fills the AES key field.

If you want, I can add CI (GitHub Actions) to run tests automatically on push.
