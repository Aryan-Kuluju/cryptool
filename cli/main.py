import argparse
import os
from getpass import getpass

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from json import JSONDecodeError
from cryptography.exceptions import InvalidTag

from .pki_module import PKIModule
from .signature_module import SignatureModule
from .hybrid_module import HybridEncryption

pki = PKIModule()
signer = SignatureModule()
hybrid = HybridEncryption()

CERTS_DIR = "certs"
KEYSTORE_DIR = "keystore"
CA_CERT_PATH = os.path.join(CERTS_DIR, "ca_cert.pem")
CA_KEY_PATH = os.path.join(CERTS_DIR, "ca_private.pem")
CA_CRL_PATH = os.path.join(CERTS_DIR, "ca_crl.pem")


def generate_ca():
    os.makedirs(CERTS_DIR, exist_ok=True)

    ca_password = getpass("Set CA private key password: ").strip()
    if not ca_password:
        raise SystemExit("CA password cannot be empty")

    ca_private, ca_cert = pki.generate_ca()

    with open(CA_CERT_PATH, "wb") as f:
        f.write(ca_cert.public_bytes(encoding=serialization.Encoding.PEM))

    pki.save_encrypted_private_key_pem(ca_private, ca_password, CA_KEY_PATH)

    # initialize empty CRL
    crl = pki.create_empty_crl(ca_private, ca_cert)
    pki.save_crl(crl, CA_CRL_PATH)

    print("CA generated successfully.")
    print(f"- CA cert: {CA_CERT_PATH}")
    print(f"- CA key (encrypted): {CA_KEY_PATH}")
    print(f"- CA CRL: {CA_CRL_PATH}")


def _load_ca():
    with open(CA_CERT_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    ca_password = getpass("Enter CA private key password: ").strip()
    ca_private = pki.load_encrypted_private_key_pem(CA_KEY_PATH, ca_password)
    return ca_private, ca_cert


def issue_certificate(username: str):
    ca_private, ca_cert = _load_ca()

    user_private, user_cert = pki.issue_certificate(ca_private, ca_cert, username)

    os.makedirs(KEYSTORE_DIR, exist_ok=True)
    user_password = getpass(f"Set keystore password for {username}: ").strip()
    if not user_password:
        raise SystemExit("Keystore password cannot be empty")

    filename = f"{KEYSTORE_DIR}/{username}.p12"
    pki.save_keystore(user_private, user_cert, [ca_cert], user_password, filename, friendly_name=username.encode())

    print(f"Certificate issued for {username}")
    print(f"Keystore saved at {filename}")


def revoke_certificate(keystore_path: str):
    ca_private, ca_cert = _load_ca()

    user_password = getpass("Enter user keystore password (to read cert): ").strip()
    _, user_cert, _ = pki.load_keystore(keystore_path, user_password)

    pki.revoke_to_crl(ca_private, ca_cert, CA_CRL_PATH, user_cert)
    print("Certificate revoked and CRL updated:", CA_CRL_PATH)


def sign_file(file_path: str, keystore_path: str):
    password = getpass("Enter keystore password: ").strip()
    private_key, cert, _ = pki.load_keystore(keystore_path, password)
    signed_file = signer.sign_file(private_key, cert, file_path)
    print("Signed package:", signed_file)


def verify_file(signed_path: str, original_path: str):
    with open(CA_CERT_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    valid, message = signer.verify_file(
        signed_path,
        original_path,
        pki,
        ca_cert,
        crl_path=CA_CRL_PATH,
    )
    print("VALID" if valid else "INVALID", "-", message)


def encrypt_file(file_path: str, recipients: list[tuple[str, str]]):
    """
    recipients: list of (recipient_id, recipient_keystore_path)
    We'll read public keys from keystores (no password needed for cert in p12? In cryptography we need password to load).
    For topper simplicity: prompt per recipient keystore password.
    """
    recips = {}
    for rid, ks in recipients:
        pw = getpass(f"Enter keystore password for recipient {rid} (to load cert): ").strip()
        _, cert, _ = pki.load_keystore(ks, pw)
        recips[rid] = cert.public_key()

    encrypted = hybrid.encrypt_file(recips, file_path)
    print("Encrypted package:", encrypted)

def decrypt_file(file_path: str, keystore_path: str, recipient_id: str):
    password = getpass("Enter keystore password: ").strip()
    private_key, cert, _ = pki.load_keystore(keystore_path, password)

    # Enforce trust + revocation policy before decrypt (CRL-based access control)
    with open(CA_CERT_PATH, "rb") as f:
        ca_cert = x509.load_pem_x509_certificate(f.read())

    ok, msg = pki.validate_certificate(cert, ca_cert)
    if not ok:
        print("ACCESS DENIED:", msg)
        raise SystemExit(2)

    if pki.is_revoked(cert, CA_CRL_PATH):
        print("ACCESS DENIED: Certificate revoked (CRL).")
        raise SystemExit(2)

    try:
        decrypted = hybrid.decrypt_file(private_key, file_path, recipient_id=recipient_id)
        print("Decrypted file:", decrypted)
    except JSONDecodeError:
        print("ACCESS DENIED: Encrypted package is corrupted (invalid JSON).")
    except InvalidTag:
        print("ACCESS DENIED: Ciphertext integrity check failed (file was modified).")
    except ValueError as e:
        print(f"ACCESS DENIED: {e}")
        raise SystemExit(2)
    except Exception as e:
        print("DECRYPTION FAILED (possible tampering or wrong key):", str(e))
        raise SystemExit(3)







def main():
    parser = argparse.ArgumentParser(description="CrypLearn-PKI Cryptographic Toolkit")
    sub = parser.add_subparsers(dest="command")

    sub.add_parser("generate-ca")

    issue = sub.add_parser("issue-cert")
    issue.add_argument("--user", required=True)

    revoke = sub.add_parser("revoke-cert")
    revoke.add_argument("--keystore", required=True)

    sign = sub.add_parser("sign")
    sign.add_argument("--file", required=True)
    sign.add_argument("--keystore", required=True)

    verify = sub.add_parser("verify")
    verify.add_argument("--signed", required=True, help="*.signed.json file")
    verify.add_argument("--original", required=True, help="original file that was signed")

    enc = sub.add_parser("encrypt")
    enc.add_argument("--file", required=True)
    enc.add_argument(
        "--to",
        action="append",
        required=True,
        help="Recipient in format recipient_id:keystore_path (repeatable). Example: --to bob:keystore/bob.p12",
    )

    dec = sub.add_parser("decrypt")
    dec.add_argument("--file", required=True)
    dec.add_argument("--keystore", required=True)
    dec.add_argument("--recipient-id", required=True)

    args = parser.parse_args()

    if args.command == "generate-ca":
        generate_ca()
    elif args.command == "issue-cert":
        issue_certificate(args.user)
    elif args.command == "revoke-cert":
        revoke_certificate(args.keystore)
    elif args.command == "sign":
        sign_file(args.file, args.keystore)
    elif args.command == "verify":
        verify_file(args.signed, args.original)
    elif args.command == "encrypt":
        recipients = []
        for item in args.to:
            if ":" not in item:
                raise SystemExit("Invalid --to format. Use recipient_id:keystore_path")
            rid, ks = item.split(":", 1)
            recipients.append((rid, ks))
        encrypt_file(args.file, recipients)
    elif args.command == "decrypt":
        decrypt_file(args.file, args.keystore, args.recipient_id)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()