Testing and Validation (Evidence)

This project includes an automated pytest suite (15 tests passing) and manual CLI demonstrations to validate both correctness and common attack resistance. The following command outputs were captured from the running toolkit to demonstrate the system’s security properties.

1) Tampering Detection (Digital Signatures)
Goal: demonstrate integrity protection by showing that modifying a signed file invalidates verification.

Workflow:
- A user signs msg.txt using their PKCS#12 keystore.
- The original file is modified after signing (“tamper” appended).
- Verification rejects the signed package because the SHA-256 file hash no longer matches.

Observed output:
- Signing produced: msg.txt.signed.json
- Verification result after modification:
  “INVALID - File hash mismatch (file changed / tampered)”

Security result:
This proves that any post-signing modification is detected and rejected, providing strong integrity guarantees.

2) CRL-Based Access Revocation (Decryption Denied After Revocation)
Goal: demonstrate certificate-based access control where revoked identities are blocked from decryption.

Workflow:
- A file is encrypted for Bob using hybrid encryption (AES-256-GCM for the file, RSA-OAEP-SHA256 wrapping the AES key for Bob).
- The PKI administrator revokes Bob’s certificate, updating the CA CRL.
- Bob attempts to decrypt the encrypted file using his keystore.

Observed output:
- Encryption produced: secret.txt.encrypted.json
- Revocation: “Certificate revoked and CRL updated: certs/ca_crl.pem”
- Decryption attempt after revocation:
  “ACCESS DENIED: Certificate revoked (CRL).”

Security result:
This demonstrates dynamic revocation enforcement: even with the encrypted package and keystore present, a revoked certificate is denied decryption due to the CRL policy check performed before decryption.