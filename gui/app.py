import os
import binascii
import base64
import json
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from json import JSONDecodeError

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import serialization


from cli.hash_module import HashModule
from cli.aes_module import AESModule
from cli.rsa_module import RSAModule
from cli.pki_module import PKIModule
from cli.signature_module import SignatureModule
from cli.hybrid_module import HybridEncryption

# ---------------- Modules ----------------
hash_module = HashModule()
aes_module = AESModule()
rsa_module = RSAModule()

pki = PKIModule()
signer = SignatureModule()
hybrid = HybridEncryption()

# ---------------- Paths ----------------
CERTS_DIR = "certs"
KEYSTORE_DIR = "keystore"
CA_CERT_PATH = os.path.join(CERTS_DIR, "ca_cert.pem")
CA_KEY_PATH = os.path.join(CERTS_DIR, "ca_private.pem")
CA_CRL_PATH = os.path.join(CERTS_DIR, "ca_crl.pem")
NONCE_CACHE_PATH = os.path.join(CERTS_DIR, "seen_nonces.json")


class CrypLearnGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CrypLearn-PKI Cryptographic Toolkit")
        self.root.geometry("820x620")

        # Theme / colors
        try:
            style = ttk.Style()
            style.theme_use("clam")
            self.root.configure(background="#f5f7fa")
            style.configure("TFrame", background="#f5f7fa")
            style.configure("TLabel", background="#f5f7fa", foreground="#1f2937")
            style.configure("TNotebook", background="#f5f7fa")
            style.configure("TNotebook.Tab", padding=[8, 4], background="#e2e8f0")
            style.map("TNotebook.Tab", background=[("selected", "#4CAF50"), ("!selected", "#e2e8f0")])
            # Buttons (ttk) accent
            style.configure("Accent.TButton", background="#1976d2", foreground="white")
        except Exception:
            pass

        # Classic tk button colors (used in some places)
        try:
            self.root.option_add('*Button.background', '#1976d2')
            self.root.option_add('*Button.foreground', 'white')
            self.root.option_add('*Button.activeBackground', '#1565c0')
        except Exception:
            pass

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(expand=True, fill="both")

        # Status bar
        self.status_var = tk.StringVar()
        self.status_var.set("")
        status_lbl = tk.Label(root, textvariable=self.status_var, anchor="w", bg="#e6f4ea", fg="#0b3d0b")
        status_lbl.pack(fill="x", side="bottom")

        # Tabs
        self.create_pki_tab()
        self.create_hash_tab()
        self.create_aes_tab()
        self.create_rsa_tab()

        # Optional drag-and-drop support (requires tkinterdnd2)
        try:
            from tkinterdnd2 import DND_FILES, TkinterDnD

            # only initialize if TkinterDnD available
            self.dnd_available = True
            # bind drop events to file pick labels
            root.drop_target_register(DND_FILES)
            root.dnd_bind('<<Drop>>', self._on_drop_root)
        except Exception:
            self.dnd_available = False

        # State
        self._file_to_sign = None
        self._signed_json = None
        self._encrypted_json = None
        self._keystore_path = None
        self._recipient_keystore_path = None
        self._revoke_keystore = None
        self._hash_file_path = None

    # ---------------- PKI TAB ----------------
    def create_pki_tab(self):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="PKI (CA/Sign/Encrypt)")

        # CA Password
        ttk.Label(frame, text="CA Password:").grid(row=0, column=0, sticky="w", padx=8, pady=6)
        self.ca_pw = ttk.Entry(frame, width=34, show="*")
        self.ca_pw.grid(row=0, column=1, sticky="w", padx=8, pady=6)

        ttk.Button(frame, text="Generate CA", command=self.gui_generate_ca).grid(row=0, column=2, padx=8, pady=6)

        # Issue Certificate
        ttk.Separator(frame).grid(row=1, column=0, columnspan=3, sticky="ew", pady=8)

        ttk.Label(frame, text="Username:").grid(row=2, column=0, sticky="w", padx=8, pady=6)
        self.user_name = ttk.Entry(frame, width=34)
        self.user_name.grid(row=2, column=1, sticky="w", padx=8, pady=6)

        ttk.Label(frame, text="User Keystore Password:").grid(row=3, column=0, sticky="w", padx=8, pady=6)
        self.user_pw = ttk.Entry(frame, width=34, show="*")
        self.user_pw.grid(row=3, column=1, sticky="w", padx=8, pady=6)

        ttk.Button(frame, text="Issue Certificate", command=self.gui_issue_cert).grid(
            row=2, column=2, rowspan=2, padx=8, pady=6
        )

        # Revoke Certificate
        ttk.Separator(frame).grid(row=4, column=0, columnspan=3, sticky="ew", pady=8)

        ttk.Button(frame, text="Pick Keystore to Revoke", command=self.pick_revoke_keystore).grid(
            row=5, column=0, padx=8, pady=6, sticky="w"
        )
        self.revoke_keystore_label = ttk.Label(frame, text="(none)")
        self.revoke_keystore_label.grid(row=5, column=1, columnspan=2, sticky="w")

        ttk.Label(frame, text="Revoke Keystore Password:").grid(row=6, column=0, sticky="w", padx=8, pady=6)
        self.revoke_pw = ttk.Entry(frame, width=34, show="*")
        self.revoke_pw.grid(row=6, column=1, sticky="w", padx=8, pady=6)

        ttk.Button(frame, text="Revoke Cert (Update CRL)", command=self.gui_revoke_cert).grid(
            row=6, column=2, padx=8, pady=6
        )

        # Sign / Verify
        ttk.Separator(frame).grid(row=7, column=0, columnspan=3, sticky="ew", pady=8)

        ttk.Button(frame, text="Pick File to Sign", command=self.pick_file_to_sign).grid(
            row=8, column=0, padx=8, pady=6, sticky="w"
        )
        self.file_to_sign_label = ttk.Label(frame, text="(none)")
        self.file_to_sign_label.grid(row=8, column=1, columnspan=2, sticky="w")

        ttk.Button(frame, text="Pick Signer Keystore (.p12)", command=self.pick_signer_keystore).grid(
            row=9, column=0, padx=8, pady=6, sticky="w"
        )
        self.keystore_label = ttk.Label(frame, text="(none)")
        self.keystore_label.grid(row=9, column=1, columnspan=2, sticky="w")

        ttk.Label(frame, text="Signer Keystore Password:").grid(row=10, column=0, sticky="w", padx=8, pady=6)
        self.ks_pw = ttk.Entry(frame, width=34, show="*")
        self.ks_pw.grid(row=10, column=1, sticky="w", padx=8, pady=6)

        ttk.Button(frame, text="Sign", command=self.gui_sign).grid(row=10, column=2, padx=8, pady=6)

        ttk.Button(frame, text="Pick Signed JSON", command=self.pick_signed_json).grid(
            row=11, column=0, padx=8, pady=6, sticky="w"
        )
        self.signed_json_label = ttk.Label(frame, text="(none)")
        self.signed_json_label.grid(row=11, column=1, columnspan=2, sticky="w")

        ttk.Button(frame, text="Verify Signature", command=self.gui_verify).grid(row=12, column=2, padx=8, pady=6)

        self.verify_output = tk.Text(frame, height=4, width=92)
        self.verify_output.grid(row=13, column=0, columnspan=3, padx=8, pady=8)

        # Encrypt / Decrypt
        ttk.Separator(frame).grid(row=14, column=0, columnspan=3, sticky="ew", pady=8)

        ttk.Label(frame, text="Recipient ID:").grid(row=15, column=0, sticky="w", padx=8, pady=6)
        self.recipient_id = ttk.Entry(frame, width=34)
        self.recipient_id.grid(row=15, column=1, sticky="w", padx=8, pady=6)

        ttk.Button(frame, text="Pick Recipient Keystore (.p12)", command=self.pick_recipient_keystore).grid(
            row=16, column=0, padx=8, pady=6, sticky="w"
        )
        self.recipient_keystore_label = ttk.Label(frame, text="(none)")
        self.recipient_keystore_label.grid(row=16, column=1, columnspan=2, sticky="w")

        ttk.Label(frame, text="Recipient Keystore Password:").grid(row=17, column=0, sticky="w", padx=8, pady=6)
        self.recipient_pw = ttk.Entry(frame, width=34, show="*")
        self.recipient_pw.grid(row=17, column=1, sticky="w", padx=8, pady=6)

        ttk.Button(frame, text="Encrypt to Recipient", command=self.gui_encrypt).grid(
            row=17, column=2, padx=8, pady=6
        )

        ttk.Button(frame, text="Pick Encrypted JSON", command=self.pick_encrypted_json).grid(
            row=18, column=0, padx=8, pady=6, sticky="w"
        )
        self.encrypted_json_label = ttk.Label(frame, text="(none)")
        self.encrypted_json_label.grid(row=18, column=1, columnspan=2, sticky="w")

        ttk.Button(frame, text="Decrypt", command=self.gui_decrypt).grid(row=19, column=2, padx=8, pady=6)

        self.encrypt_output = tk.Text(frame, height=4, width=92)
        self.encrypt_output.grid(row=20, column=0, columnspan=3, padx=8, pady=8)

    # ---------------- Helpers ----------------
    def _require_ca_files(self) -> bool:
        if not os.path.exists(CA_CERT_PATH) or not os.path.exists(CA_KEY_PATH) or not os.path.exists(CA_CRL_PATH):
            messagebox.showerror("Error", "CA not initialized. Generate CA first.")
            return False
        return True

    def _pretty_hex(self, h: str, width: int = 64) -> str:
        return "\n".join(h[i : i + width] for i in range(0, len(h), width))

    # ---------------- CA / Issue / Revoke ----------------
    def gui_generate_ca(self):
        pw = self.ca_pw.get().strip()
        if not pw:
            messagebox.showerror("Error", "CA password required")
            return

        os.makedirs(CERTS_DIR, exist_ok=True)
        ca_key, ca_cert = pki.generate_ca()

        with open(CA_CERT_PATH, "wb") as f:
            f.write(ca_cert.public_bytes(encoding=serialization.Encoding.PEM))
        pki.save_encrypted_private_key_pem(ca_key, pw, CA_KEY_PATH)

        crl = pki.create_empty_crl(ca_key, ca_cert)
        pki.save_crl(crl, CA_CRL_PATH)

        messagebox.showinfo("OK", f"CA generated.\nCA Cert: {CA_CERT_PATH}\nCRL: {CA_CRL_PATH}")

    def gui_issue_cert(self):
        if not self._require_ca_files():
            return

        username = self.user_name.get().strip()
        ca_pw = self.ca_pw.get().strip()
        user_pw = self.user_pw.get().strip()
        if not username or not ca_pw or not user_pw:
            messagebox.showerror("Error", "Username, CA password, and user keystore password are required")
            return

        try:
            with open(CA_CERT_PATH, "rb") as f:
                ca_cert = x509.load_pem_x509_certificate(f.read())
            ca_key = pki.load_encrypted_private_key_pem(CA_KEY_PATH, ca_pw)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load CA: {e}")
            return

        user_key, user_cert = pki.issue_certificate(ca_key, ca_cert, username)
        os.makedirs(KEYSTORE_DIR, exist_ok=True)
        ks_path = os.path.join(KEYSTORE_DIR, f"{username}.p12")
        pki.save_keystore(user_key, user_cert, [ca_cert], user_pw, ks_path, friendly_name=username.encode())

        messagebox.showinfo("OK", f"Issued certificate for {username}\nKeystore: {ks_path}")

    def pick_revoke_keystore(self):
        p = filedialog.askopenfilename(filetypes=[("PKCS#12 (*.p12)", "*.p12"), ("All files", "*.*")])
        if p:
            self._revoke_keystore = p
            self.revoke_keystore_label.config(text=p)

    def gui_revoke_cert(self):
        if not self._require_ca_files():
            return
        if not self._revoke_keystore:
            messagebox.showerror("Error", "Pick a keystore to revoke.")
            return

        ca_pw = self.ca_pw.get().strip()
        revoke_pw = self.revoke_pw.get().strip()
        if not ca_pw or not revoke_pw:
            messagebox.showerror("Error", "CA password and keystore password are required.")
            return

        try:
            with open(CA_CERT_PATH, "rb") as f:
                ca_cert = x509.load_pem_x509_certificate(f.read())
            ca_key = pki.load_encrypted_private_key_pem(CA_KEY_PATH, ca_pw)

            _, cert, _ = pki.load_keystore(self._revoke_keystore, revoke_pw)
            pki.revoke_to_crl(ca_key, ca_cert, CA_CRL_PATH, cert)
            messagebox.showinfo("OK", f"Certificate revoked.\nCRL updated: {CA_CRL_PATH}")

        except ValueError:
            messagebox.showerror(
                "Access denied",
                "Invalid password for the selected PKCS#12 keystore (or the file is not a valid .p12).",
            )
        except Exception as e:
            messagebox.showerror("Error", f"Revoke failed: {e}")

    # ---------------- Sign / Verify ----------------
    def pick_file_to_sign(self):
        p = filedialog.askopenfilename()
        if p:
            self._file_to_sign = p
            self.file_to_sign_label.config(text=p)

    def _on_drop_root(self, event):
        # event.data may contain a list of filenames; pick the first
        data = getattr(event, 'data', '')
        if not data:
            return
        # windows style may have {file} braces; split spaces
        files = self.root.splitlist(data)
        if files:
            fn = files[0]
            # set as file to sign and update label
            self._file_to_sign = fn
            try:
                self.file_to_sign_label.config(text=fn)
                self.set_status(f"Dropped file: {fn}")
            except Exception:
                pass

    def pick_signer_keystore(self):
        p = filedialog.askopenfilename(filetypes=[("PKCS#12 (*.p12)", "*.p12"), ("All files", "*.*")])
        if p:
            self._keystore_path = p
            self.keystore_label.config(text=p)

    def pick_signed_json(self):
        p = filedialog.askopenfilename(
            filetypes=[("Signed package (*.signed.json)", "*.signed.json"), ("All files", "*.*")]
        )
        if p:
            self._signed_json = p
            self.signed_json_label.config(text=p)

    def gui_sign(self):
        if not self._file_to_sign or not self._keystore_path:
            messagebox.showerror("Error", "Pick file and signer keystore first.")
            return

        pw = self.ks_pw.get().strip()
        if not pw:
            messagebox.showerror("Error", "Signer keystore password required")
            return

        try:
            private_key, cert, _ = pki.load_keystore(self._keystore_path, pw)
        except ValueError:
            messagebox.showerror(
                "Access denied",
                "Invalid password for the selected PKCS#12 keystore (or the file is not a valid .p12).",
            )
            return
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load keystore: {e}")
            return

        try:
            out = signer.sign_file(private_key, cert, self._file_to_sign)
            messagebox.showinfo("OK", f"Signed package:\n{out}")
        except Exception as e:
            messagebox.showerror("Error", f"Signing failed: {e}")

    def gui_verify(self):
        if not self._require_ca_files():
            return
        if not self._signed_json or not self._file_to_sign:
            messagebox.showerror("Error", "Pick signed JSON and original file.")
            return

        # quick schema validation to avoid KeyError
        try:
            import json

            with open(self._signed_json, "r") as f:
                pkg = json.load(f)

            if "payload" not in pkg or "signature" not in pkg or "certificate" not in pkg:
                messagebox.showerror(
                    "Error",
                    "Selected file is not a signed package.\n"
                    "Please choose a *.signed.json file (not *.encrypted.json).",
                )
                return
        except Exception as e:
            messagebox.showerror("Error", f"Cannot read signed JSON: {e}")
            return

        try:
            with open(CA_CERT_PATH, "rb") as f:
                ca_cert = x509.load_pem_x509_certificate(f.read())
        except Exception as e:
            messagebox.showerror("Error", f"Cannot load CA certificate: {e}")
            return

        try:
            os.makedirs(CERTS_DIR, exist_ok=True)
            ok, msg = signer.verify_file(
                self._signed_json,
                self._file_to_sign,
                pki,
                ca_cert,
                crl_path=CA_CRL_PATH,
                nonce_cache_path=NONCE_CACHE_PATH,
            )
            self.verify_output.delete("1.0", tk.END)
            self.verify_output.insert(tk.END, ("VALID - " if ok else "INVALID - ") + msg)

        except (binascii.Error, ValueError) as e:
            self.verify_output.delete("1.0", tk.END)
            self.verify_output.insert(tk.END, f"INVALID - Signed package corrupted (bad base64): {e}")

        except Exception as e:
            self.verify_output.delete("1.0", tk.END)
            self.verify_output.insert(tk.END, f"ERROR - Verify failed: {e}")

    # ---------------- Encrypt / Decrypt ----------------
    def pick_recipient_keystore(self):
        p = filedialog.askopenfilename(filetypes=[("PKCS#12 (*.p12)", "*.p12"), ("All files", "*.*")])
        if p:
            self._recipient_keystore_path = p
            self.recipient_keystore_label.config(text=p)

    def pick_encrypted_json(self):
        p = filedialog.askopenfilename(
            filetypes=[("Encrypted package (*.encrypted.json)", "*.encrypted.json"), ("All files", "*.*")]
        )
        if p:
            self._encrypted_json = p
            self.encrypted_json_label.config(text=p)

    def gui_encrypt(self):
        if not self._file_to_sign:
            messagebox.showerror("Error", "Pick a file (use Pick File to Sign) to encrypt.")
            return

        rid = self.recipient_id.get().strip()
        if not rid:
            messagebox.showerror("Error", "Recipient ID required.")
            return

        if not self._recipient_keystore_path:
            messagebox.showerror("Error", "Pick recipient keystore.")
            return

        pw = self.recipient_pw.get().strip()
        if not pw:
            messagebox.showerror("Error", "Recipient keystore password required.")
            return

        try:
            _, cert, _ = pki.load_keystore(self._recipient_keystore_path, pw)
        except ValueError:
            messagebox.showerror(
                "Access denied",
                "Invalid password for the selected PKCS#12 keystore (or the file is not a valid .p12).",
            )
            return
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load recipient keystore: {e}")
            return

        try:
            out = hybrid.encrypt_file({rid: cert.public_key()}, self._file_to_sign)
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, f"Encrypted package:\n{out}\n")
        except Exception as e:
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, f"ERROR: Encrypt failed: {e}\n")

    def gui_decrypt(self):
        rid = self.recipient_id.get().strip()
        if not rid:
            messagebox.showerror("Error", "Recipient ID required.")
            return
        if not self._encrypted_json or not self._recipient_keystore_path:
            messagebox.showerror("Error", "Pick encrypted JSON and recipient keystore.")
            return
        pw = self.recipient_pw.get().strip()
        if not pw:
            messagebox.showerror("Error", "Recipient keystore password required.")
            return

        # Require CA initialized
        if not self._require_ca_files():
            return

        try:
            # Load recipient private key + certificate from PKCS#12
            private_key, cert, _ = pki.load_keystore(self._recipient_keystore_path, pw)

            # Enforce trust + CRL revocation policy before decrypt (matches CLI)
            with open(CA_CERT_PATH, "rb") as f:
                ca_cert = x509.load_pem_x509_certificate(f.read())

            ok, msg = pki.validate_certificate(cert, ca_cert)
            if not ok:
                self.encrypt_output.delete("1.0", tk.END)
                self.encrypt_output.insert(tk.END, f"ACCESS DENIED: {msg}\n")
                return

            if pki.is_revoked(cert, CA_CRL_PATH):
                self.encrypt_output.delete("1.0", tk.END)
                self.encrypt_output.insert(tk.END, "ACCESS DENIED: Certificate revoked (CRL).\n")
                return

            out = hybrid.decrypt_file(private_key, self._encrypted_json, recipient_id=rid)
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, f"Decrypted file:\n{out}\n")

        except JSONDecodeError:
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, "ACCESS DENIED: Encrypted package is corrupted (invalid JSON).\n")
        except InvalidTag:
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, "ACCESS DENIED: Ciphertext integrity check failed (file was modified).\n")
        except ValueError as e:
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, f"ACCESS DENIED: {e}\n")
        except Exception as e:
            self.encrypt_output.delete("1.0", tk.END)
            self.encrypt_output.insert(tk.END, f"ERROR: {e}\n")

    # ---------------- HASH TAB ----------------
    def create_hash_tab(self):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="Hashing")

        # Text hashing
        tk.Label(frame, text="Enter Text:").pack(pady=10)
        self.hash_input = tk.Entry(frame, width=70, bg="#ffffff", fg="#111827")
        self.hash_input.pack()

        tk.Button(frame, text="SHA-256 (Text)", command=self.do_sha256).pack(pady=5)
        tk.Button(frame, text="SHA-512 (Text)", command=self.do_sha512).pack(pady=5)

        ttk.Separator(frame).pack(fill="x", pady=12)

        # File hashing
        tk.Button(frame, text="Pick File", command=self.pick_hash_file).pack(pady=5)
        self.hash_file_label = tk.Label(frame, text="(none)")
        self.hash_file_label.pack()

        tk.Button(frame, text="SHA-256 (File)", command=self.do_sha256_file).pack(pady=5)
        tk.Button(frame, text="SHA-512 (File)", command=self.do_sha512_file).pack(pady=5)

        self.hash_output = tk.Text(frame, height=10, width=90, bg="#ffffff", fg="#111827")
        self.hash_output.pack(pady=10)
    

    def do_sha256(self):
        text = self.hash_input.get()
        result = hash_module.sha256(text)
        self.hash_output.delete("1.0", tk.END)
        self.hash_output.insert(tk.END, self._pretty_hex(result) + "\n")

    def do_sha512(self):
        text = self.hash_input.get()
        result = hash_module.sha512(text)
        self.hash_output.delete("1.0", tk.END)
        self.hash_output.insert(tk.END, self._pretty_hex(result) + "\n")


    def pick_hash_file(self):
        p = filedialog.askopenfilename()
        if p:
            self._hash_file_path = p
            self.hash_file_label.config(text=p)

    def _hash_file(self, algo: str) -> str:
        if not self._hash_file_path:
            raise ValueError("No file selected.")
        import hashlib

        h = hashlib.sha256() if algo == "sha256" else hashlib.sha512()
        with open(self._hash_file_path, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()

    def do_sha256_file(self):
        try:
            digest = self._hash_file("sha256")
            self.hash_output.delete("1.0", tk.END)
            self.hash_output.insert(tk.END, f"SHA-256 (file):\n{self._pretty_hex(digest)}\n")
        except Exception as e:
            messagebox.showerror("Error", str(e))

    def do_sha512_file(self):
        try:
            digest = self._hash_file("sha512")
            self.hash_output.delete("1.0", tk.END)
            self.hash_output.insert(tk.END, f"SHA-512 (file):\n{self._pretty_hex(digest)}\n")
        except Exception as e:
            messagebox.showerror("Error", str(e))
    

    # ---------------- AES TAB ----------------
    def create_aes_tab(self):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="AES Encryption")

        tk.Label(frame, text="Enter Message:").pack(pady=10)
        self.aes_input = tk.Entry(frame, width=70, bg="#ffffff", fg="#111827")
        self.aes_input.pack()

        tk.Button(frame, text="Encrypt", command=self.aes_encrypt).pack(pady=5)
        tk.Button(frame, text="Decrypt", command=self.aes_decrypt).pack(pady=5)

        self.aes_output = tk.Text(frame, height=6, width=90, bg="#ffffff", fg="#111827")
        self.aes_output.pack(pady=10)

        self.aes_key = None
        self.aes_nonce = None
        self.aes_cipher = None

        # Key entry / save-load buttons
        tk.Label(frame, text="AES Key (hex):").pack(pady=6)
        self.aes_key_entry = tk.Entry(frame, width=70)
        self.aes_key_entry.pack()
        # Passphrase derivation
        ttk.Label(frame, text="Passphrase (derive key):").pack(pady=4)
        self.aes_passphrase_entry = tk.Entry(frame, width=70, show="*")
        self.aes_passphrase_entry.pack()

        btn_frame = ttk.Frame(frame)
        btn_frame.pack(pady=6)
        tk.Button(btn_frame, text="Derive Key", command=self.aes_derive_key).grid(row=0, column=0, padx=6)
        tk.Button(btn_frame, text="Save Encrypted File", command=self.aes_save_encrypted).grid(row=0, column=1, padx=6)
        tk.Button(btn_frame, text="Load Encrypted File", command=self.aes_load_encrypted).grid(row=0, column=2, padx=6)
        tk.Button(btn_frame, text="Load Key from Entry", command=self.aes_load_key_from_entry).grid(row=0, column=3, padx=6)
        tk.Button(btn_frame, text="Copy Key", command=self.aes_copy_key).grid(row=0, column=4, padx=6)

    def aes_encrypt(self):
        message = self.aes_input.get()
        self.aes_key = aes_module.generate_key()
        self.aes_nonce, self.aes_cipher = aes_module.encrypt(self.aes_key, message)

        self.aes_output.delete("1.0", tk.END)
        self.aes_output.insert(tk.END, "Encrypted successfully.\n")
        # show generated key in hex for user
        try:
            hexk = self.aes_key.hex()
            self.aes_key_entry.delete(0, tk.END)
            self.aes_key_entry.insert(0, hexk)
            self.set_status("AES key generated and displayed (hex). Copy if needed.")
        except Exception:
            self.set_status("Encrypted — failed to display key")

    def aes_decrypt(self):
        if self.aes_key:
            decrypted = aes_module.decrypt(self.aes_key, self.aes_nonce, self.aes_cipher)
            self.aes_output.delete("1.0", tk.END)
            self.aes_output.insert(tk.END, decrypted)
        else:
            messagebox.showerror("Error", "No encrypted message found.")

    def aes_save_encrypted(self):
        if not self.aes_nonce or not self.aes_cipher:
            messagebox.showerror("Error", "No encrypted data to save.")
            return
        p = filedialog.asksaveasfilename(defaultextension=".encrypted.json", filetypes=[("Encrypted JSON", "*.encrypted.json")])
        if not p:
            return
        # Use standard package format with metadata
        try:
            pkg = aes_module.package_encrypt(self.aes_key, self.aes_input.get())
        except Exception:
            # fallback to raw fields if packaging fails
            pkg = {
                "alg": "AES-256-GCM",
                "version": 1,
                "nonce": base64.b64encode(self.aes_nonce).decode(),
                "ciphertext": base64.b64encode(self.aes_cipher).decode(),
            }
        try:
            with open(p, "w") as f:
                json.dump(pkg, f)
            messagebox.showinfo("OK", f"Encrypted package saved: {p}")
            self.set_status(f"Encrypted package saved: {p}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save: {e}")

    def aes_copy_key(self):
        v = self.aes_key_entry.get().strip()
        if not v:
            messagebox.showerror("Error", "No key to copy")
            return
        try:
            self.root.clipboard_clear()
            self.root.clipboard_append(v)
            self.set_status("AES key copied to clipboard")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to copy: {e}")

    def aes_load_encrypted(self):
        p = filedialog.askopenfilename(filetypes=[("Encrypted JSON", "*.encrypted.json"), ("All files", "*")])
        if not p:
            return
        try:
            with open(p, "r") as f:
                pkg = json.load(f)
            # support packaged format
            if pkg.get("alg") == "AES-256-GCM":
                self.aes_nonce = base64.b64decode(pkg["nonce"])
                self.aes_cipher = base64.b64decode(pkg["ciphertext"])
            else:
                # backward compatibility: try fields directly
                self.aes_nonce = base64.b64decode(pkg.get("nonce"))
                self.aes_cipher = base64.b64decode(pkg.get("ciphertext"))
            self.aes_output.delete("1.0", tk.END)
            self.aes_output.insert(tk.END, f"Loaded encrypted package: {p}\n")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load encrypted file: {e}")

    def aes_load_key_from_entry(self):
        v = self.aes_key_entry.get().strip()
        if not v:
            messagebox.showerror("Error", "Enter AES key in hex in the key entry")
            return
        try:
            self.aes_key = bytes.fromhex(v)
            messagebox.showinfo("OK", "AES key loaded from entry")
        except Exception as e:
            messagebox.showerror("Error", f"Invalid key hex: {e}")

    def aes_derive_key(self):
        pw = self.aes_passphrase_entry.get().strip()
        if not pw:
            messagebox.showerror("Error", "Enter a passphrase to derive key")
            return
        try:
            key, salt, iterations = aes_module.derive_key_from_passphrase(pw)
            self.aes_key = key
            # display derived key hex
            hexk = key.hex()
            self.aes_key_entry.delete(0, tk.END)
            self.aes_key_entry.insert(0, hexk)
            self.set_status(f"Derived key with PBKDF2 (salt={salt.hex()[:8]}..., iter={iterations})")
            messagebox.showinfo("OK", "Key derived and displayed in AES Key field")
        except Exception as e:
            messagebox.showerror("Error", f"Derive failed: {e}")

    # ---------------- RSA TAB ----------------
    def create_rsa_tab(self):
        frame = ttk.Frame(self.notebook)
        self.notebook.add(frame, text="RSA Encryption")

        tk.Label(frame, text="Enter Message:").pack(pady=10)
        self.rsa_input = tk.Entry(frame, width=70, bg="#ffffff", fg="#111827")
        self.rsa_input.pack()

        tk.Button(frame, text="Encrypt", command=self.rsa_encrypt).pack(pady=5)
        tk.Button(frame, text="Decrypt", command=self.rsa_decrypt).pack(pady=5)

        self.rsa_output = tk.Text(frame, height=6, width=90, bg="#ffffff", fg="#111827")
        self.rsa_output.pack(pady=10)

        self.rsa_private = None
        self.rsa_public = None
        self.rsa_cipher = None

        # RSA helper buttons
        btn_frame2 = ttk.Frame(frame)
        btn_frame2.pack(pady=6)
        tk.Button(btn_frame2, text="Save Encrypted File", command=self.rsa_save_encrypted).grid(row=0, column=0, padx=6)
        tk.Button(btn_frame2, text="Load Encrypted File", command=self.rsa_load_encrypted).grid(row=0, column=1, padx=6)
        tk.Button(btn_frame2, text="Load Private Key PEM", command=self.rsa_load_private_pem).grid(row=0, column=2, padx=6)
        tk.Button(btn_frame2, text="Save Private Key PEM", command=self.rsa_save_private_key).grid(row=0, column=3, padx=6)

    def rsa_encrypt(self):
        message = self.rsa_input.get()
        self.rsa_private, self.rsa_public = rsa_module.generate_keys()
        self.rsa_cipher = rsa_module.encrypt(self.rsa_public, message)

        self.rsa_output.delete("1.0", tk.END)
        self.rsa_output.insert(tk.END, "Encrypted successfully.\n")
        self.set_status("RSA keys generated and message encrypted. Save private key if needed.")

    def rsa_decrypt(self):
        if self.rsa_private:
            decrypted = rsa_module.decrypt(self.rsa_private, self.rsa_cipher)
            self.rsa_output.delete("1.0", tk.END)
            self.rsa_output.insert(tk.END, decrypted)
        else:
            messagebox.showerror("Error", "No encrypted message found.")

    def rsa_save_encrypted(self):
        if not self.rsa_cipher:
            messagebox.showerror("Error", "No RSA ciphertext to save.")
            return
        p = filedialog.asksaveasfilename(defaultextension=".encrypted.bin", filetypes=[("Encrypted binary", "*.encrypted.bin"), ("All files", "*")])
        if not p:
            return
        try:
            with open(p, "wb") as f:
                f.write(self.rsa_cipher)
            messagebox.showinfo("OK", f"RSA ciphertext saved: {p}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save: {e}")

    def rsa_load_encrypted(self):
        p = filedialog.askopenfilename(filetypes=[("Encrypted binary", "*.encrypted.bin"), ("All files", "*")])
        if not p:
            return
        try:
            with open(p, "rb") as f:
                self.rsa_cipher = f.read()
            self.rsa_output.delete("1.0", tk.END)
            self.rsa_output.insert(tk.END, f"Loaded RSA ciphertext: {p}\n")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load RSA ciphertext: {e}")

    def rsa_load_private_pem(self):
        p = filedialog.askopenfilename(filetypes=[("PEM Private Key", "*.pem"), ("All files", "*")])
        if not p:
            return
        try:
            with open(p, "rb") as f:
                data = f.read()
            self.rsa_private = serialization.load_pem_private_key(data, password=None)
            messagebox.showinfo("OK", f"Loaded private key: {p}")
            self.set_status(f"Loaded private key: {p}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to load private key: {e}")

    def rsa_save_private_key(self):
        if not self.rsa_private:
            messagebox.showerror("Error", "No private key to save. Generate keys first.")
            return
        p = filedialog.asksaveasfilename(defaultextension=".pem", filetypes=[("PEM Private Key", "*.pem"), ("All files", "*")])
        if not p:
            return
        try:
            data = self.rsa_private.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            with open(p, "wb") as f:
                f.write(data)
            messagebox.showinfo("OK", f"Private key saved: {p}")
            self.set_status(f"Private key saved: {p}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save private key: {e}")

    def set_status(self, msg: str):
        try:
            self.status_var.set(msg)
        except Exception:
            pass


if __name__ == "__main__":
    root = tk.Tk()
    app = CrypLearnGUI(root)
    root.mainloop()