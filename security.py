"""All cryptography for the Secure Student Result System lives in this module.

Hashing   bcrypt (passwords), HMAC-SHA-256 (result rows, OTPs)
AES       AES-256-GCM for marks and student ID numbers
RSA       RSA-PSS result-sheet signatures, RSA-OAEP wrapping of the AES key
TLS       self-signed lab certificate and the client/server TLS settings
"""

import base64
import datetime as dt
import getpass
import hashlib
import hmac
import ipaddress
import json
import os
import secrets
import ssl
import subprocess
from pathlib import Path

import bcrypt
from cryptography import x509
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.x509.oid import NameOID

BCRYPT_ROUNDS = 12
RSA_BITS = 3072
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_BYTES = 72  # bcrypt cannot use more than 72 bytes
OTP_VALID_SECONDS = 180
OTP_MAX_ATTEMPTS = 3

SIGNING_PRIVATE = "signing_private.pem"
SIGNING_PUBLIC = "signing_public.pem"
WRAPPING_PRIVATE = "wrapping_private.pem"
WRAPPED_DATA_KEY = "data_key.wrapped"
TLS_KEY = "tls_key.pem"
TLS_CERT = "tls_cert.pem"

SHEET_CONTEXT = b"SRS-RESULT-SHEET-v1\n"
SHEET_ALGORITHM = "RSA-PSS-SHA256"

_PSS = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=hashes.SHA256.digest_size)
_OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


class TamperedError(Exception):
    """Stored data failed an integrity check."""


# --------------------------------------------------------------- passwords

def check_password_policy(password):
    """Return an error message, or None if the password is acceptable."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must have at least {MIN_PASSWORD_LENGTH} characters."
    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return f"Password must not be longer than {MAX_PASSWORD_BYTES} bytes."
    if "\0" in password:
        return "Password contains an invalid character."
    return None


def hash_password(password):
    return bcrypt.hashpw(password.encode(), bcrypt.gensalt(BCRYPT_ROUNDS)).decode()


def verify_password(password, stored_hash):
    raw = password.encode()
    if len(raw) > MAX_PASSWORD_BYTES or b"\0" in raw:
        return False
    return bcrypt.checkpw(raw, stored_hash.encode())


# --------------------------------------------------------------- key files

def _passphrase():
    """Optional passphrase that encrypts the private key files at rest."""
    value = os.environ.get("SRS_KEY_PASSPHRASE")
    return value.encode() if value else None


def restrict_to_owner(path):
    """Shut out other ordinary OS users (administrators can always get in)."""
    path = Path(path)
    if os.name != "nt":
        os.chmod(path, 0o700 if path.is_dir() else 0o600)
        return
    user = getpass.getuser()
    if os.environ.get("USERDOMAIN"):
        user = f"{os.environ['USERDOMAIN']}\\{user}"
    rights = "(OI)(CI)F" if path.is_dir() else "F"
    subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{user}:{rights}"],
        check=True, capture_output=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )


def _save_private_key(path, key):
    phrase = _passphrase()
    encryption = (
        serialization.BestAvailableEncryption(phrase) if phrase else serialization.NoEncryption()
    )
    path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption))


def _load_private_key(path):
    return serialization.load_pem_private_key(path.read_bytes(), _passphrase())


def generate_keys(key_dir, server_names=()):
    """Create every key the server needs. Refuses to overwrite existing keys."""
    key_dir = Path(key_dir)
    if key_dir.exists() and any(key_dir.iterdir()):
        raise FileExistsError(f"{key_dir} already contains keys")
    key_dir.mkdir(parents=True, exist_ok=True)
    restrict_to_owner(key_dir)  # before any secret is written into it

    signing = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    _save_private_key(key_dir / SIGNING_PRIVATE, signing)
    (key_dir / SIGNING_PUBLIC).write_bytes(signing.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))

    wrapping = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    _save_private_key(key_dir / WRAPPING_PRIVATE, wrapping)
    data_key = AESGCM.generate_key(bit_length=256)
    (key_dir / WRAPPED_DATA_KEY).write_bytes(wrapping.public_key().encrypt(data_key, _OAEP))

    _generate_tls_certificate(key_dir, server_names)


def _generate_tls_certificate(key_dir, server_names):
    key = rsa.generate_private_key(public_exponent=65537, key_size=RSA_BITS)
    _save_private_key(key_dir / TLS_KEY, key)
    alt_names = []
    for name in dict.fromkeys(["localhost", "127.0.0.1", *server_names]):
        try:
            alt_names.append(x509.IPAddress(ipaddress.ip_address(name)))
        except ValueError:
            alt_names.append(x509.DNSName(name))
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SRS Lab Server")])
    now = dt.datetime.now(dt.timezone.utc)
    public = key.public_key()
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject).issuer_name(subject).public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(x509.SubjectAlternativeName(alt_names), critical=False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=False,
            content_commitment=False, key_encipherment=False, data_encipherment=False,
            key_agreement=False, encipher_only=False, decipher_only=False), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
        .sign(key, hashes.SHA256())
    )
    (key_dir / TLS_CERT).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


# --------------------------------------------------------------------- TLS

def server_tls_context(key_dir):
    key_dir = Path(key_dir)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    # An empty default makes a missing passphrase an error, not a hidden prompt.
    context.load_cert_chain(
        key_dir / TLS_CERT, key_dir / TLS_KEY, password=lambda: _passphrase() or b"")
    return context


def client_tls_context(cert_file):
    """Trust only the lab certificate; the host name is still checked."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.load_verify_locations(cert_file)
    return context


# ---------------------------------------------------------- result sheets

def _sheet_bytes(payload):
    return SHEET_CONTEXT + json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    ).encode()


def load_public_key(path):
    return serialization.load_pem_public_key(Path(path).read_bytes())


def verify_sheet(sheet, public_key):
    """True only if `sheet` is exactly what the admin signed."""
    try:
        if sheet["algorithm"] != SHEET_ALGORITHM:
            return False
        signature = base64.b64decode(sheet["signature"], validate=True)
        public_key.verify(signature, _sheet_bytes(sheet["payload"]), _PSS, hashes.SHA256())
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError):
        return False


# ---------------------------------------------------------------- key ring

class KeyRing:
    """Holds the unlocked keys while the server is running."""

    def __init__(self, key_dir):
        key_dir = Path(key_dir)
        self._signing = _load_private_key(key_dir / SIGNING_PRIVATE)
        wrapping = _load_private_key(key_dir / WRAPPING_PRIVATE)
        data_key = wrapping.decrypt((key_dir / WRAPPED_DATA_KEY).read_bytes(), _OAEP)
        self._aes = AESGCM(data_key)
        # Separate keys per purpose, all derived from the one wrapped key.
        self._row_key = hmac.digest(data_key, b"srs/row-hash", "sha256")
        self._otp_key = hmac.digest(data_key, b"srs/otp-hash", "sha256")

    # AES-256-GCM. `context` ties a ciphertext to its own row, so it cannot
    # be copied onto another student's record.
    def encrypt(self, value, context):
        nonce = secrets.token_bytes(12)
        plain = json.dumps(value, allow_nan=False).encode()
        return nonce + self._aes.encrypt(nonce, plain, context.encode())

    def decrypt(self, blob, context):
        try:
            return json.loads(self._aes.decrypt(blob[:12], blob[12:], context.encode()))
        except (InvalidTag, ValueError, TypeError) as exc:
            raise TamperedError("Encrypted value failed its integrity check") from exc

    # Keyed SHA-256. A plain SHA-256 could simply be recalculated by whoever
    # edited the database; without the key that is not possible.
    def row_hash(self, *fields):
        encoded = json.dumps(
            [f.hex() if isinstance(f, bytes) else f for f in fields]).encode()
        return hmac.new(self._row_key, encoded, hashlib.sha256).hexdigest()

    def row_hash_matches(self, stored, *fields):
        return hmac.compare_digest(str(stored).encode(), self.row_hash(*fields).encode())

    @staticmethod
    def new_otp():
        return f"{secrets.randbelow(1_000_000):06d}"

    def hash_otp(self, user_id, code):
        return hmac.new(self._otp_key, f"{user_id}:{code}".encode(), hashlib.sha256).hexdigest()

    def otp_matches(self, stored, user_id, code):
        return hmac.compare_digest(stored, self.hash_otp(user_id, code))

    def sign_sheet(self, payload):
        signature = self._signing.sign(_sheet_bytes(payload), _PSS, hashes.SHA256())
        return {
            "payload": payload,
            "algorithm": SHEET_ALGORITHM,
            "signature": base64.b64encode(signature).decode(),
        }

    @property
    def public_key(self):
        return self._signing.public_key()
