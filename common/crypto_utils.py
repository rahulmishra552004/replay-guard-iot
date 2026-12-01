"""All cryptography used in the project, in one place.

HMAC-SHA256  -> tamper seal
AES-128-GCM  -> encryption (also detects tampering)
ECDSA P-256  -> digital signature of the answer to the one-time challenge
HKDF-SHA256  -> turns the shared key into separate encryption and seal keys
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

CURVE = ec.SECP256R1()


# ---------------------------------------------------------------- helpers
def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode()


def b64d(text: str) -> bytes:
    return base64.b64decode(text, validate=True)


def canonical(obj) -> bytes:
    """One fixed byte representation of a JSON object (sorted keys, no spaces),
    so that sender and receiver seal/sign exactly the same bytes."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def short_hash(data: bytes) -> str:
    """Fingerprint of a message, used to recognise the same message twice."""
    return hashlib.sha256(data).hexdigest()[:16]


# ---------------------------------------------------------------- shared keys
@dataclass(frozen=True)
class SharedKeys:
    k_enc: bytes   # 16-byte AES-128 key
    k_mac: bytes   # 32-byte HMAC-SHA256 key


def psk_keys(psk: bytes) -> SharedKeys:
    """HKDF-SHA256: turn the shared key (pre-shared between app and lock) into
    separate encryption and seal keys."""
    okm = HKDF(algorithm=hashes.SHA256(), length=48, salt=b"replay-guard/psk",
               info=b"lab/door1 fixed key").derive(psk)
    return SharedKeys(okm[:16], okm[16:])


def load_psk(path: Path) -> SharedKeys:
    return psk_keys(Path(path).read_bytes())


# ---------------------------------------------------------------- HMAC
def hmac_tag(key: bytes, data: bytes) -> str:
    return b64e(hmac.new(key, data, hashlib.sha256).digest())


def hmac_check(key: bytes, data: bytes, tag: str) -> bool:
    try:
        given = b64d(tag)
    except Exception:
        return False
    expected = hmac.new(key, data, hashlib.sha256).digest()
    return hmac.compare_digest(expected, given)   # constant-time comparison


# ---------------------------------------------------------------- AES-GCM
def aes_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> tuple[str, str]:
    iv = os.urandom(12)                           # fresh 96-bit IV for every message
    ct = AESGCM(key).encrypt(iv, plaintext, aad)  # ciphertext + 16-byte auth tag
    return b64e(iv), b64e(ct)


def aes_decrypt(key: bytes, iv_b64: str, ct_b64: str, aad: bytes) -> bytes:
    """Raises an exception if the key is wrong or a single bit was changed."""
    return AESGCM(key).decrypt(b64d(iv_b64), b64d(ct_b64), aad)


# ---------------------------------------------------------------- ECDSA
def generate_private_key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(CURVE)


def save_private_key(key: ec.EllipticCurvePrivateKey, path: Path) -> None:
    Path(path).write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption()))


def save_public_key(key: ec.EllipticCurvePublicKey, path: Path) -> None:
    Path(path).write_bytes(key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))


def load_private_key(path: Path) -> ec.EllipticCurvePrivateKey:
    return serialization.load_pem_private_key(Path(path).read_bytes(), password=None)


def load_public_key(path: Path) -> ec.EllipticCurvePublicKey:
    return serialization.load_pem_public_key(Path(path).read_bytes())


def ecdsa_sign(private_key: ec.EllipticCurvePrivateKey, data: bytes) -> str:
    return b64e(private_key.sign(data, ec.ECDSA(hashes.SHA256())))


def ecdsa_verify(public_key: ec.EllipticCurvePublicKey, signature: str, data: bytes) -> bool:
    try:
        public_key.verify(b64d(signature), data, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False

