"""Hybrid post-quantum cryptography. An attacker must break BOTH the classical and the post-quantum half.

Signatures   Ed25519 + ML-DSA-65 (FIPS 204): valid only if both signatures verify.
Key exchange X25519 + ML-KEM-768 (FIPS 203): HKDF-SHA-256 over ML-KEM secret || X25519 secret, the order RFC 10024 uses.
Encryption   AES-256-GCM.
The primitives come from the `cryptography` package (OpenSSL). Only the way they are combined is written here.
"""
from __future__ import annotations

import base64
import hashlib
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey
from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey, MLKEM768PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

SIG_ALG, KEM_ALG = "Ed25519+ML-DSA-65", "X25519+ML-KEM-768"
b64 = lambda b: base64.b64encode(b).decode()


def unb64(s) -> bytes:
    return base64.b64decode(s, validate=True)


def key_id(public: dict) -> str:
    """Short fingerprint of a public key; both halves are covered."""
    return hashlib.sha256("|".join(f"{k}={public[k]}" for k in sorted(public)).encode()).hexdigest()[:16]


class SigningKey:
    def __init__(self, seed: bytes | None = None):
        seed = seed or os.urandom(64)
        self.seed = seed
        self._ed, self._ml = Ed25519PrivateKey.from_private_bytes(seed[:32]), MLDSA65PrivateKey.from_seed_bytes(seed[32:])
        self.public = {"ed25519": b64(self._ed.public_key().public_bytes_raw()), "mldsa65": b64(self._ml.public_key().public_bytes_raw())}
        self.kid = key_id(self.public)

    def sign(self, context: str, data: bytes) -> dict:
        m = _bind(context, data)
        return {"alg": SIG_ALG, "kid": self.kid, "ed25519": b64(self._ed.sign(m)), "mldsa65": b64(self._ml.sign(m))}


def _bind(context: str, data: bytes) -> bytes:
    return b"vajra/v1/" + context.encode() + b"\0" + data          # a signature made for one purpose is useless for another


def verify(public: dict, context: str, data: bytes, sig) -> bool:
    """True only if the algorithm name, the key ID and BOTH signatures are right."""
    try:
        if sig["alg"] != SIG_ALG or sig["kid"] != key_id(public):
            return False
        m = _bind(context, data)
        Ed25519PublicKey.from_public_bytes(unb64(public["ed25519"])).verify(unb64(sig["ed25519"]), m)
        MLDSA65PublicKey.from_public_bytes(unb64(public["mldsa65"])).verify(unb64(sig["mldsa65"]), m)
        return True
    except (InvalidSignature, KeyError, TypeError, ValueError, AttributeError):
        return False


class KemKey:
    def __init__(self, seed: bytes | None = None):
        seed = seed or os.urandom(96)
        self.seed = seed
        self._x, self._ml = X25519PrivateKey.from_private_bytes(seed[:32]), MLKEM768PrivateKey.from_seed_bytes(seed[32:])
        self.public = {"x25519": b64(self._x.public_key().public_bytes_raw()), "mlkem768": b64(self._ml.public_key().public_bytes_raw())}

    def open(self, ct: dict, info: bytes) -> bytes:
        ss = self._ml.decapsulate(unb64(ct["mlkem768"])) + self._x.exchange(X25519PublicKey.from_public_bytes(unb64(ct["x25519"])))
        return _derive(ss, ct, self.public, info)


def encapsulate(public: dict, info: bytes) -> tuple[dict, bytes]:
    """-> (ciphertext for the key's owner, 32-byte shared key)"""
    eph = X25519PrivateKey.generate()
    ml_ss, ml_ct = MLKEM768PublicKey.from_public_bytes(unb64(public["mlkem768"])).encapsulate()
    ct = {"x25519": b64(eph.public_key().public_bytes_raw()), "mlkem768": b64(ml_ct)}
    ss = ml_ss + eph.exchange(X25519PublicKey.from_public_bytes(unb64(public["x25519"])))
    return ct, _derive(ss, ct, public, info)


def _derive(ss: bytes, ct: dict, public: dict, info: bytes) -> bytes:
    h = hashlib.sha256("|".join((ct["x25519"], ct["mlkem768"], public["x25519"], public["mlkem768"])).encode()).digest()
    return hkdf(ss, h, b"vajra/v1/kem/" + info)


def hkdf(secret: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info).derive(secret)


def encrypt(key: bytes, data: bytes, aad: bytes, nonce: bytes | None = None) -> bytes:
    nonce = nonce or os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, aad)


def decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:12], blob[12:], aad)
    except InvalidTag as e:
        raise ValueError("authentication failed") from e


# ------------------------------------------------------------------ Merkle tree (RFC 6962 hashing)
def _leaf(h: str) -> bytes:
    return hashlib.sha256(b"\0" + bytes.fromhex(h)).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\1" + a + b).digest()


def merkle(leaves: list[str]) -> tuple[str, list[list[str]]]:
    """-> (root, one inclusion proof per leaf). An odd node moves up unchanged."""
    level, idx, proofs = [_leaf(x) for x in leaves], list(range(len(leaves))), [[] for _ in leaves]
    if not level:
        return hashlib.sha256(b"").hexdigest(), []
    while len(level) > 1:
        for i, at in enumerate(idx):
            if (at ^ 1) < len(level):
                proofs[i].append(("L" if at & 1 else "R") + level[at ^ 1].hex())
            idx[i] = at >> 1
        level = [_node(level[i], level[i + 1]) if i + 1 < len(level) else level[i] for i in range(0, len(level), 2)]
    return level[0].hex(), proofs


def merkle_ok(leaf: str, proof: list[str], root: str) -> bool:
    try:
        h = _leaf(leaf)
        for step in proof:
            sib = bytes.fromhex(step[1:])
            h = _node(sib, h) if step[0] == "L" else _node(h, sib)
        return h.hex() == root
    except (ValueError, IndexError, TypeError):
        return False
