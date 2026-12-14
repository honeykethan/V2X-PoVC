"""XChaCha20-Poly1305 authenticated encryption using libsodium via PyNaCl."""

from __future__ import annotations

import os
from pathlib import Path

from nacl.exceptions import CryptoError
from nacl.secret import Aead
from nacl.utils import random


def generate_key() -> bytes:
    return random(Aead.KEY_SIZE)


def save_encryption_key(path: Path, key: bytes) -> None:
    if len(key) != Aead.KEY_SIZE:
        raise ValueError(f"Encryption key must be {Aead.KEY_SIZE} bytes")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as key_file:
        key_file.write(key)
    os.chmod(path, 0o600)


def load_encryption_key(path: Path) -> bytes:
    try:
        key = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Could not load encryption key {path}: {exc}") from exc
    if len(key) != Aead.KEY_SIZE:
        raise ValueError(f"Encryption key file must contain {Aead.KEY_SIZE} bytes")
    return key


def encrypt(plaintext: bytes, key: bytes, aad: bytes = b"") -> tuple[bytes, bytes]:
    if len(key) != Aead.KEY_SIZE:
        raise ValueError(f"Encryption key must be {Aead.KEY_SIZE} bytes")
    encrypted = Aead(key).encrypt(plaintext, aad)
    return bytes(encrypted.nonce), bytes(encrypted.ciphertext)


def decrypt(nonce: bytes, ciphertext: bytes, key: bytes, aad: bytes = b"") -> bytes:
    if len(key) != Aead.KEY_SIZE:
        raise ValueError(f"Encryption key must be {Aead.KEY_SIZE} bytes")
    if len(nonce) != Aead.NONCE_SIZE:
        raise ValueError(f"XChaCha20 nonce must be {Aead.NONCE_SIZE} bytes")
    try:
        return Aead(key).decrypt(ciphertext, aad, nonce=nonce)
    except CryptoError as exc:
        raise ValueError("Ciphertext authentication failed") from exc