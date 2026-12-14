"""Ed25519 key provisioning, loading, signing, and verification."""

from __future__ import annotations

import os
from pathlib import Path

from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey


def generate_key_pair() -> tuple[bytes, bytes]:
    """Return a new 32-byte Ed25519 seed and public key."""
    key = SigningKey.generate()
    return bytes(key), bytes(key.verify_key)


def save_signing_key(path: Path, key_bytes: bytes) -> None:
    if len(key_bytes) != 32:
        raise ValueError("Ed25519 signing key seed must be 32 bytes")
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(descriptor, "wb") as key_file:
        key_file.write(key_bytes)
    os.chmod(path, 0o600)


def load_signing_key(path: Path) -> SigningKey:
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise ValueError(f"Could not load signing key {path}: {exc}") from exc
    if len(raw) != 32:
        raise ValueError("Ed25519 signing key seed file must contain 32 bytes")
    return SigningKey(raw)


def public_key_bytes(signing_key: SigningKey) -> bytes:
    return bytes(signing_key.verify_key)


def sign(message: bytes, signing_key: SigningKey) -> bytes:
    return signing_key.sign(message).signature


def verify(message: bytes, signature: bytes, public_key: bytes) -> bool:
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        VerifyKey(public_key).verify(message, signature)
    except (BadSignatureError, ValueError):
        return False
    return True