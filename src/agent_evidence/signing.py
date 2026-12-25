"""Signature keys: HMAC-SHA256 (stdlib) and Ed25519 (optional ``[sign]`` extra).

HMAC is symmetric: whoever can verify can also forge, so every verifier must hold the secret.
Ed25519 separates the two: CI signs with a private key, and anyone holding the public key can
verify without being able to sign. Ed25519 uses the ``cryptography`` package
(``pip install "agent-evidence-core[sign]"``); nothing here implements the curve itself.

The algorithm is always chosen by the *verifier's key type*, never by the ``algorithm`` field of
the artifact, so an artifact cannot switch a verifier holding a public key over to HMAC (and use
the public key as an HMAC secret).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeAlias

from .errors import AgentEvidenceError

if TYPE_CHECKING:  # pragma: no cover
    from cryptography.hazmat.primitives.asymmetric import ed25519 as _ed

HMAC_ALGORITHM = "hmac-sha256"
ED25519_ALGORITHM = "ed25519"
_HMAC_HEX = re.compile(r"[0-9a-f]{64}")
_ED25519_HEX = re.compile(r"[0-9a-f]{128}")
_INSTALL_HINT = 'Ed25519 needs the optional dependency: pip install "agent-evidence-core[sign]"'


class SigningUnavailableError(AgentEvidenceError, RuntimeError):
    """Ed25519 was requested but ``cryptography`` is not installed (an environment problem)."""


def _ed25519() -> Any:
    try:
        from cryptography.hazmat.primitives.asymmetric import ed25519
    except ImportError as exc:  # pragma: no cover - exercised via monkeypatch in tests
        raise SigningUnavailableError(_INSTALL_HINT) from exc
    return ed25519


def _serialization() -> Any:
    try:
        from cryptography.hazmat.primitives import serialization
    except ImportError as exc:  # pragma: no cover
        raise SigningUnavailableError(_INSTALL_HINT) from exc
    return serialization


def ed25519_available() -> bool:
    try:
        _ed25519()
    except SigningUnavailableError:
        return False
    return True


class Ed25519PublicKey:
    """An Ed25519 verification key. Holding it lets you verify, never sign."""

    def __init__(self, key: _ed.Ed25519PublicKey) -> None:
        self._key = key

    @classmethod
    def from_pem(cls, data: bytes | str) -> Ed25519PublicKey:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        key = _serialization().load_pem_public_key(raw)
        if not isinstance(key, _ed25519().Ed25519PublicKey):
            raise ValueError("public key is not an Ed25519 key")
        return cls(key)

    def raw_bytes(self) -> bytes:
        ser = _serialization()
        return bytes(self._key.public_bytes(ser.Encoding.Raw, ser.PublicFormat.Raw))

    def to_pem(self) -> bytes:
        ser = _serialization()
        return bytes(self._key.public_bytes(ser.Encoding.PEM, ser.PublicFormat.SubjectPublicKeyInfo))

    def fingerprint(self) -> str:
        """Stable identifier for ``--key-id``: ``ed25519:`` + first 32 hex of SHA-256(raw key)."""
        return "ed25519:" + hashlib.sha256(self.raw_bytes()).hexdigest()[:32]

    def verify(self, message: bytes, signature: bytes) -> bool:
        from cryptography.exceptions import InvalidSignature

        try:
            self._key.verify(signature, message)
        except InvalidSignature:
            return False
        return True

    def __repr__(self) -> str:
        return f"Ed25519PublicKey({self.fingerprint()})"


class Ed25519PrivateKey:
    """An Ed25519 signing key. Keep it out of the agent's reach (e.g. a CI secret file)."""

    def __init__(self, key: _ed.Ed25519PrivateKey) -> None:
        self._key = key

    @classmethod
    def generate(cls) -> Ed25519PrivateKey:
        return cls(_ed25519().Ed25519PrivateKey.generate())

    @classmethod
    def from_pem(cls, data: bytes | str, password: bytes | None = None) -> Ed25519PrivateKey:
        raw = data.encode("utf-8") if isinstance(data, str) else data
        key = _serialization().load_pem_private_key(raw, password=password)
        if not isinstance(key, _ed25519().Ed25519PrivateKey):
            raise ValueError("private key is not an Ed25519 key")
        return cls(key)

    def public_key(self) -> Ed25519PublicKey:
        return Ed25519PublicKey(self._key.public_key())

    def sign(self, message: bytes) -> bytes:
        return bytes(self._key.sign(message))

    def to_pem(self) -> bytes:
        ser = _serialization()
        return bytes(self._key.private_bytes(ser.Encoding.PEM, ser.PrivateFormat.PKCS8, ser.NoEncryption()))

    def __repr__(self) -> str:  # never print key material
        return f"Ed25519PrivateKey({self.public_key().fingerprint()})"


# What callers may pass: an HMAC secret (str/bytes) or an Ed25519 key object. Signing needs a
# private key; verifying accepts the public key (or a private key, using its public half).
SigningKey: TypeAlias = str | bytes | Ed25519PrivateKey
VerifyKey: TypeAlias = str | bytes | Ed25519PublicKey | Ed25519PrivateKey


def hmac_key_bytes(key: str | bytes) -> bytes:
    key_bytes = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not key_bytes:
        raise ValueError("signing_key must not be empty")
    if key_bytes.lstrip().startswith(b"-----BEGIN"):
        # Using a PEM key as an HMAC secret is the classic algorithm-confusion mistake: a public
        # key is public, so anyone could forge with it.
        raise ValueError("signing_key looks like a PEM key: pass Ed25519 keys as key objects or key files")
    return key_bytes


def validate_signing_key(key: object) -> None:
    """Raise ValueError/TypeError if ``key`` cannot sign."""
    if isinstance(key, Ed25519PrivateKey):
        return
    if isinstance(key, Ed25519PublicKey):
        raise ValueError("an Ed25519 public key can verify but not sign")
    if isinstance(key, (str, bytes, bytearray)):
        hmac_key_bytes(bytes(key) if isinstance(key, bytearray) else key)
        return
    raise TypeError("signing_key must be str, bytes or an Ed25519PrivateKey")


def algorithm_for(key: object) -> str:
    return ED25519_ALGORITHM if isinstance(key, (Ed25519PrivateKey, Ed25519PublicKey)) else HMAC_ALGORITHM


def sign_bytes(message: bytes, key: SigningKey) -> str:
    """Hex signature over ``message``: HMAC-SHA256 for str/bytes keys, Ed25519 for key objects."""
    validate_signing_key(key)
    if isinstance(key, Ed25519PrivateKey):
        return key.sign(message).hex()
    return hmac.new(hmac_key_bytes(key), message, hashlib.sha256).hexdigest()


def verify_bytes(message: bytes, algorithm: object, value: object, key: VerifyKey) -> bool:
    """True only if ``value`` is a valid signature by ``key``; the key type fixes the algorithm."""
    expected_algorithm = algorithm_for(key)
    if algorithm != expected_algorithm or not isinstance(value, str):
        return False
    if isinstance(key, (Ed25519PrivateKey, Ed25519PublicKey)):
        if not _ED25519_HEX.fullmatch(value):
            return False
        public = key.public_key() if isinstance(key, Ed25519PrivateKey) else key
        return public.verify(message, bytes.fromhex(value))
    if not _HMAC_HEX.fullmatch(value):
        return False
    try:
        expected = hmac.new(hmac_key_bytes(key), message, hashlib.sha256).hexdigest()
    except (TypeError, ValueError):
        return False
    return hmac.compare_digest(value, expected)


def load_private_key(path: str | Path) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_pem(Path(path).read_bytes())


def load_public_key(path: str | Path) -> Ed25519PublicKey:
    return Ed25519PublicKey.from_pem(Path(path).read_bytes())


def write_keypair(private_path: str | Path, public_path: str | Path) -> Ed25519PublicKey:
    """Generate a key pair; the private key file is created owner-only and never overwritten."""
    private = Ed25519PrivateKey.generate()
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(str(private_path), flags, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(private.to_pem())
    public = private.public_key()
    Path(public_path).write_bytes(public.to_pem())
    return public


__all__ = [
    "ED25519_ALGORITHM",
    "HMAC_ALGORITHM",
    "Ed25519PrivateKey",
    "Ed25519PublicKey",
    "SigningKey",
    "SigningUnavailableError",
    "VerifyKey",
    "algorithm_for",
    "ed25519_available",
    "load_private_key",
    "load_public_key",
    "sign_bytes",
    "validate_signing_key",
    "verify_bytes",
    "write_keypair",
]
