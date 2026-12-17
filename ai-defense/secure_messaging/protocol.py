"""Versioned AES-GCM envelope for WAF-to-analyst messages.

The envelope encrypts JSON and authenticates the protocol context. A random 96-bit
nonce is generated for every message; callers must keep the key secret and rotate
it when either endpoint is compromised.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_AAD = b"ai-ngfw-ai-defense:v1"
_MAX_ENVELOPE_BYTES = 256 * 1024
_MAX_CLOCK_SKEW_SECONDS = 120


class SecureMessageError(ValueError):
    """Raised when a message key, envelope, or encrypted payload is invalid."""


def _decode_key(key_b64: str) -> bytes:
    try:
        key = base64.b64decode(key_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecureMessageError("AI defense key must be base64-encoded") from exc
    if len(key) != 32:
        raise SecureMessageError("AI defense AES-256 key must decode to exactly 32 bytes")
    return key


def seal_message(payload: dict[str, Any], key_b64: str) -> dict[str, Any]:
    """Encrypt and authenticate a JSON object using AES-256-GCM."""
    if not isinstance(payload, dict):
        raise SecureMessageError("Secure message payload must be an object")
    message = dict(payload)
    message.setdefault("message_id", os.urandom(16).hex())
    message.setdefault("created_at", datetime.now(timezone.utc).isoformat())
    serialized = json.dumps(message, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    if len(serialized) > _MAX_ENVELOPE_BYTES:
        raise SecureMessageError("Secure message exceeds the configured size limit")

    nonce = os.urandom(12)
    ciphertext = AESGCM(_decode_key(key_b64)).encrypt(nonce, serialized, _AAD)
    return {
        "version": 1,
        "algorithm": "AES-256-GCM",
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ciphertext": base64.b64encode(ciphertext).decode("ascii"),
    }


def open_message(envelope: dict[str, Any], key_b64: str) -> dict[str, Any]:
    """Authenticate, decrypt, and freshness-check a version 1 message."""
    if not isinstance(envelope, dict) or envelope.get("version") != 1 or envelope.get("algorithm") != "AES-256-GCM":
        raise SecureMessageError("Unsupported secure message envelope")
    try:
        nonce = base64.b64decode(str(envelope.get("nonce", "")), validate=True)
        ciphertext = base64.b64decode(str(envelope.get("ciphertext", "")), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SecureMessageError("Malformed secure message encoding") from exc
    if len(nonce) != 12 or not ciphertext or len(ciphertext) > _MAX_ENVELOPE_BYTES + 16:
        raise SecureMessageError("Invalid secure message size")
    try:
        plaintext = AESGCM(_decode_key(key_b64)).decrypt(nonce, ciphertext, _AAD)
        payload = json.loads(plaintext)
    except (InvalidTag, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SecureMessageError("Secure message authentication failed") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("message_id"), str):
        raise SecureMessageError("Secure message payload is malformed")
    try:
        created_at = datetime.fromisoformat(str(payload.get("created_at", "")).replace("Z", "+00:00"))
        if created_at.tzinfo is None:
            raise ValueError("timestamp must include timezone")
    except ValueError as exc:
        raise SecureMessageError("Secure message timestamp is invalid") from exc
    now = datetime.now(timezone.utc)
    if abs((now - created_at.astimezone(timezone.utc)).total_seconds()) > _MAX_CLOCK_SKEW_SECONDS:
        raise SecureMessageError("Secure message is outside the allowed time window")
    return payload
