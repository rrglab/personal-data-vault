"""Local encrypted in-memory JSON store."""

from __future__ import annotations

import base64
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
import json
import os
from datetime import datetime, timezone
from typing import Any, Optional

from cryptography.fernet import Fernet


class VaultError(Exception):
    """Raised on vault operation failures (key missing, blob not found, etc.)."""


def _require_master_key() -> bytes:
    """Return decoded key from VALO_VAULT_MASTER_KEY env var.

    Returns:
        Decoded Fernet key bytes.

    Raises:
        VaultError: if the env var is unset or empty.
    """
    raw = os.environ.get("VALO_VAULT_MASTER_KEY")
    if not raw:
        raise VaultError(
            "VALO_VAULT_MASTER_KEY environment variable is not set. "
            "The vault master key must come from the environment, never hardcoded."
        )
    try:
        key = base64.b64decode(raw, altchars=b"-_", validate=True)
    except (ValueError, TypeError) as exc:
        raise VaultError("Master key must be a random Fernet key") from exc
    if len(key) != 32:
        raise VaultError("Master key must decode to 32 bytes")
    return key


def _derive_key(master_key: bytes, salt: str) -> bytes:
    """Derive a Fernet-compatible key from master_key + salt.

    Uses HKDF-SHA256 derivation so each compartment or scope
    has an independent sub-key.

    Args:
        master_key: The decoded random master key bytes.
        salt: Domain/scope salt (e.g. "compartment:bank", "user:alice").

    Returns:
        A 32-byte url-safe-base64-encoded Fernet key.
    """
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                   info=("personal-data-vault/v1:" + salt).encode("utf-8")).derive(master_key)
    return base64.urlsafe_b64encode(derived)


def _get_fernet(salt: str) -> Fernet:
    """Get a Fernet instance keyed to a specific salt/scope."""
    master = _require_master_key()
    return Fernet(_derive_key(master, salt))


# ---------------------------------------------------------------------------
# Vault — encrypted-at-rest blob store, keyed by user
# ---------------------------------------------------------------------------


class Vault:
    """An encrypted-at-rest blob store keyed by user.

    Each user has an encrypted dictionary of key-value blobs.
    The store is in-memory; persistence is a future layer.

    Encryption: Fernet (AES-128-CBC with HMAC-SHA256 signing).
    Key source: VALO_VAULT_MASTER_KEY env var (never hardcoded).
    """

    def __init__(self) -> None:
        # In-memory encrypted store: user_id -> encrypted blob (bytes)
        self._store: dict[tuple[str, str], bytes] = {}
        self._salt = "vault:default"

    def _fernet(self) -> Fernet:
        return _get_fernet(self._salt)

    def put(self, user_id: str, key: str, value: Any) -> None:
        """Encrypt and store a value for a user.

        Args:
            user_id: The owning user identifier.
            key: The data key (e.g. "profile", "documents").
            value: Any JSON-serialisable value to encrypt and store.
        """
        payload = json.dumps(
            {
                "user_id": user_id,
                "key": key,
                "value": value,
                "stored_at": datetime.now(timezone.utc).isoformat(),
            }
        ).encode("utf-8")
        blob_key = (user_id, key)
        self._store[blob_key] = self._fernet().encrypt(payload)

    def get(self, user_id: str, key: str) -> Optional[Any]:
        """Retrieve and decrypt a stored value for a user.

        Args:
            user_id: The owning user identifier.
            key: The data key.

        Returns:
            The decrypted value, or None if not found.
        """
        blob_key = (user_id, key)
        encrypted = self._store.get(blob_key)
        if encrypted is None:
            return None
        decrypted = self._fernet().decrypt(encrypted)
        payload = json.loads(decrypted.decode("utf-8"))
        if (payload["user_id"], payload["key"]) != blob_key:
            raise VaultError("Encrypted record identity mismatch")
        return payload["value"]

    def delete(self, user_id: str, key: str) -> bool:
        """Delete a stored blob.

        Args:
            user_id: The owning user identifier.
            key: The data key.

        Returns:
            True if deleted, False if not found.
        """
        blob_key = (user_id, key)
        if blob_key in self._store:
            del self._store[blob_key]
            return True
        return False

    def list_keys(self, user_id: str) -> list[str]:
        """List all stored key names for a user.

        Args:
            user_id: The owning user identifier.

        Returns:
            List of key names stored for this user.
        """
        return [key for owner, key in self._store if owner == user_id]

    def clear(self) -> None:
        """Clear all stored blobs (testing/destructive)."""
        self._store.clear()


# ---------------------------------------------------------------------------
# Sensitive Compartments (#154)
# ---------------------------------------------------------------------------

# Canonical compartment names
COMPARTMENT_BANK = "bank"
COMPARTMENT_HEALTH = "health"
COMPARTMENT_IDENTITY = "identity"
COMPARTMENT_TAX = "tax"
ALL_COMPARTMENTS = [
    COMPARTMENT_BANK,
    COMPARTMENT_HEALTH,
    COMPARTMENT_IDENTITY,
    COMPARTMENT_TAX,
]

# Grant scope prefix for compartment access
COMPARTMENT_SCOPE_PREFIX = "compartment:"


class SensitiveCompartment(Vault):
    """A sensitive compartment with its own encryption sub-key.

    Each compartment (bank, health, identity, tax) derives a unique
    encryption key from the master key + compartment name, ensuring
    cryptographic isolation. Grant scopes use the prefix
    "compartment:<name>" for granular access.
    """

    def __init__(self, compartment: str) -> None:
        if compartment not in ALL_COMPARTMENTS:
            raise VaultError(
                f"Unknown compartment '{compartment}'. "
                f"Valid compartments: {', '.join(ALL_COMPARTMENTS)}"
            )
        super().__init__()
        self._compartment = compartment
        self._salt = f"compartment:{compartment}"

    @property
    def compartment(self) -> str:
        return self._compartment

    @property
    def grant_scope(self) -> str:
        """The grant scope required to access this compartment."""
        return f"{COMPARTMENT_SCOPE_PREFIX}{self._compartment}"

    def get_all(self, user_id: str) -> dict[str, Any]:
        """Retrieve all stored values in this compartment for a user.

        Returns a dict of key -> decrypted value.
        """
        result: dict[str, Any] = {}
        for key in self.list_keys(user_id):
            v = self.get(user_id, key)
            result[key] = v
        return result
