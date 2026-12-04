import pytest
from cryptography.fernet import Fernet
from vault import Vault, SensitiveCompartment, VaultError
from vault.store import COMPARTMENT_SCOPE_PREFIX, ALL_COMPARTMENTS, COMPARTMENT_BANK, COMPARTMENT_HEALTH, COMPARTMENT_TAX

@pytest.fixture(autouse=True)
def env_key(monkeypatch):
    monkeypatch.setenv("VALO_VAULT_MASTER_KEY",Fernet.generate_key().decode())

@pytest.fixture
def vault():
    return Vault()

class TestVaultEncryption:
    def test_put_and_get(self, vault):
        """Encrypt then decrypt a value."""
        vault.put("alice", "profile", {"name": "Alice", "email": "alice@example.com"})
        result = vault.get("alice", "profile")
        assert result == {"name": "Alice", "email": "alice@example.com"}

    def test_get_missing_key(self, vault):
        """Getting a non-existent key returns None."""
        assert vault.get("nonexistent", "key") is None

    def test_multiple_users(self, vault):
        """Data for different users is isolated."""
        vault.put("alice", "profile", {"name": "Alice"})
        vault.put("bob", "profile", {"name": "Bob"})
        assert vault.get("alice", "profile") == {"name": "Alice"}
        assert vault.get("bob", "profile") == {"name": "Bob"}

    def test_delete(self, vault):
        """Deleted keys are removed."""
        vault.put("alice", "profile", {"name": "Alice"})
        assert vault.delete("alice", "profile") is True
        assert vault.get("alice", "profile") is None

    def test_delete_missing(self, vault):
        """Deleting a non-existent key returns False."""
        assert vault.delete("nobody", "nothing") is False

    def test_list_keys(self, vault):
        """List all keys for a user."""
        vault.put("alice", "a", 1)
        vault.put("alice", "b", 2)
        vault.put("bob", "c", 3)
        keys = vault.list_keys("alice")
        assert sorted(keys) == ["a", "b"]

    def test_env_key_required(self, monkeypatch):
        """Vault raises error when VALO_VAULT_MASTER_KEY is unset."""
        monkeypatch.delenv("VALO_VAULT_MASTER_KEY", raising=False)
        v = Vault()
        with pytest.raises(VaultError, match="VALO_VAULT_MASTER_KEY"):
            v.put("x", "y", "z")

    def test_ciphertext_differs_from_plaintext(self, vault):
        """Encrypted blob is not the same as the plaintext value."""
        vault.put("alice", "secret", "sensitive data")
        blob_key = ("alice","secret")
        encrypted = vault._store[blob_key]
        assert encrypted != b"sensitive data"

    def test_serialization_types(self, vault):
        """Various Python types survive encrypt/decrypt."""
        vault.put("alice", "string", "hello")
        vault.put("alice", "int", 42)
        vault.put("alice", "float", 3.14)
        vault.put("alice", "list", [1, 2, 3])
        vault.put("alice", "dict", {"nested": {"key": "val"}})
        vault.put("alice", "none", None)
        assert vault.get("alice", "string") == "hello"
        assert vault.get("alice", "int") == 42
        assert vault.get("alice", "float") == 3.14
        assert vault.get("alice", "list") == [1, 2, 3]
        assert vault.get("alice", "dict") == {"nested": {"key": "val"}}
        assert vault.get("alice", "none") is None

class TestSensitiveCompartment:
    def test_create_compartment(self):
        """Create a valid compartment."""
        c = SensitiveCompartment(COMPARTMENT_BANK)
        assert c.compartment == COMPARTMENT_BANK
        assert c.grant_scope == f"{COMPARTMENT_SCOPE_PREFIX}{COMPARTMENT_BANK}"

    def test_invalid_compartment_raises(self):
        """Unknown compartment name raises VaultError."""
        with pytest.raises(VaultError, match="Unknown compartment"):
            SensitiveCompartment("invalid")

    def test_all_compartments_creatable(self):
        """All canonical compartments can be created."""
        for name in ALL_COMPARTMENTS:
            c = SensitiveCompartment(name)
            assert c.compartment == name

    def test_compartment_isolation(self):
        """Data stored in one compartment is not accessible from another.

        Each compartment uses a different derived encryption key,
        so the same user+key in different compartments produce
        different ciphertexts.
        """
        bank = SensitiveCompartment(COMPARTMENT_BANK)
        health = SensitiveCompartment(COMPARTMENT_HEALTH)
        bank.put("alice", "records", {"balance": 50000})
        health.put("alice", "records", {"blood_type": "A+"})
        assert bank.get("alice", "records") == {"balance": 50000}
        assert health.get("alice", "records") == {"blood_type": "A+"}

    def test_compartment_encryption_differs_from_vault(self):
        """Compartment ciphertext differs from default vault for same data."""
        vault = Vault()
        compartment = SensitiveCompartment(COMPARTMENT_BANK)
        vault.put("alice", "data", "secret")
        compartment.put("alice", "data", "secret")
        # The encrypted blobs should differ due to different derived keys
        assert vault._store[("alice","data")] != compartment._store[("alice","data")]

    def test_compartment_get_all(self):
        """get_all returns all stored values in a compartment."""
        c = SensitiveCompartment(COMPARTMENT_BANK)
        c.put("alice", "accounts", {"checking": 1000})
        c.put("alice", "savings", {"amount": 5000})
        all_data = c.get_all("alice")
        assert all_data["accounts"] == {"checking": 1000}
        assert all_data["savings"] == {"amount": 5000}

    def test_compartment_grant_scope_format(self):
        """Grant scope follows the 'compartment:<name>' convention."""
        c = SensitiveCompartment(COMPARTMENT_TAX)
        assert c.grant_scope == "compartment:tax"

def test_delimiter_collision(vault):
    vault.put("a:b","c",1)
    vault.put("a","b:c",2)
    assert vault.get("a:b","c")==1
    assert vault.get("a","b:c")==2
    assert vault.list_keys("a")==["b:c"]

def test_ciphertext_cannot_be_moved_to_other_identity(vault):
    vault.put("a","x",1)
    vault._store[("b","x")]=vault._store[("a","x")]
    with pytest.raises(VaultError,match="identity mismatch"):
        vault.get("b","x")

def test_invalid_master_key(vault,monkeypatch):
    monkeypatch.setenv("VALO_VAULT_MASTER_KEY","invalid")
    with pytest.raises(VaultError):
        vault.put("a","b",1)

def test_null_value_retained_in_compartment():
    c=SensitiveCompartment(COMPARTMENT_BANK)
    c.put("a","x",None)
    assert c.get_all("a")=={"x":None}
