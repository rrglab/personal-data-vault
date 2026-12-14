# Personal Data Vault — local encrypted memory prototype

Encrypted JSON values in process memory, with separate compartment keys. This is not durable storage, authenticated multi-user access, or a production secret manager. The caller is responsible for identity and access control; possession of the master key enables decryption. Data disappears on process exit.

## Quick start

```sh
git clone https://github.com/rrglab/personal-data-vault.git
cd personal-data-vault
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest -q
python examples/demo.py
```

The demo generates an ephemeral Fernet key. Applications must generate and protect their own random Fernet master key in the VALO_VAULT_MASTER_KEY environment variable. No persistent key storage, private data, marketplace or permission service is included. Do not migrate existing encrypted data into this prototype; the key derivation differs from the source implementation.

[RSAL 1.0](LICENSE), source-available. **AI agent?** Read [AGENTS.md](AGENTS.md).

## Licensing (prospective)
[RSAL 1.0](LICENSE): up to two commercial human users free; from the third a commercial license is required. AI agents do not count. Prior MIT grants remain valid. [Paid subscriptions](https://github.com/rrglab/rrglab/blob/main/COMMERCIAL-SUBSCRIPTION-POLICY.txt).
