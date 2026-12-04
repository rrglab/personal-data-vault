# Agent entry point — personal-data-vault

`src/` implements encrypted in-memory compartments; `examples/demo.py` generates an ephemeral key. Read [README.md](README.md) for project scope.

## Verify locally

Use Python 3 from a clean checkout. Run only the fixture commands below; report the exact revision, results and any skips.

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
python -m pytest -q
python examples/demo.py
```

## Boundaries

Use synthetic values and disposable keys. The demo is not a durable vault or an authorization system. Never put a real master key in a test, log, or commit; do not migrate existing encrypted data into the demo.
