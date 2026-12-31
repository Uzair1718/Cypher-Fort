# Cypher-Fort

**Open-source, stateful confidentiality and defensive security research for software interfaces.**

Cypher-Fort is a Python reference implementation that explores how web and API services can enforce consistent disclosure limits across approved software versions. It combines a deterministic policy kernel, authenticated state transitions, revocable sessions, and bounded defensive monitoring. It is intended for developers, researchers, and security engineers who want a reproducible starting point for studying information leakage, rollback and version migration.

> Research software, not a production security guarantee. No claim of immunity to reverse engineering, AI-assisted attacks, or hacking. Independent penetration testing and physical TPM validation are outstanding.

## What it includes

- Finite-domain confidentiality policy with approved observation channels and a shared exposure budget.
- Verified representation migration across a pre-approved version catalogue.
- Authenticated ledger and separate session freshness anchors.
- Scoped, short-lived opaque capabilities with revocation and rollback detection.
- Strict JSON, bounded request handling, and a deterministic defensive monitoring layer.
- Local TLS integration tests, Linux peer-credential IPC, and an optional TPM counter adapter (not hardware-validated).

## Quick start

Requires Linux, Python 3.12+, and OpenSSL CLI for TLS tests. No third-party Python dependencies for the reference implementation.

```sh
git clone https://github.com/Uzair1718/Cypher-Fort.git
cd Cypher-Fort
python3 -m examples.demo_hardened
python3 -m scripts.model_check
python3 -m unittest discover -s tests -t . -v
```

For a full release gate, run `python3 -m scripts.verify_release`. It intentionally fails if any tests are skipped. The host acceptance test requires a disposable Linux runner with root solely to drop subprocess privileges; do not run it on a production machine.

## Repository map

| Directory | Purpose |
|---|---|
| `cipherfort/` | Reference implementation and runtime |
| `tests/` | Security regression and integration suites |
| `examples/` | Synthetic runnable examples |
| `scripts/` | Model exploration and acceptance checks |
| `docs/` | Architecture, threat model and roadmap |
| `deploy/` | Staging-only configuration and operations |

## Security and contribution

See [architecture and limits](docs/ARCHITECTURE.md), [security policy](SECURITY.md), [contributing](CONTRIBUTING.md) and [roadmap](docs/ROADMAP.md). Report vulnerabilities privately. Contributions should use synthetic fixtures and include tests.

The previous v0.7 Linux acceptance run passed 116 tests, including distinct UID integration, and explored 104 abstract states and 169 transitions. Those results establish tested behavior under stated assumptions, not independent certification or proof against arbitrary attackers.

## License

MIT — see [LICENSE](LICENSE). Maintained by Muhammad Uzair Shafiq ([@Uzair1718](https://github.com/Uzair1718)).
