# CipherFort Labs — VBDC v0.4 | confidential staging research
30 December 2026. Private research package for Muhammad Uzair Shafiq. No external publication. No independent certification, penetration test or patent granted. Do not deploy in production or expose this reference implementation to the internet.

## Reproduce
Linux/POSIX; Python 3.12 tested; standard library only. From the package directory:
    python -m unittest -v
    python demo_hardened.py
    python model_check.py
    sha256sum -c SHA256SUMS

No external targets, network services, hard-coded credentials or paid dependencies. Demo keys are generated in memory and ephemeral. v0.2 modules are retained for regression tests; AnchoredKernel is the locally tested v0.3 baseline; ServiceAnchoredKernel is an experimental v0.4 transport variant. This package is a complete snapshot of this development stage, not a complete commercial product.

## v0.4 — distinct trust-boundary prototype
- anchor_service.py: authenticated Linux Unix-domain peer credentials, bounded JSON framing and strict RPC allowlist. Separates anchor key custody from the application when deployed under distinct OS identities.
- test_v04.py: nine new protocol-level checks passed; seven live Unix socket integration tests skipped because the execution environment forbids socket creation/bind.
- DEPLOYMENT_GATES.md: required independent trust, provisioning, recovery and validation controls.
- 47 tests discovered, 40 passed, 7 skipped. No live socket or production-host test completed.
- Threat boundary: the authorized kernel process remains trusted for semantic correctness. A compromised authorized process can submit fraudulent transitions or cause denial of service. Same-host privileged compromise or joint rollback remains out of scope; an external rollback-resistant store is still required.

## Retained v0.3 baseline
- anchor.py: authenticated pending/committed state continuity with exclusive POSIX locks, atomic replacement, file/directory fsync and fail-closed divergence. The local anchor is a **simulator** of a separately trusted rollback-resistant store; rolling both files back together defeats the current mechanism.
- gateway.py: minimal WSGI observation adapter, explicit method/path, bounded input, no management routes, constant-size success/denial JSON and no-cache headers. WSGI called directly in tests; no production server or TLS.
- monitor.py / worker.py: bounded subprocess messaging for advisory-only agents, no credentials passed and empty environment; no OS privilege or network sandbox. Same-user code remains trusted.
- model_check.py: abstract bounded protocol exploration, not a proof of actual OS or code semantics.
- demo_hardened.py: reproducible controlled cross-version run.
- test_v03.py: rollback, interrupted transaction, invalid anchor, concurrency, API and subprocess tests.
- test_results.txt / model_results.txt / demo_results.txt: captured evidence.
- ASSURANCE.md: readiness matrix and independent test scope.
- PATENT_DOSSIER.md: confidential patent landscape, candidate disclosure and unauthenticated filing checklist.

## Protocol summary
A stable canonical hypothesis universe, a deterministic observation table per interface and approved version, and a global ambiguity floor represent the finite research model. All observations from all active versions share the same ledger. Migrations check explicit bijective semantic correspondence against trusted manifests. The anchor commits a pending old/new state fingerprint before the ledger commit; the new anchor state is finalized before the API returns a result. Recovery accepts only the exact previous or pending database record while an authenticated pending record exists, and rejects mismatch after the anchor is finalized. A result suppressed after a crash may still consume disclosure state conservatively. The entire proof depends on a trustworthy, persistent anchor, authenticated state, correct manifests, deterministic channel mediation and honest trusted execution. An invalid request returns a generic denial. Constant length is not constant time, and the OS, gateway and cache may expose additional signals.

## Known limits
No true hardware monotonic counter, remote anchor, distributed consensus or robust multi-host clock/token lifecycle; no secret-independent timing guarantee; no generic compiler analysis; no signed dynamic catalogue updates; no multi-tenant identity or public deployment, no TLS, no separate service account or OS network sandbox for agents. The trusted code, filesystem and keys are not protected from a privileged host compromise. Explicitly no claim that arbitrary software can be made impossible to reverse engineer. Deploying v0.2 directly bypasses the new anchor; v0.2 files are preserved for comparison only.
