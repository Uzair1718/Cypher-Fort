# CipherFort Labs — VBDC v0.7 | confidential production-oriented candidate
30 December 2026. Private research for Muhammad Uzair Shafiq. Not production-certified, independently penetration-tested, patent-granted or safe to expose publicly. No claim of absolute protection against hacking, AI or reverse engineering.

## Quick verification (synthetic data only)
Linux/Python 3.12; core uses standard library only.
```sh
python3 -m unittest -v
python3 demo_hardened.py
python3 model_check.py
sha256sum -c SHA256SUMS
python3 verify_release.py
```
The final command intentionally fails if any test is skipped, or source integrity fails. The v0.7 restricted development run discovered 116 tests, 109 passed, 7 listener tests skipped. The previous v0.6 private GitHub-hosted Linux run passed all 102 tests, including distinct-UID acceptance. The five new real socket-pair tests passed, exercising authenticated Linux peer credentials, RPC, migration and ledger rollback. Listener/bind tests remain unexecuted here. Nine actual localhost HTTPS tests and fourteen counter-anchor/TPM-adapter unit tests passed; physical TPM and separate-UID host tests remain unverified. No independent test yet.

## Version 0.7 — anchored session revocation
- Runtime requires a second anchor endpoint and fresh explicit provisioning. Session issuance and revocation commit to an authenticated ordered row set plus monotonic sequence; reads settle and verify that state before granting access. No legacy fallback or automatic migration of existing credentials.
- Fourteen added internal tests cover rollback after revocation, old signed rows, metadata and row tampering, concurrent issuance, interrupted transactions, actual local peer RPC and combined disk rollback with a simulated independent epoch.
- A successful revocation cannot be undone by restoring the application session DB alone while its trusted anchor remains current. Joint rollback protection requires a genuinely independent counter; a failed or interrupted revocation is not acknowledged. Clock rollback, in-flight operations, denial of service, trusted issuer/host compromise, whole-ledger scan cost and TPM endurance remain open risks.
- v0.6 Linux workflow run: 52711447550 (all 102 tests; distinct UID acceptance). v0.7 full listener/host validation pending at source snapshot.

## Version 0.6 — counter-bound freshness and real TLS evidence
- CounterAnchor binds every authenticated state mutation to an independently maintained monotonic epoch; restoration of both old disk artifacts is rejected when the simulated independent counter remains current. Crash ambiguity intentionally halts instead of silently resetting freshness.
- Optional TPM 2.0 NV counter adapter for preprovisioned physical hardware; no destructive provisioning/reset operations. Command behavior tested by unit mocks; no real TPM available. See deploy/TPM_PROVISIONING.md. The service refuses startup without explicit hardware parameters or the staging-only simulator flag.
- Nine actual loopback HTTPS tests verified certificate trust, hostname checks, plaintext rejection, negotiated modern TLS, authenticated gateway, migration, revocation and hold. Test WSGI server and freshly generated short-lived local certificate are not production components.
- Internal assessment and certification readiness records; patent filing route rechecked. No independent assessment, registration or certificate.

## Retained version 0.5 controls
- Immutable manifest/catalogue structures, strict JSON including duplicate-key rejection, tighter ledger validation and SQLite trusted-schema restrictions.
- Scoped short-lived opaque HMAC-indexed capabilities with persistent revocation, explicit initialization, capacity limit, tamper evidence, expiry and subject revocation. No plaintext token stored in session database. Legacy revocation storage is not rollback-resistant; v0.7 runtime requires separately anchored session state. Concurrent in-flight responses and clock rollback remain residual concerns. The gateway rechecks revocation immediately before release.
- Hardened web/API WSGI gateway: TLS scheme required from trusted ingress, strict body schema and size, fixed response sizes, no remote management, cache and security headers, per-process admission cap. Not a constant-time implementation. No production TLS server tested.
- Bounded local anchor RPC sessions, absolute socket deadlines, lock deadline, thread limit and actual peer UID verification. Separate account requirement enforced in runtime; test suite exercises socketpair under one UID with deliberate mismatch checks.
- Deterministic defensive supervisor consumes trusted telemetry; can latch a restrictive hold on integrity failures. Agents never receive protected values, credentials, network, or tools. The agent hold is persistent on successful filesystem write; there is also an in-process latch. Only authorized offline intervention can clear a hold, after incident review. The supervisor is not automatically scheduled or continuously deployed.
- Explicit configuration and local management CLI, sample service configuration, manual Linux validation workflow, no automatic deployment or spending.
- Source and test evidence, deployment gates, security/operational documents and patent dossier.

## Architecture
Protected asset model -> deterministic observations and shared finite ambiguity budget -> verified representation migration -> authenticated ledger and two-phase freshness anchor -> controlled observation API. Trusted configuration includes approved manifest versions and policy; the secret/calculation stays server-side. All permitted versions share one exposure ledger. Migration supports a pre-approved fixed version catalogue; enrolling arbitrary post-provisioning versions requires additional authenticated catalogue transition research. No client-side code secrecy is asserted.

The anchor service separates key custody when hosted under separately controlled identities. The legacy local authenticated-file backend cannot resist joint rollback. The counter-bound backend can reject joint disk rollback if the independent epoch and provisioning are trusted and nonrollbackable; real hardware validation remains a production blocker.

## Private environment
See DEPLOYMENT_GATES.md and deploy/OPERATIONS.md. The manual workflow `.github/workflows/staging-validation.yml` is prepared for the private GitHub repository. Manual dispatch only; no automated runs or fees authorized. Before running a GitHub-hosted job, the owner must confirm included minutes and a zero-spend billing cap. A local disposable Linux VM is another option. The workflow checks all tests without skips, then verifies actual service and application running under distinct Linux UIDs. This is internal acceptance, not independent assessment.

## Legacy and limits
`gateway.py`, `Kernel`, local anchor and v0.3 demos exist for regression tests only; production-oriented candidate uses `runtime.application_factory`, `ServiceAnchoredKernel` and `HardenedGateway`. No real protected commercial app, physically validated rollback-resistant store, signed release, end-to-end production TLS, multi-tenant isolation, external identity provider, independent audit, constant-time guarantee or full compliance established. Read the retained confidential patent dossier; current addendum is in ASSURANCE.md.
