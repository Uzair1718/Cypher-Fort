# Deployment and verification gates — v0.4
Confidential engineering note, 30 December 2026. Not release approval.

## Trust boundaries
The application process must be trusted to construct correct authorized transitions. The anchor's peer-UID check authenticates an OS account, not individual end users, nor is it a proof of the proposed semantic observation. A compromised app account can corrupt continuity or deny service through permitted operations. A host administrator can compromise both services. A same-host file-based anchor is not hardware-backed or inherently rollback resistant. Neither agents nor the gateway can make downloaded client code secret.

## Provisioning checklist (not yet performed)
- Provision a dedicated non-root anchor identity and group, application-specific UID, owner-controlled traversable socket parent and mode-0700 anchor state directory. Socket group permissions should permit only the authorized application identity; UID verification remains mandatory.
- Install root-owned reviewed executable code; provision a unique random anchor secret through a secure secret manager; do not put it in the repository. Bind identity to the approved asset, catalogue and policy; use separately controlled initialization.
- Isolate host privileges, files and network. Configure resource limits, peer concurrency bounds, boot/restart behavior, stale-socket recovery and audit logging. Never remove or reset persistent anchor state to fix an error.
- Replace the local anchor with a separately controlled rollback-resistant persistence backend; verify durability and monotonicity under power loss, backup restoration and simultaneous access.
- Use a real TLS gateway with scoped authentication, revocation, rate limits, request deadlines, telemetry and secure configuration. Keep proprietary operations on the server; no client-side secrecy guarantees.
- Independently verify user input and agent outputs as untrusted data. Agents remain advisory only, with no shell, secrets, credential access or unrestricted network.
- Preserve version-manifest reviews, recovery plans, ownership and signing records; validate actual observation semantics and side channels.
- Run the seven skipped integration tests on a controlled Linux staging host with Unix sockets permitted; add tests across actual distinct UIDs, denial limits, power loss, process death and restart.
- Require written independent security assessment, remediation/retest, accountable approval, and any separately scoped certification before production.

## Evidence and limitations
The nine new in-memory/file-backed RPC checks are not tests of actual socket credential transport. The v0.3 baseline regression and bounded model checks are not a proof of security of live software. Independent testing, patent registration and external certification remain outstanding; no fees or external messages authorized.

## v0.6 update
Actual TLS loopback and independent-counter simulation tests executed, but this is not production host acceptance. Gate remains fail-on-skip. All independent hardware and deployment criteria in deploy/TPM_PROVISIONING.md are mandatory. Physical TPM absent in local executor, seven listener tests still skipped, GitHub-hosted workflow has not run; no certification or filing. Independent assessor packet prepared but not shared. The staging host script explicitly selects simulator mode; replacement with an independently validated hardware mode requires accountable owner approval.

## v0.7 update
The previous v0.6 Linux run passed all 102 cases, including distinct UID acceptance. v0.7 adds a mandatory dedicated session anchor; physical independent persistence, distinct counter provisioning, trustworthy clock, throughput/endurance, real workload and in-flight revocation analysis remain mandatory. The old provisioning instructions are historical; use deploy/OPERATIONS.md v0.7 setup. Updated host acceptance exercises rollback after session revocation using two service endpoints and synthetic data. Do not publicly deploy or claim certification.
