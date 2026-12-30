# Readiness and independent assurance dossier (internal)
30 December 2026. Target assessment: OWASP ASVS 5.0-aligned web/API validation, custom confidentiality invariant review and NIST SP 800-115-style authorized assessment. ISO/IEC 27001:2022 is an organizational information-security management system standard, not a guarantee that a product is unhackable; any actual certification requires an external certification body. This document is not a certificate.

## v0.4 evidence addendum
40 of 47 tests passed, 7 skipped (Unix socket unavailable); 104 abstract states and 169 transitions explored. Nine additional RPC-level tests pass. The service boundary is implemented but not live-validated, and has no independent rollback-resistant storage. Distinct OS identities and actual adversarial restore tests are mandatory before relying on it. All assessment and certification entries remain preliminary.

## v0.3 baseline evidence matrix
| Control family | Internal evidence | Release status |
|---|---|---|
| Input validation | Malformed capability and JSON/path/method/length tests; explicit allowlisted routes | Partial; production transport requirements absent |
| Authentication/authorization | HMAC scoped short-lived capability, wrong-role and expiry tests | Partial; no federated identity, revocation, secure issuing infrastructure |
| Confidentiality and isolation | Finite partition check and synthetic exhaustive proof tests | Partial; side channels, real workload semantics and sandbox absent |
| State continuity | Authenticated ledger, anchor pending states, snapshot rollback rejection, restart recovery and 32 concurrent anchor requests | Partial; local simulation cannot prevent rollback of both stores |
| Deployment and migration | Tested cross-version mapping, staged overlap and retirement | Partial; preapproved manifest only |
| Error handling/cache | Fixed-size response, generic denial and no-store headers | Partial; timing, network metadata and availability not verified |
| Agent security | Separate subprocess, constrained telemetry schema, event allowlist | Partial; same-UID and no mandatory OS sandbox |
| Cryptography | Standard-library HMAC-SHA256 and random demo keys | Partial; key rotation, HSM, TLS and reviewed crypto configuration absent |
| Assessment/testing | 31 tests, 104 abstract states and 169 transitions explored | Internal; no independent assessment |
| Supply chain | Standard library only and SHA-256 checksums | Partial; no signed release, hardened host image or formal SBOM |

No security certification or ASVS conformance is asserted. ASVS is an extensive list of requirements, not a single universal production-grade certification. The evidence above maps broad families only, not every individual ASVS requirement.

## Independent test statement of work (not authorization to test)
Scope exclusively an explicitly authorized local/staging environment and source snapshot after confidentiality agreement and signed written rules of engagement. No real customer data, public infrastructure or third-party systems. A qualified independent tester should review threat-model boundaries, actual observation surfaces and information leakage, identity/capability issuance, access control, durable anchor and rollback/recovery, version overlap, concurrent interactions, deployment origins/caches, exception and timing channels, agent process separation, dependency/configuration security, service availability and logging. Request risk-rated findings, reproducible evidence, corrective recommendations, and retest report before any release. Confirm any claimed provider accreditation in the current official directory; do not treat a provider's quote as a certification.

## Blocking items
1. Separate trusted anchor service with nonrollbackable persistence and independent identity; formal crash and adversarial restore validation.
2. Complete observable contract and adversarial semantic verification for actual protected applications, not just synthetic bit projections.
3. Hardened gateway with TLS/identity/revocation/limits, process isolation and customer infrastructure configuration.
4. Separate least-privilege agent service account, mandatory filesystem and network restrictions, authenticated telemetry, bounded queue.
5. Signed release and key management, dependency inventory, logging, monitoring, secure restore, operational procedures.
6. External independent assessment + fix/retest, then release decision by accountable owner. If ISO certification pursued, establish actual ISMS scope, risks, statement of applicability, records, internal audit and management review; external auditor determines conformity.

## Sources
- https://asvs.owasp.org/
- https://csrc.nist.gov/pubs/sp/800/115/final
- https://www.iso.org/standard/27001
- https://www.iso.org/certification.html
- https://www.crest-approved.org/skills-certifications-careers/cyber-security-disciplines/

## Communication and spending
Two generic no-obligation inquiries were sent before the user instructed no further email: IPO Pakistan IAP focal point and Tier3 Pakistan. No source code, technical invention details, IDs, credentials, fees or commitments were included. No follow-up mail is authorized. No spending permitted.

## v0.5 production-oriented candidate update (30 December 2026)
The expanded test run discovered 79 cases: 72 passed and 7 listener tests skipped because of the executor's AF_UNIX creation restrictions. Five actual connected Unix socket-pair tests passed (including peer credential acceptance/rejection, strict RPC, cross-version migration and rollback rejection). Real listener setup, separate UIDs, full WSGI server/TLS and external trusted freshness are still outstanding. The manual private Linux workflow and disposable distinct-UID host acceptance program are not yet executed. Passing the code test gate is not production release approval.

Control additions: scoped expiring opaque tokens, revocation/expiry/capacity, strict duplicate-key decoding, immutable nested manifests, database checks, bounded admission and socket lifetimes, restrictive agent hold, explicit local provisioning, fail-on-skip release gate, reproducible private host test template. New limitations: session revocation database is not independently anti-rollback; per-process limit needs ingress controls; there is no deployed continuous monitor, independent protected anchor or publicly deployed stack. Do not claim full ASVS conformance.

Framework references validated for this update:
- OWASP ASVS 5.0.0 (stable): https://asvs.owasp.org/
- NIST SSDF 1.1: https://csrc.nist.gov/pubs/sp/800/218/final
- WIPO IAP beneficiary fee responsibilities: https://www.wipo.int/en/web/inventor-assistance-program/beneficiaries
- GitHub manual workflow dispatch: https://docs.github.com/en/actions/how-tos/manage-workflow-runs/manually-run-a-workflow

Patent status unchanged: ordinary auth/rate limits/IPC are engineering controls, not patent novelty. Preserve confidential disclosure, human inventor contribution records and prior-art review. No application submitted, no spend approved. No external assessment performed or new outreach.

## v0.6 evidence and release status (30 December 2026)
102 discovered; 95 passed; 7 skipped (Unix listener creation unavailable); no test failures. Fourteen counter and TPM-adapter unit cases passed, using simulated independent epoch and mocked tool adapter. Nine actual local TLS cases passed using temporary synthetic certificate and loopback-only WSGI server. Combined disk snapshot rollback detected while independent counter unchanged; crash gap halts and deleted anchor does not rebootstrap. No hardware TPM present, no distinct-UID listener test, no real-world workload or production TLS deployment. No independent penetration test, patent grant or ISO certificate.
The new code implements a physical TPM adapter requiring separately provisioned counter identity and authorization, but does not attest any device. Physical validation, crash/endurance/rate testing, independent identity and protected provisioning are mandatory. The previous test-only service now requires explicit simulator flag. Restoring session revocation database remains open and must be addressed in production deployment.
See INDEPENDENT_ASSESSMENT_PACKET.md, CERTIFICATION_READINESS.md, deploy/TPM_PROVISIONING.md and PATENT_DOSSIER.md. No external contacts or expenses authorized.

## v0.7 internal evidence (30 December 2026)
Prior v0.6 private GitHub Linux run 52711447550, commit 13269b473974066793e66d3441023ccd4e9ea55f, passed all 102 tests without skips and verified actual distinct non-root UIDs; abstract model 104 states and 169 transitions. Nonblocking checkout Node.js 20 deprecation warning remains.
v0.7 adds 14 session-ledger adversarial and recovery tests. Local total 116: 109 passed, 7 restricted listener cases skipped, no failures. Separate session anchor is mandatory in runtime; local simulator and simulated external epoch are not independent hardware. Revocation rollback through restoration of the application DB alone is rejected while the trusted anchor remains current. Combined rollback is rejected only under genuine independent epoch assumptions. Legacy credentials must be reissued, not silently migrated. Clock rollback, in-flight revocation race, compromised application/issuer, anchor availability/endurance and O(N) session check cost remain release risks. New Linux full-suite/host results are pending at this source snapshot. No external assessment, filing, certification, outreach or spending.
