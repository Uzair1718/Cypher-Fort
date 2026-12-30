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
