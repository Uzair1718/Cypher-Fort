# Security policy

Cypher-Fort is experimental. Only the latest main branch is maintained on a best-effort basis. Do not use it to protect production secrets without independent validation.

Report potential vulnerabilities through GitHub's private vulnerability reporting (when enabled). If unavailable, contact the maintainer privately via an agreed channel. Do not disclose credentials, live customer data, or unpatched exploit details publicly.

Include the affected commit, impact, reproduction using synthetic fixtures, relevant environment and remediation suggestions. Do not test systems without written authorization. No bug bounty or guaranteed response time is offered.

Threat model: the issuer, trusted computation, hardware/anchor administration and configuration must remain trusted. A compromised host, side channels, downloaded executable code, external knowledge, clock rollback and unmodeled observations are outside the demonstrated guarantees.
