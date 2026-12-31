# Architecture and threat model

The application server retains protected state. Approved interface observations are represented by finite deterministic tables. The reference kernel tracks the surviving hypotheses across approved versions and denies outputs that would violate the configured ambiguity floor. A pre-approved semantic mapping supports version transitions. An authenticated ledger and independently controlled freshness anchor record transitions before outputs are returned.

The web/API gateway validates scoped capabilities, request limits, JSON and trusted TLS metadata. The separate session authority verifies anchored state before granting access; local file-only anchoring does not protect joint rollback. The optional monotonic counter adapter requires physical, independently administered TPM provisioning. See deploy/TPM_PROVISIONING.md.

The defensive supervisor can advise and latch a restrictive hold, never execute arbitrary commands or override the policy. Agents are not an operating-system sandbox.

## Limits

- The finite deterministic observation contract is an assumption, not a proof for real products.
- Arbitrary new versions require authenticated catalogue evolution research.
- Side channels, compromised host or issuer, external knowledge, denial of service, clock rollback and in-flight operations need further validation.
- A client-controlled device can inspect the code and data it receives.
- Local TLS and simulated counters are not live infrastructure or hardware assurance.
- No production deployment, external certification or independent penetration test is claimed.
