# Confidential security policy
This is a private staging research project. Do not publish code, documents, vulnerability findings, invention details or test customer assets in public issues or social media. No authorized external email or expense.
- Treat source, test logs and research as confidential; least privilege repository access, multifactor authentication, review all repository collaborators and prohibit public forks.
- Report suspected vulnerability privately to the accountable project owner using an authorized confidential mechanism. Never test third-party targets without written permission. No bug bounty announced.
- Use semantic model validation, not obfuscation or detection of AI, as the core security property. A finite ambiguity floor is not a cryptographic guarantee against attackers with external knowledge, side channels or compromised hosts.
- Agent actions are limited to denial and advisory; no agent has an admin token or unbounded tools. Agent telemetry and session DB need independent protection and lifecycle management.
- Independent assessor must test all live components and real workloads. See assurance and operations documents.
