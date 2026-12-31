# Contributing

Cypher-Fort welcomes reproducible security research, documentation, tests and narrowly scoped fixes.

1. Fork and branch from main.
2. Use synthetic data only; never include secrets, customer information or attack targets.
3. Add tests for changed behavior and document the threat model and limitations.
4. Run `python3 -m unittest discover -s tests -t . -v` and `python3 -m scripts.model_check`.
5. Update checksums using `python3 -m scripts.refresh_checksums` and verify the full release gate on Linux.
6. Open a pull request describing evidence, tradeoffs and compatibility.

Do not open public issues containing undisclosed vulnerabilities or exploit details. Follow SECURITY.md. Contributions are offered under the MIT license. Avoid unsupported security and adoption claims.
