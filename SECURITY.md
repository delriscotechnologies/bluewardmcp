# Security Policy

## Supported Version

Security fixes are applied to the latest version on the `main` branch.

## Reporting a Vulnerability

Use GitHub private vulnerability reporting from the repository's **Security** tab when available.

Do not include real incident evidence, private logs, credentials or internal host inventories in a public issue. Include the affected version, reproduction steps using safe synthetic fixtures, expected behavior, actual behavior, and potential impact.

## Security Model

bluewardmcp is designed for local, read-only Windows triage and evidence review over MCP stdio or CLI.

The server and CLI:

- confine all file reads inside the explicit `--root` directory, rejecting path traversal, symbolic links, UNC/device paths and sensitive dotfiles (`.env`, `.ssh`, `.aws`, `.gnupg`, `id_rsa`, `id_ed25519`)
- pass dynamic arguments to headless Windows PowerShell 5.1 strictly through environment variables (`BLUEWARD_ARG_*`), never by string interpolation into command lines
- restrict `probe_lan` to RFC1918 private, IPv4 link-local and loopback addresses, blocking public IPv4 targets, IPv6 and hostnames
- enforce hard size, MIME depth, row, port and subprocess timeout limits
- redact detected secret tokens and cookies to their first four characters and length
- scan untrusted evidence text for lexical prompt-injection patterns (`BW101` to `BW401`) and return findings alongside provenance and explicit limitations
- write nothing inside `--root`; optional custody records are appended only to the external `--ledger` file, next to an empty `.lock` file that serializes concurrent servers

## Important Limitations

- Taint detection is lexical and rule-based. Obfuscated, paraphrased or split prompt injections can evade every rule, and benign evidence can match. Findings are leads for review, not verdicts.
- Email authentication headers (`Authentication-Results`) and `Received` hops are parsed as recorded in the `.eml` file without live DNS or cryptographic verification.
- ARP resolution (`SendARP`) is unauthenticated and may return cached local ARP entries.
- The hash-chained JSONL ledger detects accidental or casual modification after recording, but anyone with local write access can rewrite the entire file from genesis unless external anchors are kept outside the host. Removing the last entries leaves a valid shorter chain; only `verify --anchor` with a previously saved hash detects it.
- `bluewardmcp` has no third-party runtime dependencies.

## Operational Guidance

Run a trusted local copy only on files, hosts and networks you own or are authorized to investigate. Treat JSON envelopes and custody ledgers as potentially sensitive incident data and store `--ledger` outside the read-only `--root` folder.
