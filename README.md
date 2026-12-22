<p align="center">
  <img src="assets/bluewardmcp-logo.jpg" alt="bluewardmcp" width="420">
</p>

<p align="center">Read-only Windows Blue Team MCP server for local evidence and host triage.</p>

---

bluewardmcp lets an AI assistant investigate Windows evidence through read-only tools. It reads one evidence folder, treats everything inside as hostile, and returns JSON with hashes, limits and an `evidence_id` to cite.

> Use it only on files and hosts you own or are authorized to investigate.

```mermaid
flowchart LR
    F["Evidence folder<br/>.eml .evtx .csv .tsv .txt .log .jsonl"] --> G
    H["This computer<br/>sockets, processes, firewall"] --> G
    G["Guard<br/>path limits, secret redaction,<br/>injection scan"] --> A["MCP client or CLI"]
    G -.-> L["Hash-chained ledger<br/>(optional)"]
```

## Install

Requires Windows, Git and Python 3.11+. No third-party dependencies.

```powershell
git clone https://github.com/delriscotechnologies/bluewardmcp.git
cd bluewardmcp
py -3 -m venv .venv
.\.venv\Scripts\python.exe -m pip install .
.\.venv\Scripts\bluewardmcp.exe --help
```

Then add it to your MCP client, with the evidence folder in `--root` and the optional ledger outside it:

```json
{
  "mcpServers": {
    "bluewardmcp": {
      "command": "C:/path/to/bluewardmcp/.venv/Scripts/bluewardmcp.exe",
      "args": [
        "serve",
        "--root",
        "C:/cases/case-01/evidence",
        "--ledger",
        "C:/cases/case-01/ledger.jsonl"
      ]
    }
  }
}
```

## Tools

| Tool | Purpose |
| --- | --- |
| `catalog_evidence` | Lists files with category, size, UTC time and SHA-256 |
| `inspect_eml` | Reads headers, SPF/DKIM/DMARC results, URLs, misleading links, attachment hashes and warnings, and embedded messages |
| `inspect_evtx` | Reads exported Windows event logs and flags triage leads |
| `build_timeline` | Follows one identity across CSV, TSV, TXT, LOG and JSONL files |
| `snapshot_network` | Lists local sockets with their process, signature and matching firewall rules |

It also ships three prompts: `triage_phishing`, `investigate_identity` and `triage_host_network`.

### Event leads

| Source | Event IDs | Flags | ATT&CK |
| --- | --- | --- | --- |
| Security | `4768`, `4769` | AS-REP roasting, Kerberoasting | `T1558.004`, `T1558.003` |
| Security | `4720`, `4728`, `4732` | New accounts and group members | `T1136`, `T1098.007` |
| Security | `4625`, `4740`, `4648`, `4672` | Failed logons, lockouts, explicit credentials, special privileges | |
| Security | `4688` | Encoded commands, binary proxies, deleted shadow copies, cleared logs | `T1218`, `T1490`, `T1685.005` |
| Security | `1102` | Cleared log | `T1685.005` |
| Security, System | `4698`, `7045` | New scheduled tasks and services | `T1053.005`, `T1543.003` |
| PowerShell | `4104` | AMSI tampering, downloads and in-memory loading | `T1059.001` |
| Defender | `1116` | Malware detected | |
| Sysmon | `1`, `3`, `11`, `22` | Same commands as `4688`, Office spawning shells, Startup files, dropped programs, shell network and DNS activity | `T1204.002`, `T1547.001` |

Only leads that point to one technique get an ATT&CK ID.

### Taint rules

| Code | Severity | Detects |
| :---: | :---: | --- |
| `BW101` | high | Hidden Unicode tags and bidi controls |
| `BW102` | medium | Zero-width characters |
| `BW201` | medium | Long hidden HTML comments and base64 blobs |
| `BW301` | high | Image beacons, download commands and credential paths |
| `BW401` | high | Prompt overrides, text addressed to an AI, forced verdicts and fake chat roles |

## Command line

```powershell
.\.venv\Scripts\bluewardmcp.exe run inspect_eml --root C:\cases\case-01\evidence --arg path=suspicious.eml
.\.venv\Scripts\bluewardmcp.exe run inspect_evtx --root C:\cases\case-01\evidence --arg path=security.evtx --arg event_ids=4624,4625
.\.venv\Scripts\bluewardmcp.exe verify C:\cases\case-01\ledger.jsonl
```

Exit codes: `0` clean, `1` blocked, taint-flagged or tampered ledger, `2` error.

## Scope and limits

| Area | Covers | Limit | Does not cover |
| --- | --- | --- | --- |
| Email | Headers and content as recorded | 50 MiB | DNS checks, opening attachments |
| Event logs | Exported `.evtx` files | 200 MiB, 15 s scan | Live logs |
| Timeline | Rows that mention the identity | 100 MiB per file, 200,000 rows | Time zones that are not written (read as UTC) |
| Network | Sockets on this computer | 300 sockets | Other hosts |
| Taint | Known text patterns | 50 findings | Reworded or new injections |
| Ledger | Edited entries; removed ones with `--anchor` | One local file | Full rewrites without a saved anchor |

Leads and taint findings are hints for review, not verdicts. See [SECURITY.md](SECURITY.md) for details.

## License

bluewardmcp is released under the [MIT License](LICENSE).
