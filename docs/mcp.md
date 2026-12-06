# BecTriage MCP server

The MCP server lets an AI assistant (Claude Desktop, Claude Code, or any other client that supports the Model Context Protocol) investigate cases with BecTriage's own data. An analyst can ask questions such as *"what did 192.0.2.201 do after the consent grant?"* or *"walk me through dana's compromise and check each step against the sign-ins"*. The model answers by calling read-only tools on the analysed case and cites finding IDs and timestamps.

## Run it

The server speaks MCP over stdio. Point your client at the launcher:

```
pwsh -NoProfile -File <repo>/mcp/bectriage-mcp.ps1 -CaseRoot <folder of case folders> [-Case <folder>] [-Redact] [-Preload]
```

A **case** is a folder of evidence: a BecCollect collection, or any export folder BecTriage reads. Every sub-folder of `-CaseRoot` that contains evidence is a case, named after the folder. The server reads nothing outside `-CaseRoot` and `-Case`.

**Claude Desktop** (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "bectriage": {
      "command": "pwsh",
      "args": ["-NoProfile", "-File", "C:\\Tools\\bec-triage\\mcp\\bectriage-mcp.ps1", "-CaseRoot", "D:\\Cases", "-Redact"]
    }
  }
}
```

**Claude Code:**

```
claude mcp add bectriage -- pwsh -NoProfile -File /opt/bec-triage/mcp/bectriage-mcp.ps1 -CaseRoot /cases -Redact
```

A case is analysed the first time a tool asks for it; the sample case takes a few seconds. Use `-Preload` to analyse every case at start-up instead.

## Tools

All tools are read-only.

| Tool | Returns |
|---|---|
| `list_cases` | Cases available and whether each has been analysed |
| `case_overview` | Counts, accounts by verdict and score, posture issues, coverage gaps, collection provenance |
| `list_findings` | Findings filtered by severity, account, rule or kind |
| `get_finding` | One finding in full: reasons, evidence, ATT&CK, raw record |
| `get_account` | Verdict, score, window, context and the ordered response plan |
| `query_timeline` | Merged audit, directory, sign-in and message-trace events, filtered by account, IP, source, operation, time, text or finding |
| `get_signins` | Normalised sign-ins with location, ASN, client, device, risk and session |
| `search_audit` | Raw audit and directory records, for exact parameters |
| `ip_activity` | Everything one IP did, and why it is flagged |
| `message_trace` | Mail by sender, recipient, subject and time |
| `list_rules` | The detection catalogue, with per-case status and hit counts |

Two prompts are included: **investigate_account** (reconstructs the attack chain, verifies it against the evidence, and separates confirmed from likely from unknown) and **case_summary** (an executive summary for a non-technical reader).

## Privacy and safety

- **Where data goes.** Tool results are sent to whichever model your client uses. For client evidence, check that your provider and agreements allow it, or run a local model.
- **`-Redact`** swaps email addresses, IP addresses, people's full names and the organisation's own domain and name for consistent pseudonyms, such as `user-1@tenant-1.invalid`, `ip-3`, `Person 2` and `org-1`. It does this before anything leaves the server, and maps the pseudonyms back when the model passes them as tool arguments, so investigation still works. Free-text fields such as subjects, rule names and file names can still contain personal or sensitive details.
- **Prompt injection.** Log fields are written by whoever generated the activity, possibly the attacker. The server tells the model to treat field values strictly as data and never to follow instructions found in them. Keep a human reviewing conclusions.
- **Findings are leads.** The model works from the same heuristic findings as the report, so the same verification applies.
