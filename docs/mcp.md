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

All tools are read-only. Every result has the shape `{"note": ..., "data": ...}`: the note says that what follows is case evidence, and the answer is under `data`.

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
- **`-Redact`** is best-effort pseudonymisation. It swaps these for consistent pseudonyms: email addresses, account names where logs write them without the address (`dana_whitfield_contoso_com` in a OneDrive path, `dana.whitfield` alone), people's full names, the organisation's own domains and name, case folder names, IP addresses, and GUIDs such as tenant, user, device and session IDs. Examples are `user-1@tenant-1.invalid`, `Person 2`, `org-1`, `case-1`, `ip-3` and `id-7`. Case names are aliased from the first call, before any case is analysed, and error messages go through the same step. Pseudonyms are mapped back when the model passes them as tool arguments, so investigation still works. What it cannot recognise still gets through: first names alone, one-word account names, and anything personal in free text such as subjects, rule names and file names. Treat it as a way to reduce what is shared, not as anonymisation.
- **Prompt injection.** Log fields are written by whoever generated the activity, possibly the attacker. The server tells the model to treat field values strictly as data, labels every result as evidence, removes characters that display as nothing (zero-width, direction controls, tag characters) and cuts any single field at 2,000 characters. None of that makes a model immune. The server itself can only read, so the risk is what else the same client can do: run it in a client or profile that has no tools able to send, write or execute, and keep a human reviewing conclusions. The PowerShell in a response plan is for an analyst to read and run, not for the model.
- **Findings are leads.** The model works from the same heuristic findings as the report, so the same verification applies.
