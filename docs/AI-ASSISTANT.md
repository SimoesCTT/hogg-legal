# AI assistant interface (1.0.3)

Hogg Legal has an AI assistant interface so an assistant such as Finch, or
the firm's chosen assistant, can work inside the practice system.

## Connect

MCP server (stdio JSON-RPC), acting as one named login for the session:

```
hogg-legal mcp --as lawyer@firm.example
```

Local API (same gate, acting as the logged-in GUI user):

```
POST /api/ai/tools
{"tool": "search", "arguments": {"query": "settlement"}}
```

Tools: `list_matters`, `search`, `search_email`, `get_matter`,
`summarise_case`, `summarise_thread`, `chronology`, `extract_deadlines`,
`draft_email`, `draft_document`, `propose_filing`, `propose_send`,
`propose_billing`, `propose_delete`, `propose_trust`.

Summaries and chronologies are extractive and computed locally in the
binary; no client data leaves the firm unless the firm connects an external
assistant to the MCP/API endpoint.

## Hard rules

- The AI acts only within the login's per-case grants and ethical walls,
  enforced in the data layer. Grant filtering happens **before** counts
  and snippets are produced, so search results, result counts and excerpts
  never leak an ungranted case's existence or content. The MCP server
  **refuses** requests naming an ungranted case outright (it does not
  confirm whether the case exists), and proposals cannot reference
  ungranted cases.
- Privileged material is excluded from AI search and summaries unless the
  human explicitly passes `include_privileged` for that call **with a
  recorded reason**; the explicit inclusion and its reason are
  audit-logged. Privilege propagates through threads, replies, forwards
  and attachments, so a privileged thread cannot be reached piecemeal
  through an unflagged reply. Privileged material is never available to
  client-portal logins, with or without the assistant.
- Every AI read and action is audit-logged (`ai.*` entries). An external
  audit checkpoint can be exported so the firm can anchor the audit
  chain outside the program and detect later tampering.
- Sending email, filing, deleting, billing and trust-ledger changes are
  proposals only. A human approves or rejects them on the AI assistant page
  in the GUI before anything takes effect, and the approver's own grants
  are re-checked at execution.
- The firm Admin can disable the AI interface entirely and set local-only
  operation on the AI assistant page. Client-portal logins cannot use it.
