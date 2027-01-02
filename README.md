![Hogg Legal](branding/hogg-legal-banner.png)

# Hogg Legal

Full proprietary law-firm practice management software in Rust, for Apple
macOS and Windows. Email management is the centrepiece; an AI assistant
interface (MCP + local API) is built in under the same access rules.

**Website:** https://simoesctt.github.io/hogg-legal/
**Beta testing** for law firms and legal teams:
https://simoesctt.github.io/hogg-legal/beta.html — access is granted case
by case, dummy matters only, never real client data.

**Copyright (c) 2027 Matthew Hogg. All rights reserved.** Proprietary
software; see `LICENSE`. The source repository is public for inspection
only; that grants no licence to use, copy or redistribute the software.
It must not be listed in stores or offered publicly without the copyright
holder's written instruction.

One self-contained Rust binary, standard library only, no external
dependencies, no subscription and no cloud dependency for core use. It runs
on one firm machine or server and serves the GUI to the team on the local
network. Data lives in one firm file you own, backed up and synced always: automatic encrypted snapshots to a Google Drive / OneDrive / Dropbox synced folder, second drive or network share, using Russian GOST cryptography (Kuznyechik cipher + Streebog hashing). See `docs/BACKUP.md`.

## Run it

```
hogg-legal demo                 # seed a demonstration firm (evaluation only)
hogg-legal serve --open         # start and open the GUI in the browser
hogg-legal init-admin --name "Your Name" --email you@firm.example --password ...
hogg-legal check                # verify the firm file and audit chain
hogg-legal backup-now           # encrypted snapshot now (passphrase via HOGG_LEGAL_BACKUP_PASSPHRASE)
hogg-legal mcp --as you@firm.example   # AI assistant MCP server
```

GUI: `http://127.0.0.1:8090`. Options: `--port`, `--bind`, `--data PATH`,
`--open`. Firm file locations:

- macOS: `~/Library/Application Support/HoggLegal/hogg-legal.json`
- Windows: `%APPDATA%\HoggLegal\hogg-legal.json`
- `HOGG_LEGAL_DATA` environment variable overrides the path.

For a team, run it on a firm machine with `--bind 0.0.0.0` behind the firm's
network controls, or keep it on one workstation. Put TLS in front of it
(reverse proxy) before exposing it beyond a trusted network.

## Who it serves

Partners, lawyers/solicitors, paralegals, legal assistants, admin/accounts
and client-portal users, each with their own login. A login only sees and
can act on cases it has been granted (view / edit / manage, plus a separate
billing flag). Deny by default; no role bypasses case content, including
firm Admin. Ethical walls override grants. Search, reports, exports,
notifications, email and the AI interface all enforce the same grants in
the data layer, and every view/change/export is in a hash-chained audit log.

## Scope

- **Email centrepiece** — firm/personal mailboxes (IMAP/SMTP settings,
  Microsoft 365 and Google Workspace documented in `docs/EMAIL.md`),
  unified inbox, filing to matters with suggestions, threading, full-text
  search, attachments into versioned matter documents, send/reply/forward
  from the matter with templates and signatures, drafts, scheduled send,
  deadline/hearing extraction for human confirmation, privilege and
  confidentiality flags, legal hold, e-discovery export.
- **AI assistant** — MCP server plus local API (`docs/AI-ASSISTANT.md`),
  scoped to the login's grants and walls, privileged material excluded
  unless explicitly included, audit-logged, human approval before sending,
  filing, deleting, billing or trust changes, firm can disable it or keep
  it local-only.
- Clients, contacts and conflict checks (names-only results).
- Matters/cases: parties, opposing parties, court, jurisdiction, practice
  area, status, limitation dates, case team and access grants.
- Documents: upload, versioning, search, tags, privilege flags, client
  sharing.
- Correspondence, notes and case timeline.
- Calendar: hearings, deadlines, mentions, conferences, limitation dates,
  reminders.
- Tasks and workflow checklists.
- Time recording, disbursements, invoicing with tax, payments received.
- Trust/client-money ledger records with balance checks and strict audit.
  Record-keeping only; it does not move money.
- Reports: WIP, aged debtors, deadlines, workload, matter profitability.
- Templates and document generation from matter data.
- Client portal: per-client, per-case access to shared non-privileged
  documents, shared notes/messages and billing.
- **Backup and sync, always** (`docs/BACKUP.md`) — automatic scheduled +
  on-change encrypted snapshots of the whole firm file to a synced cloud
  folder (Google Drive / OneDrive / Dropbox, auto-detected), second drive
  or network share; daily/weekly retention; integrity verification,
  restore drills and verified one-click restore; Admin-only,
  audit-logged, failure alerts on the dashboard. Encryption is Russian
  GOST cryptography: Kuznyechik (GOST R 34.12-2015) CTR + HMAC-Streebog-256
  (GOST R 34.11-2012), PBKDF2-HMAC-Streebog-256 passphrase stretching,
  verified against the RFC 7801 / RFC 6986 test vectors, not certified.
  Only ciphertext leaves the machine; losing the passphrase means backups
  cannot be restored.
- Notifications, filtered export, archive/retention.
  Export and the WIP/profitability reports obey the same rules as the list
  views: portal logins export shared documents, shared notes/messages and
  billing only, and time, disbursements and trust records export only to
  staff logins holding the billing flag on that case.

## Build from source

```
cargo build --release
cargo test --release
```

macOS package (universal Apple Silicon + Intel, `.app` + `.dmg`), on a Mac:

```
bash packaging/macos/build-macos.sh
```

Windows package (zip + Inno Setup installer), on Windows:

```
.\packaging\windows\build-windows.ps1
```

CI for both platforms is in `.github/workflows/build.yml`. Apple signing/notarisation and Windows Authenticode
signing run only when the signing secrets are configured; unsigned builds
say so plainly.

## Honest limits

- Live Microsoft 365 / Google Workspace mailbox connection needs the firm's
  mail relay/gateway and a real mailbox to commission; see `docs/EMAIL.md`
  for exactly what is proven versus what is commissioning work.
- Documents are stored as text content in the firm file (binary attachments
  are recorded by name/content text), so very large document sets belong in
  the firm's document store with Hogg Legal holding the index.
- The GUI is served by the binary to the browser; there is no native
  AppKit/WinUI shell.
- Trust functions are ledger records only and never move money. This is
  practice-management software, not legal advice.
- Backup sync runs through the desktop synced folder; direct Google Drive
  API/OAuth is a commissioning step needing the firm's Google Cloud OAuth
  client and consent, not built in and not faked (see `docs/BACKUP.md`).
  GOST implementation is verified against RFC test vectors, not certified.
