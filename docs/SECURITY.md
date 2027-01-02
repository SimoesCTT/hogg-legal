# Hogg Legal security model (1.0.3)

This document states Hogg Legal's security model exactly, including
what it does not protect against. Hogg Legal is proprietary Rust
software; the firm file and its backups are encrypted with Russian GOST
cryptography (Kuznyechik cipher, GOST R 34.12-2015; Streebog hashing,
GOST R 34.11-2012), implemented from RFC 7801 / RFC 6986 and verified
against the RFC test vectors. **It is not certified GOST compliance,
and no third-party security review or penetration test has been done
yet.** Builds are not yet signed or notarised. Treat every claim below
in that light.

## Threat model

Designed to protect against:

- **Curious or conflicted insiders.** A login — including firm Admin —
  reading case content it has not been granted, through any route: GUI,
  search, reports, exports, notifications, email, client portal, or the
  AI assistant/MCP interface.
- **Ethical-wall breaches**, including indirect leaks through search
  counts, snippets, filing suggestions and AI answers.
- **Loss or theft of backup media / cloud account compromise.** Only
  GOST-encrypted ciphertext leaves the machine; a synced folder syncs
  ciphertext. Truncated or conflicting synced copies are detected by
  the sidecar manifest (see `docs/BACKUP-FORMAT.md`).
- **Loss or theft of the firm machine's disk at rest.** Since 1.0.3 the
  live firm file is GOST-encrypted at rest and unlocked at startup; a
  wrong passphrase is refused.
- **Tampering** with backups (encrypt-then-MAC; refusal before anything
  is touched), with the audit log (hash chain plus external checkpoint
  export), and with trust history (reversing entries, never rewrites).
- **Accidental destruction**: legal holds block delete/move/edit,
  optimistic concurrency stops stale saves overwriting newer work, and
  a lock file stops two program instances writing the same firm file.

Not designed to protect against, stated plainly:

- **A passphrase holder.** Anyone who holds the firm passphrase and the
  backup passphrase and can copy the files can decrypt the whole firm
  outside the application. No access rule inside the app can change
  that; key custody (below) is the control.
- **A compromised running machine.** While the program is unlocked and
  serving, malware or an intruder with operating-system access to that
  machine is outside the model. Harden the host; put TLS in front of
  the GUI before exposing it beyond a trusted network.
- **Weak passphrases.** PBKDF2-HMAC-Streebog-256 at 210,000 iterations
  slows guessing; it cannot save a short or reused passphrase.
- **A malicious Admin acting within Admin powers** (creating users,
  granting others, restoring an old backup). These acts are
  audit-logged and some are gated (below), but Admin is a trusted role.
  Firms should keep Admin membership small and review the audit log.
- **Provider-side email risk.** Live Microsoft 365 / Google Workspace
  commissioning against a real tenant has not been done yet; mail in
  transit and at the provider is governed by the firm's relay/provider,
  not by Hogg Legal.

## What Admin can and cannot do — exactly

Admin **can**: create and disable logins; grant and revoke case access
for other logins; configure, run, verify, drill and restore whole-firm
backups; release legal holds (audited); disable the AI interface;
export the external audit checkpoint.

Admin **cannot**, inside the application: open case content without a
grant on that case; grant themselves a case without a **second
approver**; delete, move or edit legally held material; rewrite audit
history or trust entries; or read privileged material through the
portal (privilege is portal-blocked for everyone).

In a **single-admin firm**, where no second approver exists, self-grant
is possible only as **break-glass**: it requires a recorded reason and
is audit-logged as break-glass, so the firm can review every use. That
is a deliberate, visible exception, not a silent bypass.

And the boundary of the whole model: Admin administers backup and
restore of the whole firm, so a person holding the passphrases can
restore/decrypt the whole firm file outside the app's case views. We
state that rather than claim "Admin cannot see anything" without
qualification. The in-app rules govern the application; the passphrases
govern the files. Keep them with different people where the firm's size
allows.

## Key custody

There are two separate passphrases; use different values and escrow
them separately:

- **Firm passphrase** (`HOGG_LEGAL_FIRM_PASSPHRASE`, supplied in the
  service environment at startup, never on the command line): unlocks
  the GOST-encrypted firm file at rest. A plaintext firm file from an
  earlier version is migrated to encrypted form; a wrong passphrase is
  refused and the program does not start. While the program runs, the
  decrypted data is in memory on that machine.
- **Backup passphrase** (entered by Admin to unlock automatic backup, or
  `HOGG_LEGAL_BACKUP_PASSPHRASE` in the environment): encrypts every
  `.hlgbak` snapshot, including the independent local snapshot copy. It
  is never stored in the firm file (only a salted verifier) and never
  sent anywhere.

**Loss means no recovery.** There is no recovery key, no back door and
no vendor copy. Losing the firm passphrase means the live file cannot
be opened (restore from backup); losing the backup passphrase means
backups cannot be restored. Escrow advice: store both passphrases in
the firm's password safe with access for at least two responsible
people (or a sealed-envelope equivalent with the firm's solicitor/
accountant), test that the escrowed values actually unlock a drill
restore, and re-escrow on every change. Do not keep the only copy on
the backup computer, and do not reuse a login password as either
passphrase.

## Access enforcement

Deny by default. Each login sees and acts only on cases it is granted
(view / edit / manage, plus a separate billing flag); ethical walls
override grants. Enforcement is in the data layer, shared by GUI,
search, reports, exports, notifications, email, portal and AI/MCP.
Grant filtering happens **before** counts and snippets are produced, so
an ungranted case leaks neither content nor existence; the MCP server
refuses requests naming an ungranted case outright. Conflict checks
return names only. Portal logins see only shared non-privileged
documents, shared notes/messages and billing for their case.

## Privilege and legal hold

Privilege propagates: a privileged message or document makes its thread
privileged through replies, forwards, attachments and exports, and
privileged material is blocked from the client portal. Including
privileged material anywhere it is normally withheld (export, AI
search/summary, e-discovery) is an explicit act requiring a recorded
reason, and the inclusion is audit-logged. E-discovery export is hold-
and privilege-aware and ships a manifest (per-message hashes, query,
custodian, date range, inclusion/exclusion counts) so withholding is
reconcilable, not silent.

Legal holds are immutable while in force: they block delete, move and
edit for everyone, including Admin, and are re-applied after a backup
restore so restoring an older snapshot cannot drop a hold. Releasing a
hold is a separate audited act.

## Concurrency and integrity

Optimistic concurrency: a save based on a stale version is refused
rather than silently overwriting another user's newer work. A lock file
prevents two program instances writing the same firm file at once.
Trust records support three-way reconciliation, trial balance and
reversing entries, with a hash-manifest regulator export; corrections
reverse history, they do not rewrite it.

Every view, change and export is written to a hash-chained audit log.
An **external audit checkpoint** can be exported and stored outside the
program (for example with the firm's accountant or in a separate
account), anchoring the chain so later tampering with the log is
detectable against the checkpoint.

## Honest limits and remaining work

- No signed/notarised builds yet (Apple notarisation, Windows
  Authenticode); first-launch OS warnings are expected in beta.
- No third-party security review or penetration test yet; the GOST
  implementation is RFC-test-vector-verified, not certified, and not
  independently audited.
- Live Microsoft 365 / Google Workspace mailbox commissioning against a
  real tenant has not been done; a dummy IMAP/SMTP harness proves the
  protocol paths in tests only (see `docs/EMAIL.md`).
- Backup sync runs through the desktop synced folder; a direct Google
  Drive API/OAuth connection is not built in (see `docs/BACKUP.md`).
- Documents are stored as text content in the firm file; the GUI is
  served to the browser (no native shell); trust functions are ledger
  records only and never move money. This is practice-management
  software, not legal advice.

Copyright (c) 2027 Matthew Hogg. All rights reserved. Proprietary
software; not legal advice.
