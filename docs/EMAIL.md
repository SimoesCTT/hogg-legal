# Email management in Hogg Legal 1.0.3

Email is the centrepiece of Hogg Legal. Every email is filed to a matter,
and a login only ever sees email for cases it has been granted. Ethical
walls apply to the inbox, search, filing suggestions, notifications and
e-discovery export. Grant filtering happens before search counts and
snippets are produced, so ungranted mail leaks neither content nor
existence.

## Mailboxes

Connect firm and personal mailboxes on the Email page. A personal mailbox
belongs to one login; a firm mailbox is created by the firm Admin and shared
with named logins. Passwords and app passwords are never stored in the firm
file.

Provider settings:

| Provider | IMAP | SMTP | Security |
|---|---|---|---|
| Microsoft 365 | outlook.office365.com:993 | smtp.office365.com:587 | TLS / STARTTLS |
| Google Workspace | imap.gmail.com:993 | smtp.gmail.com:587 | TLS / STARTTLS |
| Firm mail server | your host:993 | your host:587 | TLS / STARTTLS |

## What is proven, and what needs commissioning

Hogg Legal is one Rust binary with no external dependencies, so it speaks
plain IMAP and plain SMTP itself:

- **Proven in tests:** mailbox records, unified inbox, filing with
  suggestions, threading, search, attachments into matter documents,
  compose/reply/forward drafts, scheduled send, SMTP submission and IMAP
  ingest against a **dummy IMAP/SMTP harness** (a local test server, not a
  real provider), `.eml` import with Message-ID de-duplication,
  privilege/confidentiality flags and propagation, legal hold, deadline
  extraction with human confirmation, e-discovery export, and access
  denial for ungranted and walled users. A dummy harness proves the
  protocol paths; it does not prove a live provider connection.
- **Not yet done — needs a real firm mailbox/tenant to commission:**
  live Microsoft 365 and Google Workspace connections. No live Microsoft
  365 commissioning against a real tenant has been performed yet. Both providers require TLS and modern
  authentication (OAuth2 or app passwords), which a dependency-free binary
  cannot negotiate directly. The supported route is the firm's mail
  gateway/relay: point the mailbox SMTP host at the firm relay (Microsoft
  365 connector, Google Workspace SMTP relay service, or an on-premises
  gateway) and ingest inbound mail by `.eml` import or the plain IMAP
  client against an internal bridge. Commissioning steps:
  1. Create the mailbox record with the provider settings above.
  2. Configure the firm relay to accept submission from the Hogg Legal
     machine and to deliver as the firm domain (SPF/DKIM on the relay).
  3. Send a test email from a case and confirm delivery and the audit entry.
  4. Import a week of `.eml` files and confirm filing suggestions.

Do not claim a live Microsoft 365/Google connection until those steps pass
against the firm's real mailbox.

## Daily email workflow

1. **Unified inbox** shows your mailbox mail plus email filed to your cases.
2. **Filing suggestions** score each unfiled email by matter number in the
   subject, client/party/opposing-party addresses and names, subject words,
   and thread. Only cases you can edit are ever suggested.
3. **File** the email; attachments become versioned matter documents.
4. **Reply/forward from the matter** with mailbox signature; save as draft
   or schedule the send date. Drafts are sent from the Email page.
5. **Deadlines**: candidate hearing/deadline dates are extracted from the
   email and confirmed by a human into the calendar. Nothing is calendared
   automatically.
6. **Privilege propagates.** A privileged message makes its thread
   privileged: replies, forwards, attachments and exports inherit the
   flag, and privileged material is blocked from the client portal.
   Including privileged material where it is normally withheld requires
   an explicit inclusion with a recorded reason, and that inclusion is
   audit-logged. Confidentiality flags behave the same way for portal
   sharing.
7. **Legal hold is immutable while in force.** It blocks delete, move
   (re-filing) and edit — including by firm Admin — and holds are
   re-applied after a backup restore, so a restore cannot drop one.
   Releasing a hold is a separate, audited act.
8. **E-discovery export** per matter is hold- and privilege-aware and
   ships a manifest recording, per message, its hash, plus the query,
   custodian, date range, and inclusion/exclusion counts (how many
   messages were included, withheld as privileged, and held), so the
   receiving side can reconcile exactly what was produced and what was
   withheld and why. Privileged mail is withheld by default; explicit
   inclusion needs a reason and is audited (above).

Every view, file, send, flag change, delete and export is audit-logged.
