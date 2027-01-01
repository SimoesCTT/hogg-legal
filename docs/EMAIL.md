# Email management in Hogg Legal

Email is the centrepiece of Hogg Legal. Every email is filed to a matter,
and a login only ever sees email for cases it has been granted. Ethical
walls apply to the inbox, search, filing suggestions, notifications and
e-discovery export.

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

- **Proven in tests and live checks:** mailbox records, unified inbox,
  filing with suggestions, threading, search, attachments into matter
  documents, compose/reply/forward drafts, scheduled send, SMTP submission
  to a relay (verified against a local test relay), `.eml` import with
  Message-ID de-duplication, privilege/confidentiality flags, legal hold,
  deadline extraction with human confirmation, e-discovery export, and
  access denial for ungranted and walled users.
- **Needs a real firm mailbox to commission:** live Microsoft 365 and
  Google Workspace connections. Both providers require TLS and modern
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
6. **Privilege/confidentiality/legal hold** flags per email. Legal hold
   blocks deletion and re-filing; only firm Admin releases a hold.
7. **E-discovery export** per matter: JSON index with SHA-256 per message
   plus message text. Privileged mail is withheld by default and only a
   case manager can include it.

Every view, file, send, flag change, delete and export is audit-logged.
