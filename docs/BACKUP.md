# Hogg Legal — Backup and sync

Legal data must be backed up and synced always. Hogg Legal 1.0.3 backs
up the whole firm file automatically — on a schedule (hourly by
default) and whenever the data changes — to a destination the firm
chooses:

- a **synced cloud folder**: Google Drive, OneDrive or Dropbox desktop
  sync folder (auto-detected on the Backup page, or any path typed in),
  so encrypted snapshots sync to the cloud continuously;
- a **second drive** or local folder;
- a **network share** path.

## Russian GOST encryption

Every archive is encrypted on the firm machine before it ever reaches
Google Drive or any cloud, using **Russian GOST cryptography: the
Kuznyechik cipher (GOST R 34.12-2015, 128-bit block, 256-bit key) in
CTR mode with Streebog hashing (GOST R 34.11-2012, 256-bit)**:

- firm passphrase → PBKDF2-HMAC-Streebog-256, 210,000 iterations,
  fresh random 16-byte salt per archive;
- separate labelled encryption and MAC subkeys;
- Kuznyechik-CTR with a fresh random 128-bit nonce per archive;
- encrypt-then-MAC: HMAC-Streebog-256 over header and ciphertext;
- plaintext Streebog-256 hash and collection counts in the authenticated
  header; a `.manifest.json` sidecar beside each archive records its
  Streebog-256 archive hash, size and counts.

The full byte-level format is published in `docs/BACKUP-FORMAT.md`
(magic `HLGBK1`, big-endian header length, header JSON, labelled subkeys,
encrypt-then-MAC) so a firm or an independent reviewer can verify or
decrypt an archive without trusting this program.

**Truncation and conflict detection.** The sidecar's recorded size and
archive hash are checked before verify, drill or restore: a truncated,
partially synced or altered archive fails that check and is refused, as
is an archive whose sidecar disagrees with its authenticated header. If
a sync service produces a conflicting copy (same snapshot name, different
hash), neither copy is silently overwritten or trusted; the conflict is
surfaced and the firm chooses, with the hash deciding which copy is the
one the sidecar attests.

**Independent local snapshot.** As well as the synced/second-drive
destination, 1.0.3 keeps an independent local snapshot copy on the firm
machine, so a synced-folder deletion, sync conflict or cloud account
problem is not the firm's only copy. It is encrypted with the same backup
passphrase; it protects against sync accidents, not against loss of the
machine — that is what the off-machine destination is for.

The Kuznyechik and Streebog implementations are in `src/gost.rs`,
written in Rust from RFC 7801 and RFC 6986 and verified against the
published RFC test vectors by unit tests. This is an independent
software implementation; it is **not certified GOST compliance**, and
no such claim is made.

Only ciphertext ever leaves the machine. A synced folder therefore
syncs ciphertext, never plaintext legal data. The backup passphrase is
never stored in the firm file (only a salted verifier), never sent
anywhere, and is held in memory only after an Admin unlocks it.

**Two separate passphrases.** Since 1.0.3 the live firm file is itself
GOST-encrypted at rest and unlocked at startup with
`HOGG_LEGAL_FIRM_PASSPHRASE` (a plaintext file from an earlier version is
migrated; a wrong passphrase is refused). That firm passphrase is
separate from the backup passphrase and the two should be different
values, escrowed separately, so one compromised passphrase does not open
both the live file and every backup.

**Losing a passphrase means what it protects cannot be restored.** There
is no recovery key and no back door. Keep both passphrases in the firm's
password safe, not only on the backup computer. See `docs/SECURITY.md`
for key-custody and escrow advice.

## Setup (Admin only)

1. Log in as firm Admin and open **Backup** in the top navigation.
   Backup covers the whole firm file, so it is Admin-only and
   audit-logged. Stated exactly: Admin administers backup and restore of
   the whole firm, and whoever holds the backup passphrase can decrypt a
   whole-firm archive outside the app. Inside the app Admin still gets
   no case content without a grant, cannot self-grant without a second
   approver (single-admin firms: audited break-glass with a reason), and
   ethical walls and per-case grants are unchanged.
2. Set the firm backup passphrase (12+ characters) and confirm it.
   This also unlocks automatic backup.
3. Choose the destination: copy a detected Google Drive / OneDrive /
   Dropbox sync folder path, or type a second-drive or network-share
   folder. Choose the kind, interval (5 minutes to 7 days) and
   retention (daily/weekly snapshots kept; older ones pruned).
4. Click **Back up now** and confirm an encrypted
   `hogg-legal-backup-….hlgbak` archive appears in the destination and
   syncs. The dashboard and Backup page show last/next backup and any
   failure — failures are audit-logged and shown, never silent.

After a restart, automatic backup pauses until an Admin re-enters the
passphrase on the Backup page (memory only), or the service is started
with `HOGG_LEGAL_BACKUP_PASSPHRASE` set in its environment. The
dashboard warns until then.

## Verify, restore drill, restore

- **Verify now** decrypts a snapshot end to end and checks the MAC,
  plaintext hash, collections and audit chain, without touching live
  data.
- **Restore drill** decrypts to scratch and reports what would come
  back (counts, audit entries). Run one regularly; a backup that has
  never been drilled is a hope, not a backup.
- **Restore** verifies fully before overwriting the live firm file,
  requires the passphrase plus typing `RESTORE`, and keeps the current
  backup destination/passphrase settings so sync never stops. Legal
  holds in force are re-applied after restore, so restoring an older
  snapshot cannot quietly drop a hold.

Wrong passphrase, a truncated or conflicting archive (sidecar size/hash
mismatch), or any tampering with header, ciphertext or MAC tag is
refused before anything is touched.

## Command line

```sh
export HOGG_LEGAL_BACKUP_PASSPHRASE='…'   # never on the command line
hogg-legal backup-now
hogg-legal backup-verify --file /path/to/snapshot.hlgbak
hogg-legal backup-drill  --file /path/to/snapshot.hlgbak
```

Local file access is the authority for CLI backup commands; they
audit-log as `system` (drill as the first Admin login).

## Direct Google Drive API — honest status

Sync today runs through the **desktop synced folder** (Google Drive
for desktop / OneDrive / Dropbox), which works end to end with no
Google account credentials inside Hogg Legal. A direct Google Drive
API/OAuth connection is **not** built in and is not faked: it needs the
firm's own Google Cloud OAuth client, consent flow and refresh-token
storage, commissioned with a real firm Google account. That is the
remaining step if a firm wants API sync without the desktop app; the
encrypted archives themselves would not change.

## Emergency unencrypted export

Admin → "download unencrypted firm file (JSON)" still exists for
emergencies. It contains all legal data in plaintext including
password hashes. Never put it in a synced folder. The encrypted
backup above is the normal path.

Copyright (c) 2027 Matthew Hogg. All rights reserved. Proprietary
software; not legal advice.
