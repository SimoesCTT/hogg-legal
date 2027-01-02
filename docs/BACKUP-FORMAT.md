# Hogg Legal backup archive format (`.hlgbak`), version 1

This document specifies the Hogg Legal 1.0.3 encrypted backup archive
byte for byte, so a firm — or an independent reviewer — can verify, and
with the backup passphrase decrypt, an archive without trusting the
Hogg Legal program. The cryptography is Russian GOST: the Kuznyechik
cipher (GOST R 34.12-2015, 128-bit block, 256-bit key) in CTR mode and
Streebog-256 hashing (GOST R 34.11-2012), implemented in Rust from
RFC 7801 and RFC 6986 and verified against the published RFC test
vectors. **It is an independent software implementation and is not
certified GOST compliance; no such claim is made.**

## Layout

An archive is, in order:

| Bytes | Contents |
|---|---|
| 0–6 | Magic: the seven bytes `HLGBK1\n` (ASCII plus newline) |
| 7–10 | Header length `N`: unsigned 32-bit integer, **big-endian** (`u32be`) |
| 11 – 11+N−1 | Header: `N` bytes of UTF-8 JSON (fields below) |
| 11+N – 11+N+C−1 | Ciphertext: `C` bytes, exactly the plaintext length (CTR is a stream mode; there is no padding) |
| last 32 bytes | MAC tag: HMAC-Streebog-256, 32 bytes |

There are no other fields, no trailing bytes, and no compression step
inside the archive: the plaintext is the firm file JSON exactly as the
program writes it. A reader must reject an archive whose total length
is not `11 + N + C + 32` for the `plaintext_bytes` declared in the header,
whose magic is not `HLGBK1\n`, or whose header is not valid UTF-8 JSON
carrying the required fields.

## Header JSON

The header is a single JSON object. Binary values are lowercase hex
strings. Required fields:

| Field | Type | Meaning |
|---|---|---|
| `format` | string | `"hogg-legal-backup"` |
| `version` | integer | `1` |
| `app_version` | string | Hogg Legal version that wrote the archive, e.g. `"1.0.3"` |
| `created_epoch` | integer | Creation time, Unix epoch seconds |
| `created` | string | Creation time, `YYYY-MM-DD HH:MM:SS` UTC |
| `kdf` | string | `"PBKDF2-HMAC-Streebog-256"` |
| `iterations` | integer | `210000` |
| `salt` | hex, 16 bytes | Fresh random KDF salt for this archive |
| `cipher` | string | `"Russian GOST: Kuznyechik (GOST R 34.12-2015) CTR + HMAC-Streebog-256 (GOST R 34.11-2012) encrypt-then-MAC"` |
| `nonce` | hex, 16 bytes | Fresh random 128-bit CTR nonce/initial counter block for this archive |
| `plaintext_bytes` | integer | Plaintext (and therefore ciphertext) length `C` in bytes |
| `copyright` | string | Copyright notice |
| `plaintext_streebog256` | hex, 32 bytes | Streebog-256 hash of the plaintext |
| `counts` | object | Collection counts of the plaintext firm file (below) |

`counts` is an object mapping collection names to non-negative integer
record counts (for example matters, clients, emails, documents, audit
entries). The exact key set follows the firm file's collections; a
reader must treat unknown keys as data, not error, and a verifier must
check every count it understands against the decrypted plaintext.

The header is **authenticated but not encrypted**: anyone holding the
archive can read the creation time, sizes and collection counts. It
contains no client names, no matter details and no passphrase material.
Firms that consider even counts sensitive should treat archive metadata
accordingly.

## Key derivation and subkeys

1. Master key: `PBKDF2-HMAC-Streebog-256(passphrase, salt, 210000
   iterations, 32-byte output)`. The passphrase is the UTF-8 encoding of
   the firm **backup** passphrase (separate from the firm-file
   passphrase; see `docs/SECURITY.md`). The salt is the fresh random
   16-byte `salt` from the header, generated per archive.
2. Labelled subkeys, derived from the master key with
   HMAC-Streebog-256 so the cipher and the MAC never share a key:
   - encryption subkey = `HMAC-Streebog-256(master, "hogg-legal backup encryption key (Kuznyechik)")`
   - MAC subkey = `HMAC-Streebog-256(master, "hogg-legal backup MAC key (HMAC-Streebog-256)")`

   Labels are the exact ASCII bytes shown, with no terminator.
3. Encryption: Kuznyechik in CTR mode under the encryption subkey, with
   the header `nonce` as the initial 128-bit counter block, incremented
   as a big-endian 128-bit integer per block. The nonce is fresh random
   per archive; a (key, nonce) pair is never reused because the salt —
   and therefore the key — is also fresh per archive.
4. Encrypt-then-MAC: the tag is
   `HMAC-Streebog-256(mac_subkey, magic ‖ u32be(N) ‖ header_JSON ‖ ciphertext)`,
   i.e. over every byte of the archive before the tag itself, and is
   stored as the final 32 bytes.

## Verification and decryption (reader algorithm)

1. Check the magic and read `N`; check the total length equals
   `11 + N + plaintext_bytes + 32`. Any shortfall is truncation: refuse.
2. Derive the master key and subkeys from the supplied passphrase and
   the header salt/iterations. A reader must use the header's
   `iterations` value rather than assuming 210,000, so future
   archives can raise it.
3. Recompute the MAC over magic, length, header and ciphertext and
   compare with the stored tag in constant time. Mismatch — wrong
   passphrase or any tampering with header, ciphertext or tag — refuse
   before decrypting or touching live data.
4. Decrypt Kuznyechik-CTR; check the plaintext length and that
   Streebog-256(plaintext) equals `plaintext_streebog256`.
5. Check the `counts` against the decrypted firm file and verify the
   audit hash chain inside it. Only then may a restore proceed.

## Sidecar manifest

Beside each archive the program writes a sidecar,
`<archive-name>.manifest.json`, a JSON object recording: `file` (file
name), `created_epoch`, `created`, `archive_streebog256` (Streebog-256
of the whole archive file), `size_bytes` (total archive size),
`destination_kind`, the same `counts` as the authenticated header, and
a `note`.

The sidecar exists for **truncation and conflict detection** before any
passphrase is involved:

- If the archive's actual size or whole-file hash differs from the
  sidecar, the copy is truncated, partially synced or altered: it is
  refused for verify/drill/restore and the mismatch is reported, never
  silently repaired.
- If the sidecar disagrees with the archive's authenticated header
  (plaintext hash or counts), the pair is inconsistent: refused.
- If a sync service leaves a conflicting copy — same snapshot name,
  different hash — neither copy is silently overwritten or trusted. The
  copy matching the sidecar hash is the attested one; the conflict is
  surfaced to the firm, which decides what to keep.

The sidecar is an integrity convenience, not a trust root: it is not
signed, and the archive's own MAC (above) remains the authority. A
missing sidecar does not make an archive invalid, but the archive then
gets no truncation/conflict pre-check and must pass full MAC
verification.

## Independent local snapshot

In addition to the firm's chosen destination (synced cloud folder,
second drive or network share), 1.0.3 keeps an independent local
snapshot copy on the firm machine, in the same `.hlgbak` format with its
own sidecar. It protects against synced-folder deletion, sync conflicts
and cloud-account problems. It does not protect against loss of the
machine itself; the off-machine destination does that. Both copies are
encrypted with the backup passphrase; neither contains plaintext.

## Honest limits of this format

- PBKDF2 with 210,000 iterations slows guessing; it does not make a weak
  passphrase safe. Use a long passphrase and escrow it (see
  `docs/SECURITY.md`). Losing the backup passphrase means the archives
  cannot be restored; there is no recovery key.
- CTR + HMAC is encrypt-then-MAC with separate labelled subkeys, but
  this construction and the GOST primitives as implemented here have
  not had a third-party security review or penetration test, and the
  implementation is not certified GOST compliance.
- Header metadata (times, sizes, counts) is visible to anyone holding
  the archive, as noted above.
- The live firm file at rest is also GOST-encrypted (1.0.3), under a
  separate firm passphrase; this document specifies the **backup
  archive** format.

Copyright (c) 2027 Matthew Hogg. All rights reserved. Proprietary
software; not legal advice.
