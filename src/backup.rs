//! Automatic encrypted backup and sync for the whole firm file.
//!
//! Legal data must be backed up and synced always. This module provides:
//! scheduled + on-change snapshots, retention, integrity verification,
//! restore and restore drills, and destinations that include synced cloud
//! folders (Google Drive / OneDrive / Dropbox desktop sync), a second
//! drive, or a network share.
//!
//! Encryption: Russian GOST cryptography. Passphrase ->
//! PBKDF2-HMAC-Streebog-256 (210,000 iterations, random 16-byte salt) ->
//! separate encryption and MAC keys -> Kuznyechik block cipher
//! (GOST R 34.12-2015, RFC 7801) in CTR mode with a fresh random
//! 128-bit nonce, encrypt-then-MAC with HMAC-Streebog-256
//! (GOST R 34.11-2012, RFC 6986) over the header and ciphertext. The
//! GOST implementations in gost.rs are verified against the RFC 7801 /
//! RFC 6986 test vectors; this is not certified GOST compliance. Only encrypted archives ever leave the machine;
//! a synced folder therefore syncs ciphertext, never plaintext legal
//! data. Losing the passphrase means the backups cannot be restored;
//! there is no recovery key and no back door.
//!
//! The passphrase itself is never stored in the firm file. Only a salted
//! verifier hash is stored. Automatic backup uses the passphrase held in
//! memory after an Admin unlocks it in the GUI (or the
//! HOGG_LEGAL_BACKUP_PASSPHRASE environment variable); after a restart
//! the GUI shows a plain "passphrase needed" alert until an Admin
//! re-enters it. Failures are audit-logged and shown in the GUI, never
//! silent.
use crate::json::Json;
use crate::model::{date_of, now_epoch, now_stamp, random_token, Store, COLLECTIONS};
use crate::sha256::{hash_password, hex, sha256, verify_password};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const MAGIC: &[u8] = b"HLGBK1\n";
pub const PBKDF2_ITERATIONS: u32 = 210_000;
pub const DEFAULT_INTERVAL_MINUTES: i64 = 60;
pub const DEFAULT_KEEP_DAILY: i64 = 14;
pub const DEFAULT_KEEP_WEEKLY: i64 = 8;

// ---------- randomness ----------

/// Cryptographic random bytes from the operating system where available:
/// /dev/urandom (Linux/macOS), arc4random_buf (macOS fallback),
/// BCryptGenRandom (Windows). Last-resort fallback mixes time, pid and a
/// counter through SHA-256 and is only reached on exotic platforms.
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut out = vec![0u8; n];
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            if f.read_exact(&mut out).is_ok() { return out; }
        }
    }
    #[cfg(target_os = "macos")]
    {
        extern "C" { fn arc4random_buf(buf: *mut u8, nbytes: usize); }
        unsafe { arc4random_buf(out.as_mut_ptr(), n); }
        return out;
    }
    #[cfg(target_os = "windows")]
    {
        #[link(name = "bcrypt")]
        extern "system" {
            fn BCryptGenRandom(alg: *mut std::ffi::c_void, buf: *mut u8,
                len: u32, flags: u32) -> i32;
        }
        // BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002
        let status = unsafe {
            BCryptGenRandom(std::ptr::null_mut(), out.as_mut_ptr(), n as u32, 2)
        };
        if status == 0 { return out; }
    }
    let mut filled = 0;
    while filled < n {
        let block = sha256(format!("{}:{}:{}", random_token(), now_epoch(), filled).as_bytes());
        let take = (n - filled).min(32);
        out[filled..filled + take].copy_from_slice(&block[..take]);
        filled += take;
    }
    out
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}

fn unhex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i + 1 < bytes.len() {
        let h = std::str::from_utf8(&bytes[i..i + 2]).unwrap_or("");
        out.push(u8::from_str_radix(h, 16).unwrap_or(0));
        i += 2;
    }
    out
}

// ---------- settings ----------

#[derive(Clone, Debug)]
pub struct BackupSettings {
    pub enabled: bool,
    pub interval_minutes: i64,
    pub destination: String,      // folder path (local, synced cloud, network share)
    pub destination_kind: String, // "local" | "synced" | "network"
    pub keep_daily: i64,
    pub keep_weekly: i64,
    pub passphrase_verifier: String, // salted hash only, never the passphrase
    pub last_backup_epoch: i64,
    pub last_status: String,      // "ok" | "failed" | "never" | "needs-passphrase"
    pub last_error: String,
    pub last_snapshot: String,
    pub last_content_hash: String,
    /// Independent local snapshot copy outside any synced folder, so a
    /// sync client mangling/truncating/deleting the synced copy cannot
    /// take the only backup with it.
    pub local_copy_destination: String,
}

impl Default for BackupSettings {
    fn default() -> Self {
        BackupSettings {
            enabled: true, // default on; needs destination + passphrase to run
            interval_minutes: DEFAULT_INTERVAL_MINUTES,
            destination: String::new(),
            destination_kind: "synced".into(),
            keep_daily: DEFAULT_KEEP_DAILY,
            keep_weekly: DEFAULT_KEEP_WEEKLY,
            passphrase_verifier: String::new(),
            last_backup_epoch: 0,
            last_status: "never".into(),
            last_error: String::new(),
            last_snapshot: String::new(),
            last_content_hash: String::new(),
            local_copy_destination: String::new(),
        }
    }
}

impl BackupSettings {
    pub fn from_store(store: &Store) -> BackupSettings {
        let mut s = BackupSettings::default();
        if let Some(v) = store.root.get("backup_settings") {
            s.enabled = !matches!(v.get("enabled"), Some(Json::Bool(false)));
            if v.field_i64("interval_minutes") > 0 {
                s.interval_minutes = v.field_i64("interval_minutes");
            }
            s.destination = v.field("destination").to_string();
            if !v.field("destination_kind").is_empty() {
                s.destination_kind = v.field("destination_kind").to_string();
            }
            if v.field_i64("keep_daily") > 0 { s.keep_daily = v.field_i64("keep_daily"); }
            if v.field_i64("keep_weekly") > 0 { s.keep_weekly = v.field_i64("keep_weekly"); }
            s.passphrase_verifier = v.field("passphrase_verifier").to_string();
            s.last_backup_epoch = v.field_i64("last_backup_epoch");
            if !v.field("last_status").is_empty() {
                s.last_status = v.field("last_status").to_string();
            }
            s.last_error = v.field("last_error").to_string();
            s.last_snapshot = v.field("last_snapshot").to_string();
            s.last_content_hash = v.field("last_content_hash").to_string();
            s.local_copy_destination = v.field("local_copy_destination").to_string();
        }
        s
    }
    pub fn save_to(&self, store: &mut Store) {
        store.root.set("backup_settings", Json::obj(vec![
            ("enabled", Json::Bool(self.enabled)),
            ("interval_minutes", Json::n(self.interval_minutes)),
            ("destination", Json::s(&self.destination)),
            ("destination_kind", Json::s(&self.destination_kind)),
            ("keep_daily", Json::n(self.keep_daily)),
            ("keep_weekly", Json::n(self.keep_weekly)),
            ("passphrase_verifier", Json::s(&self.passphrase_verifier)),
            ("last_backup_epoch", Json::n(self.last_backup_epoch)),
            ("last_status", Json::s(&self.last_status)),
            ("last_error", Json::s(&self.last_error)),
            ("last_snapshot", Json::s(&self.last_snapshot)),
            ("last_content_hash", Json::s(&self.last_content_hash)),
            ("local_copy_destination", Json::s(&self.local_copy_destination)),
        ]));
    }
    pub fn configured(&self) -> bool {
        !self.destination.trim().is_empty() && !self.passphrase_verifier.is_empty()
    }
    pub fn next_due_epoch(&self) -> i64 {
        if self.last_backup_epoch == 0 { 0 }
        else { self.last_backup_epoch + self.interval_minutes.max(1) * 60 }
    }
    /// Plain-language alert for the GUI, or None when healthy. Never silent.
    pub fn alert(&self, passphrase_in_memory: bool, now: i64) -> Option<String> {
        if !self.enabled {
            return Some("Automatic backup is OFF. Legal data is not being backed up.".into());
        }
        if self.destination.trim().is_empty() {
            return Some("Backup is not set up: choose a destination folder \
                (Google Drive / OneDrive / Dropbox synced folder, second drive, \
                or network share) on the Backup page.".into());
        }
        if self.passphrase_verifier.is_empty() {
            return Some("Backup is not set up: set a firm backup passphrase \
                on the Backup page. Without it no encrypted backup can run.".into());
        }
        if !passphrase_in_memory {
            return Some("Backup is paused: an Admin must re-enter the backup \
                passphrase on the Backup page (it is held in memory only, \
                never stored).".into());
        }
        if self.last_status == "failed" {
            return Some(format!("Last backup FAILED: {}. Fix the destination \
                and run a backup now from the Backup page.", self.last_error));
        }
        if self.last_backup_epoch == 0 {
            return Some("No backup has run yet. Run the first backup now \
                from the Backup page.".into());
        }
        if now > self.next_due_epoch() + self.interval_minutes.max(1) * 60 {
            return Some(format!("Backup is overdue. Last successful backup: {}.",
                stamp_of(self.last_backup_epoch)));
        }
        None
    }
}

pub fn stamp_of(epoch: i64) -> String {
    if epoch <= 0 { return "never".into(); }
    let secs = epoch.rem_euclid(86400);
    format!("{} {:02}:{:02} UTC", date_of(epoch), secs / 3600, (secs % 3600) / 60)
}

/// Hash of firm content for on-change detection. Audit and backup
/// settings are excluded so a backup does not itself trigger the next
/// one; the periodic interval still captures audit-only changes.
pub fn content_hash(store: &Store) -> String {
    let mut root = store.root.clone();
    root.set("audit", Json::Arr(vec![]));
    root.set("backup_settings", Json::Null);
    // ID counters move with every audit entry; excluding them stops a
    // backup (which audit-logs itself) triggering the next backup.
    root.set("counters", Json::Null);
    hex(&crate::gost::streebog256(root.to_string_pretty().as_bytes()))
}

/// Scheduled due logic: due when never backed up, when the interval has
/// elapsed, or when content changed since the last snapshot (on-change).
pub fn backup_due(settings: &BackupSettings, now: i64, current_content_hash: &str) -> bool {
    if !settings.enabled || !settings.configured() { return false; }
    if settings.last_backup_epoch == 0 { return true; }
    if now >= settings.next_due_epoch() { return true; }
    !settings.last_content_hash.is_empty()
        && settings.last_content_hash != current_content_hash
}

// ---------- passphrase ----------

pub fn set_passphrase(store: &mut Store, actor: &str, passphrase: &str) -> Result<(), String> {
    store.require_admin(actor)?;
    if passphrase.len() < 12 {
        return Err("backup passphrase must be at least 12 characters".into());
    }
    let mut settings = BackupSettings::from_store(store);
    let salt = hex(&random_bytes(16));
    settings.passphrase_verifier = hash_password(passphrase, &salt);
    settings.save_to(store);
    store.audit(actor, "backup.passphrase_set", "",
        "firm backup passphrase set/changed (verifier only stored)");
    Ok(())
}

pub fn check_passphrase(store: &Store, passphrase: &str) -> bool {
    let settings = BackupSettings::from_store(store);
    !settings.passphrase_verifier.is_empty()
        && verify_password(passphrase, &settings.passphrase_verifier)
}

pub fn configure(store: &mut Store, actor: &str, enabled: bool, interval_minutes: i64,
                 destination: &str, destination_kind: &str,
                 keep_daily: i64, keep_weekly: i64) -> Result<(), String> {
    store.require_admin(actor)?;
    if !["local", "synced", "network"].contains(&destination_kind) {
        return Err("destination kind must be local, synced or network".into());
    }
    if interval_minutes < 5 || interval_minutes > 60 * 24 * 7 {
        return Err("backup interval must be between 5 minutes and 7 days".into());
    }
    if keep_daily < 1 || keep_daily > 365 || keep_weekly < 0 || keep_weekly > 104 {
        return Err("retention out of range (daily 1-365, weekly 0-104)".into());
    }
    let mut settings = BackupSettings::from_store(store);
    settings.enabled = enabled;
    settings.interval_minutes = interval_minutes;
    settings.destination = destination.trim().to_string();
    settings.destination_kind = destination_kind.to_string();
    settings.keep_daily = keep_daily;
    settings.keep_weekly = keep_weekly;
    settings.save_to(store);
    store.audit(actor, "backup.configure", "",
        &format!("enabled={} every {}m to {} ({}) keep {} daily / {} weekly",
            enabled, interval_minutes, destination, destination_kind,
            keep_daily, keep_weekly));
    Ok(())
}

/// Set (or clear) the independent local snapshot copy destination.
pub fn configure_local_copy(store: &mut Store, actor: &str, destination: &str)
    -> Result<(), String> {
    store.require_admin(actor)?;
    let mut settings = BackupSettings::from_store(store);
    if !destination.trim().is_empty()
        && destination.trim() == settings.destination.trim() {
        return Err("the independent local copy must be a different folder                     from the main (synced) destination".into());
    }
    settings.local_copy_destination = destination.trim().to_string();
    settings.save_to(store);
    store.audit(actor, "backup.configure_local_copy", "",
        &format!("independent local copy: {}",
            if destination.trim().is_empty() { "(off)" } else { destination.trim() }));
    Ok(())
}

// ---------- synced-folder detection ----------

/// Detect desktop sync folders (Google Drive, OneDrive, Dropbox) so an
/// Admin can pick one and encrypted archives sync continuously.
pub fn detect_sync_folders() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let mut push = |label: &str, path: PathBuf| {
        if path.is_dir() && !out.iter().any(|(_, p)| p == &path) {
            out.push((label.to_string(), path));
        }
    };
    let home = std::env::var("HOME").ok()
        .or_else(|| std::env::var("USERPROFILE").ok())
        .map(PathBuf::from);
    if let Some(home) = &home {
        for (label, rel) in [
            ("Google Drive", "Google Drive"),
            ("Google Drive", "GoogleDrive"),
            ("OneDrive", "OneDrive"),
            ("Dropbox", "Dropbox"),
        ] {
            push(label, home.join(rel));
        }
        // macOS CloudStorage mounts: GoogleDrive-<account>, OneDrive-<...>
        let cloud = home.join("Library/CloudStorage");
        if let Ok(entries) = std::fs::read_dir(&cloud) {
            for e in entries.flatten() {
                let name = e.file_name().to_string_lossy().to_string();
                if name.starts_with("GoogleDrive") {
                    push("Google Drive", e.path());
                    push("Google Drive (My Drive)", e.path().join("My Drive"));
                } else if name.starts_with("OneDrive") {
                    push("OneDrive", e.path());
                } else if name.starts_with("Dropbox") {
                    push("Dropbox", e.path());
                }
            }
        }
        // Windows OneDrive env vars point straight at the sync root.
        for var in ["OneDrive", "OneDriveCommercial", "OneDriveConsumer"] {
            if let Ok(p) = std::env::var(var) { push("OneDrive", PathBuf::from(p)); }
        }
    }
    out
}

/// Passphrase -> PBKDF2-HMAC-Streebog-256 master key -> separate
/// labelled encryption and MAC subkeys.
fn derive_keys(passphrase: &str, salt: &[u8], iterations: u32) -> ([u8; 32], [u8; 32]) {
    let master = crate::gost::pbkdf2_streebog256(
        passphrase.as_bytes(), salt, iterations, 32);
    let enc = crate::gost::hmac_streebog256(
        &master, &[b"hogg-legal backup encryption key (Kuznyechik)"]);
    let mac = crate::gost::hmac_streebog256(
        &master, &[b"hogg-legal backup MAC key (HMAC-Streebog-256)"]);
    (enc, mac)
}

// ---------- archive format ----------

#[derive(Clone, Debug)]
pub struct SnapshotInfo {
    pub path: PathBuf,
    pub filename: String,
    pub created_epoch: i64,
    pub size_bytes: u64,
    pub archive_streebog256: String,
    pub counts: BTreeMap<String, i64>,
}

fn manifest_counts(store: &Store) -> BTreeMap<String, i64> {
    let mut counts = BTreeMap::new();
    for c in COLLECTIONS { counts.insert(c.to_string(), store.coll(c).len() as i64); }
    counts
}

fn counts_json(counts: &BTreeMap<String, i64>) -> Json {
    let mut m = BTreeMap::new();
    for (k, v) in counts { m.insert(k.clone(), Json::n(*v)); }
    Json::Obj(m)
}

/// Encrypt the whole firm file into an archive byte string.
/// Format: MAGIC | u32be header_len | header JSON | ciphertext | HMAC(32).
/// Header (authenticated, not secret): salt, nonce, iterations, created,
/// plaintext Streebog-256, collection counts manifest.
pub fn encrypt_archive(store: &Store, passphrase: &str, now: i64) -> Result<Vec<u8>, String> {
    if passphrase.is_empty() { return Err("backup passphrase is required".into()); }
    let plaintext = store.root.to_string_pretty().into_bytes();
    let salt = random_bytes(16);
    let nonce_bytes = random_bytes(16);
    let (enc_key, mac_key) = derive_keys(passphrase, &salt, PBKDF2_ITERATIONS);
    let header = Json::obj(vec![
        ("format", Json::s("hogg-legal-backup")),
        ("version", Json::n(1)),
        ("app_version", Json::s(env!("CARGO_PKG_VERSION"))),
        ("created_epoch", Json::n(now)),
        ("created", Json::s(&now_stamp())),
        ("kdf", Json::s("PBKDF2-HMAC-Streebog-256")),
        ("iterations", Json::n(PBKDF2_ITERATIONS as i64)),
        ("salt", Json::s(&hex(&salt))),
        ("nonce", Json::s(&hex(&nonce_bytes))),
        ("cipher", Json::s("Russian GOST: Kuznyechik (GOST R 34.12-2015) CTR + HMAC-Streebog-256 (GOST R 34.11-2012) encrypt-then-MAC")),
        ("plaintext_streebog256", Json::s(&hex(&crate::gost::streebog256(&plaintext)))),
        ("plaintext_bytes", Json::n(plaintext.len() as i64)),
        ("counts", counts_json(&manifest_counts(store))),
        ("copyright", Json::s("Copyright (c) 2027 Matthew Hogg. All rights reserved.")),
    ]);
    let header_bytes = header.to_string_pretty().into_bytes();
    let mut ciphertext = plaintext;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_bytes);
    crate::gost::kuznyechik_ctr(&enc_key, &nonce, &mut ciphertext);
    let mut archive = Vec::new();
    archive.extend_from_slice(MAGIC);
    archive.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    archive.extend_from_slice(&header_bytes);
    archive.extend_from_slice(&ciphertext);
    let tag = crate::gost::hmac_streebog256(&mac_key, &[&archive]);
    archive.extend_from_slice(&tag);
    Ok(archive)
}

/// Decrypt and fully verify an archive: MAC, plaintext hash, JSON parse,
/// all collections present, audit chain intact. Returns the restored
/// store and the header manifest. Wrong passphrase or any tampering is
/// refused before anything is touched.
pub fn decrypt_archive(bytes: &[u8], passphrase: &str) -> Result<(Store, Json), String> {
    if passphrase.is_empty() { return Err("backup passphrase is required".into()); }
    if bytes.len() < MAGIC.len() + 4 + 32 || &bytes[..MAGIC.len()] != MAGIC {
        return Err("not a Hogg Legal backup archive".into());
    }
    let header_len = u32::from_be_bytes(
        [bytes[MAGIC.len()], bytes[MAGIC.len() + 1],
         bytes[MAGIC.len() + 2], bytes[MAGIC.len() + 3]]) as usize;
    let header_start = MAGIC.len() + 4;
    let header_end = header_start + header_len;
    if header_end + 32 > bytes.len() { return Err("backup archive is truncated".into()); }
    let header = Json::parse(
        &String::from_utf8_lossy(&bytes[header_start..header_end]))?;
    if header.field("format") != "hogg-legal-backup" {
        return Err("not a Hogg Legal backup archive".into());
    }
    let salt = unhex(header.field("salt"));
    let nonce_bytes = unhex(header.field("nonce"));
    if salt.len() != 16 || nonce_bytes.len() != 16 {
        return Err("backup header is corrupt".into());
    }
    let iterations = header.field_i64("iterations");
    if iterations < 10_000 || iterations > 2_000_000 {
        return Err("backup header KDF parameters are not acceptable".into());
    }
    let (enc_key, mac_key) = derive_keys(passphrase, &salt, iterations as u32);
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    let expect = crate::gost::hmac_streebog256(&mac_key, &[body]);
    if !ct_eq(&expect, tag) {
        return Err("backup verification failed: wrong passphrase or the \
            archive has been altered".into());
    }
    if header.field_i64("plaintext_bytes") as usize != body.len() - header_end {
        return Err("backup archive is truncated or has extra data                     (length does not match the authenticated header)".into());
    }
    let mut plaintext = body[header_end..].to_vec();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_bytes);
    crate::gost::kuznyechik_ctr(&enc_key, &nonce, &mut plaintext);
    if hex(&crate::gost::streebog256(&plaintext)) != header.field("plaintext_streebog256") {
        return Err("backup integrity check failed: plaintext hash mismatch".into());
    }
    let root = Json::parse(&String::from_utf8_lossy(&plaintext))?;
    // Older backups may predate newer collections; fill them empty
    // rather than refusing a good archive.
    let store = Store::from_root(root);
    if let Some(Json::Obj(expected)) = header.get("counts") {
        for (coll, n) in expected {
            if let Json::Num(n) = n {
                if store.coll(coll).len() as i64 != *n as i64 {
                    return Err(format!(
                        "backup manifest does not reconcile: {} count mismatch", coll));
                }
            }
        }
    }
    store.verify_audit()
        .map_err(|e| format!("backup audit chain does not verify: {}", e))?;
    Ok((store, header))
}

// ---------- snapshot engine ----------

fn snapshot_filename(now: i64, archive_sha: &str) -> String {
    let secs = now.rem_euclid(86400);
    format!("hogg-legal-backup-{}-{:02}{:02}{:02}-{}.hlgbak",
        date_of(now).replace('-', ""), secs / 3600, (secs % 3600) / 60,
        secs % 60, &archive_sha[..8.min(archive_sha.len())])
}

/// Create one encrypted snapshot in the destination folder, write its
/// manifest sidecar, prune by retention, update settings status and
/// audit-log the result. `actor` is an Admin user id, or "system" for
/// the scheduler. On failure the error is recorded in settings and
/// audit-logged before being returned — never silent.
pub fn create_snapshot(store: &mut Store, actor: &str, passphrase: &str, now: i64)
    -> Result<SnapshotInfo, String> {
    if actor != "system" { store.require_admin(actor)?; }
    let mut settings = BackupSettings::from_store(store);
    let result = create_snapshot_inner(store, passphrase, now, &settings);
    match result {
        Ok(info) => {
            settings.last_backup_epoch = now;
            settings.last_status = "ok".into();
            settings.last_error = String::new();
            settings.last_snapshot = info.filename.clone();
            settings.last_content_hash = content_hash(store);
            settings.save_to(store);
            store.audit(actor, "backup.snapshot", "",
                &format!("{} ({} bytes, sha256 {}) to {} ({})",
                    info.filename, info.size_bytes,
                    &info.archive_streebog256[..16], settings.destination,
                    settings.destination_kind));
            // Retention after a successful snapshot; prune failures are
            // audit-logged but do not fail the backup itself.
            match prune_snapshots(Path::new(&settings.destination),
                                  settings.keep_daily, settings.keep_weekly) {
                Ok(removed) if removed > 0 => {
                    store.audit(actor, "backup.retention", "",
                        &format!("pruned {} old snapshot(s), keeping {} daily / {} weekly",
                            removed, settings.keep_daily, settings.keep_weekly));
                }
                Ok(_) => {}
                Err(e) => store.audit(actor, "backup.retention_failed", "", &e),
            }
            Ok(info)
        }
        Err(e) => {
            settings.last_status = "failed".into();
            settings.last_error = e.clone();
            settings.save_to(store);
            store.audit(actor, "backup.failed", "", &e);
            Err(e)
        }
    }
}

fn create_snapshot_inner(store: &Store, passphrase: &str, now: i64,
                         settings: &BackupSettings) -> Result<SnapshotInfo, String> {
    if settings.destination.trim().is_empty() {
        return Err("no backup destination folder is configured".into());
    }
    let dir = PathBuf::from(settings.destination.trim());
    std::fs::create_dir_all(&dir)
        .map_err(|e| format!("cannot create backup destination {}: {}",
            dir.display(), e))?;
    let archive = encrypt_archive(store, passphrase, now)?;
    let archive_sha = hex(&crate::gost::streebog256(&archive));
    let filename = snapshot_filename(now, &archive_sha);
    let path = dir.join(&filename);
    // Write-then-rename so a sync client never uploads a partial archive.
    let tmp = dir.join(format!(".{}.tmp", filename));
    std::fs::write(&tmp, &archive)
        .map_err(|e| format!("cannot write backup to {}: {}", dir.display(), e))?;
    std::fs::rename(&tmp, &path)
        .map_err(|e| format!("cannot finish backup in {}: {}", dir.display(), e))?;
    let counts = manifest_counts(store);
    let manifest = Json::obj(vec![
        ("file", Json::s(&filename)),
        ("created_epoch", Json::n(now)),
        ("created", Json::s(&stamp_of(now))),
        ("archive_streebog256", Json::s(&archive_sha)),
        ("size_bytes", Json::n(archive.len() as i64)),
        ("destination_kind", Json::s(&settings.destination_kind)),
        ("counts", counts_json(&counts)),
        ("note", Json::s("Encrypted Hogg Legal backup. Restore needs the \
            firm backup passphrase; without it this archive cannot be opened.")),
    ]);
    let sidecar = dir.join(format!("{}.manifest.json", filename));
    std::fs::write(&sidecar, manifest.to_string_pretty())
        .map_err(|e| format!("backup written but manifest sidecar failed in {}: {}",
            dir.display(), e))?;
    // Independent local copy outside the synced folder.
    if !settings.local_copy_destination.trim().is_empty() {
        let local = PathBuf::from(settings.local_copy_destination.trim());
        std::fs::create_dir_all(&local).map_err(|e| format!(
            "backup written to {} but independent local copy folder {}              cannot be created: {}", dir.display(), local.display(), e))?;
        let local_tmp = local.join(format!(".{}.tmp", filename));
        std::fs::write(&local_tmp, &archive).map_err(|e| format!(
            "independent local backup copy failed in {}: {}", local.display(), e))?;
        std::fs::rename(&local_tmp, local.join(&filename)).map_err(|e| format!(
            "independent local backup copy failed in {}: {}", local.display(), e))?;
        std::fs::write(local.join(format!("{}.manifest.json", filename)),
            manifest.to_string_pretty()).map_err(|e| format!(
            "independent local backup manifest failed in {}: {}",
            local.display(), e))?;
    }
    Ok(SnapshotInfo {
        path, filename, created_epoch: now,
        size_bytes: archive.len() as u64,
        archive_streebog256: archive_sha, counts,
    })
}

pub fn list_snapshots(dir: &Path) -> Vec<SnapshotInfo> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let path = e.path();
            let name = e.file_name().to_string_lossy().to_string();
            if !name.ends_with(".hlgbak") { continue; }
            let meta = e.metadata().ok();
            let (mut created, mut sha, mut counts) = (0i64, String::new(), BTreeMap::new());
            let sidecar = dir.join(format!("{}.manifest.json", name));
            if let Ok(text) = std::fs::read_to_string(&sidecar) {
                if let Ok(m) = Json::parse(&text) {
                    created = m.field_i64("created_epoch");
                    sha = m.field("archive_streebog256").to_string();
                    if let Some(Json::Obj(c)) = m.get("counts") {
                        for (k, v) in c {
                            if let Json::Num(n) = v { counts.insert(k.clone(), *n as i64); }
                        }
                    }
                }
            }
            if created == 0 {
                if let Some(m) = &meta {
                    if let Ok(t) = m.modified() {
                        created = t.duration_since(std::time::UNIX_EPOCH)
                            .map(|d| d.as_secs() as i64).unwrap_or(0);
                    }
                }
            }
            out.push(SnapshotInfo {
                path, filename: name, created_epoch: created,
                size_bytes: meta.map(|m| m.len()).unwrap_or(0),
                archive_streebog256: sha, counts,
            });
        }
    }
    out.sort_by(|a, b| b.created_epoch.cmp(&a.created_epoch)
        .then(b.filename.cmp(&a.filename)));
    out
}

/// Retention: keep the newest snapshot of each of the last `keep_daily`
/// days, plus the newest snapshot of each of `keep_weekly` older weeks.
/// Everything else (archive + sidecar) is deleted. Returns removals.
pub fn prune_snapshots(dir: &Path, keep_daily: i64, keep_weekly: i64)
    -> Result<usize, String> {
    let snapshots = list_snapshots(dir); // newest first
    let mut keep: Vec<String> = Vec::new();
    let mut days_seen: Vec<i64> = Vec::new();
    for s in &snapshots {
        let day = s.created_epoch.div_euclid(86400);
        if (days_seen.len() as i64) < keep_daily && !days_seen.contains(&day) {
            days_seen.push(day);
            keep.push(s.filename.clone());
        }
    }
    // Always keep the single newest snapshot even under odd clocks.
    if let Some(newest) = snapshots.first() {
        if !keep.contains(&newest.filename) { keep.push(newest.filename.clone()); }
    }
    let mut weeks_seen: Vec<i64> = Vec::new();
    for s in &snapshots {
        if keep.contains(&s.filename) { continue; }
        let week = s.created_epoch.div_euclid(86400 * 7);
        if (weeks_seen.len() as i64) < keep_weekly && !weeks_seen.contains(&week) {
            weeks_seen.push(week);
            keep.push(s.filename.clone());
        }
    }
    let mut removed = 0;
    for s in &snapshots {
        if keep.contains(&s.filename) { continue; }
        std::fs::remove_file(&s.path)
            .map_err(|e| format!("cannot prune {}: {}", s.filename, e))?;
        let _ = std::fs::remove_file(dir.join(format!("{}.manifest.json", s.filename)));
        removed += 1;
    }
    Ok(removed)
}

/// Detect sync-client conflict copies in a backup folder. A conflicted
/// replica is not a backup; these files need human attention.
pub fn sync_conflicts(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let lower = name.to_lowercase();
            if lower.contains("conflict") || lower.contains("conflicted")
                || lower.contains("(copy") || lower.ends_with(".tmp") {
                out.push(name);
            }
        }
    }
    out.sort();
    out
}

/// If a manifest sidecar sits beside the archive, the archive bytes must
/// match its recorded size and Streebog-256 hash. This catches a sync
/// client truncating, mangling or half-syncing the archive before any
/// restore is attempted. No sidecar: the archive MAC still protects it.
pub fn verify_sidecar(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let sidecar = PathBuf::from(format!("{}.manifest.json", path.display()));
    if !sidecar.exists() { return Ok(()); }
    let text = std::fs::read_to_string(&sidecar)
        .map_err(|e| format!("cannot read backup manifest {}: {}",
            sidecar.display(), e))?;
    let manifest = Json::parse(&text)?;
    if manifest.field_i64("size_bytes") as usize != bytes.len() {
        return Err("backup archive size does not match its manifest                     sidecar: the synced copy may be truncated or                     half-synced. Use the independent local copy.".into());
    }
    let hash = hex(&crate::gost::streebog256(bytes));
    if hash != manifest.field("archive_streebog256") {
        return Err("backup archive hash does not match its manifest                     sidecar: the synced copy may have been mangled by a                     sync client. Use the independent local copy.".into());
    }
    Ok(())
}

fn read_snapshot(path: &Path) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path)
        .map_err(|e| format!("cannot read backup {}: {}", path.display(), e))?;
    verify_sidecar(path, &bytes)?;
    Ok(bytes)
}

/// Verify a snapshot end-to-end (MAC, hash, collections, audit chain)
/// without touching live data. Audit-logged.
pub fn verify_snapshot(store: &mut Store, actor: &str, path: &Path, passphrase: &str)
    -> Result<Json, String> {
    if actor != "system" { store.require_admin(actor)?; }
    match read_snapshot(path).and_then(|b| decrypt_archive(&b, passphrase)) {
        Ok((restored, header)) => {
            let audit_entries = restored.verify_audit().unwrap_or(0);
            store.audit(actor, "backup.verify", "",
                &format!("{} verified: {} cases, {} documents, audit {} entries",
                    path.file_name().map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default(),
                    restored.coll("matters").len(),
                    restored.coll("documents").len(), audit_entries));
            Ok(header)
        }
        Err(e) => {
            store.audit(actor, "backup.verify_failed", "", &e);
            Err(e)
        }
    }
}

/// Restore drill: decrypt to a scratch store, verify counts and hashes,
/// report what would come back. Live data is not touched.
pub fn restore_drill(store: &mut Store, actor: &str, path: &Path, passphrase: &str)
    -> Result<Json, String> {
    store.require_admin(actor)?;
    let bytes = read_snapshot(path)?;
    let (restored, header) = decrypt_archive(&bytes, passphrase).map_err(|e| {
        store.audit(actor, "backup.drill_failed", "", &e);
        e
    })?;
    let report = Json::obj(vec![
        ("file", Json::s(&path.file_name()
            .map(|n| n.to_string_lossy().to_string()).unwrap_or_default())),
        ("created", Json::s(header.field("created"))),
        ("counts", counts_json(&manifest_counts(&restored))),
        ("audit_entries", Json::n(restored.verify_audit().unwrap_or(0) as i64)),
        ("result", Json::s("drill passed: archive decrypts, hashes match, \
            audit chain intact, live data untouched")),
    ]);
    store.audit(actor, "backup.drill", "",
        &format!("{} drill passed ({} cases)",
            report.field("file"), restored.coll("matters").len()));
    Ok(report)
}

/// One-click restore: verify fully before overwriting anything, keep the
/// current backup settings (destination/passphrase verifier) so sync
/// continues after restore, then audit-log in the restored firm file.
pub fn restore_snapshot(store: &mut Store, actor: &str, path: &Path, passphrase: &str)
    -> Result<Json, String> {
    store.require_admin(actor)?;
    let bytes = read_snapshot(path)?;
    let (mut restored, header) = decrypt_archive(&bytes, passphrase).map_err(|e| {
        store.audit(actor, "backup.restore_failed", "", &e);
        e
    })?;
    let current_settings = BackupSettings::from_store(store);
    let mut settings = BackupSettings::from_store(&restored);
    // Preserve live destination/passphrase so backup/sync never stops.
    settings.destination = current_settings.destination.clone();
    settings.destination_kind = current_settings.destination_kind.clone();
    settings.passphrase_verifier = current_settings.passphrase_verifier.clone();
    settings.enabled = current_settings.enabled;
    settings.interval_minutes = current_settings.interval_minutes;
    settings.keep_daily = current_settings.keep_daily;
    settings.keep_weekly = current_settings.keep_weekly;
    settings.last_status = "ok".into();
    settings.last_error = String::new();
    settings.save_to(&mut restored);
    let live = store.clone();
    let (holds, walls) = restored.reapply_holds_and_walls(&live);
    restored.at_rest_passphrase = live.at_rest_passphrase.clone();
    restored.disk_hash = live.disk_hash.clone();
    restored.disk_path = live.disk_path.clone();
    let counts = manifest_counts(&restored);
    *store = restored;
    store.audit(actor, "backup.restore", "",
        &format!("restored from {} created {} ({} cases, {} documents;                   {} legal hold(s) and {} ethical wall(s) re-applied)",
            path.file_name().map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default(),
            header.field("created"),
            counts.get("matters").copied().unwrap_or(0),
            counts.get("documents").copied().unwrap_or(0), holds, walls));
    Ok(header)
}

/// Scheduler tick used by the GUI server thread and CLI: if due and a
/// passphrase is available, snapshot now. Returns Some(result) when a
/// backup ran. Status/alerts live in settings; failures audit-logged.
pub fn scheduler_tick(store: &mut Store, passphrase: Option<&str>, now: i64)
    -> Option<Result<SnapshotInfo, String>> {
    let settings = BackupSettings::from_store(store);
    if !settings.enabled || !settings.configured() { return None; }
    let passphrase = passphrase?;
    if !backup_due(&settings, now, &content_hash(store)) { return None; }
    Some(create_snapshot(store, "system", passphrase, now))
}
