//! Backup/sync tests: Russian GOST encryption (Kuznyechik + Streebog),
//! round-trip, wrong passphrase, tamper, retention, due logic,
//! synced-folder destination, Admin-only enforcement.
use hogg_legal::backup::*;
use hogg_legal::model::Store;
use std::path::PathBuf;

const PASS: &str = "firm-backup-passphrase-1";

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "hogg-legal-backup-test-{}-{}", std::process::id(), tag));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn firm_with_backup(tag: &str) -> (Store, String, String, PathBuf) {
    let dir = temp_dir(tag);
    let mut store = Store::empty();
    let admin = store.create_user("", "Admin", "admin@firm.example", "Admin",
        "admin-password-1", "", 0).unwrap();
    let lawyer = store.create_user(&admin, "Lawyer", "lawyer@firm.example",
        "Lawyer", "lawyer-password-1", "", 35000).unwrap();
    let partner = store.create_user(&admin, "Partner", "partner@firm.example",
        "Partner", "partner-password-1", "", 45000).unwrap();
    let client = store.create_client(&partner, "Acme Pty Ltd", "company",
        "acme@example.com", "", "", "").unwrap();
    store.create_matter(&partner, &client, "Secret takeover advice",
        "Corporate", "", "NSW", "Gamma Ltd", "Acme Pty Ltd; Gamma Ltd", "").unwrap();
    set_passphrase(&mut store, &admin, PASS).unwrap();
    configure(&mut store, &admin, true, 60, &dir.display().to_string(),
        "synced", 14, 8).unwrap();
    (store, admin, lawyer, dir)
}

#[test]
fn backup_restore_round_trip_and_drill() {
    let (mut store, admin, _lawyer, dir) = firm_with_backup("roundtrip");
    let info = create_snapshot(&mut store, &admin, PASS, 1_800_000_000).unwrap();
    assert!(info.path.exists());
    assert_eq!(list_snapshots(&dir).len(), 1);
    // Manifest sidecar exists and names the GOST hash.
    let sidecar = std::fs::read_to_string(
        dir.join(format!("{}.manifest.json", info.filename))).unwrap();
    assert!(sidecar.contains("archive_streebog256"));
    // Verify + drill do not touch live data.
    let before = store.coll("matters").len();
    verify_snapshot(&mut store, &admin, &info.path, PASS).unwrap();
    let report = restore_drill(&mut store, &admin, &info.path, PASS).unwrap();
    assert_eq!(report.get("counts").unwrap().field_i64("matters"), 1);
    assert_eq!(store.coll("matters").len(), before);
    // Audit trail covers snapshot/verify/drill (checked before restore,
    // which replaces the firm file with the snapshot's audit chain).
    let actions: Vec<String> = store.coll("audit").iter()
        .map(|a| a.field("action").to_string()).collect();
    for expected in ["backup.snapshot", "backup.verify", "backup.drill"] {
        assert!(actions.iter().any(|a| a == expected), "missing {}", expected);
    }
    // Damage live data, then restore brings it back.
    store.root.set("matters", hogg_legal::json::Json::Arr(vec![]));
    assert_eq!(store.coll("matters").len(), 0);
    restore_snapshot(&mut store, &admin, &info.path, PASS).unwrap();
    assert_eq!(store.coll("matters").len(), 1);
    // Backup settings survive restore so sync continues.
    let s = BackupSettings::from_store(&store);
    assert_eq!(s.destination, dir.display().to_string());
    assert!(check_passphrase(&store, PASS));
    let actions: Vec<String> = store.coll("audit").iter()
        .map(|a| a.field("action").to_string()).collect();
    assert!(actions.iter().any(|a| a == "backup.restore"));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn wrong_passphrase_and_tamper_fail_closed() {
    let (mut store, admin, _l, dir) = firm_with_backup("tamper");
    let info = create_snapshot(&mut store, &admin, PASS, 1_800_000_000).unwrap();
    let bytes = std::fs::read(&info.path).unwrap();
    // Wrong passphrase refused.
    assert!(decrypt_archive(&bytes, "wrong-passphrase-123").is_err());
    assert!(verify_snapshot(&mut store, &admin, &info.path,
        "wrong-passphrase-123").is_err());
    // Tampered ciphertext refused.
    let mut bad = bytes.clone();
    let mid = bad.len() / 2;
    bad[mid] ^= 0xff;
    assert!(decrypt_archive(&bad, PASS).is_err());
    // Tampered header refused.
    let mut bad2 = bytes.clone();
    bad2[20] ^= 0x01;
    assert!(decrypt_archive(&bad2, PASS).is_err());
    // Tampered MAC tag refused.
    let mut bad3 = bytes.clone();
    let last = bad3.len() - 1;
    bad3[last] ^= 0x01;
    assert!(decrypt_archive(&bad3, PASS).is_err());
    // Truncated refused.
    assert!(decrypt_archive(&bytes[..bytes.len() - 10], PASS).is_err());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn synced_folder_archive_is_ciphertext_only() {
    let (mut store, admin, _l, dir) = firm_with_backup("ciphertext");
    let info = create_snapshot(&mut store, &admin, PASS, 1_800_000_000).unwrap();
    let bytes = std::fs::read(&info.path).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains("Secret takeover advice"));
    assert!(!text.contains("Acme Pty Ltd"));
    assert!(!text.contains(PASS));
    // Header honestly names the Russian GOST construction.
    assert!(text.contains("Kuznyechik"));
    assert!(text.contains("Streebog"));
    // Passphrase itself is never stored in the firm file.
    assert!(!store.root.to_string_pretty().contains(PASS));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn retention_pruning_keeps_daily_and_weekly() {
    let (mut store, admin, _l, dir) = firm_with_backup("retention");
    configure(&mut store, &admin, true, 60, &dir.display().to_string(),
        "synced", 2, 1).unwrap();
    let day = 86_400i64;
    let base = 1_800_000_000i64;
    // Snapshots on days 0, 1, 2 (same week) and day 10 (later week).
    // create_snapshot prunes after each write.
    for offset in [0, day, 2 * day, 10 * day] {
        create_snapshot(&mut store, &admin, PASS, base + offset).unwrap();
    }
    let kept = list_snapshots(&dir);
    // Keep newest 2 days (day10, day2) + 1 weekly from remaining (day1 or day0).
    assert_eq!(kept.len(), 3, "kept: {:?}", kept.iter().map(|k| &k.filename).collect::<Vec<_>>());
    assert!(kept.iter().any(|k| k.created_epoch == base + 10 * day));
    assert!(kept.iter().any(|k| k.created_epoch == base + 2 * day));
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn scheduled_due_logic() {
    let (mut store, admin, _l, dir) = firm_with_backup("due");
    let now = 1_800_000_000i64;
    let s = BackupSettings::from_store(&store);
    assert!(backup_due(&s, now, &content_hash(&store)), "never backed up = due");
    create_snapshot(&mut store, &admin, PASS, now).unwrap();
    let s = BackupSettings::from_store(&store);
    assert!(!backup_due(&s, now + 60, &content_hash(&store)),
        "fresh backup, no change = not due: last={} current={} next_due={}",
        s.last_content_hash, content_hash(&store), s.next_due_epoch());
    assert!(backup_due(&s, now + 3601, &content_hash(&store)),
        "interval elapsed = due");
    // On-change: new client changes content hash before interval.
    let partner = store.coll("users").iter()
        .find(|u| u.field("role") == "Partner").unwrap().field("id").to_string();
    store.create_client(&partner, "New Client", "company", "", "", "", "").unwrap();
    assert!(backup_due(&s, now + 60, &content_hash(&store)),
        "content changed = due");
    // Disabled = never due; scheduler tick respects it.
    configure(&mut store, &admin, false, 60, &dir.display().to_string(),
        "synced", 14, 8).unwrap();
    let s = BackupSettings::from_store(&store);
    assert!(!backup_due(&s, now + 999_999, &content_hash(&store)));
    assert!(scheduler_tick(&mut store, Some(PASS), now + 999_999).is_none());
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn backup_is_admin_only() {
    let (mut store, _admin, lawyer, dir) = firm_with_backup("adminonly");
    assert!(set_passphrase(&mut store, &lawyer, "another-passphrase-1").is_err());
    assert!(configure(&mut store, &lawyer, true, 60, "/tmp/x", "local", 14, 8).is_err());
    assert!(create_snapshot(&mut store, &lawyer, PASS, 1_800_000_000).is_err());
    let admin = store.coll("users").iter()
        .find(|u| u.field("role") == "Admin").unwrap().field("id").to_string();
    let info = create_snapshot(&mut store, &admin, PASS, 1_800_000_000).unwrap();
    assert!(restore_snapshot(&mut store, &lawyer, &info.path, PASS).is_err());
    assert!(restore_drill(&mut store, &lawyer, &info.path, PASS).is_err());
    std::fs::remove_dir_all(&dir).ok();
}
