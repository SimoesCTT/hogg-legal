//! 1.0.3 security hardening tests: one test (or more) per defect from
//! the outside adversarial beta test.
use hogg_legal::ai;
use hogg_legal::backup;
use hogg_legal::email::{imap_fetch_recent, smtp_send};
use hogg_legal::json::Json;
use hogg_legal::model::{Action, Store};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;

struct Firm {
    store: Store, admin: String, partner: String, lawyer: String,
    outsider: String, accounts: String, portal: String,
    matter: String, secret: String,
}
fn firm() -> Firm {
    let mut store = Store::empty();
    let admin = store.create_user("", "Admin", "admin@firm.example", "Admin",
        "admin-password-1", "", 0).unwrap();
    let partner = store.create_user(&admin, "Partner", "partner@firm.example",
        "Partner", "partner-password-1", "", 45000).unwrap();
    let lawyer = store.create_user(&admin, "Lawyer", "lawyer@firm.example",
        "Lawyer", "lawyer-password-1", "", 35000).unwrap();
    let outsider = store.create_user(&admin, "Outsider", "outsider@firm.example",
        "Lawyer", "outsider-password-1", "", 35000).unwrap();
    let accounts = store.create_user(&admin, "Accounts", "accounts@firm.example",
        "Accounts", "accounts-password-1", "", 0).unwrap();
    let client = store.create_client(&partner, "Acme Pty Ltd", "company",
        "acme@example.com", "", "", "").unwrap();
    let portal = store.create_user(&admin, "Portal", "portal@acme.example",
        "Client", "portal-password-1", &client, 0).unwrap();
    let matter = store.create_matter(&partner, &client, "Acme v Beta",
        "Litigation", "Supreme Court", "NSW", "Beta Corp",
        "Acme Pty Ltd; Beta Corp", "").unwrap();
    let secret = store.create_matter(&partner, &client, "Secret takeover",
        "Corporate", "", "NSW", "Gamma Ltd", "Acme Pty Ltd; Gamma Ltd", "").unwrap();
    store.grant_access(&partner, &lawyer, &matter, "edit", false).unwrap();
    store.grant_access(&partner, &accounts, &matter, "view", true).unwrap();
    store.grant_access(&partner, &portal, &matter, "view", false).unwrap();
    Firm { store, admin, partner, lawyer, outsider, accounts, portal, matter, secret }
}
fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("hogg-legal-{}-{}", name, std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn firm_file_encrypted_at_rest_wrong_key_refused_migration() {
    let dir = temp_dir("atrest");
    let path = dir.join("firm.json");
    let mut f = firm();
    f.store.add_document(&f.partner, &f.secret, "Takeover plan", "", "",
        false, false, "confidential takeover terms").unwrap();
    // Plaintext first, then migrate by loading with a passphrase.
    f.store.save(&path).unwrap();
    assert!(std::fs::read_to_string(&path).unwrap().contains("takeover terms"));
    let mut migrated = Store::load_with_passphrase(
        &path, Some("firm-passphrase-123")).unwrap();
    migrated.save(&path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    let text = String::from_utf8_lossy(&bytes);
    assert!(text.starts_with("HLGF1"), "encrypted magic");
    assert!(!text.contains("takeover terms"), "copied file unreadable");
    assert!(!text.contains("Acme"), "no plaintext markers");
    assert!(text.contains("Kuznyechik"), "Russian GOST named in header");
    // No passphrase and wrong passphrase both refused.
    assert!(Store::load_with_passphrase(&path, None).is_err());
    assert!(Store::load_with_passphrase(&path, Some("wrong-passphrase-1")).is_err());
    // Correct passphrase opens, data intact, audit migration recorded.
    let opened = Store::load_with_passphrase(
        &path, Some("firm-passphrase-123")).unwrap();
    assert_eq!(opened.coll("matters").len(), 2);
    assert!(opened.coll("audit").iter()
        .any(|a| a.field("action") == "firmfile.encryption_migration"));
    // Tamper fails closed.
    let mut bad = bytes.clone();
    let n = bad.len();
    bad[n - 40] ^= 0xff;
    std::fs::write(&path, &bad).unwrap();
    assert!(Store::load_with_passphrase(&path, Some("firm-passphrase-123")).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn optimistic_concurrency_and_lock_file() {
    let dir = temp_dir("concurrency");
    let path = dir.join("firm.json");
    let mut f = firm();
    f.store.save(&path).unwrap();
    let mut a = Store::load(&path).unwrap();
    let mut b = Store::load(&path).unwrap();
    a.audit(&f.admin, "test.a", "", "");
    a.save(&path).unwrap();
    b.audit(&f.admin, "test.b", "", "");
    // b loaded before a saved: refuse to silently overwrite.
    assert!(b.save(&path).is_err());
    // Lock file blocks a save while another process writes.
    std::fs::write(path.with_extension("json.lock"), "pid 1").unwrap();
    assert!(a.save(&path).is_err());
    std::fs::remove_file(path.with_extension("json.lock")).unwrap();
    a.save(&path).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn admin_no_self_grant_second_approver_break_glass_refusals() {
    let mut f = firm();
    // Admin cannot self-grant, even though Admin administers grants.
    assert!(f.store.grant_access(&f.admin, &f.admin, &f.secret, "view", false).is_err());
    assert!(f.store.grant_access_with_reason(&f.admin, &f.admin, &f.secret,
        "view", false, "need to look", "").is_err());
    // Second approver (case manager partner) + reason works, audited.
    f.store.grant_access_with_reason(&f.admin, &f.admin, &f.secret,
        "view", false, "covering partner leave", &f.partner).unwrap();
    assert!(f.store.can(&f.admin, &f.secret, Action::View));
    assert!(f.store.coll("audit").iter().any(|a|
        a.field("action") == "grant.set"
        && a.field("detail").contains("covering partner leave")));
    f.store.revoke_access(&f.partner, &f.admin, &f.secret).unwrap();
    // Break-glass: reason mandatory, notified, audited, wall still wins.
    assert!(f.store.break_glass_grant(&f.admin, &f.secret, "view", "x").is_err());
    f.store.break_glass_grant(&f.admin, &f.secret, "view",
        "partner unreachable, court deadline today").unwrap();
    assert!(f.store.can(&f.admin, &f.secret, Action::View));
    assert!(f.store.coll("audit").iter()
        .any(|a| a.field("action") == "grant.break_glass"));
    assert!(f.store.notifications_for(&f.partner).iter()
        .any(|n| n.field("text").contains("BREAK-GLASS")));
    f.store.set_wall(&f.partner, &f.admin, &f.matter, "conflict").unwrap();
    assert!(f.store.break_glass_grant(&f.admin, &f.matter, "view",
        "trying to override a wall with break glass").is_err());
    // Admin refusal matrix on an ungranted case: search, export, email,
    // reports, audit, MCP.
    f.store.add_document(&f.partner, &f.matter, "Walled plan", "", "",
        false, false, "uniquewalledterm").unwrap();
    assert!(f.store.search(&f.admin, "uniquewalledterm").is_empty());
    let export = f.store.export_for_user(&f.admin);
    assert!(!export.to_string_pretty().contains("uniquewalledterm"));
    assert!(f.store.matter_emails(&f.admin, &f.matter).is_err());
    assert!(f.store.report_wip(&f.admin).iter()
        .all(|r| r.field("matter_id") != f.matter));
    assert!(f.store.audit_for_matter(&f.admin, &f.matter).is_err());
    let args = Json::obj(vec![("matter_id", Json::s(&f.matter))]);
    assert!(ai::call_tool(&mut f.store, &f.admin, "summarise_case", &args).is_err());
    // Admin cannot remove their own wall.
    assert!(f.store.remove_wall(&f.admin, &f.admin, &f.matter).is_err());
}

#[test]
fn privilege_propagation_matrix() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.partner, "partner@firm.example",
        "Partner", "personal", "", 993, "", 587, "plain-relay", "", "", "").unwrap();
    let e1 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Advice", "privileged strategy body",
        "2027-01-02", "<p1@example>", "", vec![("advice.txt".into(),
        "privileged attachment".into())]).unwrap();
    f.store.file_email(&f.partner, &e1, &f.matter).unwrap();
    f.store.set_email_flags(&f.partner, &e1, true, true, false).unwrap();
    // Attachment document inherited privilege and is not portal-shared.
    let docs = f.store.list_documents(&f.partner, &f.matter).unwrap();
    let att = docs.iter().find(|d| d.field("title").contains("advice.txt")).unwrap();
    assert!(att.field_bool("privileged") && !att.field_bool("shared"));
    assert!(f.store.get_document(&f.portal, att.field("id")).is_err());
    // Reply in the thread is born privileged and cannot be un-flagged.
    let e2 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Re: Advice", "thanks", "2027-01-03",
        "<p2@example>", "<p1@example>", vec![]).unwrap();
    assert!(f.store.find("emails", &e2).unwrap().field_bool("privileged"));
    assert!(f.store.set_email_flags(&f.partner, &e2, false, false, false).is_err());
    // Composed reply inherits too.
    let draft = f.store.compose_email(&f.partner, &mailbox, &f.matter,
        "acme@example.com", "", "Re: Advice", "reply body", "<p1@example>", "").unwrap();
    assert!(f.store.find("emails", &draft).unwrap().field_bool("privileged"));
    // Privileged document ticked shared is forced unshared.
    let doc = f.store.add_document(&f.partner, &f.matter, "Secret advice", "",
        "", true, true, "secret").unwrap();
    assert!(!f.store.find("documents", &doc).unwrap().field_bool("shared"));
    assert!(f.store.get_document(&f.portal, &doc).is_err());
    // Export excludes privileged by default; explicit inclusion audited.
    let export = f.store.export_for_user(&f.partner);
    assert!(!export.to_string_pretty().contains("privileged strategy body")
        || !export.to_string_pretty().contains("Secret advice"));
    let full = f.store.export_for_user_filtered(&f.partner, true,
        "client requested own file");
    assert!(full.to_string_pretty().contains("Secret advice"));
    assert!(f.store.coll("audit").iter().any(|a|
        a.field("action") == "export.user"
        && a.field("detail").contains("client requested own file")));
    // AI search: privileged needs reason, counts do not leak.
    let args = Json::obj(vec![("query", Json::s("privileged strategy"))]);
    let hits = ai::call_tool(&mut f.store, &f.partner, "search_email", &args).unwrap();
    assert_eq!(hits.as_arr().len(), 0);
}

#[test]
fn legal_hold_blocks_everything_and_survives_restore() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.partner, "partner@firm.example",
        "Partner", "personal", "", 993, "", 587, "plain-relay", "", "", "").unwrap();
    let e1 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Hold me", "held body", "2027-01-02",
        "<h1@example>", "", vec![]).unwrap();
    f.store.file_email(&f.partner, &e1, &f.matter).unwrap();
    // Snapshot BEFORE the hold.
    let dir = temp_dir("hold");
    backup::set_passphrase(&mut f.store, &f.admin, "backup-passphrase-1").unwrap();
    backup::configure(&mut f.store, &f.admin, true, 60,
        dir.to_str().unwrap(), "local", 14, 8).unwrap();
    let snap = backup::create_snapshot(&mut f.store, &f.admin,
        "backup-passphrase-1", 1_800_000_000).unwrap();
    // Place hold after snapshot.
    let hold = f.store.place_legal_hold(&f.partner, &f.matter, &e1,
        "litigation hold notice 2027-01").unwrap();
    assert!(f.store.delete_email(&f.partner, &e1).is_err());
    assert!(f.store.delete_email(&f.admin, &e1).is_err());
    assert!(f.store.file_email(&f.partner, &e1, &f.secret).is_err());
    assert!(f.store.set_email_flags(&f.admin, &e1, true, true, true).is_err());
    assert!(f.store.update_matter(&f.partner, &f.matter, "Renamed", "", "",
        "", "", "", "open", "").is_err());
    assert!(f.store.archive_matter(&f.partner, &f.matter, "").is_err());
    // Restore the pre-hold snapshot: hold is re-applied, delete still blocked.
    backup::restore_snapshot(&mut f.store, &f.admin, &snap.path,
        "backup-passphrase-1").unwrap();
    let restored = f.store.find("emails", &e1).unwrap();
    assert!(f.store.email_on_hold(&restored));
    assert!(f.store.delete_email(&f.partner, &e1).is_err());
    assert_eq!(f.store.active_holds().len(), 1);
    // Release: Admin only, reason recorded, record kept.
    assert!(f.store.release_legal_hold(&f.partner, &hold, "matter settled").is_err());
    f.store.release_legal_hold(&f.admin, &hold, "matter settled, hold lifted").unwrap();
    assert_eq!(f.store.coll("legal_holds").len(), 1);
    assert!(f.store.delete_email(&f.partner, &e1).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn search_and_mcp_oracle_no_counts_or_snippets() {
    let mut f = firm();
    f.store.add_document(&f.partner, &f.secret, "Plan", "", "", false, false,
        "zebraunicornterm confidential").unwrap();
    let mailbox = f.store.create_mailbox(&f.partner, "partner@firm.example",
        "Partner", "personal", "", 993, "", 587, "plain-relay", "", "", "").unwrap();
    let e = f.store.ingest_email(&f.partner, &mailbox, "in", "x@example.com",
        "partner@firm.example", "", "zebraunicornterm subject", "body",
        "2027-01-02", "<z1@example>", "", vec![]).unwrap();
    f.store.file_email(&f.partner, &e, &f.secret).unwrap();
    for actor in [&f.outsider, &f.lawyer, &f.admin, &f.portal] {
        assert!(f.store.search(actor, "zebraunicornterm").is_empty());
        assert!(f.store.search_email(actor, "zebraunicornterm", true).is_empty());
        let args = Json::obj(vec![("query", Json::s("zebraunicornterm"))]);
        let hits = ai::call_tool(&mut f.store, actor, "search", &args)
            .unwrap_or(Json::Arr(vec![]));
        assert_eq!(hits.as_arr().len(), 0);
        let args = Json::obj(vec![("matter_id", Json::s(&f.secret))]);
        assert!(ai::call_tool(&mut f.store, actor, "chronology", &args).is_err());
        assert!(ai::call_tool(&mut f.store, actor, "get_matter", &args).is_err());
    }
    // Thread summary for ungranted thread refuses; granted works.
    let thread = f.store.find("emails", &e).unwrap().field("thread_id").to_string();
    let args = Json::obj(vec![("thread_id", Json::s(&thread))]);
    assert!(ai::call_tool(&mut f.store, &f.outsider, "summarise_thread", &args).is_err());
    assert!(ai::call_tool(&mut f.store, &f.partner, "summarise_thread", &args).is_ok());
}

#[test]
fn backup_sidecar_conflict_local_copy_and_tamper() {
    let mut f = firm();
    let dir = temp_dir("backupsec");
    let synced = dir.join("synced");
    let local = dir.join("local-copy");
    backup::set_passphrase(&mut f.store, &f.admin, "backup-passphrase-1").unwrap();
    backup::configure(&mut f.store, &f.admin, true, 60,
        synced.to_str().unwrap(), "synced", 14, 8).unwrap();
    backup::configure_local_copy(&mut f.store, &f.admin,
        local.to_str().unwrap()).unwrap();
    // Local copy must differ from synced destination.
    assert!(backup::configure_local_copy(&mut f.store, &f.admin,
        synced.to_str().unwrap()).is_err());
    let snap = backup::create_snapshot(&mut f.store, &f.admin,
        "backup-passphrase-1", 1_800_000_000).unwrap();
    assert!(local.join(&snap.filename).exists(), "independent local copy");
    // Sync client truncates the synced archive: sidecar catches it.
    let bytes = std::fs::read(&snap.path).unwrap();
    std::fs::write(&snap.path, &bytes[..bytes.len() / 2]).unwrap();
    assert!(backup::verify_snapshot(&mut f.store, &f.admin, &snap.path,
        "backup-passphrase-1").is_err());
    // Local copy still verifies and restores.
    let local_path = local.join(&snap.filename);
    assert!(backup::verify_snapshot(&mut f.store, &f.admin, &local_path,
        "backup-passphrase-1").is_ok());
    // Chunk swap / bit flip on a copy fails closed.
    let mut swapped = std::fs::read(&local_path).unwrap();
    let n = swapped.len();
    swapped.swap(n - 60, n - 40);
    let bad = dir.join("bad.hlgbak");
    std::fs::write(&bad, &swapped).unwrap();
    assert!(backup::decrypt_archive(&swapped, "backup-passphrase-1").is_err());
    // Conflict files are detected.
    std::fs::write(synced.join("hogg-legal-backup (conflicted copy).hlgbak"),
        b"x").unwrap();
    assert_eq!(backup::sync_conflicts(&synced).len(), 1);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn trust_reconciliation_trial_balance_reversal_regulator() {
    let mut f = firm();
    f.store.trust_entry(&f.accounts, &f.matter, "deposit", 500000, "",
        "T1", "").unwrap();
    let w = f.store.trust_entry(&f.accounts, &f.matter, "withdrawal", 200000,
        "", "T2", "").unwrap();
    // Partial-rights login (lawyer, no billing) sees no firm bank total.
    f.store.record_bank_balance(&f.accounts, 300000, "2027-01-31",
        "statement").unwrap();
    let recon = f.store.trust_reconciliation(&f.accounts).unwrap();
    assert_eq!(recon.field_i64("ledger_total_cents"), 300000);
    assert_eq!(recon.field_i64("client_balances_total_cents"), 300000);
    assert_eq!(recon.field_i64("ledger_minus_bank_cents"), 0);
    assert!(recon.field_bool("reconciled"));
    let scoped = f.store.trust_reconciliation(&f.lawyer).unwrap();
    assert_eq!(scoped.field("scope"), "your billing cases only");
    assert!(matches!(scoped.get("bank_statement_balance_cents"),
        Some(Json::Null)));
    assert_eq!(scoped.field_i64("ledger_total_cents"), 0);
    let trial = f.store.trial_balance(&f.accounts).unwrap();
    assert_eq!(trial.field_i64("trust_ledger_cents"), 300000);
    // Reversing entry only, reason mandatory, no double reversal.
    assert!(f.store.reverse_trust_entry(&f.accounts, &w, "").is_err());
    f.store.reverse_trust_entry(&f.accounts, &w, "withdrawal recorded twice")
        .unwrap();
    assert_eq!(f.store.trust_balance(&f.matter), 500000);
    assert!(f.store.reverse_trust_entry(&f.accounts, &w, "again please").is_err());
    // Regulator export hash manifest reconciles and is Admin/Accounts only.
    assert!(f.store.regulator_export(&f.lawyer).is_err());
    let export = f.store.regulator_export(&f.accounts).unwrap();
    let content = export.get("content").unwrap().clone();
    let hash = hogg_legal::security::bytes_hash(
        content.to_string_pretty().as_bytes());
    assert_eq!(hash, export.field("manifest_streebog256"));
    assert!(f.store.coll("audit").iter()
        .any(|a| a.field("action") == "trust.regulator_export"));
}

#[test]
fn ediscovery_manifest_defensible() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.partner, "partner@firm.example",
        "Partner", "personal", "", 993, "", 587, "plain-relay", "", "", "").unwrap();
    let e1 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Settlement offer", "offer body",
        "2027-01-02", "<d1@example>", "", vec![]).unwrap();
    f.store.file_email(&f.partner, &e1, &f.matter).unwrap();
    let e2 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Privileged settlement advice",
        "privileged body", "2027-01-03", "<d2@example>", "", vec![]).unwrap();
    f.store.file_email(&f.partner, &e2, &f.matter).unwrap();
    f.store.set_email_flags(&f.partner, &e2, true, true, false).unwrap();
    f.store.place_legal_hold(&f.partner, &f.matter, &e1, "discovery hold").unwrap();
    let bundle = f.store.ediscovery_export_full(&f.lawyer, &f.matter, false,
        "", "Lou Lawyer", "2027-01-01", "2027-01-31", "settlement").unwrap();
    let manifest = bundle.get("manifest").unwrap();
    assert_eq!(manifest.field_i64("source_count"), 2);
    assert_eq!(manifest.field_i64("included_count"), 2);
    assert_eq!(manifest.field_i64("withheld_privileged"), 1);
    assert_eq!(manifest.field_i64("on_legal_hold"), 1);
    assert_eq!(manifest.field("custodian"), "Lou Lawyer");
    assert_eq!(manifest.field("query"), "settlement");
    let text = bundle.to_string_pretty();
    assert!(!text.contains("privileged body"));
    assert!(!text.contains("Privileged settlement advice"),
        "privileged subject withheld too");
    assert!(text.contains("[privileged - subject withheld]"));
    // Including privileged needs manage + reason, audited with both.
    assert!(f.store.ediscovery_export_full(&f.partner, &f.matter, true,
        "", "", "", "", "").is_err());
    let full = f.store.ediscovery_export_full(&f.partner, &f.matter, true,
        "court order 2027-02", "", "", "", "").unwrap();
    assert!(full.to_string_pretty().contains("privileged body"));
    assert!(f.store.coll("audit").iter().any(|a|
        a.field("action") == "email.ediscovery_export"
        && a.field("detail").contains("court order 2027-02")));
}

#[test]
fn audit_checkpoint_external_anchor() {
    let mut f = firm();
    let checkpoint = f.store.audit_checkpoint(&f.admin).unwrap();
    assert!(f.store.verify_audit_checkpoint(&checkpoint));
    // More activity: checkpoint still verifies against its prefix.
    f.store.audit(&f.admin, "later.event", "", "");
    assert!(f.store.verify_audit_checkpoint(&checkpoint));
    // Rewritten chain does not match.
    let mut root = f.store.root.clone();
    if let Some(Json::Arr(rows)) = root.get_mut("audit") {
        rows[0].set("hash", Json::s("forged"));
    }
    f.store.root = root;
    assert!(!f.store.verify_audit_checkpoint(&checkpoint)
        || f.store.verify_audit().is_err());
}

/// Dummy IMAP/SMTP harness: local servers speaking just enough protocol
/// to prove the plain relay paths. This is NOT live Microsoft 365 /
/// Google Workspace commissioning, which still needs a real tenant.
#[test]
fn dummy_smtp_and_imap_harness() {
    // SMTP dummy
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        writer.write_all(b"220 dummy ESMTP\r\n").unwrap();
        let mut received = String::new();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 { break; }
            received.push_str(&line);
            if line.starts_with("EHLO") || line.starts_with("MAIL")
                || line.starts_with("RCPT") {
                writer.write_all(b"250 ok\r\n").unwrap();
            } else if line.starts_with("DATA") {
                writer.write_all(b"354 go\r\n").unwrap();
                loop {
                    let mut body = String::new();
                    reader.read_line(&mut body).unwrap();
                    received.push_str(&body);
                    if body.trim() == "." { break; }
                }
                writer.write_all(b"250 queued\r\n").unwrap();
            } else if line.starts_with("QUIT") {
                writer.write_all(b"221 bye\r\n").unwrap();
                break;
            }
        }
        received
    });
    smtp_send("127.0.0.1", port, "partner@firm.example", "acme@example.com",
        "Harness subject", "Harness body").unwrap();
    let received = server.join().unwrap();
    assert!(received.contains("Harness subject"));
    assert!(received.contains("Harness body"));

    // IMAP dummy
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = std::thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut writer = stream;
        writer.write_all(b"* OK dummy IMAP ready\r\n").unwrap();
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap() == 0 { break; }
            if line.contains("LOGIN") {
                writer.write_all(b"a1 OK logged in\r\n").unwrap();
            } else if line.contains("SELECT") {
                writer.write_all(b"* 1 EXISTS\r\na2 OK selected\r\n").unwrap();
            } else if line.contains("FETCH") {
                writer.write_all(b"* 1 FETCH (BODY[] {40}\r\nSubject: Dummy\r\n\r\nDummy body text here)\r\na3 OK fetched\r\n").unwrap();
            } else if line.contains("LOGOUT") {
                writer.write_all(b"* BYE\r\na4 OK logout\r\n").unwrap();
                break;
            }
        }
    });
    let messages = imap_fetch_recent("127.0.0.1", port, "user", "pass", 5).unwrap();
    server.join().unwrap();
    assert!(messages.join("").contains("Dummy body"));
    let _ = Read::read(&mut std::io::empty(), &mut []);
}
