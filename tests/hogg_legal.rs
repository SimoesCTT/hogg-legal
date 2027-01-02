use hogg_legal::ai;
use hogg_legal::json::Json;
use hogg_legal::model::{seed_demo, Action, Store};
use hogg_legal::sha256::{hash_hex, hash_password, verify_password};

struct Firm {
    store: Store,
    admin: String,
    partner: String,
    lawyer: String,
    outsider: String,
    accounts: String,
    client: String,
    portal: String,
    matter: String,
    secret_matter: String,
}

fn firm() -> Firm {
    let mut store = Store::empty();
    let admin = store.create_user("", "Admin", "admin@firm.example", "Admin",
        "admin-password-1", "", 0).unwrap();
    let partner = store.create_user(&admin, "Partner", "partner@firm.example", "Partner",
        "partner-password-1", "", 45000).unwrap();
    let lawyer = store.create_user(&admin, "Lawyer", "lawyer@firm.example", "Lawyer",
        "lawyer-password-1", "", 35000).unwrap();
    let outsider = store.create_user(&admin, "Outsider", "outsider@firm.example", "Lawyer",
        "outsider-password-1", "", 35000).unwrap();
    let accounts = store.create_user(&admin, "Accounts", "accounts@firm.example", "Accounts",
        "accounts-password-1", "", 0).unwrap();
    let client = store.create_client(&partner, "Acme Pty Ltd", "company",
        "acme@example.com", "", "", "").unwrap();
    let portal = store.create_user(&admin, "Acme Portal", "portal@acme.example", "Client",
        "portal-password-1", &client, 0).unwrap();
    let matter = store.create_matter(&partner, &client, "Acme v Beta",
        "Litigation", "Supreme Court", "NSW", "Beta Corp",
        "Acme Pty Ltd; Beta Corp", "2027-12-01").unwrap();
    let secret_matter = store.create_matter(&partner, &client, "Secret takeover advice",
        "Corporate", "", "NSW", "Gamma Ltd", "Acme Pty Ltd; Gamma Ltd", "").unwrap();
    store.grant_access(&partner, &lawyer, &matter, "edit", false).unwrap();
    store.grant_access(&partner, &accounts, &matter, "view", true).unwrap();
    store.grant_access(&partner, &portal, &matter, "view", false).unwrap();
    Firm { store, admin, partner, lawyer, outsider, accounts, client, portal, matter, secret_matter }
}

#[test]
fn sha256_known_vector_and_passwords() {
    assert_eq!(hash_hex("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    let stored = hash_password("correct horse battery", "salt1234salt1234");
    assert!(verify_password("correct horse battery", &stored));
    assert!(!verify_password("wrong", &stored));
}

#[test]
fn json_round_trip() {
    let v = Json::parse(r#"{"a":[1,2.5,"x\né"],"b":{"c":true}}"#).unwrap();
    let text = v.to_string_pretty();
    assert_eq!(Json::parse(&text).unwrap(), v);
}

#[test]
fn ungranted_user_cannot_read_list_search_or_export_case() {
    let mut f = firm();
    f.store.add_document(&f.partner, &f.secret_matter, "Takeover plan", "", "",
        false, false, "confidential takeover terms").unwrap();
    // List
    assert!(f.store.visible_matters(&f.outsider).is_empty());
    assert_eq!(f.store.visible_matters(&f.lawyer).len(), 1);
    // Read
    assert!(f.store.view_matter(&f.outsider, &f.secret_matter).is_err());
    assert!(f.store.view_matter(&f.outsider, &f.matter).is_err());
    // Admin manages grants but gains no case content.
    assert!(f.store.view_matter(&f.admin, &f.matter).is_err());
    assert!(f.store.visible_matters(&f.admin).is_empty());
    // Search leaks nothing.
    assert!(f.store.search(&f.outsider, "takeover").is_empty());
    assert!(f.store.search(&f.outsider, "Acme").is_empty());
    // Export contains no ungranted case.
    let export = f.store.export_for_user(&f.outsider);
    assert_eq!(export.get("matters").unwrap().as_arr().len(), 0);
    assert!(!export.to_string_pretty().contains("takeover"));
    // Granted user can.
    assert!(f.store.view_matter(&f.lawyer, &f.matter).is_ok());
    assert!(!f.store.search(&f.partner, "takeover").is_empty());
}

#[test]
fn ethical_wall_overrides_grant_everywhere() {
    let mut f = firm();
    f.store.set_wall(&f.partner, &f.lawyer, &f.matter, "acted for Beta previously").unwrap();
    assert!(!f.store.can(&f.lawyer, &f.matter, Action::View));
    assert!(f.store.visible_matters(&f.lawyer).is_empty());
    assert!(f.store.search(&f.lawyer, "Acme").is_empty());
    // Cannot grant through a wall.
    assert!(f.store.grant_access(&f.partner, &f.lawyer, &f.matter, "manage", true).is_err());
    // Only Admin removes a wall.
    assert!(f.store.remove_wall(&f.partner, &f.lawyer, &f.matter).is_err());
    f.store.remove_wall(&f.admin, &f.lawyer, &f.matter).unwrap();
    assert!(f.store.can(&f.lawyer, &f.matter, Action::View));
}

#[test]
fn login_throttling_and_deactivation() {
    let mut f = firm();
    for _ in 0..5 {
        assert!(f.store.login("lawyer@firm.example", "wrong-password", 1000).is_err());
    }
    // Locked even with the right password.
    assert!(f.store.login("lawyer@firm.example", "lawyer-password-1", 1001).is_err());
    // After the lock expires it works.
    assert!(f.store.login("lawyer@firm.example", "lawyer-password-1", 2000).is_ok());
    f.store.set_user_active(&f.admin, &f.lawyer, false).unwrap();
    assert!(f.store.login("lawyer@firm.example", "lawyer-password-1", 3000).is_err());
}

#[test]
fn client_portal_sees_only_shared_own_case() {
    let mut f = firm();
    let shared = f.store.add_document(&f.lawyer, &f.matter, "Court order", "", "",
        false, true, "orders made").unwrap();
    let privileged = f.store.add_document(&f.partner, &f.matter, "Advice", "", "",
        true, true, "privileged advice").unwrap();
    let internal = f.store.add_document(&f.lawyer, &f.matter, "Internal note doc", "", "",
        false, false, "internal").unwrap();
    assert!(f.store.get_document(&f.portal, &shared).is_ok());
    assert!(f.store.get_document(&f.portal, &privileged).is_err());
    assert!(f.store.get_document(&f.portal, &internal).is_err());
    assert!(f.store.view_matter(&f.portal, &f.secret_matter).is_err());
    // Portal can message, cannot edit the case.
    assert!(f.store.add_note(&f.portal, &f.matter, "message", "Question", "Any update?", true).is_ok());
    assert!(f.store.add_note(&f.portal, &f.matter, "note", "x", "y", false).is_err());
    assert!(f.store.update_matter(&f.portal, &f.matter, "hacked", "", "", "", "", "", "open", "").is_err());
}

#[test]
fn billing_time_invoice_payment_and_trust() {
    let mut f = firm();
    f.store.add_time(&f.lawyer, &f.matter, "2027-01-02", 120, "Drafting", true, 0).unwrap();
    f.store.add_disbursement(&f.lawyer, &f.matter, "2027-01-02", "Filing fee", 100000).unwrap();
    // Lawyer has edit but no billing grant.
    assert!(f.store.create_invoice(&f.lawyer, &f.matter, "2027-02-01").is_err());
    let inv = f.store.create_invoice(&f.accounts, &f.matter, "2027-02-01").unwrap();
    let invoice = f.store.find("invoices", &inv).unwrap();
    // 2h at 350.00 = 700.00 fees + 1000.00 disbursement = 1700 + 10% GST.
    assert_eq!(invoice.field_i64("subtotal_cents"), 170000);
    assert_eq!(invoice.field_i64("tax_cents"), 17000);
    assert_eq!(invoice.field_i64("total_cents"), 187000);
    f.store.add_payment(&f.accounts, &inv, 187000, "EFT", "2027-01-20").unwrap();
    assert_eq!(f.store.find("invoices", &inv).unwrap().field("status"), "paid");
    // Trust ledger: deposit, withdrawal, overdraw refused.
    f.store.trust_entry(&f.accounts, &f.matter, "deposit", 500000, "", "T1", "").unwrap();
    f.store.trust_entry(&f.accounts, &f.matter, "withdrawal", 200000, "", "T2", "").unwrap();
    assert_eq!(f.store.trust_balance(&f.matter), 300000);
    assert!(f.store.trust_entry(&f.accounts, &f.matter, "withdrawal", 300001, "", "T3", "").is_err());
    assert!(f.store.trust_entry(&f.outsider, &f.matter, "deposit", 1, "", "T4", "").is_err());
}

#[test]
fn documents_versioning_templates_tasks_calendar() {
    let mut f = firm();
    let doc = f.store.add_document(&f.lawyer, &f.matter, "Affidavit", "aff.txt", "",
        false, false, "version one").unwrap();
    let v2 = f.store.new_document_version(&f.lawyer, &doc, "version two").unwrap();
    assert_eq!(f.store.find("documents", &v2).unwrap().field_i64("version"), 2);
    let tpl = f.store.create_template(&f.partner, "Client update",
        "Dear {{client.name}}, matter {{matter.number}} in the {{court}}.").unwrap();
    let generated = f.store.generate_from_template(&f.lawyer, &tpl, &f.matter).unwrap();
    let text = f.store.get_document(&f.lawyer, &generated).unwrap();
    assert!(text.field("content").contains("Acme Pty Ltd"));
    assert!(text.field("content").contains("Supreme Court"));
    // Task assignment to an ungranted user is refused (would leak the case).
    assert!(f.store.add_task(&f.partner, &f.matter, "Secret task", &f.outsider, "", "").is_err());
    let task = f.store.add_task(&f.partner, &f.matter, "Brief counsel", &f.lawyer,
        "2027-01-10", "Draft; Send").unwrap();
    assert_eq!(f.store.my_tasks(&f.lawyer).len(), 1);
    f.store.complete_task(&f.lawyer, &task).unwrap();
    assert!(f.store.my_tasks(&f.lawyer).is_empty());
    f.store.add_event(&f.lawyer, &f.matter, "Directions hearing", "hearing",
        "2027-01-15", "09:30", "Court 4", 3).unwrap();
    let upcoming = f.store.upcoming_events(&f.lawyer, "2027-01-01", 30);
    assert!(upcoming.iter().any(|e| e.field("title") == "Directions hearing"));
    assert!(f.store.upcoming_events(&f.outsider, "2027-01-01", 30).is_empty());
}

#[test]
fn conflict_check_returns_names_only() {
    let mut f = firm();
    let hits = f.store.conflict_check(&f.outsider, "Beta").unwrap();
    assert!(!hits.is_empty());
    let text = Json::Arr(hits).to_string_pretty();
    assert!(text.contains("Beta Corp"));
    assert!(!text.contains("Acme v Beta")); // no case title leaked
    assert!(!text.contains("takeover"));
}

#[test]
fn audit_chain_detects_tampering() {
    let mut f = firm();
    assert!(f.store.verify_audit().unwrap() > 5);
    // Tamper with a stored audit detail.
    let mut root = f.store.root.clone();
    if let Some(Json::Arr(rows)) = root.get_mut("audit") {
        rows[0].set("detail", Json::s("forged"));
    }
    f.store.root = root;
    assert!(f.store.verify_audit().is_err());
}

#[test]
fn email_filing_suggestions_attachments_and_walls() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.lawyer, "lawyer@firm.example", "Lawyer",
        "personal", "outlook.office365.com", 993, "smtp.office365.com", 587,
        "tls", "lawyer@firm.example", "Lou Lawyer", "").unwrap();
    let matter_number = f.store.find("matters", &f.matter).unwrap().field("number").to_string();
    let email = f.store.ingest_email(&f.lawyer, &mailbox, "in",
        "acme@example.com", "lawyer@firm.example", "",
        &format!("Re: {} hearing date", matter_number),
        "The hearing is listed. Hearing on 4 March 2027 at 9:30am.",
        "2027-01-02", "<m1@example>", "",
        vec![("orders.txt".into(), "orders made".into())]).unwrap();
    let suggestions = f.store.filing_suggestions(&f.lawyer, &email).unwrap();
    assert_eq!(suggestions[0].field("matter_id"), f.matter);
    // Outsider cannot see the email at all, nor get suggestions.
    assert!(f.store.get_email(&f.outsider, &email).is_err());
    assert!(f.store.filing_suggestions(&f.outsider, &email).is_err());
    assert!(f.store.unified_inbox(&f.outsider).is_empty());
    assert!(f.store.search_email(&f.outsider, "hearing", false).is_empty());
    // File it: attachment lands in case documents.
    f.store.file_email(&f.lawyer, &email, &f.matter).unwrap();
    let docs = f.store.list_documents(&f.lawyer, &f.matter).unwrap();
    assert!(docs.iter().any(|d| d.field("title").contains("orders.txt")));
    // Deadline extraction + human confirmation.
    let candidates = f.store.extract_deadlines(&f.lawyer, &email).unwrap();
    assert!(candidates.iter().any(|c| c.field("date") == "2027-03-04"));
    f.store.confirm_deadline(&f.lawyer, &f.matter, "Hearing", "hearing", "2027-03-04").unwrap();
    // Ethical wall cuts email access too.
    f.store.set_wall(&f.partner, &f.lawyer, &f.matter, "conflict").unwrap();
    assert!(f.store.get_email(&f.lawyer, &email).is_err());
    assert!(f.store.search_email(&f.lawyer, "hearing", false).is_empty());
    assert!(f.store.matter_emails(&f.lawyer, &f.matter).is_err());
}

#[test]
fn email_threading_privilege_hold_and_ediscovery() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.partner, "partner@firm.example", "Partner",
        "personal", "imap.gmail.com", 993, "smtp.gmail.com", 587,
        "tls", "partner@firm.example", "", "").unwrap();
    let e1 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Settlement", "Offer received.", "2027-01-02",
        "<a@example>", "", vec![]).unwrap();
    f.store.file_email(&f.partner, &e1, &f.matter).unwrap();
    let e2 = f.store.ingest_email(&f.partner, &mailbox, "in", "acme@example.com",
        "partner@firm.example", "", "Re: Settlement", "Privileged advice attached in body.",
        "2027-01-03", "<b@example>", "<a@example>", vec![]).unwrap();
    f.store.file_email(&f.partner, &e2, &f.matter).unwrap();
    f.store.set_email_flags(&f.partner, &e2, true, true, true).unwrap();
    let thread = f.store.find("emails", &e1).unwrap().field("thread_id").to_string();
    assert_eq!(f.store.thread_emails(&f.partner, &thread).len(), 2);
    // Privileged excluded from ordinary search, included on explicit request.
    assert!(f.store.search_email(&f.partner, "Privileged advice", false).is_empty());
    assert_eq!(f.store.search_email(&f.partner, "Privileged advice", true).len(), 1);
    // Legal hold blocks deletion.
    assert!(f.store.delete_email(&f.partner, &e2).is_err());
    // E-discovery: privileged withheld unless manager includes it.
    let bundle = f.store.ediscovery_export(&f.lawyer, &f.matter, false).unwrap();
    assert_eq!(bundle.field_i64("count"), 2);
    assert!(bundle.to_string_pretty().contains("PRIVILEGED - WITHHELD"));
    assert!(!bundle.to_string_pretty().contains("Privileged advice attached"));
    assert!(f.store.ediscovery_export(&f.lawyer, &f.matter, true).is_err());
    let full = f.store.ediscovery_export(&f.partner, &f.matter, true).unwrap();
    assert!(full.to_string_pretty().contains("Privileged advice attached"));
    // Ungranted export denied.
    assert!(f.store.ediscovery_export(&f.outsider, &f.matter, false).is_err());
}

#[test]
fn email_compose_draft_scheduled_and_import() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.lawyer, "lawyer@firm.example", "Lawyer",
        "personal", "", 993, "", 587, "plain-relay", "", "Lou Lawyer\nHogg Legal", "").unwrap();
    let draft = f.store.compose_email(&f.lawyer, &mailbox, &f.matter,
        "acme@example.com", "", "Update", "Hearing confirmed.", "", "").unwrap();
    let stored = f.store.find("emails", &draft).unwrap();
    assert_eq!(stored.field("status"), "draft");
    assert!(stored.field("body").contains("Lou Lawyer"));
    // No SMTP relay configured: send reports queued, stays draft, audited.
    let delivery = f.store.send_email(&f.lawyer, &draft).unwrap();
    assert!(delivery.contains("queued"));
    assert_eq!(f.store.find("emails", &draft).unwrap().field("status"), "draft");
    let scheduled = f.store.compose_email(&f.lawyer, &mailbox, &f.matter,
        "acme@example.com", "", "Later", "Scheduled body.", "", "2027-01-05").unwrap();
    assert_eq!(f.store.drafts_for(&f.lawyer).len(), 2);
    let results = f.store.send_due(&f.lawyer, "2027-01-06");
    assert_eq!(results.len(), 1);
    let _ = scheduled;
    // .eml import with dedupe by Message-ID.
    let raw = "From: acme@example.com\nTo: lawyer@firm.example\nSubject: Documents\nMessage-ID: <x@example>\n\nAttached please find.";
    let imported = f.store.import_eml(&f.lawyer, &mailbox, raw).unwrap();
    assert!(f.store.get_email(&f.lawyer, &imported).is_ok());
    assert!(f.store.import_eml(&f.lawyer, &mailbox, raw).is_err());
}

#[test]
fn ai_scope_denial_and_privilege() {
    let mut f = firm();
    f.store.add_document(&f.partner, &f.secret_matter, "Takeover plan", "", "",
        false, false, "confidential takeover terms").unwrap();
    f.store.add_document(&f.partner, &f.matter, "Privileged advice", "", "",
        true, false, "privileged strategy").unwrap();
    let args = Json::obj(vec![("query", Json::s("takeover"))]);
    let hits = ai::call_tool(&mut f.store, &f.outsider, "search", &args).unwrap();
    assert_eq!(hits.as_arr().len(), 0);
    let args = Json::obj(vec![("matter_id", Json::s(&f.secret_matter))]);
    assert!(ai::call_tool(&mut f.store, &f.lawyer, "summarise_case", &args).is_err());
    let listed = ai::call_tool(&mut f.store, &f.lawyer, "list_matters", &Json::Null).unwrap();
    assert_eq!(listed.as_arr().len(), 1);
    // Privileged excluded unless explicitly included.
    let args = Json::obj(vec![("query", Json::s("privileged strategy"))]);
    let hits = ai::call_tool(&mut f.store, &f.partner, "search", &args).unwrap();
    assert_eq!(hits.as_arr().len(), 0);
    // Including privileged material without a recorded reason is refused.
    let args = Json::obj(vec![("query", Json::s("privileged strategy")),
        ("include_privileged", Json::Bool(true))]);
    assert!(ai::call_tool(&mut f.store, &f.partner, "search", &args).is_err());
    let args = Json::obj(vec![("query", Json::s("privileged strategy")),
        ("include_privileged", Json::Bool(true)),
        ("privilege_reason", Json::s("preparing advice for client"))]);
    let hits = ai::call_tool(&mut f.store, &f.partner, "search", &args).unwrap();
    assert_eq!(hits.as_arr().len(), 1);
    // Every AI call audit-logged.
    assert!(f.store.coll("audit").iter().any(|a| a.field("action") == "ai.search"));
    // Firm can disable the interface entirely.
    ai::set_ai_settings(&mut f.store, &f.admin, false, true).unwrap();
    assert!(ai::call_tool(&mut f.store, &f.partner, "list_matters", &Json::Null).is_err());
}

#[test]
fn ai_approval_gating_send_file_bill_delete_trust() {
    let mut f = firm();
    let mailbox = f.store.create_mailbox(&f.lawyer, "lawyer@firm.example", "Lawyer",
        "personal", "", 993, "", 587, "plain-relay", "", "", "").unwrap();
    // AI drafts but cannot send: proposal only.
    let args = Json::obj(vec![
        ("mailbox_id", Json::s(&mailbox)), ("matter_id", Json::s(&f.matter)),
        ("to", Json::s("acme@example.com")), ("subject", Json::s("AI draft")),
        ("body", Json::s("Drafted by AI."))]);
    let draft = ai::call_tool(&mut f.store, &f.lawyer, "draft_email", &args).unwrap();
    let draft_id = draft.field("draft_id").to_string();
    let args = Json::obj(vec![("email_id", Json::s(&draft_id)), ("matter_id", Json::s(&f.matter))]);
    let proposal = ai::call_tool(&mut f.store, &f.lawyer, "propose_send", &args).unwrap();
    let proposal_id = proposal.field("proposal_id").to_string();
    // Not sent until a human approves.
    assert_eq!(f.store.find("emails", &draft_id).unwrap().field("status"), "draft");
    assert_eq!(ai::pending_proposals(&f.store, &f.partner).len(), 1);
    // Outsider cannot approve what they cannot see.
    assert!(ai::decide_proposal(&mut f.store, &f.outsider, &proposal_id, true).is_err());
    let outcome = ai::decide_proposal(&mut f.store, &f.partner, &proposal_id, true).unwrap();
    assert!(outcome.contains("queued")); // no relay configured, honestly reported
    // Billing proposal: time entry only after approval.
    f.store.add_time(&f.lawyer, &f.matter, "", 60, "Work", true, 0).unwrap();
    let args = Json::obj(vec![("matter_id", Json::s(&f.matter)), ("what", Json::s("invoice"))]);
    let proposal = ai::call_tool(&mut f.store, &f.accounts, "propose_billing", &args).unwrap();
    assert!(f.store.coll("invoices").is_empty());
    ai::decide_proposal(&mut f.store, &f.accounts,
        proposal.field("proposal_id"), true).unwrap();
    assert_eq!(f.store.coll("invoices").len(), 1);
    // Filing proposal rejected by human: email stays unfiled.
    let incoming = f.store.ingest_email(&f.lawyer, &mailbox, "in", "acme@example.com",
        "lawyer@firm.example", "", "Hello", "Body", "", "<z@example>", "", vec![]).unwrap();
    let args = Json::obj(vec![("email_id", Json::s(&incoming)), ("matter_id", Json::s(&f.matter))]);
    let proposal = ai::call_tool(&mut f.store, &f.lawyer, "propose_filing", &args).unwrap();
    ai::decide_proposal(&mut f.store, &f.partner, proposal.field("proposal_id"), false).unwrap();
    assert!(f.store.find("emails", &incoming).unwrap().field("matter_id").is_empty());
    // AI cannot even propose on an ungranted case.
    let args = Json::obj(vec![("email_id", Json::s(&incoming)),
        ("matter_id", Json::s(&f.secret_matter))]);
    assert!(ai::call_tool(&mut f.store, &f.lawyer, "propose_filing", &args).is_err());
}

#[test]
fn demo_seed_and_persistence_round_trip() {
    let mut store = Store::empty();
    let message = seed_demo(&mut store).unwrap();
    assert!(message.contains("partner@hogglegal.example"));
    let dir = std::env::temp_dir().join("hogg-legal-test");
    let path = dir.join("firm.json");
    store.save(&path).unwrap();
    let loaded = Store::load(&path).unwrap();
    assert_eq!(loaded.coll("users").len(), 6);
    assert!(loaded.verify_audit().unwrap() > 10);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn export_and_reports_obey_billing_and_portal_scope() {
    let mut f = firm();
    // Internal material on the granted case.
    f.store.add_note(&f.lawyer, &f.matter, "note", "Strategy", "internal strategy", false).unwrap();
    f.store.add_note(&f.lawyer, &f.matter, "message", "Update", "shared update", true).unwrap();
    f.store.add_event(&f.lawyer, &f.matter, "Mention", "hearing", "2027-02-01", "09:30", "Court 1", 3).unwrap();
    f.store.add_task(&f.partner, &f.matter, "Brief counsel", &f.lawyer, "2027-02-02", "").unwrap();
    f.store.create_contact(&f.partner, "Expert Witness", "Experts Pty Ltd", "expert",
        "expert@example.com", "", &f.matter).unwrap();
    f.store.add_time(&f.lawyer, &f.matter, "2027-01-02", 60, "Drafting", true, 0).unwrap();
    f.store.add_disbursement(&f.lawyer, &f.matter, "2027-01-02", "Filing fee", 50000).unwrap();
    let invoice = f.store.create_invoice(&f.partner, &f.matter, "2027-02-15").unwrap();
    f.store.add_payment(&f.accounts, &invoice, 10000, "bank", "2027-01-03").unwrap();
    f.store.trust_entry(&f.accounts, &f.matter, "deposit", 200000, "2027-01-02",
        "TRUST-9", "money on account").unwrap();
    // Fresh unbilled work so WIP is non-zero.
    f.store.add_time(&f.lawyer, &f.matter, "2027-01-04", 30, "More drafting", true, 0).unwrap();

    let count = |export: &Json, coll: &str| export.get(coll).unwrap().as_arr().len();

    // Portal: shared notes and billing only. No internal note, events,
    // tasks, time, disbursements, trust records or firm contacts.
    let portal = f.store.export_for_user(&f.portal);
    assert_eq!(count(&portal, "notes"), 1);
    assert!(!portal.to_string_pretty().contains("internal strategy"));
    assert_eq!(count(&portal, "events"), 0);
    assert_eq!(count(&portal, "tasks"), 0);
    assert_eq!(count(&portal, "time_entries"), 0);
    assert_eq!(count(&portal, "disbursements"), 0);
    assert_eq!(count(&portal, "trust_entries"), 0);
    assert_eq!(count(&portal, "invoices"), 1);
    assert_eq!(count(&portal, "payments"), 1);
    assert!(f.store.list_events(&f.portal, &f.matter).is_err());
    assert!(f.store.list_tasks(&f.portal, &f.matter).is_err());
    assert!(f.store.list_time(&f.portal, &f.matter).is_err());
    assert!(f.store.list_disbursements(&f.portal, &f.matter).is_err());
    assert!(f.store.upcoming_events(&f.portal, "2027-01-01", 60).is_empty());
    assert!(f.store.my_tasks(&f.portal).is_empty());
    assert!(f.store.visible_contacts(&f.portal).is_empty());
    assert!(f.store.report_wip(&f.portal).is_empty());
    assert!(f.store.report_profitability(&f.portal).is_empty());

    // Edit-but-no-billing staff (lawyer): case material yes, money no.
    let lawyer = f.store.export_for_user(&f.lawyer);
    assert_eq!(count(&lawyer, "notes"), 2);
    assert_eq!(count(&lawyer, "events"), 1);
    assert_eq!(count(&lawyer, "time_entries"), 0);
    assert_eq!(count(&lawyer, "disbursements"), 0);
    assert_eq!(count(&lawyer, "trust_entries"), 0);
    assert_eq!(count(&lawyer, "invoices"), 0);
    assert_eq!(count(&lawyer, "payments"), 0);
    assert!(f.store.report_wip(&f.lawyer).is_empty());
    assert!(f.store.report_profitability(&f.lawyer).is_empty());

    // Billing-flagged staff (accounts) and the managing partner see the money.
    let accounts = f.store.export_for_user(&f.accounts);
    assert_eq!(count(&accounts, "invoices"), 1);
    assert_eq!(count(&accounts, "trust_entries"), 1);
    assert_eq!(f.store.report_wip(&f.partner).len(), 1);
    assert_eq!(f.store.report_profitability(&f.partner).len(), 2); // both cases the partner manages
    assert_eq!(f.store.dashboard(&f.lawyer).field_i64("wip_cents"), 0);
    assert!(f.store.dashboard(&f.partner).field_i64("wip_cents") > 0);
}
