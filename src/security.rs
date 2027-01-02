//! Security hardening (1.0.3, after an outside adversarial beta test):
//! firm-file encryption at rest with Russian GOST cryptography, immutable
//! legal holds, trust reconciliation and regulator export, and external
//! audit checkpoints.
//!
//! At-rest format: MAGIC "HLGF1\n" | u32be header length | header JSON |
//! ciphertext | HMAC-Streebog-256 tag. Passphrase ->
//! PBKDF2-HMAC-Streebog-256 (210,000 iterations, random 16-byte salt) ->
//! labelled encryption/MAC subkeys -> Kuznyechik-CTR (GOST R 34.12-2015,
//! RFC 7801) with a fresh random 128-bit nonce, encrypt-then-MAC with
//! HMAC-Streebog-256 (GOST R 34.11-2012, RFC 6986). Verified against RFC
//! test vectors in gost.rs; not certified GOST compliance. A copied firm
//! file is unreadable without the firm passphrase, which is held in
//! memory only and never stored. Losing it means the file cannot be
//! opened; there is no recovery key and no back door.
use crate::json::Json;
use crate::model::{now_stamp, today, Action, Store, COLLECTIONS};
use crate::sha256::hex;
use std::collections::BTreeMap;

pub const FIRM_MAGIC: &[u8] = b"HLGF1\n";
pub const FIRM_PBKDF2_ITERATIONS: u32 = 210_000;

pub fn bytes_hash(bytes: &[u8]) -> String {
    hex(&crate::gost::streebog256(bytes))
}
pub fn is_encrypted_firm_file(bytes: &[u8]) -> bool {
    bytes.len() > FIRM_MAGIC.len() && &bytes[..FIRM_MAGIC.len()] == FIRM_MAGIC
}

fn derive_firm_keys(passphrase: &str, salt: &[u8], iterations: u32)
    -> ([u8; 32], [u8; 32]) {
    let master = crate::gost::pbkdf2_streebog256(
        passphrase.as_bytes(), salt, iterations, 32);
    let enc = crate::gost::hmac_streebog256(
        &master, &[b"hogg-legal firm file encryption key (Kuznyechik)"]);
    let mac = crate::gost::hmac_streebog256(
        &master, &[b"hogg-legal firm file MAC key (HMAC-Streebog-256)"]);
    (enc, mac)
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
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() { return false; }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) { diff |= x ^ y; }
    diff == 0
}

pub fn encrypt_firm_file(store: &Store, passphrase: &str) -> Result<Vec<u8>, String> {
    if passphrase.len() < 12 {
        return Err("firm passphrase must be at least 12 characters".into());
    }
    let plaintext = store.root.to_string_pretty().into_bytes();
    let salt = crate::backup::random_bytes(16);
    let nonce_bytes = crate::backup::random_bytes(16);
    let (enc_key, mac_key) = derive_firm_keys(passphrase, &salt, FIRM_PBKDF2_ITERATIONS);
    let header = Json::obj(vec![
        ("format", Json::s("hogg-legal-firm-file")),
        ("version", Json::n(1)),
        ("app_version", Json::s(env!("CARGO_PKG_VERSION"))),
        ("kdf", Json::s("PBKDF2-HMAC-Streebog-256")),
        ("iterations", Json::n(FIRM_PBKDF2_ITERATIONS as i64)),
        ("salt", Json::s(&hex(&salt))),
        ("nonce", Json::s(&hex(&nonce_bytes))),
        ("cipher", Json::s("Russian GOST: Kuznyechik (GOST R 34.12-2015) CTR + HMAC-Streebog-256 (GOST R 34.11-2012) encrypt-then-MAC")),
        ("plaintext_streebog256", Json::s(&bytes_hash(&plaintext))),
        ("plaintext_bytes", Json::n(plaintext.len() as i64)),
        ("copyright", Json::s("Copyright (c) 2027 Matthew Hogg. All rights reserved.")),
    ]);
    let header_bytes = header.to_string_pretty().into_bytes();
    let mut ciphertext = plaintext;
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_bytes);
    crate::gost::kuznyechik_ctr(&enc_key, &nonce, &mut ciphertext);
    let mut out = Vec::new();
    out.extend_from_slice(FIRM_MAGIC);
    out.extend_from_slice(&(header_bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(&header_bytes);
    out.extend_from_slice(&ciphertext);
    let tag = crate::gost::hmac_streebog256(&mac_key, &[&out]);
    out.extend_from_slice(&tag);
    Ok(out)
}

pub fn decrypt_firm_file(bytes: &[u8], passphrase: &str) -> Result<Store, String> {
    if !is_encrypted_firm_file(bytes) || bytes.len() < FIRM_MAGIC.len() + 4 + 32 {
        return Err("not an encrypted Hogg Legal firm file".into());
    }
    let header_len = u32::from_be_bytes([
        bytes[FIRM_MAGIC.len()], bytes[FIRM_MAGIC.len() + 1],
        bytes[FIRM_MAGIC.len() + 2], bytes[FIRM_MAGIC.len() + 3]]) as usize;
    let header_start = FIRM_MAGIC.len() + 4;
    let header_end = header_start + header_len;
    if header_end + 32 > bytes.len() {
        return Err("encrypted firm file is truncated".into());
    }
    let header = Json::parse(&String::from_utf8_lossy(&bytes[header_start..header_end]))?;
    if header.field("format") != "hogg-legal-firm-file" {
        return Err("not an encrypted Hogg Legal firm file".into());
    }
    let salt = unhex(header.field("salt"));
    let nonce_bytes = unhex(header.field("nonce"));
    if salt.len() != 16 || nonce_bytes.len() != 16 {
        return Err("firm file header is corrupt".into());
    }
    let iterations = header.field_i64("iterations");
    if iterations < 10_000 || iterations > 2_000_000 {
        return Err("firm file KDF parameters are not acceptable".into());
    }
    if header.field_i64("plaintext_bytes") as usize != bytes.len() - header_end - 32 {
        return Err("encrypted firm file is truncated or has extra data".into());
    }
    let (enc_key, mac_key) = derive_firm_keys(passphrase, &salt, iterations as u32);
    let (body, tag) = bytes.split_at(bytes.len() - 32);
    let expect = crate::gost::hmac_streebog256(&mac_key, &[body]);
    if !ct_eq(&expect, tag) {
        return Err("cannot open firm file: wrong firm passphrase or the \
            file has been altered".into());
    }
    let mut plaintext = body[header_end..].to_vec();
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_bytes);
    crate::gost::kuznyechik_ctr(&enc_key, &nonce, &mut plaintext);
    if bytes_hash(&plaintext) != header.field("plaintext_streebog256") {
        return Err("firm file integrity check failed: plaintext hash mismatch".into());
    }
    let root = Json::parse(&String::from_utf8_lossy(&plaintext))?;
    Ok(Store::from_root(root))
}

impl Store {
    // ---------- legal holds (immutable records) ----------
    /// Place a legal hold. Holds are records in their own collection so
    /// they survive, and are re-applied after, a restore from a snapshot
    /// taken before the hold. A hold blocks delete, re-file/move and
    /// edit for every role including Admin, at the data layer.
    pub fn place_legal_hold(&mut self, actor: &str, matter_id: &str,
                            email_id: &str, reason: &str) -> Result<String, String> {
        if reason.trim().len() < 4 {
            return Err("a legal hold needs a recorded reason".into());
        }
        if !matter_id.is_empty() && !self.is_admin(actor) {
            self.require(actor, matter_id, Action::Manage)?;
        }
        if matter_id.is_empty() && !self.is_admin(actor) {
            return Err("firm Admin or a case manager places legal holds".into());
        }
        if !email_id.is_empty() && self.find("emails", email_id).is_none() {
            return Err("email not found".into());
        }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("email_id", Json::s(email_id)),
            ("reason", Json::s(reason.trim())), ("placed_by", Json::s(actor)),
            ("placed_at", Json::s(&now_stamp())), ("active", Json::Bool(true)),
            ("released_by", Json::s("")), ("released_at", Json::s("")),
            ("release_reason", Json::s("")),
        ]);
        let id = self.insert_pub("legal_holds", "hld", rec);
        if !email_id.is_empty() {
            let _ = self.update_pub("emails", email_id,
                vec![("legal_hold", Json::Bool(true))]);
        } else if !matter_id.is_empty() {
            let ids: Vec<String> = self.coll("emails").iter()
                .filter(|e| e.field("matter_id") == matter_id)
                .map(|e| e.field("id").to_string()).collect();
            for eid in ids {
                let _ = self.update_pub("emails", &eid,
                    vec![("legal_hold", Json::Bool(true))]);
            }
        }
        self.audit(actor, "hold.place", matter_id,
            &format!("{} email {}: {}", id, email_id, reason.trim()));
        Ok(id)
    }
    /// Release a hold: Admin only, reason recorded, hold record kept
    /// (never deleted) so the history is permanent.
    pub fn release_legal_hold(&mut self, actor: &str, hold_id: &str,
                              reason: &str) -> Result<(), String> {
        self.require_admin(actor)?;
        if reason.trim().len() < 4 {
            return Err("releasing a legal hold needs a recorded reason".into());
        }
        let hold = self.find("legal_holds", hold_id).ok_or("legal hold not found")?;
        if !hold.field_bool("active") { return Err("legal hold already released".into()); }
        self.update_pub("legal_holds", hold_id, vec![
            ("active", Json::Bool(false)), ("released_by", Json::s(actor)),
            ("released_at", Json::s(&now_stamp())),
            ("release_reason", Json::s(reason.trim())),
        ])?;
        // Clear the email flag only if no other active hold covers it.
        let email_id = hold.field("email_id").to_string();
        let matter_id = hold.field("matter_id").to_string();
        let still = self.coll("legal_holds").iter().any(|h| h.field_bool("active")
            && ((!email_id.is_empty() && h.field("email_id") == email_id)
                || (email_id.is_empty() && h.field("matter_id") == matter_id)));
        if !still {
            if !email_id.is_empty() {
                let _ = self.update_pub("emails", &email_id,
                    vec![("legal_hold", Json::Bool(false))]);
            } else if !matter_id.is_empty() {
                let ids: Vec<String> = self.coll("emails").iter()
                    .filter(|e| e.field("matter_id") == matter_id)
                    .map(|e| e.field("id").to_string()).collect();
                for eid in ids {
                    let _ = self.update_pub("emails", &eid,
                        vec![("legal_hold", Json::Bool(false))]);
                }
            }
        }
        self.audit(actor, "hold.release", &matter_id,
            &format!("{}: {}", hold_id, reason.trim()));
        Ok(())
    }
    pub fn active_holds(&self) -> Vec<Json> {
        self.coll("legal_holds").into_iter()
            .filter(|h| h.field_bool("active")).collect()
    }
    pub fn email_on_hold(&self, email: &Json) -> bool {
        if email.field_bool("legal_hold") { return true; }
        self.coll("legal_holds").iter().any(|h| h.field_bool("active")
            && (h.field("email_id") == email.field("id")
                || (!h.field("matter_id").is_empty()
                    && h.field("matter_id") == email.field("matter_id")
                    && h.field("email_id").is_empty())))
    }
    pub fn matter_on_hold(&self, matter_id: &str) -> bool {
        self.coll("legal_holds").iter().any(|h| h.field_bool("active")
            && h.field("matter_id") == matter_id)
    }
    pub fn require_not_held_email(&self, email: &Json) -> Result<(), String> {
        if self.email_on_hold(email) {
            Err("email is on legal hold and cannot be deleted, moved or \
                 edited by any login, including Admin".into())
        } else { Ok(()) }
    }
    /// Re-apply holds (and ethical walls) from the live store onto a
    /// restored store, so restoring a pre-hold snapshot can never
    /// silently release a hold or reopen a wall. Returns counts.
    pub fn reapply_holds_and_walls(&mut self, live: &Store) -> (usize, usize) {
        let mut holds = 0;
        for h in live.active_holds() {
            let exists = self.coll("legal_holds").iter()
                .any(|x| x.field("id") == h.field("id"));
            if !exists {
                let mut rec = h.clone();
                rec.set("id", Json::s(h.field("id")));
                // insert_pub assigns a new id; preserve by direct push.
                self.push_record("legal_holds", rec);
                holds += 1;
            }
            let email_id = h.field("email_id").to_string();
            let matter_id = h.field("matter_id").to_string();
            if !email_id.is_empty() {
                if self.find("emails", &email_id).is_some() {
                    let _ = self.update_pub("emails", &email_id,
                        vec![("legal_hold", Json::Bool(true))]);
                }
            } else if !matter_id.is_empty() {
                let ids: Vec<String> = self.coll("emails").iter()
                    .filter(|e| e.field("matter_id") == matter_id)
                    .map(|e| e.field("id").to_string()).collect();
                for eid in ids {
                    let _ = self.update_pub("emails", &eid,
                        vec![("legal_hold", Json::Bool(true))]);
                }
            }
        }
        let mut walls = 0;
        for w in live.coll("walls") {
            let exists = self.coll("walls").iter().any(|x|
                x.field("user_id") == w.field("user_id")
                && x.field("matter_id") == w.field("matter_id"));
            if !exists {
                self.push_record("walls", w.clone());
                walls += 1;
            }
        }
        (holds, walls)
    }
    pub(crate) fn push_record(&mut self, coll: &str, rec: Json) {
        if self.root.get(coll).is_none() {
            self.root.set(coll, Json::Arr(vec![]));
        }
        if let Some(Json::Arr(a)) = self.root.get_mut(coll) { a.push(rec); }
    }

    // ---------- trust reconciliation / regulator export ----------
    fn trust_firm_wide(&self, actor: &str) -> bool {
        self.user(actor).map(|u| matches!(u.field("role"), "Admin" | "Accounts")
            && u.field_bool("active")).unwrap_or(false)
    }
    /// Record the trust bank statement balance (entered by Accounts/Admin
    /// from the bank statement; Hogg Legal never moves money).
    pub fn record_bank_balance(&mut self, actor: &str, bank_balance_cents: i64,
                               date: &str, note: &str) -> Result<String, String> {
        if !self.trust_firm_wide(actor) {
            return Err("Accounts or firm Admin records the trust bank balance".into());
        }
        let rec = Json::obj(vec![
            ("bank_balance_cents", Json::n(bank_balance_cents)),
            ("date", Json::s(&crate::model::date_or_today(date))),
            ("note", Json::s(note)), ("recorded_by", Json::s(actor)),
            ("recorded_at", Json::s(&now_stamp())),
        ]);
        let id = self.insert_pub("trust_reconciliations", "rec", rec);
        self.audit(actor, "trust.bank_balance", "",
            &format!("{} cents on {}", bank_balance_cents, date));
        Ok(id)
    }
    /// Three-way reconciliation: trust ledger total, sum of client/matter
    /// balances, and the entered bank statement balance. Firm-wide for
    /// Admin/Accounts; a billing login sees only its billing cases and
    /// never the firm bank total.
    pub fn trust_reconciliation(&self, actor: &str) -> Result<Json, String> {
        let user = self.user(actor).ok_or("login required")?;
        if user.field("role") == "Client" { return Err("staff login required".into()); }
        let firm_wide = self.trust_firm_wide(actor);
        let matters: Vec<Json> = self.coll("matters").into_iter()
            .filter(|m| firm_wide || self.can(actor, m.field("id"), Action::Billing))
            .collect();
        let mut rows = Vec::new();
        let mut client_total: i64 = 0;
        for m in &matters {
            let balance = self.trust_balance(m.field("id"));
            if balance == 0 && !firm_wide { continue; }
            client_total += balance;
            let client = self.find("clients", m.field("client_id"));
            rows.push(Json::obj(vec![
                ("matter_id", Json::s(m.field("id"))),
                ("matter_number", Json::s(m.field("number"))),
                ("client_id", Json::s(m.field("client_id"))),
                ("client_name", Json::s(client.as_ref()
                    .map(|c| c.field("name")).unwrap_or(""))),
                ("balance_cents", Json::n(balance)),
            ]));
        }
        let ledger_total: i64 = if firm_wide {
            self.coll("trust_entries").iter().map(|e|
                if e.field("kind") == "deposit" { e.field_i64("amount_cents") }
                else { -e.field_i64("amount_cents") }).sum()
        } else { client_total };
        let latest_bank = self.coll("trust_reconciliations").last().cloned();
        let (bank, bank_date) = match &latest_bank {
            Some(r) if firm_wide =>
                (Json::n(r.field_i64("bank_balance_cents")), r.field("date").to_string()),
            _ => (Json::Null, String::new()),
        };
        let bank_cents = latest_bank.as_ref()
            .map(|r| r.field_i64("bank_balance_cents")).unwrap_or(0);
        Ok(Json::obj(vec![
            ("scope", Json::s(if firm_wide { "firm-wide" } else { "your billing cases only" })),
            ("generated_at", Json::s(&now_stamp())),
            ("ledger_total_cents", Json::n(ledger_total)),
            ("client_balances_total_cents", Json::n(client_total)),
            ("bank_statement_balance_cents", bank),
            ("bank_statement_date", Json::s(&bank_date)),
            ("ledger_minus_clients_cents", Json::n(ledger_total - client_total)),
            ("ledger_minus_bank_cents",
                if firm_wide && latest_bank.is_some() {
                    Json::n(ledger_total - bank_cents)
                } else { Json::Null }),
            ("reconciled", Json::Bool(firm_wide && latest_bank.is_some()
                && ledger_total == client_total && ledger_total == bank_cents)),
            ("matters", Json::Arr(rows)),
            ("note", Json::s("Records only: Hogg Legal never moves money. \
                Reconcile against the bank statement and investigate any \
                non-zero difference before relying on these balances.")),
        ]))
    }
    /// Trial balance over billing/trust records in scope.
    pub fn trial_balance(&self, actor: &str) -> Result<Json, String> {
        let recon = self.trust_reconciliation(actor)?;
        let firm_wide = self.trust_firm_wide(actor);
        let in_scope = |matter_id: &str| firm_wide
            || self.can(actor, matter_id, Action::Billing);
        let sum = |coll: &str, field: &str| -> i64 {
            self.coll(coll).iter()
                .filter(|r| in_scope(r.field("matter_id")))
                .map(|r| r.field_i64(field)).sum()
        };
        Ok(Json::obj(vec![
            ("scope", Json::s(recon.field("scope"))),
            ("generated_at", Json::s(&now_stamp())),
            ("invoices_total_cents", Json::n(sum("invoices", "total_cents"))),
            ("invoices_paid_cents", Json::n(sum("invoices", "paid_cents"))),
            ("payments_cents", Json::n(sum("payments", "amount_cents"))),
            ("trust_ledger_cents", Json::n(recon.field_i64("ledger_total_cents"))),
            ("trust_client_balances_cents",
                Json::n(recon.field_i64("client_balances_total_cents"))),
        ]))
    }
    /// Regulator/bar export: trust, invoices, payments and reconciliation
    /// with a Streebog-256 hash manifest over the export content, so any
    /// later alteration is detectable. Admin/Accounts only, audit-logged.
    pub fn regulator_export(&mut self, actor: &str) -> Result<Json, String> {
        if !self.trust_firm_wide(actor) {
            return Err("Accounts or firm Admin only for regulator export".into());
        }
        let recon = self.trust_reconciliation(actor)?;
        let trial = self.trial_balance(actor)?;
        let mut content = BTreeMap::new();
        content.insert("trust_entries".into(), Json::Arr(self.coll("trust_entries")));
        content.insert("invoices".into(), Json::Arr(self.coll("invoices")));
        content.insert("payments".into(), Json::Arr(self.coll("payments")));
        content.insert("reconciliation".into(), recon);
        content.insert("trial_balance".into(), trial);
        let content = Json::Obj(content);
        let manifest_hash = bytes_hash(content.to_string_pretty().as_bytes());
        let counts = Json::obj(vec![
            ("trust_entries", Json::n(self.coll("trust_entries").len() as i64)),
            ("invoices", Json::n(self.coll("invoices").len() as i64)),
            ("payments", Json::n(self.coll("payments").len() as i64)),
        ]);
        self.audit(actor, "trust.regulator_export", "",
            &format!("manifest streebog256 {}", &manifest_hash[..16]));
        Ok(Json::obj(vec![
            ("export", Json::s("hogg-legal-regulator-export")),
            ("app_version", Json::s(env!("CARGO_PKG_VERSION"))),
            ("exported_by", Json::s(actor)),
            ("exported_at", Json::s(&now_stamp())),
            ("counts", counts),
            ("manifest_streebog256", Json::s(&manifest_hash)),
            ("manifest_note", Json::s("Hash manifest over the content \
                object below (Streebog-256 of its canonical JSON). Any \
                alteration changes the hash. This is tamper evidence, \
                not a digital signature of identity.")),
            ("content", content),
        ]))
    }
    /// Reverse a trust entry with a new opposite entry. Trust records
    /// are never edited or deleted; corrections are reversing entries
    /// with a mandatory reason, audit-logged.
    pub fn reverse_trust_entry(&mut self, actor: &str, entry_id: &str,
                               reason: &str) -> Result<String, String> {
        if reason.trim().len() < 4 {
            return Err("reversing a trust entry needs a recorded reason".into());
        }
        let entry = self.find("trust_entries", entry_id)
            .ok_or("trust entry not found")?;
        if !entry.field("reversal_of").is_empty() {
            return Err("a reversing entry cannot itself be reversed; \
                        record a fresh entry instead".into());
        }
        if self.coll("trust_entries").iter()
            .any(|e| e.field("reversal_of") == entry_id) {
            return Err("that trust entry has already been reversed".into());
        }
        let matter_id = entry.field("matter_id").to_string();
        let kind = if entry.field("kind") == "deposit" { "withdrawal" } else { "deposit" };
        let amount = entry.field_i64("amount_cents");
        let id = self.trust_entry(actor, &matter_id, kind, amount, &today(),
            &format!("REVERSAL of {}", entry.field("reference")),
            &format!("Reversal of {}: {}", entry_id, reason.trim()))?;
        self.update_pub("trust_entries", &id,
            vec![("reversal_of", Json::s(entry_id))])?;
        self.audit(actor, "trust.reverse", &matter_id,
            &format!("{} reversed by {}: {}", entry_id, id, reason.trim()));
        Ok(id)
    }

    // ---------- external audit checkpoint ----------
    /// Signed-hash checkpoint of the audit chain head, to store outside
    /// the firm file (email it to a partner, print it, keep it in the
    /// firm's password safe). If the firm file audit chain is ever
    /// rewritten, it will not match an earlier checkpoint.
    pub fn audit_checkpoint(&mut self, actor: &str) -> Result<Json, String> {
        if actor != "system" && !self.is_admin(actor)
            && self.user(actor).map(|u| u.field("role") != "Partner").unwrap_or(true) {
            return Err("firm Admin or Partner only for audit checkpoints".into());
        }
        let entries = self.verify_audit()?;
        let head = self.coll("audit").last()
            .map(|r| r.field("hash").to_string())
            .unwrap_or_else(|| "GENESIS".to_string());
        let stamp = now_stamp();
        let checkpoint_hash = bytes_hash(
            format!("hogg-legal-audit-checkpoint|{}|{}|{}", stamp, entries, head)
                .as_bytes());
        let rec = Json::obj(vec![
            ("time", Json::s(&stamp)), ("entries", Json::n(entries as i64)),
            ("head_hash", Json::s(&head)),
            ("checkpoint_streebog256", Json::s(&checkpoint_hash)),
            ("created_by", Json::s(actor)),
        ]);
        let id = self.insert_pub("audit_checkpoints", "chk", rec.clone());
        self.audit(actor, "audit.checkpoint", "",
            &format!("{} entries head {}", entries, &head[..16.min(head.len())]));
        let mut out = rec;
        out.set("id", Json::s(&id));
        out.set("note", Json::s("Store this checkpoint outside the firm \
            file. A rewritten audit chain will not match it. Hash \
            checkpoint, not a digital signature of identity."));
        Ok(out)
    }
    pub fn verify_audit_checkpoint(&self, checkpoint: &Json) -> bool {
        let entries = checkpoint.field_i64("entries") as usize;
        let rows = self.coll("audit");
        if rows.len() < entries { return false; }
        if entries == 0 { return checkpoint.field("head_hash") == "GENESIS"; }
        rows[entries - 1].field("hash") == checkpoint.field("head_hash")
    }
}

pub const COLLECTIONS_CHECK: &[&str] = COLLECTIONS;
