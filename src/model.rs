//! Hogg Legal domain core: data store, users, cases/matters, per-case access
//! control, documents, calendar, tasks, time, billing, trust ledger, reports,
//! client portal rules, notifications, backup/export and the audit chain.
//!
//! Access rule, enforced here in the data layer (never only in the GUI):
//! a login sees and acts on a case only where it holds a grant for that case.
//! No role bypasses case access in the application. Firm Admin manages
//! users, grants and whole-firm backup/restore, and with the backup or firm
//! passphrase can decrypt the whole firm file outside case grants; that
//! capability is stated plainly, audited, and never hidden. Admin cannot
//! self-grant case access without a second approver or an audited
//! break-glass grant with a recorded reason. An ethical wall overrides
//! any grant.
use crate::json::Json;
use crate::sha256::{hash_hex, hash_password, verify_password};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const COLLECTIONS: &[&str] = &[
    "users", "clients", "contacts", "matters", "grants", "walls", "documents",
    "notes", "events", "tasks", "time_entries", "invoices", "disbursements",
    "trust_entries", "payments", "templates", "notifications", "audit", "mailboxes", "emails", "ai_proposals",
    "legal_holds", "trust_reconciliations", "audit_checkpoints",
];

pub const ROLES: &[&str] = &["Partner", "Lawyer", "Paralegal", "Assistant", "Accounts", "Admin", "Client"];

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action { View, Edit, Manage, Billing, GrantAdmin }

fn level_rank(level: &str) -> i64 {
    match level { "view" => 1, "edit" => 2, "manage" => 3, _ => 0 }
}

pub fn now_epoch() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0)
}

/// Civil date (YYYY-MM-DD) from epoch seconds, UTC.
pub fn date_of(epoch: i64) -> String {
    let days = epoch.div_euclid(86400);
    let (y, m, d) = civil_from_days(days);
    format!("{:04}-{:02}-{:02}", y, m, d)
}
pub fn today() -> String { date_of(now_epoch()) }
pub fn date_or_today(date: &str) -> String { if date.is_empty() { today() } else { date.to_string() } }
pub fn now_stamp() -> String {
    let e = now_epoch();
    let secs = e.rem_euclid(86400);
    format!("{} {:02}:{:02}:{:02}", date_of(e), secs / 3600, (secs % 3600) / 60, secs % 60)
}
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}
pub fn add_days(date: &str, days: i64) -> String {
    let p: Vec<&str> = date.split('-').collect();
    if p.len() != 3 { return date.to_string(); }
    let (y, m, d) = (p[0].parse().unwrap_or(1970), p[1].parse().unwrap_or(1), p[2].parse().unwrap_or(1));
    date_of((days_from_civil(y, m, d) + days) * 86400)
}
pub fn days_between(a: &str, b: &str) -> i64 {
    let parse = |s: &str| {
        let p: Vec<&str> = s.split('-').collect();
        if p.len() != 3 { return 0; }
        days_from_civil(p[0].parse().unwrap_or(1970), p[1].parse().unwrap_or(1), p[2].parse().unwrap_or(1))
    };
    parse(b) - parse(a)
}

static COUNTER: AtomicU64 = AtomicU64::new(1);
pub fn random_token() -> String {
    let mut seed = Vec::new();
    #[cfg(unix)]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let mut buf = [0u8; 32];
            if f.read_exact(&mut buf).is_ok() { seed.extend_from_slice(&buf); }
        }
    }
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    seed.extend_from_slice(format!("{}:{}:{}", now_epoch(), std::process::id(), n).as_bytes());
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        seed.extend_from_slice(&d.as_nanos().to_be_bytes());
    }
    hash_hex(&String::from_utf8_lossy(&seed))
}

#[derive(Clone)]
pub struct Store {
    pub root: Json,
    /// Firm-file at-rest passphrase, memory only, never stored in the file.
    pub at_rest_passphrase: Option<String>,
    /// Streebog-256 of the firm file bytes as last loaded/saved by this
    /// process, for optimistic concurrency.
    pub disk_hash: String,
    pub disk_path: String,
}

impl Store {
    pub fn empty() -> Store {
        let mut m = BTreeMap::new();
        m.insert("firm".into(), Json::obj(vec![
            ("name", Json::s("Hogg Legal")),
            ("currency", Json::s("AUD")),
            ("tax_label", Json::s("GST")),
            ("tax_bps", Json::n(1000)),
            ("copyright", Json::s("Copyright (c) 2027 Matthew Hogg. All rights reserved.")),
            ("ai_enabled", Json::Bool(true)),
            ("ai_local_only", Json::Bool(true)),
        ]));
        m.insert("counters".into(), Json::Obj(BTreeMap::new()));
        for c in COLLECTIONS { m.insert(c.to_string(), Json::Arr(vec![])); }
        Store { root: Json::Obj(m), at_rest_passphrase: None, disk_hash: String::new(), disk_path: String::new() }
    }
    pub fn from_root(root: Json) -> Store {
        let mut store = Store { root, at_rest_passphrase: None,
            disk_hash: String::new(), disk_path: String::new() };
        for c in COLLECTIONS {
            if store.root.get(c).is_none() { store.root.set(c, Json::Arr(vec![])); }
        }
        store
    }
    /// Load the firm file. If it is GOST-encrypted at rest, the firm
    /// passphrase must be supplied (argument, or the
    /// HOGG_LEGAL_FIRM_PASSPHRASE environment variable at startup).
    /// A plaintext file loaded with a passphrase migrates to encrypted
    /// on the next save, with an audit entry and a printed warning.
    pub fn load(path: &Path) -> Result<Store, String> {
        let env = std::env::var("HOGG_LEGAL_FIRM_PASSPHRASE").ok()
            .filter(|p| !p.is_empty());
        Self::load_with_passphrase(path, env.as_deref())
    }
    pub fn load_with_passphrase(path: &Path, passphrase: Option<&str>)
        -> Result<Store, String> {
        if !path.exists() {
            let mut store = Store::empty();
            store.at_rest_passphrase = passphrase.map(|p| p.to_string());
            store.disk_path = path.display().to_string();
            return Ok(store);
        }
        let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
        if bytes.iter().all(|b| b.is_ascii_whitespace()) {
            let mut store = Store::empty();
            store.at_rest_passphrase = passphrase.map(|p| p.to_string());
            store.disk_hash = crate::security::bytes_hash(&bytes);
            store.disk_path = path.display().to_string();
            return Ok(store);
        }
        let disk_hash = crate::security::bytes_hash(&bytes);
        let encrypted = crate::security::is_encrypted_firm_file(&bytes);
        let mut store = if encrypted {
            let pass = passphrase.ok_or(
                "firm file is encrypted at rest (Russian GOST). Unlock it at \
                 startup with the HOGG_LEGAL_FIRM_PASSPHRASE environment \
                 variable; the passphrase is never stored in the file.")?;
            let mut st = crate::security::decrypt_firm_file(&bytes, pass)?;
            st.at_rest_passphrase = Some(pass.to_string());
            st
        } else {
            let text = String::from_utf8(bytes)
                .map_err(|_| "firm file is not valid UTF-8 JSON".to_string())?;
            let mut store = Store::from_root(Json::parse(&text)?);
            if let Some(pass) = passphrase {
                if pass.len() < 12 {
                    return Err("firm passphrase must be at least 12 characters".into());
                }
                eprintln!("WARNING: firm file {} is plaintext; it will be \
                    encrypted at rest (Russian GOST) on the next save.",
                    path.display());
                store.audit("system", "firmfile.encryption_migration", "",
                    "plaintext firm file will be encrypted at rest on next save");
                store.at_rest_passphrase = Some(pass.to_string());
            }
            store
        };
        store.disk_hash = disk_hash;
        store.disk_path = path.display().to_string();
        Ok(store)
    }
    pub fn save(&mut self, path: &Path) -> Result<(), String> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        // Optimistic concurrency: never silently overwrite a firm file
        // another process changed since we loaded it.
        if path.exists() && !self.disk_hash.is_empty()
            && self.disk_path == path.display().to_string() {
            let current = std::fs::read(path).map_err(|e| e.to_string())?;
            if crate::security::bytes_hash(&current) != self.disk_hash {
                return Err("firm file changed on disk since it was loaded \
                    (another Hogg Legal process saved first). Refusing to \
                    overwrite; restart/reload to pick up the newer file.".into());
            }
        }
        // Short-lived lock file so two processes cannot write at once.
        let lock_path = path.with_extension("json.lock");
        let lock = std::fs::OpenOptions::new().write(true).create_new(true)
            .open(&lock_path);
        let mut lock_file = match lock {
            Ok(f) => f,
            Err(_) => return Err(format!(
                "firm file is locked by another Hogg Legal process ({}). \
                 If no other process is running, delete that lock file.",
                lock_path.display())),
        };
        use std::io::Write as _;
        let _ = writeln!(lock_file, "pid {} {}", std::process::id(), now_stamp());
        let result = (|| {
            let bytes = match &self.at_rest_passphrase {
                Some(pass) => crate::security::encrypt_firm_file(self, pass)?,
                None => self.root.to_string_pretty().into_bytes(),
            };
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
            std::fs::rename(&tmp, path).map_err(|e| e.to_string())?;
            self.disk_hash = crate::security::bytes_hash(&bytes);
            self.disk_path = path.display().to_string();
            Ok(())
        })();
        drop(lock_file);
        let _ = std::fs::remove_file(&lock_path);
        result
    }
    /// Turn on (or change) firm-file encryption at rest. Admin only;
    /// takes effect on the next save. Losing the passphrase means the
    /// firm file cannot be opened; there is no recovery key.
    pub fn enable_at_rest_encryption(&mut self, actor: &str, passphrase: &str)
        -> Result<(), String> {
        if actor != "system" { self.require_admin(actor)?; }
        if passphrase.len() < 12 {
            return Err("firm passphrase must be at least 12 characters".into());
        }
        self.at_rest_passphrase = Some(passphrase.to_string());
        self.audit(actor, "firmfile.encryption_enabled", "",
            "firm file encrypted at rest (Russian GOST Kuznyechik + Streebog)");
        Ok(())
    }
    pub fn at_rest_encrypted(&self) -> bool { self.at_rest_passphrase.is_some() }
    pub fn firm(&self) -> Json { self.root.get("firm").cloned().unwrap_or(Json::Null) }
    pub fn set_firm(&mut self, actor: &str, name: &str, currency: &str, tax_label: &str, tax_bps: i64) -> Result<(), String> {
        self.require_admin(actor)?;
        let mut firm = self.firm();
        firm.set("name", Json::s(name));
        firm.set("currency", Json::s(currency));
        firm.set("tax_label", Json::s(tax_label));
        firm.set("tax_bps", Json::n(tax_bps));
        self.root.set("firm", firm);
        self.audit(actor, "firm.settings", "", name);
        Ok(())
    }
    pub fn coll(&self, name: &str) -> Vec<Json> {
        self.root.get(name).map(|v| v.as_arr().to_vec()).unwrap_or_default()
    }
    fn coll_mut(&mut self, name: &str) -> &mut Vec<Json> {
        if self.root.get(name).is_none() { self.root.set(name, Json::Arr(vec![])); }
        match self.root.get_mut(name) {
            Some(Json::Arr(a)) => a,
            _ => panic!("collection {} is not an array", name),
        }
    }
    pub fn find(&self, coll: &str, id: &str) -> Option<Json> {
        self.coll(coll).into_iter().find(|r| r.field("id") == id)
    }
    fn next_id(&mut self, prefix: &str) -> String {
        let mut counters = self.root.get("counters").cloned().unwrap_or(Json::Obj(BTreeMap::new()));
        let n = counters.field_i64(prefix) + 1;
        counters.set(prefix, Json::n(n));
        self.root.set("counters", counters);
        format!("{}-{}", prefix, n)
    }
    fn insert(&mut self, coll: &str, prefix: &str, mut rec: Json) -> String {
        let id = self.next_id(prefix);
        rec.set("id", Json::s(&id));
        if rec.field("created").is_empty() { rec.set("created", Json::s(&now_stamp())); }
        self.coll_mut(coll).push(rec);
        id
    }
    fn update(&mut self, coll: &str, id: &str, fields: Vec<(&str, Json)>) -> Result<(), String> {
        for rec in self.coll_mut(coll).iter_mut() {
            if rec.field("id") == id {
                for (k, v) in fields { rec.set(k, v); }
                rec.set("updated", Json::s(&now_stamp()));
                return Ok(());
            }
        }
        Err(format!("{} {} not found", coll, id))
    }
    fn remove(&mut self, coll: &str, id: &str) {
        self.coll_mut(coll).retain(|r| r.field("id") != id);
    }
    pub(crate) fn insert_pub(&mut self, coll: &str, prefix: &str, rec: Json) -> String {
        self.insert(coll, prefix, rec)
    }
    pub(crate) fn update_pub(&mut self, coll: &str, id: &str, fields: Vec<(&str, Json)>)
        -> Result<(), String> { self.update(coll, id, fields) }
    pub(crate) fn remove_pub(&mut self, coll: &str, id: &str) { self.remove(coll, id); }

    // ---------- audit ----------
    pub fn audit(&mut self, actor: &str, action: &str, matter_id: &str, detail: &str) {
        let prev = self.coll("audit").last().map(|r| r.field("hash").to_string())
            .unwrap_or_else(|| "GENESIS".to_string());
        let stamp = now_stamp();
        let hash = hash_hex(&format!("{}|{}|{}|{}|{}|{}", prev, stamp, actor, action, matter_id, detail));
        let rec = Json::obj(vec![
            ("time", Json::s(&stamp)), ("actor", Json::s(actor)), ("action", Json::s(action)),
            ("matter_id", Json::s(matter_id)), ("detail", Json::s(detail)),
            ("prev_hash", Json::s(&prev)), ("hash", Json::s(&hash)),
        ]);
        self.insert("audit", "aud", rec);
    }
    pub fn verify_audit(&self) -> Result<usize, String> {
        let mut prev = "GENESIS".to_string();
        let rows = self.coll("audit");
        for r in &rows {
            if r.field("prev_hash") != prev { return Err(format!("audit chain broken at {}", r.field("id"))); }
            let expect = hash_hex(&format!("{}|{}|{}|{}|{}|{}",
                prev, r.field("time"), r.field("actor"), r.field("action"),
                r.field("matter_id"), r.field("detail")));
            if expect != r.field("hash") { return Err(format!("audit entry {} altered", r.field("id"))); }
            prev = r.field("hash").to_string();
        }
        Ok(rows.len())
    }
    pub fn audit_for_matter(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        self.require(actor, matter_id, Action::Manage)?;
        Ok(self.coll("audit").into_iter().filter(|r| r.field("matter_id") == matter_id).collect())
    }

    // ---------- users and login ----------
    pub fn user(&self, id: &str) -> Option<Json> { self.find("users", id) }
    pub fn user_by_email(&self, email: &str) -> Option<Json> {
        let e = email.trim().to_lowercase();
        self.coll("users").into_iter().find(|u| u.field("email").to_lowercase() == e)
    }
    pub fn is_client(&self, actor: &str) -> bool {
        self.user(actor).map(|u| u.field("role") == "Client").unwrap_or(false)
    }
    pub fn is_admin(&self, actor: &str) -> bool {
        self.user(actor).map(|u| u.field("role") == "Admin" && u.field_bool("active")).unwrap_or(false)
    }
    pub fn require_admin(&self, actor: &str) -> Result<(), String> {
        if self.is_admin(actor) { Ok(()) } else { Err("firm Admin login required".into()) }
    }
    fn require_staff(&self, actor: &str) -> Result<Json, String> {
        let u = self.user(actor).ok_or("login required")?;
        if !u.field_bool("active") { return Err("login is deactivated".into()); }
        if u.field("role") == "Client" { return Err("staff login required".into()); }
        Ok(u)
    }
    /// Create a login. First user bootstraps as Admin; afterwards Admin only.
    pub fn create_user(&mut self, actor: &str, name: &str, email: &str, role: &str,
                       password: &str, client_id: &str, rate_cents: i64) -> Result<String, String> {
        let bootstrap = self.coll("users").is_empty();
        if !bootstrap { self.require_admin(actor)?; }
        if name.trim().is_empty() || !email.contains('@') { return Err("name and a valid email are required".into()); }
        if password.len() < 10 { return Err("password must be at least 10 characters".into()); }
        if !ROLES.contains(&role) { return Err(format!("unknown role {}", role)); }
        if role == "Client" && self.find("clients", client_id).is_none() {
            return Err("client portal login must link to a client record".into());
        }
        if self.user_by_email(email).is_some() { return Err("a login with that email already exists".into()); }
        let role = if bootstrap { "Admin" } else { role };
        let salt = &random_token()[..16];
        let rec = Json::obj(vec![
            ("name", Json::s(name.trim())), ("email", Json::s(email.trim())),
            ("role", Json::s(role)), ("client_id", Json::s(client_id)),
            ("rate_cents", Json::n(rate_cents)), ("active", Json::Bool(true)),
            ("password_hash", Json::s(&hash_password(password, salt))),
            ("must_change", Json::Bool(!bootstrap)),
            ("failed", Json::n(0)), ("locked_until", Json::n(0)),
        ]);
        let id = self.insert("users", "usr", rec);
        self.audit(if bootstrap { &id } else { actor }, "user.create", "", &format!("{} <{}> role {}", name, email, role));
        Ok(id)
    }
    pub fn set_user_active(&mut self, actor: &str, user_id: &str, active: bool) -> Result<(), String> {
        self.require_admin(actor)?;
        if actor == user_id && !active { return Err("you cannot deactivate your own login".into()); }
        self.update("users", user_id, vec![("active", Json::Bool(active))])?;
        self.audit(actor, if active { "user.activate" } else { "user.deactivate" }, "", user_id);
        Ok(())
    }
    pub fn reset_password(&mut self, actor: &str, user_id: &str, password: &str) -> Result<(), String> {
        self.require_admin(actor)?;
        if password.len() < 10 { return Err("password must be at least 10 characters".into()); }
        let salt = &random_token()[..16];
        self.update("users", user_id, vec![
            ("password_hash", Json::s(&hash_password(password, salt))),
            ("must_change", Json::Bool(true)), ("failed", Json::n(0)), ("locked_until", Json::n(0)),
        ])?;
        self.audit(actor, "user.password_reset", "", user_id);
        Ok(())
    }
    pub fn change_password(&mut self, actor: &str, current: &str, new_password: &str) -> Result<(), String> {
        let u = self.user(actor).ok_or("login required")?;
        if !verify_password(current, u.field("password_hash")) { return Err("current password is wrong".into()); }
        if new_password.len() < 10 { return Err("password must be at least 10 characters".into()); }
        let salt = &random_token()[..16];
        self.update("users", actor, vec![
            ("password_hash", Json::s(&hash_password(new_password, salt))),
            ("must_change", Json::Bool(false)),
        ])?;
        self.audit(actor, "user.password_change", "", "");
        Ok(())
    }
    /// Login with throttling: 5 failures locks the login for 15 minutes.
    pub fn login(&mut self, email: &str, password: &str, at_epoch: i64) -> Result<String, String> {
        let u = self.user_by_email(email).ok_or("invalid email or password")?;
        let id = u.field("id").to_string();
        if !u.field_bool("active") { return Err("this login is deactivated".into()); }
        if u.field_i64("locked_until") > at_epoch {
            return Err("login locked after repeated failures; try again later".into());
        }
        if verify_password(password, u.field("password_hash")) {
            let _ = self.update("users", &id, vec![("failed", Json::n(0)), ("locked_until", Json::n(0)),
                ("last_login", Json::s(&now_stamp()))]);
            self.audit(&id, "login.ok", "", email);
            Ok(id)
        } else {
            let failed = u.field_i64("failed") + 1;
            let locked = if failed >= 5 { at_epoch + 900 } else { 0 };
            let _ = self.update("users", &id, vec![("failed", Json::n(failed)), ("locked_until", Json::n(locked))]);
            self.audit(&id, "login.fail", "", email);
            Err("invalid email or password".into())
        }
    }
    pub fn list_users(&self, actor: &str) -> Result<Vec<Json>, String> {
        self.require_admin(actor)?;
        Ok(self.coll("users").into_iter().map(|mut u| { u.set("password_hash", Json::s("")); u }).collect())
    }
    /// Staff directory (names/roles only) for assignment pickers.
    pub fn directory(&self, actor: &str) -> Result<Vec<Json>, String> {
        self.require_staff(actor)?;
        Ok(self.coll("users").into_iter()
            .filter(|u| u.field_bool("active") && u.field("role") != "Client")
            .map(|u| Json::obj(vec![
                ("id", Json::s(u.field("id"))), ("name", Json::s(u.field("name"))),
                ("role", Json::s(u.field("role"))), ("rate_cents", Json::n(u.field_i64("rate_cents"))),
            ])).collect())
    }

    // ---------- access control ----------
    pub fn grant_for(&self, user_id: &str, matter_id: &str) -> Option<Json> {
        self.coll("grants").into_iter()
            .find(|g| g.field("user_id") == user_id && g.field("matter_id") == matter_id)
    }
    pub fn walled(&self, user_id: &str, matter_id: &str) -> bool {
        self.coll("walls").iter().any(|w| w.field("user_id") == user_id && w.field("matter_id") == matter_id)
    }
    pub fn can(&self, user_id: &str, matter_id: &str, action: Action) -> bool {
        let user = match self.user(user_id) { Some(u) => u, None => return false };
        if !user.field_bool("active") { return false; }
        let matter = match self.find("matters", matter_id) { Some(m) => m, None => return false };
        if self.walled(user_id, matter_id) { return false; }
        if action == Action::GrantAdmin {
            if user.field("role") == "Admin" { return true; }
            return self.grant_for(user_id, matter_id)
                .map(|g| level_rank(g.field("level")) >= 3).unwrap_or(false);
        }
        let grant = match self.grant_for(user_id, matter_id) { Some(g) => g, None => return false };
        if user.field("role") == "Client" {
            // Portal: only own client's matters, view and invoice view only.
            if matter.field("client_id") != user.field("client_id") { return false; }
            return matches!(action, Action::View | Action::Billing);
        }
        match action {
            Action::View => level_rank(grant.field("level")) >= 1,
            Action::Edit => level_rank(grant.field("level")) >= 2,
            Action::Manage => level_rank(grant.field("level")) >= 3,
            Action::Billing => grant.field_bool("billing") || level_rank(grant.field("level")) >= 3,
            Action::GrantAdmin => unreachable!(),
        }
    }
    pub fn require(&self, user_id: &str, matter_id: &str, action: Action) -> Result<Json, String> {
        if self.can(user_id, matter_id, action) {
            self.find("matters", matter_id).ok_or_else(|| "case not found".to_string())
        } else {
            // Same message whether the case exists or not: no leakage.
            Err("case not found or access not granted".into())
        }
    }
    pub fn visible_matters(&self, user_id: &str) -> Vec<Json> {
        self.coll("matters").into_iter()
            .filter(|m| self.can(user_id, m.field("id"), Action::View)).collect()
    }
    pub fn grant_access(&mut self, actor: &str, user_id: &str, matter_id: &str,
                        level: &str, billing: bool) -> Result<(), String> {
        self.grant_access_with_reason(actor, user_id, matter_id, level, billing, "", "")
    }
    /// Grant access with a recorded reason. Nobody grants themselves
    /// case access: a self-grant needs a second approver (firm Admin or
    /// a case manager, not the grantee), or the audited break-glass
    /// route below. Every grant/wall change audit-logs actor and reason.
    pub fn grant_access_with_reason(&mut self, actor: &str, user_id: &str,
                        matter_id: &str, level: &str, billing: bool,
                        reason: &str, approver: &str) -> Result<(), String> {
        if actor == user_id {
            let ok = !approver.is_empty() && approver != user_id
                && (self.is_admin(approver)
                    || self.can(approver, matter_id, Action::Manage));
            if !ok {
                return Err("you cannot grant yourself case access. A second                     approver (firm Admin or a case manager) must approve it,                     or use the audited break-glass grant with a reason.".into());
            }
            if reason.trim().len() < 4 {
                return Err("a self-grant needs a recorded reason".into());
            }
        }
        if !self.can(actor, matter_id, Action::GrantAdmin) {
            return Err("only firm Admin or a case manager can grant access".into());
        }
        if self.user(user_id).is_none() { return Err("user not found".into()); }
        if level_rank(level) == 0 { return Err("level must be view, edit or manage".into()); }
        if self.walled(user_id, matter_id) {
            return Err("that login is behind an ethical wall on this case; remove the wall first".into());
        }
        match self.grant_for(user_id, matter_id) {
            Some(g) => {
                let gid = g.field("id").to_string();
                self.update("grants", &gid, vec![("level", Json::s(level)), ("billing", Json::Bool(billing))])?;
            }
            None => {
                let rec = Json::obj(vec![
                    ("user_id", Json::s(user_id)), ("matter_id", Json::s(matter_id)),
                    ("level", Json::s(level)), ("billing", Json::Bool(billing)),
                    ("granted_by", Json::s(actor)),
                ]);
                self.insert("grants", "grt", rec);
            }
        }
        self.notify(user_id, matter_id, &format!("You were granted {} access to a case.", level));
        self.audit(actor, "grant.set", matter_id,
            &format!("{} level {} billing {} reason: {} approver: {}",
                user_id, level, billing,
                if reason.trim().is_empty() { "(none recorded)" } else { reason.trim() },
                if approver.is_empty() { "-" } else { approver }));
        Ok(())
    }
    /// Break-glass self-grant for a single-Admin firm: Admin only, reason
    /// mandatory, grant flagged break_glass, every other Admin/Partner
    /// notified, fully audit-logged. Never silent.
    pub fn break_glass_grant(&mut self, actor: &str, matter_id: &str,
                             level: &str, reason: &str) -> Result<(), String> {
        self.require_admin(actor)?;
        if reason.trim().len() < 10 {
            return Err("break-glass access needs a recorded reason (10+ characters)".into());
        }
        if self.find("matters", matter_id).is_none() {
            return Err("case not found".into());
        }
        if self.walled(actor, matter_id) {
            return Err("you are behind an ethical wall on this case;                         break-glass does not override a wall".into());
        }
        if level_rank(level) == 0 { return Err("level must be view, edit or manage".into()); }
        match self.grant_for(actor, matter_id) {
            Some(g) => {
                let gid = g.field("id").to_string();
                self.update("grants", &gid, vec![
                    ("level", Json::s(level)), ("break_glass", Json::Bool(true)),
                    ("break_glass_reason", Json::s(reason.trim()))])?;
            }
            None => {
                let rec = Json::obj(vec![
                    ("user_id", Json::s(actor)), ("matter_id", Json::s(matter_id)),
                    ("level", Json::s(level)), ("billing", Json::Bool(false)),
                    ("granted_by", Json::s(actor)),
                    ("break_glass", Json::Bool(true)),
                    ("break_glass_reason", Json::s(reason.trim())),
                ]);
                self.insert("grants", "grt", rec);
            }
        }
        let others: Vec<String> = self.coll("users").iter()
            .filter(|u| u.field_bool("active") && u.field("id") != actor
                && matches!(u.field("role"), "Admin" | "Partner"))
            .map(|u| u.field("id").to_string()).collect();
        for uid in others {
            self.notify(&uid, "", &format!(
                "BREAK-GLASS: Admin {} granted themselves {} access to a case. Reason: {}",
                actor, level, reason.trim()));
        }
        self.audit(actor, "grant.break_glass", matter_id,
            &format!("level {} reason: {}", level, reason.trim()));
        Ok(())
    }
    pub fn revoke_access(&mut self, actor: &str, user_id: &str, matter_id: &str) -> Result<(), String> {
        if !self.can(actor, matter_id, Action::GrantAdmin) {
            return Err("only firm Admin or a case manager can revoke access".into());
        }
        if let Some(g) = self.grant_for(user_id, matter_id) {
            let gid = g.field("id").to_string();
            self.remove("grants", &gid);
        }
        self.audit(actor, "grant.revoke", matter_id, user_id);
        Ok(())
    }
    pub fn set_wall(&mut self, actor: &str, user_id: &str, matter_id: &str, reason: &str) -> Result<(), String> {
        if !self.can(actor, matter_id, Action::GrantAdmin) {
            return Err("only firm Admin or a case manager can set an ethical wall".into());
        }
        if !self.walled(user_id, matter_id) {
            let rec = Json::obj(vec![
                ("user_id", Json::s(user_id)), ("matter_id", Json::s(matter_id)),
                ("reason", Json::s(reason)), ("set_by", Json::s(actor)),
            ]);
            self.insert("walls", "wal", rec);
        }
        self.audit(actor, "wall.set", matter_id, &format!("{} {}", user_id, reason));
        Ok(())
    }
    pub fn remove_wall(&mut self, actor: &str, user_id: &str, matter_id: &str) -> Result<(), String> {
        self.require_admin(actor)?;
        if actor == user_id {
            return Err("you cannot remove your own ethical wall; another                         firm Admin must do it".into());
        }
        let ids: Vec<String> = self.coll("walls").iter()
            .filter(|w| w.field("user_id") == user_id && w.field("matter_id") == matter_id)
            .map(|w| w.field("id").to_string()).collect();
        for id in ids { self.remove("walls", &id); }
        self.audit(actor, "wall.remove", matter_id, user_id);
        Ok(())
    }
    pub fn case_team(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        if !self.can(actor, matter_id, Action::GrantAdmin) && !self.can(actor, matter_id, Action::Manage) {
            return Err("case not found or access not granted".into());
        }
        Ok(self.coll("grants").into_iter().filter(|g| g.field("matter_id") == matter_id).map(|g| {
            let u = self.user(g.field("user_id"));
            Json::obj(vec![
                ("user_id", Json::s(g.field("user_id"))),
                ("name", Json::s(u.as_ref().map(|x| x.field("name")).unwrap_or(""))),
                ("role", Json::s(u.as_ref().map(|x| x.field("role")).unwrap_or(""))),
                ("level", Json::s(g.field("level"))), ("billing", Json::Bool(g.field_bool("billing"))),
            ])
        }).collect())
    }

    // ---------- clients, contacts, conflicts ----------
    pub fn create_client(&mut self, actor: &str, name: &str, kind: &str, email: &str,
                         phone: &str, address: &str, notes: &str) -> Result<String, String> {
        self.require_staff(actor)?;
        if name.trim().is_empty() { return Err("client name is required".into()); }
        let rec = Json::obj(vec![
            ("name", Json::s(name.trim())), ("kind", Json::s(kind)),
            ("email", Json::s(email)), ("phone", Json::s(phone)),
            ("address", Json::s(address)), ("notes", Json::s(notes)),
            ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("clients", "cli", rec);
        self.audit(actor, "client.create", "", name);
        Ok(id)
    }
    pub fn visible_clients(&self, actor: &str) -> Vec<Json> {
        let user = match self.user(actor) { Some(u) => u, None => return vec![] };
        if user.field("role") == "Admin" { return self.coll("clients"); }
        if user.field("role") == "Client" {
            return self.coll("clients").into_iter()
                .filter(|c| c.field("id") == user.field("client_id")).collect();
        }
        let linked: Vec<String> = self.visible_matters(actor).iter()
            .map(|m| m.field("client_id").to_string()).collect();
        self.coll("clients").into_iter()
            .filter(|c| linked.contains(&c.field("id").to_string()) || c.field("created_by") == actor)
            .collect()
    }
    pub fn create_contact(&mut self, actor: &str, name: &str, organisation: &str, role: &str,
                          email: &str, phone: &str, matter_id: &str) -> Result<String, String> {
        self.require_staff(actor)?;
        if !matter_id.is_empty() { self.require(actor, matter_id, Action::Edit)?; }
        if name.trim().is_empty() { return Err("contact name is required".into()); }
        let rec = Json::obj(vec![
            ("name", Json::s(name.trim())), ("organisation", Json::s(organisation)),
            ("role", Json::s(role)), ("email", Json::s(email)), ("phone", Json::s(phone)),
            ("matter_id", Json::s(matter_id)), ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("contacts", "con", rec);
        self.audit(actor, "contact.create", matter_id, name);
        Ok(id)
    }
    pub fn visible_contacts(&self, actor: &str) -> Vec<Json> {
        if self.is_client(actor) { return vec![]; }
        self.coll("contacts").into_iter().filter(|c| {
            c.field("created_by") == actor
                || (!c.field("matter_id").is_empty() && self.can(actor, c.field("matter_id"), Action::View))
        }).collect()
    }
    /// Conflict check: firm-wide name search returning names and matter numbers
    /// only — never case titles, documents or details the searcher cannot see.
    pub fn conflict_check(&mut self, actor: &str, name: &str) -> Result<Vec<Json>, String> {
        self.require_staff(actor)?;
        let needle = name.trim().to_lowercase();
        if needle.len() < 2 { return Err("enter at least two characters to conflict-check".into()); }
        let mut hits = Vec::new();
        for c in self.coll("clients") {
            if c.field("name").to_lowercase().contains(&needle) {
                hits.push(Json::obj(vec![("source", Json::s("client")), ("name", Json::s(c.field("name"))),
                    ("matter_number", Json::s(""))]));
            }
        }
        for m in self.coll("matters") {
            for party in m.field("parties").split(';') {
                if party.trim().to_lowercase().contains(&needle) && !party.trim().is_empty() {
                    hits.push(Json::obj(vec![("source", Json::s("party")), ("name", Json::s(party.trim())),
                        ("matter_number", Json::s(m.field("number")))]));
                }
            }
            if m.field("opposing").to_lowercase().contains(&needle) && !m.field("opposing").is_empty() {
                hits.push(Json::obj(vec![("source", Json::s("opposing party")),
                    ("name", Json::s(m.field("opposing"))), ("matter_number", Json::s(m.field("number")))]));
            }
        }
        for c in self.coll("contacts") {
            if c.field("name").to_lowercase().contains(&needle)
                || c.field("organisation").to_lowercase().contains(&needle) {
                hits.push(Json::obj(vec![("source", Json::s("contact")), ("name", Json::s(c.field("name"))),
                    ("matter_number", Json::s(""))]));
            }
        }
        self.audit(actor, "conflict.check", "", &format!("{} -> {} hits", name, hits.len()));
        Ok(hits)
    }

    // ---------- matters ----------
    pub fn create_matter(&mut self, actor: &str, client_id: &str, title: &str, practice_area: &str,
                         court: &str, jurisdiction: &str, opposing: &str, parties: &str,
                         limitation_date: &str) -> Result<String, String> {
        self.require_staff(actor)?;
        if self.find("clients", client_id).is_none() { return Err("client not found".into()); }
        if title.trim().is_empty() { return Err("case title is required".into()); }
        let year = &today()[..4];
        let count = self.coll("matters").iter()
            .filter(|m| m.field("number").starts_with(year)).count() + 1;
        let number = format!("{}-{:04}", year, count);
        let rec = Json::obj(vec![
            ("number", Json::s(&number)), ("client_id", Json::s(client_id)),
            ("title", Json::s(title.trim())), ("practice_area", Json::s(practice_area)),
            ("court", Json::s(court)), ("jurisdiction", Json::s(jurisdiction)),
            ("opposing", Json::s(opposing)), ("parties", Json::s(parties)),
            ("status", Json::s("open")), ("opened", Json::s(&today())),
            ("limitation_date", Json::s(limitation_date)),
            ("responsible", Json::s(actor)), ("archived", Json::Bool(false)),
            ("retention_until", Json::s("")),
        ]);
        let id = self.insert("matters", "mat", rec);
        // Creator manages the case; everyone else needs an explicit grant.
        let grant = Json::obj(vec![
            ("user_id", Json::s(actor)), ("matter_id", Json::s(&id)),
            ("level", Json::s("manage")), ("billing", Json::Bool(true)),
            ("granted_by", Json::s(actor)),
        ]);
        self.insert("grants", "grt", grant);
        self.audit(actor, "matter.create", &id, &format!("{} {}", number, title));
        Ok(id)
    }
    pub fn update_matter(&mut self, actor: &str, matter_id: &str, title: &str, practice_area: &str,
                         court: &str, jurisdiction: &str, opposing: &str, parties: &str,
                         status: &str, limitation_date: &str) -> Result<(), String> {
        self.require(actor, matter_id, Action::Edit)?;
        if self.matter_on_hold(matter_id) {
            return Err("case is on legal hold and cannot be edited by any                         login, including Admin".into());
        }
        self.update("matters", matter_id, vec![
            ("title", Json::s(title)), ("practice_area", Json::s(practice_area)),
            ("court", Json::s(court)), ("jurisdiction", Json::s(jurisdiction)),
            ("opposing", Json::s(opposing)), ("parties", Json::s(parties)),
            ("status", Json::s(status)), ("limitation_date", Json::s(limitation_date)),
        ])?;
        self.audit(actor, "matter.update", matter_id, title);
        Ok(())
    }
    pub fn archive_matter(&mut self, actor: &str, matter_id: &str, retention_until: &str) -> Result<(), String> {
        self.require(actor, matter_id, Action::Manage)?;
        if self.matter_on_hold(matter_id) {
            return Err("case is on legal hold and cannot be archived".into());
        }
        self.update("matters", matter_id, vec![
            ("archived", Json::Bool(true)), ("status", Json::s("archived")),
            ("retention_until", Json::s(retention_until)),
        ])?;
        self.audit(actor, "matter.archive", matter_id, retention_until);
        Ok(())
    }
    pub fn retention_due(&self, actor: &str, on_date: &str) -> Vec<Json> {
        self.visible_matters(actor).into_iter()
            .filter(|m| m.field_bool("archived")
                && !m.field("retention_until").is_empty()
                && m.field("retention_until") <= on_date)
            .collect()
    }
    pub fn view_matter(&mut self, actor: &str, matter_id: &str) -> Result<Json, String> {
        let m = self.require(actor, matter_id, Action::View)?;
        self.audit(actor, "matter.view", matter_id, m.field("number"));
        Ok(m)
    }

    // ---------- documents ----------
    pub fn add_document(&mut self, actor: &str, matter_id: &str, title: &str, filename: &str,
                        tags: &str, privileged: bool, shared: bool, content: &str) -> Result<String, String> {
        self.require(actor, matter_id, Action::Edit)?;
        if title.trim().is_empty() { return Err("document title is required".into()); }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("title", Json::s(title.trim())),
            ("filename", Json::s(filename)), ("tags", Json::s(tags)),
            ("privileged", Json::Bool(privileged)),
            // Privileged material is never portal-shared, whatever was ticked.
            ("shared", Json::Bool(shared && !privileged)),
            ("content", Json::s(content)), ("version", Json::n(1)),
            ("group", Json::s("")), ("author", Json::s(actor)),
            ("sha256", Json::s(&hash_hex(content))),
        ]);
        let id = self.insert("documents", "doc", rec);
        let _ = self.update("documents", &id, vec![("group", Json::s(&id))]);
        self.audit(actor, "document.add", matter_id, title);
        Ok(id)
    }
    pub fn new_document_version(&mut self, actor: &str, document_id: &str, content: &str) -> Result<String, String> {
        let doc = self.find("documents", document_id).ok_or("document not found")?;
        let matter_id = doc.field("matter_id").to_string();
        self.require(actor, &matter_id, Action::Edit)?;
        let group = if doc.field("group").is_empty() { document_id.to_string() } else { doc.field("group").to_string() };
        let version = self.coll("documents").iter()
            .filter(|d| d.field("group") == group).map(|d| d.field_i64("version")).max().unwrap_or(1) + 1;
        let rec = Json::obj(vec![
            ("matter_id", Json::s(&matter_id)), ("title", Json::s(doc.field("title"))),
            ("filename", Json::s(doc.field("filename"))), ("tags", Json::s(doc.field("tags"))),
            ("privileged", Json::Bool(doc.field_bool("privileged"))),
            ("shared", Json::Bool(doc.field_bool("shared")
                && !doc.field_bool("privileged"))),
            ("content", Json::s(content)), ("version", Json::n(version)),
            ("group", Json::s(&group)), ("author", Json::s(actor)),
            ("sha256", Json::s(&hash_hex(content))),
        ]);
        let id = self.insert("documents", "doc", rec);
        self.audit(actor, "document.version", &matter_id,
            &format!("{} v{}", doc.field("title"), version));
        Ok(id)
    }
    fn document_visible(&self, actor: &str, doc: &Json) -> bool {
        if !self.can(actor, doc.field("matter_id"), Action::View) { return false; }
        let user = match self.user(actor) { Some(u) => u, None => return false };
        if user.field("role") == "Client" {
            return doc.field_bool("shared") && !doc.field_bool("privileged");
        }
        true
    }
    pub fn list_documents(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        self.require(actor, matter_id, Action::View)?;
        Ok(self.coll("documents").into_iter()
            .filter(|d| d.field("matter_id") == matter_id && self.document_visible(actor, d))
            .map(|mut d| { d.set("content", Json::s("")); d })
            .collect())
    }
    pub fn get_document(&mut self, actor: &str, document_id: &str) -> Result<Json, String> {
        let doc = self.find("documents", document_id).ok_or("document not found")?;
        if !self.document_visible(actor, &doc) {
            return Err("document not found or access not granted".into());
        }
        let matter_id = doc.field("matter_id").to_string();
        let title = doc.field("title").to_string();
        self.audit(actor, "document.view", &matter_id, &title);
        Ok(doc)
    }

    // ---------- notes / correspondence / timeline ----------
    pub fn add_note(&mut self, actor: &str, matter_id: &str, kind: &str, subject: &str,
                    body: &str, shared: bool) -> Result<String, String> {
        let user = self.user(actor).ok_or("login required")?;
        if user.field("role") == "Client" {
            // Portal clients may message the team on their own granted case.
            self.require(actor, matter_id, Action::View)?;
            if kind != "message" { return Err("client portal can send messages only".into()); }
        } else {
            self.require(actor, matter_id, Action::Edit)?;
        }
        if body.trim().is_empty() { return Err("note body is required".into()); }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("kind", Json::s(kind)),
            ("subject", Json::s(subject)), ("body", Json::s(body)),
            ("privileged", Json::Bool(kind == "privileged")),
            ("shared", Json::Bool((shared || kind == "message")
                && kind != "privileged")),
            ("author", Json::s(actor)),
        ]);
        let id = self.insert("notes", "not", rec);
        self.audit(actor, "note.add", matter_id, subject);
        // Notify the rest of the case team.
        let team: Vec<String> = self.coll("grants").iter()
            .filter(|g| g.field("matter_id") == matter_id && g.field("user_id") != actor)
            .map(|g| g.field("user_id").to_string()).collect();
        for uid in team {
            self.notify(&uid, matter_id, &format!("New {} on a case: {}", kind, subject));
        }
        Ok(id)
    }
    pub fn list_notes(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        self.require(actor, matter_id, Action::View)?;
        let is_client = self.user(actor).map(|u| u.field("role") == "Client").unwrap_or(false);
        Ok(self.coll("notes").into_iter()
            .filter(|n| n.field("matter_id") == matter_id
                && (!is_client || (n.field_bool("shared") && !n.field_bool("privileged"))))
            .collect())
    }

    // ---------- calendar and tasks ----------
    pub fn add_event(&mut self, actor: &str, matter_id: &str, title: &str, kind: &str,
                     date: &str, time: &str, location: &str, reminder_days: i64) -> Result<String, String> {
        self.require(actor, matter_id, Action::Edit)?;
        if title.trim().is_empty() || date.len() != 10 { return Err("event title and YYYY-MM-DD date are required".into()); }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("title", Json::s(title.trim())),
            ("kind", Json::s(kind)), ("date", Json::s(date)), ("time", Json::s(time)),
            ("location", Json::s(location)), ("reminder_days", Json::n(reminder_days)),
            ("done", Json::Bool(false)), ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("events", "evt", rec);
        self.audit(actor, "event.add", matter_id, &format!("{} {}", date, title));
        Ok(id)
    }
    pub fn list_events(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        if self.is_client(actor) { return Err("case not found or access not granted".into()); }
        self.require(actor, matter_id, Action::View)?;
        let mut rows: Vec<Json> = self.coll("events").into_iter()
            .filter(|e| e.field("matter_id") == matter_id).collect();
        rows.sort_by(|a, b| a.field("date").cmp(b.field("date")));
        Ok(rows)
    }
    pub fn upcoming_events(&self, actor: &str, from_date: &str, days: i64) -> Vec<Json> {
        if self.is_client(actor) { return vec![]; }
        let until = add_days(from_date, days);
        let mut rows: Vec<Json> = self.coll("events").into_iter()
            .filter(|e| !e.field_bool("done")
                && e.field("date") >= from_date && e.field("date") <= until.as_str()
                && self.can(actor, e.field("matter_id"), Action::View))
            .collect();
        // Limitation dates surface as deadline rows too.
        for m in self.visible_matters(actor) {
            let lim = m.field("limitation_date");
            if !lim.is_empty() && lim >= from_date && lim <= until.as_str() && !m.field_bool("archived") {
                rows.push(Json::obj(vec![
                    ("id", Json::s("")), ("matter_id", Json::s(m.field("id"))),
                    ("title", Json::s(&format!("LIMITATION DATE - {}", m.field("number")))),
                    ("kind", Json::s("limitation")), ("date", Json::s(lim)),
                    ("time", Json::s("")), ("location", Json::s("")), ("done", Json::Bool(false)),
                ]));
            }
        }
        rows.sort_by(|a, b| a.field("date").cmp(b.field("date")));
        rows
    }
    pub fn add_task(&mut self, actor: &str, matter_id: &str, title: &str, assignee: &str,
                    due: &str, checklist: &str) -> Result<String, String> {
        self.require(actor, matter_id, Action::Edit)?;
        if title.trim().is_empty() { return Err("task title is required".into()); }
        if !assignee.is_empty() && !self.can(assignee, matter_id, Action::View) {
            return Err("assignee has no access grant on this case; grant access first".into());
        }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("title", Json::s(title.trim())),
            ("assignee", Json::s(assignee)), ("due", Json::s(due)),
            ("checklist", Json::s(checklist)), ("done", Json::Bool(false)),
            ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("tasks", "tsk", rec);
        if !assignee.is_empty() && assignee != actor {
            self.notify(assignee, matter_id, &format!("Task assigned: {} (due {})", title, due));
        }
        self.audit(actor, "task.add", matter_id, title);
        Ok(id)
    }
    pub fn complete_task(&mut self, actor: &str, task_id: &str) -> Result<(), String> {
        let task = self.find("tasks", task_id).ok_or("task not found")?;
        let matter_id = task.field("matter_id").to_string();
        self.require(actor, &matter_id, Action::Edit)?;
        self.update("tasks", task_id, vec![("done", Json::Bool(true)),
            ("done_by", Json::s(actor)), ("done_at", Json::s(&now_stamp()))])?;
        self.audit(actor, "task.done", &matter_id, task.field("title"));
        Ok(())
    }
    pub fn list_tasks(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        if self.is_client(actor) { return Err("case not found or access not granted".into()); }
        self.require(actor, matter_id, Action::View)?;
        Ok(self.coll("tasks").into_iter().filter(|t| t.field("matter_id") == matter_id).collect())
    }
    pub fn my_tasks(&self, actor: &str) -> Vec<Json> {
        if self.is_client(actor) { return vec![]; }
        self.coll("tasks").into_iter()
            .filter(|t| t.field("assignee") == actor && !t.field_bool("done")
                && self.can(actor, t.field("matter_id"), Action::View))
            .collect()
    }

    // ---------- time, disbursements, billing ----------
    pub fn add_time(&mut self, actor: &str, matter_id: &str, date: &str, minutes: i64,
                    description: &str, billable: bool, rate_cents: i64) -> Result<String, String> {
        self.require(actor, matter_id, Action::Edit)?;
        if minutes <= 0 { return Err("minutes must be positive".into()); }
        let user = self.user(actor).unwrap();
        let rate = if rate_cents > 0 { rate_cents } else { user.field_i64("rate_cents") };
        let amount = (minutes * rate + 30) / 60;
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("user_id", Json::s(actor)),
            ("date", Json::s(&date_or_today(date))),
            ("minutes", Json::n(minutes)), ("description", Json::s(description)),
            ("billable", Json::Bool(billable)), ("rate_cents", Json::n(rate)),
            ("amount_cents", Json::n(amount)), ("invoice_id", Json::s("")),
        ]);
        let id = self.insert("time_entries", "tim", rec);
        self.audit(actor, "time.add", matter_id, &format!("{} min {}", minutes, description));
        Ok(id)
    }
    pub fn list_time(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        if self.is_client(actor) { return Err("case not found or access not granted".into()); }
        self.require(actor, matter_id, Action::View)?;
        Ok(self.coll("time_entries").into_iter()
            .filter(|t| t.field("matter_id") == matter_id).collect())
    }
    pub fn add_disbursement(&mut self, actor: &str, matter_id: &str, date: &str,
                            description: &str, amount_cents: i64) -> Result<String, String> {
        self.require(actor, matter_id, Action::Edit)?;
        if amount_cents <= 0 { return Err("amount must be positive".into()); }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("date", Json::s(&date_or_today(date))),
            ("description", Json::s(description)), ("amount_cents", Json::n(amount_cents)),
            ("invoice_id", Json::s("")), ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("disbursements", "dis", rec);
        self.audit(actor, "disbursement.add", matter_id, description);
        Ok(id)
    }
    pub fn list_disbursements(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        if self.is_client(actor) { return Err("case not found or access not granted".into()); }
        self.require(actor, matter_id, Action::View)?;
        Ok(self.coll("disbursements").into_iter()
            .filter(|d| d.field("matter_id") == matter_id).collect())
    }
    /// Invoice all unbilled billable time and disbursements on the case.
    pub fn create_invoice(&mut self, actor: &str, matter_id: &str, due_date: &str) -> Result<String, String> {
        let matter = self.require(actor, matter_id, Action::Billing)?;
        let time: Vec<Json> = self.coll("time_entries").into_iter()
            .filter(|t| t.field("matter_id") == matter_id && t.field_bool("billable")
                && t.field("invoice_id").is_empty()).collect();
        let disb: Vec<Json> = self.coll("disbursements").into_iter()
            .filter(|d| d.field("matter_id") == matter_id && d.field("invoice_id").is_empty()).collect();
        if time.is_empty() && disb.is_empty() {
            return Err("nothing unbilled on this case to invoice".into());
        }
        let fees: i64 = time.iter().map(|t| t.field_i64("amount_cents")).sum();
        let disbursements: i64 = disb.iter().map(|d| d.field_i64("amount_cents")).sum();
        let subtotal = fees + disbursements;
        let tax_bps = self.firm().field_i64("tax_bps");
        let tax = (subtotal * tax_bps + 5000) / 10000;
        let count = self.coll("invoices").len() + 1;
        let number = format!("INV-{:05}", count);
        let rec = Json::obj(vec![
            ("number", Json::s(&number)), ("matter_id", Json::s(matter_id)),
            ("client_id", Json::s(matter.field("client_id"))),
            ("issued", Json::s(&today())), ("due", Json::s(due_date)),
            ("fees_cents", Json::n(fees)), ("disbursements_cents", Json::n(disbursements)),
            ("subtotal_cents", Json::n(subtotal)), ("tax_cents", Json::n(tax)),
            ("total_cents", Json::n(subtotal + tax)), ("paid_cents", Json::n(0)),
            ("status", Json::s("issued")), ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("invoices", "inv", rec);
        for t in &time {
            let _ = self.update("time_entries", t.field("id"), vec![("invoice_id", Json::s(&id))]);
        }
        for d in &disb {
            let _ = self.update("disbursements", d.field("id"), vec![("invoice_id", Json::s(&id))]);
        }
        self.audit(actor, "invoice.create", matter_id, &number);
        Ok(id)
    }
    pub fn list_invoices(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        self.require(actor, matter_id, Action::Billing)?;
        Ok(self.coll("invoices").into_iter()
            .filter(|i| i.field("matter_id") == matter_id).collect())
    }
    pub fn add_payment(&mut self, actor: &str, invoice_id: &str, amount_cents: i64,
                       method: &str, date: &str) -> Result<String, String> {
        let inv = self.find("invoices", invoice_id).ok_or("invoice not found")?;
        let matter_id = inv.field("matter_id").to_string();
        self.require(actor, &matter_id, Action::Billing)?;
        if amount_cents <= 0 { return Err("payment amount must be positive".into()); }
        let rec = Json::obj(vec![
            ("invoice_id", Json::s(invoice_id)), ("matter_id", Json::s(&matter_id)),
            ("amount_cents", Json::n(amount_cents)), ("method", Json::s(method)),
            ("date", Json::s(&date_or_today(date))),
            ("recorded_by", Json::s(actor)),
        ]);
        let id = self.insert("payments", "pay", rec);
        let paid: i64 = self.coll("payments").iter()
            .filter(|p| p.field("invoice_id") == invoice_id)
            .map(|p| p.field_i64("amount_cents")).sum();
        let status = if paid >= inv.field_i64("total_cents") { "paid" }
            else if paid > 0 { "part-paid" } else { "issued" };
        self.update("invoices", invoice_id, vec![
            ("paid_cents", Json::n(paid)), ("status", Json::s(status))])?;
        self.audit(actor, "payment.record", &matter_id,
            &format!("{} {} cents", inv.field("number"), amount_cents));
        Ok(id)
    }

    // ---------- trust / client money ledger (records only) ----------
    pub fn trust_balance(&self, matter_id: &str) -> i64 {
        self.coll("trust_entries").iter()
            .filter(|e| e.field("matter_id") == matter_id)
            .map(|e| if e.field("kind") == "deposit" { e.field_i64("amount_cents") }
                      else { -e.field_i64("amount_cents") })
            .sum()
    }
    pub fn trust_entry(&mut self, actor: &str, matter_id: &str, kind: &str, amount_cents: i64,
                       date: &str, reference: &str, note: &str) -> Result<String, String> {
        let matter = self.require(actor, matter_id, Action::Billing)?;
        if kind != "deposit" && kind != "withdrawal" {
            return Err("trust entry kind must be deposit or withdrawal".into());
        }
        if amount_cents <= 0 { return Err("amount must be positive".into()); }
        if kind == "withdrawal" && amount_cents > self.trust_balance(matter_id) {
            return Err("withdrawal exceeds the trust balance held for this case".into());
        }
        let rec = Json::obj(vec![
            ("matter_id", Json::s(matter_id)), ("client_id", Json::s(matter.field("client_id"))),
            ("kind", Json::s(kind)), ("amount_cents", Json::n(amount_cents)),
            ("date", Json::s(&date_or_today(date))),
            ("reference", Json::s(reference)), ("note", Json::s(note)),
            ("recorded_by", Json::s(actor)), ("reversal_of", Json::s("")),
            ("balance_after_cents", Json::n(self.trust_balance(matter_id)
                + if kind == "deposit" { amount_cents } else { -amount_cents })),
        ]);
        let id = self.insert("trust_entries", "tru", rec);
        self.audit(actor, "trust.entry", matter_id,
            &format!("{} {} cents ref {}", kind, amount_cents, reference));
        Ok(id)
    }
    pub fn list_trust(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        self.require(actor, matter_id, Action::Billing)?;
        Ok(self.coll("trust_entries").into_iter()
            .filter(|e| e.field("matter_id") == matter_id).collect())
    }

    // ---------- templates ----------
    pub fn create_template(&mut self, actor: &str, name: &str, body: &str) -> Result<String, String> {
        let u = self.require_staff(actor)?;
        if !matches!(u.field("role"), "Partner" | "Lawyer" | "Admin") {
            return Err("Partner, Lawyer or Admin login required for templates".into());
        }
        if name.trim().is_empty() || body.trim().is_empty() { return Err("template name and body are required".into()); }
        let rec = Json::obj(vec![
            ("name", Json::s(name.trim())), ("body", Json::s(body)), ("created_by", Json::s(actor)),
        ]);
        let id = self.insert("templates", "tpl", rec);
        self.audit(actor, "template.create", "", name);
        Ok(id)
    }
    pub fn list_templates(&self, actor: &str) -> Result<Vec<Json>, String> {
        self.require_staff(actor)?;
        Ok(self.coll("templates"))
    }
    /// Generate a document from a template and case data. Placeholders:
    /// {{matter.number}} {{matter.title}} {{client.name}} {{firm.name}} {{today}}
    /// {{court}} {{jurisdiction}} {{opposing}} {{practice_area}}
    pub fn generate_from_template(&mut self, actor: &str, template_id: &str,
                                  matter_id: &str) -> Result<String, String> {
        let matter = self.require(actor, matter_id, Action::Edit)?;
        let tpl = self.find("templates", template_id).ok_or("template not found")?;
        let client = self.find("clients", matter.field("client_id"));
        let firm = self.firm();
        let text = tpl.field("body")
            .replace("{{matter.number}}", matter.field("number"))
            .replace("{{matter.title}}", matter.field("title"))
            .replace("{{client.name}}", client.as_ref().map(|c| c.field("name")).unwrap_or(""))
            .replace("{{firm.name}}", firm.field("name"))
            .replace("{{today}}", &today())
            .replace("{{court}}", matter.field("court"))
            .replace("{{jurisdiction}}", matter.field("jurisdiction"))
            .replace("{{opposing}}", matter.field("opposing"))
            .replace("{{practice_area}}", matter.field("practice_area"));
        let title = format!("{} - {}", tpl.field("name"), matter.field("number"));
        self.add_document(actor, matter_id, &title, "", "generated", false, false, &text)
    }

    // ---------- notifications ----------
    fn notify(&mut self, user_id: &str, matter_id: &str, text: &str) {
        let rec = Json::obj(vec![
            ("user_id", Json::s(user_id)), ("matter_id", Json::s(matter_id)),
            ("text", Json::s(text)), ("read", Json::Bool(false)),
        ]);
        self.insert("notifications", "ntf", rec);
    }
    /// Notifications are re-checked against current access: if a grant was
    /// revoked, case notifications disappear instead of leaking.
    pub fn notifications_for(&self, actor: &str) -> Vec<Json> {
        self.coll("notifications").into_iter()
            .filter(|n| n.field("user_id") == actor)
            .filter(|n| n.field("matter_id").is_empty()
                || self.can(actor, n.field("matter_id"), Action::View))
            .collect()
    }
    pub fn mark_notification_read(&mut self, actor: &str, notification_id: &str) -> Result<(), String> {
        let n = self.find("notifications", notification_id).ok_or("notification not found")?;
        if n.field("user_id") != actor { return Err("notification not found".into()); }
        self.update("notifications", notification_id, vec![("read", Json::Bool(true))])
    }

    // ---------- search (access-filtered) ----------
    pub fn search(&mut self, actor: &str, query: &str) -> Vec<Json> {
        self.search_filtered(actor, query, true)
    }
    /// Search with grant filtering applied before any hit, count or
    /// label is produced: an ungranted/walled case contributes nothing,
    /// not even a count. Privileged documents are excluded unless
    /// explicitly included.
    pub fn search_filtered(&mut self, actor: &str, query: &str,
                           include_privileged: bool) -> Vec<Json> {
        let needle = query.trim().to_lowercase();
        if needle.len() < 2 { return vec![]; }
        let mut hits = Vec::new();
        for m in self.visible_matters(actor) {
            let hay = format!("{} {} {} {} {}", m.field("number"), m.field("title"),
                m.field("opposing"), m.field("parties"), m.field("practice_area")).to_lowercase();
            if hay.contains(&needle) {
                hits.push(Json::obj(vec![("kind", Json::s("case")),
                    ("matter_id", Json::s(m.field("id"))),
                    ("label", Json::s(&format!("{} {}", m.field("number"), m.field("title"))))]));
            }
        }
        for d in self.coll("documents") {
            if self.document_visible(actor, &d)
                && (include_privileged || !d.field_bool("privileged")) {
                let hay = format!("{} {} {} {}", d.field("title"), d.field("tags"),
                    d.field("filename"), d.field("content")).to_lowercase();
                if hay.contains(&needle) {
                    hits.push(Json::obj(vec![("kind", Json::s("document")),
                        ("matter_id", Json::s(d.field("matter_id"))),
                        ("document_id", Json::s(d.field("id"))),
                        ("label", Json::s(d.field("title")))]));
                }
            }
        }
        for n in self.coll("notes") {
            if self.can(actor, n.field("matter_id"), Action::View) {
                let is_client = self.user(actor).map(|u| u.field("role") == "Client").unwrap_or(false);
                if is_client && (!n.field_bool("shared") || n.field_bool("privileged")) { continue; }
                if !include_privileged && n.field_bool("privileged") { continue; }
                let hay = format!("{} {}", n.field("subject"), n.field("body")).to_lowercase();
                if hay.contains(&needle) {
                    hits.push(Json::obj(vec![("kind", Json::s("note")),
                        ("matter_id", Json::s(n.field("matter_id"))),
                        ("label", Json::s(n.field("subject")))]));
                }
            }
        }
        for c in self.visible_clients(actor) {
            if c.field("name").to_lowercase().contains(&needle) {
                hits.push(Json::obj(vec![("kind", Json::s("client")),
                    ("matter_id", Json::s("")), ("label", Json::s(c.field("name")))]));
            }
        }
        self.audit(actor, "search", "", &format!("{} -> {} hits", query, hits.len()));
        hits
    }

    // ---------- reports (access-filtered) ----------
    pub fn report_wip(&self, actor: &str) -> Vec<Json> {
        if self.is_client(actor) { return vec![]; }
        self.visible_matters(actor).into_iter()
            .filter(|m| self.can(actor, m.field("id"), Action::Billing)).map(|m| {
            let unbilled: i64 = self.coll("time_entries").iter()
                .filter(|t| t.field("matter_id") == m.field("id") && t.field_bool("billable")
                    && t.field("invoice_id").is_empty())
                .map(|t| t.field_i64("amount_cents")).sum();
            let disb: i64 = self.coll("disbursements").iter()
                .filter(|d| d.field("matter_id") == m.field("id") && d.field("invoice_id").is_empty())
                .map(|d| d.field_i64("amount_cents")).sum();
            Json::obj(vec![
                ("matter_id", Json::s(m.field("id"))), ("number", Json::s(m.field("number"))),
                ("title", Json::s(m.field("title"))),
                ("wip_cents", Json::n(unbilled + disb)),
            ])
        }).filter(|r| r.field_i64("wip_cents") > 0).collect()
    }
    pub fn report_aged_debtors(&self, actor: &str, on_date: &str) -> Vec<Json> {
        self.coll("invoices").into_iter()
            .filter(|i| self.can(actor, i.field("matter_id"), Action::Billing))
            .filter(|i| i.field_i64("total_cents") > i.field_i64("paid_cents"))
            .map(|i| {
                let due = if i.field("due").is_empty() { i.field("issued") } else { i.field("due") };
                Json::obj(vec![
                    ("number", Json::s(i.field("number"))), ("matter_id", Json::s(i.field("matter_id"))),
                    ("outstanding_cents", Json::n(i.field_i64("total_cents") - i.field_i64("paid_cents"))),
                    ("days_overdue", Json::n(days_between(due, on_date).max(0))),
                    ("status", Json::s(i.field("status"))),
                ])
            }).collect()
    }
    pub fn report_workload(&self, actor: &str) -> Vec<Json> {
        let mut by_user: BTreeMap<String, (i64, i64)> = BTreeMap::new();
        for t in self.coll("tasks") {
            if !t.field_bool("done") && self.can(actor, t.field("matter_id"), Action::View)
                && !t.field("assignee").is_empty() {
                by_user.entry(t.field("assignee").to_string()).or_default().0 += 1;
            }
        }
        for t in self.coll("time_entries") {
            if self.can(actor, t.field("matter_id"), Action::View) {
                by_user.entry(t.field("user_id").to_string()).or_default().1 += t.field_i64("minutes");
            }
        }
        by_user.into_iter().map(|(uid, (tasks, minutes))| {
            let name = self.user(&uid).map(|u| u.field("name").to_string()).unwrap_or(uid.clone());
            Json::obj(vec![("user_id", Json::s(&uid)), ("name", Json::s(&name)),
                ("open_tasks", Json::n(tasks)), ("recorded_minutes", Json::n(minutes))])
        }).collect()
    }
    pub fn report_profitability(&self, actor: &str) -> Vec<Json> {
        if self.is_client(actor) { return vec![]; }
        self.visible_matters(actor).into_iter()
            .filter(|m| self.can(actor, m.field("id"), Action::Billing)).map(|m| {
            let billed: i64 = self.coll("invoices").iter()
                .filter(|i| i.field("matter_id") == m.field("id"))
                .map(|i| i.field_i64("subtotal_cents")).sum();
            let collected: i64 = self.coll("invoices").iter()
                .filter(|i| i.field("matter_id") == m.field("id"))
                .map(|i| i.field_i64("paid_cents")).sum();
            let minutes: i64 = self.coll("time_entries").iter()
                .filter(|t| t.field("matter_id") == m.field("id"))
                .map(|t| t.field_i64("minutes")).sum();
            Json::obj(vec![
                ("matter_id", Json::s(m.field("id"))), ("number", Json::s(m.field("number"))),
                ("title", Json::s(m.field("title"))), ("billed_cents", Json::n(billed)),
                ("collected_cents", Json::n(collected)), ("minutes", Json::n(minutes)),
            ])
        }).collect()
    }
    pub fn dashboard(&self, actor: &str) -> Json {
        let matters = self.visible_matters(actor);
        let open = matters.iter().filter(|m| !m.field_bool("archived")).count();
        Json::obj(vec![
            ("open_cases", Json::n(open as i64)),
            ("my_open_tasks", Json::n(self.my_tasks(actor).len() as i64)),
            ("events_next_14_days", Json::n(self.upcoming_events(actor, &today(), 14).len() as i64)),
            ("unread_notifications", Json::n(self.notifications_for(actor).iter()
                .filter(|n| !n.field_bool("read")).count() as i64)),
            ("wip_cents", Json::n(self.report_wip(actor).iter()
                .map(|r| r.field_i64("wip_cents")).sum())),
        ])
    }

    // ---------- backup / export ----------
    /// Full firm backup: Admin only. Contains password hashes; store securely.
    pub fn backup(&mut self, actor: &str) -> Result<Json, String> {
        self.require_admin(actor)?;
        self.audit(actor, "backup.export", "", "full firm backup");
        Ok(self.root.clone())
    }
    pub fn restore(&mut self, actor: &str, data: Json) -> Result<(), String> {
        self.require_admin(actor)?;
        let live = self.clone();
        let mut restored = Store::from_root(data);
        // A pre-hold / pre-wall snapshot must never silently release a
        // legal hold or reopen an ethical wall.
        let (holds, walls) = restored.reapply_holds_and_walls(&live);
        restored.at_rest_passphrase = live.at_rest_passphrase.clone();
        restored.disk_hash = live.disk_hash.clone();
        restored.disk_path = live.disk_path.clone();
        *self = restored;
        self.audit(actor, "backup.restore", "",
            &format!("firm data restored from backup; {} legal hold(s) and                       {} ethical wall(s) re-applied from live data", holds, walls));
        Ok(())
    }
    /// Per-login export: only cases that login can see, no password hashes.
    pub fn export_for_user(&mut self, actor: &str) -> Json {
        self.export_for_user_filtered(actor, false, "")
    }
    /// Export; privileged documents excluded unless explicitly included
    /// with a recorded reason (audit-logged with actor and reason).
    pub fn export_for_user_filtered(&mut self, actor: &str,
                                    include_privileged: bool, reason: &str) -> Json {
        let matter_ids: Vec<String> = self.visible_matters(actor).iter()
            .map(|m| m.field("id").to_string()).collect();
        let mut out = BTreeMap::new();
        out.insert("exported_by".into(), Json::s(actor));
        out.insert("exported_at".into(), Json::s(&now_stamp()));
        out.insert("firm".into(), self.firm());
        out.insert("matters".into(), Json::Arr(self.visible_matters(actor)));
        out.insert("clients".into(), Json::Arr(self.visible_clients(actor)));
        // Export obeys the same per-collection rules as the list views:
        // portal logins get shared documents, shared notes/messages and
        // billing only; time, disbursements and trust records need the
        // billing flag on a staff login; invoices/payments need Billing.
        let client = self.is_client(actor);
        for coll in ["documents", "notes", "events", "tasks", "time_entries",
                     "invoices", "disbursements", "trust_entries", "payments"] {
            let rows: Vec<Json> = self.coll(coll).into_iter()
                .filter(|r| matter_ids.contains(&r.field("matter_id").to_string()))
                .filter(|r| match coll {
                    "documents" => self.document_visible(actor, r)
                        && (include_privileged || !r.field_bool("privileged")),
                    "notes" => (!client || (r.field_bool("shared")
                            && !r.field_bool("privileged")))
                        && (include_privileged || !r.field_bool("privileged")),
                    "events" | "tasks" => !client,
                    "time_entries" | "disbursements" | "trust_entries" =>
                        !client && self.can(actor, r.field("matter_id"), Action::Billing),
                    _ => self.can(actor, r.field("matter_id"), Action::Billing),
                })
                .collect();
            out.insert(coll.into(), Json::Arr(rows));
        }
        self.audit(actor, "export.user", "",
            &format!("{} cases, privileged {} reason: {}", matter_ids.len(),
                include_privileged,
                if reason.trim().is_empty() { "-" } else { reason.trim() }));
        Json::Obj(out)
    }
}

/// Demonstration firm with two lawyers, a paralegal, accounts and a client
/// portal login, showing that each login sees only its granted cases.
pub fn seed_demo(store: &mut Store) -> Result<String, String> {
    if !store.coll("users").is_empty() { return Err("demo seed needs an empty firm file".into()); }
    let admin = store.create_user("", "Firm Admin", "admin@hogglegal.example", "Admin",
        "admin-demo-password", "", 0)?;
    let partner = store.create_user(&admin, "Pat Partner", "partner@hogglegal.example", "Partner",
        "partner-demo-password", "", 45000)?;
    let lawyer = store.create_user(&admin, "Lou Lawyer", "lawyer@hogglegal.example", "Lawyer",
        "lawyer-demo-password", "", 35000)?;
    let para = store.create_user(&admin, "Pam Paralegal", "para@hogglegal.example", "Paralegal",
        "para-demo-password", "", 18000)?;
    let accounts = store.create_user(&admin, "Ann Accounts", "accounts@hogglegal.example", "Accounts",
        "accounts-demo-password", "", 0)?;
    let client = store.create_client(&partner, "Demo Client Pty Ltd", "company",
        "client@example.com", "", "", "Demonstration client")?;
    let portal = store.create_user(&admin, "Demo Client Portal", "portal@example.com", "Client",
        "portal-demo-password", &client, 0)?;
    let matter = store.create_matter(&partner, &client, "Demo Client v Example Corp",
        "Commercial litigation", "Supreme Court", "New South Wales",
        "Example Corp", "Demo Client Pty Ltd; Example Corp", &add_days(&today(), 300))?;
    store.grant_access(&partner, &lawyer, &matter, "edit", false)?;
    store.grant_access(&partner, &para, &matter, "edit", false)?;
    store.grant_access(&partner, &accounts, &matter, "view", true)?;
    store.grant_access(&partner, &portal, &matter, "view", false)?;
    store.add_document(&lawyer, &matter, "Statement of claim (draft)", "claim.txt",
        "pleading", false, true, "Draft pleading text for demonstration.")?;
    store.add_document(&partner, &matter, "Advice - privileged", "advice.txt",
        "advice", true, false, "Privileged advice. Portal logins never see this.")?;
    store.add_event(&para, &matter, "Directions hearing", "hearing",
        &add_days(&today(), 14), "09:30", "Court 4", 3)?;
    store.add_task(&partner, &matter, "Brief counsel", &lawyer, &add_days(&today(), 7),
        "Draft brief; Attach pleadings; Send")?;
    store.add_time(&lawyer, &matter, &today(), 120, "Drafting statement of claim", true, 0)?;
    store.add_disbursement(&para, &matter, &today(), "Court filing fee", 125000)?;
    store.trust_entry(&accounts, &matter, "deposit", 1000000, &today(), "TRUST-1",
        "Money on account of costs (ledger record only)")?;
    if let Ok(mailbox) = store.create_mailbox(&partner, "partner@hogglegal.example",
        "Demo Partner", "personal", "outlook.office365.com", 993,
        "smtp.office365.com", 587, "tls", "partner@hogglegal.example",
        "Demo Partner\nHogg Legal", "") {
        if let Ok(email) = store.ingest_email(&partner, &mailbox, "in",
            "client@example.com", "partner@hogglegal.example", "",
            "Re: 2027-0001 directions hearing",
            "Thank you. Please confirm the directions hearing date. Deadline for evidence is 4 March 2027.",
            &today(), "<demo-1@example.com>", "",
            vec![("instructions.txt".into(), "Client instructions".into())]) {
            let _ = store.file_email(&partner, &email, &matter);
        }
    }
    store.create_template(&partner, "Standard client update",
        "Dear {{client.name}},\n\nUpdate on {{matter.number}} ({{matter.title}}) in the {{court}}.\n\n{{firm.name}} - {{today}}")?;
    Ok(format!("Demo firm seeded. Logins (change these passwords):\n  admin@hogglegal.example / admin-demo-password\n  partner@hogglegal.example / partner-demo-password\n  lawyer@hogglegal.example / lawyer-demo-password\n  para@hogglegal.example / para-demo-password\n  accounts@hogglegal.example / accounts-demo-password\n  portal@example.com / portal-demo-password\nCase: {}", matter))
}
