//! Email management — the centrepiece of Hogg Legal.
//!
//! Firm and personal mailboxes (IMAP/SMTP settings, Microsoft 365 and Google
//! Workspace documented in docs/EMAIL.md), unified inbox per login, filing to
//! matters with suggestions, threading, full-text search, attachments into
//! matter documents, compose/reply/forward from the matter, drafts, scheduled
//! send, privilege/confidentiality flags, legal hold, e-discovery export and
//! deadline extraction for human confirmation.
//!
//! Access rule: a login only ever sees email filed to cases it has been
//! granted, plus its own unfiled personal mailbox mail. Ethical walls apply
//! to inbox, search, filing suggestions, notifications and export.
use crate::json::Json;
use crate::model::{add_days, now_epoch, today, Action, Store};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::Duration;

impl Store {
    // ---------- mailboxes ----------
    /// Connect a mailbox. Personal mailbox: owner only. Firm mailbox: Admin
    /// creates it and names the logins who may use it.
    #[allow(clippy::too_many_arguments)]
    pub fn create_mailbox(&mut self, actor: &str, address: &str, display_name: &str,
                          kind: &str, imap_host: &str, imap_port: i64, smtp_host: &str,
                          smtp_port: i64, security: &str, username: &str,
                          signature: &str, shared_with: &str) -> Result<String, String> {
        let user = self.user(actor).ok_or("login required")?;
        if user.field("role") == "Client" { return Err("staff login required".into()); }
        if kind == "firm" && !self.is_admin(actor) {
            return Err("firm Admin creates firm mailboxes".into());
        }
        if !address.contains('@') { return Err("mailbox address must be an email address".into()); }
        let rec = Json::obj(vec![
            ("address", Json::s(address.trim())), ("display_name", Json::s(display_name)),
            ("kind", Json::s(kind)), ("owner", Json::s(actor)),
            ("imap_host", Json::s(imap_host)), ("imap_port", Json::n(imap_port)),
            ("smtp_host", Json::s(smtp_host)), ("smtp_port", Json::n(smtp_port)),
            ("security", Json::s(security)), ("username", Json::s(username)),
            // Passwords/app-passwords are never stored in the firm file.
            ("signature", Json::s(signature)), ("shared_with", Json::s(shared_with)),
            ("active", Json::Bool(true)),
        ]);
        let id = self.insert_pub("mailboxes", "mbx", rec);
        self.audit(actor, "mailbox.create", "", address);
        Ok(id)
    }
    pub fn mailbox_usable(&self, actor: &str, mailbox_id: &str) -> bool {
        match self.find("mailboxes", mailbox_id) {
            Some(m) => m.field_bool("active") && (m.field("owner") == actor
                || self.is_admin(actor)
                || m.field("shared_with").split(';').any(|u| u.trim() == actor)),
            None => false,
        }
    }
    pub fn list_mailboxes(&self, actor: &str) -> Vec<Json> {
        self.coll("mailboxes").into_iter()
            .filter(|m| self.mailbox_usable(actor, m.field("id"))).collect()
    }

    // ---------- ingest / compose ----------
    /// Record an email (from IMAP sync, .eml import, or manual capture).
    /// Attachments: Vec of (filename, content_text).
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_email(&mut self, actor: &str, mailbox_id: &str, direction: &str,
                        from: &str, to: &str, cc: &str, subject: &str, body: &str,
                        date: &str, message_id: &str, in_reply_to: &str,
                        attachments: Vec<(String, String)>) -> Result<String, String> {
        if !self.mailbox_usable(actor, mailbox_id) {
            return Err("mailbox not found or not yours to use".into());
        }
        if !message_id.is_empty()
            && self.coll("emails").iter().any(|e| e.field("message_id") == message_id) {
            return Err("email already imported (same Message-ID)".into());
        }
        let thread = self.thread_for(subject, in_reply_to);
        // Privilege, confidentiality and legal hold propagate through a
        // thread: a reply in a privileged/held thread is born privileged
        // and held, and cannot be un-flagged by ordinary flag edits.
        let thread_privileged = self.coll("emails").iter()
            .any(|e| e.field("thread_id") == thread && e.field_bool("privileged"));
        let thread_confidential = self.coll("emails").iter()
            .any(|e| e.field("thread_id") == thread && e.field_bool("confidential"));
        let thread_held = self.coll("emails").iter()
            .any(|e| e.field("thread_id") == thread && self.email_on_hold(e));
        let atts: Vec<Json> = attachments.iter().map(|(name, content)| Json::obj(vec![
            ("filename", Json::s(name)), ("content", Json::s(content)),
            ("document_id", Json::s("")),
        ])).collect();
        let rec = Json::obj(vec![
            ("mailbox_id", Json::s(mailbox_id)), ("direction", Json::s(direction)),
            ("from", Json::s(from)), ("to", Json::s(to)), ("cc", Json::s(cc)),
            ("subject", Json::s(subject)), ("body", Json::s(body)),
            ("date", Json::s(&crate::model::date_or_today(date))),
            ("message_id", Json::s(message_id)), ("in_reply_to", Json::s(in_reply_to)),
            ("thread_id", Json::s(&thread)), ("matter_id", Json::s("")),
            ("status", Json::s("inbox")), ("read", Json::Bool(direction == "out")),
            ("privileged", Json::Bool(thread_privileged)),
            ("privileged_inherited", Json::Bool(thread_privileged)),
            ("confidential", Json::Bool(thread_confidential)),
            ("legal_hold", Json::Bool(thread_held)), ("attachments", Json::Arr(atts)),
            ("owner", Json::s(actor)), ("send_at", Json::s("")), ("delivery", Json::s("")),
        ]);
        let id = self.insert_pub("emails", "eml", rec);
        self.audit(actor, "email.ingest", "", subject);
        Ok(id)
    }
    fn thread_for(&self, subject: &str, in_reply_to: &str) -> String {
        if !in_reply_to.is_empty() {
            if let Some(parent) = self.coll("emails").into_iter()
                .find(|e| e.field("message_id") == in_reply_to) {
                return parent.field("thread_id").to_string();
            }
        }
        let norm = normalise_subject(subject);
        if let Some(existing) = self.coll("emails").into_iter()
            .find(|e| normalise_subject(e.field("subject")) == norm && !norm.is_empty()) {
            return existing.field("thread_id").to_string();
        }
        format!("thr-{}", crate::sha256::hash_hex(&format!("{}:{}", norm, now_epoch()))[..12].to_string())
    }

    /// Can this login see this email? Filed mail needs a case grant (walls
    /// apply). Unfiled mail is visible only to mailbox users. Client portal
    /// logins never see email.
    pub fn email_visible(&self, actor: &str, email: &Json) -> bool {
        let user = match self.user(actor) { Some(u) => u, None => return false };
        if user.field("role") == "Client" { return false; }
        let matter_id = email.field("matter_id");
        if !matter_id.is_empty() {
            return self.can(actor, matter_id, Action::View);
        }
        self.mailbox_usable(actor, email.field("mailbox_id"))
    }
    pub fn unified_inbox(&self, actor: &str) -> Vec<Json> {
        let mut rows: Vec<Json> = self.coll("emails").into_iter()
            .filter(|e| self.email_visible(actor, e))
            .filter(|e| matches!(e.field("status"), "inbox" | "filed"))
            .collect();
        rows.sort_by(|a, b| b.field("date").cmp(a.field("date")));
        rows
    }
    pub fn matter_emails(&self, actor: &str, matter_id: &str) -> Result<Vec<Json>, String> {
        self.require(actor, matter_id, Action::View)?;
        let mut rows: Vec<Json> = self.coll("emails").into_iter()
            .filter(|e| e.field("matter_id") == matter_id && self.email_visible(actor, e))
            .collect();
        rows.sort_by(|a, b| a.field("date").cmp(b.field("date")));
        Ok(rows)
    }
    pub fn get_email(&mut self, actor: &str, email_id: &str) -> Result<Json, String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) {
            return Err("email not found or access not granted".into());
        }
        let matter_id = email.field("matter_id").to_string();
        let subject = email.field("subject").to_string();
        let _ = self.update_pub("emails", email_id, vec![("read", Json::Bool(true))]);
        self.audit(actor, "email.view", &matter_id, &subject);
        Ok(email)
    }
    pub fn thread_emails(&self, actor: &str, thread_id: &str) -> Vec<Json> {
        let mut rows: Vec<Json> = self.coll("emails").into_iter()
            .filter(|e| e.field("thread_id") == thread_id && self.email_visible(actor, e))
            .collect();
        rows.sort_by(|a, b| a.field("date").cmp(b.field("date")));
        rows
    }
    pub fn search_email(&mut self, actor: &str, query: &str, include_privileged: bool) -> Vec<Json> {
        self.search_email_with_reason(actor, query, include_privileged, "")
    }
    /// Email search; grant filtering happens before any hit is produced.
    /// Including privileged mail is audit-logged with actor and reason.
    pub fn search_email_with_reason(&mut self, actor: &str, query: &str,
                                    include_privileged: bool, reason: &str) -> Vec<Json> {
        let needle = query.trim().to_lowercase();
        if needle.len() < 2 { return vec![]; }
        let hits: Vec<Json> = self.coll("emails").into_iter()
            .filter(|e| self.email_visible(actor, e))
            .filter(|e| include_privileged || !e.field_bool("privileged"))
            .filter(|e| {
                let hay = format!("{} {} {} {} {}", e.field("from"), e.field("to"),
                    e.field("subject"), e.field("body"),
                    e.get("attachments").map(|a| a.as_arr().iter()
                        .map(|x| x.field("filename")).collect::<Vec<_>>().join(" "))
                        .unwrap_or_default()).to_lowercase();
                hay.contains(&needle)
            }).collect();
        self.audit(actor, "email.search", "",
            &format!("{} -> {} hits, privileged {} reason: {}", query, hits.len(),
                include_privileged,
                if reason.trim().is_empty() { "-" } else { reason.trim() }));
        hits
    }

    // ---------- filing suggestions ----------
    /// Suggest matters for an unfiled email, scored by matter number in the
    /// subject, sender/recipient matching client or parties, and subject
    /// words matching the case title. Only cases the login can edit are
    /// suggested — walls and missing grants hide a case completely.
    pub fn filing_suggestions(&self, actor: &str, email_id: &str) -> Result<Vec<Json>, String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) {
            return Err("email not found or access not granted".into());
        }
        let subject = email.field("subject").to_lowercase();
        let people = format!("{} {} {}", email.field("from"), email.field("to"), email.field("cc"))
            .to_lowercase();
        let mut scored: Vec<(i64, Json)> = Vec::new();
        for m in self.visible_matters(actor) {
            if !self.can(actor, m.field("id"), Action::Edit) { continue; }
            let mut score = 0i64;
            let mut reasons: Vec<String> = Vec::new();
            if subject.contains(&m.field("number").to_lowercase()) {
                score += 100; reasons.push("matter number in subject".into());
            }
            let client = self.find("clients", m.field("client_id"));
            if let Some(c) = &client {
                if !c.field("email").is_empty() && people.contains(&c.field("email").to_lowercase()) {
                    score += 60; reasons.push("client email address".into());
                }
                if people.contains(&c.field("name").to_lowercase()) {
                    score += 40; reasons.push("client name".into());
                }
            }
            for party in m.field("parties").split(';') {
                let party = party.trim().to_lowercase();
                if party.len() > 2 && people.contains(&party) {
                    score += 40; reasons.push(format!("party {}", party));
                }
            }
            if !m.field("opposing").is_empty()
                && people.contains(&m.field("opposing").to_lowercase()) {
                score += 40; reasons.push("opposing party".into());
            }
            for word in m.field("title").to_lowercase().split(|c: char| !c.is_alphanumeric()) {
                if word.len() > 3 && subject.contains(word) {
                    score += 10; reasons.push(format!("subject word {}", word));
                }
            }
            // Same thread already filed there is the strongest signal.
            if self.coll("emails").iter().any(|e| e.field("thread_id") == email.field("thread_id")
                && e.field("matter_id") == m.field("id")) {
                score += 90; reasons.push("thread already filed here".into());
            }
            if score > 0 {
                scored.push((score, Json::obj(vec![
                    ("matter_id", Json::s(m.field("id"))), ("number", Json::s(m.field("number"))),
                    ("title", Json::s(m.field("title"))), ("score", Json::n(score)),
                    ("reasons", Json::s(&reasons.join(", "))),
                ])));
            }
        }
        scored.sort_by(|a, b| b.0.cmp(&a.0));
        Ok(scored.into_iter().map(|(_, v)| v).collect())
    }

    /// File an email to a matter. Attachments become matter documents.
    pub fn file_email(&mut self, actor: &str, email_id: &str, matter_id: &str) -> Result<(), String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) {
            return Err("email not found or access not granted".into());
        }
        self.require(actor, matter_id, Action::Edit)?;
        if self.email_on_hold(&email) && !email.field("matter_id").is_empty()
            && email.field("matter_id") != matter_id {
            return Err("email is on legal hold and cannot be re-filed or                         moved by any login, including Admin".into());
        }
        self.update_pub("emails", email_id, vec![
            ("matter_id", Json::s(matter_id)), ("status", Json::s("filed"))])?;
        // Attachments into matter documents, versioned by filename.
        let atts = email.get("attachments").map(|a| a.as_arr().to_vec()).unwrap_or_default();
        let mut new_atts = Vec::new();
        for att in &atts {
            if att.field("document_id").is_empty() {
                let title = format!("Email attachment: {}", att.field("filename"));
                let existing = self.coll("documents").into_iter()
                    .find(|d| d.field("matter_id") == matter_id && d.field("title") == title);
                let doc_id = match existing {
                    Some(d) => self.new_document_version(actor, d.field("id"), att.field("content"))?,
                    None => self.add_document(actor, matter_id, &title, att.field("filename"),
                        "email-attachment", email.field_bool("privileged"), false,
                        att.field("content"))?,
                };
                if email.field_bool("privileged") {
                    // Attachment documents inherit privilege, never shared.
                    let _ = self.update_pub("documents", &doc_id, vec![
                        ("privileged", Json::Bool(true)),
                        ("shared", Json::Bool(false))]);
                }
                let mut a = att.clone();
                a.set("document_id", Json::s(&doc_id));
                new_atts.push(a);
            } else {
                new_atts.push(att.clone());
            }
        }
        self.update_pub("emails", email_id, vec![("attachments", Json::Arr(new_atts))])?;
        self.audit(actor, "email.file", matter_id, email.field("subject"));
        Ok(())
    }
    pub fn set_email_flags(&mut self, actor: &str, email_id: &str, privileged: bool,
                           confidential: bool, legal_hold: bool) -> Result<(), String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) {
            return Err("email not found or access not granted".into());
        }
        if email.field_bool("privileged_inherited") && !privileged {
            return Err("privilege was inherited from this thread and cannot                         be removed by a flag edit".into());
        }
        if self.email_on_hold(&email) && !legal_hold {
            return Err("email is on legal hold; only firm Admin can release                         it, with a recorded reason (release_legal_hold)".into());
        }
        if self.email_on_hold(&email)
            && (privileged != email.field_bool("privileged")
                || confidential != email.field_bool("confidential")) {
            return Err("email is on legal hold and cannot be edited by any                         login, including Admin".into());
        }
        self.update_pub("emails", email_id, vec![
            ("privileged", Json::Bool(privileged)),
            ("confidential", Json::Bool(confidential)),
            ("legal_hold", Json::Bool(legal_hold)),
        ])?;
        if privileged {
            // Privilege propagates to the whole thread and to attachment
            // documents; portal sharing is forced off.
            let thread = email.field("thread_id").to_string();
            let ids: Vec<String> = self.coll("emails").iter()
                .filter(|e| e.field("thread_id") == thread && e.field("id") != email_id)
                .map(|e| e.field("id").to_string()).collect();
            for id in ids {
                let _ = self.update_pub("emails", &id, vec![
                    ("privileged", Json::Bool(true)),
                    ("privileged_inherited", Json::Bool(true))]);
            }
            if let Some(atts) = email.get("attachments") {
                for att in atts.as_arr() {
                    if !att.field("document_id").is_empty() {
                        let _ = self.update_pub("documents", att.field("document_id"),
                            vec![("privileged", Json::Bool(true)),
                                 ("shared", Json::Bool(false))]);
                    }
                }
            }
        }
        if legal_hold && !email.field_bool("legal_hold") {
            // Immutable hold record, re-applied after any restore.
            let matter_id = email.field("matter_id").to_string();
            let _ = self.place_legal_hold(actor, &matter_id, email_id,
                "legal hold set from email flags");
        }
        self.audit(actor, "email.flags", email.field("matter_id"),
            &format!("privileged {} confidential {} hold {}", privileged, confidential, legal_hold));
        Ok(())
    }
    pub fn delete_email(&mut self, actor: &str, email_id: &str) -> Result<(), String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) {
            return Err("email not found or access not granted".into());
        }
        self.require_not_held_email(&email)?;
        let matter_id = email.field("matter_id").to_string();
        if !matter_id.is_empty() { self.require(actor, &matter_id, Action::Manage)?; }
        self.remove_pub("emails", email_id);
        self.audit(actor, "email.delete", &matter_id, email.field("subject"));
        Ok(())
    }

    // ---------- compose / drafts / scheduled send ----------
    #[allow(clippy::too_many_arguments)]
    pub fn compose_email(&mut self, actor: &str, mailbox_id: &str, matter_id: &str,
                         to: &str, cc: &str, subject: &str, body: &str,
                         in_reply_to: &str, send_at: &str) -> Result<String, String> {
        if !self.mailbox_usable(actor, mailbox_id) {
            return Err("mailbox not found or not yours to use".into());
        }
        if !matter_id.is_empty() { self.require(actor, matter_id, Action::Edit)?; }
        if to.trim().is_empty() || subject.trim().is_empty() {
            return Err("recipient and subject are required".into());
        }
        let mailbox = self.find("mailboxes", mailbox_id).unwrap();
        let signature = mailbox.field("signature");
        let full_body = if signature.is_empty() { body.to_string() }
            else { format!("{}\n\n--\n{}", body, signature) };
        let thread = self.thread_for(subject, in_reply_to);
        // Replies/forwards in a privileged or held thread inherit both.
        let inherited_privileged = self.coll("emails").iter()
            .any(|e| e.field("thread_id") == thread && e.field_bool("privileged"));
        let inherited_hold = self.coll("emails").iter()
            .any(|e| e.field("thread_id") == thread && self.email_on_hold(e));
        let status = if send_at.is_empty() { "draft" } else { "scheduled" };
        let rec = Json::obj(vec![
            ("mailbox_id", Json::s(mailbox_id)), ("direction", Json::s("out")),
            ("from", Json::s(mailbox.field("address"))), ("to", Json::s(to)),
            ("cc", Json::s(cc)), ("subject", Json::s(subject)),
            ("body", Json::s(&full_body)), ("date", Json::s(&today())),
            ("message_id", Json::s(&format!("<{}@hogglegal>", &crate::sha256::hash_hex(
                &format!("{}{}", subject, now_epoch()))[..16]))),
            ("in_reply_to", Json::s(in_reply_to)), ("thread_id", Json::s(&thread)),
            ("matter_id", Json::s(matter_id)), ("status", Json::s(status)),
            ("read", Json::Bool(true)),
            ("privileged", Json::Bool(inherited_privileged)),
            ("privileged_inherited", Json::Bool(inherited_privileged)),
            ("confidential", Json::Bool(inherited_privileged)),
            ("legal_hold", Json::Bool(inherited_hold)),
            ("attachments", Json::Arr(vec![])), ("owner", Json::s(actor)),
            ("send_at", Json::s(send_at)), ("delivery", Json::s("")),
        ]);
        let id = self.insert_pub("emails", "eml", rec);
        self.audit(actor, "email.compose", matter_id, subject);
        Ok(id)
    }
    pub fn drafts_for(&self, actor: &str) -> Vec<Json> {
        self.coll("emails").into_iter()
            .filter(|e| matches!(e.field("status"), "draft" | "scheduled"))
            .filter(|e| self.email_visible(actor, e) && e.field("owner") == actor)
            .collect()
    }
    /// Send a draft/scheduled email through the mailbox SMTP relay.
    /// Plain SMTP (no TLS in std Rust): use the firm's relay/gateway for
    /// Microsoft 365 / Google Workspace, see docs/EMAIL.md.
    pub fn send_email(&mut self, actor: &str, email_id: &str) -> Result<String, String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) || email.field("owner") != actor {
            return Err("email not found or access not granted".into());
        }
        if !matches!(email.field("status"), "draft" | "scheduled") {
            return Err("only a draft or scheduled email can be sent".into());
        }
        // Access is re-checked at send time: a grant revoked or a wall
        // set after drafting stops the send.
        if !email.field("matter_id").is_empty() {
            self.require(actor, email.field("matter_id"), Action::Edit)?;
        }
        let mailbox = self.find("mailboxes", email.field("mailbox_id"))
            .ok_or("mailbox not found")?;
        let host = mailbox.field("smtp_host").to_string();
        let port = mailbox.field_i64("smtp_port") as u16;
        let delivery = if host.is_empty() {
            "queued: no SMTP relay configured on this mailbox".to_string()
        } else {
            match smtp_send(&host, port, email.field("from"), email.field("to"),
                            email.field("subject"), email.field("body")) {
                Ok(()) => format!("sent via {}:{}", host, port),
                Err(e) => format!("send failed: {}", e),
            }
        };
        let sent = delivery.starts_with("sent");
        self.update_pub("emails", email_id, vec![
            ("status", Json::s(if sent { "filed" } else { "draft" })),
            ("delivery", Json::s(&delivery)),
            ("date", Json::s(&today())),
        ])?;
        let matter_id = email.field("matter_id").to_string();
        self.audit(actor, "email.send", &matter_id,
            &format!("{} -> {}", email.field("subject"), delivery));
        Ok(delivery)
    }
    /// Send every scheduled email whose time has come, for this login.
    pub fn send_due(&mut self, actor: &str, at_date: &str) -> Vec<String> {
        let due: Vec<String> = self.drafts_for(actor).iter()
            .filter(|e| e.field("status") == "scheduled"
                && !e.field("send_at").is_empty() && e.field("send_at") <= at_date)
            .map(|e| e.field("id").to_string()).collect();
        due.into_iter().map(|id| self.send_email(actor, &id)
            .unwrap_or_else(|e| e)).collect()
    }

    // ---------- deadline extraction ----------
    /// Extract candidate dates with hearing/deadline context. Human confirms
    /// before anything enters the calendar.
    pub fn extract_deadlines(&self, actor: &str, email_id: &str) -> Result<Vec<Json>, String> {
        let email = self.find("emails", email_id).ok_or("email not found")?;
        if !self.email_visible(actor, &email) {
            return Err("email not found or access not granted".into());
        }
        let text = format!("{}\n{}", email.field("subject"), email.field("body"));
        Ok(extract_dates(&text).into_iter().map(|(date, context)| Json::obj(vec![
            ("date", Json::s(&date)), ("context", Json::s(&context)),
            ("matter_id", Json::s(email.field("matter_id"))),
        ])).collect())
    }
    pub fn confirm_deadline(&mut self, actor: &str, matter_id: &str, title: &str,
                            kind: &str, date: &str) -> Result<String, String> {
        let id = self.add_event(actor, matter_id, title, kind, date, "", "", 3)?;
        self.audit(actor, "email.deadline_confirmed", matter_id,
            &format!("{} {}", date, title));
        Ok(id)
    }

    // ---------- e-discovery export ----------
    /// Export a matter's email as an e-discovery bundle (JSON index plus
    /// .eml-style text per message). Requires case view; privileged mail is
    /// listed by metadata only unless explicitly included by a case manager.
    pub fn ediscovery_export(&mut self, actor: &str, matter_id: &str,
                             include_privileged: bool) -> Result<Json, String> {
        self.ediscovery_export_full(actor, matter_id, include_privileged,
            if include_privileged { "explicit include (legacy call)" } else { "" },
            "", "", "", "")
    }
    /// Defensible e-discovery export: manifest with per-message hashes,
    /// query, custodian, date range and inclusion/exclusion counts;
    /// hold- and privilege-aware; privileged bodies and subjects withheld
    /// unless a case manager explicitly includes them with a recorded
    /// reason; the export itself is audit-logged and the manifest
    /// reconciles to the source messages.
    #[allow(clippy::too_many_arguments)]
    pub fn ediscovery_export_full(&mut self, actor: &str, matter_id: &str,
                             include_privileged: bool, reason: &str,
                             custodian: &str, date_from: &str, date_to: &str,
                             query: &str) -> Result<Json, String> {
        let matter = self.require(actor, matter_id, Action::View)?;
        if include_privileged {
            if !self.can(actor, matter_id, Action::Manage) {
                return Err("including privileged email needs case manage access".into());
            }
            if reason.trim().len() < 4 {
                return Err("including privileged email needs a recorded reason".into());
            }
        }
        let all = self.matter_emails(actor, matter_id)?;
        let needle = query.trim().to_lowercase();
        let emails: Vec<Json> = all.iter().cloned().filter(|e| {
            (date_from.is_empty() || e.field("date") >= date_from)
            && (date_to.is_empty() || e.field("date") <= date_to)
            && (needle.is_empty() || format!("{} {} {} {}",
                    e.field("from"), e.field("to"), e.field("subject"),
                    e.field("body")).to_lowercase().contains(&needle))
        }).collect();
        let mut index = Vec::new();
        let mut messages = Vec::new();
        let mut withheld = 0i64;
        let mut held = 0i64;
        for e in &emails {
            let privileged = e.field_bool("privileged");
            let on_hold = self.email_on_hold(e);
            if on_hold { held += 1; }
            let eml = format!(
                "From: {}\nTo: {}\nCc: {}\nSubject: {}\nDate: {}\nMessage-ID: {}\n\n{}",
                e.field("from"), e.field("to"), e.field("cc"), e.field("subject"),
                e.field("date"), e.field("message_id"), e.field("body"));
            index.push(Json::obj(vec![
                ("id", Json::s(e.field("id"))), ("date", Json::s(e.field("date"))),
                ("from", Json::s(e.field("from"))), ("to", Json::s(e.field("to"))),
                ("subject", Json::s(if privileged && !include_privileged {
                    "[privileged - subject withheld]"
                } else { e.field("subject") })),
                ("privileged", Json::Bool(privileged)),
                ("legal_hold", Json::Bool(on_hold)),
                ("withheld", Json::Bool(privileged && !include_privileged)),
                ("sha256", Json::s(&crate::sha256::hash_hex(&eml))),
                ("streebog256", Json::s(&crate::security::bytes_hash(eml.as_bytes()))),
            ]));
            if privileged && !include_privileged {
                withheld += 1;
                messages.push(Json::s(&format!(
                    "PRIVILEGED - WITHHELD\nDate: {}\n", e.field("date"))));
            } else {
                messages.push(Json::s(&eml));
            }
        }
        let manifest = Json::obj(vec![
            ("query", Json::s(query)),
            ("custodian", Json::s(if custodian.trim().is_empty() {
                matter.field("responsible") } else { custodian.trim() })),
            ("date_from", Json::s(date_from)), ("date_to", Json::s(date_to)),
            ("source_count", Json::n(all.len() as i64)),
            ("included_count", Json::n(emails.len() as i64)),
            ("excluded_by_criteria", Json::n((all.len() - emails.len()) as i64)),
            ("withheld_privileged", Json::n(withheld)),
            ("on_legal_hold", Json::n(held)),
            ("include_privileged", Json::Bool(include_privileged)),
            ("privilege_reason", Json::s(reason.trim())),
            ("index_streebog256", Json::s(&crate::security::bytes_hash(
                Json::Arr(index.clone()).to_string_pretty().as_bytes()))),
        ]);
        self.audit(actor, "email.ediscovery_export", matter_id,
            &format!("{} of {} messages, withheld privileged {}, held {},                       privileged included {} reason: {}",
                emails.len(), all.len(), withheld, held, include_privileged,
                if reason.trim().is_empty() { "-" } else { reason.trim() }));
        Ok(Json::obj(vec![
            ("matter_number", Json::s(matter.field("number"))),
            ("matter_title", Json::s(matter.field("title"))),
            ("exported_by", Json::s(actor)), ("exported_at", Json::s(&today())),
            ("count", Json::n(emails.len() as i64)),
            ("manifest", manifest),
            ("index", Json::Arr(index)), ("messages", Json::Arr(messages)),
        ]))
    }

    /// Import a raw .eml message (headers + plain body) into a mailbox.
    pub fn import_eml(&mut self, actor: &str, mailbox_id: &str, raw: &str) -> Result<String, String> {
        let (head, body) = match raw.split_once("\r\n\r\n") {
            Some((h, b)) => (h.to_string(), b.to_string()),
            None => match raw.split_once("\n\n") {
                Some((h, b)) => (h.to_string(), b.to_string()),
                None => (raw.to_string(), String::new()),
            },
        };
        let header = |name: &str| -> String {
            for line in head.lines() {
                if let Some((k, v)) = line.split_once(':') {
                    if k.trim().eq_ignore_ascii_case(name) { return v.trim().to_string(); }
                }
            }
            String::new()
        };
        self.ingest_email(actor, mailbox_id, "in", &header("From"), &header("To"),
            &header("Cc"), &header("Subject"), &body, &today(),
            &header("Message-ID"), &header("In-Reply-To"), vec![])
    }
}

pub fn normalise_subject(subject: &str) -> String {
    let mut s = subject.trim().to_lowercase();
    loop {
        let stripped = s.strip_prefix("re:").or_else(|| s.strip_prefix("fw:"))
            .or_else(|| s.strip_prefix("fwd:"));
        match stripped {
            Some(rest) => s = rest.trim().to_string(),
            None => break,
        }
    }
    s
}

const MONTHS: &[&str] = &["january","february","march","april","may","june","july",
    "august","september","october","november","december"];

/// Find ISO dates and "4 March 2027" / "March 4, 2027" dates, with the
/// surrounding line as context. Only lines mentioning a hearing, deadline,
/// due, mention, conference, limitation or filing are returned.
pub fn extract_dates(text: &str) -> Vec<(String, String)> {
    let keywords = ["hearing", "deadline", "due", "mention", "conference",
        "limitation", "file by", "filing", "trial", "return date"];
    let mut out = Vec::new();
    for line in text.lines() {
        let lower = line.to_lowercase();
        if !keywords.iter().any(|k| lower.contains(k)) { continue; }
        // ISO yyyy-mm-dd
        let bytes: Vec<char> = line.chars().collect();
        for i in 0..bytes.len().saturating_sub(9) {
            let cand: String = bytes[i..i + 10].iter().collect();
            let p: Vec<&str> = cand.split('-').collect();
            if p.len() == 3 && p[0].len() == 4 && p[0].chars().all(|c| c.is_ascii_digit())
                && p[1].chars().all(|c| c.is_ascii_digit()) && p[2].chars().all(|c| c.is_ascii_digit()) {
                out.push((cand, line.trim().to_string()));
            }
        }
        // d Month yyyy
        let words: Vec<&str> = line.split(|c: char| !(c.is_alphanumeric())).filter(|w| !w.is_empty()).collect();
        for w in words.windows(3) {
            if let Some(mi) = MONTHS.iter().position(|m| *m == w[1].to_lowercase()) {
                if let (Ok(day), Ok(year)) = (w[0].parse::<u32>(), w[2].parse::<i64>()) {
                    if (1..=31).contains(&day) && year > 2000 {
                        out.push((format!("{:04}-{:02}-{:02}", year, mi + 1, day), line.trim().to_string()));
                    }
                }
            }
            if let Some(mi) = MONTHS.iter().position(|m| *m == w[0].to_lowercase()) {
                if let (Ok(day), Ok(year)) = (w[1].parse::<u32>(), w[2].parse::<i64>()) {
                    if (1..=31).contains(&day) && year > 2000 {
                        out.push((format!("{:04}-{:02}-{:02}", year, mi + 1, day), line.trim().to_string()));
                    }
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Minimal plain SMTP submission to a firm relay. No TLS/auth in std Rust:
/// point this at the firm's mail gateway, or use the provider's relay.
pub fn smtp_send(host: &str, port: u16, from: &str, to: &str,
                 subject: &str, body: &str) -> Result<(), String> {
    let mut stream = TcpStream::connect((host, port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(15))).ok();
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let expect = |reader: &mut BufReader<TcpStream>, code: &str| -> Result<(), String> {
        let mut line = String::new();
        reader.read_line(&mut line).map_err(|e| e.to_string())?;
        if line.starts_with(code) { Ok(()) } else { Err(format!("SMTP: {}", line.trim())) }
    };
    expect(&mut reader, "220")?;
    let cmd = |stream: &mut TcpStream, text: &str| -> Result<(), String> {
        stream.write_all(format!("{}\r\n", text).as_bytes()).map_err(|e| e.to_string())
    };
    cmd(&mut stream, "EHLO hogglegal")?; expect(&mut reader, "250")?;
    cmd(&mut stream, &format!("MAIL FROM:<{}>", from))?; expect(&mut reader, "250")?;
    for rcpt in to.split(|c| c == ',' || c == ';') {
        let rcpt = rcpt.trim();
        if rcpt.is_empty() { continue; }
        cmd(&mut stream, &format!("RCPT TO:<{}>", rcpt))?; expect(&mut reader, "250")?;
    }
    cmd(&mut stream, "DATA")?; expect(&mut reader, "354")?;
    let message = format!("From: {}\r\nTo: {}\r\nSubject: {}\r\nDate: {}\r\n\r\n{}\r\n.\r\n",
        from, to, subject, today(), body.replace("\n.", "\n.."));
    stream.write_all(message.as_bytes()).map_err(|e| e.to_string())?;
    expect(&mut reader, "250")?;
    cmd(&mut stream, "QUIT")?;
    let _ = stream.read(&mut [0u8; 64]);
    Ok(())
}

/// Minimal plain IMAP fetch of recent message headers+bodies (no TLS).
/// For Microsoft 365 / Google Workspace use their gateway/relay or an
/// app-password IMAP bridge; see docs/EMAIL.md. Returns raw messages.
pub fn imap_fetch_recent(host: &str, port: u16, username: &str, password: &str,
                         limit: usize) -> Result<Vec<String>, String> {
    let mut stream = TcpStream::connect((host, port)).map_err(|e| e.to_string())?;
    stream.set_read_timeout(Some(Duration::from_secs(20))).ok();
    let mut reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let read_until = |reader: &mut BufReader<TcpStream>, tag: &str| -> Result<String, String> {
        let mut out = String::new();
        loop {
            let mut line = String::new();
            let n = reader.read_line(&mut line).map_err(|e| e.to_string())?;
            if n == 0 { break; }
            let done = line.starts_with(tag);
            out.push_str(&line);
            if done { break; }
        }
        Ok(out)
    };
    read_until(&mut reader, "* OK")?;
    stream.write_all(format!("a1 LOGIN {} {}\r\n", username, password).as_bytes())
        .map_err(|e| e.to_string())?;
    let resp = read_until(&mut reader, "a1 ")?;
    if !resp.contains("a1 OK") { return Err("IMAP login failed".into()); }
    stream.write_all(b"a2 SELECT INBOX\r\n").map_err(|e| e.to_string())?;
    let resp = read_until(&mut reader, "a2 ")?;
    if !resp.contains("a2 OK") { return Err("IMAP select failed".into()); }
    let exists: usize = resp.lines()
        .find(|l| l.contains("EXISTS"))
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|n| n.parse().ok()).unwrap_or(0);
    let start = exists.saturating_sub(limit) + 1;
    let mut messages = Vec::new();
    if exists > 0 {
        stream.write_all(format!("a3 FETCH {}:{} (BODY[])\r\n", start, exists).as_bytes())
            .map_err(|e| e.to_string())?;
        let resp = read_until(&mut reader, "a3 ")?;
        messages.push(resp);
    }
    stream.write_all(b"a4 LOGOUT\r\n").ok();
    Ok(messages)
}

pub fn _unused(_: &str) { let _ = add_days(&today(), 1); }
