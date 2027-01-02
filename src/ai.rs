//! AI assistant interface: MCP server (stdio JSON-RPC) plus local HTTP API.
//!
//! Hard rules, enforced in the data layer:
//! - The AI acts as one named login and only within that login's per-case
//!   grants and ethical walls. It can never read, list or search a case the
//!   login has not been granted.
//! - Privileged material is excluded unless the human explicitly includes it
//!   for that call.
//! - Every AI read and action is audit-logged as `ai.*`.
//! - Sending email, filing, deleting, billing and trust-ledger changes are
//!   proposals only; a human approves in the GUI before anything takes effect.
//! - The firm can disable the interface entirely, and local-only operation
//!   is the default so client data need not leave the firm.
use crate::json::Json;
use crate::model::{today, Action, Store};
use std::io::{BufRead, Write};

pub fn ai_enabled(store: &Store) -> bool {
    store.firm().get("ai_enabled").map(|v| !matches!(v, Json::Bool(false))).unwrap_or(true)
}
pub fn set_ai_settings(store: &mut Store, actor: &str, enabled: bool, local_only: bool)
    -> Result<(), String> {
    store.require_admin(actor)?;
    let mut firm = store.firm();
    firm.set("ai_enabled", Json::Bool(enabled));
    firm.set("ai_local_only", Json::Bool(local_only));
    store.root.set("firm", firm);
    store.audit(actor, "ai.settings", "",
        &format!("enabled {} local_only {}", enabled, local_only));
    Ok(())
}

pub fn tool_list() -> Json {
    let tool = |name: &str, desc: &str| Json::obj(vec![
        ("name", Json::s(name)), ("description", Json::s(desc)),
        ("inputSchema", Json::obj(vec![("type", Json::s("object"))])),
    ]);
    Json::Arr(vec![
        tool("list_matters", "List cases the login has been granted"),
        tool("search", "Search granted cases, documents, notes and clients"),
        tool("search_email", "Search email in granted cases (privileged excluded unless include_privileged)"),
        tool("get_matter", "Case summary: parties, status, deadlines, tasks, recent email/notes"),
        tool("summarise_case", "Extractive local summary of a granted case"),
        tool("summarise_thread", "Extractive local summary of an email thread"),
        tool("chronology", "Chronology of a granted case from email, notes, events, documents"),
        tool("extract_deadlines", "Candidate hearing/deadline dates from an email, for human confirmation"),
        tool("draft_email", "Create an email draft in a granted case (never sends)"),
        tool("draft_document", "Create a draft document in a granted case"),
        tool("propose_filing", "Propose filing an email to a case (human approval required)"),
        tool("propose_send", "Propose sending a draft email (human approval required)"),
        tool("propose_billing", "Propose a time entry or invoice (human approval required)"),
        tool("propose_delete", "Propose deleting an email (human approval required)"),
        tool("propose_trust", "Propose a trust ledger entry (human approval required)"),
    ])
}

fn arg<'a>(args: &'a Json, key: &str) -> &'a str { args.field(key) }
fn arg_bool(args: &Json, key: &str) -> bool { args.field_bool(key) }

/// Dispatch one AI tool call as `actor`. This is the single gate used by
/// both the MCP server and the local HTTP API.
pub fn call_tool(store: &mut Store, actor: &str, name: &str, args: &Json) -> Result<Json, String> {
    if !ai_enabled(store) {
        return Err("AI assistant interface is disabled by the firm".into());
    }
    let user = store.user(actor).ok_or("AI login not found")?;
    if !user.field_bool("active") { return Err("AI login is deactivated".into()); }
    if user.field("role") == "Client" { return Err("AI interface is staff only".into()); }
    let include_privileged = arg_bool(args, "include_privileged");
    if include_privileged && arg(args, "privilege_reason").trim().len() < 4 {
        return Err("including privileged material needs a recorded                     privilege_reason".into());
    }
    let result = match name {
        "list_matters" => Ok(Json::Arr(store.visible_matters(actor).into_iter().map(|m| {
            Json::obj(vec![("id", Json::s(m.field("id"))), ("number", Json::s(m.field("number"))),
                ("title", Json::s(m.field("title"))), ("status", Json::s(m.field("status"))),
                ("practice_area", Json::s(m.field("practice_area")))])
        }).collect())),
        // Grant filtering inside the search itself, before any hit or
        // count exists: ungranted/walled cases contribute nothing.
        "search" => Ok(Json::Arr(
            store.search_filtered(actor, arg(args, "query"), include_privileged))),
        "search_email" => Ok(Json::Arr(
            store.search_email_with_reason(actor, arg(args, "query"),
                include_privileged, arg(args, "privilege_reason"))
                .into_iter().map(|e| email_summary(&e)).collect())),
        "get_matter" | "summarise_case" => summarise_case(store, actor, arg(args, "matter_id"), include_privileged),
        "summarise_thread" => {
            let emails = store.thread_emails(actor, arg(args, "thread_id"));
            if emails.is_empty() { return Err("thread not found or access not granted".into()); }
            let lines: Vec<String> = emails.iter()
                .filter(|e| include_privileged || !e.field_bool("privileged"))
                .map(|e| format!("{} {} -> {}: {} | {}",
                    e.field("date"), e.field("from"), e.field("to"),
                    e.field("subject"), first_line(e.field("body")))).collect();
            Ok(Json::obj(vec![("thread_id", Json::s(arg(args, "thread_id"))),
                ("messages", Json::n(lines.len() as i64)),
                ("summary", Json::s(&lines.join("\n")))]))
        }
        "chronology" => chronology(store, actor, arg(args, "matter_id"), include_privileged),
        "extract_deadlines" => Ok(Json::Arr(store.extract_deadlines(actor, arg(args, "email_id"))?)),
        "draft_email" => {
            let id = store.compose_email(actor, arg(args, "mailbox_id"), arg(args, "matter_id"),
                arg(args, "to"), arg(args, "cc"), arg(args, "subject"), arg(args, "body"),
                arg(args, "in_reply_to"), "")?;
            Ok(Json::obj(vec![("draft_id", Json::s(&id)),
                ("note", Json::s("Draft created. Sending needs human approval."))]))
        }
        "draft_document" => {
            let id = store.add_document(actor, arg(args, "matter_id"), arg(args, "title"),
                "", "ai-draft", false, false, arg(args, "body"))?;
            Ok(Json::obj(vec![("document_id", Json::s(&id))]))
        }
        "propose_filing" | "propose_send" | "propose_billing" | "propose_delete" | "propose_trust" => {
            propose(store, actor, name, args)
        }
        _ => Err(format!("unknown AI tool {}", name)),
    };
    let matter_id = arg(args, "matter_id").to_string();
    store.audit(actor, &format!("ai.{}", name), &matter_id,
        &format!("{} privileged {} reason: {}",
            if result.is_ok() { "ok" } else { "denied/error" },
            include_privileged,
            if arg(args, "privilege_reason").trim().is_empty() { "-" }
            else { arg(args, "privilege_reason").trim() }));
    result
}

fn email_summary(e: &Json) -> Json {
    Json::obj(vec![
        ("id", Json::s(e.field("id"))), ("date", Json::s(e.field("date"))),
        ("from", Json::s(e.field("from"))), ("to", Json::s(e.field("to"))),
        ("subject", Json::s(e.field("subject"))), ("matter_id", Json::s(e.field("matter_id"))),
        ("thread_id", Json::s(e.field("thread_id"))),
        ("privileged", Json::Bool(e.field_bool("privileged"))),
        ("snippet", Json::s(&first_line(e.field("body")))),
    ])
}
fn first_line(body: &str) -> String {
    let line = body.lines().find(|l| !l.trim().is_empty()).unwrap_or("");
    let mut s: String = line.chars().take(200).collect();
    if line.chars().count() > 200 { s.push_str("..."); }
    s
}

fn summarise_case(store: &Store, actor: &str, matter_id: &str, include_privileged: bool)
    -> Result<Json, String> {
    let m = store.require(actor, matter_id, Action::View)?;
    let client = store.find("clients", m.field("client_id"))
        .map(|c| c.field("name").to_string()).unwrap_or_default();
    let emails = store.matter_emails(actor, matter_id)?;
    let notes = store.list_notes(actor, matter_id)?;
    let events = store.list_events(actor, matter_id)?;
    let tasks = store.list_tasks(actor, matter_id)?;
    let docs = store.list_documents(actor, matter_id)?;
    let privileged_hidden = emails.iter().filter(|e| e.field_bool("privileged")).count()
        + docs.iter().filter(|d| d.field_bool("privileged")).count();
    let mut lines = vec![
        format!("{} {} for {} ({}, {}, status {})", m.field("number"), m.field("title"),
            client, m.field("practice_area"), m.field("court"), m.field("status")),
        format!("Opposing: {}. Limitation: {}.", m.field("opposing"), m.field("limitation_date")),
        format!("{} emails, {} documents, {} notes, {} events, {} open tasks.",
            emails.len(), docs.len(), notes.len(), events.len(),
            tasks.iter().filter(|t| !t.field_bool("done")).count()),
    ];
    for e in events.iter().filter(|e| e.field("date") >= today().as_str()).take(5) {
        lines.push(format!("Upcoming {} {}: {}", e.field("date"), e.field("kind"), e.field("title")));
    }
    for e in emails.iter().rev()
        .filter(|e| include_privileged || !e.field_bool("privileged")).take(5) {
        lines.push(format!("Email {} {}: {}", e.field("date"), e.field("from"), e.field("subject")));
    }
    if privileged_hidden > 0 && !include_privileged {
        lines.push("Privileged items were withheld from this summary.".to_string());
    }
    Ok(Json::obj(vec![
        ("matter_id", Json::s(matter_id)), ("number", Json::s(m.field("number"))),
        ("summary", Json::s(&lines.join("\n"))),
        ("privileged_withheld", Json::Bool(!include_privileged && privileged_hidden > 0)),
    ]))
}

fn chronology(store: &Store, actor: &str, matter_id: &str, include_privileged: bool)
    -> Result<Json, String> {
    store.require(actor, matter_id, Action::View)?;
    let mut rows: Vec<(String, String)> = Vec::new();
    for e in store.matter_emails(actor, matter_id)? {
        if e.field_bool("privileged") && !include_privileged { continue; }
        rows.push((e.field("date").to_string(),
            format!("Email {} -> {}: {}", e.field("from"), e.field("to"), e.field("subject"))));
    }
    for n in store.list_notes(actor, matter_id)? {
        rows.push((n.field("created").chars().take(10).collect(),
            format!("{}: {}", n.field("kind"), n.field("subject"))));
    }
    for e in store.list_events(actor, matter_id)? {
        rows.push((e.field("date").to_string(),
            format!("{}: {}", e.field("kind"), e.field("title"))));
    }
    for d in store.list_documents(actor, matter_id)? {
        if d.field_bool("privileged") && !include_privileged { continue; }
        rows.push((d.field("created").chars().take(10).collect(),
            format!("Document v{}: {}", d.field_i64("version"), d.field("title"))));
    }
    rows.sort();
    Ok(Json::obj(vec![
        ("matter_id", Json::s(matter_id)),
        ("entries", Json::Arr(rows.into_iter().map(|(date, text)| Json::obj(vec![
            ("date", Json::s(&date)), ("entry", Json::s(&text))])).collect())),
    ]))
}

// ---------- proposals and human approval ----------
fn propose(store: &mut Store, actor: &str, kind: &str, args: &Json) -> Result<Json, String> {
    // Validate scope now, so a proposal can never reference an ungranted case.
    let matter_id = arg(args, "matter_id").to_string();
    match kind {
        "propose_filing" => {
            store.require(actor, &matter_id, Action::Edit)?;
            let email = store.find("emails", arg(args, "email_id")).ok_or("email not found")?;
            if !store.email_visible(actor, &email) {
                return Err("email not found or access not granted".into());
            }
        }
        "propose_send" | "propose_delete" => {
            let email = store.find("emails", arg(args, "email_id")).ok_or("email not found")?;
            if !store.email_visible(actor, &email) {
                return Err("email not found or access not granted".into());
            }
        }
        "propose_billing" | "propose_trust" => {
            store.require(actor, &matter_id, Action::Billing)?;
        }
        _ => {}
    }
    let rec = Json::obj(vec![
        ("kind", Json::s(kind)), ("actor", Json::s(actor)),
        ("matter_id", Json::s(&matter_id)), ("args", args.clone()),
        ("status", Json::s("pending")), ("created", Json::s(&today())),
        ("decided_by", Json::s("")), ("result", Json::s("")),
    ]);
    let id = store.insert_pub("ai_proposals", "aip", rec);
    Ok(Json::obj(vec![("proposal_id", Json::s(&id)),
        ("note", Json::s("Proposal recorded. A human must approve in the GUI before it takes effect."))]))
}

pub fn pending_proposals(store: &Store, actor: &str) -> Vec<Json> {
    store.coll("ai_proposals").into_iter()
        .filter(|p| p.field("status") == "pending")
        .filter(|p| {
            let matter_id = p.field("matter_id");
            matter_id.is_empty() || store.can(actor, matter_id, Action::View)
                || store.is_admin(actor)
        }).collect()
}

/// Human approval. Executes the proposal as the approving human, whose own
/// grants are re-checked by the underlying operation.
pub fn decide_proposal(store: &mut Store, approver: &str, proposal_id: &str, approve: bool)
    -> Result<String, String> {
    let proposal = store.find("ai_proposals", proposal_id).ok_or("proposal not found")?;
    if proposal.field("status") != "pending" { return Err("proposal already decided".into()); }
    let matter_id = proposal.field("matter_id").to_string();
    if !matter_id.is_empty() && !store.can(approver, &matter_id, Action::View) {
        // Admin alone is not case access, here either.
        return Err("proposal not found or access not granted".into());
    }
    if !approve {
        store.update_pub("ai_proposals", proposal_id, vec![
            ("status", Json::s("rejected")), ("decided_by", Json::s(approver))])?;
        store.audit(approver, "ai.proposal_rejected", &matter_id, proposal.field("kind"));
        return Ok("rejected".into());
    }
    let args = proposal.get("args").cloned().unwrap_or(Json::Null);
    let outcome = match proposal.field("kind") {
        "propose_filing" => store.file_email(approver, arg(&args, "email_id"), &matter_id)
            .map(|_| "email filed".to_string()),
        "propose_send" => {
            // Send as the draft owner; approver must hold edit on the case.
            if !matter_id.is_empty() { store.require(approver, &matter_id, Action::Edit)?; }
            // (send re-checks the owner's grant at send time too)
            store.send_email(proposal.field("actor"), arg(&args, "email_id"))
        }
        "propose_delete" => store.delete_email(approver, arg(&args, "email_id"))
            .map(|_| "email deleted".to_string()),
        "propose_billing" => {
            if arg(&args, "what") == "invoice" {
                store.create_invoice(approver, &matter_id, arg(&args, "due"))
                    .map(|id| format!("invoice {}", id))
            } else {
                store.add_time(approver, &matter_id, arg(&args, "date"),
                    args.field_i64("minutes"), arg(&args, "description"), true, 0)
                    .map(|id| format!("time entry {}", id))
            }
        }
        "propose_trust" => store.trust_entry(approver, &matter_id, arg(&args, "kind"),
            args.field_i64("amount_cents"), arg(&args, "date"),
            arg(&args, "reference"), arg(&args, "note"))
            .map(|id| format!("trust entry {}", id)),
        other => Err(format!("unknown proposal kind {}", other)),
    }?;
    store.update_pub("ai_proposals", proposal_id, vec![
        ("status", Json::s("approved")), ("decided_by", Json::s(approver)),
        ("result", Json::s(&outcome))])?;
    store.audit(approver, "ai.proposal_approved", &matter_id,
        &format!("{} -> {}", proposal.field("kind"), outcome));
    Ok(outcome)
}

/// MCP server over stdio: newline-delimited JSON-RPC 2.0.
/// Acts as `actor_email`'s login for the whole session.
pub fn run_mcp(store_path: &std::path::Path, actor_email: &str) -> Result<(), String> {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() { continue; }
        let request = match Json::parse(&line) {
            Ok(r) => r,
            Err(e) => {
                let _ = writeln!(out, "{}", rpc_error(Json::Null, -32700, &e).to_string_pretty());
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(Json::Null);
        let method = request.field("method").to_string();
        let params = request.get("params").cloned().unwrap_or(Json::Null);
        let response = match method.as_str() {
            "initialize" => rpc_result(id, Json::obj(vec![
                ("protocolVersion", Json::s("2024-11-05")),
                ("capabilities", Json::obj(vec![("tools", Json::obj(vec![]))])),
                ("serverInfo", Json::obj(vec![
                    ("name", Json::s("hogg-legal")), ("version", Json::s(env!("CARGO_PKG_VERSION")))])),
            ])),
            "notifications/initialized" => continue,
            "tools/list" => rpc_result(id, Json::obj(vec![("tools", tool_list())])),
            "tools/call" => {
                let mut store = Store::load(store_path)?;
                let actor = match store.user_by_email(actor_email) {
                    Some(u) => u.field("id").to_string(),
                    None => {
                        let _ = writeln!(out, "{}", rpc_error(id, -32000,
                            "AI login email not found in firm file").to_string_pretty());
                        continue;
                    }
                };
                let name = params.field("name").to_string();
                let args = params.get("arguments").cloned().unwrap_or(Json::Null);
                match call_tool(&mut store, &actor, &name, &args) {
                    Ok(result) => {
                        store.save(store_path)?;
                        rpc_result(id, Json::obj(vec![("content", Json::Arr(vec![Json::obj(vec![
                            ("type", Json::s("text")),
                            ("text", Json::s(&result.to_string_pretty())),
                        ])]))]))
                    }
                    Err(e) => {
                        store.save(store_path)?;
                        rpc_result(id, Json::obj(vec![
                            ("isError", Json::Bool(true)),
                            ("content", Json::Arr(vec![Json::obj(vec![
                                ("type", Json::s("text")), ("text", Json::s(&e))])])),
                        ]))
                    }
                }
            }
            _ => rpc_error(id, -32601, &format!("method not found: {}", method)),
        };
        writeln!(out, "{}", response.to_string_pretty().replace('\n', " "))
            .map_err(|e| e.to_string())?;
        out.flush().ok();
    }
    Ok(())
}

fn rpc_result(id: Json, result: Json) -> Json {
    Json::obj(vec![("jsonrpc", Json::s("2.0")), ("id", id), ("result", result)])
}
fn rpc_error(id: Json, code: i64, message: &str) -> Json {
    Json::obj(vec![("jsonrpc", Json::s("2.0")), ("id", id),
        ("error", Json::obj(vec![("code", Json::n(code)), ("message", Json::s(message))]))])
}
