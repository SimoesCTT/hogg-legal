//! Embedded web GUI served by the single Rust binary on macOS and Windows.
//! Binds to 127.0.0.1 by default; a firm can self-host on its own network
//! with --bind. All authorisation is enforced in the model layer.
use crate::json::Json;
use crate::model::{now_epoch, random_token, today, Action, Store, ROLES};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub struct App {
    pub store: Store,
    pub path: PathBuf,
    pub sessions: HashMap<String, (String, i64)>, // token -> (user_id, expiry epoch)
    /// Firm backup passphrase, memory only, never stored in the firm file.
    pub backup_passphrase: Option<String>,
}

pub fn serve(path: PathBuf, bind: &str, port: u16) -> Result<(), String> {
    let store = Store::load(&path)?;
    let env_pass = std::env::var("HOGG_LEGAL_BACKUP_PASSPHRASE").ok()
        .filter(|p| crate::backup::check_passphrase(&store, p));
    let app = Arc::new(Mutex::new(App {
        store, path, sessions: HashMap::new(), backup_passphrase: env_pass,
    }));
    // Automatic backup scheduler: legal data backed up and synced always.
    {
        let app = Arc::clone(&app);
        std::thread::spawn(move || loop {
            std::thread::sleep(std::time::Duration::from_secs(60));
            let mut app = app.lock().unwrap();
            let pass = app.backup_passphrase.clone();
            if let Some(result) = crate::backup::scheduler_tick(
                &mut app.store, pass.as_deref(), now_epoch()) {
                match &result {
                    Ok(info) => println!("Automatic backup written: {}", info.filename),
                    Err(e) => eprintln!("Automatic backup FAILED: {}", e),
                }
                let path = app.path.clone();
                let _ = app.store.save(&path);
            }
        });
    }
    let listener = TcpListener::bind((bind, port)).map_err(|e| e.to_string())?;
    println!("Hogg Legal running at http://{}:{}/  (Ctrl-C to stop)", bind, port);
    println!("Copyright (c) 2027 Matthew Hogg. All rights reserved.");
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let app = Arc::clone(&app);
                std::thread::spawn(move || { let _ = handle(s, app); });
            }
            Err(_) => continue,
        }
    }
    Ok(())
}

struct Request {
    method: String,
    path: String,
    query: HashMap<String, String>,
    form: HashMap<String, String>,
    body: String,
    cookie: String,
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => { out.push(b' '); i += 1; }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                out.push(u8::from_str_radix(hex, 16).unwrap_or(b'%'));
                i += 3;
            }
            b => { out.push(b); i += 1; }
        }
    }
    String::from_utf8_lossy(&out).to_string()
}
fn parse_pairs(s: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for pair in s.split('&') {
        if pair.is_empty() { continue; }
        let mut it = pair.splitn(2, '=');
        let k = url_decode(it.next().unwrap_or(""));
        let v = url_decode(it.next().unwrap_or(""));
        map.insert(k, v);
    }
    map
}
fn read_request(stream: &mut TcpStream) -> Option<Request> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut header_end = None;
    loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 { break; }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = find(&buf, b"\r\n\r\n") { header_end = Some(pos + 4); break; }
        if buf.len() > 1_000_000 { return None; }
    }
    let header_end = header_end?;
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let first = lines.next()?;
    let mut parts = first.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    let mut content_length = 0usize;
    let mut cookie = String::new();
    for line in lines {
        let lower = line.to_lowercase();
        if let Some(v) = lower.strip_prefix("content-length:") {
            content_length = v.trim().parse().unwrap_or(0);
        }
        if lower.starts_with("cookie:") {
            cookie = line[7..].trim().to_string();
        }
    }
    let mut body = buf[header_end..].to_vec();
    while body.len() < content_length && body.len() < 5_000_000 {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 { break; }
        body.extend_from_slice(&chunk[..n]);
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), parse_pairs(q)),
        None => (target, HashMap::new()),
    };
    Some(Request {
        method, path, query,
        form: parse_pairs(&String::from_utf8_lossy(&body)),
        body: String::from_utf8_lossy(&body).to_string(),
        cookie,
    })
}
fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &str, extra: &str) {
    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nX-Content-Type-Options: nosniff\r\nX-Frame-Options: DENY\r\nReferrer-Policy: no-referrer\r\n{}\r\n{}",
        status, content_type, body.len(), extra, body);
    let _ = stream.write_all(resp.as_bytes());
}
fn redirect(stream: &mut TcpStream, to: &str, extra: &str) {
    respond(stream, "303 See Other", "text/html", "", &format!("Location: {}\r\n{}", to, extra));
}

pub fn esc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
        .replace('"', "&quot;").replace('\'', "&#39;")
}
pub fn money(cents: i64, currency: &str) -> String {
    let sign = if cents < 0 { "-" } else { "" };
    let abs = cents.abs();
    format!("{}{} {}.{:02}", sign, currency, abs / 100, abs % 100)
}

const CSS: &str = "body{font-family:-apple-system,'Segoe UI',Helvetica,Arial,sans-serif;margin:0;background:#f4f1ea;color:#1c1a17}
header{background:#23201b;color:#e8dfc8;padding:12px 20px;display:flex;gap:18px;align-items:center;flex-wrap:wrap}
header b{font-size:20px;letter-spacing:.5px}header a{color:#e8dfc8;text-decoration:none}header a:hover{text-decoration:underline}
main{max-width:1180px;margin:22px auto;padding:0 16px 60px}
.card{background:#fff;border:1px solid #ddd3bd;border-radius:10px;padding:16px 18px;margin:14px 0}
h1{font-size:24px}h2{font-size:18px;margin-top:4px}h3{font-size:15px}
table{border-collapse:collapse;width:100%}th,td{border-bottom:1px solid #e5ddca;padding:7px 8px;text-align:left;vertical-align:top}
input,select,textarea{padding:8px;border:1px solid #c9bfa5;border-radius:6px;margin:3px 4px 8px 0;font:inherit}
textarea{width:96%;min-height:90px}button{background:#6b5a2a;color:#fff;border:0;border-radius:6px;padding:9px 16px;cursor:pointer;font:inherit}
button:hover{background:#85703a}.err{background:#fbe9e7;border:1px solid #d9a49c;padding:10px;border-radius:8px}
.ok{background:#e9f4e4;border:1px solid #a9c79b;padding:10px;border-radius:8px}
.tag{display:inline-block;background:#efe7d2;border-radius:10px;padding:1px 9px;font-size:12px;margin-right:4px}
.small{color:#6b6558;font-size:13px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}
.stat{font-size:28px;font-weight:700}pre{white-space:pre-wrap;background:#faf7ef;padding:12px;border-radius:8px}
footer{color:#8a8172;font-size:12px;text-align:center;padding:20px}";

fn page(title: &str, user: Option<&Json>, body: &str) -> String {
    let nav = match user {
        Some(u) => format!(
            "<a href=\"/\">Dashboard</a><a href=\"/mail\">Email</a><a href=\"/matters\">Cases</a><a href=\"/clients\">Clients</a>\
             <a href=\"/calendar\">Calendar</a><a href=\"/tasks\">My tasks</a><a href=\"/templates\">Templates</a>\
             <a href=\"/reports\">Reports</a><a href=\"/notifications\">Notifications</a>\
             <a href=\"/search\">Search</a><a href=\"/ai\">AI assistant</a>{}<span class=\"small\">{} ({})</span>\
             <form method=\"post\" action=\"/logout\" style=\"display:inline\"><button>Log out</button></form>",
            if u.field("role") == "Admin" { "<a href=\"/admin\">Admin</a><a href=\"/backup\">Backup</a>" } else { "" },
            esc(u.field("name")), esc(u.field("role"))),
        None => String::new(),
    };
    format!("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">\
        <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
        <title>{} - Hogg Legal</title><style>{}</style></head><body>\
        <header><b>Hogg Legal</b>{}</header><main>{}</main>\
        <footer>Hogg Legal. Copyright (c) 2027 Matthew Hogg. All rights reserved. \
        Practice-management and record-keeping software; not legal advice. \
        Trust functions are ledger records only and do not move money.</footer></body></html>",
        esc(title), CSS, nav, body)
}

fn session_user(app: &App, req: &Request) -> Option<String> {
    for pair in req.cookie.split(';') {
        let pair = pair.trim();
        if let Some(token) = pair.strip_prefix("hogg_session=") {
            if let Some((uid, expiry)) = app.sessions.get(token) {
                if *expiry > now_epoch() { return Some(uid.clone()); }
            }
        }
    }
    None
}

fn handle(mut stream: TcpStream, app: Arc<Mutex<App>>) -> Result<(), String> {
    let req = match read_request(&mut stream) { Some(r) => r, None => return Ok(()) };
    let mut app = app.lock().unwrap();
    let f = |k: &str| req.form.get(k).cloned().unwrap_or_default();
    let q = |k: &str| req.query.get(k).cloned().unwrap_or_default();

    if req.path == "/login" && req.method == "POST" {
        return match app.store.login(&f("email"), &f("password"), now_epoch()) {
            Ok(uid) => {
                let token = random_token();
                app.sessions.insert(token.clone(), (uid, now_epoch() + 8 * 3600));
                { let p2 = app.path.clone(); let _ = app.store.save(&p2); }
                redirect(&mut stream, "/",
                    &format!("Set-Cookie: hogg_session={}; HttpOnly; SameSite=Strict; Path=/\r\n", token));
                Ok(())
            }
            Err(e) => {
                { let p2 = app.path.clone(); let _ = app.store.save(&p2); }
                respond(&mut stream, "401 Unauthorized", "text/html",
                    &page("Login", None, &login_body(Some(&e))), "");
                Ok(())
            }
        };
    }
    let uid = match session_user(&app, &req) {
        Some(u) => u,
        None => {
            respond(&mut stream, "200 OK", "text/html", &page("Login", None, &login_body(None)), "");
            return Ok(());
        }
    };
    if req.path == "/logout" {
        app.sessions.retain(|_, (u, _)| u != &uid);
        redirect(&mut stream, "/",
            "Set-Cookie: hogg_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0\r\n");
        return Ok(());
    }
    let user = app.store.user(&uid).unwrap_or(Json::Null);
    let currency = app.store.firm().field("currency").to_string();

    if req.method == "POST" && req.path == "/api/ai/tools" {
        // Local AI API: same gate as MCP, acting as the logged-in user.
        let parsed = Json::parse(&req.body).unwrap_or(Json::Null);
        let tool = parsed.field("tool").to_string();
        let args = parsed.get("arguments").cloned().unwrap_or(Json::Null);
        let result = crate::ai::call_tool(&mut app.store, &uid, &tool, &args);
        let path = app.path.clone();
        let _ = app.store.save(&path);
        return match result {
            Ok(data) => {
                respond(&mut stream, "200 OK", "application/json",
                    &Json::obj(vec![("ok", Json::Bool(true)), ("result", data)]).to_string_pretty(), "");
                Ok(())
            }
            Err(e) => {
                respond(&mut stream, "403 Forbidden", "application/json",
                    &Json::obj(vec![("ok", Json::Bool(false)), ("error", Json::s(&e))]).to_string_pretty(), "");
                Ok(())
            }
        };
    }
    if req.method == "POST" && req.path.starts_with("/backup/") {
        let result = backup_action(&mut app, &uid, &req.path, &f);
        let path = app.path.clone();
        let _ = app.store.save(&path);
        return match result {
            Ok(msg) => { redirect(&mut stream,
                &format!("/backup?msg={}", url_encode(&msg)), ""); Ok(()) }
            Err(e) => { redirect(&mut stream,
                &format!("/backup?err={}", url_encode(&e)), ""); Ok(()) }
        };
    }
    if req.method == "POST" {
        let result: Result<String, String> = (|| {
            let s = &mut app.store;
            match req.path.as_str() {
                "/matter/create" => s.create_matter(&uid, &f("client_id"), &f("title"),
                    &f("practice_area"), &f("court"), &f("jurisdiction"), &f("opposing"),
                    &f("parties"), &f("limitation_date")).map(|id| format!("/matter?id={}", id)),
                "/matter/update" => s.update_matter(&uid, &f("id"), &f("title"), &f("practice_area"),
                    &f("court"), &f("jurisdiction"), &f("opposing"), &f("parties"),
                    &f("status"), &f("limitation_date")).map(|_| format!("/matter?id={}", f("id"))),
                "/matter/archive" => s.archive_matter(&uid, &f("id"), &f("retention_until"))
                    .map(|_| format!("/matter?id={}", f("id"))),
                "/grant" => s.grant_access_with_reason(&uid, &f("user_id"),
                    &f("matter_id"), &f("level"), f("billing") == "on",
                    &f("reason"), &f("approver"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/break-glass" => s.break_glass_grant(&uid, &f("matter_id"),
                    &f("level"), &f("reason"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/hold/place" => s.place_legal_hold(&uid, &f("matter_id"),
                    &f("email_id"), &f("reason")).map(|_| "/admin".into()),
                "/hold/release" => s.release_legal_hold(&uid, &f("hold_id"),
                    &f("reason")).map(|_| "/admin".into()),
                "/trust/bank" => s.record_bank_balance(&uid,
                    parse_money(&f("bank_balance")), &f("date"), &f("note"))
                    .map(|_| "/reports".into()),
                "/trust/reverse" => s.reverse_trust_entry(&uid,
                    &f("entry_id"), &f("reason"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/revoke" => s.revoke_access(&uid, &f("user_id"), &f("matter_id"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/wall" => s.set_wall(&uid, &f("user_id"), &f("matter_id"), &f("reason"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/unwall" => s.remove_wall(&uid, &f("user_id"), &f("matter_id"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/client/create" => s.create_client(&uid, &f("name"), &f("kind"), &f("email"),
                    &f("phone"), &f("address"), &f("notes")).map(|_| "/clients".into()),
                "/contact/create" => s.create_contact(&uid, &f("name"), &f("organisation"),
                    &f("role"), &f("email"), &f("phone"), &f("matter_id")).map(|_| "/clients".into()),
                "/document/add" => s.add_document(&uid, &f("matter_id"), &f("title"), &f("filename"),
                    &f("tags"), f("privileged") == "on", f("shared") == "on", &f("content"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/document/version" => s.new_document_version(&uid, &f("document_id"), &f("content"))
                    .map(|id| format!("/document?id={}", id)),
                "/note/add" => s.add_note(&uid, &f("matter_id"), &f("kind"), &f("subject"),
                    &f("body"), f("shared") == "on").map(|_| format!("/matter?id={}", f("matter_id"))),
                "/event/add" => s.add_event(&uid, &f("matter_id"), &f("title"), &f("kind"),
                    &f("date"), &f("time"), &f("location"),
                    f("reminder_days").parse().unwrap_or(1)).map(|_| format!("/matter?id={}", f("matter_id"))),
                "/task/add" => s.add_task(&uid, &f("matter_id"), &f("title"), &f("assignee"),
                    &f("due"), &f("checklist")).map(|_| format!("/matter?id={}", f("matter_id"))),
                "/task/done" => s.complete_task(&uid, &f("task_id")).map(|_| "/tasks".into()),
                "/time/add" => s.add_time(&uid, &f("matter_id"), &f("date"),
                    f("minutes").parse().unwrap_or(0), &f("description"),
                    f("billable") == "on", 0).map(|_| format!("/matter?id={}", f("matter_id"))),
                "/disb/add" => s.add_disbursement(&uid, &f("matter_id"), &f("date"),
                    &f("description"), parse_money(&f("amount")))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/invoice/create" => s.create_invoice(&uid, &f("matter_id"), &f("due"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/payment/add" => s.add_payment(&uid, &f("invoice_id"), parse_money(&f("amount")),
                    &f("method"), &f("date")).map(|_| format!("/matter?id={}", f("matter_id"))),
                "/trust/add" => s.trust_entry(&uid, &f("matter_id"), &f("kind"),
                    parse_money(&f("amount")), &f("date"), &f("reference"), &f("note"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/template/create" => s.create_template(&uid, &f("name"), &f("body"))
                    .map(|_| "/templates".into()),
                "/template/generate" => s.generate_from_template(&uid, &f("template_id"), &f("matter_id"))
                    .map(|id| format!("/document?id={}", id)),
                "/user/create" => s.create_user(&uid, &f("name"), &f("email"), &f("role"),
                    &f("password"), &f("client_id"), parse_money(&f("rate")))
                    .map(|_| "/admin".into()),
                "/user/active" => s.set_user_active(&uid, &f("user_id"), f("active") == "on")
                    .map(|_| "/admin".into()),
                "/user/reset" => s.reset_password(&uid, &f("user_id"), &f("password"))
                    .map(|_| "/admin".into()),
                "/password/change" => s.change_password(&uid, &f("current"), &f("new"))
                    .map(|_| "/".into()),
                "/firm/settings" => s.set_firm(&uid, &f("name"), &f("currency"), &f("tax_label"),
                    f("tax_bps").parse().unwrap_or(0)).map(|_| "/admin".into()),
                "/notification/read" => s.mark_notification_read(&uid, &f("id"))
                    .map(|_| "/notifications".into()),
                "/mailbox/create" => s.create_mailbox(&uid, &f("address"), &f("display_name"),
                    &f("kind"), &f("imap_host"), f("imap_port").parse().unwrap_or(993),
                    &f("smtp_host"), f("smtp_port").parse().unwrap_or(587), &f("security"),
                    &f("username"), &f("signature"), &f("shared_with")).map(|_| "/mail".into()),
                "/email/ingest" => s.import_eml(&uid, &f("mailbox_id"), &f("raw"))
                    .map(|_| "/mail".into()),
                "/email/compose" => s.compose_email(&uid, &f("mailbox_id"), &f("matter_id"),
                    &f("to"), &f("cc"), &f("subject"), &f("body"), &f("in_reply_to"),
                    &f("send_at")).map(|_| "/mail".into()),
                "/email/send" => s.send_email(&uid, &f("email_id")).map(|_| "/mail".into()),
                "/email/send_due" => { s.send_due(&uid, &today()); Ok("/mail".into()) }
                "/email/file" => s.file_email(&uid, &f("email_id"), &f("matter_id"))
                    .map(|_| format!("/matter?id={}", f("matter_id"))),
                "/email/flags" => s.set_email_flags(&uid, &f("email_id"),
                    f("privileged") == "on", f("confidential") == "on", f("legal_hold") == "on")
                    .map(|_| format!("/mail/view?id={}", f("email_id"))),
                "/email/delete" => s.delete_email(&uid, &f("email_id")).map(|_| "/mail".into()),
                "/email/deadline" => s.confirm_deadline(&uid, &f("matter_id"), &f("title"),
                    &f("kind"), &f("date")).map(|_| format!("/matter?id={}", f("matter_id"))),
                "/ai/settings" => crate::ai::set_ai_settings(s, &uid,
                    f("enabled") == "on", f("local_only") == "on").map(|_| "/ai".into()),
                "/ai/decide" => crate::ai::decide_proposal(s, &uid, &f("proposal_id"),
                    f("approve") == "yes").map(|_| "/ai".into()),
                _ => Err("unknown action".into()),
            }
        })();
        let path = app.path.clone();
        let _ = app.store.save(&path);
        return match result {
            Ok(to) => { redirect(&mut stream, &to, ""); Ok(()) }
            Err(e) => {
                respond(&mut stream, "400 Bad Request", "text/html",
                    &page("Error", Some(&user),
                        &format!("<div class=\"err\">{}</div><p><a href=\"/\">Back to dashboard</a></p>", esc(&e))), "");
                Ok(())
            }
        };
    }

    // GET pages
    let body = match req.path.as_str() {
        "/" => dashboard(&app.store, &uid, &user, &currency, app.backup_passphrase.is_some()),
        "/matters" => matters_page(&app.store, &uid),
        "/matter" => matter_page(&mut app.store, &uid, &q("id"), &currency),
        "/clients" => clients_page(&app.store, &uid),
        "/calendar" => calendar_page(&app.store, &uid),
        "/tasks" => tasks_page(&app.store, &uid),
        "/templates" => templates_page(&app.store, &uid),
        "/reports" => reports_page(&app.store, &uid, &currency),
        "/notifications" => notifications_page(&app.store, &uid),
        "/search" => search_page(&mut app.store, &uid, &q("q")),
        "/conflict" => conflict_page(&mut app.store, &uid, &q("q")),
        "/admin" => admin_page(&app.store, &uid, &user),
        "/document" => document_page(&mut app.store, &uid, &q("id")),
        "/mail" => mail_page(&app.store, &uid, &q("q")),
        "/mail/view" => mail_view_page(&mut app.store, &uid, &q("id")),
        "/ai" => ai_page(&app.store, &uid, &user),
        "/export" => {
            let data = app.store.export_for_user(&uid);
            let path = app.path.clone();
            let _ = app.store.save(&path);
            respond(&mut stream, "200 OK", "application/json", &data.to_string_pretty(),
                "Content-Disposition: attachment; filename=\"hogg-legal-export.json\"\r\n");
            return Ok(());
        }
        "/backup" => backup_page(&app.store, &user, app.backup_passphrase.is_some(), &q("msg"), &q("err")),
        "/backup/download" => {
            return match app.store.backup(&uid) {
                Ok(data) => {
                    let path = app.path.clone();
                    let _ = app.store.save(&path);
                    respond(&mut stream, "200 OK", "application/json", &data.to_string_pretty(),
                        "Content-Disposition: attachment; filename=\"hogg-legal-backup.json\"\r\n");
                    Ok(())
                }
                Err(e) => {
                    respond(&mut stream, "403 Forbidden", "text/html",
                        &page("Backup", Some(&user), &format!("<div class=\"err\">{}</div>", esc(&e))), "");
                    Ok(())
                }
            };
        }
        "/trust-reconciliation" | "/regulator-export" | "/audit-checkpoint" => {
            let result = match req.path.as_str() {
                "/trust-reconciliation" => app.store.trust_reconciliation(&uid),
                "/regulator-export" => app.store.regulator_export(&uid),
                _ => app.store.audit_checkpoint(&uid),
            };
            return match result {
                Ok(data) => {
                    let path = app.path.clone();
                    let _ = app.store.save(&path);
                    respond(&mut stream, "200 OK", "application/json",
                        &data.to_string_pretty(),
                        "Content-Disposition: attachment; filename=\"hogg-legal-export.json\"\r\n");
                    Ok(())
                }
                Err(e) => {
                    respond(&mut stream, "403 Forbidden", "text/html",
                        &page("Export", Some(&user),
                            &format!("<div class=\"err\">{}</div>", esc(&e))), "");
                    Ok(())
                }
            };
        }
        "/ediscovery" => {
            return match app.store.ediscovery_export_full(&uid, &q("matter_id"),
                q("include_privileged") == "yes", &q("reason"), &q("custodian"),
                &q("date_from"), &q("date_to"), &q("query")) {
                Ok(data) => {
                    let path = app.path.clone();
                    let _ = app.store.save(&path);
                    respond(&mut stream, "200 OK", "application/json", &data.to_string_pretty(),
                        "Content-Disposition: attachment; filename=\"hogg-legal-ediscovery.json\"\r\n");
                    Ok(())
                }
                Err(e) => {
                    respond(&mut stream, "403 Forbidden", "text/html",
                        &page("E-discovery", Some(&user), &format!("<div class=\"err\">{}</div>", esc(&e))), "");
                    Ok(())
                }
            };
        }
        _ => "<h1>Not found</h1>".to_string(),
    };
    let path = app.path.clone();
    let _ = app.store.save(&path);
    respond(&mut stream, "200 OK", "text/html", &page("Hogg Legal", Some(&user), &body), "");
    Ok(())
}

fn parse_money(s: &str) -> i64 {
    let cleaned: String = s.chars().filter(|c| c.is_ascii_digit() || *c == '.' || *c == '-').collect();
    (cleaned.parse::<f64>().unwrap_or(0.0) * 100.0).round() as i64
}

fn login_body(error: Option<&str>) -> String {
    format!("<div class=\"card\" style=\"max-width:420px;margin:60px auto\">\
        <h1>Hogg Legal</h1><p class=\"small\">Law firm practice management. \
        Each login sees only the cases it has been granted access to.</p>{}\
        <form method=\"post\" action=\"/login\">\
        <label>Email<br><input name=\"email\" type=\"email\" required style=\"width:92%\"></label><br>\
        <label>Password<br><input name=\"password\" type=\"password\" required style=\"width:92%\"></label><br>\
        <button>Log in</button></form></div>",
        error.map(|e| format!("<div class=\"err\">{}</div>", esc(e))).unwrap_or_default())
}

fn dashboard(store: &Store, uid: &str, user: &Json, currency: &str, backup_unlocked: bool) -> String {
    let d = store.dashboard(uid);
    let events = store.upcoming_events(uid, &today(), 14);
    let mut rows = String::new();
    for e in &events {
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td><a href=\"/matter?id={}\">{}</a></td></tr>",
            esc(e.field("date")), esc(e.field("kind")), esc(e.field("matter_id")), esc(e.field("title"))));
    }
    format!("<h1>{}</h1>{}<div class=\"grid\">\
        <div class=\"card\"><div class=\"stat\">{}</div>open cases you can access</div>\
        <div class=\"card\"><div class=\"stat\">{}</div>your open tasks</div>\
        <div class=\"card\"><div class=\"stat\">{}</div>hearings/deadlines, next 14 days</div>\
        <div class=\"card\"><div class=\"stat\">{}</div>unbilled work in progress</div></div>\
        <div class=\"card\"><h2>Coming up</h2><table><tr><th>Date</th><th>Kind</th><th>Event</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Change password</h2><form method=\"post\" action=\"/password/change\">\
        <input name=\"current\" type=\"password\" placeholder=\"Current password\" required>\
        <input name=\"new\" type=\"password\" placeholder=\"New password (10+ characters)\" required>\
        <button>Change</button></form><p class=\"small\"><a href=\"/export\">Export my cases (JSON)</a></p></div>",
        esc(&format!("Welcome, {}", user.field("name"))),
        &format!("{}{}",
            if user.field_bool("must_change") {
                "<div class=\"err\">Please change your temporary password below.</div>"
            } else { "" },
            if user.field("role") == "Admin" {
                crate::backup::BackupSettings::from_store(store)
                    .alert(backup_unlocked, now_epoch())
                    .map(|a| format!("<div class=\"err\"><b>Backup:</b> {} <a href=\"/backup\">Open Backup page</a></div>", esc(&a)))
                    .unwrap_or_default()
            } else { String::new() }),
        d.field_i64("open_cases"), d.field_i64("my_open_tasks"),
        d.field_i64("events_next_14_days"), money(d.field_i64("wip_cents"), currency), rows)
}

fn matters_page(store: &Store, uid: &str) -> String {
    let mut rows = String::new();
    for m in store.visible_matters(uid) {
        let client = store.find("clients", m.field("client_id"))
            .map(|c| c.field("name").to_string()).unwrap_or_default();
        rows.push_str(&format!(
            "<tr><td><a href=\"/matter?id={}\">{}</a></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(m.field("id")), esc(m.field("number")), esc(m.field("title")), esc(&client),
            esc(m.field("practice_area")), esc(m.field("status")), esc(m.field("limitation_date"))));
    }
    let mut client_opts = String::new();
    for c in store.visible_clients(uid) {
        client_opts.push_str(&format!("<option value=\"{}\">{}</option>", esc(c.field("id")), esc(c.field("name"))));
    }
    format!("<h1>Cases</h1><p class=\"small\">Only cases your login has been granted access to are listed.</p>\
        <div class=\"card\"><table><tr><th>Number</th><th>Title</th><th>Client</th><th>Area</th><th>Status</th><th>Limitation</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Open a new case</h2><form method=\"post\" action=\"/matter/create\">\
        <select name=\"client_id\" required>{}</select>\
        <input name=\"title\" placeholder=\"Case title\" required size=\"42\">\
        <input name=\"practice_area\" placeholder=\"Practice area\">\
        <input name=\"court\" placeholder=\"Court / tribunal\">\
        <input name=\"jurisdiction\" placeholder=\"Jurisdiction\">\
        <input name=\"opposing\" placeholder=\"Opposing party\">\
        <input name=\"parties\" placeholder=\"All parties, separated by ;\" size=\"42\">\
        <label class=\"small\">Limitation date <input name=\"limitation_date\" type=\"date\"></label>\
        <button>Open case</button></form>\
        <p class=\"small\">Run a <a href=\"/conflict\">conflict check</a> before opening a case. \
        You will manage the new case; grant the rest of the team from the case page.</p></div>",
        rows, client_opts)
}

fn options(rows: &[Json], value: &str, label: &str) -> String {
    rows.iter().map(|r| format!("<option value=\"{}\">{}</option>",
        esc(r.field(value)), esc(r.field(label)))).collect()
}

fn matter_page(store: &mut Store, uid: &str, id: &str, currency: &str) -> String {
    let m = match store.view_matter(uid, id) {
        Ok(m) => m,
        Err(e) => return format!("<div class=\"err\">{}</div>", esc(&e)),
    };
    let can_edit = store.can(uid, id, Action::Edit);
    let can_manage = store.can(uid, id, Action::Manage);
    let can_bill = store.can(uid, id, Action::Billing);
    let client = store.find("clients", m.field("client_id"))
        .map(|c| c.field("name").to_string()).unwrap_or_default();
    let mut out = format!(
        "<h1>{} {}</h1><p><span class=\"tag\">{}</span><span class=\"tag\">{}</span>\
         <span class=\"tag\">{}</span></p><div class=\"card\"><table>\
         <tr><th>Client</th><td>{}</td><th>Court</th><td>{}</td></tr>\
         <tr><th>Jurisdiction</th><td>{}</td><th>Opposing</th><td>{}</td></tr>\
         <tr><th>Parties</th><td>{}</td><th>Limitation</th><td>{}</td></tr>\
         <tr><th>Opened</th><td>{}</td><th>Archived</th><td>{}</td></tr></table></div>",
        esc(m.field("number")), esc(m.field("title")), esc(m.field("practice_area")),
        esc(m.field("status")), if can_manage { "you manage" } else if can_edit { "edit access" } else { "view access" },
        esc(&client), esc(m.field("court")), esc(m.field("jurisdiction")),
        esc(m.field("opposing")), esc(m.field("parties")), esc(m.field("limitation_date")),
        esc(m.field("opened")), if m.field_bool("archived") { "yes" } else { "no" });

    if can_edit {
        out.push_str(&format!("<div class=\"card\"><h2>Edit case</h2>\
            <form method=\"post\" action=\"/matter/update\"><input type=\"hidden\" name=\"id\" value=\"{}\">\
            <input name=\"title\" value=\"{}\" size=\"42\"><input name=\"practice_area\" value=\"{}\">\
            <input name=\"court\" value=\"{}\"><input name=\"jurisdiction\" value=\"{}\">\
            <input name=\"opposing\" value=\"{}\" placeholder=\"Opposing\">\
            <input name=\"parties\" value=\"{}\" placeholder=\"Parties ; separated\" size=\"42\">\
            <select name=\"status\">{}</select>\
            <label class=\"small\">Limitation <input name=\"limitation_date\" type=\"date\" value=\"{}\"></label>\
            <button>Save</button></form></div>",
            esc(id), esc(m.field("title")), esc(m.field("practice_area")), esc(m.field("court")),
            esc(m.field("jurisdiction")), esc(m.field("opposing")), esc(m.field("parties")),
            ["open", "on-hold", "settled", "closed", "archived"].iter().map(|s| format!(
                "<option{}>{}</option>", if m.field("status") == *s { " selected" } else { "" }, s)).collect::<String>(),
            esc(m.field("limitation_date"))));
    }

    // Team and access grants
    if can_manage || store.is_admin(uid) {
        let team = store.case_team(uid, id).unwrap_or_default();
        let mut rows = String::new();
        for t in &team {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>\
                 <form method=\"post\" action=\"/revoke\" style=\"display:inline\">\
                 <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
                 <input type=\"hidden\" name=\"user_id\" value=\"{}\"><button>Revoke</button></form></td></tr>",
                esc(t.field("name")), esc(t.field("role")), esc(t.field("level")),
                if t.field_bool("billing") { "yes" } else { "no" },
                esc(id), esc(t.field("user_id"))));
        }
        let directory = store.directory(uid).unwrap_or_default();
        out.push_str(&format!("<div class=\"card\"><h2>Case team and access</h2>\
            <p class=\"small\">Only these logins can see this case. Grant each team member the level they need.</p>\
            <table><tr><th>Name</th><th>Role</th><th>Level</th><th>Billing</th><th></th></tr>{}</table>\
            <h3>Grant access</h3><form method=\"post\" action=\"/grant\">\
            <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <select name=\"user_id\">{}</select>\
            <select name=\"level\"><option>view</option><option>edit</option><option>manage</option></select>\
            <label><input type=\"checkbox\" name=\"billing\"> billing</label>\
            <input name=\"reason\" placeholder=\"Reason (recorded)\">\
            <select name=\"approver\"><option value=\"\">Second approver (self-grants only)</option>{}</select>\
            <button>Grant</button></form>\
            <p class=\"small\">Nobody grants themselves case access without a second approver. Admin break-glass is on the Admin page, reason mandatory and audit-logged.</p>\
            <h3>Ethical wall</h3><form method=\"post\" action=\"/wall\">\
            <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <select name=\"user_id\">{}</select><input name=\"reason\" placeholder=\"Reason\">\
            <button>Wall off</button></form></div>",
            rows, esc(id), options(&directory, "id", "name"),
            options(&directory, "id", "name"),
            esc(id), options(&directory, "id", "name")));
    }

    // Documents
    let docs = store.list_documents(uid, id).unwrap_or_default();
    let mut rows = String::new();
    for d in &docs {
        rows.push_str(&format!(
            "<tr><td><a href=\"/document?id={}\">{}</a></td><td>v{}</td><td>{}</td><td>{}{}</td><td>{}</td></tr>",
            esc(d.field("id")), esc(d.field("title")), d.field_i64("version"), esc(d.field("tags")),
            if d.field_bool("privileged") { "<span class=\"tag\">privileged</span>" } else { "" },
            if d.field_bool("shared") { "<span class=\"tag\">client-shared</span>" } else { "" },
            esc(d.field("created"))));
    }
    out.push_str(&format!("<div class=\"card\"><h2>Documents</h2>\
        <table><tr><th>Title</th><th>Ver</th><th>Tags</th><th>Flags</th><th>Added</th></tr>{}</table>{}</div>",
        rows,
        if can_edit { format!("<h3>Add document</h3><form method=\"post\" action=\"/document/add\">\
            <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <input name=\"title\" placeholder=\"Title\" required size=\"40\">\
            <input name=\"filename\" placeholder=\"Filename\">\
            <input name=\"tags\" placeholder=\"Tags\">\
            <label><input type=\"checkbox\" name=\"privileged\"> privileged</label>\
            <label><input type=\"checkbox\" name=\"shared\"> share with client portal</label>\
            <textarea name=\"content\" placeholder=\"Document text\"></textarea>\
            <button>Add document</button></form>", esc(id)) } else { String::new() }));

    // Notes / correspondence
    let notes = store.list_notes(uid, id).unwrap_or_default();
    let mut rows = String::new();
    for n in notes.iter().rev() {
        let author = store.user(n.field("author")).map(|u| u.field("name").to_string()).unwrap_or_default();
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td><b>{}</b><br>{}</td><td>{}</td></tr>",
            esc(n.field("created")), esc(n.field("kind")), esc(n.field("subject")),
            esc(n.field("body")), esc(&author)));
    }
    out.push_str(&format!("<div class=\"card\"><h2>Correspondence, notes and timeline</h2>\
        <table><tr><th>When</th><th>Kind</th><th>Entry</th><th>By</th></tr>{}</table>\
        <form method=\"post\" action=\"/note/add\"><input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
        <select name=\"kind\"><option>note</option><option>correspondence</option><option>message</option>\
        <option>file-note</option><option>advice</option></select>\
        <input name=\"subject\" placeholder=\"Subject\" size=\"40\">\
        <label><input type=\"checkbox\" name=\"shared\"> share with client</label>\
        <textarea name=\"body\" placeholder=\"Entry\" required></textarea><button>Add entry</button></form></div>",
        rows, esc(id)));

    // Events and tasks
    let events = store.list_events(uid, id).unwrap_or_default();
    let mut rows = String::new();
    for e in &events {
        rows.push_str(&format!("<tr><td>{} {}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(e.field("date")), esc(e.field("time")), esc(e.field("kind")),
            esc(e.field("title")), esc(e.field("location"))));
    }
    out.push_str(&format!("<div class=\"card\"><h2>Hearings and deadlines</h2>\
        <table><tr><th>When</th><th>Kind</th><th>Title</th><th>Where</th></tr>{}</table>{}</div>",
        rows,
        if can_edit { format!("<form method=\"post\" action=\"/event/add\">\
            <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <input name=\"title\" placeholder=\"Title\" required>\
            <select name=\"kind\"><option>hearing</option><option>deadline</option><option>mention</option>\
            <option>conference</option><option>limitation</option><option>other</option></select>\
            <input name=\"date\" type=\"date\" required><input name=\"time\" type=\"time\">\
            <input name=\"location\" placeholder=\"Location\">\
            <label class=\"small\">Remind days before <input name=\"reminder_days\" type=\"number\" value=\"3\" style=\"width:60px\"></label>\
            <button>Add</button></form>", esc(id)) } else { String::new() }));

    let tasks = store.list_tasks(uid, id).unwrap_or_default();
    let mut rows = String::new();
    for t in &tasks {
        let assignee = store.user(t.field("assignee")).map(|u| u.field("name").to_string()).unwrap_or_default();
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            if t.field_bool("done") { "done" } else { "open" }, esc(t.field("title")),
            esc(&assignee), esc(t.field("due")), esc(t.field("checklist"))));
    }
    let directory = store.directory(uid).unwrap_or_default();
    out.push_str(&format!("<div class=\"card\"><h2>Tasks and workflow</h2>\
        <table><tr><th>Status</th><th>Task</th><th>Assignee</th><th>Due</th><th>Checklist</th></tr>{}</table>{}</div>",
        rows,
        if can_edit { format!("<form method=\"post\" action=\"/task/add\">\
            <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <input name=\"title\" placeholder=\"Task\" required size=\"36\">\
            <select name=\"assignee\"><option value=\"\">Unassigned</option>{}</select>\
            <input name=\"due\" type=\"date\">\
            <input name=\"checklist\" placeholder=\"Checklist steps ; separated\" size=\"36\">\
            <button>Add task</button></form>", esc(id), options(&directory, "id", "name")) }
        else { String::new() }));

    // Time and disbursements
    if can_edit || can_bill {
        let time = store.list_time(uid, id).unwrap_or_default();
        let mut rows = String::new();
        for t in &time {
            let who = store.user(t.field("user_id")).map(|u| u.field("name").to_string()).unwrap_or_default();
            rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{} min</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(t.field("date")), esc(&who), t.field_i64("minutes"), esc(t.field("description")),
                money(t.field_i64("amount_cents"), currency),
                if t.field("invoice_id").is_empty() { "unbilled" } else { "billed" }));
        }
        out.push_str(&format!("<div class=\"card\"><h2>Time recording</h2>\
            <table><tr><th>Date</th><th>Who</th><th>Time</th><th>Description</th><th>Amount</th><th></th></tr>{}</table>{}</div>",
            rows,
            if can_edit { format!("<form method=\"post\" action=\"/time/add\">\
                <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
                <input name=\"date\" type=\"date\" value=\"{}\">\
                <input name=\"minutes\" type=\"number\" placeholder=\"Minutes\" required style=\"width:90px\">\
                <input name=\"description\" placeholder=\"Work done\" size=\"40\">\
                <label><input type=\"checkbox\" name=\"billable\" checked> billable</label>\
                <button>Record time</button></form>", esc(id), today()) } else { String::new() }));
    }

    // Billing and trust
    if can_bill {
        let invoices = store.list_invoices(uid, id).unwrap_or_default();
        let mut rows = String::new();
        for inv in &invoices {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>\
                 <form method=\"post\" action=\"/payment/add\" style=\"display:inline\">\
                 <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
                 <input type=\"hidden\" name=\"invoice_id\" value=\"{}\">\
                 <input name=\"amount\" placeholder=\"Amount\" style=\"width:90px\">\
                 <input name=\"method\" placeholder=\"Method\" style=\"width:90px\">\
                 <input name=\"date\" type=\"date\"><button>Record payment</button></form></td></tr>",
                esc(inv.field("number")), esc(inv.field("issued")), esc(inv.field("status")),
                money(inv.field_i64("total_cents"), currency),
                money(inv.field_i64("paid_cents"), currency),
                money(inv.field_i64("total_cents") - inv.field_i64("paid_cents"), currency),
                esc(id), esc(inv.field("id"))));
        }
        let trust = store.list_trust(uid, id).unwrap_or_default();
        let mut trows = String::new();
        for e in &trust {
            trows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                esc(e.field("date")), esc(e.field("kind")),
                money(e.field_i64("amount_cents"), currency), esc(e.field("reference")),
                money(e.field_i64("balance_after_cents"), currency)));
        }
        out.push_str(&format!("<div class=\"card\"><h2>Billing</h2>\
            <table><tr><th>Invoice</th><th>Issued</th><th>Status</th><th>Total</th><th>Paid</th><th>Outstanding</th><th>Payment</th></tr>{}</table>\
            <form method=\"post\" action=\"/invoice/create\"><input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <label class=\"small\">Due <input name=\"due\" type=\"date\"></label>\
            <button>Invoice all unbilled time and disbursements</button></form>\
            <h3>Disbursement</h3><form method=\"post\" action=\"/disb/add\">\
            <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <input name=\"date\" type=\"date\" value=\"{}\"><input name=\"description\" placeholder=\"Description\">\
            <input name=\"amount\" placeholder=\"Amount\"><button>Add disbursement</button></form></div>\
            <div class=\"card\"><h2>Trust / client money ledger</h2>\
            <p class=\"small\">Ledger records only; Hogg Legal does not move money. Balance held: <b>{}</b></p>\
            <table><tr><th>Date</th><th>Kind</th><th>Amount</th><th>Reference</th><th>Balance after</th></tr>{}</table>\
            <form method=\"post\" action=\"/trust/add\"><input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
            <select name=\"kind\"><option>deposit</option><option>withdrawal</option></select>\
            <input name=\"amount\" placeholder=\"Amount\" required><input name=\"date\" type=\"date\" value=\"{}\">\
            <input name=\"reference\" placeholder=\"Reference\"><input name=\"note\" placeholder=\"Note\">\
            <button>Record trust entry</button></form></div>",
            rows, esc(id), esc(id), today(),
            money(store.trust_balance(id), currency), trows, esc(id), today()));
    }

    // Email on this case
    {
        let emails = store.matter_emails(uid, id).unwrap_or_default();
        let mut rows = String::new();
        for e in emails.iter().rev() {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td><a href=\"/mail/view?id={}\">{}</a></td><td>{}{}</td></tr>",
                esc(e.field("date")), esc(e.field("from")), esc(e.field("id")),
                esc(e.field("subject")),
                if e.field_bool("privileged") { "<span class=\"tag\">privileged</span>" } else { "" },
                if e.field_bool("legal_hold") { "<span class=\"tag\">legal hold</span>" } else { "" }));
        }
        let mailboxes = store.list_mailboxes(uid);
        out.push_str(&format!("<div class=\"card\"><h2>Case email</h2>\
            <table><tr><th>Date</th><th>From</th><th>Subject</th><th></th></tr>{}</table>{}\
            <p class=\"small\"><a href=\"/ediscovery?matter_id={}\">E-discovery export of this case's email</a></p></div>",
            rows,
            if can_edit && !mailboxes.is_empty() { format!(
                "<h3>Send email from this case</h3><form method=\"post\" action=\"/email/compose\">\
                 <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
                 <select name=\"mailbox_id\">{}</select>\
                 <input name=\"to\" placeholder=\"To\" required size=\"36\">\
                 <input name=\"cc\" placeholder=\"Cc\" size=\"28\">\
                 <input name=\"subject\" placeholder=\"Subject\" required size=\"48\">\
                 <input type=\"hidden\" name=\"in_reply_to\" value=\"\">\
                 <textarea name=\"body\" placeholder=\"Message\"></textarea>\
                 <label class=\"small\">Schedule send date (optional) <input name=\"send_at\" type=\"date\"></label>\
                 <button>Save draft / schedule</button></form>\
                 <p class=\"small\">Drafts are sent from the Email page.</p>",
                esc(id), options(&mailboxes, "id", "address")) } else { String::new() },
            esc(id)));
    }

    // Templates generate
    if can_edit {
        let templates = store.list_templates(uid).unwrap_or_default();
        if !templates.is_empty() {
            out.push_str(&format!("<div class=\"card\"><h2>Generate from template</h2>\
                <form method=\"post\" action=\"/template/generate\">\
                <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
                <select name=\"template_id\">{}</select><button>Generate document</button></form></div>",
                esc(id), options(&templates, "id", "name")));
        }
    }
    if can_manage && !m.field_bool("archived") {
        out.push_str(&format!("<div class=\"card\"><h2>Archive</h2>\
            <form method=\"post\" action=\"/matter/archive\"><input type=\"hidden\" name=\"id\" value=\"{}\">\
            <label class=\"small\">Retain until <input name=\"retention_until\" type=\"date\"></label>\
            <button>Archive case</button></form></div>", esc(id)));
    }
    if can_manage {
        if let Ok(audit) = store.audit_for_matter(uid, id) {
            let mut rows = String::new();
            for a in audit.iter().rev().take(50) {
                let who = store.user(a.field("actor")).map(|u| u.field("name").to_string())
                    .unwrap_or_else(|| a.field("actor").to_string());
                rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
                    esc(a.field("time")), esc(&who), esc(a.field("action")), esc(a.field("detail"))));
            }
            out.push_str(&format!("<div class=\"card\"><h2>Case audit trail</h2>\
                <table><tr><th>When</th><th>Who</th><th>Action</th><th>Detail</th></tr>{}</table></div>", rows));
        }
    }
    out
}

fn clients_page(store: &Store, uid: &str) -> String {
    let mut rows = String::new();
    for c in store.visible_clients(uid) {
        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(c.field("name")), esc(c.field("kind")), esc(c.field("email")), esc(c.field("phone"))));
    }
    let mut crows = String::new();
    for c in store.visible_contacts(uid) {
        crows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(c.field("name")), esc(c.field("organisation")), esc(c.field("role")), esc(c.field("email"))));
    }
    format!("<h1>Clients and contacts</h1>\
        <div class=\"card\"><table><tr><th>Client</th><th>Kind</th><th>Email</th><th>Phone</th></tr>{}</table></div>\
        <div class=\"card\"><h2>New client</h2><form method=\"post\" action=\"/client/create\">\
        <input name=\"name\" placeholder=\"Name\" required size=\"36\">\
        <select name=\"kind\"><option>individual</option><option>company</option><option>trust</option><option>estate</option></select>\
        <input name=\"email\" placeholder=\"Email\"><input name=\"phone\" placeholder=\"Phone\">\
        <input name=\"address\" placeholder=\"Address\" size=\"36\">\
        <textarea name=\"notes\" placeholder=\"Notes\"></textarea><button>Create client</button></form></div>\
        <div class=\"card\"><h2>Contacts</h2><table><tr><th>Name</th><th>Organisation</th><th>Role</th><th>Email</th></tr>{}</table>\
        <form method=\"post\" action=\"/contact/create\"><input name=\"name\" placeholder=\"Name\" required>\
        <input name=\"organisation\" placeholder=\"Organisation\"><input name=\"role\" placeholder=\"Role\">\
        <input name=\"email\" placeholder=\"Email\"><input name=\"phone\" placeholder=\"Phone\">\
        <input type=\"hidden\" name=\"matter_id\" value=\"\"><button>Add contact</button></form></div>",
        rows, crows)
}

fn calendar_page(store: &Store, uid: &str) -> String {
    let events = store.upcoming_events(uid, &today(), 90);
    let mut rows = String::new();
    for e in &events {
        let m = store.find("matters", e.field("matter_id"));
        rows.push_str(&format!("<tr><td>{} {}</td><td>{}</td><td><a href=\"/matter?id={}\">{}</a></td><td>{}</td></tr>",
            esc(e.field("date")), esc(e.field("time")), esc(e.field("kind")),
            esc(e.field("matter_id")), esc(e.field("title")),
            esc(m.as_ref().map(|x| x.field("number")).unwrap_or(""))));
    }
    format!("<h1>Calendar</h1><p class=\"small\">Hearings, deadlines and limitation dates on cases you can access, next 90 days.</p>\
        <div class=\"card\"><table><tr><th>When</th><th>Kind</th><th>Event</th><th>Case</th></tr>{}</table></div>", rows)
}

fn tasks_page(store: &Store, uid: &str) -> String {
    let mut rows = String::new();
    for t in store.my_tasks(uid) {
        rows.push_str(&format!(
            "<tr><td><a href=\"/matter?id={}\">{}</a></td><td>{}</td><td>{}</td><td>\
             <form method=\"post\" action=\"/task/done\" style=\"display:inline\">\
             <input type=\"hidden\" name=\"task_id\" value=\"{}\"><button>Done</button></form></td></tr>",
            esc(t.field("matter_id")), esc(t.field("title")), esc(t.field("due")),
            esc(t.field("checklist")), esc(t.field("id"))));
    }
    format!("<h1>My tasks</h1><div class=\"card\"><table><tr><th>Task</th><th>Due</th><th>Checklist</th><th></th></tr>{}</table></div>", rows)
}

fn templates_page(store: &Store, uid: &str) -> String {
    let templates = store.list_templates(uid).unwrap_or_default();
    let mut rows = String::new();
    for t in &templates {
        rows.push_str(&format!("<tr><td>{}</td><td><pre>{}</pre></td></tr>",
            esc(t.field("name")), esc(t.field("body"))));
    }
    format!("<h1>Templates</h1><p class=\"small\">Placeholders: {{{{matter.number}}}} {{{{matter.title}}}} \
        {{{{client.name}}}} {{{{firm.name}}}} {{{{today}}}} {{{{court}}}} {{{{jurisdiction}}}} \
        {{{{opposing}}}} {{{{practice_area}}}}. Generate from a case page.</p>\
        <div class=\"card\"><table><tr><th>Name</th><th>Body</th></tr>{}</table></div>\
        <div class=\"card\"><h2>New template</h2><form method=\"post\" action=\"/template/create\">\
        <input name=\"name\" placeholder=\"Template name\" required size=\"40\">\
        <textarea name=\"body\" placeholder=\"Template body\" required></textarea>\
        <button>Create template</button></form></div>", rows)
}

fn reports_page(store: &Store, uid: &str, currency: &str) -> String {
    let mut wip = String::new();
    for r in store.report_wip(uid) {
        wip.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(r.field("number")), esc(r.field("title")), money(r.field_i64("wip_cents"), currency)));
    }
    let mut debt = String::new();
    for r in store.report_aged_debtors(uid, &today()) {
        debt.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{} days</td><td>{}</td></tr>",
            esc(r.field("number")), money(r.field_i64("outstanding_cents"), currency),
            r.field_i64("days_overdue"), esc(r.field("status"))));
    }
    let mut work = String::new();
    for r in store.report_workload(uid) {
        work.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{} min</td></tr>",
            esc(r.field("name")), r.field_i64("open_tasks"), r.field_i64("recorded_minutes")));
    }
    let mut prof = String::new();
    for r in store.report_profitability(uid) {
        prof.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} min</td></tr>",
            esc(r.field("number")), esc(r.field("title")), money(r.field_i64("billed_cents"), currency),
            money(r.field_i64("collected_cents"), currency), r.field_i64("minutes")));
    }
    let deadlines = store.upcoming_events(uid, &today(), 30);
    format!("<h1>Reports</h1><p class=\"small\">Every report includes only cases your login can access.</p>\
        <div class=\"card\"><h2>Work in progress (unbilled)</h2><table><tr><th>Case</th><th>Title</th><th>WIP</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Aged debtors</h2><table><tr><th>Invoice</th><th>Outstanding</th><th>Overdue</th><th>Status</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Deadlines, next 30 days</h2><p>{} hearings/deadlines/limitation dates. See <a href=\"/calendar\">calendar</a>.</p></div>\
        <div class=\"card\"><h2>Team workload</h2><table><tr><th>Person</th><th>Open tasks</th><th>Recorded time</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Matter profitability</h2><table><tr><th>Case</th><th>Title</th><th>Billed</th><th>Collected</th><th>Time</th></tr>{}</table></div>",
        wip, debt, deadlines.len(), work, prof)
}

fn notifications_page(store: &Store, uid: &str) -> String {
    let mut rows = String::new();
    for n in store.notifications_for(uid).iter().rev() {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(n.field("created")), esc(n.field("text")),
            if n.field("matter_id").is_empty() { String::new() }
            else { format!("<a href=\"/matter?id={}\">Open case</a>", esc(n.field("matter_id"))) },
            if n.field_bool("read") { "read".to_string() } else {
                format!("<form method=\"post\" action=\"/notification/read\" style=\"display:inline\">\
                    <input type=\"hidden\" name=\"id\" value=\"{}\"><button>Mark read</button></form>",
                    esc(n.field("id")))
            }));
    }
    format!("<h1>Notifications</h1><div class=\"card\"><table><tr><th>When</th><th>Notification</th><th></th><th></th></tr>{}</table></div>", rows)
}

fn search_page(store: &mut Store, uid: &str, query: &str) -> String {
    let mut results = String::new();
    if !query.is_empty() {
        for hit in store.search(uid, query) {
            let link = if hit.field("kind") == "document" {
                format!("/document?id={}", hit.field("document_id"))
            } else if !hit.field("matter_id").is_empty() {
                format!("/matter?id={}", hit.field("matter_id"))
            } else { "/clients".to_string() };
            results.push_str(&format!("<tr><td>{}</td><td><a href=\"{}\">{}</a></td></tr>",
                esc(hit.field("kind")), esc(&link), esc(hit.field("label"))));
        }
        if results.is_empty() { results = "<tr><td colspan=\"2\">No matches in cases you can access.</td></tr>".into(); }
    }
    format!("<h1>Search</h1><div class=\"card\"><form method=\"get\" action=\"/search\">\
        <input name=\"q\" value=\"{}\" placeholder=\"Search cases, documents, notes, clients\" size=\"48\">\
        <button>Search</button></form><p class=\"small\">Search never returns cases your login has not been granted.</p>\
        <table>{}</table></div>", esc(query), results)
}

fn conflict_page(store: &mut Store, uid: &str, query: &str) -> String {
    let mut results = String::new();
    if !query.is_empty() {
        match store.conflict_check(uid, query) {
            Ok(hits) => {
                if hits.is_empty() {
                    results = "<div class=\"ok\">No conflict hits for that name.</div>".into();
                } else {
                    let mut rows = String::new();
                    for h in &hits {
                        rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
                            esc(h.field("source")), esc(h.field("name")), esc(h.field("matter_number"))));
                    }
                    results = format!("<div class=\"err\">Possible conflicts. Names and matter numbers only; \
                        ask the case manager before acting.</div><table><tr><th>Source</th><th>Name</th><th>Matter</th></tr>{}</table>", rows);
                }
            }
            Err(e) => results = format!("<div class=\"err\">{}</div>", esc(&e)),
        }
    }
    format!("<h1>Conflict check</h1><div class=\"card\"><form method=\"get\" action=\"/conflict\">\
        <input name=\"q\" value=\"{}\" placeholder=\"Person or organisation name\" size=\"48\">\
        <button>Check</button></form>{}</div>", esc(query), results)
}

fn admin_page(store: &Store, uid: &str, user: &Json) -> String {
    if user.field("role") != "Admin" {
        return "<div class=\"err\">Firm Admin login required.</div>".into();
    }
    let users = store.list_users(uid).unwrap_or_default();
    let mut rows = String::new();
    for u in &users {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>\
             <form method=\"post\" action=\"/user/active\" style=\"display:inline\">\
             <input type=\"hidden\" name=\"user_id\" value=\"{}\">\
             <label><input type=\"checkbox\" name=\"active\"{}> active</label><button>Save</button></form> \
             <form method=\"post\" action=\"/user/reset\" style=\"display:inline\">\
             <input type=\"hidden\" name=\"user_id\" value=\"{}\">\
             <input name=\"password\" placeholder=\"New temp password\" style=\"width:150px\">\
             <button>Reset</button></form></td></tr>",
            esc(u.field("name")), esc(u.field("email")), esc(u.field("role")),
            esc(u.field("last_login")), esc(u.field("id")),
            if u.field_bool("active") { " checked" } else { "" }, esc(u.field("id"))));
    }
    let clients = store.visible_clients(uid);
    let firm = store.firm();
    let audit_ok = store.verify_audit().map(|n| format!("{} entries, chain intact", n))
        .unwrap_or_else(|e| e);
    format!("<h1>Firm admin</h1>\
        <div class=\"card\"><h2>Logins</h2><p class=\"small\">Admin manages logins, grants and whole-firm backup/restore. \
        The application gives Admin no case content without a case grant, and Admin cannot self-grant \
        without a second approver or the audited break-glass below. Honestly stated: an Admin who holds \
        the firm or backup passphrase can decrypt the whole firm file outside the application, so passphrase \
        custody is a firm decision, and every backup, restore and grant change is audit-logged.</p>\
        <table><tr><th>Name</th><th>Email</th><th>Role</th><th>Last login</th><th></th></tr>{}</table>\
        <h3>Invite / create login</h3><form method=\"post\" action=\"/user/create\">\
        <input name=\"name\" placeholder=\"Full name\" required><input name=\"email\" placeholder=\"Email\" required>\
        <select name=\"role\">{}</select>\
        <input name=\"password\" placeholder=\"Temporary password (10+)\" required>\
        <input name=\"rate\" placeholder=\"Hourly rate e.g. 350.00\" style=\"width:150px\">\
        <select name=\"client_id\"><option value=\"\">Client link (portal only)</option>{}</select>\
        <button>Create login</button></form></div>\
        <div class=\"card\"><h2>Firm settings</h2><form method=\"post\" action=\"/firm/settings\">\
        <input name=\"name\" value=\"{}\"><input name=\"currency\" value=\"{}\" style=\"width:80px\">\
        <input name=\"tax_label\" value=\"{}\" style=\"width:80px\">\
        <label class=\"small\">Tax basis points <input name=\"tax_bps\" type=\"number\" value=\"{}\" style=\"width:90px\"></label>\
        <button>Save</button></form>\
        <p class=\"small\">Audit chain: {}</p>\
        <p><a href=\"/backup\">Backup and sync settings</a> - automatic encrypted backups (Russian GOST: Kuznyechik + Streebog) to a synced folder, second drive or network share.</p>\
        <p class=\"small\">Emergency only: <a href=\"/backup/download\">download unencrypted firm file (JSON)</a> - contains password hashes and all legal data in plaintext; never put this in a synced folder.</p>\
        <p><a href=\"/trust-reconciliation\">Trust three-way reconciliation (JSON)</a> | \
        <a href=\"/regulator-export\">Regulator/bar export with hash manifest (JSON)</a> | \
        <a href=\"/audit-checkpoint\">External audit checkpoint (JSON)</a></p>\
        <h3>Break-glass case access (Admin, audited)</h3>\
        <form method=\"post\" action=\"break-glass\"><input name=\"matter_id\" placeholder=\"Case ID e.g. mat-1\" required>\
        <select name=\"level\"><option>view</option><option>edit</option><option>manage</option></select>\
        <input name=\"reason\" placeholder=\"Reason (mandatory, recorded)\" required size=\"40\">\
        <button>Break glass</button></form>\
        <p class=\"small\">Break-glass notifies every other Admin/Partner and is audit-logged. It never overrides an ethical wall.</p></div>",
        rows,
        ROLES.iter().map(|r| format!("<option>{}</option>", r)).collect::<String>(),
        options(&clients, "id", "name"),
        esc(firm.field("name")), esc(firm.field("currency")), esc(firm.field("tax_label")),
        firm.field_i64("tax_bps"), esc(&audit_ok))
}

fn document_page(store: &mut Store, uid: &str, id: &str) -> String {
    match store.get_document(uid, id) {
        Ok(d) => format!(
            "<h1>{}</h1><p><span class=\"tag\">version {}</span>{}{}</p>\
             <p class=\"small\">SHA-256 {} - added {}</p>\
             <div class=\"card\"><pre>{}</pre></div>\
             <div class=\"card\"><h2>New version</h2><form method=\"post\" action=\"/document/version\">\
             <input type=\"hidden\" name=\"document_id\" value=\"{}\">\
             <textarea name=\"content\" placeholder=\"Revised document text\"></textarea>\
             <button>Save as new version</button></form>\
             <p><a href=\"/matter?id={}\">Back to case</a></p></div>",
            esc(d.field("title")), d.field_i64("version"),
            if d.field_bool("privileged") { "<span class=\"tag\">privileged</span>" } else { "" },
            if d.field_bool("shared") { "<span class=\"tag\">client-shared</span>" } else { "" },
            esc(d.field("sha256")), esc(d.field("created")), esc(d.field("content")),
            esc(id), esc(d.field("matter_id"))),
        Err(e) => format!("<div class=\"err\">{}</div>", esc(&e)),
    }
}

fn mail_page(store: &Store, uid: &str, query: &str) -> String {
    let mailboxes = store.list_mailboxes(uid);
    let mut mb_rows = String::new();
    for m in &mailboxes {
        mb_rows.push_str(&format!("<tr><td>{}</td><td>{}</td><td>{}:{} / {}:{}</td><td>{}</td></tr>",
            esc(m.field("address")), esc(m.field("kind")),
            esc(m.field("imap_host")), m.field_i64("imap_port"),
            esc(m.field("smtp_host")), m.field_i64("smtp_port"), esc(m.field("security"))));
    }
    let inbox = if query.is_empty() {
        store.unified_inbox(uid)
    } else {
        let mut s = store.clone();
        s.search_email(uid, query, false)
    };
    let mut rows = String::new();
    for e in &inbox {
        let matter_label = if e.field("matter_id").is_empty() {
            "<span class=\"tag\">unfiled</span>".to_string()
        } else {
            let m = store.find("matters", e.field("matter_id"));
            format!("<a href=\"/matter?id={}\">{}</a>", esc(e.field("matter_id")),
                esc(m.as_ref().map(|x| x.field("number")).unwrap_or("")))
        };
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td><a href=\"/mail/view?id={}\">{}</a>{}</td><td>{}</td></tr>",
            esc(e.field("date")), esc(e.field("from")), esc(e.field("id")),
            esc(e.field("subject")),
            if e.field_bool("read") { "" } else { " <span class=\"tag\">unread</span>" },
            matter_label));
    }
    let drafts = store.drafts_for(uid);
    let mut drows = String::new();
    for e in &drafts {
        drows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>\
             <form method=\"post\" action=\"/email/send\" style=\"display:inline\">\
             <input type=\"hidden\" name=\"email_id\" value=\"{}\"><button>Send now</button></form></td></tr>",
            esc(e.field("status")), esc(e.field("to")), esc(e.field("subject")),
            esc(e.field("send_at")), esc(e.field("id"))));
    }
    let matters = store.visible_matters(uid);
    format!("<h1>Email</h1><p class=\"small\">Unified inbox: your mailboxes plus email filed to cases \
        you have been granted. Nothing from other cases appears here.</p>\
        <div class=\"card\"><form method=\"get\" action=\"/mail\">\
        <input name=\"q\" value=\"{}\" placeholder=\"Search email\" size=\"48\"><button>Search</button></form>\
        <table><tr><th>Date</th><th>From</th><th>Subject</th><th>Case</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Drafts and scheduled</h2>\
        <table><tr><th>Status</th><th>To</th><th>Subject</th><th>Send at</th><th></th></tr>{}</table>\
        <form method=\"post\" action=\"/email/send_due\"><button>Send due scheduled email</button></form></div>\
        <div class=\"card\"><h2>Compose</h2><form method=\"post\" action=\"/email/compose\">\
        <select name=\"mailbox_id\">{}</select>\
        <select name=\"matter_id\"><option value=\"\">No case (unfiled)</option>{}</select>\
        <input name=\"to\" placeholder=\"To\" required size=\"36\"><input name=\"cc\" placeholder=\"Cc\">\
        <input name=\"subject\" placeholder=\"Subject\" required size=\"48\">\
        <input type=\"hidden\" name=\"in_reply_to\" value=\"\">\
        <textarea name=\"body\" placeholder=\"Message\"></textarea>\
        <label class=\"small\">Schedule send date (optional) <input name=\"send_at\" type=\"date\"></label>\
        <button>Save draft / schedule</button></form></div>\
        <div class=\"card\"><h2>Mailboxes</h2>\
        <table><tr><th>Address</th><th>Kind</th><th>IMAP / SMTP</th><th>Security</th></tr>{}</table>\
        <h3>Connect a mailbox</h3><form method=\"post\" action=\"/mailbox/create\">\
        <input name=\"address\" placeholder=\"you@firm.example\" required>\
        <input name=\"display_name\" placeholder=\"Display name\">\
        <select name=\"kind\"><option>personal</option><option>firm</option></select>\
        <input name=\"imap_host\" placeholder=\"IMAP host e.g. outlook.office365.com\">\
        <input name=\"imap_port\" type=\"number\" value=\"993\" style=\"width:80px\">\
        <input name=\"smtp_host\" placeholder=\"SMTP host e.g. smtp.office365.com\">\
        <input name=\"smtp_port\" type=\"number\" value=\"587\" style=\"width:80px\">\
        <select name=\"security\"><option>tls</option><option>starttls</option><option>plain-relay</option></select>\
        <input name=\"username\" placeholder=\"Username\">\
        <input name=\"shared_with\" placeholder=\"Shared with user ids ; separated (firm mailbox)\">\
        <textarea name=\"signature\" placeholder=\"Signature\"></textarea>\
        <button>Connect mailbox</button></form>\
        <p class=\"small\">Passwords and app passwords are never stored in the firm file. \
        Microsoft 365: IMAP outlook.office365.com:993, SMTP smtp.office365.com:587. \
        Google Workspace: IMAP imap.gmail.com:993, SMTP smtp.gmail.com:587. \
        Sending uses the firm's SMTP relay/gateway; see the email guide.</p>\
        <h3>Import .eml</h3><form method=\"post\" action=\"/email/ingest\">\
        <select name=\"mailbox_id\">{}</select>\
        <textarea name=\"raw\" placeholder=\"Paste raw .eml message\"></textarea>\
        <button>Import email</button></form></div>",
        esc(query), rows, drows,
        options(&mailboxes, "id", "address"),
        matters.iter().map(|m| format!("<option value=\"{}\">{} {}</option>",
            esc(m.field("id")), esc(m.field("number")), esc(m.field("title")))).collect::<String>(),
        mb_rows, options(&mailboxes, "id", "address"))
}

fn mail_view_page(store: &mut Store, uid: &str, id: &str) -> String {
    let email = match store.get_email(uid, id) {
        Ok(e) => e,
        Err(e) => return format!("<div class=\"err\">{}</div>", esc(&e)),
    };
    let suggestions = store.filing_suggestions(uid, id).unwrap_or_default();
    let mut srows = String::new();
    for s in &suggestions {
        srows.push_str(&format!(
            "<tr><td>{} {}</td><td>{}</td><td>{}</td><td>\
             <form method=\"post\" action=\"/email/file\" style=\"display:inline\">\
             <input type=\"hidden\" name=\"email_id\" value=\"{}\">\
             <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
             <button>File here</button></form></td></tr>",
            esc(s.field("number")), esc(s.field("title")), s.field_i64("score"),
            esc(s.field("reasons")), esc(id), esc(s.field("matter_id"))));
    }
    let matters = store.visible_matters(uid);
    let deadlines = store.extract_deadlines(uid, id).unwrap_or_default();
    let mut drows = String::new();
    for d in &deadlines {
        drows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td></tr>",
            esc(d.field("date")), esc(d.field("context")),
            if d.field("matter_id").is_empty() { "file the email first".to_string() } else {
                format!("<form method=\"post\" action=\"/email/deadline\" style=\"display:inline\">\
                    <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
                    <input type=\"hidden\" name=\"date\" value=\"{}\">\
                    <input name=\"title\" placeholder=\"Calendar title\" required>\
                    <select name=\"kind\"><option>hearing</option><option>deadline</option>\
                    <option>mention</option><option>conference</option></select>\
                    <button>Confirm into calendar</button></form>",
                    esc(d.field("matter_id")), esc(d.field("date")))
            }));
    }
    let thread = store.thread_emails(uid, email.field("thread_id"));
    let mut trows = String::new();
    for e in &thread {
        trows.push_str(&format!("<tr><td>{}</td><td>{}</td><td><a href=\"/mail/view?id={}\">{}</a></td></tr>",
            esc(e.field("date")), esc(e.field("from")), esc(e.field("id")), esc(e.field("subject"))));
    }
    let atts = email.get("attachments").map(|a| a.as_arr().to_vec()).unwrap_or_default();
    let att_list: Vec<String> = atts.iter().map(|a| format!("{} {}",
        esc(a.field("filename")),
        if a.field("document_id").is_empty() { String::new() }
        else { format!("(<a href=\"/document?id={}\">in case documents</a>)", esc(a.field("document_id"))) }
    )).collect();
    let mailboxes = store.list_mailboxes(uid);
    format!("<h1>{}</h1><div class=\"card\"><table>\
        <tr><th>From</th><td>{}</td><th>Date</th><td>{}</td></tr>\
        <tr><th>To</th><td>{}</td><th>Cc</th><td>{}</td></tr>\
        <tr><th>Case</th><td>{}</td><th>Delivery</th><td>{}</td></tr></table>\
        <p>{}{}{}</p><pre>{}</pre><p class=\"small\">Attachments: {}</p></div>\
        <div class=\"card\"><h2>Reply</h2><form method=\"post\" action=\"/email/compose\">\
        <select name=\"mailbox_id\">{}</select>\
        <input type=\"hidden\" name=\"matter_id\" value=\"{}\">\
        <input name=\"to\" value=\"{}\" size=\"36\"><input name=\"cc\" placeholder=\"Cc\">\
        <input name=\"subject\" value=\"Re: {}\" size=\"48\">\
        <input type=\"hidden\" name=\"in_reply_to\" value=\"{}\">\
        <textarea name=\"body\" placeholder=\"Reply\"></textarea>\
        <label class=\"small\">Schedule send date (optional) <input name=\"send_at\" type=\"date\"></label>\
        <button>Save reply draft</button></form></div>\
        <div class=\"card\"><h2>File to a case</h2>\
        <p class=\"small\">Suggestions only include cases you can edit.</p>\
        <table><tr><th>Suggested case</th><th>Score</th><th>Why</th><th></th></tr>{}</table>\
        <form method=\"post\" action=\"/email/file\"><input type=\"hidden\" name=\"email_id\" value=\"{}\">\
        <select name=\"matter_id\">{}</select><button>File</button></form></div>\
        <div class=\"card\"><h2>Possible deadlines in this email</h2>\
        <table><tr><th>Date</th><th>Context</th><th>Confirm</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Thread</h2><table><tr><th>Date</th><th>From</th><th>Subject</th></tr>{}</table></div>\
        <div class=\"card\"><h2>Privilege, confidentiality, legal hold</h2>\
        <form method=\"post\" action=\"/email/flags\"><input type=\"hidden\" name=\"email_id\" value=\"{}\">\
        <label><input type=\"checkbox\" name=\"privileged\"{}> privileged</label>\
        <label><input type=\"checkbox\" name=\"confidential\"{}> confidential</label>\
        <label><input type=\"checkbox\" name=\"legal_hold\"{}> legal hold</label>\
        <button>Save flags</button></form>\
        <form method=\"post\" action=\"/email/delete\" style=\"margin-top:10px\">\
        <input type=\"hidden\" name=\"email_id\" value=\"{}\"><button>Delete email</button></form></div>",
        esc(email.field("subject")), esc(email.field("from")), esc(email.field("date")),
        esc(email.field("to")), esc(email.field("cc")),
        if email.field("matter_id").is_empty() { "unfiled".to_string() }
        else { format!("<a href=\"/matter?id={}\">open case</a>", esc(email.field("matter_id"))) },
        esc(email.field("delivery")),
        if email.field_bool("privileged") { "<span class=\"tag\">privileged</span>" } else { "" },
        if email.field_bool("confidential") { "<span class=\"tag\">confidential</span>" } else { "" },
        if email.field_bool("legal_hold") { "<span class=\"tag\">legal hold</span>" } else { "" },
        esc(email.field("body")), att_list.join(", "),
        options(&mailboxes, "id", "address"), esc(email.field("matter_id")),
        esc(email.field("from")), esc(email.field("subject")), esc(email.field("message_id")),
        srows, esc(id),
        matters.iter().map(|m| format!("<option value=\"{}\">{} {}</option>",
            esc(m.field("id")), esc(m.field("number")), esc(m.field("title")))).collect::<String>(),
        drows, trows, esc(id),
        if email.field_bool("privileged") { " checked" } else { "" },
        if email.field_bool("confidential") { " checked" } else { "" },
        if email.field_bool("legal_hold") { " checked" } else { "" },
        esc(id))
}

fn ai_page(store: &Store, uid: &str, user: &Json) -> String {
    let proposals = crate::ai::pending_proposals(store, uid);
    let mut rows = String::new();
    for p in &proposals {
        rows.push_str(&format!(
            "<tr><td>{}</td><td>{}</td><td>{}</td><td><pre>{}</pre></td><td>\
             <form method=\"post\" action=\"/ai/decide\" style=\"display:inline\">\
             <input type=\"hidden\" name=\"proposal_id\" value=\"{}\">\
             <button name=\"approve\" value=\"yes\">Approve</button> \
             <button name=\"approve\" value=\"no\">Reject</button></form></td></tr>",
            esc(p.field("created")), esc(p.field("kind")), esc(p.field("matter_id")),
            esc(&p.get("args").map(|a| a.to_string_pretty()).unwrap_or_default()),
            esc(p.field("id"))));
    }
    let firm = store.firm();
    let settings = if user.field("role") == "Admin" {
        format!("<div class=\"card\"><h2>AI interface settings</h2>\
            <form method=\"post\" action=\"/ai/settings\">\
            <label><input type=\"checkbox\" name=\"enabled\"{}> AI assistant interface enabled</label><br>\
            <label><input type=\"checkbox\" name=\"local_only\"{}> Local-only operation (client data stays in the firm)</label><br>\
            <button>Save</button></form></div>",
            if crate::ai::ai_enabled(store) { " checked" } else { "" },
            if firm.field_bool("ai_local_only") { " checked" } else { "" })
    } else { String::new() };
    format!("<h1>AI assistant</h1>\
        <p>The AI assistant connects by MCP or the local API and acts only within your login's \
        case grants and ethical walls. It cannot read, list or search a case you have not been \
        granted. Privileged material is excluded unless you explicitly include it. Every AI read \
        and action is audit-logged. Sending, filing, deleting, billing and trust changes are \
        proposals that need human approval below before they take effect.</p>\
        <div class=\"card\"><h2>Connect</h2><pre>hogg-legal mcp --as your@email.example</pre>\
        <p class=\"small\">Local API: POST /api/ai/tools with your session cookie, \
        body {{\"tool\": \"search\", \"arguments\": {{\"query\": \"...\"}}}}.</p></div>\
        <div class=\"card\"><h2>Pending AI proposals needing human approval</h2>\
        <table><tr><th>Date</th><th>Action</th><th>Case</th><th>Details</th><th>Decide</th></tr>{}</table></div>{}",
        rows, settings)
}

fn url_encode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' =>
                out.push(b as char),
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

/// Admin-only backup actions. Snapshot filenames are basenames inside the
/// configured destination only; arbitrary paths are never accepted.
fn backup_action(app: &mut App, uid: &str, path: &str,
                 f: &dyn Fn(&str) -> String) -> Result<String, String> {
    app.store.require_admin(uid)?;
    let settings = crate::backup::BackupSettings::from_store(&app.store);
    let snapshot_path = |name: &str| -> Result<PathBuf, String> {
        let base = std::path::Path::new(name).file_name()
            .map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        if base.is_empty() || !base.ends_with(".hlgbak") || base != name {
            return Err("invalid snapshot name".into());
        }
        Ok(PathBuf::from(settings.destination.trim()).join(base))
    };
    match path {
        "/backup/local-copy" => {
            crate::backup::configure_local_copy(&mut app.store, uid,
                &f("local_copy_destination"))?;
            Ok("Independent local snapshot copy destination saved.".into())
        }
        "/backup/settings" => {
            crate::backup::configure(&mut app.store, uid, f("enabled") == "on",
                f("interval_minutes").parse().unwrap_or(60), &f("destination"),
                &f("destination_kind"),
                f("keep_daily").parse().unwrap_or(14),
                f("keep_weekly").parse().unwrap_or(8))?;
            Ok("Backup settings saved.".into())
        }
        "/backup/passphrase" => {
            if f("passphrase") != f("confirm") {
                return Err("passphrases do not match".into());
            }
            crate::backup::set_passphrase(&mut app.store, uid, &f("passphrase"))?;
            app.backup_passphrase = Some(f("passphrase"));
            Ok("Backup passphrase set and unlocked for automatic backup. \
                Store it somewhere safe outside this computer: losing it \
                means backups cannot be restored.".into())
        }
        "/backup/unlock" => {
            if crate::backup::check_passphrase(&app.store, &f("passphrase")) {
                app.backup_passphrase = Some(f("passphrase"));
                app.store.audit(uid, "backup.unlock", "",
                    "backup passphrase unlocked for automatic backup");
                Ok("Automatic backup unlocked.".into())
            } else {
                app.store.audit(uid, "backup.unlock_failed", "", "wrong passphrase");
                Err("wrong backup passphrase".into())
            }
        }
        "/backup/run" => {
            let pass = app.backup_passphrase.clone()
                .ok_or("unlock the backup passphrase first")?;
            let info = crate::backup::create_snapshot(
                &mut app.store, uid, &pass, now_epoch())?;
            Ok(format!("Backup written: {} ({} bytes). If the destination \
                is a synced folder it will now sync to the cloud encrypted.",
                info.filename, info.size_bytes))
        }
        "/backup/verify" => {
            let pass = app.backup_passphrase.clone()
                .ok_or("unlock the backup passphrase first")?;
            crate::backup::verify_snapshot(&mut app.store, uid,
                &snapshot_path(&f("file"))?, &pass)?;
            Ok(format!("{} verified: encryption, hashes and audit chain intact.",
                f("file")))
        }
        "/backup/drill" => {
            let pass = app.backup_passphrase.clone()
                .ok_or("unlock the backup passphrase first")?;
            let report = crate::backup::restore_drill(&mut app.store, uid,
                &snapshot_path(&f("file"))?, &pass)?;
            Ok(format!("Restore drill passed for {} (created {}): {} cases, \
                {} documents, audit {} entries. Live data untouched.",
                report.field("file"), report.field("created"),
                report.get("counts").map(|c| c.field_i64("matters")).unwrap_or(0),
                report.get("counts").map(|c| c.field_i64("documents")).unwrap_or(0),
                report.field_i64("audit_entries")))
        }
        "/backup/restore" => {
            if f("confirm") != "RESTORE" {
                return Err("type RESTORE to confirm overwriting the live firm file".into());
            }
            if !crate::backup::check_passphrase(&app.store, &f("passphrase")) {
                return Err("wrong backup passphrase".into());
            }
            let header = crate::backup::restore_snapshot(&mut app.store, uid,
                &snapshot_path(&f("file"))?, &f("passphrase"))?;
            app.backup_passphrase = Some(f("passphrase"));
            Ok(format!("Restored from {} created {}. Backup settings and \
                sync destination were kept, so automatic backup continues.",
                f("file"), header.field("created")))
        }
        _ => Err("unknown backup action".into()),
    }
}

fn backup_page(store: &Store, user: &Json, unlocked: bool, msg: &str, err: &str) -> String {
    if user.field("role") != "Admin" {
        return "<div class=\"err\">Firm Admin login required. Backup covers \
            the whole firm file, so it is Admin-only and audit-logged; it \
            does not give Admin case content.</div>".into();
    }
    let s = crate::backup::BackupSettings::from_store(store);
    let now = now_epoch();
    let alert = s.alert(unlocked, now)
        .map(|a| format!("<div class=\"err\"><b>Backup needs attention:</b> {}</div>", esc(&a)))
        .unwrap_or_else(|| "<div class=\"ok\">Automatic backup is healthy: \
            legal data is being backed up and synced.</div>".into());
    let sync_status = match s.destination_kind.as_str() {
        "synced" => "Synced cloud folder: encrypted archives sync to Google Drive / OneDrive / Dropbox continuously. Only ciphertext leaves this machine.",
        "network" => "Network share: encrypted archives are written to the share on schedule.",
        _ => "Local / second drive folder: encrypted archives are written there on schedule.",
    };
    let detected: String = crate::backup::detect_sync_folders().iter().map(|(label, path)|
        format!("<li>{}: <code>{}</code></li>", esc(label), esc(&path.display().to_string())))
        .collect();
    let detected = if detected.is_empty() {
        "<p class=\"small\">No Google Drive / OneDrive / Dropbox sync folder \
         detected on this machine. Install the desktop sync app, or type any \
         folder path below (second drive or network share).</p>".to_string()
    } else {
        format!("<p class=\"small\">Detected synced folders on this machine - \
            copy one path into Destination:</p><ul>{}</ul>", detected)
    };
    let mut rows = String::new();
    if !s.destination.trim().is_empty() {
        for snap in crate::backup::list_snapshots(std::path::Path::new(s.destination.trim())) {
            rows.push_str(&format!(
                "<tr><td>{}</td><td>{}</td><td>{} bytes</td><td>{} cases</td><td>\
                 <form method=\"post\" action=\"/backup/verify\" style=\"display:inline\">\
                 <input type=\"hidden\" name=\"file\" value=\"{}\"><button>Verify now</button></form> \
                 <form method=\"post\" action=\"/backup/drill\" style=\"display:inline\">\
                 <input type=\"hidden\" name=\"file\" value=\"{}\"><button>Restore drill</button></form>\
                 <form method=\"post\" action=\"/backup/restore\">\
                 <input type=\"hidden\" name=\"file\" value=\"{}\">\
                 <input name=\"passphrase\" type=\"password\" placeholder=\"Backup passphrase\" required>\
                 <input name=\"confirm\" placeholder=\"Type RESTORE\" required style=\"width:110px\">\
                 <button>Restore this snapshot</button></form></td></tr>",
                esc(&snap.filename), esc(&crate::backup::stamp_of(snap.created_epoch)),
                snap.size_bytes, snap.counts.get("matters").copied().unwrap_or(0),
                esc(&snap.filename), esc(&snap.filename), esc(&snap.filename)));
        }
    }
    if rows.is_empty() {
        rows = "<tr><td colspan=\"5\">No snapshots in the destination yet.</td></tr>".into();
    }
    format!("<h1>Backup and sync</h1>{}{}{}\
        <div class=\"card\"><h2>Status</h2><table>\
        <tr><th>Automatic backup</th><td>{}</td></tr>\
        <tr><th>Last backup</th><td>{} ({}){}</td></tr>\
        <tr><th>Next due</th><td>{} (every {} minutes, and on change)</td></tr>\
        <tr><th>Destination</th><td>{}</td></tr>\
        <tr><th>Sync</th><td>{}</td></tr>\
        <tr><th>Passphrase</th><td>{}</td></tr>\
        <tr><th>Encryption</th><td>Russian GOST cryptography: Kuznyechik cipher \
        (GOST R 34.12-2015) with Streebog hashing (GOST R 34.11-2012), verified \
        against the RFC 7801 / RFC 6986 test vectors, not certified. Encrypted \
        before it ever reaches Google Drive or any cloud; the passphrase never \
        leaves the firm.</td></tr></table>\
        <form method=\"post\" action=\"/backup/run\"><button>Back up now</button></form></div>\
        <div class=\"card\"><h2>Settings</h2>{}\
        <form method=\"post\" action=\"/backup/settings\">\
        <label><input type=\"checkbox\" name=\"enabled\"{}> Automatic backup on</label><br>\
        <label>Destination folder<br><input name=\"destination\" value=\"{}\" style=\"width:92%\" \
        placeholder=\"e.g. Google Drive sync folder, second drive, or \\\\server\\share\\hogg-backups\"></label><br>\
        <label>Kind <select name=\"destination_kind\">\
        <option value=\"synced\"{}>Synced cloud folder (Google Drive / OneDrive / Dropbox)</option>\
        <option value=\"local\"{}>Local / second drive</option>\
        <option value=\"network\"{}>Network share</option></select></label> \
        <label>Every <input name=\"interval_minutes\" type=\"number\" value=\"{}\" style=\"width:80px\"> minutes</label> \
        <label>Keep <input name=\"keep_daily\" type=\"number\" value=\"{}\" style=\"width:60px\"> daily</label> \
        <label>and <input name=\"keep_weekly\" type=\"number\" value=\"{}\" style=\"width:60px\"> weekly</label><br>\
        <button>Save settings</button></form>\
        <form method=\"post\" action=\"/backup/local-copy\">\
        <label>Independent local snapshot copy (outside any synced folder)<br>\
        <input name=\"local_copy_destination\" value=\"{}\" style=\"width:92%\" \
        placeholder=\"e.g. second drive folder; blank = off\"></label><br>\
        <button>Save local copy destination</button></form>\
        <p class=\"small\">A synced folder can mangle, truncate or conflict a snapshot; the independent local copy cannot be touched by a sync client. Archives are verified against their manifest sidecar before restore.</p>{}</div>\
        <div class=\"card\"><h2>Firm backup passphrase</h2>\
        <p><b>Losing the passphrase means backups cannot be restored.</b> There is \
        no recovery key and no back door. Keep it in the firm's password safe, \
        not only on this computer. It is never stored in the firm file and never \
        sent anywhere; after a restart an Admin re-enters it here to resume \
        automatic backup.</p>\
        <form method=\"post\" action=\"/backup/passphrase\">\
        <input name=\"passphrase\" type=\"password\" placeholder=\"New passphrase (12+ characters)\" required>\
        <input name=\"confirm\" type=\"password\" placeholder=\"Confirm passphrase\" required>\
        <button>Set / change passphrase</button></form>\
        <form method=\"post\" action=\"/backup/unlock\">\
        <input name=\"passphrase\" type=\"password\" placeholder=\"Current passphrase\" required>\
        <button>Unlock automatic backup</button></form></div>\
        <div class=\"card\"><h2>Snapshots</h2>\
        <p class=\"small\">Verify checks encryption, hashes and the audit chain. \
        A restore drill decrypts to scratch and proves counts without touching \
        live data - run one regularly. Restore verifies fully before overwriting \
        the live firm file and keeps backup settings so sync continues.</p>\
        <table><tr><th>Snapshot</th><th>Created</th><th>Size</th><th>Contents</th><th></th></tr>{}</table></div>",
        if msg.is_empty() { String::new() } else { format!("<div class=\"ok\">{}</div>", esc(msg)) },
        if err.is_empty() { String::new() } else { format!("<div class=\"err\">{}</div>", esc(err)) },
        alert,
        if s.enabled { "ON" } else { "OFF" },
        esc(&crate::backup::stamp_of(s.last_backup_epoch)), esc(&s.last_status),
        if s.last_error.is_empty() { String::new() } else { format!(" - {}", esc(&s.last_error)) },
        if s.next_due_epoch() == 0 { "immediately".into() } else { crate::backup::stamp_of(s.next_due_epoch()) },
        s.interval_minutes,
        if s.destination.trim().is_empty() { "not set".into() } else { esc(&s.destination) },
        sync_status,
        if s.passphrase_verifier.is_empty() { "not set" }
        else if unlocked { "set and unlocked (memory only)" }
        else { "set, locked - re-enter below" },
        detected,
        if s.enabled { " checked" } else { "" },
        esc(&s.destination),
        if s.destination_kind == "synced" { " selected" } else { "" },
        if s.destination_kind == "local" { " selected" } else { "" },
        if s.destination_kind == "network" { " selected" } else { "" },
        s.interval_minutes, s.keep_daily, s.keep_weekly,
        esc(&s.local_copy_destination),
        {
            let conflicts = if s.destination.trim().is_empty() { vec![] }
                else { crate::backup::sync_conflicts(
                    std::path::Path::new(s.destination.trim())) };
            if conflicts.is_empty() { String::new() } else {
                format!("<div class=\"err\">Sync conflict files in the backup folder need attention: {}</div>",
                    esc(&conflicts.join(", ")))
            }
        },
        rows)
}
