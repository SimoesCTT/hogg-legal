//! Hogg Legal — proprietary law firm practice management.
//! Copyright (c) 2027 Matthew Hogg. All rights reserved.
//!
//! Usage:
//!   hogg-legal [serve] [--port 8090] [--bind 127.0.0.1] [--data PATH] [--open]
//!   hogg-legal init-admin --name NAME --email EMAIL --password PASSWORD [--data PATH]
//!   hogg-legal demo [--data PATH]
//!   hogg-legal check [--data PATH]
use hogg_legal::gui;
use hogg_legal::model::{seed_demo, Store};
use std::path::PathBuf;

fn default_data_path() -> PathBuf {
    if let Ok(p) = std::env::var("HOGG_LEGAL_DATA") { return PathBuf::from(p); }
    // Per-user application data folder on macOS and Windows; local folder elsewhere.
    #[cfg(target_os = "macos")]
    {
        if let Ok(home) = std::env::var("HOME") {
            return PathBuf::from(home).join("Library/Application Support/HoggLegal/hogg-legal.json");
        }
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(appdata) = std::env::var("APPDATA") {
            return PathBuf::from(appdata).join("HoggLegal").join("hogg-legal.json");
        }
    }
    PathBuf::from("data").join("hogg-legal.json")
}

fn arg(args: &[String], name: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
}

fn open_browser(url: &str) {
    #[cfg(target_os = "macos")]
    { let _ = std::process::Command::new("open").arg(url).spawn(); }
    #[cfg(target_os = "windows")]
    { let _ = std::process::Command::new("cmd").args(["/C", "start", "", url]).spawn(); }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    { let _ = std::process::Command::new("xdg-open").arg(url).spawn(); }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(|s| s.as_str()).unwrap_or("serve");
    let data = arg(&args, "--data").map(PathBuf::from).unwrap_or_else(default_data_path);
    let result: Result<(), String> = (|| {
        match command {
            "serve" | "--open" | "--port" | "--bind" | "--data" => {
                let port: u16 = arg(&args, "--port").and_then(|p| p.parse().ok()).unwrap_or(8090);
                let bind = arg(&args, "--bind").unwrap_or_else(|| "127.0.0.1".into());
                if !data.exists() {
                    println!("No firm file yet at {}", data.display());
                    println!("Create the first Admin login with:");
                    println!("  hogg-legal init-admin --name \"Your Name\" --email you@firm.example --password \"a-long-password\"");
                    println!("Or seed a demonstration firm with:  hogg-legal demo");
                }
                if args.iter().any(|a| a == "--open") {
                    open_browser(&format!("http://{}:{}/", bind, port));
                }
                gui::serve(data, &bind, port)
            }
            "init-admin" => {
                let mut store = Store::load(&data)?;
                let name = arg(&args, "--name").ok_or("--name is required")?;
                let email = arg(&args, "--email").ok_or("--email is required")?;
                let password = arg(&args, "--password").ok_or("--password is required")?;
                let id = store.create_user("", &name, &email, "Admin", &password, "", 0)?;
                store.save(&data)?;
                println!("Admin login created: {} ({})", email, id);
                println!("Firm file: {}", data.display());
                println!("Start with: hogg-legal serve --open");
                Ok(())
            }
            "demo" => {
                let mut store = Store::load(&data)?;
                let message = seed_demo(&mut store)?;
                store.save(&data)?;
                println!("{}", message);
                println!("Firm file: {}", data.display());
                println!("Start with: hogg-legal serve --open");
                Ok(())
            }
            "check" => {
                let store = Store::load(&data)?;
                let entries = store.verify_audit()?;
                println!("Firm file {} OK. Audit chain intact: {} entries.", data.display(), entries);
                println!("Users: {}  Cases: {}  Documents: {}",
                    store.coll("users").len(), store.coll("matters").len(),
                    store.coll("documents").len());
                Ok(())
            }
            "mcp" => {
                let email = arg(&args, "--as").ok_or("--as EMAIL is required (the login the AI acts as)")?;
                hogg_legal::ai::run_mcp(&data, &email)
            }
            "version" | "--version" | "-V" => {
                println!("Hogg Legal {}", env!("CARGO_PKG_VERSION"));
                println!("Copyright (c) 2027 Matthew Hogg. All rights reserved.");
                Ok(())
            }
            other => Err(format!(
                "unknown command '{}'. Use serve, init-admin, demo, check, mcp or version.", other)),
        }
    })();
    if let Err(e) = result {
        eprintln!("Hogg Legal: {}", e);
        std::process::exit(1);
    }
}
