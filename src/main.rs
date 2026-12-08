#![forbid(unsafe_code)]
// SPDX-License-Identifier: GPL-3.0-or-later
//! sigmaos-user-expiry — account/password aging inspector.
//!
//! Usage:
//!   sigmaos-user-expiry check <user>
//!   sigmaos-user-expiry shadow <file>     # parse a shadow-format file
//!   sigmaos-user-expiry list              # all login-capable users
//!
//! `check` shells out to `chage -l`; `shadow` parses raw shadow aging
//! fields (needs read access to the file). Env SIGMAOS_CHAGE overrides
//! the chage binary.

use std::io::Read;
use std::process::Command;
use user_expiration as lib;

fn usage() -> ! {
    eprintln!("usage: sigmaos-user-expiry <check|shadow|list> [args]");
    std::process::exit(2);
}

fn chage(user: &str) -> Result<String, String> {
    let prog = std::env::var("SIGMAOS_CHAGE").unwrap_or_else(|_| "chage".into());
    let out = Command::new(&prog)
        .args(["-l", user])
        .output()
        .map_err(|e| format!("{prog}: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "chage failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn print_aging(user: &str, a: &lib::Aging) {
    println!("user:              {user}");
    println!(
        "last change:       {}",
        a.last_change.as_deref().unwrap_or("never")
    );
    println!(
        "password expires:  {}",
        a.password_expires.as_deref().unwrap_or("never")
    );
    println!(
        "account expires:   {}",
        a.account_expires.as_deref().unwrap_or("never")
    );
    println!(
        "days until expiry: {}",
        a.days_until_expiry
            .map(|d| d.to_string())
            .unwrap_or_else(|| "never".into())
    );
    println!(
        "min/max/warn:      {}/{}/{}",
        a.min_days, a.max_days, a.warn_days
    );
    println!("status:            {}", a.status.label());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() < 2 {
        usage();
    }
    match args[1].as_str() {
        "check" => {
            let Some(user) = args.get(2) else {
                usage();
            };
            match chage(user).and_then(|s| lib::parse_chage_l(&s).map_err(|e| e.to_string())) {
                Ok(a) => {
                    print_aging(user, &a);
                    if a.status == lib::Status::Expired {
                        std::process::exit(1);
                    }
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    std::process::exit(1);
                }
            }
        }
        "shadow" => {
            let Some(path) = args.get(2) else {
                usage();
            };
            let mut buf = String::new();
            match std::fs::File::open(path).and_then(|mut f| f.read_to_string(&mut buf)) {
                Ok(_) => {}
                Err(e) => {
                    eprintln!("read {path}: {e}");
                    std::process::exit(1);
                }
            }
            // Today in days-since-epoch via the same civil algorithm the
            // lib uses: expose through parse of chage? Simpler: compute
            // here via SystemTime.
            let today = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64 / 86400)
                .unwrap_or(0);
            let mut expired = 0;
            let mut soon = 0;
            for line in buf.lines() {
                let line = line.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                let name = line.split(':').next().unwrap_or("?");
                match lib::parse_shadow_line(line) {
                    Ok(a) => {
                        let status = lib::status_from_shadow(&a, today);
                        let until = lib::days_until_from_shadow(&a, today);
                        println!(
                            "{:<24} {:<12} min={} max={} warn={} until={}",
                            name,
                            status.label(),
                            a.min_days,
                            a.max_days,
                            a.warn_days,
                            until
                                .map(|d| d.to_string())
                                .unwrap_or_else(|| "never".into())
                        );
                        match status {
                            lib::Status::Expired => expired += 1,
                            lib::Status::ExpiringSoon => soon += 1,
                            lib::Status::Ok => {}
                        }
                    }
                    Err(e) => eprintln!("{name}: {e}"),
                }
            }
            eprintln!("{expired} expired, {soon} expiring soon");
            if expired > 0 {
                std::process::exit(1);
            }
        }
        "list" => {
            // Enumerate login-capable users from /etc/passwd, run chage -l
            // on each (skips failures gracefully).
            let passwd = match std::fs::read_to_string("/etc/passwd") {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("read /etc/passwd: {e}");
                    std::process::exit(1);
                }
            };
            let mut flagged = 0;
            for line in passwd.lines() {
                let fields: Vec<&str> = line.split(':').collect();
                if fields.len() < 7 || fields[6].is_empty() || fields[6] == "/usr/sbin/nologin" {
                    continue;
                }
                let user = fields[0];
                if let Ok(out) = chage(user) {
                    if let Ok(a) = lib::parse_chage_l(&out) {
                        if a.status != lib::Status::Ok {
                            print_aging(user, &a);
                            println!();
                            flagged += 1;
                        }
                    }
                }
            }
            if flagged == 0 {
                println!("all accounts ok");
            }
        }
        _ => usage(),
    }
}
