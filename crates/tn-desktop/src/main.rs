#![forbid(unsafe_code)]

//! Entrypoint for `tn-desktop`.

use clap::Parser;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tn_core::ai::LocalhostAiProvider;
use tn_core::Vault;
use tn_desktop::DesktopServer;

#[derive(Parser)]
#[command(
    name = "tn-desktop",
    about = "TrustNotes embedded loopback desktop notebook server"
)]
struct Cli {
    /// Loopback TCP port to listen on (0 for ephemeral).
    #[arg(long, default_value_t = 8080)]
    port: u16,
    /// Optional path to encrypted SQLite vault database (opens existing or creates with --init).
    #[arg(long)]
    db: Option<PathBuf>,
    /// Initialize a new encrypted vault at --db if it does not already exist.
    #[arg(long)]
    init: bool,
    /// Passphrase for unlocking or initializing the vault.
    #[arg(long, env = "TN_PASSPHRASE")]
    passphrase: Option<String>,
    /// Localhost-only AI inference endpoint URL.
    #[arg(long, default_value = "http://127.0.0.1:11434/api/generate")]
    ai_url: String,
}

fn main() {
    let cli = Cli::parse();

    let mounted_vault = match (&cli.db, cli.init) {
        (Some(path), true) if !path.exists() => {
            match Vault::create_new(path, cli.passphrase.as_deref()) {
                Ok((vault, phrase)) => {
                    println!("Initialized new vault at {}", path.display());
                    println!("24-word recovery phrase (store safely):\n  {phrase}\n");
                    Some(Arc::new(Mutex::new(vault)))
                }
                Err(e) => {
                    eprintln!("Failed to initialize vault at {}: {e}", path.display());
                    std::process::exit(1);
                }
            }
        }
        (Some(path), _) => match Vault::open(path, cli.passphrase.as_deref()) {
            Ok(vault) => Some(Arc::new(Mutex::new(vault))),
            Err(e) => {
                eprintln!("Failed to open vault at {}: {e}", path.display());
                std::process::exit(1);
            }
        },
        (None, _) => None,
    };

    let ai_provider = match LocalhostAiProvider::new(&cli.ai_url) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("Failed to initialize localhost AI provider: {e}");
            std::process::exit(1);
        }
    };

    let server = match DesktopServer::start(cli.port, mounted_vault.clone(), ai_provider) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to start desktop server: {e}");
            std::process::exit(1);
        }
    };

    println!("============================================================");
    println!("TrustNotes Desktop Client is live at:");
    println!("  -> http://127.0.0.1:{}", server.port());
    println!(
        "  -> Vault Mode: {}",
        if mounted_vault.is_some() {
            "ENCRYPTED SQLITE MOUNTED"
        } else {
            "STANDBY (pass --db <path> to persist encrypted notes)"
        }
    );
    println!("  -> Strict CSP: ENABLED (zero remote assets)");
    println!("  -> AI Boundary: LOCALHOST ONLY (affirmative consent required)");
    println!("Press Ctrl+C to exit.");
    println!("============================================================");

    let running = Arc::new(AtomicBool::new(true));
    while running.load(Ordering::SeqCst) {
        std::thread::sleep(std::time::Duration::from_millis(250));
    }

    server.stop();
}
