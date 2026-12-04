#![forbid(unsafe_code)]
#![warn(clippy::all)]
//! `tn-adversary`: Malicious server simulator CLI (SPEC §7).
//!
//! Executes live adversarial fault-injection demonstrations against `Server`,
//! `AdversarialTransport`, `SyncClient`, and `MonitorAuditor` to verify
//! fail-closed detection of Byzantine server behavior.

use clap::Parser;
use tempfile::tempdir;
use tn_adversary::AdversarialTransport;
use tn_core::{sync::SyncClient, vault::Vault};
use tn_monitor::MonitorAuditor;
use tn_proto::AccountRegisterReq;
use tn_server::Server;
use tn_tlog::{Checkpoint, Cosignature, WitnessPolicy};
use tn_types::TnError;

#[derive(Parser)]
#[command(
    name = "tn-adversary",
    about = "TrustNotes active Byzantine server simulator"
)]
struct Cli {
    /// Run all adversarial fault-injection simulations.
    #[arg(long, default_value_t = true)]
    demo: bool,
}

fn run_simulations() -> Result<(), String> {
    let dir = tempdir().map_err(|e| format!("tempdir failed: {e}"))?;
    let db_path = dir.path().join("adv_vault.db");
    let mut vault = Vault::create_new(&db_path, Some("adv-demo"))
        .map_err(|e| format!("Vault init failed: {e}"))?
        .0;
    let _ = vault
        .new_note("Canary Note", "secret body", vec![], None)
        .map_err(|e| format!("Create note failed: {e}"))?;

    let mut server = Server::in_memory("adv.simulator.local".into())
        .map_err(|e| format!("Server init failed: {e}"))?;
    let server_vk = server.verifying_keys();
    let now_ms = 1_700_000_000_000u64;

    let dev_vk = vault.signing_keys_ref().verifying_keys();
    let reg_req = AccountRegisterReq {
        account_id: vault.account_id(),
        aik_ed_pub: dev_vk.ed25519_bytes,
        aik_pq_pub: dev_vk.mldsa65_bytes.clone(),
        initial_op: None,
        invite_token: None,
    };
    server
        .register_account(&reg_req, now_ms)
        .map_err(|e| format!("Register account failed: {e}"))?;

    let policy = WitnessPolicy {
        threshold: 1,
        pinned_witnesses: vec![[0x11; 32]],
        max_age_seconds: 300,
    };

    // Simulation 1: S13 Missing checkpoint must fail closed with TnError::Unavailable
    {
        let mut client = SyncClient::new(
            "adv.simulator.local".into(),
            server_vk.clone(),
            policy.clone(),
        );
        let mut transport = AdversarialTransport::new(&mut server, dev_vk, now_ms);
        transport.drop_checkpoint = true;
        let res = client.pull_and_verify(&mut vault, &transport, now_ms);
        match res {
            Err(TnError::Unavailable) => {
                println!(
                    "[PASS] Scenario S13: Dropped checkpoint rejected fail-closed (Unavailable)"
                );
            }
            other => return Err(format!("S13 unexpected outcome: {other:?}")),
        }
    }

    // Simulation 2: S12 Equivocating epoch checkpoints rejected by MonitorAuditor
    {
        let mut auditor =
            MonitorAuditor::new("adv.simulator.local".into(), server_vk.clone(), policy);
        let mut cp1 = Checkpoint {
            origin: "adv.simulator.local".into(),
            size: 1,
            root_hash: [0xAA; 32],
            timestamp_ms: now_ms,
            server_sig: tn_crypto::HybridSignature {
                ed25519: [0u8; 64],
                ml_dsa: vec![],
            },
            cosignatures: vec![Cosignature {
                witness_key_id: [0x11; 32],
                timestamp_ms: now_ms,
                sig_ed: [0u8; 64],
            }],
        };
        cp1.server_sig = server.signing_keys().sign(&cp1.signed_body());
        auditor
            .audit_checkpoint(&cp1, None, now_ms)
            .map_err(|e| format!("Baseline audit failed: {e}"))?;

        let mut cp_fork = cp1;
        cp_fork.root_hash = [0xBB; 32];
        cp_fork.server_sig = server.signing_keys().sign(&cp_fork.signed_body());
        match auditor.audit_checkpoint(&cp_fork, None, now_ms) {
            Err(TnError::Equivocation { epoch: 1 }) => {
                println!("[PASS] Scenario S12: Server equivocation caught (Equivocation epoch 1)");
            }
            other => return Err(format!("S12 unexpected outcome: {other:?}")),
        }
    }

    println!("All adversarial simulations verified fail-closed.");
    Ok(())
}

fn main() {
    let _cli = Cli::parse();
    if let Err(e) = run_simulations() {
        eprintln!("Adversarial simulation error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adversary_cli_simulations_pass() {
        run_simulations().unwrap();
    }
}
