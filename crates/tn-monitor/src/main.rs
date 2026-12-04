#![forbid(unsafe_code)]
#![warn(clippy::all)]
//! `tn-monitor`: Third-party transparency log auditor and monitor CLI (Claim C10).
//!
//! Commands:
//! - `audit <bundle>`: Inspects and verifies `.tnevidence` misbehavior bundles offline.
//! - `verify-checkpoint`: Verifies server signature, witness quorum, and consistency.
//! - `verify-ots`: Verifies Bitcoin OpenTimestamps block-header anchoring offline.
//! - `follow`: Follows a live `tn-server` `/v1/log/checkpoint` stream over HTTP.

use clap::{Parser, Subcommand};
use serde::Deserialize;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tn_crypto::VerifyingKeys;
use tn_merkle::ConsistencyProof;
use tn_monitor::MonitorAuditor;
use tn_proto::{BundleEvidence, EvidenceBundle};
use tn_tlog::{Checkpoint, OtsProof, WitnessPolicy};
use tn_types::cbor;

#[derive(Parser)]
#[command(
    name = "tn-monitor",
    about = "TrustNotes independent third-party transparency log monitor and offline auditor"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Inspect and verify an exported `.tnevidence` bundle offline (Claim C5, C10).
    Audit {
        /// Path to `.tnevidence` bundle (canonical CBOR or JSON).
        bundle: PathBuf,
        /// Optional path to server verifying keys (canonical CBOR `VerifyingKeys`).
        #[arg(long)]
        server_vk: Option<PathBuf>,
        /// Optional path to witness policy JSON (`{threshold, pinned_witnesses_hex, max_age_seconds}`).
        #[arg(long)]
        witness_policy: Option<PathBuf>,
    },
    /// Verify a signed checkpoint against a server key, witness policy, and optional consistency proof.
    VerifyCheckpoint {
        /// Path to canonical CBOR Checkpoint file.
        #[arg(long)]
        checkpoint: PathBuf,
        /// Path to canonical CBOR Server VerifyingKeys file.
        #[arg(long)]
        server_vk: PathBuf,
        /// Path to witness policy JSON file.
        #[arg(long)]
        witness_policy: PathBuf,
        /// Optional previous verified checkpoint CBOR file.
        #[arg(long)]
        prev_checkpoint: Option<PathBuf>,
        /// Optional RFC 9162 consistency proof CBOR file.
        #[arg(long)]
        consistency_proof: Option<PathBuf>,
    },
    /// Verify a Bitcoin OpenTimestamps anchoring proof offline (Claim C6).
    VerifyOts {
        /// Path to canonical CBOR Checkpoint file.
        #[arg(long)]
        checkpoint: PathBuf,
        /// Path to canonical CBOR OtsProof file.
        #[arg(long)]
        proof: PathBuf,
        /// Expected 32-byte Bitcoin block hash (64 hex characters).
        #[arg(long)]
        block_hash: String,
    },
    /// Poll a live `tn-server` over HTTP and audit checkpoints + consistency proofs.
    Follow {
        /// Server `host:port` (e.g. `127.0.0.1:8081`).
        #[arg(long, default_value = "127.0.0.1:8081")]
        addr: String,
        /// Expected transparency log origin string.
        #[arg(long, default_value = "trustnotes.local")]
        origin: String,
        /// Path to canonical CBOR Server VerifyingKeys file.
        #[arg(long)]
        server_vk: PathBuf,
        /// Path to witness policy JSON file.
        #[arg(long)]
        witness_policy: PathBuf,
        /// Poll interval in seconds.
        #[arg(long, default_value_t = 15)]
        interval_secs: u64,
        /// Run a single audit poll and exit.
        #[arg(long)]
        once: bool,
    },
}

#[derive(Deserialize)]
struct WitnessPolicyJson {
    threshold: usize,
    pinned_witnesses_hex: Vec<String>,
    max_age_seconds: u64,
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn load_verifying_keys(path: &Path) -> Result<VerifyingKeys, String> {
    let bytes = fs::read(path).map_err(|e| format!("Read server_vk failed: {e}"))?;
    cbor::decode_canonical(&bytes).map_err(|e| format!("Decode VerifyingKeys failed: {e}"))
}

fn load_witness_policy(path: &Path) -> Result<WitnessPolicy, String> {
    let raw = fs::read_to_string(path).map_err(|e| format!("Read witness policy failed: {e}"))?;
    let parsed: WitnessPolicyJson =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid witness policy JSON: {e}"))?;
    let mut pinned = Vec::with_capacity(parsed.pinned_witnesses_hex.len());
    for h in parsed.pinned_witnesses_hex {
        let bytes = hex::decode(h.trim()).map_err(|e| format!("Invalid witness hex: {e}"))?;
        if bytes.len() != 32 {
            return Err("Each witness key ID must be 32 bytes".into());
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&bytes);
        pinned.push(arr);
    }
    Ok(WitnessPolicy {
        threshold: parsed.threshold,
        pinned_witnesses: pinned,
        max_age_seconds: parsed.max_age_seconds,
    })
}

fn load_evidence_bundle(path: &Path) -> Result<EvidenceBundle, String> {
    let bytes = fs::read(path).map_err(|e| format!("Read bundle failed: {e}"))?;
    if let Ok(bundle) = EvidenceBundle::from_cbor(&bytes) {
        return Ok(bundle);
    }
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("Failed to decode EvidenceBundle as canonical CBOR or JSON: {e}"))
}

fn check_structural_invariants(bundle: &EvidenceBundle) -> Result<(&'static str, String), String> {
    match &bundle.evidence {
        BundleEvidence::MergeDeadline(ev) => {
            if !ev
                .checkpoints
                .iter()
                .any(|cp| cp.size >= ev.receipt.mmd_epoch)
            {
                return Err(
                    "Structural check failed: no checkpoint reached receipt mmd_epoch".into(),
                );
            }
            Ok((
                "MergeDeadlineMissed (Scenario S10)",
                format!(
                    "mmd_epoch={}, checkpoints_attached={}",
                    ev.receipt.mmd_epoch,
                    ev.checkpoints.len()
                ),
            ))
        }
        BundleEvidence::Equivocation(ev) => {
            if ev.checkpoint_a.size != ev.checkpoint_b.size {
                return Err("Structural check failed: checkpoint sizes differ".into());
            }
            if ev.checkpoint_a.root_hash == ev.checkpoint_b.root_hash {
                return Err("Structural check failed: checkpoint roots are identical".into());
            }
            Ok((
                "Equivocation (Scenario S12)",
                format!(
                    "epoch={}, root_a={}, root_b={}",
                    ev.epoch,
                    hex::encode(ev.root_a),
                    hex::encode(ev.root_b)
                ),
            ))
        }
        BundleEvidence::SplitView(ev) => {
            if ev.device_a_checkpoint.size == ev.device_b_checkpoint.size
                && ev.device_a_checkpoint.root_hash == ev.device_b_checkpoint.root_hash
            {
                return Err("Structural check failed: checkpoints do not diverge".into());
            }
            Ok((
                "SplitView (Scenario S7)",
                format!(
                    "size_a={}, size_b={}",
                    ev.device_a_checkpoint.size, ev.device_b_checkpoint.size
                ),
            ))
        }
    }
}

fn run_audit(
    bundle_path: &Path,
    server_vk_path: Option<&Path>,
    policy_path: Option<&Path>,
) -> Result<(), String> {
    let bundle = load_evidence_bundle(bundle_path)?;
    let (kind_label, detail) = check_structural_invariants(&bundle)?;

    println!("========================================");
    println!("TRUSTNOTES EVIDENCE AUDIT");
    println!("========================================");
    println!("Bundle:     {}", bundle_path.display());
    println!("Kind:       {kind_label}");
    println!("Account ID: {}", hex::encode(bundle.account_id.as_bytes()));
    println!("Created At: {} ms", bundle.created_at);
    println!("Detail:     {detail}");

    if let Some(vk_path) = server_vk_path {
        let server_vk = load_verifying_keys(vk_path)?;
        let policy = match policy_path {
            Some(p) => load_witness_policy(p)?,
            None => WitnessPolicy {
                threshold: 0,
                pinned_witnesses: vec![],
                max_age_seconds: u64::MAX,
            },
        };
        let origin = match &bundle.evidence {
            BundleEvidence::MergeDeadline(ev) => ev
                .checkpoints
                .first()
                .map_or_else(|| "unknown".to_string(), |c| c.origin.clone()),
            BundleEvidence::Equivocation(ev) => ev.checkpoint_a.origin.clone(),
            BundleEvidence::SplitView(ev) => ev.device_a_checkpoint.origin.clone(),
        };
        let auditor = MonitorAuditor::new(origin, server_vk, policy);
        auditor
            .audit_evidence_bundle(&bundle)
            .map_err(|e| format!("Cryptographic verification failed: {e}"))?;
        println!("Signatures: VERIFIED (cryptographic proof confirmed)");
    } else {
        println!("Structure:  VALID");
        println!("Signatures: NOT CHECKED (pass --server-vk to verify server/witness signatures)");
    }
    println!("========================================");
    Ok(())
}

fn run_verify_checkpoint(
    checkpoint_path: &Path,
    server_vk_path: &Path,
    policy_path: &Path,
    prev_path: Option<&Path>,
    proof_path: Option<&Path>,
) -> Result<(), String> {
    let cp_bytes = fs::read(checkpoint_path).map_err(|e| format!("Read checkpoint failed: {e}"))?;
    let cp = Checkpoint::from_cbor(&cp_bytes).map_err(|e| format!("Decode checkpoint: {e}"))?;
    let server_vk = load_verifying_keys(server_vk_path)?;
    let policy = load_witness_policy(policy_path)?;
    let now_ms = current_time_ms();

    let mut auditor = MonitorAuditor::new(cp.origin.clone(), server_vk, policy);
    if let Some(prev) = prev_path {
        let pb = fs::read(prev).map_err(|e| format!("Read prev checkpoint failed: {e}"))?;
        let pcp = Checkpoint::from_cbor(&pb).map_err(|e| format!("Decode prev checkpoint: {e}"))?;
        auditor
            .audit_checkpoint(&pcp, None, now_ms)
            .map_err(|e| format!("Previous checkpoint invalid: {e}"))?;
    }

    let proof = match proof_path {
        Some(p) => {
            let bytes = fs::read(p).map_err(|e| format!("Read proof failed: {e}"))?;
            Some(
                cbor::decode_canonical::<ConsistencyProof>(&bytes)
                    .map_err(|e| format!("Decode consistency proof: {e}"))?,
            )
        }
        None => None,
    };

    auditor
        .audit_checkpoint(&cp, proof.as_ref(), now_ms)
        .map_err(|e| format!("Checkpoint audit failed: {e}"))?;

    println!(
        "Checkpoint VERIFIED: origin={}, size={}, root={}, cosigs={}",
        cp.origin,
        cp.size,
        hex::encode(cp.root_hash),
        cp.cosignatures.len()
    );
    Ok(())
}

fn run_verify_ots(
    checkpoint_path: &Path,
    proof_path: &Path,
    block_hash_hex: &str,
) -> Result<(), String> {
    let cp_bytes = fs::read(checkpoint_path).map_err(|e| format!("Read checkpoint failed: {e}"))?;
    let cp = Checkpoint::from_cbor(&cp_bytes).map_err(|e| format!("Decode checkpoint: {e}"))?;
    let proof_bytes = fs::read(proof_path).map_err(|e| format!("Read OTS proof failed: {e}"))?;
    let proof = OtsProof::from_bytes(&proof_bytes).map_err(|e| format!("Decode OTS proof: {e}"))?;

    let bh_bytes = hex::decode(block_hash_hex.trim()).map_err(|e| format!("Invalid hex: {e}"))?;
    if bh_bytes.len() != 32 {
        return Err("block_hash must be 32 bytes (64 hex chars)".into());
    }
    let mut expected_hash = [0u8; 32];
    expected_hash.copy_from_slice(&bh_bytes);

    let result = tn_tlog::verify_ots_proof(&cp.root_hash, &proof, &expected_hash)
        .map_err(|e| format!("OTS verification failed: {e}"))?;

    println!(
        "OTS Anchor VERIFIED: block_height={}, block_hash={}, timestamp={}",
        result.block_height,
        hex::encode(result.block_hash),
        result.block_timestamp
    );
    Ok(())
}

fn http_get_cbor(addr: &str, path: &str) -> Result<Vec<u8>, String> {
    let mut stream =
        TcpStream::connect(addr).map_err(|e| format!("Failed to connect {addr}: {e}"))?;
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("Write request failed: {e}"))?;
    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("Read response failed: {e}"))?;
    let header_end = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "Malformed HTTP response".to_string())?;
    let status_line = String::from_utf8_lossy(&resp[..header_end])
        .lines()
        .next()
        .unwrap_or("")
        .to_string();
    if !status_line.contains(" 200 ") {
        return Err(format!("HTTP error from {path}: {status_line}"));
    }
    Ok(resp[header_end + 4..].to_vec())
}

fn run_follow(
    addr: &str,
    origin: String,
    server_vk_path: &Path,
    policy_path: &Path,
    interval_secs: u64,
    once: bool,
) -> Result<(), String> {
    let server_vk = load_verifying_keys(server_vk_path)?;
    let policy = load_witness_policy(policy_path)?;
    let mut auditor = MonitorAuditor::new(origin, server_vk, policy);

    loop {
        let cp_bytes = http_get_cbor(addr, "/v1/log/checkpoint")?;
        let cp = Checkpoint::from_cbor(&cp_bytes).map_err(|e| format!("Decode checkpoint: {e}"))?;

        let proof = match auditor.state() {
            Some(prev) if cp.size > prev.size => {
                let path = format!("/v1/log/proof/consistency?from={}", prev.size);
                let pb = http_get_cbor(addr, &path)?;
                Some(
                    cbor::decode_canonical::<ConsistencyProof>(&pb)
                        .map_err(|e| format!("Decode consistency proof: {e}"))?,
                )
            }
            _ => None,
        };

        auditor
            .audit_checkpoint(&cp, proof.as_ref(), current_time_ms())
            .map_err(|e| format!("Monitor detected log anomaly: {e}"))?;

        println!(
            "[Monitor] Verified checkpoint: origin={}, size={}, root={}",
            cp.origin,
            cp.size,
            hex::encode(cp.root_hash)
        );

        if once {
            break;
        }
        thread::sleep(Duration::from_secs(interval_secs));
    }

    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Commands::Audit {
            bundle,
            server_vk,
            witness_policy,
        } => run_audit(&bundle, server_vk.as_deref(), witness_policy.as_deref()),
        Commands::VerifyCheckpoint {
            checkpoint,
            server_vk,
            witness_policy,
            prev_checkpoint,
            consistency_proof,
        } => run_verify_checkpoint(
            &checkpoint,
            &server_vk,
            &witness_policy,
            prev_checkpoint.as_deref(),
            consistency_proof.as_deref(),
        ),
        Commands::VerifyOts {
            checkpoint,
            proof,
            block_hash,
        } => run_verify_ots(&checkpoint, &proof, &block_hash),
        Commands::Follow {
            addr,
            origin,
            server_vk,
            witness_policy,
            interval_secs,
            once,
        } => run_follow(
            &addr,
            origin,
            &server_vk,
            &witness_policy,
            interval_secs,
            once,
        ),
    };

    if let Err(e) = res {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;
    use tn_crypto::SigningKeys;
    use tn_tlog::{create_mock_ots_proof, Cosignature};
    use tn_types::Id32;

    #[test]
    fn monitor_cli_audit_evidence_bundle_verified() {
        let dir = tempdir().unwrap();
        let sk = SigningKeys::generate().unwrap();
        let vk = sk.verifying_keys();

        let make_cp = |root: [u8; 32]| {
            let mut cp = Checkpoint {
                origin: "audit.test.local".into(),
                size: 4,
                root_hash: root,
                timestamp_ms: 1_700_000_000_000,
                server_sig: tn_crypto::HybridSignature {
                    ed25519: [0u8; 64],
                    ml_dsa: vec![],
                },
                cosignatures: vec![Cosignature {
                    witness_key_id: [0x11; 32],
                    timestamp_ms: 1_700_000_000_000,
                    sig_ed: [0u8; 64],
                }],
            };
            cp.server_sig = sk.sign(&cp.signed_body());
            cp
        };

        let bundle = EvidenceBundle::new_equivocation(
            Id32::from_bytes([0x22; 32]),
            4,
            make_cp([0xAA; 32]),
            make_cp([0xBB; 32]),
            1_700_000_001_000,
        );

        let bundle_path = dir.path().join("equivocation.tnevidence");
        let vk_path = dir.path().join("server.vk");
        fs::write(&bundle_path, bundle.to_cbor().unwrap()).unwrap();
        fs::write(&vk_path, cbor::encode_canonical(&vk).unwrap()).unwrap();

        run_audit(&bundle_path, Some(&vk_path), None).unwrap();
    }

    #[test]
    fn monitor_cli_verify_ots_works() {
        let dir = tempdir().unwrap();
        let sk = SigningKeys::generate().unwrap();
        let cp_root = [0x88u8; 32];
        let mut cp = Checkpoint {
            origin: "ots.test.local".into(),
            size: 1,
            root_hash: cp_root,
            timestamp_ms: 1_000,
            server_sig: tn_crypto::HybridSignature {
                ed25519: [0u8; 64],
                ml_dsa: vec![],
            },
            cosignatures: vec![],
        };
        cp.server_sig = sk.sign(&cp.signed_body());
        let (proof, block_hash) = create_mock_ots_proof(&cp_root, 860_000, 1_720_000_000);

        let cp_path = dir.path().join("cp.cbor");
        let proof_path = dir.path().join("proof.ots");
        fs::write(&cp_path, cp.to_cbor().unwrap()).unwrap();
        fs::write(&proof_path, proof.to_bytes().unwrap()).unwrap();

        run_verify_ots(&cp_path, &proof_path, &hex::encode(block_hash)).unwrap();
    }
}
