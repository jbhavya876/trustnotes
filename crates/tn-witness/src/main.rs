#![forbid(unsafe_code)]
#![warn(clippy::all)]
//! `tn-witness`: Independent witness daemon for the TrustNotes transparency log.
//!
//! Stores latest cosigned checkpoint state per log origin and cosigns new checkpoints
//! only when presented with valid server signatures and RFC 9162 consistency proofs.
//! Rejects rollback and equivocation attempts fail-closed.

use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tn_crypto::VerifyingKeys;
use tn_merkle::ConsistencyProof;
use tn_tlog::Checkpoint;
use tn_types::{cbor, TnError};
use tn_witness::{CosignRequest, Witness};

#[derive(Parser)]
#[command(
    name = "tn-witness",
    about = "TrustNotes independent C2SP-style transparency witness daemon"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP witness cosigning daemon.
    Serve {
        /// Listen socket address.
        #[arg(long, default_value = "127.0.0.1:8082", env = "TN_WITNESS_BIND")]
        bind: String,
        /// Optional 32-byte hex seed file (generated via CSPRNG if absent).
        #[arg(long, env = "TN_WITNESS_SEED_FILE")]
        seed_file: Option<PathBuf>,
    },
    /// Verify and cosign a checkpoint file offline (or append to output).
    Cosign {
        /// Path to canonical CBOR Checkpoint file.
        #[arg(long)]
        checkpoint: PathBuf,
        /// Path to canonical CBOR Server VerifyingKeys file.
        #[arg(long)]
        server_vk: PathBuf,
        /// Optional path to canonical CBOR ConsistencyProof file.
        #[arg(long)]
        proof: Option<PathBuf>,
        /// Path to 32-byte hex seed file.
        #[arg(long)]
        seed_file: PathBuf,
        /// Output path for canonical CBOR Cosignature file.
        #[arg(long)]
        out: PathBuf,
    },
    /// Generate a 32-byte witness seed file and print witness key ID.
    Keygen {
        /// Output seed file path.
        #[arg(long)]
        out: PathBuf,
    },
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn load_or_generate_seed(seed_file: Option<&Path>) -> Result<[u8; 32], String> {
    if let Some(path) = seed_file {
        if path.exists() {
            let raw =
                fs::read_to_string(path).map_err(|e| format!("Failed to read seed file: {e}"))?;
            let bytes =
                hex::decode(raw.trim()).map_err(|e| format!("Invalid hex in seed file: {e}"))?;
            if bytes.len() != 32 {
                return Err(format!("Seed file must be 32 bytes, got {}", bytes.len()));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            return Ok(arr);
        }
    }

    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| format!("Entropy failure: {e}"))?;

    if let Some(path) = seed_file {
        fs::write(path, hex::encode(seed)).map_err(|e| format!("Failed to write seed: {e}"))?;
    }

    Ok(seed)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<HttpRequest> {
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find_header_end(&buf) {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts
        .next()?
        .split_once('?')
        .map_or_else(String::new, |(p, _)| p.to_string());
    let path = if path.is_empty() {
        request_line.split_whitespace().nth(1)?.to_string()
    } else {
        path
    };

    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
        }
    }

    let content_len: usize = headers
        .get("content-length")
        .and_then(|v| v.parse::<usize>().ok())
        .unwrap_or(0);
    if content_len > 8 * 1024 * 1024 {
        return None;
    }

    let body_offset = header_end + 4;
    while buf.len() < body_offset + content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
    }
    let body_end = (body_offset + content_len).min(buf.len());
    Some(HttpRequest {
        method,
        path,
        body: buf[body_offset..body_end].to_vec(),
    })
}

fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        409 => "Conflict",
        _ => "Internal Server Error",
    };
    let header = format!(
        "HTTP/1.1 {status} {status_text}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

fn write_error_json(stream: &mut TcpStream, status: u16, msg: &str) {
    let payload = serde_json::json!({ "error": msg });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    write_http_response(stream, status, "application/json", &bytes);
}

fn status_for_witness_error(err: &TnError) -> u16 {
    match err {
        TnError::BadSignature => 401,
        TnError::Rollback
        | TnError::Equivocation { .. }
        | TnError::RootMismatch
        | TnError::OrderViolation => 409,
        TnError::Decode(_) => 400,
        _ => 500,
    }
}

fn handle_request(stream: &mut TcpStream, witness: &Arc<Mutex<Witness>>) {
    let Some(req) = read_http_request(stream) else {
        return;
    };

    let mut guard = match witness.lock() {
        Ok(g) => g,
        Err(_) => {
            write_error_json(stream, 500, "Witness lock poisoned");
            return;
        }
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            let info = guard.info();
            let payload = serde_json::json!({
                "status": "ok",
                "witness_key_id": hex::encode(info.witness_key_id),
                "ed25519_pub": hex::encode(info.ed25519_pub),
            });
            let bytes = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(stream, 200, "application/json", &bytes);
        }
        ("GET", "/v1/witness/info") => match cbor::encode_canonical(&guard.info()) {
            Ok(bytes) => write_http_response(stream, 200, "application/cbor", &bytes),
            Err(e) => write_error_json(stream, 500, &e.to_string()),
        },
        ("POST", "/v1/witness/cosign") => {
            let cosign_req: CosignRequest = match cbor::decode_canonical(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    write_error_json(stream, 400, &format!("Invalid CBOR CosignRequest: {e}"));
                    return;
                }
            };
            let now_ms = current_time_ms();
            match guard.cosign_checkpoint(
                &cosign_req.server_vk,
                &cosign_req.checkpoint,
                cosign_req.consistency_proof.as_ref(),
                now_ms,
            ) {
                Ok(cosig) => match cbor::encode_canonical(&cosig) {
                    Ok(bytes) => write_http_response(stream, 200, "application/cbor", &bytes),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_witness_error(&e), &e.to_string()),
            }
        }
        _ => write_error_json(stream, 404, "Endpoint not found"),
    }
}

fn run_serve(bind: &str, seed_file: Option<&Path>) -> Result<(), String> {
    let seed = load_or_generate_seed(seed_file)?;
    let witness = Witness::new(&seed);
    let info = witness.info();
    let shared = Arc::new(Mutex::new(witness));

    let listener = TcpListener::bind(bind).map_err(|e| format!("Failed to bind {bind}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to get local addr: {e}"))?;

    println!("TrustNotes Witness Daemon listening on http://{addr}");
    println!("  Witness Key ID: {}", hex::encode(info.witness_key_id));
    println!("  Ed25519 Pub:    {}", hex::encode(info.ed25519_pub));

    for conn in listener.incoming() {
        match conn {
            Ok(mut stream) => {
                let w = Arc::clone(&shared);
                thread::spawn(move || {
                    handle_request(&mut stream, &w);
                });
            }
            Err(e) => {
                eprintln!("[tn-witness] accept error: {e}");
                break;
            }
        }
    }

    Ok(())
}

fn run_cosign(
    checkpoint_path: &Path,
    server_vk_path: &Path,
    proof_path: Option<&Path>,
    seed_file: &Path,
    out_path: &Path,
) -> Result<(), String> {
    let seed = load_or_generate_seed(Some(seed_file))?;
    let mut witness = Witness::new(&seed);

    let cp_bytes = fs::read(checkpoint_path).map_err(|e| format!("Read checkpoint failed: {e}"))?;
    let cp = Checkpoint::from_cbor(&cp_bytes).map_err(|e| format!("Decode checkpoint: {e}"))?;

    let vk_bytes = fs::read(server_vk_path).map_err(|e| format!("Read server_vk failed: {e}"))?;
    let server_vk: VerifyingKeys =
        cbor::decode_canonical(&vk_bytes).map_err(|e| format!("Decode server_vk: {e}"))?;

    let proof: Option<ConsistencyProof> = match proof_path {
        Some(p) => {
            let b = fs::read(p).map_err(|e| format!("Read consistency proof failed: {e}"))?;
            Some(cbor::decode_canonical(&b).map_err(|e| format!("Decode proof: {e}"))?)
        }
        None => None,
    };

    let cosig = witness
        .cosign_checkpoint(&server_vk, &cp, proof.as_ref(), current_time_ms())
        .map_err(|e| format!("Witness refused cosignature: {e}"))?;

    let out_bytes = cbor::encode_canonical(&cosig).map_err(|e| format!("Encode cosig: {e}"))?;
    fs::write(out_path, &out_bytes).map_err(|e| format!("Write cosig failed: {e}"))?;

    println!(
        "Cosigned checkpoint (origin={}, size={}) -> {}",
        cp.origin,
        cp.size,
        out_path.display()
    );
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let res = match cli.command {
        Some(Commands::Serve { bind, seed_file }) => run_serve(&bind, seed_file.as_deref()),
        Some(Commands::Cosign {
            checkpoint,
            server_vk,
            proof,
            seed_file,
            out,
        }) => run_cosign(&checkpoint, &server_vk, proof.as_deref(), &seed_file, &out),
        Some(Commands::Keygen { out }) => load_or_generate_seed(Some(&out)).map(|seed| {
            let w = Witness::new(&seed);
            let info = w.info();
            println!("Generated witness seed: {}", out.display());
            println!("  Witness Key ID: {}", hex::encode(info.witness_key_id));
            println!("  Ed25519 Pub:    {}", hex::encode(info.ed25519_pub));
        }),
        None => run_serve("127.0.0.1:8082", None),
    };

    if let Err(e) = res {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tn_crypto::SigningKeys;
    use tn_merkle::MerkleTree;
    use tn_tlog::Cosignature;

    #[test]
    fn witness_http_cosign_and_equivocation_rejection() {
        let server_keys = SigningKeys::generate().unwrap();
        let server_vk = server_keys.verifying_keys();
        let witness = Witness::new(&[0x55u8; 32]);
        let expected_id = witness.key_id();
        let shared = Arc::new(Mutex::new(witness));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let w_bg = Arc::clone(&shared);
        thread::spawn(move || {
            for mut s in listener.incoming().take(2).flatten() {
                handle_request(&mut s, &w_bg);
            }
        });

        let mut tree = MerkleTree::new();
        tree.append(b"epoch-0");
        let now_ms = current_time_ms();

        let mut cp1 = Checkpoint {
            origin: "witness.http.test".into(),
            size: 1,
            root_hash: *tree.root().as_bytes(),
            timestamp_ms: now_ms,
            server_sig: tn_crypto::HybridSignature {
                ed25519: [0u8; 64],
                ml_dsa: vec![],
            },
            cosignatures: vec![],
        };
        cp1.server_sig = server_keys.sign(&cp1.signed_body());

        // 1. Valid cosign request
        let req_bytes = cbor::encode_canonical(&CosignRequest {
            server_vk: server_vk.clone(),
            checkpoint: cp1,
            consistency_proof: None,
        })
        .unwrap();

        let mut client = TcpStream::connect(addr).unwrap();
        let http_req = format!(
            "POST /v1/witness/cosign HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            req_bytes.len()
        );
        client.write_all(http_req.as_bytes()).unwrap();
        client.write_all(&req_bytes).unwrap();
        let mut resp = Vec::new();
        client.read_to_end(&mut resp).unwrap();
        let header_str = String::from_utf8_lossy(&resp[..find_header_end(&resp).unwrap()]);
        assert!(header_str.starts_with("HTTP/1.1 200"));
        let cosig: Cosignature =
            cbor::decode_canonical(&resp[find_header_end(&resp).unwrap() + 4..]).unwrap();
        assert_eq!(cosig.witness_key_id, expected_id);

        // 2. Equivocating same-size checkpoint with conflicting root -> HTTP 409 Conflict
        let mut cp_equiv = Checkpoint {
            origin: "witness.http.test".into(),
            size: 1,
            root_hash: [0xEE; 32],
            timestamp_ms: now_ms,
            server_sig: tn_crypto::HybridSignature {
                ed25519: [0u8; 64],
                ml_dsa: vec![],
            },
            cosignatures: vec![],
        };
        cp_equiv.server_sig = server_keys.sign(&cp_equiv.signed_body());
        let eq_bytes = cbor::encode_canonical(&CosignRequest {
            server_vk,
            checkpoint: cp_equiv,
            consistency_proof: None,
        })
        .unwrap();

        let mut client2 = TcpStream::connect(addr).unwrap();
        let http_req2 = format!(
            "POST /v1/witness/cosign HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n",
            eq_bytes.len()
        );
        client2.write_all(http_req2.as_bytes()).unwrap();
        client2.write_all(&eq_bytes).unwrap();
        let mut resp2 = Vec::new();
        client2.read_to_end(&mut resp2).unwrap();
        let header_str2 = String::from_utf8_lossy(&resp2[..find_header_end(&resp2).unwrap()]);
        assert!(header_str2.starts_with("HTTP/1.1 409"));
    }
}
