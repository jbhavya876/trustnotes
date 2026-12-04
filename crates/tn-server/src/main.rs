#![forbid(unsafe_code)]
#![warn(clippy::all)]
//! `tn-server`: Untrusted sync server and transparency epoch publisher.
//!
//! Exposes SPEC §6 `/v1/*` CBOR endpoints over HTTP, backed by [`ServerDb`],
//! [`Sequencer`], and [`EpochPublisher`].

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use clap::{Parser, Subcommand};
use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tn_crypto::{HybridSignature, SigningKeys};
use tn_proto::{AccountRegisterReq, AuthHeaders, OpSubmitReq};
use tn_server::{Server, ServerDb};
use tn_types::{cbor, Id32, TnError};

#[derive(Parser)]
#[command(
    name = "tn-server",
    about = "TrustNotes untrusted sync server and transparency epoch publisher"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the HTTP /v1 sync & transparency log server.
    Serve {
        /// Listen socket address.
        #[arg(long, default_value = "127.0.0.1:8081", env = "TN_SERVER_BIND")]
        bind: String,
        /// Optional path to SQLite database (uses in-memory DB if omitted).
        #[arg(long, env = "TN_SERVER_DB")]
        db: Option<PathBuf>,
        /// Server origin string included in checkpoints and request envelopes.
        #[arg(long, default_value = "trustnotes.local", env = "TN_SERVER_ORIGIN")]
        origin: String,
        /// Optional 64-byte hex seed file (`ed_seed (32B) || pq_seed (32B)`).
        #[arg(long, env = "TN_SERVER_KEY_FILE")]
        key_file: Option<PathBuf>,
        /// Automatic epoch publication interval in seconds (0 disables automatic timer).
        #[arg(long, default_value_t = 0)]
        epoch_interval_secs: u64,
    },
    /// Generate a 64-byte hybrid server signing seed file and print public verifying keys.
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

fn load_or_generate_seeds(key_file: Option<&Path>) -> Result<([u8; 32], [u8; 32]), String> {
    if let Some(path) = key_file {
        if path.exists() {
            let raw = fs::read_to_string(path).map_err(|e| format!("Read key file failed: {e}"))?;
            let bytes =
                hex::decode(raw.trim()).map_err(|e| format!("Invalid hex in key file: {e}"))?;
            if bytes.len() != 64 {
                return Err(format!(
                    "Key seed file must contain 64 bytes (128 hex chars), got {}",
                    bytes.len()
                ));
            }
            let mut ed = [0u8; 32];
            let mut pq = [0u8; 32];
            ed.copy_from_slice(&bytes[0..32]);
            pq.copy_from_slice(&bytes[32..64]);
            return Ok((ed, pq));
        }
    }

    let mut ed = [0u8; 32];
    let mut pq = [0u8; 32];
    getrandom::getrandom(&mut ed).map_err(|e| format!("Entropy failure: {e}"))?;
    getrandom::getrandom(&mut pq).map_err(|e| format!("Entropy failure: {e}"))?;

    if let Some(path) = key_file {
        let mut combined = [0u8; 64];
        combined[0..32].copy_from_slice(&ed);
        combined[32..64].copy_from_slice(&pq);
        fs::write(path, hex::encode(combined))
            .map_err(|e| format!("Write key file failed: {e}"))?;
    }

    Ok((ed, pq))
}

fn build_server(
    db_path: Option<&Path>,
    origin: String,
    key_file: Option<&Path>,
) -> Result<Server, String> {
    let (ed_seed, pq_seed) = load_or_generate_seeds(key_file)?;
    let db = match db_path {
        Some(path) => ServerDb::open(path).map_err(|e| format!("Failed to open DB: {e}"))?,
        None => ServerDb::in_memory().map_err(|e| format!("Failed to open memory DB: {e}"))?,
    };
    Ok(Server::from_db_and_seeds(db, origin, &ed_seed, &pq_seed))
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
    let full_target = parts.next()?;
    let (path, query_str) = match full_target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (full_target.to_string(), String::new()),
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
    if content_len > 16 * 1024 * 1024 {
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
    let body = buf[body_offset..body_end].to_vec();

    Some(HttpRequest {
        method,
        path,
        query: parse_query(&query_str),
        headers,
        body,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn parse_query(query: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    if query.is_empty() {
        return map;
    }
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            map.insert(k.to_string(), v.to_string());
        }
    }
    map
}

struct HttpRequest {
    method: String,
    path: String,
    query: HashMap<String, String>,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

fn write_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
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

fn parse_id32_hex(s: &str) -> Result<Id32, String> {
    let raw = hex::decode(s.trim()).map_err(|e| format!("Invalid hex ID32: {e}"))?;
    if raw.len() != 32 {
        return Err("ID32 must be 32 bytes".into());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&raw);
    Ok(Id32::from_bytes(arr))
}

fn parse_auth_headers(headers: &HashMap<String, String>) -> Result<AuthHeaders, String> {
    let dev_hex = headers
        .get("x-tn-device")
        .ok_or_else(|| "Missing X-TN-Device header".to_string())?;
    let nonce_hex = headers
        .get("x-tn-nonce")
        .ok_or_else(|| "Missing X-TN-Nonce header".to_string())?;
    let time_str = headers
        .get("x-tn-time")
        .ok_or_else(|| "Missing X-TN-Time header".to_string())?;
    let sig_b64 = headers
        .get("x-tn-sig")
        .ok_or_else(|| "Missing X-TN-Sig header".to_string())?;

    let device_id = parse_id32_hex(dev_hex)?;
    let nonce_bytes = hex::decode(nonce_hex.trim()).map_err(|e| format!("Invalid nonce: {e}"))?;
    if nonce_bytes.len() != 16 {
        return Err("X-TN-Nonce must be 16 bytes".into());
    }
    let mut nonce = [0u8; 16];
    nonce.copy_from_slice(&nonce_bytes);

    let timestamp_ms: u64 = time_str
        .trim()
        .parse()
        .map_err(|_| "Invalid X-TN-Time timestamp".to_string())?;

    let sig_cbor = STANDARD
        .decode(sig_b64.trim())
        .map_err(|e| format!("Invalid base64 in X-TN-Sig: {e}"))?;
    let signature: HybridSignature = cbor::decode_canonical(&sig_cbor)
        .map_err(|e| format!("Invalid CBOR signature in X-TN-Sig: {e}"))?;

    Ok(AuthHeaders {
        device_id,
        nonce,
        timestamp_ms,
        signature,
    })
}

fn status_for_tn_error(err: &TnError) -> u16 {
    match err {
        TnError::BadSignature | TnError::RevokedDevice => 401,
        TnError::OrderViolation | TnError::HistoryGap | TnError::Rollback => 409,
        TnError::Decode(_) => 400,
        _ => 500,
    }
}

fn handle_request(stream: &mut TcpStream, server: &Arc<Mutex<Server>>) {
    let Some(req) = read_http_request(stream) else {
        return;
    };

    let mut srv = match server.lock() {
        Ok(g) => g,
        Err(_) => {
            write_error_json(stream, 500, "Server state lock poisoned");
            return;
        }
    };

    let now_ms = current_time_ms();
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            let info = srv.server_info();
            let payload = serde_json::json!({
                "status": "ok",
                "protocol_version": info.protocol_version,
                "current_epoch": info.current_epoch,
                "ed25519_pub": hex::encode(info.server_ed25519_pub),
            });
            let body = serde_json::to_vec(&payload).unwrap_or_default();
            write_http_response(stream, 200, "application/json", &body);
        }
        ("GET", "/v1/server-info") => match cbor::encode_canonical(&srv.server_info()) {
            Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
            Err(e) => write_error_json(stream, 500, &e.to_string()),
        },
        ("GET", "/v1/log/checkpoint") => match srv.get_checkpoint() {
            Some(cp) => match cp.to_cbor() {
                Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                Err(e) => write_error_json(stream, 500, &e.to_string()),
            },
            None => write_error_json(stream, 404, "No epoch checkpoint published yet"),
        },
        ("GET", "/v1/log/proof/consistency") => {
            let from_size: u64 = req
                .query
                .get("from")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            match srv.get_log_consistency_proof(from_size) {
                Ok(proof) => match cbor::encode_canonical(&proof) {
                    Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        ("POST", "/v1/log/publish-epoch") => match srv.publish_epoch(now_ms) {
            Ok(cp) => match cp.to_cbor() {
                Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                Err(e) => write_error_json(stream, 500, &e.to_string()),
            },
            Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
        },
        ("POST", "/v1/accounts") => {
            let reg_req: AccountRegisterReq = match cbor::decode_canonical(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    write_error_json(
                        stream,
                        400,
                        &format!("Invalid CBOR AccountRegisterReq: {e}"),
                    );
                    return;
                }
            };
            match srv.register_account(&reg_req, now_ms) {
                Ok(()) => write_http_response(stream, 200, "application/json", b"{\"ok\":true}"),
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        ("POST", "/v1/ops") => {
            let auth = match parse_auth_headers(&req.headers) {
                Ok(a) => a,
                Err(e) => {
                    write_error_json(stream, 401, &e);
                    return;
                }
            };
            let submit_req: OpSubmitReq = match cbor::decode_canonical(&req.body) {
                Ok(r) => r,
                Err(e) => {
                    write_error_json(stream, 400, &format!("Invalid CBOR OpSubmitReq: {e}"));
                    return;
                }
            };
            match srv.submit_ops_registered(&submit_req, &auth, now_ms) {
                Ok(resp) => match cbor::encode_canonical(&resp) {
                    Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        ("GET", "/v1/ops") => {
            let acc_str = match req.query.get("account_id") {
                Some(s) => s,
                None => {
                    write_error_json(stream, 400, "Missing account_id query parameter");
                    return;
                }
            };
            let acc_id = match parse_id32_hex(acc_str) {
                Ok(id) => id,
                Err(e) => {
                    write_error_json(stream, 400, &e);
                    return;
                }
            };
            let after = req.query.get("after").and_then(|s| s.parse::<u64>().ok());
            let limit = req
                .query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(100)
                .min(1000);
            match srv.fetch_ops(&acc_id, after, limit) {
                Ok(resp) => match cbor::encode_canonical(&resp) {
                    Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        ("GET", "/v1/account/head") => {
            let acc_str = match req.query.get("account_id") {
                Some(s) => s,
                None => {
                    write_error_json(stream, 400, "Missing account_id query parameter");
                    return;
                }
            };
            let acc_id = match parse_id32_hex(acc_str) {
                Ok(id) => id,
                Err(e) => {
                    write_error_json(stream, 400, &e);
                    return;
                }
            };
            match srv.get_account_head(&acc_id) {
                Ok(resp) => match cbor::encode_canonical(&resp) {
                    Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        ("GET", "/v1/account/proof/inclusion") => {
            let acc_str = match req.query.get("account_id") {
                Some(s) => s,
                None => {
                    write_error_json(stream, 400, "Missing account_id query parameter");
                    return;
                }
            };
            let acc_id = match parse_id32_hex(acc_str) {
                Ok(id) => id,
                Err(e) => {
                    write_error_json(stream, 400, &e);
                    return;
                }
            };
            let index: u64 = match req.query.get("index").and_then(|s| s.parse().ok()) {
                Some(i) => i,
                None => {
                    write_error_json(stream, 400, "Missing or invalid index parameter");
                    return;
                }
            };
            match srv.get_account_inclusion_proof(&acc_id, index) {
                Ok(resp) => match cbor::encode_canonical(&resp) {
                    Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        ("GET", "/v1/account/proof/consistency") => {
            let acc_str = match req.query.get("account_id") {
                Some(s) => s,
                None => {
                    write_error_json(stream, 400, "Missing account_id query parameter");
                    return;
                }
            };
            let acc_id = match parse_id32_hex(acc_str) {
                Ok(id) => id,
                Err(e) => {
                    write_error_json(stream, 400, &e);
                    return;
                }
            };
            let from: u64 = req
                .query
                .get("from")
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            match srv.get_account_consistency_proof(&acc_id, from) {
                Ok(resp) => match cbor::encode_canonical(&resp) {
                    Ok(body) => write_http_response(stream, 200, "application/cbor", &body),
                    Err(e) => write_error_json(stream, 500, &e.to_string()),
                },
                Err(e) => write_error_json(stream, status_for_tn_error(&e), &e.to_string()),
            }
        }
        _ => write_error_json(stream, 404, "Endpoint not found"),
    }
}

fn run_serve(
    bind: &str,
    db: Option<&Path>,
    origin: String,
    key_file: Option<&Path>,
    epoch_interval_secs: u64,
) -> Result<(), String> {
    let srv = build_server(db, origin.clone(), key_file)?;
    let info = srv.server_info();
    let shared = Arc::new(Mutex::new(srv));
    let shutdown = Arc::new(AtomicBool::new(false));

    let listener = TcpListener::bind(bind).map_err(|e| format!("Failed to bind {bind}: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("Failed to inspect local addr: {e}"))?;

    println!("TrustNotes Sync Server listening on http://{local_addr}");
    println!("  Origin:       {origin}");
    println!("  Ed25519 Pub:  {}", hex::encode(info.server_ed25519_pub));
    println!("  ML-DSA-65:    {} bytes", info.server_mldsa65_pub.len());
    println!("  Epoch Timer:  {}s", epoch_interval_secs);

    if epoch_interval_secs > 0 {
        let srv_timer = Arc::clone(&shared);
        let stop_flag = Arc::clone(&shutdown);
        thread::spawn(move || {
            while !stop_flag.load(Ordering::SeqCst) {
                thread::sleep(Duration::from_secs(epoch_interval_secs));
                if stop_flag.load(Ordering::SeqCst) {
                    break;
                }
                if let Ok(mut guard) = srv_timer.lock() {
                    let _ = guard.publish_epoch(current_time_ms());
                }
            }
        });
    }

    for conn in listener.incoming() {
        match conn {
            Ok(mut stream) => {
                let srv_conn = Arc::clone(&shared);
                thread::spawn(move || {
                    handle_request(&mut stream, &srv_conn);
                });
            }
            Err(e) => {
                eprintln!("[tn-server] accept error: {e}");
                break;
            }
        }
    }

    shutdown.store(true, Ordering::SeqCst);
    Ok(())
}

fn main() {
    let cli = Cli::parse();
    let result = match cli.command {
        Some(Commands::Serve {
            bind,
            db,
            origin,
            key_file,
            epoch_interval_secs,
        }) => run_serve(
            &bind,
            db.as_deref(),
            origin,
            key_file.as_deref(),
            epoch_interval_secs,
        ),
        Some(Commands::Keygen { out }) => {
            let res = load_or_generate_seeds(Some(&out)).map(|(ed, pq)| {
                let keys = SigningKeys::from_seeds(&ed, &pq);
                let vk = keys.verifying_keys();
                println!("Generated server hybrid seed file: {}", out.display());
                println!("  Ed25519 Pub:  {}", hex::encode(vk.ed25519_bytes));
                println!("  ML-DSA-65:    {} bytes", vk.mldsa65_bytes.len());
            });
            res
        }
        None => run_serve("127.0.0.1:8081", None, "trustnotes.local".into(), None, 0),
    };

    if let Err(e) = result {
        eprintln!("Error: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tn_proto::ServerInfoResp;

    #[test]
    fn server_http_info_and_epoch_roundtrip() {
        let srv = build_server(None, "test.server.local".into(), None).unwrap();
        let expected_ed = srv.verifying_keys().ed25519_bytes;
        let shared = Arc::new(Mutex::new(srv));

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv_bg = Arc::clone(&shared);
        thread::spawn(move || {
            for mut s in listener.incoming().take(2).flatten() {
                handle_request(&mut s, &srv_bg);
            }
        });

        // 1. Fetch GET /v1/server-info
        let mut client = TcpStream::connect(addr).unwrap();
        client
            .write_all(b"GET /v1/server-info HTTP/1.1\r\nHost: localhost\r\n\r\n")
            .unwrap();
        let mut resp_bytes = Vec::new();
        client.read_to_end(&mut resp_bytes).unwrap();
        let body_pos = find_header_end(&resp_bytes).unwrap() + 4;
        let info: ServerInfoResp = cbor::decode_canonical(&resp_bytes[body_pos..]).unwrap();
        assert_eq!(info.server_ed25519_pub, expected_ed);

        // 2. Publish epoch via POST /v1/log/publish-epoch
        let mut client2 = TcpStream::connect(addr).unwrap();
        client2
            .write_all(b"POST /v1/log/publish-epoch HTTP/1.1\r\nHost: localhost\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let mut resp2 = Vec::new();
        client2.read_to_end(&mut resp2).unwrap();
        let body_pos2 = find_header_end(&resp2).unwrap() + 4;
        let cp = tn_tlog::Checkpoint::from_cbor(&resp2[body_pos2..]).unwrap();
        assert_eq!(cp.size, 1);
        assert_eq!(cp.origin, "test.server.local");
    }
}
