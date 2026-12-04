#![forbid(unsafe_code)]

//! Embedded Loopback HTTP Server for TrustNotes Desktop Client (SPEC §M6).
//!
//! Serves the local web interface over loopback (`127.0.0.1`) with strict Content
//! Security Policy (CSP) and zero remote content. Dispatches REST requests to
//! the client core `Vault` and `AiBoundaryGuard`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};
use tn_core::ai::{AiBoundaryGuard, AiConsentToken, LocalhostAiProvider};
use tn_core::vault::Vault;
use tn_proto::EvidenceBundle;
use tn_types::{Id16, TnError};

pub const STATIC_INDEX_HTML: &str = include_str!("../assets/index.html");
pub const STATIC_STYLE_CSS: &str = include_str!("../assets/style.css");
pub const STATIC_APP_JS: &str = include_str!("../assets/app.js");

pub const STRICT_CSP_HEADER: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self' http://127.0.0.1:* ws://127.0.0.1:*; object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'none'";

const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_BODY_BYTES: usize = 4 * 1024 * 1024;

/// Verification status payload returned to the frontend.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationStatsResponse {
    pub vault_mounted: bool,
    pub verified_final_count: usize,
    pub provisional_count: usize,
    pub last_checkpoint_epoch: u64,
    pub last_checkpoint_size: u64,
    pub last_checkpoint_root: String,
    pub ots_status: String,
    pub self_verify_status: String,
}

/// Request payload for creating or updating a note.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NoteUpsertRequest {
    pub title: String,
    pub body_md: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Note representation exposed to the local UI.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiNote {
    pub object_id: String,
    pub title: String,
    pub body_md: String,
    pub tags: Vec<String>,
    pub status: String,
    pub updated_at: u64,
    pub attachments: Vec<serde_json::Value>,
}

/// Request payload for AI completion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiCompleteRequest {
    pub prompt: String,
    pub note_id: Option<String>,
    pub user_confirmed_consent: bool,
}

/// Response payload for AI completion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiCompleteResponse {
    pub completion: String,
    pub receipt_hash: String,
}

/// In-memory state shared across HTTP requests.
pub struct DesktopServerState {
    pub vault: Option<Arc<Mutex<Vault>>>,
    pub ai_guard: Arc<Mutex<AiBoundaryGuard<LocalhostAiProvider>>>,
    pub fallback_notes: Arc<Mutex<Vec<UiNote>>>,
    pub verified_final_count: usize,
    pub provisional_count: usize,
    pub last_checkpoint_epoch: u64,
    pub last_checkpoint_size: u64,
    pub last_checkpoint_root: [u8; 32],
}

/// Embedded desktop HTTP server.
pub struct DesktopServer {
    port: u16,
    running: Arc<AtomicBool>,
    state: Arc<DesktopServerState>,
}

fn current_time_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

impl DesktopServer {
    /// Starts the server binding to `127.0.0.1` on the given port (or 0 for ephemeral).
    ///
    /// # Errors
    /// Returns `TnError::Internal` if binding fails.
    pub fn start(
        port: u16,
        vault: Option<Arc<Mutex<Vault>>>,
        ai_provider: LocalhostAiProvider,
    ) -> Result<Self, TnError> {
        let listener = TcpListener::bind(format!("127.0.0.1:{port}"))
            .map_err(|e| TnError::Internal(format!("Failed to bind loopback TCP server: {e}")))?;
        let bound_port = listener
            .local_addr()
            .map_err(|e| TnError::Internal(format!("Failed to get local port: {e}")))?
            .port();

        let ai_guard = Arc::new(Mutex::new(AiBoundaryGuard::new(ai_provider)));
        let state = Arc::new(DesktopServerState {
            vault,
            ai_guard,
            fallback_notes: Arc::new(Mutex::new(Vec::new())),
            verified_final_count: 0,
            provisional_count: 0,
            last_checkpoint_epoch: 0,
            last_checkpoint_size: 0,
            last_checkpoint_root: [0u8; 32],
        });

        let running = Arc::new(AtomicBool::new(true));
        let running_clone = Arc::clone(&running);
        let state_clone = Arc::clone(&state);

        listener
            .set_nonblocking(true)
            .map_err(|e| TnError::Internal(format!("Failed to set non-blocking: {e}")))?;

        thread::spawn(move || {
            while running_clone.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&state_clone);
                        thread::spawn(move || {
                            handle_http_connection(stream, &st);
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(std::time::Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            port: bound_port,
            running,
            state,
        })
    }

    /// Returns the local port the server is listening on.
    #[must_use]
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Stops the server.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Returns shared state.
    #[must_use]
    pub fn state(&self) -> Arc<DesktopServerState> {
        Arc::clone(&self.state)
    }
}

struct ParsedHttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

fn read_http_request(stream: &mut TcpStream) -> Option<ParsedHttpRequest> {
    let _ = stream.set_read_timeout(Some(std::time::Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 4096];

    let header_end = loop {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return None;
        }
    };

    let head_str = String::from_utf8_lossy(&buf[..header_end]);
    let mut lines = head_str.split("\r\n");
    let request_line = lines.next()?;
    let mut parts = request_line.split_whitespace();
    let method = parts.next()?.to_string();
    let target = parts.next()?;
    let path = target
        .split_once('?')
        .map_or_else(|| target.to_string(), |(p, _)| p.to_string());

    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().ok()?;
                if content_len > MAX_BODY_BYTES {
                    return None;
                }
            }
        }
    }

    let body_offset = header_end + 4;
    while buf.len() < body_offset + content_len {
        let n = stream.read(&mut tmp).ok()?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.len() > body_offset + MAX_BODY_BYTES {
            return None;
        }
    }

    let body_end = (body_offset + content_len).min(buf.len());
    Some(ParsedHttpRequest {
        method,
        path,
        body: buf[body_offset..body_end].to_vec(),
    })
}

fn parse_id16_hex(hex_str: &str) -> Result<Id16, TnError> {
    let raw = hex::decode(hex_str.trim())
        .map_err(|e| TnError::Decode(format!("Invalid note ID hex: {e}")))?;
    if raw.len() != 16 {
        return Err(TnError::Decode(
            "Note ID must be 16 bytes (32 hex chars)".into(),
        ));
    }
    let mut arr = [0u8; 16];
    arr.copy_from_slice(&raw);
    Ok(Id16::from_bytes(arr))
}

fn derive_note_id_from_str(note_id_opt: Option<&str>) -> Id16 {
    if let Some(raw) = note_id_opt {
        if let Ok(id) = parse_id16_hex(raw) {
            return id;
        }
        let digest: [u8; 32] = Sha256::digest(raw.as_bytes()).into();
        let mut arr = [0u8; 16];
        arr.copy_from_slice(&digest[..16]);
        return Id16::from_bytes(arr);
    }
    Id16::from_bytes([0u8; 16])
}

fn send_json_error(stream: &mut TcpStream, status: u16, msg: &str) {
    let payload = serde_json::json!({ "error": msg });
    let body = serde_json::to_vec(&payload).unwrap_or_default();
    send_http_response(stream, status, "application/json", &body);
}

fn handle_http_connection(mut stream: TcpStream, state: &DesktopServerState) {
    let Some(req) = read_http_request(&mut stream) else {
        return;
    };

    let method = req.method.as_str();
    let path = req.path.as_str();

    match (method, path) {
        ("GET", "/") | ("GET", "/index.html") => {
            send_http_response(
                &mut stream,
                200,
                "text/html; charset=utf-8",
                STATIC_INDEX_HTML.as_bytes(),
            );
        }
        ("GET", "/style.css") => {
            send_http_response(
                &mut stream,
                200,
                "text/css; charset=utf-8",
                STATIC_STYLE_CSS.as_bytes(),
            );
        }
        ("GET", "/app.js") => {
            send_http_response(
                &mut stream,
                200,
                "application/javascript; charset=utf-8",
                STATIC_APP_JS.as_bytes(),
            );
        }
        ("GET", "/api/verification") => {
            let resp = build_verification_response(state);
            let body = serde_json::to_vec(&resp).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &body);
        }
        ("POST", "/api/evidence/export") => {
            let evidence = build_evidence_response(state);
            let body = serde_json::to_vec(&evidence).unwrap_or_default();
            send_http_response(&mut stream, 200, "application/json", &body);
        }
        ("POST", "/api/ai/complete") => {
            handle_ai_complete(&mut stream, state, &req.body);
        }
        ("GET", "/api/notes") => {
            handle_list_notes(&mut stream, state);
        }
        ("POST", "/api/notes") => {
            handle_create_note(&mut stream, state, &req.body);
        }
        ("PUT", p) if p.starts_with("/api/notes/") => {
            let id_str = &p["/api/notes/".len()..];
            handle_update_note(&mut stream, state, id_str, &req.body);
        }
        ("DELETE", p) if p.starts_with("/api/notes/") => {
            let id_str = &p["/api/notes/".len()..];
            handle_delete_note(&mut stream, state, id_str);
        }
        _ => {
            send_http_response(&mut stream, 404, "text/plain", b"Not Found");
        }
    }
}

fn build_verification_response(state: &DesktopServerState) -> VerificationStatsResponse {
    if let Some(vault_arc) = &state.vault {
        if let Ok(vault) = vault_arc.lock() {
            let local_report = vault.verify_local();
            let note_count = vault.list_notes(false).map_or(0, |n| n.len());
            let (ops_checked, self_verify_status) = match local_report {
                Ok(rep) if rep.valid => (
                    rep.verified_ops,
                    format!(
                        "PASS ({} ops verified across {} active notes)",
                        rep.verified_ops, note_count
                    ),
                ),
                Ok(rep) => (
                    rep.verified_ops,
                    format!("FAIL ({} of {} ops valid)", rep.verified_ops, rep.total_ops),
                ),
                Err(e) => (0, format!("FAIL ({e})")),
            };

            return VerificationStatsResponse {
                vault_mounted: true,
                verified_final_count: ops_checked,
                provisional_count: 0,
                last_checkpoint_epoch: state.last_checkpoint_epoch,
                last_checkpoint_size: ops_checked as u64,
                last_checkpoint_root: hex::encode(state.last_checkpoint_root),
                ots_status: "Local vault active (run `tn-monitor verify-ots` for BTC anchor)"
                    .into(),
                self_verify_status,
            };
        }
    }

    VerificationStatsResponse {
        vault_mounted: false,
        verified_final_count: state.verified_final_count,
        provisional_count: state.provisional_count,
        last_checkpoint_epoch: state.last_checkpoint_epoch,
        last_checkpoint_size: state.last_checkpoint_size,
        last_checkpoint_root: hex::encode(state.last_checkpoint_root),
        ots_status: "Standby (start with `--db` to mount a vault)".into(),
        self_verify_status: "Standby (in-memory UI session)".into(),
    }
}

fn build_evidence_response(state: &DesktopServerState) -> serde_json::Value {
    if let Some(vault_arc) = &state.vault {
        if let Ok(vault) = vault_arc.lock() {
            if let Ok(Some(bundle_cbor)) = vault.get_last_evidence_bundle() {
                if let Ok(bundle) = EvidenceBundle::from_cbor(&bundle_cbor) {
                    return serde_json::json!({
                        "status": "evidence_recorded",
                        "account_id": hex::encode(bundle.account_id.as_bytes()),
                        "bundle_kind": bundle.bundle_kind,
                        "created_at": bundle.created_at,
                        "checkpoint_root": hex::encode(state.last_checkpoint_root),
                        "epoch": state.last_checkpoint_epoch,
                        "ots_proof": serde_json::Value::Null,
                        "bundle_cbor_hex": hex::encode(bundle_cbor)
                    });
                }
            }
            return serde_json::json!({
                "status": "clean",
                "account_id": hex::encode(vault.account_id().as_bytes()),
                "checkpoint_root": hex::encode(state.last_checkpoint_root),
                "epoch": state.last_checkpoint_epoch,
                "verified": vault.verify_local().is_ok(),
                "ots_proof": serde_json::Value::Null
            });
        }
    }

    serde_json::json!({
        "status": "standby",
        "account_id": "none",
        "checkpoint_root": hex::encode(state.last_checkpoint_root),
        "epoch": state.last_checkpoint_epoch,
        "verified": false,
        "ots_proof": serde_json::Value::Null
    })
}

fn handle_ai_complete(stream: &mut TcpStream, state: &DesktopServerState, body: &[u8]) {
    let req: AiCompleteRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => {
            send_json_error(stream, 400, "Invalid request body");
            return;
        }
    };

    if !req.user_confirmed_consent {
        send_json_error(stream, 403, "Missing affirmative consent");
        return;
    }

    let note_id = derive_note_id_from_str(req.note_id.as_deref());
    let now_ms = current_time_ms();
    let consent = match AiConsentToken::new(note_id, now_ms, 60_000) {
        Ok(c) => c,
        Err(_) => {
            send_json_error(stream, 500, "Consent generation failed");
            return;
        }
    };

    let mut guard = match state.ai_guard.lock() {
        Ok(g) => g,
        Err(_) => {
            send_json_error(stream, 500, "AI guard state lock poisoned");
            return;
        }
    };

    match guard.execute_completion(&req.prompt, note_id, &consent, now_ms) {
        Ok(completion) => {
            let receipt_hash = guard
                .receipts()
                .last()
                .map_or_else(String::new, |r| hex::encode(r.prompt_sha256));
            let resp = AiCompleteResponse {
                completion,
                receipt_hash,
            };
            let out = serde_json::to_vec(&resp).unwrap_or_default();
            send_http_response(stream, 200, "application/json", &out);
        }
        Err(e) => {
            send_json_error(stream, 403, &e.to_string());
        }
    }
}

fn handle_list_notes(stream: &mut TcpStream, state: &DesktopServerState) {
    if let Some(vault_arc) = &state.vault {
        let vault = match vault_arc.lock() {
            Ok(g) => g,
            Err(_) => {
                send_json_error(stream, 500, "Vault lock poisoned");
                return;
            }
        };
        let summaries = match vault.list_notes(true) {
            Ok(s) => s,
            Err(e) => {
                send_json_error(stream, 500, &format!("Failed to list notes: {e}"));
                return;
            }
        };

        let mut notes = Vec::with_capacity(summaries.len());
        for s in summaries {
            if let Ok(detail) = vault.get_note(s.object_id) {
                notes.push(UiNote {
                    object_id: hex::encode(detail.summary.object_id.as_bytes()),
                    title: detail.summary.title,
                    body_md: detail.body_md,
                    tags: detail.summary.tags,
                    status: detail.summary.status,
                    updated_at: detail.summary.updated_at,
                    attachments: Vec::new(),
                });
            }
        }
        let body = serde_json::to_vec(&serde_json::json!({ "notes": notes })).unwrap_or_default();
        send_http_response(stream, 200, "application/json", &body);
        return;
    }

    let guard = match state.fallback_notes.lock() {
        Ok(g) => g,
        Err(_) => {
            send_json_error(stream, 500, "Fallback notes lock poisoned");
            return;
        }
    };
    let body = serde_json::to_vec(&serde_json::json!({ "notes": &*guard })).unwrap_or_default();
    send_http_response(stream, 200, "application/json", &body);
}

fn handle_create_note(stream: &mut TcpStream, state: &DesktopServerState, body: &[u8]) {
    let req: NoteUpsertRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => {
            send_json_error(stream, 400, "Invalid note JSON body");
            return;
        }
    };

    if let Some(vault_arc) = &state.vault {
        let mut vault = match vault_arc.lock() {
            Ok(g) => g,
            Err(_) => {
                send_json_error(stream, 500, "Vault lock poisoned");
                return;
            }
        };
        match vault.new_note(&req.title, &req.body_md, req.tags, None) {
            Ok(id) => {
                let out = serde_json::to_vec(&serde_json::json!({
                    "object_id": hex::encode(id.as_bytes())
                }))
                .unwrap_or_default();
                send_http_response(stream, 200, "application/json", &out);
            }
            Err(e) => send_json_error(stream, 500, &format!("Create note failed: {e}")),
        }
        return;
    }

    let mut guard = match state.fallback_notes.lock() {
        Ok(g) => g,
        Err(_) => {
            send_json_error(stream, 500, "Fallback notes lock poisoned");
            return;
        }
    };
    let now_ms = current_time_ms();
    let digest: [u8; 32] = Sha256::digest(format!("{now_ms}:{}", guard.len()).as_bytes()).into();
    let id_hex = hex::encode(&digest[..16]);
    guard.insert(
        0,
        UiNote {
            object_id: id_hex.clone(),
            title: req.title,
            body_md: req.body_md,
            tags: req.tags,
            status: "active".into(),
            updated_at: now_ms,
            attachments: Vec::new(),
        },
    );
    let out = serde_json::to_vec(&serde_json::json!({ "object_id": id_hex })).unwrap_or_default();
    send_http_response(stream, 200, "application/json", &out);
}

fn handle_update_note(
    stream: &mut TcpStream,
    state: &DesktopServerState,
    id_str: &str,
    body: &[u8],
) {
    let req: NoteUpsertRequest = match serde_json::from_slice(body) {
        Ok(r) => r,
        Err(_) => {
            send_json_error(stream, 400, "Invalid note JSON body");
            return;
        }
    };

    if let Some(vault_arc) = &state.vault {
        let id = match parse_id16_hex(id_str) {
            Ok(i) => i,
            Err(e) => {
                send_json_error(stream, 400, &e.to_string());
                return;
            }
        };
        let mut vault = match vault_arc.lock() {
            Ok(g) => g,
            Err(_) => {
                send_json_error(stream, 500, "Vault lock poisoned");
                return;
            }
        };
        match vault.edit_note(id, &req.title, &req.body_md, req.tags) {
            Ok(op_id) => {
                let out = serde_json::to_vec(&serde_json::json!({
                    "op_id": hex::encode(op_id.as_bytes())
                }))
                .unwrap_or_default();
                send_http_response(stream, 200, "application/json", &out);
            }
            Err(e) => send_json_error(stream, 500, &format!("Update note failed: {e}")),
        }
        return;
    }

    let mut guard = match state.fallback_notes.lock() {
        Ok(g) => g,
        Err(_) => {
            send_json_error(stream, 500, "Fallback notes lock poisoned");
            return;
        }
    };
    if let Some(note) = guard.iter_mut().find(|n| n.object_id == id_str) {
        note.title = req.title;
        note.body_md = req.body_md;
        note.tags = req.tags;
        note.updated_at = current_time_ms();
        send_http_response(stream, 200, "application/json", b"{\"ok\":true}");
    } else {
        send_json_error(stream, 404, "Note not found");
    }
}

fn handle_delete_note(stream: &mut TcpStream, state: &DesktopServerState, id_str: &str) {
    if let Some(vault_arc) = &state.vault {
        let id = match parse_id16_hex(id_str) {
            Ok(i) => i,
            Err(e) => {
                send_json_error(stream, 400, &e.to_string());
                return;
            }
        };
        let mut vault = match vault_arc.lock() {
            Ok(g) => g,
            Err(_) => {
                send_json_error(stream, 500, "Vault lock poisoned");
                return;
            }
        };
        match vault.delete_note(id) {
            Ok(op_id) => {
                let out = serde_json::to_vec(&serde_json::json!({
                    "op_id": hex::encode(op_id.as_bytes())
                }))
                .unwrap_or_default();
                send_http_response(stream, 200, "application/json", &out);
            }
            Err(e) => send_json_error(stream, 500, &format!("Delete note failed: {e}")),
        }
        return;
    }

    let mut guard = match state.fallback_notes.lock() {
        Ok(g) => g,
        Err(_) => {
            send_json_error(stream, 500, "Fallback notes lock poisoned");
            return;
        }
    };
    if let Some(note) = guard.iter_mut().find(|n| n.object_id == id_str) {
        note.status = "trashed".into();
        note.updated_at = current_time_ms();
        send_http_response(stream, 200, "application/json", b"{\"ok\":true}");
    } else {
        send_json_error(stream, 404, "Note not found");
    }
}

fn send_http_response(stream: &mut TcpStream, status: u16, content_type: &str, body: &[u8]) {
    let status_line = match status {
        200 => "HTTP/1.1 200 OK",
        400 => "HTTP/1.1 400 Bad Request",
        403 => "HTTP/1.1 403 Forbidden",
        404 => "HTTP/1.1 404 Not Found",
        _ => "HTTP/1.1 500 Internal Server Error",
    };

    let header = format!(
        "{status_line}\r\n\
        Content-Type: {content_type}\r\n\
        Content-Length: {len}\r\n\
        Content-Security-Policy: {STRICT_CSP_HEADER}\r\n\
        X-Content-Type-Options: nosniff\r\n\
        X-Frame-Options: DENY\r\n\
        Cache-Control: no-store\r\n\
        Connection: close\r\n\r\n",
        len = body.len()
    );

    let _ = stream.write_all(header.as_bytes());
    let _ = stream.write_all(body);
    let _ = stream.flush();
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn test_desktop_server_lifecycle_and_csp_headers() {
        let ai_provider = LocalhostAiProvider::new_with_mock(
            "http://127.0.0.1:11434/api/generate",
            Some("Summary: all tests passed.".into()),
        )
        .expect("provider");

        let server = DesktopServer::start(0, None, ai_provider).expect("start server");
        let port = server.port();

        // 1. Fetch index.html
        let mut stream = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();

        let mut res = String::new();
        stream.read_to_string(&mut res).unwrap();

        assert!(res.contains("HTTP/1.1 200 OK"));
        assert!(res.contains("Content-Security-Policy:"));
        assert!(res.contains("default-src 'self'"));
        assert!(res.contains("X-Frame-Options: DENY"));

        // 2. Fetch style.css and app.js
        let mut stream_css = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        stream_css
            .write_all(b"GET /style.css HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut res_css = String::new();
        stream_css.read_to_string(&mut res_css).unwrap();
        assert!(res_css.contains("text/css"));

        // 3. Test AI consent boundary (must reject without consent)
        let mut stream_ai = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");
        let body = r#"{"prompt":"Hello","note_id":"1000","user_confirmed_consent":false}"#;
        let req = format!(
            "POST /api/ai/complete HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
            body.len(),
            body
        );
        stream_ai.write_all(req.as_bytes()).unwrap();
        let mut res_ai = String::new();
        stream_ai.read_to_string(&mut res_ai).unwrap();
        assert!(res_ai.contains("403 Forbidden"));

        server.stop();
    }

    #[test]
    fn test_desktop_server_with_mounted_vault_crud() {
        let dir = tempdir().unwrap();
        let db_path = dir.path().join("desktop_vault.db");
        let (vault, _) = Vault::create_new(&db_path, Some("test-pass")).unwrap();
        let shared_vault = Arc::new(Mutex::new(vault));

        let ai_provider = LocalhostAiProvider::new_with_mock(
            "http://127.0.0.1:11434/api/generate",
            Some("Local summary".into()),
        )
        .unwrap();
        let server = DesktopServer::start(0, Some(shared_vault), ai_provider).unwrap();
        let port = server.port();

        // Create note via POST /api/notes
        let create_body =
            r#"{"title":"Mounted Vault Note","body_md":"Encrypted content","tags":["pq"]}"#;
        let mut s1 = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        s1.write_all(
            format!(
                "POST /api/notes HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: {}\r\n\r\n{}",
                create_body.len(),
                create_body
            )
            .as_bytes(),
        )
        .unwrap();
        let mut resp1 = String::new();
        s1.read_to_string(&mut resp1).unwrap();
        assert!(resp1.contains("HTTP/1.1 200 OK"));
        assert!(resp1.contains("object_id"));

        // List notes via GET /api/notes
        let mut s2 = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        s2.write_all(b"GET /api/notes HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp2 = String::new();
        s2.read_to_string(&mut resp2).unwrap();
        assert!(resp2.contains("Mounted Vault Note"));

        // Verification API reports mounted vault
        let mut s3 = TcpStream::connect(format!("127.0.0.1:{port}")).unwrap();
        s3.write_all(b"GET /api/verification HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")
            .unwrap();
        let mut resp3 = String::new();
        s3.read_to_string(&mut resp3).unwrap();
        assert!(resp3.contains("\"vault_mounted\":true"));

        server.stop();
    }

    #[test]
    fn test_desktop_assets_have_zero_remote_resources() {
        for asset in [STATIC_INDEX_HTML, STATIC_STYLE_CSS, STATIC_APP_JS] {
            assert!(!asset.contains("https://cdn."));
            assert!(!asset.contains("fonts.googleapis.com"));
            assert!(!asset.contains("unpkg.com"));
            assert!(!asset.contains("jsdelivr.net"));
        }
    }
}
