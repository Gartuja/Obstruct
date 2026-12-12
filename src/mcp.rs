use crate::webview_ext::BrowserEvent;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tao::event_loop::EventLoopProxy;

#[derive(Debug, Clone)]
pub struct AgentInvocation {
    pub request_id: u64,
    pub method: String,
    pub params: Value,
}

pub type ReplyMap = Arc<Mutex<HashMap<u64, Sender<Result<Value, String>>>>>;

pub struct AgentBridgeHandle {
    pub port: u16,
    pub token: String,
    pub replies: ReplyMap,
}

pub fn generate_ephemeral_token() -> String {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let pid = std::process::id() as u128;
    format!("obs_{:x}_{:x}", pid, nanos ^ 0x9e37_79b9_7f4a_7c15)
}

pub fn start_agent_bridge(
    requested_port: u16,
    token: String,
    proxy: EventLoopProxy<BrowserEvent>,
) -> Result<AgentBridgeHandle, String> {
    let bind_addr = format!("127.0.0.1:{requested_port}");
    let listener = TcpListener::bind(&bind_addr)
        .map_err(|e| format!("Falha ao abrir bridge local em {bind_addr}: {e}"))?;
    let port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(requested_port);
    let replies: ReplyMap = Arc::new(Mutex::new(HashMap::new()));
    let replies_bg = replies.clone();
    let token_bg = token.clone();

    std::thread::spawn(move || {
        let req_seq = AtomicU64::new(1);
        for stream_res in listener.incoming() {
            let Ok(stream) = stream_res else {
                break;
            };
            let proxy_c = proxy.clone();
            let replies_c = replies_bg.clone();
            let tok_c = token_bg.clone();
            let rid = req_seq.fetch_add(1, Ordering::Relaxed);
            std::thread::spawn(move || {
                handle_http_client(stream, rid, &tok_c, proxy_c, replies_c);
            });
        }
    });

    Ok(AgentBridgeHandle {
        port,
        token,
        replies,
    })
}

fn handle_http_client(
    mut stream: TcpStream,
    req_id: u64,
    expected_token: &str,
    proxy: EventLoopProxy<BrowserEvent>,
    replies: ReplyMap,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let mut raw = Vec::with_capacity(4096);
    let mut buf = [0u8; 2048];
    let mut header_end = None;
    let mut content_len = 0usize;

    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if header_end.is_none() {
                    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&raw[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':') {
                                if k.trim().eq_ignore_ascii_case("content-length") {
                                    content_len = v.trim().parse::<usize>().unwrap_or(0);
                                }
                            }
                        }
                    }
                }
                if let Some(hend) = header_end {
                    if raw.len() >= hend + content_len {
                        break;
                    }
                }
                if raw.len() > 2 * 1024 * 1024 {
                    write_http_json(&mut stream, 413, &json!({ "ok": false, "error": "Payload too large" }));
                    return;
                }
            }
            Err(_) => break,
        }
    }

    let Some(hend) = header_end else {
        return;
    };
    let hdr_str = String::from_utf8_lossy(&raw[..hend - 4]);
    let mut auth_header = String::new();
    let first_line = hdr_str.lines().next().unwrap_or("");
    for line in hdr_str.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("authorization") {
                auth_header = v.trim().to_string();
            }
        }
    }

    if first_line.starts_with("GET /health") {
        write_http_json(&mut stream, 200, &json!({ "ok": true, "app": "Obstruct" }));
        return;
    }

    let body_slice = &raw[hend..raw.len().min(hend + content_len)];
    let Ok(payload) = serde_json::from_slice::<Value>(body_slice) else {
        write_http_json(&mut stream, 400, &json!({ "ok": false, "error": "Invalid JSON body" }));
        return;
    };

    let bearer = auth_header
        .strip_prefix("Bearer ")
        .or_else(|| auth_header.strip_prefix("bearer "))
        .unwrap_or("");
    let body_tok = payload.get("token").and_then(|t| t.as_str()).unwrap_or("");
    if !expected_token.is_empty() && bearer != expected_token && body_tok != expected_token {
        write_http_json(&mut stream, 401, &json!({ "ok": false, "error": "Unauthorized" }));
        return;
    }

    let method = payload
        .get("method")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));

    let (tx, rx) = mpsc::channel();
    if let Ok(mut map) = replies.lock() {
        map.insert(req_id, tx);
    }
    if proxy
        .send_event(BrowserEvent::AgentCommand(AgentInvocation {
            request_id: req_id,
            method,
            params,
        }))
        .is_err()
    {
        if let Ok(mut map) = replies.lock() {
            map.remove(&req_id);
        }
        write_http_json(
            &mut stream,
            503,
            &json!({ "ok": false, "error": "Browser event loop unavailable" }),
        );
        return;
    }

    let wait_res = match rx.recv_timeout(Duration::from_secs(25)) {
        Ok(Ok(val)) => json!({ "ok": true, "result": val }),
        Ok(Err(err)) => json!({ "ok": false, "error": err }),
        Err(_) => {
            if let Ok(mut map) = replies.lock() {
                map.remove(&req_id);
            }
            json!({ "ok": false, "error": "Timeout waiting for Obstruct browser task" })
        }
    };
    write_http_json(&mut stream, 200, &wait_res);
}

fn write_http_json(stream: &mut TcpStream, status: u16, body: &Value) {
    let body_bytes = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        413 => "Payload Too Large",
        _ => "Service Unavailable",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body_bytes.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body_bytes);
    let _ = stream.flush();
}

pub fn call_agent_rpc(
    port: u16,
    token: &str,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let mut stream = TcpStream::connect(("127.0.0.1", port))
        .map_err(|e| format!("Falha ao conectar ao Obstruct (127.0.0.1:{port}): {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let body = serde_json::to_vec(&json!({
        "token": token,
        "method": method,
        "params": params
    }))
    .map_err(|e| format!("JSON encode: {e}"))?;
    let req = format!(
        "POST /rpc HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Erro ao enviar RPC: {e}"))?;

    let mut resp = Vec::new();
    stream
        .read_to_end(&mut resp)
        .map_err(|e| format!("Erro ao ler resposta RPC: {e}"))?;
    let Some(hend) = resp.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err("Resposta HTTP inválida do Obstruct".into());
    };
    let parsed: Value = serde_json::from_slice(&resp[hend + 4..])
        .map_err(|e| format!("JSON inválido na resposta RPC: {e}"))?;
    if parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false) {
        Ok(parsed.get("result").cloned().unwrap_or(Value::Null))
    } else {
        Err(parsed
            .get("error")
            .and_then(|e| e.as_str())
            .unwrap_or("Erro desconhecido")
            .to_string())
    }
}

struct ManagedBrowser {
    child: Option<Child>,
    port: u16,
    token: String,
}

impl Drop for ManagedBrowser {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn ensure_managed_browser(
    state: &mut Option<ManagedBrowser>,
    headless: bool,
    cdp_port: Option<u16>,
) -> Result<(u16, String), String> {
    if let Some(mb) = state.as_ref() {
        if call_agent_rpc(mb.port, &mb.token, "ping", json!({})).is_ok() {
            return Ok((mb.port, mb.token.clone()));
        }
    }
    *state = None;

    let probe = TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("Sem porta loopback disponível: {e}"))?;
    let free_port = probe.local_addr().map(|a| a.port()).unwrap_or(19333);
    drop(probe);

    let token = generate_ephemeral_token();
    let exe = std::env::current_exe()
        .map_err(|e| format!("Executável Obstruct não encontrado: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg(format!("--agent-port={free_port}"))
        .arg(format!("--agent-token={token}"))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if headless {
        cmd.arg("--headless");
    }
    if let Some(cp) = cdp_port {
        cmd.arg(format!("--cdp-port={cp}"));
    }

    let child = cmd
        .spawn()
        .map_err(|e| format!("Falha ao iniciar instância Obstruct para MCP: {e}"))?;

    for _ in 0..80 {
        std::thread::sleep(Duration::from_millis(150));
        if call_agent_rpc(free_port, &token, "ping", json!({})).is_ok() {
            *state = Some(ManagedBrowser {
                child: Some(child),
                port: free_port,
                token: token.clone(),
            });
            return Ok((free_port, token));
        }
    }
    let mut dead = child;
    let _ = dead.kill();
    Err("Timeout aguardando inicialização do navegador Obstruct para MCP".into())
}

pub fn mcp_tools_schema() -> Value {
    json!({
        "tools": [
            {
                "name": "browser_navigate",
                "description": "Abre ou navega para uma URL no Obstruct com bloqueio de rastreadores, compatibilidade Cloudflare e suporte opcional a janela privada/Tor.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "url": { "type": "string", "description": "URL ou consulta de busca" },
                        "new_tab": { "type": "boolean", "description": "Se verdadeiro, abre em uma nova aba" },
                        "private": { "type": "boolean", "description": "Se verdadeiro, abre em guia privada" },
                        "tor": { "type": "boolean", "description": "Se verdadeiro, roteia pelo Tor/SOCKS5" },
                        "wait_ms": { "type": "integer", "description": "Tempo máximo (ms) aguardando carregamento (padrão: 3000)" }
                    },
                    "required": ["url"]
                }
            },
            {
                "name": "browser_tabs",
                "description": "Lista, alterna ou fecha abas abertas no Obstruct.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "action": { "type": "string", "enum": ["list", "switch", "close"] },
                        "tab_id": { "type": "integer", "description": "ID da aba para switch/close" }
                    },
                    "required": ["action"]
                }
            },
            {
                "name": "browser_extract",
                "description": "Extrai texto legível, links, metadados ou HTML da página ativa no Obstruct.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "format": { "type": "string", "enum": ["text", "links", "meta", "html"], "description": "Formato de extração (padrão: text)" },
                        "max_chars": { "type": "integer", "description": "Limite máximo de caracteres (padrão: 16000)" }
                    }
                }
            },
            {
                "name": "browser_eval",
                "description": "Executa JavaScript na página ativa e retorna o resultado em JSON.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "script": { "type": "string", "description": "Expressão ou IIFE JavaScript a executar" }
                    },
                    "required": ["script"]
                }
            },
            {
                "name": "browser_click",
                "description": "Rola até o elemento correspondente ao seletor CSS na página ativa e clica nele.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "selector": { "type": "string", "description": "Seletor CSS do elemento" }
                    },
                    "required": ["selector"]
                }
            },
            {
                "name": "browser_type",
                "description": "Preenche um campo de entrada correspondente ao seletor CSS e opcionalmente envia o formulário.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "selector": { "type": "string", "description": "Seletor CSS do campo" },
                        "text": { "type": "string", "description": "Texto a preencher" },
                        "submit": { "type": "boolean", "description": "Se verdadeiro, envia o formulário ou tecla Enter" }
                    },
                    "required": ["selector", "text"]
                }
            },
            {
                "name": "browser_screenshot",
                "description": "Captura um screenshot PNG da aba ativa do Obstruct e retorna o caminho do arquivo salvo.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Caminho de destino opcional (.png). Padrão: pasta de Downloads." }
                    }
                }
            },
            {
                "name": "browser_pdf",
                "description": "Gera um PDF da página ativa do Obstruct e retorna o caminho do arquivo salvo.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Caminho de destino opcional (.pdf). Padrão: pasta de Downloads." }
                    }
                }
            },
            {
                "name": "browser_shield_stats",
                "description": "Retorna estatísticas do Obstruct: domínios bloqueados, modo do escudo, consumo de RAM e status Tor/CDP.",
                "inputSchema": { "type": "object", "properties": {} }
            }
        ]
    })
}

fn handle_mcp_jsonrpc_message(
    msg: &Value,
    state: &mut Option<ManagedBrowser>,
    attach_port: Option<u16>,
    attach_token: &str,
    headless: bool,
    cdp_port: Option<u16>,
) -> Option<Value> {
    let id = msg.get("id").cloned();
    let method = msg.get("method").and_then(|m| m.as_str()).unwrap_or("");

    // Notifications carry no id and expect no JSON-RPC response
    id.as_ref()?;

    let resp_id = id.unwrap_or(Value::Null);
    let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "initialize" => {
            let client_proto = params
                .get("protocolVersion")
                .and_then(|v| v.as_str())
                .unwrap_or("2024-11-05");
            Some(json!({
                "jsonrpc": "2.0",
                "id": resp_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": { "tools": {} },
                    "serverInfo": {
                        "name": "obstruct",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            }))
        }
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": resp_id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": resp_id,
            "result": mcp_tools_schema()
        })),
        "tools/call" => {
            let tool_name = params.get("name").and_then(|n| n.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or_else(|| json!({}));
            let rpc_method = match tool_name {
                "browser_navigate" => "navigate",
                "browser_tabs" => "tabs",
                "browser_extract" => "extract",
                "browser_eval" => "eval",
                "browser_click" => "click",
                "browser_type" => "type",
                "browser_screenshot" => "screenshot",
                "browser_pdf" => "pdf",
                "browser_shield_stats" => "shield_stats",
                _ => {
                    return Some(json!({
                        "jsonrpc": "2.0",
                        "id": resp_id,
                        "result": {
                            "content": [{ "type": "text", "text": format!("Ferramenta desconhecida: {tool_name}") }],
                            "isError": true
                        }
                    }));
                }
            };

            let target = if let Some(ap) = attach_port {
                Ok((ap, attach_token.to_string()))
            } else {
                ensure_managed_browser(state, headless, cdp_port)
            };

            let call_res = match target {
                Ok((p, t)) => call_agent_rpc(p, &t, rpc_method, args),
                Err(e) => Err(e),
            };

            match call_res {
                Ok(val) => {
                    let txt = serde_json::to_string_pretty(&val).unwrap_or_else(|_| val.to_string());
                    Some(json!({
                        "jsonrpc": "2.0",
                        "id": resp_id,
                        "result": {
                            "content": [{ "type": "text", "text": txt }],
                            "isError": false
                        }
                    }))
                }
                Err(err) => Some(json!({
                    "jsonrpc": "2.0",
                    "id": resp_id,
                    "result": {
                        "content": [{ "type": "text", "text": err }],
                        "isError": true
                    }
                })),
            }
        }
        _ => Some(json!({
            "jsonrpc": "2.0",
            "id": resp_id,
            "error": { "code": -32601, "message": format!("Method not found: {method}") }
        })),
    }
}

pub fn run_mcp_stdio_server(
    attach_port: Option<u16>,
    attach_token: String,
    headless: bool,
    cdp_port: Option<u16>,
) -> i32 {
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut reader = BufReader::new(stdin.lock());
    let mut state: Option<ManagedBrowser> = None;

    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                match serde_json::from_str::<Value>(trimmed) {
                    Ok(msg) => {
                        if let Some(reply) = handle_mcp_jsonrpc_message(
                            &msg,
                            &mut state,
                            attach_port,
                            &attach_token,
                            headless,
                            cdp_port,
                        ) {
                            if let Ok(s) = serde_json::to_string(&reply) {
                                let _ = out.write_all(s.as_bytes());
                                let _ = out.write_all(b"\n");
                                let _ = out.flush();
                            }
                        }
                    }
                    Err(e) => {
                        let err_reply = json!({
                            "jsonrpc": "2.0",
                            "id": Value::Null,
                            "error": { "code": -32700, "message": format!("Parse error: {e}") }
                        });
                        if let Ok(s) = serde_json::to_string(&err_reply) {
                            let _ = out.write_all(s.as_bytes());
                            let _ = out.write_all(b"\n");
                            let _ = out.flush();
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_initialize_and_tools_list_respond_cleanly() {
        let mut st = None;
        let init_req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": "2024-11-05" }
        });
        let init_resp = handle_mcp_jsonrpc_message(&init_req, &mut st, None, "", true, None).unwrap();
        assert_eq!(init_resp["result"]["serverInfo"]["name"], "obstruct");

        let list_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} });
        let list_resp = handle_mcp_jsonrpc_message(&list_req, &mut st, None, "", true, None).unwrap();
        let tools = list_resp["result"]["tools"].as_array().unwrap();
        assert!(tools.len() >= 9);
        assert!(tools.iter().any(|t| t["name"] == "browser_screenshot"));
        assert!(tools.iter().any(|t| t["name"] == "browser_pdf"));
        assert!(tools.iter().any(|t| t["name"] == "browser_extract"));

        let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
        assert!(handle_mcp_jsonrpc_message(&notif, &mut st, None, "", true, None).is_none());
    }
}
