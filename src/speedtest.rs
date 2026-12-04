use crate::webview_ext::BrowserEvent;
use std::time::Instant;
use tao::event_loop::EventLoopProxy;
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpWriteData,
};
use windows::core::{PCWSTR, w};

#[derive(Debug, Clone, serde::Serialize, Default)]
pub struct SpeedTestState {
    pub running: bool,
    pub stage: String,
    pub ping_ms: Option<u32>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub error: Option<String>,
}

pub fn spawn_speed_test(proxy: EventLoopProxy<BrowserEvent>) {
    std::thread::spawn(move || {
        let send = |st: SpeedTestState| {
            let _ = proxy.send_event(BrowserEvent::SpeedTestUpdated(st));
        };

        let mut state = SpeedTestState {
            running: true,
            stage: "Medindo latência (ping)...".to_string(),
            ..Default::default()
        };
        send(state.clone());

        unsafe {
            let session = WinHttpOpen(
                w!("ObstructSpeedTest/1.0"),
                WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                PCWSTR::null(),
                PCWSTR::null(),
                0,
            );
            if session.is_null() {
                state.running = false;
                state.error = Some("Sessão HTTP indisponível.".to_string());
                send(state);
                return;
            }

            let host = w!("speed.cloudflare.com");
            let conn = WinHttpConnect(session, host, 443, 0);
            if conn.is_null() {
                let _ = WinHttpCloseHandle(session);
                state.running = false;
                state.error = Some("Não foi possível conectar ao servidor de teste.".to_string());
                send(state);
                return;
            }

            // 1. Ping (median/best of 3 zero-byte HTTPS probes)
            let mut best_ms = u32::MAX;
            for _ in 0..3 {
                let t0 = Instant::now();
                let req = WinHttpOpenRequest(
                    conn,
                    w!("GET"),
                    w!("/__down?bytes=0"),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE,
                );
                if !req.is_null() {
                    if WinHttpSendRequest(req, None, None, 0, 0, 0).is_ok()
                        && WinHttpReceiveResponse(req, std::ptr::null_mut()).is_ok()
                    {
                        let elapsed = t0.elapsed().as_millis() as u32;
                        if elapsed < best_ms {
                            best_ms = elapsed;
                        }
                    }
                    let _ = WinHttpCloseHandle(req);
                }
            }

            if best_ms == u32::MAX {
                let _ = WinHttpCloseHandle(conn);
                let _ = WinHttpCloseHandle(session);
                state.running = false;
                state.error = Some("Sem conexão com a internet para executar o teste.".to_string());
                send(state);
                return;
            }
            state.ping_ms = Some(best_ms.max(1));
            state.stage = "Medindo velocidade de download...".to_string();
            send(state.clone());

            // 2. Download (~8 MB payload, capped cleanly at 5s)
            let dl_req = WinHttpOpenRequest(
                conn,
                w!("GET"),
                w!("/__down?bytes=8000000"),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            );
            if !dl_req.is_null() {
                if WinHttpSendRequest(dl_req, None, None, 0, 0, 0).is_ok()
                    && WinHttpReceiveResponse(dl_req, std::ptr::null_mut()).is_ok()
                {
                    let t0 = Instant::now();
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut total_bytes: u64 = 0;
                    loop {
                        let mut read = 0u32;
                        if WinHttpReadData(
                            dl_req,
                            buf.as_mut_ptr() as *mut _,
                            buf.len() as u32,
                            &mut read,
                        )
                        .is_err()
                            || read == 0
                        {
                            break;
                        }
                        total_bytes += read as u64;
                        if t0.elapsed().as_secs_f64() > 5.0 {
                            break;
                        }
                    }
                    let secs = t0.elapsed().as_secs_f64().max(0.05);
                    let mbps = (total_bytes as f64 * 8.0) / (secs * 1_000_000.0);
                    state.download_mbps = Some((mbps * 10.0).round() / 10.0);
                }
                let _ = WinHttpCloseHandle(dl_req);
            }

            state.stage = "Medindo velocidade de upload...".to_string();
            send(state.clone());

            // 3. Upload (~2 MB POST)
            let upload_size = 2 * 1024 * 1024;
            let payload = vec![0x5Au8; 64 * 1024];
            let hdr_wide: Vec<u16> = "Content-Type: application/octet-stream\r\n"
                .encode_utf16()
                .collect();
            let ul_req = WinHttpOpenRequest(
                conn,
                w!("POST"),
                w!("/__up"),
                PCWSTR::null(),
                PCWSTR::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            );
            if !ul_req.is_null() {
                if WinHttpSendRequest(ul_req, Some(&hdr_wide), None, 0, upload_size as u32, 0).is_ok()
                {
                    let t0 = Instant::now();
                    let mut sent: usize = 0;
                    while sent < upload_size {
                        let chunk = (upload_size - sent).min(payload.len());
                        let mut written = 0u32;
                        if WinHttpWriteData(
                            ul_req,
                            Some(payload.as_ptr() as *const _),
                            chunk as u32,
                            &mut written,
                        )
                        .is_err()
                            || written == 0
                        {
                            break;
                        }
                        sent += written as usize;
                    }
                    let _ = WinHttpReceiveResponse(ul_req, std::ptr::null_mut());
                    let secs = t0.elapsed().as_secs_f64().max(0.05);
                    let mbps = (sent as f64 * 8.0) / (secs * 1_000_000.0);
                    state.upload_mbps = Some((mbps * 10.0).round() / 10.0);
                }
                let _ = WinHttpCloseHandle(ul_req);
            }

            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);
        }

        state.running = false;
        state.stage = "Teste concluído".to_string();
        send(state);
    });
}
