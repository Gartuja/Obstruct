use crate::webview_ext::BrowserEvent;
use std::time::{Duration, Instant};
use tao::event_loop::EventLoopProxy;
use windows::Win32::Networking::WinHttp::{
    WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_FLAG_SECURE, WinHttpCloseHandle, WinHttpConnect,
    WinHttpOpen, WinHttpOpenRequest, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WinHttpWriteData,
};
use windows::core::{PCWSTR, w};

const TEST_TOTAL_SECS: f64 = 10.0;

#[derive(Debug, Clone, serde::Serialize, Default)]
pub struct SpeedTestState {
    pub running: bool,
    pub stage: String,
    pub elapsed_secs: f64,
    pub duration_secs: u32,
    pub progress_pct: u32,
    pub ping_ms: Option<u32>,
    pub jitter_ms: Option<u32>,
    pub download_mbps: Option<f64>,
    pub upload_mbps: Option<f64>,
    pub signal_quality: Option<String>,
    pub signal_summary: Option<String>,
    pub error: Option<String>,
}

pub fn evaluate_signal_quality(
    ping_ms: u32,
    jitter_ms: u32,
    dl_mbps: f64,
    ul_mbps: f64,
) -> (String, String) {
    if dl_mbps >= 80.0 && ul_mbps >= 15.0 && ping_ms <= 45 && jitter_ms <= 20 {
        (
            "Excelente".to_string(),
            format!(
                "Sinal excelente (média {:.1} Mbps down / {:.1} Mbps up, ping {} ms). Ideal para streaming 4K, chamadas de vídeo, jogos competitivos e downloads pesados.",
                dl_mbps, ul_mbps, ping_ms
            ),
        )
    } else if dl_mbps >= 25.0 && ul_mbps >= 5.0 && ping_ms <= 85 {
        (
            "Boa".to_string(),
            format!(
                "Qualidade boa (média {:.1} Mbps down / {:.1} Mbps up, ping {} ms). Suporta vídeos em Full HD/4K, reuniões sem travamentos e navegação fluida.",
                dl_mbps, ul_mbps, ping_ms
            ),
        )
    } else if dl_mbps >= 8.0 && ping_ms <= 160 {
        (
            "Regular".to_string(),
            format!(
                "Qualidade regular (média {:.1} Mbps down / {:.1} Mbps up, ping {} ms). Adequada para navegação diária e vídeo HD; downloads grandes ou chamadas podem oscilar.",
                dl_mbps, ul_mbps, ping_ms
            ),
        )
    } else {
        (
            "Fraca / Instável".to_string(),
            format!(
                "Sinal fraco ou latência alta (média {:.1} Mbps down / {:.1} Mbps up, ping {} ms). Aproximar-se do roteador, usar cabo ou verificar proxy/VPN pode melhorar a estabilidade.",
                dl_mbps, ul_mbps, ping_ms
            ),
        )
    }
}

pub fn spawn_speed_test(proxy: EventLoopProxy<BrowserEvent>) {
    std::thread::spawn(move || {
        let send = |st: SpeedTestState| {
            let _ = proxy.send_event(BrowserEvent::SpeedTestUpdated(st));
        };

        let mut state = SpeedTestState {
            running: true,
            stage: "Medindo latência média (ping)...".to_string(),
            elapsed_secs: 0.0,
            duration_secs: 10,
            progress_pct: 2,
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

            let test_start = Instant::now();

            // Phase 1 (~1s): Multiple Ping samples for average latency and jitter
            let mut ping_samples: Vec<u32> = Vec::new();
            for i in 0..5 {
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
                        let ms = (t0.elapsed().as_millis() as u32).max(1);
                        ping_samples.push(ms);
                    }
                    let _ = WinHttpCloseHandle(req);
                }
                let elapsed = test_start.elapsed().as_secs_f64();
                state.elapsed_secs = (elapsed * 10.0).round() / 10.0;
                state.progress_pct = ((elapsed / TEST_TOTAL_SECS) * 100.0).clamp(3.0, 95.0) as u32;
                if i >= 2 && elapsed >= 1.2 {
                    break;
                }
            }

            if ping_samples.is_empty() {
                let _ = WinHttpCloseHandle(conn);
                let _ = WinHttpCloseHandle(session);
                state.running = false;
                state.error = Some("Sem conexão com a internet para executar o teste.".to_string());
                send(state);
                return;
            }

            let sum_ping: u32 = ping_samples.iter().sum();
            let avg_ping = (sum_ping / ping_samples.len() as u32).max(1);
            let min_p = *ping_samples.iter().min().unwrap_or(&avg_ping);
            let max_p = *ping_samples.iter().max().unwrap_or(&avg_ping);
            let jitter = max_p.saturating_sub(min_p);
            state.ping_ms = Some(avg_ping);
            state.jitter_ms = Some(jitter);
            state.stage = "Medindo download sustentado (10s)...".to_string();
            send(state.clone());

            // Phase 2 (~4.5s up to t = 5.5s): Continuous Download speed samples
            let mut total_dl_bytes: u64 = 0;
            let mut total_dl_secs: f64 = 0.0;
            let mut last_ui = Instant::now();
            let mut buf = vec![0u8; 64 * 1024];

            while test_start.elapsed().as_secs_f64() < 5.5 {
                let dl_req = WinHttpOpenRequest(
                    conn,
                    w!("GET"),
                    w!("/__down?bytes=8000000"),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE,
                );
                if dl_req.is_null() {
                    break;
                }
                if WinHttpSendRequest(dl_req, None, None, 0, 0, 0).is_ok()
                    && WinHttpReceiveResponse(dl_req, std::ptr::null_mut()).is_ok()
                {
                    let req_t0 = Instant::now();
                    let mut req_bytes: u64 = 0;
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
                        req_bytes += read as u64;
                        let total_elapsed = test_start.elapsed().as_secs_f64();
                        if last_ui.elapsed() >= Duration::from_millis(350) {
                            let cur_secs = (total_dl_secs + req_t0.elapsed().as_secs_f64()).max(0.05);
                            let mbps = ((total_dl_bytes + req_bytes) as f64 * 8.0)
                                / (cur_secs * 1_000_000.0);
                            state.download_mbps = Some((mbps * 10.0).round() / 10.0);
                            state.elapsed_secs = (total_elapsed * 10.0).round() / 10.0;
                            state.progress_pct =
                                ((total_elapsed / TEST_TOTAL_SECS) * 100.0).clamp(5.0, 95.0) as u32;
                            send(state.clone());
                            last_ui = Instant::now();
                        }
                        if total_elapsed >= 5.5 {
                            break;
                        }
                    }
                    total_dl_bytes += req_bytes;
                    total_dl_secs += req_t0.elapsed().as_secs_f64();
                } else {
                    let _ = WinHttpCloseHandle(dl_req);
                    break;
                }
                let _ = WinHttpCloseHandle(dl_req);
            }

            if total_dl_secs > 0.02 {
                let dl_mbps = (total_dl_bytes as f64 * 8.0) / (total_dl_secs * 1_000_000.0);
                state.download_mbps = Some((dl_mbps * 10.0).round() / 10.0);
            }
            state.stage = "Medindo upload sustentado (10s)...".to_string();
            send(state.clone());

            // Phase 3 (up to t = 10.0s): Continuous Upload chunks
            let chunk_total = 512 * 1024;
            let payload = vec![0x5Au8; 64 * 1024];
            let hdr_wide: Vec<u16> = "Content-Type: application/octet-stream\r\n"
                .encode_utf16()
                .collect();
            let mut total_ul_bytes: u64 = 0;
            let mut total_ul_secs: f64 = 0.0;

            while test_start.elapsed().as_secs_f64() < TEST_TOTAL_SECS {
                let ul_req = WinHttpOpenRequest(
                    conn,
                    w!("POST"),
                    w!("/__up"),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    std::ptr::null(),
                    WINHTTP_FLAG_SECURE,
                );
                if ul_req.is_null() {
                    break;
                }
                if WinHttpSendRequest(ul_req, Some(&hdr_wide), None, 0, chunk_total as u32, 0)
                    .is_ok()
                {
                    let req_t0 = Instant::now();
                    let mut sent: usize = 0;
                    while sent < chunk_total {
                        let piece = (chunk_total - sent).min(payload.len());
                        let mut written = 0u32;
                        if WinHttpWriteData(
                            ul_req,
                            Some(payload.as_ptr() as *const _),
                            piece as u32,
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
                    total_ul_bytes += sent as u64;
                    total_ul_secs += req_t0.elapsed().as_secs_f64();

                    let total_elapsed = test_start.elapsed().as_secs_f64();
                    if last_ui.elapsed() >= Duration::from_millis(350) || total_elapsed >= TEST_TOTAL_SECS {
                        let cur_secs = total_ul_secs.max(0.05);
                        let mbps = (total_ul_bytes as f64 * 8.0) / (cur_secs * 1_000_000.0);
                        state.upload_mbps = Some((mbps * 10.0).round() / 10.0);
                        state.elapsed_secs = (total_elapsed.min(TEST_TOTAL_SECS) * 10.0).round() / 10.0;
                        state.progress_pct = ((total_elapsed / TEST_TOTAL_SECS) * 100.0).clamp(5.0, 99.0) as u32;
                        send(state.clone());
                        last_ui = Instant::now();
                    }
                } else {
                    let _ = WinHttpCloseHandle(ul_req);
                    break;
                }
                let _ = WinHttpCloseHandle(ul_req);
            }

            // Finish extra latency sample if overall run closed slightly under 10s
            while test_start.elapsed().as_secs_f64() < TEST_TOTAL_SECS {
                std::thread::sleep(Duration::from_millis(150));
                let elapsed = test_start.elapsed().as_secs_f64().min(TEST_TOTAL_SECS);
                state.elapsed_secs = (elapsed * 10.0).round() / 10.0;
                state.progress_pct = ((elapsed / TEST_TOTAL_SECS) * 100.0).clamp(1.0, 99.0) as u32;
                send(state.clone());
            }

            let _ = WinHttpCloseHandle(conn);
            let _ = WinHttpCloseHandle(session);

            if total_ul_secs > 0.02 {
                let ul_mbps = (total_ul_bytes as f64 * 8.0) / (total_ul_secs * 1_000_000.0);
                state.upload_mbps = Some((ul_mbps * 10.0).round() / 10.0);
            }
        }

        let dl = state.download_mbps.unwrap_or(0.0);
        let ul = state.upload_mbps.unwrap_or(0.0);
        let (quality, summary) = evaluate_signal_quality(
            state.ping_ms.unwrap_or(0),
            state.jitter_ms.unwrap_or(0),
            dl,
            ul,
        );

        state.running = false;
        state.elapsed_secs = 10.0;
        state.progress_pct = 100;
        state.signal_quality = Some(quality);
        state.signal_summary = Some(summary);
        state.stage = "Teste de 10 segundos concluído".to_string();
        send(state);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_signal_quality_tiers() {
        assert_eq!(evaluate_signal_quality(15, 3, 150.0, 50.0).0, "Excelente");
        assert_eq!(evaluate_signal_quality(35, 10, 40.0, 12.0).0, "Boa");
        assert_eq!(evaluate_signal_quality(90, 20, 12.0, 2.0).0, "Regular");
        assert_eq!(evaluate_signal_quality(210, 40, 3.0, 0.5).0, "Fraca / Instável");
    }
}
