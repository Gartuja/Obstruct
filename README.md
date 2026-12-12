<p align="center">
  <img src="assets/obstruct-256.png" alt="Logo Obstruct (Ouroboros)" width="112" />
</p>

<h1 align="center">Obstruct</h1>

<p align="center">
  Navegador nativo para <strong>Windows e Linux</strong> em <strong>Rust</strong>, projetado com foco em privacidade agressiva e baixo consumo de RAM e CPU.
</p>

---


## Principais Recursos

### Privacidade e Segurança (Escudos Obstruct)
- **Escudos configuráveis (+8.900 domínios rastreadores)**: bloqueio nativo de rastreadores, telemetria e anúncios da web e do YouTube sem depender de extensões externas.
- **Anti-Social Embeds & Filtros Customizados**
- **HTTPS Obrigatório e De-AMP**
- **Proteção contra Fingerprinting, WebRTC e Cabeçalhos**: mitigação avançada para Canvas, WebGL, `AudioContext`, `navigator.mediaDevices.enumerateDevices()`, `speechSynthesis.getVoices()`, `navigator.getBattery()`, idioma, bloqueio de `RTCPeerConnection` no JavaScript/WebKit, remoção de `Referer` cross-site, cabeçalhos `X-Forwarded-For`/Client Hints e auditoria `<a ping>` (com preservação de fluxos de desafio Cloudflare).
- **Bloqueio ao Windows Recall**
- **Proteção de Navegação e Downloads**: detecção de domínios internacionais suspeitos (Punycode), bloqueio de esquemas externos silenciosos, confirmação para pop-ups e bloqueio preventivo de arquivos executáveis potencialmente perigosos.
- **Guia Anônima e Ocultação de IP via Tor / SOCKS5 (fail-closed)**: abas Tor dedicadas ou modo global de ocultação de IP em todas as abas via SOCKS5, bloqueando conexões diretas caso o proxy Tor esteja indisponível.

### Captura, Automação IA, CDP & MCP
- **Captura Nativa**: screenshot em PNG (`Ctrl+Shift+S`), exportação vetorial em PDF (`Ctrl+Shift+P`) e gravação de tela/aba em WebM (`Ctrl+Shift+R`) diretamente pela barra de ferramentas, salvando em Downloads.
- **Puppeteer & Playwright (CDP)**: suporte nativo ao Chrome DevTools Protocol (`--cdp-port=9222` ou toggle em *Configurações → Automação IA, MCP e Captura*).
- **Servidor MCP Standalone (`--mcp`) & Modo Headless (`--headless`)**: o próprio binário atua como servidor JSON-RPC 2.0 via stdio com 9 ferramentas (`browser_navigate`, `browser_tabs`, `browser_extract`, `browser_eval`, `browser_click`, `browser_type`, `browser_screenshot`, `browser_pdf`, `browser_shield_stats`), permitindo conectar agentes de IA diretamente ao navegador.

## Atalhos de Teclado

| Atalho | Ação |
| --- | --- |
| `Ctrl+T` | Nova aba (*Página Inicial*) |
| `Ctrl+Shift+N` | Nova guia anônima |
| `Ctrl+Shift+O` | Nova aba Tor / SOCKS5 |
| `Ctrl+W` | Fechar aba atual |
| `Ctrl+Tab` / `Ctrl+Shift+Tab` | Próxima aba / aba anterior |
| `Ctrl+L` ou `Alt+D` | Focar barra de endereços |
| `Ctrl+R` ou `F5` | Recarregar página |
| `Alt+←` / `Alt+→` | Voltar / Avançar |
| `Ctrl+D` | Salvar ou remover dos Favoritos |
| `Ctrl+J` | Abrir Downloads |
| `Ctrl+H` | Abrir Histórico |
| `Ctrl+,` | Abrir Configurações |
| `Ctrl+Shift+E` | Hibernar abas inativas (*Modo Eco*) |
| `Ctrl+Shift+S` | Capturar tela (PNG) |
| `Ctrl+Shift+P` | Exportar página como PDF |
| `Ctrl+Shift+R` | Gravar / parar gravação de tela (WebM) |
| `F7` | Alternar navegação com cursor de texto |
| `F11` | Alternar tela cheia |
| `F12` | Abrir DevTools |

---

## Como Compilar a Partir do Código-Fonte

### Windows
Pré-requisitos: toolchain Rust (`x86_64-pc-windows-gnu` ou MSVC) e WebView2 Runtime.

```powershell
# 1. Executar testes unitários
cargo test --bin obstruct

# 2. Compilar o navegador em modo Release (otimizado com LTO e strip)
cargo build --release --bin obstruct

# 3. Smoke test do executável compilado
.\target\release\obstruct.exe --smoke-test

# 4. Compilar o instalador standalone (requer build release prévio do navegador)
cargo build --manifest-path installer\Cargo.toml --release
```

> Ao distribuir o executável compilado diretamente (`obstruct.exe`), mantenha a `WebView2Loader.dll` (copiada para `target\release\` durante o build) na mesma pasta.

### Linux (Ubuntu / Debian / Arch / Fedora)
Pré-requisitos (Debian/Ubuntu):
```bash
sudo apt install build-essential pkg-config libgtk-3-dev libwebkit2gtk-4.1-dev libjavascriptcoregtk-4.1-dev libsoup-3.0-dev libssl-dev
```
Compilar e executar:
```bash
cargo test --bin obstruct
cargo build --release --bin obstruct
./target/release/obstruct
```

---

## Licença

Distribuído sob a licença **GNU General Public License v3.0**. Veja [`LICENSE`](LICENSE) para mais detalhes.
