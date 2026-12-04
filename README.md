<p align="center">
  <img src="assets/obstruct-256.png" alt="Logo Obstruct (Ouroboros)" width="112" />
</p>

<h1 align="center">Obstruct</h1>

<p align="center">
  Navegador Windows nativo em <strong>Rust + WebView2</strong>, projetado com foco em privacidade agressiva, baixo consumo de RAM/CPU e interface minimalista sem distrações.
</p>

---

## Downloads Prontos (Windows 64-bit)

- **Instalador Windows**: [`dist/Obstruct-Setup.exe`](dist/Obstruct-Setup.exe)
  - Instala em `%LOCALAPPDATA%\Programs\Obstruct` (ou em outra pasta à sua escolha), cria atalhos na Área de Trabalho e no Menu Iniciar, e registra entrada padrão de desinstalação no Windows (`Uninstall.exe --uninstall`).
  - Suporte silencioso para automação/TI: `Obstruct-Setup.exe --silent` (aceita também `--dir <pasta>`, `--no-shortcuts`, `--no-registry`).
- **Versão Portátil (.zip)**: [`dist/Obstruct-Portable-win64.zip`](dist/Obstruct-Portable-win64.zip)
  - Extraia `Obstruct.exe`, `WebView2Loader.dll` e `portable.flag` na mesma pasta e execute diretamente — sem gravar no Registro nem em `%LOCALAPPDATA%`.
  - A presença do arquivo `portable.flag` (ou parâmetro `--portable`) mantém perfil, favoritos, histórico e dados do WebView2 isolados em `.\Data\`.

> **Requisito do sistema**: Windows 10/11 (x64) com Microsoft Edge WebView2 Runtime (já pré-instalado na maioria dos sistemas Windows modernos).

---

## Principais Recursos

### Privacidade e Segurança (Escudos Obstruct)
- **Escudos configuráveis (`Desligado`, `Padrão`, `Agressivo`)**: bloqueio nativo de rastreadores, anúncios, scripts de terceiros e cookies de terceiros, com lista de bloqueio por aba em tempo real.
- **Anti-Social Embeds & Filtros Customizados**: bloqueia incorporações de rastreamento de terceiros (Facebook, X/Twitter, LinkedIn), filtros regionais (BR), banners intrusivos (CMP) e permite regras próprias por domínio/subdomínio.
- **HTTPS Obrigatório e De-AMP**: atualiza conexões `http://` para `https://` automaticamente (alertando sites sem criptografia), converte URLs AMP para a página original do editor e remove parâmetros/redirecionamentos de rastreamento (`utm_*`, `fbclid`, `gclid`, etc.).
- **Proteção contra Fingerprinting e WebRTC**: mitigação para canvas, WebGL, áudio, preferência de idioma e políticas granulares de exposição de IP via WebRTC.
- **Bloqueio ao Windows Recall**: aplica `SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` na janela principal (configurável) para impedir capturas automáticas de tela pelo sistema.
- **Proteção de Navegação e Downloads**: detecção de domínios internacionais suspeitos (Punycode), bloqueio de esquemas externos silenciosos, confirmação para pop-ups e bloqueio preventivo de arquivos executáveis potencialmente perigosos.
- **Guia Anônima e Abas Tor / SOCKS5**: botões dedicados na barra superior para isolar cookies/sessão ou rotear abas via proxy local Tor/SOCKS5 (`127.0.0.1:9050` por padrão), com bloqueio opcional de endereços `.onion` fora de janelas Tor.

### Otimização Extrema de RAM e CPU
- **Suspensão nativa de abas ocultas**: abas fora de foco são colocadas imediatamente em `MemoryUsageLevel::Low` e suspensas via `ICoreWebView2_3::TrySuspend` / `Resume`.
- **Hibernação Automática & Modo Eco**: libera totalmente o WebView de abas inativas após o tempo configurado, limita o máximo de abas acordadas simultaneamente e permite hibernar todas com um clique (`Modo Eco` ou `Ctrl+Shift+E`).
- **Windows EcoQoS ao Minimizar**: aplica `ProcessPowerThrottling` (`PROCESS_POWER_THROTTLING_EXECUTION_SPEED` e `IGNORE_TIMER_RESOLUTION`) na árvore de processos e limpa o *working set* (`EmptyWorkingSet`) assim que a janela é minimizada.
- **Motor Enxuto**: inicialização com flags focadas em baixo consumo (`--enable-low-end-device-mode`, `--renderer-process-limit=2`, `--process-per-site`, cache em disco/mídia limitado, sem telemetria, sync ou extensões em segundo plano) e timers econômicos no processo host.

### Interface Limpa e Ferramentas Integradas
- **Layout direto**: guia inicial identificada como *Página Inicial*, botão `+` posicionado logo ao lado das abas abertas, acesso rápido a *Guia Anônima*, *Tor*, *Downloads*, *Favoritos* e *Configurações*, sem emojis ou poluição visual.
- **Teste de Velocidade Nativo (`obstruct://speedtest`)**: disponível em *Escudos > Ações Rápidas*, mede Latência (Ping), Download e Upload diretamente via WinHTTP HTTPS (`speed.cloudflare.com`), livre de anúncios ou scripts de rastreamento.
- **Páginas internas**: `obstruct://newtab`, `obstruct://speedtest`, `obstruct://bookmarks`, `obstruct://downloads`, `obstruct://history` e `obstruct://settings`, com suporte completo a **Tema Escuro** e **Tema Claro**.

---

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
| `F7` | Alternar navegação com cursor de texto |
| `F11` | Alternar tela cheia |
| `F12` | Abrir DevTools |

---

## Estrutura do Projeto

```text
├── assets/                 # Ícone Ouroboros (.ico, .svg, -256.png)
├── dist/                   # Pacotes finais prontos (Setup .exe e Portable .zip)
├── installer/              # Instalador/desinstalador nativo em Rust (obstruct-setup)
├── src/
│   ├── main.rs             # Orquestração de janelas, abas, políticas e ciclo Eco
│   ├── webview_ext.rs      # Extensões COM WebView2, atalhos, bloqueios e TrySuspend/Resume
│   ├── security.rs         # Escudos, listas de bloqueio, De-AMP, Tor, Punycode e anti-tracking
│   ├── memory.rs           # Medição da árvore de RAM, EmptyWorkingSet e EcoQoS
│   ├── speedtest.rs        # Teste de velocidade direto via WinHTTP HTTPS
│   ├── state.rs            # Persistência de configurações, histórico, modo portátil e snapshots
│   ├── icon.rs             # Carregamento e decodificação do ícone Ouroboros embutido
│   └── ui/
│       ├── mod.rs          # Servidor de protocolo interno obstruct://
│       ├── chrome.html     # Barra superior, abas, omnibox, ações e painel dos Escudos
│       └── internal.html   # Página Inicial, Configurações, Teste de Velocidade e listas
├── build.rs                # Embute ícone no Windows e copia WebView2Loader.dll
└── Cargo.toml              # Configuração principal e perfil release otimizado para tamanho
```

---

## Como Compilar a Partir do Código-Fonte

Pré-requisitos no Windows: toolchain Rust (`x86_64-pc-windows-gnu` ou MSVC) e WebView2 Runtime.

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

---

## Licença

Distribuído sob a licença **GNU General Public License v3.0**. Veja [`LICENSE`](LICENSE) para mais detalhes.
