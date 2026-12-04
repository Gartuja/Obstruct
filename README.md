<p align="center">
  <img src="assets/obstruct-256.png" alt="Logo Obstruct (Ouroboros)" width="112" />
</p>

<h1 align="center">Obstruct</h1>

<p align="center">
  Navegador Windows nativo em <strong>Rust, projetado com foco em privacidade agressiva, baixo consumo de RAM/CPU.
</p>

---

## Principais Recursos

### Privacidade e Segurança (Escudos Obstruct)
- **Escudos configuráveis**: bloqueio nativo de rastreadores, anúncios, scripts de terceiros e cookies de terceiros, com lista de bloqueio por aba em tempo real.
- **Anti-Social Embeds & Filtros Customizados**: bloqueia incorporações de rastreamento de terceiros (Facebook, X/Twitter, LinkedIn), filtros regionais (BR), banners intrusivos (CMP) e permite regras próprias por domínio/subdomínio.
- **HTTPS Obrigatório e De-AMP**: atualiza conexões `http://` para `https://` automaticamente (alertando sites sem criptografia), converte URLs AMP para a página original do editor e remove parâmetros/redirecionamentos de rastreamento.
- **Proteção contra Fingerprinting e WebRTC**: mitigação para canvas, WebGL, áudio, preferência de idioma e políticas granulares de exposição de IP via WebRTC.
- **Bloqueio ao Windows Recall**: aplica na janela principal (configurável) para impedir capturas automáticas de tela pelo sistema.
- **Proteção de Navegação e Downloads**: detecção de domínios internacionais suspeitos (Punycode), bloqueio de esquemas externos silenciosos, confirmação para pop-ups e bloqueio preventivo de arquivos executáveis potencialmente perigosos.
- **Guia Anônima e Abas Tor / SOCKS5**: botões dedicados na barra superior para isolar cookies/sessão ou rotear abas via proxy local Tor/SOCKS5, com bloqueio opcional de endereços `.onion` fora de janelas Tor.
- 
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
