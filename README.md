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
- **Escudos configuráveis**: bloqueio nativo de rastreadores, anúncios da web e do YouTube.
- **Anti-Social Embeds & Filtros Customizados**
- **HTTPS Obrigatório e De-AMP**
- **Proteção contra Fingerprinting e WebRTC**: mitigação para canvas, WebGL, áudio, preferência de idioma e políticas granulares de exposição de IP via WebRTC.
- **Bloqueio ao Windows Recall**
- **Proteção de Navegação e Downloads**: detecção de domínios internacionais suspeitos (Punycode), bloqueio de esquemas externos silenciosos, confirmação para pop-ups e bloqueio preventivo de arquivos executáveis potencialmente perigosos.
- **Guia Anônima e Abas Tor / SOCKS5**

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
