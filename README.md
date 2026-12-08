<p align="center">
  <img src="assets/obstruct-256.png" alt="Logo Obstruct (Ouroboros)" width="112" />
</p>

<h1 align="center">Obstruct</h1>

<p align="center">
  Navegador nativo para <strong>Windows e Linux</strong> em <strong>Rust</strong>, projetado com foco em privacidade agressiva e baixo consumo de RAM e CPU.
</p>

---

## Download

As versões compiladas para **Windows 64-bit** (`Setup.exe` e `Portable-win64.zip`) e **Linux x86_64** (`.deb` e `.tar.gz`) estão disponíveis na seção [**Releases**](https://github.com/Gartuja/Obstruct/releases).

---

## Principais Recursos

### Privacidade e Segurança (Escudos Obstruct)
- **Escudos configuráveis**: bloqueio nativo de rastreadores, anúncios da web e do YouTube (pré-roll, mid-roll, banners e cards patrocinados), scripts de terceiros e cookies de terceiros, com lista de bloqueio por aba em tempo real.
- **Anti-Social Embeds & Filtros Customizados**: bloqueia incorporações de rastreamento de terceiros (Facebook, X/Twitter, LinkedIn), filtros regionais (BR), banners intrusivos (CMP) e permite regras próprias por domínio/subdomínio.
- **HTTPS Obrigatório e De-AMP**: atualiza conexões `http://` para `https://` automaticamente (alertando sites sem criptografia), converte URLs AMP para a página original do editor e remove parâmetros/redirecionamentos de rastreamento.
- **Proteção contra Fingerprinting e WebRTC**: mitigação para canvas, WebGL, áudio, preferência de idioma e políticas granulares de exposição de IP via WebRTC.
- **Bloqueio ao Windows Recall**: impede capturas automáticas de tela da janela pelo sistema (configurável).
- **Proteção de Navegação e Downloads**: detecção de domínios internacionais suspeitos (Punycode), bloqueio de esquemas externos silenciosos, confirmação para pop-ups e bloqueio preventivo de arquivos executáveis potencialmente perigosos.
- **Guia Anônima e Abas Tor / SOCKS5**: botões dedicados na barra superior para isolar cookies/sessão ou rotear abas via Tor/SOCKS5. Links `.onion` abrem em janelas Tor com detecção automática de proxy (`9050`/`9150`), inicialização automática de `tor.exe` local ou instalação assistida do motor oficial Tor.

### Interface Limpa e Ferramentas Integradas
- **Janela limpa sem barra superior separada**: controles de minimizar, maximizar e fechar integrados à direita da barra de guias; fechar a última guia encerra o navegador diretamente.
- **Aparência e customização (em Configurações)**: escolha de tema (Escuro/Claro), papel de parede na Página Inicial, relógio digital local, guias verticais ou horizontais roláveis, largura mínima das guias, ocultamento do botão fechar, clique do meio para fechar, modo de prévia ao passar o cursor (com memória por guia), silenciamento por guia e barra lateral posicionável à esquerda ou direita (sempre visível ou ao passar o mouse).
- **Áudio contínuo e guias preservadas**: guias reproduzindo música ou vídeos (como YouTube) continuam tocando sem interrupção ao alternar de guia; abrir *Configurações*, *Downloads*, *Favoritos*, *Histórico* ou *Teste de Velocidade* a partir de um site abre em uma guia dedicada sem substituir a página aberta, mantendo histórico de **Voltar** / **Avançar** entre páginas internas e sites.
- **Histórico completo (`obstruct://history`) e Pesquisas Salvas**: busca em tempo real no histórico agrupado por data, seleção múltipla, menu por item (*Mais deste site*, *Abrir em nova guia*, *Abrir em guia anônima*, *Remover*), aba funcional de **Guias fechadas recentemente** e atalho direto para **Excluir dados de navegação**. Tanto a barra superior quanto a pesquisa da Página Inicial exibem as últimas pesquisas com remoção individual pelo botão `X`.
- **Downloads recentes e histórico completo (`obstruct://downloads`)**: clicar no ícone de downloads abre um popover flutuante leve sobre a janela sem deslocar o conteúdo da página (0 MB de RAM extra quando fechado), com abertura direta, estado de arquivo excluído e acesso ao histórico completo (`De https://...`, copiar link, abrir pasta e remover item).
- **Extensões e Chrome Web Store (`obstruct://extensions`)**: suporte a instalação direta pela **Chrome Web Store** (`chromewebstore.google.com` ou por URL/ID de 32 caracteres), pacotes `.crx` (CRX2/CRX3) e `.zip` ou pastas descompactadas, além de menu rápido de extensões na barra de ferramentas, execução de popups/opções em ambiente Chromium WebView2 no Windows, injeção de content scripts/CSS no Linux e isolamento de guias anônimas e Tor.
- **Uso real de RAM e Modo Eco na barra**: mede a memória física (*Private Working Set* no Windows / `/proc` no Linux) usada pelo navegador em relação à RAM total do computador, ignora atualizações idênticas da interface para economizar CPU, limita caches/renders ociosos (`MemoryPressureSettings` no Linux) e permite hibernar abas inativas (`Ctrl+Shift+E`).
- **Teste de Velocidade de 10 segundos (`obstruct://speedtest`)**: disponível em *Escudos > Ações Rápidas*, executa medição contínua por 10 segundos (Ping médio, Jitter, Download e Upload) e exibe um resumo da qualidade média do sinal, sem anúncios ou scripts de rastreamento.
- **Páginas internas**: `obstruct://newtab`, `obstruct://extensions`, `obstruct://speedtest`, `obstruct://bookmarks`, `obstruct://downloads`, `obstruct://history` e `obstruct://settings`.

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
