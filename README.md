<p align="center">
  <img src="assets/obstruct-256.png" alt="Logo Obstruct (Ouroboros)" width="112" />
</p>

<h1 align="center">Obstruct</h1>

<p align="center">
  Navegador Windows nativo em <strong>Rust</strong>, projetado com foco em privacidade agressiva e baixo consumo de RAM e CPU.
</p>

---

## Download

As versões compiladas para Windows 64-bit (<strong>Instalador</strong> e <strong>Versão Portátil .zip</strong>) estão disponíveis na seção [**Releases**](https://github.com/Gartuja/Obstruct/releases).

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
- **Uso real de RAM e Modo Eco na barra**: mede a memória física (*Private Working Set*) usada pelo navegador em relação à RAM total do computador, reduz atualizações desnecessárias da interface, descarta caches ociosos de forma agressiva e permite hibernar abas inativas (`Ctrl+Shift+E`).
- **Teste de Velocidade de 10 segundos (`obstruct://speedtest`)**: disponível em *Escudos > Ações Rápidas*, executa medição contínua por 10 segundos (Ping médio, Jitter, Download e Upload) e exibe um resumo da qualidade média do sinal, sem anúncios ou scripts de rastreamento.
- **Páginas internas**: `obstruct://newtab`, `obstruct://speedtest`, `obstruct://bookmarks`, `obstruct://downloads`, `obstruct://history` e `obstruct://settings`.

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
