# Obscure Desktop — Plano do projeto

> Cliente Linux **moderno, simples e bonito** para o motor **Xray-core**, escrito em **Rust + GTK4 + libadwaita**.
> Referência do que NÃO queremos: Throne (Qt, dezenas de opções técnicas, core setuid root).
> Referência do que queremos: Hiddify (um botão Conectar), Snapshot/Loupe (visual GNOME), oxidom (GUI sem root).
>
> Pesquisa feita em 2026-09-19. Este documento é a fonte de verdade das decisões; atualize-o quando algo mudar.

---

## 1. Identidade

| Item | Decisão |
|---|---|
| Nome | **Obscure** (exibido) / repositório `Obscure-Desktop` |
| App ID | `io.github.talesam.Obscure` (reverse-DNS aceito pelo Flathub sem precisar de domínio próprio; trocar antes do primeiro commit se preferir outro) |
| Binário | `obscure` |
| Licença | **GPL-3.0-or-later** (padrão do ecossistema GNOME; como o Xray roda em processo separado, não há contaminação de licença em nenhuma direção) |
| Idioma padrão | **Inglês como idioma-fonte** (msgid) e traduções gettext para 28 idiomas: bg, cs, da, de, el, es, et, fi, fr, he, hr, hu, is, it, ja, ko, nl, nb, pl, pt, pt_BR, ro, ru, sk, sv, tr, uk, zh (decisão de 2026-09-20; `nb` substitui `no` e `zh` cobre zh_CN/zh_TW por fallback do gettext) |
| Slogan | "Conecte-se. Só isso." |

Princípios de UX (inegociáveis):
1. **Tela principal sem jargão.** Nada de "REALITY", "XTLS-Vision", "SNI", "outbound" na tela inicial. Isso fica em *Avançado*.
2. **Um botão.** Conectar/Desconectar é a ação central. Tudo o mais é secundário.
3. **Funciona sem root.** A GUI nunca roda privilegiada. Modo padrão é proxy de sistema. TUN é opcional e pede permissão pelo polkit, de novo a cada atualização do motor.
4. **Nunca deixa o sistema quebrado.** Proxy de sistema é restaurado ao sair, ao travar e no próximo início (estado anterior salvo em disco).
5. **Erros em português humano.** "O servidor não respondeu" em vez de stack trace do Xray. Log bruto disponível, mas escondido.
6. **Adaptativo.** Funciona de 360 px a 4K (AdwBreakpoint), tema claro/escuro/accent do sistema.

---

## 2. Stack (versões verificadas em 2026-09-19)

### 2.1 Ambiente local
- GTK 4.22.4, libadwaita 1.9.3, blueprint-compiler 0.22.2, meson 1.12, rustc 1.98.1, polkit 127.
- Flathub: `org.gnome.Platform//50` e `//51` disponíveis; `org.freedesktop.Sdk.Extension.rust-stable//26.08`.
- sing-box 1.14 em `extra` (não usaremos; ver §4.3). Xray **não** está nos repositórios oficiais do Arch → o app baixa o core sozinho.

### 2.2 Crates principais
```toml
[dependencies]
gtk  = { package = "gtk4",       version = "0.11", features = ["v4_22"] }   # 0.11.4
adw  = { package = "libadwaita", version = "0.9",  features = ["v1_9"] }    # 0.9.2
glib = "0.22"; gio = "0.22"
tokio = { version = "1", features = ["rt-multi-thread", "process", "sync", "time", "io-util"] }
async-channel = "2"
serde = { version = "1", features = ["derive"] }; serde_json = "1"
reqwest = { version = "0.13", default-features = false, features = ["rustls-no-provider", "json", "stream"] }  # + rustls 0.23 com provider ring (evita aws-lc/cmake)
tonic = "0.14"; prost = "0.14"           # gRPC StatsService do Xray (build: tonic-build)
url = "2"; base64 = "0.22"; percent-encoding = "2"; uuid = "1"
tracing = "0.1"; tracing-subscriber = "0.3"
gettext-rs = { version = "0.8", features = ["gettext-system"] }
ashpd = { version = "0.13", features = ["gtk4", "tokio"] }   # portais: Background/autostart, Screenshot (QR)
oo7 = "0.6"                                                  # segredos (Secret Service / portal)
zbus = { version = "5", features = ["tokio"] }              # D-Bus (KDE reparse, helper TUN)
ksni = "0.3"                                                 # tray SNI (opcional; GNOME exige extensão)
qrcode = "0.14"; rqrr = "0.11"; image = "0.25"              # gerar / ler QR
sha2 = "0.10"; zip = "2"                                     # verificar e extrair Xray
```
Sem crate maduro para config Xray tipada ou `subscription-userinfo`: código próprio em `obscure-core`.
`vpn-link-serde 0.1.5` (MIT) serve de referência para o parser de links, mas escrevemos o nosso (controle total + testes).

### 2.3 Arquitetura de UI: gtk-rs puro + composite templates + Blueprint
Descartado Relm4 (camada extra, macro própria, atraso em relação ao gtk-rs). Padrão usado por Fractal, Loupe, Snapshot:
- `glib::wrapper!` + `#[derive(glib::Properties)]` + `#[template(resource=…)]` + `#[template_callback]`.
- UI declarativa em `.blp` → `.ui` via meson; CSS em `style.css` com `@media (prefers-color-scheme: dark)`.
- Estado em GObjects (`ServerObject`, `SubscriptionObject`, `TrafficStats`) dentro de `gio::ListStore`; `gtk::ListView` + `BuilderListItemFactory`; `FilterListModel`/`SortListModel` para busca e ordenação por latência.
- Preferências em `gio::Settings` (gschema) com `bind()`.
- Async: tudo que toca UI em `glib::spawn_future_local`; I/O (processo do Xray, HTTP, gRPC) num runtime **tokio** em thread própria; ponte por `async-channel`.

### 2.4 Widgets libadwaita que vamos usar (e para quê)
| Widget | Uso no Obscure |
|---|---|
| `AdwNavigationSplitView` + `AdwSidebar` (1.9) | Sidebar de servidores/grupos, colapsa em telas estreitas |
| `AdwBreakpoint` / `AdwMultiLayoutView` | Layout adaptativo |
| `AdwToolbarView` | Header + barra inferior de estatísticas |
| `AdwStatusPage` + botão `.circular.suggested-action` ~128 px | Hero "Conectar" (modelo: Snapshot) |
| `AdwSpinner` | Estado "conectando" |
| `AdwToggleGroup` (1.7) | Modo de rota: Tudo / Inteligente / Só bloqueados |
| `AdwBottomSheet` (1.6) | Painel de log e de detalhes do servidor |
| `AdwDialog` + `AdwEntryRow` | Importar link / assinatura |
| `AdwAlertDialog` | Confirmações (remover, conceder permissão TUN) |
| `AdwPreferencesDialog` | Configurações (com busca, 1.9) |
| `AdwToast` | Feedback (importado, copiado, erro) |
| `AdwWrapBox` (1.7) | Chips de protocolo/transporte no detalhe |
| `AdwShortcutsDialog` (1.8) | Atalhos |
| `AdwAboutDialog` | Sobre |

---

## 3. Arquitetura do sistema

```
┌──────────────────────────────────────────────────────────────┐
│  obscure (GTK4/libadwaita, sem privilégios)                  │
│   ui/ ── ViewModel (GObjects) ── obscure-core (lib Rust)     │
│                                     │  tokio thread          │
│        ┌────────────────────────────┼─────────────────────┐  │
│        │ CoreManager: baixa/verifica/atualiza o Xray       │  │
│        │ ConfigBuilder: Perfil → config.json               │  │
│        │ Supervisor: spawn `xray run -c` + stdout/stderr   │  │
│        │ Stats: gRPC StatsService (tonic) a cada 1 s       │  │
│        │ SysProxy: gsettings (gio) + kioslaverc + D-Bus    │  │
│        │ Subscriptions: HTTP + base64 + userinfo           │  │
│        │ Latency: TCP handshake / URL test via SOCKS       │  │
│        └───────────────────────────────────────────────────┘  │
└──────────────┬─────────────────────────────┬─────────────────┘
               │ subprocess + gRPC 127.0.0.1 │ D-Bus (fase TUN)
      ┌────────▼────────┐          ┌─────────▼───────────────┐
      │ xray (MPL/GPL)  │          │ obscure-helper (root via │
      │ ~/.local/share/ │          │ polkit): setcap / TUN fd │
      │ obscure/core/   │          └─────────────────────────┘
      └─────────────────┘
```

### 3.1 Workspace Cargo
```
Obscure-Desktop/
├── Cargo.toml                 # workspace
├── meson.build / meson_options.txt
├── build-aux/
│   ├── io.github.talesam.Obscure.Devel.json   # Flatpak manifest (GNOME 50 → 51)
│   ├── cargo-sources.json                     # flatpak-cargo-generator
│   └── dist-vendor.sh
├── crates/
│   ├── obscure-core/          # lib pura, sem GTK: links, subs, config, supervisor, stats, sysproxy
│   ├── obscure-helper/        # binário privilegiado mínimo (fase 4)
│   └── obscure-app/           # GTK app (main.rs, application.rs, window.rs, ui/*.rs, ui/*.blp)
├── data/
│   ├── icons/hicolor/{scalable,symbolic}/apps/
│   ├── resources/ (style.css, gresource.xml)
│   ├── io.github.talesam.Obscure.desktop.in.in
│   ├── io.github.talesam.Obscure.metainfo.xml.in.in
│   ├── io.github.talesam.Obscure.gschema.xml.in
│   └── io.github.talesam.Obscure.policy.in       # polkit (fase 4)
├── po/  (POTFILES.in, LINGUAS, pt_BR.po, en.po)
├── pkgbuild/PKGBUILD                      # padrão BigCommunity (pkgver por data, usado pelo CI/CD)
├── docs/PLANO.md  (este)
└── .github/workflows/ (ci.yml: fmt+clippy+test; flatpak.yml)
```
`obscure-core` não depende de GTK: testável com `cargo test`, reutilizável numa CLI (`obscure-cli`) no futuro.

### 3.2 Dados em disco (XDG, compatível com Flatpak)
- `~/.config/obscure/profiles.json` — perfis, grupos, assinaturas (serde; migração por campo `version`).
- `~/.local/share/obscure/core/{xray, geoip.dat, geosite.dat, VERSION}` — core baixado, SHA-256 verificado via `.dgst`.
- `~/.local/share/obscure/state.json` — proxy de sistema anterior (para restauração).
- Segredos (senhas de assinatura com auth) → `oo7`.

### 3.3 Gerenciamento do Xray-core
- Versionamento por data. **Decisão (2026-09-25): usar sempre a release mais nova, pré-releases incluídas.** O Xray publica seu fluxo normal como pré-release e raramente promove uma estável (a "latest" v26.3.27 tinha 6 meses e não fazia rotas do `tun` no Linux). Checagem 1×/dia (`prepare_upgrade`), nova tentativa 1 h após falha. Sem toggle de canal.
- **Atualização sem risco (decisão de 2026-12-22):** conectar usa na hora o core instalado; a release nova é baixada em segundo plano para `core/next/` e a conexão seguinte a adota (`adopt_upgrade`, por rename) só se ela aceitar a configuração em uso (`run -test`). Recusada, é apagada e a versão fica em `core/refused` para não ser baixada de novo. Se o core instalado também recusa, a culpa é da configuração e a nova continua esperando. Só a saída com código 23, que o Xray usa para uma configuração inválida, é recusa: qualquer outro código (2 na falta de memória), um sinal, o limite de 20 s ou um erro de E/S deixam a nova esperando e a conexão segue com a instalada. O diretório do core e o binário são 0700.
- Download da release mais nova entre as 10 últimas de `https://api.github.com/repos/XTLS/Xray-core/releases` → asset `Xray-linux-64.zip` (x86_64) / `Xray-linux-arm64-v8a.zip` (aarch64) + `.dgst`. Verificar SHA-256 antes de extrair.
- Geo: `Loyalsoldier/v2ray-rules-dat` (`geoip.dat`, `geosite.dat`, releases diárias) via `releases/latest/download/…` + `.sha256sum`. Checagem 1×/dia.
- Execução: `xray run -c <config>` com `XRAY_LOCATION_ASSET` apontando para o dir de dados. Validação prévia com `xray run -test`. Stdout/stderr lidos em stream para o painel de log.
- gRPC: `api.listen = 127.0.0.1:<porta aleatória>` com `StatsService` (+ `LoggerService`). Protos vendorizados de `app/stats/command/command.proto` e dependências (`common/serial/typed_message.proto`), compilados com `tonic-build`. Contadores `outbound>>>proxy>>>traffic>>>uplink|downlink`.

### 3.4 Config gerada (modo proxy, padrão)
- Inbound `mixed` em `127.0.0.1:2080` (porta configurável), `udp: true`, sniffing `http,tls,quic`.
- Outbounds `proxy` (do perfil), `direct` (freedom), `block` (blackhole).
- DNS: DoH `https://1.1.1.1/dns-query` por padrão (configurável).
- Rota conforme preset:
  - **Tudo**: tudo → proxy, exceto `geoip:private`.
  - **Inteligente** (padrão): `geoip:private` → direct; `geosite:category-ads-all` → block; resto → proxy.
  - **Só bloqueados**: lista de domínios do usuário → proxy; resto → direct.
- `stats` + `policy.system.statsOutbound*` ligados.
- Sonda: dois inbounds `dokodemo-door` em portas locais livres, com destino fixo (`probe::TARGETS`); a primeira regra os manda ao `proxy`. Sem resposta, a conexão falha.

Suporte de protocolos (fase 1): **VLESS** (raw/ws/grpc/xhttp/httpupgrade; tls/reality; flow vision), **VMess**, **Trojan**, **Shadowsocks** (incl. 2022). Fase 3: WireGuard, Hysteria2 (Xray suporta cliente Hy2), SOCKS/HTTP upstream.

### 3.5 Share links e assinaturas
- Parser próprio, testado com fixtures reais: `vless://` (padrão XTLS #716, inclusive `pbk/sid/spx/fp/sni/alpn/mode/extra/pqv/fm`), `vmess://` (base64 JSON v2rayN), `trojan://`, `ss://` (SIP002 base64url **e** plain percent-encoded para 2022, mais legado base64 inteiro).
- Assinatura: GET com User-Agent `Obscure/<versão> (Linux)`; corpo base64 ou plain, um link por linha; JSON XTLS (#4877) aceito também. Headers: `subscription-userinfo` (upload/download/total/expire), `profile-title`, `profile-update-interval`, `profile-web-page-url`, `support-url`. 301–308 e `moved-permanently-to` atualizam a URL.
- Entrada: colar (Ctrl+V global na janela detecta link/URL no clipboard), diálogo, arquivo `.json`/`.txt`, QR via portal Screenshot (`ashpd` + `rqrr`), deep link `obscure://` e handler de `vless://`, `vmess://`, `trojan://`, `ss://` no `.desktop`.
- Saída: copiar link, mostrar QR (`qrcode` → `gdk::Texture`).

### 3.6 Proxy de sistema (padrão)
- GNOME/Cinnamon/XFCE: `gio::Settings` em `org.gnome.system.proxy{,.http,.https,.socks}` (mode manual, host/port, `ignore-hosts`). **Sem spawn de `gsettings`.**
- KDE: escrever `~/.config/kioslaverc` (`ProxyType=1`, `httpProxy=http://127.0.0.1 2080`, `socksProxy=…`, `NoProxyFor`) via `kwriteconfig6|5` e sinal D-Bus `org.kde.KIO.Scheduler.reparseSlaveConfiguration`.
- **Sempre escrever os dois** (lição Throne #1017). Salvar estado anterior em `state.json`; restaurar em desconectar, no `shutdown` do GApplication e no próximo start se detectar estado sujo (crash).
- Botão "Copiar variáveis de ambiente" (`export http_proxy=…`) para terminais.
- Referência: `sysproxy-rs` (Clash Verge Rev).

### 3.7 Modo TUN (Avançado, fase 4)
- Usar o **inbound `tun` nativo do Xray**: `gateway`, `autoSystemRoutingTable: ["0.0.0.0/0","::/0"]`, `autoOutboundsInterface: "auto"`. Dispensa sing-box e tun2socks. **Atenção: endereço e rotas automáticos no Linux só existem a partir do v26.7.11** (`ensure_tun_capable` garante isso; versões antigas só criam a interface). O próprio Xray completa o handshake TCP das conexões do túnel, então "conectado" só vale quando um servidor TLS público devolve bytes (`probe::TARGETS`, ver 3.4). Gateway em 198.18.0.1/30 (faixa de benchmark, RFC 2544) para não colidir com as bridges 172.x do Docker.
- Privilégio, em dois níveis:
  1. **Simples (primeiro):** botão "Conceder permissão" → `pkexec obscure-helper grant-tun <xray>` (cap_net_admin, cap_net_raw e cap_net_bind_service) com arquivo `.policy` próprio. Reaplicado automaticamente após atualizar o core. Funciona em instalação nativa (Arch/AUR).
  2. **Robusto (depois):** `obscure-helper` como serviço D-Bus de sistema ativado por polkit, que abre `/dev/net/tun`, configura rotas e passa o fd via `XRAY_TUN_FD`. É o único caminho viável para Flatpak (via `flatpak-spawn --host` ou serviço pré-instalado) e AppImage (`nosuid`).
- Nunca setuid root (Throne). Nunca rodar a GUI como root (Hiddify).
- Regra de UI: TUN e Proxy de sistema são **um seletor** ("Como aplicar: Proxy de sistema | Túnel (todo o tráfego)"), não dois toggles independentes que conflitam.

### 3.8 Latência
- Teste rápido: TCP handshake até `host:port` (ms), colorido verde < 150, amarelo < 400, vermelho acima; sem tocar no Xray.
- Teste real (opcional, "Testar conexão"): sobe instância temporária do Xray com inbound socks em porta aleatória e faz `HEAD https://www.gstatic.com/generate_204` via `reqwest::Proxy`.
- "Testar todos" com concorrência limitada (8; 64 no Automático, que para 500 ms depois da primeira resposta e pergunta a até 3 servidores, do ping mais rápido ao mais lento), ordenação por resultado, "Auto: melhor servidor" como perfil virtual.

### 3.9 Tray, autostart, notificações
- Tray via `ksni` (SNI), **opcional** e desligado se não houver host SNI (GNOME sem extensão). Ícone espelha estado; menu: Conectar/Desconectar, trocar servidor, Sair.
- Autostart via portal Background (`ashpd`), com flag `--start-minimized`/`--connect`.
- Notificações via `gio::Notification` (funciona em Flatpak).
- Single-instance pelo próprio GApplication (`HANDLES_OPEN` para links; `HANDLES_COMMAND_LINE` para os da linha de comando, que o `GFile` alteraria).

---

## 4. Decisões e alternativas descartadas

| Decisão | Alternativa descartada | Motivo |
|---|---|---|
| gtk-rs puro + Blueprint | Relm4 | Sem camada extra; padrão GNOME; docs 1:1 |
| Xray como **subprocesso** | Embutir via FFI/cgo | Licença limpa, atualização independente, crash isolado |
| TUN nativo do Xray | sing-box (Throne), tun2socks, hev-socks5-tunnel | Um binário só; sing-box tem cláusula de marca e é GPL; menos peças |
| setcap via pkexec → depois helper D-Bus | setuid root (Throne), rodar como root (Hiddify), senha em campo (v2rayN) | Segurança e UX |
| JSON próprio em `~/.config` | SQLite (Throne) | Volume pequeno; diff legível; backup trivial |
| Proxy de sistema como padrão | TUN como padrão | Não exige privilégio; funciona em Flatpak |
| GPL-3.0-or-later | MIT | Coerência GNOME; permite estudar ideias de Throne (sem copiar código) |

---

## 5. Roadmap por fases

### Fase 0 — Esqueleto (1 semana) — **concluída em 2026-09-19**
- [x] Workspace Cargo + meson + Blueprint (base: gtk-rust-template do GNOME World, adaptado para workspace).
- [x] `AdwApplicationWindow` vazia com `AdwToolbarView`, about dialog, gschema, `.desktop`, metainfo, ícone provisório.
- [x] Flatpak manifest Devel (GNOME 50; migrar para 51 assim que a imagem CI existir), `cargo-sources.json`.
- [x] CI: `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`, build Flatpak.
- [x] `README.md`, `CONTRIBUTING.md`, `LICENSE`, `.editorconfig`, hook pre-commit.
**Critério:** `meson setup build && meson compile -C build && ./build/…/obscure` abre a janela; Flatpak builda.
Verificado localmente: janela abre, `meson test` (4/4), `cargo test`, `cargo clippy -D warnings` e `cargo fmt --check` passam. O build Flatpak só foi validado com `flatpak-builder-lint` (ver §8).

### Fase 1 — obscure-core (2 semanas) — **concluída em 2026-09-20**
- [x] `links.rs`: parse/serialize vless/vmess/trojan/ss + testes com fixtures.
- [x] `profile.rs`: modelo de dados (Profile, Group, Subscription) + persistência versionada. *(grupos/assinaturas ficam para a Fase 3)*
- [x] `config.rs`: Profile + RoutePreset → `config.json` (usa `serde_json::json!`); testes de asserção.
- [x] `core_manager.rs`: detectar arquitetura, baixar, verificar `.dgst`, extrair, atualizar; geo data (diária, Loyalsoldier + `.sha256sum`).
- [x] `supervisor.rs`: spawn/kill do Xray, `-test` antes de subir, stream de log, `RestartPolicy` com backoff (máx. 3; o app reinicia sozinho).
- [x] `stats.rs`: tonic client do `StatsService` (mensagens prost escritas à mão, sem protoc), polling 1 s, taxa e acumulado.
- [x] `sysproxy.rs`: GNOME + KDE, salvar/restaurar estado.
- [x] `subscription.rs`: fetch, decode, userinfo, intervalo, título, redirecionamento, detecção de YAML Clash. *(UI de assinaturas é Fase 3)*
- [x] `latency.rs`: TCP + URL test + "testar todos" com concorrência limitada. *(UI é Fase 3)*
**Critério:** teste de integração que importa um `vless://`, sobe o Xray, faz um request via SOCKS e lê stats.
**Estado (2026-09-20):** `crates/obscure-core/tests/integration.rs` importa o link, sobe o Xray real, faz requests via SOCKS e HTTP, lê os contadores de tráfego pelo gRPC e mede latência TCP (passou com servidor REALITY real). Critério atendido.

### Fase 2 — UI MVP (2–3 semanas)
- [~] Janela: hero Conectar + linha de tráfego ↑/↓ e total da sessão (feito). *(sidebar com busca/latência e tempo conectado ficam para a Fase 3, junto com grupos)*
  - Estado vazio (sem servidor): o hero mostra **"Adicionar servidor"**, nunca "Conectar". O botão Conectar só existe quando há pelo menos um servidor (já aplicado no esqueleto da Fase 0).
- [x] Importar: colar (Ctrl+V), diálogo com validação ao vivo, arquivo (`.txt`/`.json`) e handler de URL scheme (`vless://` etc. via `HANDLES_OPEN` + `MimeType` no .desktop). Toast de resultado.
- [x] Detalhe do servidor em diálogo: nome editável, chips (protocolo, transporte, segurança), QR (`qrcode` → PNG → `gdk::Texture`), copiar link, remover com confirmação.
- [x] Seletor "Como aplicar" (Proxy do sistema padrão, Só proxy local, Túnel desativado) e preset de rota "O que passa pela conexão" (Inteligente / Tudo). *("Só listados" precisa do editor de domínios da Fase 4)*
- [x] Painel de log (diálogo monoespaçado ao vivo, copiar, limpar). *(filtro por nível pendente)*
- [x] Erros humanizados (`humanize.rs`).
- [x] Primeiro uso: o core é baixado no primeiro Conectar, com barra de progresso e SHA-256 verificado.
- [x] Preferências: porta local, DNS (DoH), canal do core (pré-release), continuar em segundo plano. *(iniciar minimizado e autostart ficam com o portal Background, Fase 3)*
**Critério:** uma pessoa leiga cola um link e conecta em < 30 s sem ler nada.
**Estado (2026-09-20):** fluxo principal completo e testado. Pendências da fase: sidebar/busca, filtro de nível no log, "Só listados".

### Fase 3 — Assinaturas e conforto (2 semanas) — **concluída em 2026-09-20** (exceto Hysteria2)
- [x] Grupos = assinaturas com auto-update (intervalo do servidor ou 24 h, checado ao abrir), barra de tráfego e data de expiração quando houver `userinfo`; atualizar/remover na tela; seleção preservada por id estável.
- [x] "Testar todos" (badge colorido por servidor) + "Automático: servidor mais rápido" (testa ao conectar e escolhe).
- [x] Tray (ksni): ícone simbólico (`-symbolic` / `-connected-symbolic`, recolorido pelo tema), menu Mostrar/Conectar/Sair, app segue vivo ao fechar a janela (preferência "Continuar em segundo plano", desativada sem host SNI). *(feito em 2026-09-20)*
- [x] Notificações (`gio::Notification`: falhas sempre; conectado só com a janela oculta) + autostart pelo portal Background com `--start-minimized` + "Conectar ao iniciar".
- [x] Importar por QR code: imagem (arquivo ou colar imagem), pela tela (portal Screenshot + `rqrr`); QR do servidor no detalhe.
- [x] Protocolos extras: WireGuard (`wireguard://`), SOCKS (`socks://`) e HTTP upstream (config). **Hysteria2 fora**: o Xray 26.3.27 não aceita outbound `hysteria2` (verificado com `xray run -test`); reavaliar quando o core suportar.
- [x] i18n (inglês + 28 idiomas), `AdwShortcutsDialog`.

### Fase 4 — TUN e Avançado (2 semanas) — **concluída em 2026-09-21** (túnel real pendente de teste manual)
- [x] Seletor "Túnel" ativo. A permissão é pedida automaticamente ao conectar: `pkexec obscure-helper grant-tun <xray>` com `io.github.talesam.Obscure.policy` (ação `grant-tun`, `exec.path` fixo no helper). O helper valida o caminho (`…/obscure/core/xray`, arquivo regular, sem symlink) antes do `setcap`.
- [x] Capabilities lidas direto do xattr `security.capability` a cada conexão em modo túnel (um update do core troca o binário e perde as caps → pede de novo). `nosuid` detectado via `/proc/self/mounts` com mensagem própria.
- [x] Preferências → Avançado: regras de rota (domínio/IP-CIDR/geosite/geoip → servidor/direto/bloquear, avaliadas antes do preset), editor do JSON do motor com `xray run -test` (validar, usar como override, voltar ao automático), atalho global via portal GlobalShortcuts. Portas já estavam em Conexão.
- [x] Protótipo do `obscure-helper --dbus`: serviço de sistema `io.github.talesam.Obscure.Helper` com `GrantTun(path)` autorizado por `CheckAuthorization` do polkit; arquivos `.service`, `system.d/*.conf` e unit systemd ficam em `data/`, **sem instalação pelo meson**: nenhum cliente os usa até o Flatpak (Fase 5). A ação do polkit usada pelo `pkexec` é instalada.

### Fase 5 — Distribuição (1 semana)
- [~] Ícone final (escudo-prisma, feito em 2026-09-20) + simbólico; faltam screenshots e metainfo completo (releases).
- [ ] Flathub (modo proxy) — verificar com `flatpak-builder-lint`. Em 2026-09-21 o lint acusa `finish-args-dconf-talk-name`, `finish-args-direct-dconf-path` (proxy de sistema GNOME via GSettings) e `finish-args-flatpak-spawn-access` (kwriteconfig6 do KDE + pkexec do helper): pedir exceção no Flathub ou usar o `obscure-helper` D-Bus (`--system-talk-name=io.github.talesam.Obscure.Helper`, já no manifest) e um portal/serviço para o proxy.
- [~] Arch: `pkgbuild/PKGBUILD` (padrão BigCommunity, versão por data, usado pelo CI/CD) com cargo + meson e `options=(!lto)`; publicação no AUR pendente.
- [ ] Release GitHub com tarball vendorizado.

---

## 6. Riscos e mitigação

| Risco | Mitigação |
|---|---|
| Xray muda formato de share link/config | Parser tolerante + testes com fixtures; canal estável por padrão |
| GNOME sem tray | Tray opcional; estado visível na janela; notificações |
| Flatpak sem TUN | TUN só nativo até o helper existir; texto claro na UI |
| Painéis devolvendo YAML Clash por UA | UA reconhecível + fallback: detectar YAML e avisar |
| Proxy de sistema "preso" após crash | `state.json` + restauração no próximo start |
| Licença GPL do binário Xray (sing dep) | Subprocesso baixado em runtime com hash; aviso em Sobre |

---

## 7. Referências
- Xray-core: https://github.com/XTLS/Xray-core · docs https://xtls.github.io/en/config/ · TUN https://xtls.github.io/en/config/inbounds/tun.html · share link https://github.com/XTLS/Xray-core/discussions/716 · assinatura https://github.com/XTLS/Xray-core/discussions/4877
- Geo: https://github.com/Loyalsoldier/v2ray-rules-dat
- gtk4-rs https://gtk-rs.org/gtk4-rs/stable/latest/book/ · libadwaita NEWS https://gitlab.gnome.org/GNOME/libadwaita/-/blob/main/NEWS · libadwaita 1.9 https://nyaa.place/blog/libadwaita-1-9/
- Template: https://gitlab.gnome.org/World/Rust/gtk-rust-template · Flatpak cargo: https://github.com/flatpak/flatpak-builder-tools/tree/master/cargo · CI: https://github.com/flatpak/flatpak-github-actions
- HIG: https://developer.gnome.org/hig/ · Workbench: https://github.com/workbenchdev/Workbench
- Apps de referência: Snapshot, Loupe, Fractal, Authenticator (GNOME World)
- Concorrentes: Throne https://github.com/throneproj/Throne · oxidom https://github.com/keepinfov/oxidom · v2ray-rs https://github.com/victorzhuk/v2ray-rs · sysproxy-rs https://github.com/clash-verge-rev/sysproxy-rs

---

## 8. Registro de progresso e pendências

### Revisão geral 2026-12-22 (o que mudou para quem usa)
- **Conexão:** "Conectado" só com servidor que responde (bloco seguinte). Porta local ocupada é
  avisada antes de iniciar o motor. Ao desconectar, os ajustes de proxy que a pessoa mudou no meio
  do caminho ficam como ela deixou.
- **Motor:** a versão nova é baixada em segundo plano e só substitui a que funciona depois de aceitar
  a configuração. Uma versão recusada espera a próxima do Xray; o modo túnel a tenta de novo. Outras
  contas do computador não leem nem executam o motor.
- **Servidores e assinaturas:** o servidor escolhido e o nome dado pela pessoa sobrevivem quando o
  painel muda as configurações (endereço, credencial e nome comparados). Nomes vindos de fora são
  limpos e limitados a 100 caracteres. Entrada ilegível sai sozinha, com aviso e cópia do arquivo.
  Links que o Xray não consegue usar são recusados na importação.
- **DNS:** só `https://` é aceito. Um endereço antigo sem `https://` é mantido e marcado em vermelho.
- **Janela:** falhas ficam na tela até serem lidas, cada linha e estado tem nome para leitor de tela,
  e uma configuração personalizada em vigor aparece num aviso, com volta ao automático e "Desfazer".
- **Diálogos:** cabem em 360 px e com texto 1,5×. "Adicionar servidor" diz quando deixa de fora um
  endereço da web colado com links, e Tab sai do campo. Renomear atualiza título, QR code e link.
  Retomar "Conexões ao vivo" mostra o que passou durante a pausa, com cores do tema (contraste mínimo
  medido: 5,6:1, claro e escuro). Log vazio não entra no texto copiado.
- **Editor do motor:** exige um inbound na porta local (`config::listens_on`), avisa antes de descartar
  alterações e "Voltar ao automático" pode ser desfeito por 20 s.
- **Linha de comando e pacote:** `--version`; log em stderr. O PKGBUILD depende de `polkit` (`pkexec`) e
  compila e testa sem rede depois do `prepare()`.
- **Pendente de teste manual:** túnel real com senha, proxy em sessões reais do KDE e do GNOME,
  portais reais (atalho global, QR pela tela, autostart) e o pacote com `makepkg` em chroot limpo.
- **Pendente:** 35 mensagens novas ou alteradas só em inglês e pt_BR; faltam nos outros 27 catálogos.
- **Pendente (antes do Flatpak):** `gio::Settings` é usado em threads auxiliares, e o backend keyfile do
  GLib, usado sem dconf, não suporta isso: o app pode fechar ou deixar o proxy ligado. A parte do GNOME
  deve ir para o contexto principal.
- **Limite conhecido:** trocar a porta local em Preferências não confere uma configuração
  personalizada já salva; se ela escuta em outra porta, a conexão falha por tempo esgotado.
- **Limite conhecido:** com texto 1,5× em 360 px, o aviso no topo do editor do motor perde a última
  palavra (o `AdwBanner` mostra no máximo três linhas).

### Conexão só com servidor que responde (2026-12-22)
- Em todos os modos, "Conectado" e o proxy do sistema só vêm depois que um servidor TLS público
  responde através do servidor escolhido (até 15 s). Só o primeiro byte de uma resposta TLS conta: um
  servidor Trojan entrega um cliente desconhecido a uma página web comum. A sonda usa inbounds locais próprios
  (`ConfigOptions::probe_ports`), e a primeira regra de roteamento os manda ao servidor, qualquer
  que seja o preset. Não aparece em "Conexões ao vivo".
- Um dos dois alvos da sonda é um endereço, o outro um nome resolvido pelo servidor: redes que bloqueiam
  servidores DNS públicos ou servidores só com IPv6 ainda respondem.
- "Conectar ao iniciar" tenta de novo com a espera de `RestartPolicy` e recomeça uma vez quando a
  primeira rede aparece, refazendo a escolha do Automático. Qualquer ação da pessoa encerra isso.
- **Queda do motor no proxy do sistema (decisão de 2026-12-22):** o proxy fica durante a primeira
  tentativa de religar. Sem resposta, os ajustes da pessoa voltam, a janela avisa que os sites abrem
  fora da conexão, e o proxy é ligado de novo se outra tentativa funcionar.
- As portas internas são escolhidas logo antes de cada início do motor.
- As estatísticas só são pedidas com a janela visível. Medido com o motor real, conectado e parado:
  janela escondida, app de 7,4 para 0,8 despertares por segundo e motor de 15,2 para 0.
- `Wish`, em `connection.rs`, guarda o último pedido do usuário e é o único que decide o que vem
  depois do fim de uma sessão.
- Um JSON personalizado não passa pela sonda local: no túnel os alvos são sondados direto pela
  rota; nos modos de proxy não há sonda.
- **Pendente:** teste do túnel real com a sonda nova (precisa de senha) e da recusa do atalho global
  num portal de verdade.
- **Limite conhecido:** um link aberto pelo método D-Bus `Open` ainda passa pelo `GFile`, que
  acrescenta "/". O `.desktop` abre pela linha de comando e não é afetado.

### Xray 26.12.22 e proxy preso (2026-12-22)
- O Xray 26.12.22 recusa `settings.vnext`/`settings.servers` nos outbounds VLESS, VMess, Trojan,
  Shadowsocks, SOCKS e HTTP. `config::outbound` gera o formato plano (`address`, `port`… direto em
  `settings`), aceito também pelo 26.11.9.
- Proxy do sistema apontando para a nossa porta com o `state.json` limpo não era desfeito quando a
  conexão falhava. `SysProxy::release_stray` o desliga na abertura e antes de cada conexão no modo
  proxy do sistema, só se nada escuta na porta. `apply` roda fora da preparação cancelável: um
  cancelamento no meio dele competia com o `restore`.
- **Limite conhecido:** `release_stray` só reconhece a porta local atual; uma sobra na porta antiga
  não é desligada depois que o usuário troca a porta.
- **Pendente:** o outbound `blackhole` está obsoleto no 26.12.22 (sucessor: `freedom` com
  `firewall`). Trocar exige garantir a versão mínima do core: um que ignore `firewall` deixaria
  passar o tráfego bloqueado.
- **Pendente:** um JSON personalizado salvo com `vnext`/`servers` continua sendo recusado pelo core.

### Revisão geral 2026-10-10 (itens de prioridade alta corrigidos)
- `links::looks_like_link` entrava em pânico com texto não ASCII (fatiava `&str` no meio de um
  caractere). Assinaturas com linhas em chinês/russo derrubavam o app.
- `profiles.json` ilegível era sobrescrito no próximo save (perda total). Agora é movido para
  `profiles.json.corrupt-<ts>` (`Profiles::load_or_recover`) e a janela mostra um aviso.
- Proxy do sistema: o backup é gravado em `state.json` **antes** de qualquer escrita. Falha do KDE
  com GNOME presente vira aviso; só KDE presente → desfaz e devolve erro. Testes em
  `tests/sysproxy_*.rs` (GSettings em memória + `kwriteconfig6` falso).
- `CoreManager`: timeouts (conexão 10 s, leitura 30 s, API 20 s). Falha ao atualizar com core
  instalado não bloqueia mais a conexão (adia 1 dia) e nunca faz downgrade (`is_upgrade`).
- Modo Automático: "Conectar" com "Testar todos" em andamento deixava a UI presa em "Procurando o
  servidor mais rápido…". Agora quem chega entra na fila do teste em andamento; "Cancelar" volta na
  hora para "Desconectado" e o resultado antigo é ignorado (`auto_attempt`).
- Helper privilegiado: o binário é aberto com `O_NOFOLLOW`, o caminho tem de ser canônico (nenhum
  symlink), o fd é conferido por `/proc/self/fd`, dono = `PKEXEC_UID` (ou o uid do chamador no
  D-Bus) e `nlink == 1`. A capability é gravada pelo fd (`fsetxattr security.capability`, v2),
  sem `setcap`/`getcap` no PATH. Policy: `auth_admin` (não mais `_keep`) e a mensagem mostra
  `$(command_line)`. O app canonicaliza o caminho antes do pkexec (`/home -> /var/home`).
  Verificado em user namespace (`unshare -r`): bytes idênticos aos do `setcap`; symlink no
  diretório e hard link recusados.
- Atalho global: desligar e religar a opção abria outra sessão do portal sem fechar a anterior
  (uma tecla → N `toggle()`). Agora a sessão é fechada ao desligar (e em erro no `bind`) e só uma
  é criada. Verificado com um portal GlobalShortcuts falso em `dbus-run-session`.
- **Pendente de teste manual:** concessão real via pkexec (senha) e proxy num KDE de verdade.
- Itens de prioridade média aplicados em seguida (ver bloco abaixo).

### Revisão geral 2026-10-10 (itens de prioridade média)
- Core/parsing: `write_private` com temporário único (`create_new`, 0600, fsync do diretório);
  também usado por `write_config`. IDs únicos e dedup em `replace_group_servers`/`add_subscription`
  (O(n) com `Hash`). Assinatura: só redirect 301/308 troca a URL, https→http recusado, ≤ 5 saltos,
  corpo ≤ 8 MiB. Query dos links sem `+`→espaço. Endpoint WireGuard IPv6 com colchetes.
  Transportes desconhecidos e esquemas hy2/tuic/ssr viram erro visível. `listed_domains` respeita
  prefixos; regras vazias/CIDR inválido descartadas. `Error::Http` sem URL (token). Aritmética
  saturante e `profile-title` UTF-8.
- Runtime: pidfile `xray.pid` (`<core> <app>`): um Xray órfão (app morto com `kill -9`) é
  encerrado na abertura e antes de cada start, só se o app dono não existir mais e o
  `/proc/<pid>/cmdline` for o nosso binário. Porta ocupada por outro processo não dá mais falso
  "pronto". `latency::url_test` sempre apaga a config. `freedom.domainStrategy` (obsoleto) →
  `sockopt.domainStrategy`.
- App: preparação da sessão cancelável (Cancelar no túnel/pkexec/espera da rota funciona e mata o
  pkexec); proxy restaurado em qualquer saída; pânico do ator não deixa a UI presa; stats com
  timeout. `reconnect` não refaz o teste automático (mantém o servidor escolhido) e mudanças de
  ajuste durante "conectando" reconectam. Bandeja via canal `watch`. Linhas de acesso fora do log
  bruto; diálogos limitados a 1000 linhas e só seguem o fim se o usuário estiver nele; "Limpar"
  limpa o histórico. Porta configurada no "Copiar variáveis" e no tooltip (`%s`).
- Testado na UI (AT-SPI + app isolado em HOME temporário): tooltip/clipboard com a porta 3456,
  reconexão mantendo Alpha com Automático ligado, órfão encerrado após `kill -9`, Cancelar durante
  o pkexec simulado, log bruto sem linhas de acesso, "Limpar" persistente, 1100 conexões → 1000
  linhas.
- Prioridade baixa: aplicada em seguida (ver bloco abaixo).

### Revisão geral 2026-10-10 (itens de prioridade baixa + mais testes)
- **Xray 26.9.9 recusa a configuração inteira com `"allowInsecure": true`** (removido em favor de
  `pinnedPeerCertSha256`/`verifyPeerCertByName`). A chave nunca é emitida; links com
  `allowInsecure=1` passam a verificar o certificado (aviso no log). `pcs`/`vcn`, `pqv`
  (`mldsa65Verify`) e `extra` do XHTTP são suportados. Plugin do Shadowsocks → erro claro.
- Links/config: `Profiles::load` descarta entradas inconsistentes (sem pânico); VMess aceita
  `null`/número/string; SNI usa o `host` do transporte quando o endereço é IP; exportação sem perda
  (ida e volta testada em 39 links); regra do próprio servidor vira `ip:` quando é IP; sem `uot`.
- Runtime: geoip indexado (busca ~2600× mais rápida, idêntica ao algoritmo antigo no arquivo real);
  instalação do core com temporários únicos, fsync, VERSION por último, limite por entrada do zip,
  espera de ETXTBSY; geo com recuo de 1 h após falha; versões com sufixo (`-rc1`) ordenadas;
  `state.json` corrompido vai para quarentena; GSettings em `spawn_blocking`; sem `HOME` usa
  `home_dir()`; parser do access log corrigido para IPv6 sem tags.
- App/helper: QR fora da thread da UI; porta aplicada só quando para de mudar; "Adicionar regra"
  validado; restart do core não renotifica e, no túnel, espera a rota; link aberto com
  `--start-minimized` mostra a janela; handlers da janela desconectados no `dispose`; import de
  arquivo limitado a 8 MiB; helper D-Bus sai após 60 s ocioso; `obscure-helper.service` endurecido
  (`systemd-analyze security`: 1.7 OK; seccomp conferido com `systemd-run --user`).
- Testes novos: fuzz sem pânico (links, VMess JSON, access log, stats), round-trip de links,
  opt-in `OBSCURE_TEST_XRAY=<dir do core>` (`tests/xray_config_check.rs`: o Xray real valida as
  configs do corpus) e `OBSCURE_TEST_GEOIP=<geoip.dat>` (`tests/geoip_real.rs`). UI (AT-SPI):
  `--start-minimized` + link, bandeja coerente após alternâncias rápidas, validação de regra,
  notificação única com restart do core. Perfis reais do usuário: 3/3 carregam, ida e volta
  idêntica, 3/3 aceitos pelo Xray.
- Não testado na UI: atraso da porta (o AT-SPI não expõe o `AdwSpinRow` e o XWayland recusou o
  ponteiro sintético), import de arquivo grande e QR (exigem o seletor de arquivos).

### Correções 2026-09-25 (túnel: lentidão e crash)
- **Primeiro tráfego demorava ~20 s** em modo túnel: com `dns.queryStrategy: UseIP` a discagem do
  Xray ao servidor esperava A e AAAA; a resposta AAAA vazia travava até o timeout de 16 s.
  `UseIPv4` resolve (medido: 21 s → 1,9 s). Aplicado a todos os modos.
- "Conectado" em modo túnel agora só aparece após a rota padrão via `obscure0` existir e uma sonda
  TCP passar pelo túnel (`tun::wait_until_routed`); antes o estado vinha do inbound local.
- Crash ao ligar "Automático": callback do template com tipo errado (`AdwSwitchRow` vs `GtkSwitch`).
- Observado: Tailscale (STUN e encaminhador de DNS) gera uma rajada de conexões pelo túnel ao subir;
  o DNS capturado (porta 53 → `dns-out`) responde e o Tailscale se acalma em ~20 s. Sem impacto após
  o ajuste do DNS.

### Correções 2026-09-25 (bug do túnel + revisão de código)
- **Túnel sem tráfego**: o Xray 26.3.27 criava `obscure0` mas não atribuía endereço nem rotas
  (função só existe desde 26.7.11). Agora o core é sempre o mais novo (`ensure_latest`, checagem
  diária) e o modo túnel exige `>= 26.7.11` (`ensure_tun_capable`). Gateway movido para
  198.18.0.1/30 (172.19.x colidia com Docker). Verificado: atualização automática para v26.9.9 e
  conexão por proxy OK; o túnel real ainda depende do teste manual (senha) porque o binário novo
  perde as capabilities.
- Revisão (agente): `profiles.json`/`state.json` agora gravados com 0600 (`paths::write_private`);
  eventos de uma sessão antiga do ator são ignorados por um token de sessão (reconexão lenta não
  zera mais o canal da sessão nova); Desconectar durante "servidor mais rápido" cancela o teste;
  falhas de `gsettings set` viram aviso no log. Teste do supervisor endurecido contra ETXTBSY.
- Sugestões da revisão ainda não aplicadas: atualizar a `ListStore` de servidores de forma
  incremental (hoje `sync_from_profiles` reconstrói tudo; só importa com centenas de servidores).

### Correção 2026-09-22
- `--start-minimized` abria a janela porque a bandeja registra de forma assíncrona e a primeira
  ativação acontecia antes. Agora a janela fica oculta com um `hold` temporário até a bandeja
  responder; se não houver host de bandeja, a janela abre (para o app não ficar inalcançável).
  `OBSCURE_NO_TRAY=1` simula ausência de bandeja nos testes.

### Fase 4 (2026-09-21)
Feito: modo Túnel com inbound `tun` nativo (gateway 172.19.0.1/30 + fdfe:dcba:9876::1/126,
`autoSystemRoutingTable`, `autoOutboundsInterface: auto`, DNS do sistema capturado para o
outbound `dns` → DoH do Xray), permissão via pkexec + polkit, `obscure-helper` (CLI + D-Bus),
`nosuid`, regras personalizadas, override de JSON com `-test`, atalho global.

Testes feitos: 64 unitários no core (tun/getcap/nosuid/config), 1 no helper (validação de caminho),
UI: recusa de permissão (pkexec simulado → "precisa da sua permissão"), concessão falsa
("não foi possível obter permissão"), regra adicionada/removida, JSON validado/aplicado/desfeito.
`OBSCURE_PKEXEC` substitui o pkexec em testes.

**Pendente de teste manual (precisa de senha de administrador):** conectar em modo Túnel de
verdade. Esperado: diálogo do polkit uma vez, `getcap` mostra `cap_net_admin,cap_net_raw,
cap_net_bind_service=ep`, interface `obscure0` sobe, rotas 0.0.0.0/0 e ::/0 via túnel, DNS do
sistema respondido pelo Xray. Também manual: atalho global (o portal mostra diálogo próprio).
Observação: `xray run -test` com inbound tun tenta criar o dispositivo, então sem caps ele falha
com "operation not permitted" (só em cores anteriores ao 26.7.11, que não servem ao túnel).

### Ajustes pedidos em 2026-09-20 (branch `dev-talesam`)
- **Bandeira do país** do servidor no hero e na lista. Lookup **offline** em `obscure-core/src/geoip.rs`
  (protobuf `GeoIPList` do `geoip.dat` do Xray, carregado uma vez por processo), após resolver o
  host via DNS do sistema. Resultado persistido em `ServerEntry.country`; bandeira é emoji de
  indicadores regionais (fonte Noto Color Emoji). Servidores atrás de CDN mostram o país da borda.
- **Conexões ao vivo** (menu e Ctrl+L): fluxo estilo terminal com hora, protocolo, destino e rota
  (pelo servidor / direto / bloqueado / DNS), a partir do access log do Xray (`log.access = ""`;
  parser em `obscure-core/src/access.rs`). Pausar, copiar, limpar, contador.
- Versão: literal único `APP_VERSION` em `crates/obscure-core/src/lib.rs`, lido pelo meson e
  incrementado automaticamente pelo gitrepo (bumper semântico). Sem hash na versão exibida; o
  perfil development não desenha mais as faixas `.devel`. O app ID `.Devel` continua.
- Ícone do app: **escudo-prisma** (`docs/assets/icones/icone-1-escudo-prisma.svg` do projeto
  `obscure`), adaptado com cantos arredondados em `data/icons/hicolor/scalable/apps/`. Cores da
  marca no metainfo atualizadas (#a99bff / #4b3fbf). Os simbólicos (janela e bandeja) mantêm o
  escudo com fechadura.

### Fase 3 (2026-09-20)
Feito: assinaturas (núcleo + tela), latência com badges e modo automático, notificações, autostart
(portal Background) e `--start-minimized`, QR por imagem/área de transferência/tela, WireGuard e
SOCKS. 33 strings novas traduzidas.

Pendências/observações:
- Hysteria2 não existe como outbound no Xray 26.3.27; item removido até o core suportar.
- HTTP upstream só via config (não há esquema de link padrão que não colida com URLs de assinatura).
- Autostart e QR pela tela dependem de `xdg-desktop-portal` (Background e Screenshot); não foi
  possível testar o diálogo do portal de forma automatizada — testar manualmente.
- Preset "Só listados" continua aguardando o editor de domínios (Fase 4).
- Ao rodar testes de UI com `xdotool`, cuidado com `pgrep -f`: ele casa com o próprio shell.

### Fase 1 + fatia da Fase 2 (2026-09-20)
Feito: `obscure-core` (links, profile, config, core_manager, supervisor, sysproxy, paths), teste de
integração com Xray real, UI funcional (importar, conectar/desconectar/cancelar, modo de aplicação,
lista de servidores com seleção e remoção confirmada, download do core com progresso, recuperação
de proxy após crash, encerramento limpo). Strings em inglês com 28 traduções em `po/`.

Pendências:
- ~~`stats.rs`, `subscription.rs`, `latency.rs`, backoff~~ feitos em 2026-09-20 (Fase 1 fechada).
- `subscription.rs` e `latency.rs` existem no core, mas ainda não têm UI (Fase 3).
- Bandeja: `ksni` registra `org.kde.StatusNotifierItem-<pid>-1`; em modo development usa `IconThemePath` = `build/data/icons`. GNOME precisa da extensão AppIndicator (o usuário tem). Testado via D-Bus (Activate, dbusmenu Event, propriedades IconName/ToolTip).
- Sinais SIGTERM/SIGINT/SIGHUP passam pelo shutdown normal (proxy restaurado). SIGKILL só é
  recuperado na próxima abertura.
- UI: sidebar/grupos (Fase 3). ~~detalhe do servidor, log, preset, preferências, URL scheme, arquivo~~ feitos em 2026-09-20.
- `GFile::uri()` normaliza `vless://host:443?x` para `vless://host:443/?x`; o parser aceita.
- Flatpak: proxy do sistema via GSettings precisa de acesso ao dconf (args já no manifest); o
  `kwriteconfig6` do KDE não existe dentro do sandbox — usar `flatpak-spawn --host` (Fase 5).
- Traduções: quando surgirem strings novas, rodar `meson compile -C build obscure-update-po` e
  traduzir à mão nos 28 `.po` (o gerador usado em 2026-09-20 ficou fora do repositório; os `.po`
  são a fonte canônica).
- Rodar sem instalar: no perfil development o binário usa `build/po/` como LOCALEDIR.
- Decisão: mensagens protobuf do StatsService escritas à mão com `prost` (5 mensagens) em vez de
  `tonic-build` + `protoc`, para não exigir protoc no Flatpak/AUR. Se o proto mudar, atualizar
  `stats.rs` (fonte: `app/stats/command/command.proto`).
- Exemplo manual `cargo run -p obscure-core --example geo_update` baixa os geo files de verdade.


### Fase 0 (2026-09-19)
Feito: repositório, workspace com 3 crates, meson + Blueprint, janela libadwaita com menu
(Preferências, Atalhos, Sobre), gschema, `.desktop`, metainfo, ícones provisórios, i18n
(pt_BR base + en), manifest Flatpak Devel (GNOME 50), `cargo-sources.json`, CI, hook pre-commit.

Pendências e observações para as próximas fases:
- **Build Flatpak local não executado**: `flatpak-builder` não está instalado no sistema e nenhum
  runtime GNOME está baixado. O manifest foi validado com `flatpak-builder-lint` (via
  `org.flatpak.Builder`, instalado em nível de usuário). O build completo roda na CI.
- O manifest inclui um módulo `blueprint-compiler` v0.22.2 (tag + commit) por segurança; se o SDK
  do GNOME 50 já trouxer uma versão suficiente, remover o módulo.
- `flatpak-builder-lint manifest` só reclama de `appid-url-not-reachable`: o Flathub espera que o
  app ID `io.github.talesam.Obscure` corresponda ao repositório `github.com/talesam/Obscure`
  (o repo ainda não está publicado, e o nome atual é `Obscure-Desktop`). **Decidir antes do
  Flathub (fase 5)**: renomear o repositório para `talesam/Obscure` ou mudar o app ID para
  `io.github.talesam.Obscure_Desktop`. O linter também avisa que GNOME 51 já existe no Flathub, mas a
  imagem `flatpak-github-actions:gnome-51` ainda não foi publicada (HTTP 404 em 2026-09-19), então o
  manifest segue em GNOME 50 conforme o plano.
- O `<summary>` do metainfo foi trocado para "Conecte-se ao seu proxy com um botão" porque o
  AppStream não aceita ponto final no resumo; o slogan continua na tela principal e no Sobre.
- `rust-version` do workspace ficou em 1.92 (mínimo exigido por `gtk4-sys 0.11.4`).
- `config.rs` é gerado pelo meson (`CODEGEN_BUILD_DIR`) e, sem meson, o `build.rs` gera padrões de
  desenvolvimento; assim `cargo test`/`cargo clippy` funcionam sem `meson setup`.
- O binário roda sem instalar só no perfil `development` (fallback para `build/data`). No perfil
  padrão é preciso `meson install`.
- Os ícones são provisórios (escudo azul); trocar na Fase 5.
- Textos da UI ainda são poucos; `po/en.po` cobre todos os atuais. Ao adicionar strings, rodar
  `meson compile -C build obscure-pot` e `meson compile -C build obscure-update-po`.
- Callbacks de template no Blueprint que recebem `&self` do widget precisam de `swapped`
  (`clicked => $on_x() swapped;`); sem isso o primeiro argumento é o botão e o app aborta.
- Cada `.blp` é um `custom_target` próprio em `data/resources/meson.build` (saída em diretório não
  era rastreada pelo ninja e o gresource ficava desatualizado).
- CI Rust roda em contêiner `archlinux:base-devel` porque o Ubuntu LTS não tem GTK 4.22 /
  libadwaita 1.9.
