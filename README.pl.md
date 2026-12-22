> [!WARNING]
> **Aktualizacja z 0.8.5:** **nie** używaj `talus-monitor update --install` — stary
> updater 0.8.5 ma zepsutą weryfikację cosign (woła `cosign verify-blob --signature`
> bez certyfikatu/bundle). Podmień binarkę raz ręcznie:
>
> ```bash
> BIN="$(command -v talus-monitor || echo /usr/local/bin/talus-monitor)"
> curl -fL -o /tmp/talus-monitor https://github.com/Hartwell-Labs/talus-process-monitor/releases/download/v0.9.1/talus-tui
> chmod +x /tmp/talus-monitor
> sudo install -m755 /tmp/talus-monitor "$BIN"
> ```
>
> Po tej jednorazowej podmianie `talus-monitor update --install` działa normalnie:
> 0.9.1 weryfikuje bundle Sigstore i proponuje instalację `cosign`, gdy go brakuje.

# 🛡️ Talus — lekki EDR dla Linuksa (eBPF + Rust)

**[English README](README.md)** · [Architektura](ARCHITECTURE.md) · [Artykuł: jak działa detekcja](https://dev.to/bartoszosiej/detecting-ransomware-with-ebpf-in-rust-4779)

**Lekki EDR dla Linuksa — eBPF-owy agent detect-and-respond**: tracepointy eBPF hakują syscalle na poziomie jądra, ruchome okno 1 s ocenia tempo otwierania plików per PID, a warstwa odpowiedzi **ubija podejrzany proces (`SIGKILL`)** w chwili werdyktu. Zmierzono na żywym desktopie: **~280 000 zdarzeń/s przy ~7,6% CPU** (bufory per-CPU, zero-copy do silnika detekcji w Ruście).

```bash
# Wykryj + zareaguj w jednej linii (build ~2 min)
./build.sh && sudo ./target/release/talus-monitor monitor --auto-kill
```

<div align="center">

**Demo na żywo — TUI ze śledzeniem jądra w akcji:**

![Demo Talus: ransomware wykryty i zabity](assets/talus-demo.gif)

</div>

---

## Szybki start (30 sekund)

```bash
# 1. Aktualna binarka (v0.9.1, wbudowany obiekt eBPF)
curl -fLO https://download.hartwell-labs.pl/mit/0.9.1/talus-monitor
chmod +x talus-monitor

# tryb monitorowania (bez auto-kill)
sudo ./talus-monitor monitor

# pełny tryb EDR: detekcja + automatyczna odpowiedź
sudo ./talus-monitor monitor --auto-kill
```

Ze źródeł: `git clone https://github.com/Hartwell-Labs/talus-process-monitor && cd talus-process-monitor && ./build.sh`.

**Docker (jedna linia):**

```bash
# --privileged jest wymagany: tracepointy eBPF potrzebują dostępu do jądra (CAP_BPF/CAP_SYS_ADMIN)
docker run --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro \
  ghcr.io/hartwell-labs/talus-process-monitor:latest
```

Gotowe binarki, sumy kontrolne i proweniencja: [Releases](https://github.com/Hartwell-Labs/talus-process-monitor/releases) oraz [strona pobierania](https://download.hartwell-labs.pl/).

---

## Zobacz, jak łapie ransomware

Powtórz demo z góry w dwóch terminalach:

```bash
# Terminal 1 — Talus z niskim progiem i auto-kill
sudo ./target/release/talus-monitor monitor --alert-threshold 50 --auto-kill

# Terminal 2 — symulacja masowego "szyfrowania" plików
for i in $(seq 1 500); do touch /tmp/victim$i.enc && cat /tmp/victim$i.enc >/dev/null; done
```

Oczekiwany wynik: w ciągu **~1 sekundy** Talus odpala alert i wysyła `SIGKILL` do pętli — panel ALERTS pokazuje werdykt na czerwono.

---

## Co robi

| Możliwość | Jak |
|---|---|
| **Śledzenie na poziomie jądra** | Tracepointy eBPF: `execve`, `openat`, `connect`, `accept`, `sendto`, `recvfrom`, `mkdir`, `unlinkat`, `kill`, `fchmodat` |
| **Detekcja ransomware** | Ruchome okno 1 s per PID; alert przy przekroczeniu progu otwierań |
| **Automatyczna odpowiedź** | `--auto-kill` wysyła `SIGKILL` do procesu wywołującego alert |
| **Telemetria sieci** | Parsowanie `sockaddr` w jądrze — IPv4/IPv6/Unix na connect/accept/send/recv |
| **Potok zdarzeń** | Perf buffer jądra → zero-copy → silnik detekcji → TUI / JSON / WebSocket / Prometheus |
| **Ranking plików** | Najczęściej otwierane pliki z entropią Shannona (wykrywa losowe/szyfrowane nazwy) |
| **Pojedyncza binarka** | Pełne LTO, `panic = "abort"`, bez symboli — 6,7 MB TUI, ~20 MB Enterprise |
| **SIEM** | Kafka (lz4), ClickHouse (MergeTree), MemGraph (grafy procesów, Cypher), Syslog (RFC 5424 / CEF po UDP/TCP: `--syslog`, `--syslog-format`) |
| **Silnik neuronowy MeMLP** | Opcjonalny `--memlp`: 4 moduły (ransomware, lateral, persistence, exfil), wbudowany wytrenowany checkpoint, trening online, checkpointy JSON |
| **Konfigurator** | `talus-config` / `talus config`: trwałe ustawienia monitora i motywu TUI |

## Wymagania

| Wymaganie | Uwagi |
|---|---|
| Jądro Linux **5.8+** | eBPF + tracepointy |
| **root** (`CAP_BPF` / `CAP_SYS_ADMIN`) | ładowanie programów eBPF |
| Rust **nightly** + `rust-src`, `bpf-linker`, `clang` | toolchain eBPF (`./build.sh` zainstaluje sam) |
| BTF (`/sys/kernel/btf/vmlinux`) | zalecane dla CO-RE |

## Klawisze TUI

| Klawisz | Akcja |
|---|---|
| `q` / `Esc` | Wyjście |
| `p` | Pauza / wznowienie |
| `Tab` / `1`-`7` | Panel następny / skok do panelu |
| `/` | Szukanie w zdarzeniach |
| `?` | Pomoc |

**7 paneli:** EVENTS · PROCESSES · NETWORK · TOP FILES · FILE TYPES · ALERTS · HEATMAP

Na dole pasek **RATES** to wykres braille (2×4 punkty na komórkę): exec/s, open/s i alert/s na jednej osi czasu, z kropkowanymi liniami pomocniczymi i aktualnymi wartościami w tytule. Rdzeń detekcji buduje się też bez TUI: `cargo build --release --no-default-features` (bez ftui i crossterm, zostaje `--plain` / `--json`).

## Dashboard webowy (opcjonalny)

```bash
./build.sh --web
sudo ./target/release/talus-monitor monitor --web 0.0.0.0:8080
```

REST API + WebSocket (strumień na żywo) + `/metrics` dla Prometheusa.

## Rozwiązywanie problemów

```bash
sudo ./target/release/talus-monitor monitor --diagnose   # 5-sekundowa autodiagnostyka
```

- **Brak zdarzeń** → sprawdź `/sys/kernel/tracing/events/syscalls/`
- **Błąd ładowania eBPF** → podaj `--bpf` jawnie albo odpal `./build.sh`
- **Brak root** → wymagane `CAP_BPF` lub `CAP_SYS_ADMIN`

## Licencjonowanie

Dwie edycje — **Community** (darmowa, MIT) i **Enterprise** (jednorazowa płatność, klucze podpisane Ed25519, aktywacja online z automatycznym failoverem).

| Funkcja | Community | Enterprise |
|---|:---:|:---:|
| Monitorowanie eBPF + TUI (7 paneli, wykres braille) | ✅ | ✅ |
| Alerty ransomware | ✅ | ✅ |
| Auto-kill (tryb EDR) | ❌ | ✅ |
| Dashboard webowy + REST API | ❌ | ✅ |
| Kafka / ClickHouse / MemGraph / Syslog | ❌ | ✅ |
| Sandbox agenta (seccomp/caps/Landlock) + podpisany audit log | ❌ | ✅ |

Przy pierwszym uruchomieniu włącza się **30-dniowy trial Enterprise** — bez karty i rejestracji.

```bash
talus-monitor license activate <KLUCZ>
sudo talus-monitor monitor --auto-kill --web 0.0.0.0:8443
```

Szczegóły (EN): [README.md](README.md) · przewodnik kupującego: [docs/customer-activation-guide.md](docs/customer-activation-guide.md) · warunki: [docs/EULA.txt](docs/EULA.txt)

## Licencja

Community: MIT ([LICENSE](LICENSE)). Enterprise: [docs/EULA.txt](docs/EULA.txt).
