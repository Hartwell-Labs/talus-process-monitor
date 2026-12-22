> [!WARNING]
> **Updating from 0.8.5:** do **not** use `talus-monitor update --install` — the
> 0.8.5 updater's cosign verification is broken (it calls `cosign verify-blob
> --signature` without a certificate/bundle). Replace the binary once manually:
>
> ```bash
> BIN="$(command -v talus-monitor || echo /usr/local/bin/talus-monitor)"
> curl -fL -o /tmp/talus-monitor https://github.com/Hartwell-Labs/talus-process-monitor/releases/download/v0.9.1/talus-tui
> chmod +x /tmp/talus-monitor
> sudo install -m755 /tmp/talus-monitor "$BIN"
> ```
>
> After this one-time replace, `talus-monitor update --install` works normally:
> 0.9.1 verifies the Sigstore bundle and offers to install `cosign` if it is missing.

> **Moved.** This repository now lives at
> [`Hartwell-Labs/talus-process-monitor`](https://github.com/Hartwell-Labs/talus-process-monitor).
> GitHub redirects the old address, so old links still work — but a
> redirect is invisible. Anyone arriving from a bookmark never learns the
> project moved, or that it is maintained from the organisation rather than
> from a personal account.
>
> Copyright and history are unchanged. The repository was transferred, not
> copied, so every commit, release, tag and issue came with it.

<div align="center">
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/banner-dark.svg" />
  <img alt="Bartosz Osiej — systems developer, Hartwell Labs" src="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/banner-light.svg" width="100%" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/rule-dark.svg" />
  <img alt="" src="https://raw.githubusercontent.com/BartoszOsiej/BartoszOsiej/stats/svg/rule-light.svg" width="100%" />
</picture>

<!-- self-hosted animated header: https://github.com/BartoszOsiej/BartoszOsiej -->

# 🛡️ Talus — a lightweight EDR for Linux (eBPF, Rust)

<img src="https://raw.githubusercontent.com/Hartwell-Labs/.github/main/profile/assets/hartwell-logo.svg" width="72" alt="Hartwell Labs" />

## Talus

A lightweight EDR for Linux servers — behavioral ransomware detection & response. eBPF-based, ~280k events/s, one static binary, no cloud and no telemetry.

[![Rust](https://img.shields.io/badge/Rust-eBPF%20·%20Aya-F15A24?style=flat-square&logo=rust)](.) [![CI](https://img.shields.io/github/actions/workflow/status/Hartwell-Labs/talus-process-monitor/ci-ultra.yml?branch=master&style=flat-square&label=CI)](.) [![Release](https://img.shields.io/github/v/release/Hartwell-Labs/talus-process-monitor?style=flat-square)](.)
[![License](https://img.shields.io/badge/license-MIT-F15A24?style=flat-square)](LICENSE) [![Website](https://img.shields.io/badge/site-hartwell--labs.github.io-4f46e5?style=flat-square)](https://hartwell-labs.github.io)

[Website](https://hartwell-labs.github.io) · [All products](https://hartwell-labs.github.io/products/) · [Security](https://hartwell-labs.github.io/security/) · [Hack the Lab](https://github.com/Hartwell-Labs/hack-the-lab)

</div>

**Kernel-level ransomware detection in Rust: a sliding-window heuristic over eBPF syscalls — with automated response.**

> If Talus saves you an evening of worry, helps other admins find it. Practical deployment playbook: [Field Guide](https://hartwell-labs.pl/talus-process-monitor/field-guide.html)

Talus is not a passive monitor. It is a **detect-and-respond** agent: eBPF tracepoints hook syscalls at the kernel level, a per-PID sliding window scores file-open rates in real time, always-on evidence checks marker extensions, destructive activity, persistence and egress, and the response layer **terminates** the offending process (`SIGKILL`) the moment a verdict fires. Measured on a live desktop: **~280,000 events/s sustained with ~7.6% CPU** through per-CPU perf buffers and zero-copy handoff to the userspace detection engine.

```bash
# Install via pip (fetches the prebuilt binary from releases):
pip install talus-process-monitor && talus-monitor install
sudo talus-monitor run monitor --auto-kill

# Or build from source (~2 min):
./build.sh && sudo ./target/release/talus-monitor monitor --auto-kill
```

<div align="center">

**Live demo — TUI with kernel tracing in action:**

![Talus live demo: ransomware load detected and killed](assets/talus-demo.gif)

[Architecture](ARCHITECTURE.md) · [Detection article](https://dev.to/bartoszosiej/detecting-ransomware-with-ebpf-in-rust-4779) · [🇵🇱 Wersja polska](README.pl.md) · [📄 Enterprise Report (PDF)](docs/talus-enterprise-maturity-report.pdf) · [Enterprise Maturity](MATURITY.md)

</div>

---

## Table of Contents

- [What It Does](#what-it-does)
- [Quick Start (30 seconds)](#quick-start-30-seconds)
- [See It Catch Ransomware](#see-it-catch-ransomware)
- [Architecture / Data Flow](#architecture--data-flow)
- [Network Visibility](#network-visibility)
- [Detection & Response](#detection--response)
- [Storage & Pipeline](#storage--pipeline)
- [Requirements](#requirements)
- [Usage](#usage)
- [Build Variants](#build-variants)
- [TUI Controls](#tui-controls)
- [Web Dashboard](#web-dashboard)
- [Operator View (TUI + Web)](#operator-view-tui--web)
- [Project Structure](#project-structure)
- [Tested Live on Linux](#tested-live-on-linux)
- [Docker / Kubernetes](#docker--kubernetes)
- [Security & Hardening](#security--hardening)
- [Enterprise Maturity](#enterprise-maturity)
- [Licensing & Pricing](#licensing--pricing)

---

## What It Does

| Capability | How |
|---|---|
| **Kernel-level tracing** | eBPF tracepoints on `execve`, `openat`, `connect`, `accept`, `sendto`, `recvfrom`, `mkdir`, `unlinkat`, `kill`, `fchmodat` |
| **Ransomware detection** | 1-second sliding window per PID plus always-on composite evidence (marker extensions, destructive activity, persistence, egress, directory/extension spread); alerts at the threshold or early when several signals agree |
| **Automated response** | `--auto-kill` sends `SIGKILL` to the offending process on alert verdict |
| **Network egress tracking** | Parses `sockaddr` in-kernel — captures IPv4/IPv6/Unix addresses on connect/accept/send/recv |
| **Event pipeline** | Kernel perf buffer → zero-copy ring → detection engine → TUI / JSON / WebSocket / Prometheus |
| **Process tree** | Resolves PPID from `/proc`, builds hierarchical view with per-process alert counts |
| **File ranking** | Most-opened files with Shannon entropy scoring (detects encrypted/randomised filenames) |
| **Single binary** | Full LTO, `panic = "abort"`, symbol-stripped — 1.7 MB TUI |
| **Kafka streaming** | *Enterprise* — events → Kafka topics, partitioned by PID |
| **ClickHouse storage** | *Enterprise* — batch inserts into MergeTree for retention |
| **MemGraph graph** | *Enterprise* — process trees + file access as a graph |

---

## Quick Start (30 seconds)

```bash
# 1. Get the current binary (v0.9.1, embedded eBPF object)
curl -fLO https://download.hartwell-labs.pl/mit/0.9.1/talus-monitor
chmod +x talus-monitor

# 2. Run it — monitor-only mode
sudo ./talus-monitor monitor

# 3. Or full EDR mode: detect + auto-kill
sudo ./talus-monitor monitor --auto-kill
```

From source instead: `git clone https://github.com/Hartwell-Labs/talus-process-monitor && cd talus-process-monitor && ./build.sh`.

Pre-built binaries, checksums and provenance: [Releases](https://github.com/Hartwell-Labs/talus-process-monitor/releases) and the [download page](https://download.hartwell-labs.pl/).

> **Docker one-liner:**
> ```bash
> # --privileged is required: eBPF tracepoints need kernel access (CAP_BPF/CAP_SYS_ADMIN)
> docker run --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro \
>   ghcr.io/hartwell-labs/talus-process-monitor:latest
> ```

---

## See It Catch Ransomware

Reproduce the demo above in two terminals:

```bash
# Terminal 1 — Talus with a low threshold and auto-kill
sudo ./target/release/talus-monitor monitor --alert-threshold 50 --auto-kill

# Terminal 2 — simulate ransomware-like mass file encryption
for i in $(seq 1 500); do touch /tmp/victim$i.enc && cat /tmp/victim$i.enc >/dev/null; done
```

Expected: within **~1 second** of the loop starting, Talus fires an alert and `SIGKILL`s the loop — the TUI shows the verdict in red in the ALERTS panel. That is the whole story: kernel tracing → heuristic verdict → response, no agent, no daemon restart, nothing to install on "the host".

---

## Architecture / Data Flow

Talus follows a **pipeline architecture** — kernel ingestion → userspace detection → operator response:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                      KERNEL SPACE (eBPF programs)                       │
│                                                                         │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐                  │
│  │ sys_enter_   │  │ sys_enter_   │  │ sys_enter_   │                  │
│  │ execve       │  │ openat       │  │ connect      │ ... 10 total     │
│  └──────┬───────┘  └──────┬───────┘  └──────┬──────┘                   │
│         │                 │                 │                            │
│         ▼                 ▼                 ▼                            │
│  ┌─────────────────────────────────────────────────────┐               │
│  │  ProcessEvent { pid, uid, comm, filename, argv }    │               │
│  │  PerfEventArray (per-CPU, zero-copy)                │               │
│  └──────────────────────────┬──────────────────────────┘               │
└─────────────────────────────┼───────────────────────────────────────────┘
                              │
┌─────────────────────────────┼───────────────────────────────────────────┐
│                      USERSPACE (Rust)                                   │
│                              │                                           │
│  ┌───────────────────────────▼──────────────────────────┐              │
│  │  Reader thread — reads perf buffers per CPU          │              │
│  │  MPSC channel → Monitor event loop                   │              │
│  └───────────────────────────┬──────────────────────────┘              │
│                              │                                           │
│  ┌───────────────────────────▼──────────────────────────┐              │
│  │  DETECTION ENGINE                                    │              │
│  │  • Sliding window per PID (1s rolling)               │              │
│  │  • File-extension frequency tracking                 │              │
│  │  • Shannon entropy scoring on filenames              │              │
│  │  • Per-process stats (opens, execs, alerts, PPID)    │              │
│  └───────────┬─────────────────────────┬───────────────┘              │
│              │ VERDICT                  │                              │
│              ▼                          ▼                               │
│  ┌─────────────────────┐  ┌────────────────────────────┐              │
│  │  RESPONSE           │  │  OUTPUT                     │              │
│  │  kill(pid, SIGKILL) │  │  TUI (7 panels)            │              │
│  │  cgroup freeze      │  │  JSON / WebSocket           │              │
│  │  (extensible)       │  │  Prometheus /metrics        │              │
│  └─────────────────────┘  │  REST API                   │              │
│                           └────────────────────────────┘              │
└─────────────────────────────────────────────────────────────────────────┘
```

### Pipeline (diagram)

```mermaid
flowchart LR
    subgraph K["Kernel space — eBPF tracepoints"]
        direction TB
        A1["sys_enter_execve"]
        A2["sys_enter_openat"]
        A3["sys_enter_connect"]
        A4["… 10 programs total"]
    end

    B["PerfEventArray<br/>per-CPU · zero-copy"]

    subgraph U["Userspace — Rust"]
        direction TB
        C["Reader thread<br/>perf buffers → MPSC"]
        D["Detection engine<br/>sliding window · entropy · frequency"]
        E["Response<br/>SIGKILL · cgroup freeze"]
        F["Output<br/>TUI · JSON · WebSocket<br/>Prometheus · REST API"]
    end

    A1 & A2 & A3 & A4 --> B --> C --> D
    D -->|verdict| E
    D -->|events| F
```

### Pipeline stages

| Stage | Component | Throughput | Mechanism |
|---|---|---|---|
| **1. Ingest** | eBPF tracepoints | ~280k events/s sustained | `bpf_perf_event_output` per-CPU |
| **2. Transport** | PerfEventArray | zero-copy | `PerfEventArrayBuffer::read_events` |
| **3. Detect** | Sliding window engine | real-time | 1s rolling window, configurable threshold |
| **4. Respond** | `kill(2)` / cgroup | < 1ms latency | `SIGKILL` on heuristic verdict |
| **5. Persist** | TUI / JSON / WebSocket | live stream | REST API + Prometheus for retention |

This maps directly to a **Kafka-style** event pipeline: kernel perf buffer = topic, reader thread = consumer, detection engine = stream processor, TUI/API = sink.

---

## Storage & Pipeline

Talus ships an event pipeline, `storage::StoragePipeline`, which routes events
to destinations registered as `storage::EventSink`. The JSON and plain-text
output go through it, so the pipeline is MIT and lives in this repository.

**The destination list is empty in this build.** The three backends below are
Enterprise, built from a private crate:

| Backend | What it does | Flag |
|---|---|---|
| Kafka | events → topic, `lz4`, partitioned by PID | `--kafka-brokers`, `--kafka-topic` |
| ClickHouse | batch inserts into MergeTree | `--clickhouse <URL>` |
| MemGraph | process trees + file access as a Cypher graph | `--memgraph <URL>` |
| Syslog | RFC 5424 or CEF over UDP/TCP, alerts at critical severity | `--syslog <ADDR>`, `--syslog-format rfc5424\|cef` |

The pipeline, the `EventSink` trait and the whole free output path are here;
writing a new destination is a single trait implementation and needs no
private code. The reference below describes the shipped backends.

### Kafka (Enterprise)

Events are sent to a configurable topic with `lz4` compression and partitioned by PID for ordering per-process:

| Config | Default | Description |
|---|---|---|
| `--kafka-brokers` | — | Broker address (e.g. `localhost:9092`) |
| `--kafka-topic` | `talus-events` | Topic name |

### ClickHouse (Enterprise)

Events are batch-inserted into a `MergeTree` table partitioned by date:

```sql
CREATE TABLE process_monitor.events (
    ts DateTime64(3),
    kind LowCardinality(String),
    pid UInt32, uid UInt32,
    comm LowCardinality(String),
    file Nullable(String),
    extension LowCardinality(Nullable(String))
) ENGINE = MergeTree()
PARTITION BY toYYYYMMDD(ts)
ORDER BY (ts, kind, pid)
```

### Syslog / SIEM (Enterprise)

Alerts and events are forwarded to any syslog collector or SIEM over UDP or TCP:

```bash
sudo talus monitor --syslog udp://siem.internal:514 --syslog-format rfc5424
sudo talus monitor --syslog tcp://siem.internal:601 --syslog-format cef
```

- `rfc5424` (default): structured syslog, facility `local0`, alerts at severity 2
  (critical) and events at severity 6 (informational). Structured data carries
  `kind`, `pid`, `uid`, `comm`, `ts` and, when present, `file`, `ext` and `argv`;
  the message body is the event JSON.
- `cef`: `CEF:0|Hartwell Labs|Talus|<version>|TALUS-ALERT|Talus Alert|10|` for
  alerts (severity 3 for events), with `rt`, `suser`, `sproc`, `dpid`, `fname`,
  `cs1Label=Extension`, `cs2Label=Argv` and `msg`.

Delivery runs on a background thread, so an unreachable collector never blocks
monitoring. A TCP stream reconnects on the next event after a failure.

### MemGraph (Enterprise)

Process trees and file access patterns are stored as a graph:

```cypher
// Find all processes that opened .enc files
MATCH (p:Process)-[r:OPENED]->(f:File)
WHERE f.path ENDS WITH '.enc'
RETURN p.pid, p.comm, f.path, r.count
ORDER BY r.count DESC

// Find exfiltration candidates (file opens + external network)
MATCH (p:Process)-[:OPENED]->(f:File), (p)-[:CONNECTED_TO]->(n:NetworkTarget)
WHERE NOT n.addr STARTS WITH '10.'
RETURN p.pid, p.comm, collect(f.path), collect(n.addr)
```

---

## Network Visibility

Talus traces network syscalls at the kernel level — not just file operations. This provides **full egress visibility** for detecting data exfiltration, C2 communication, and lateral movement.

| Syscall | Event Type | What's Captured | How |
|---|---|---|---|
| `connect` | `Connect` | Remote IPv4/IPv6/Unix address + port | `sockaddr` parsed via `bpf_probe_read_user` |
| `accept` | `Accept` | Remote address of incoming connection | Same mechanism |
| `sendto` | `SendTo` | Destination address | `sockaddr` at arg index 4 |
| `recvfrom` | `RecvFrom` | Source address | `sockaddr` at arg index 4 |

### In-kernel sockaddr parsing

The eBPF program reads raw `sockaddr` structures byte-by-byte from userspace:

```c
// Read AF_INET address from sockaddr_in
bpf_probe_read_user(&family, 2, sockaddr_ptr);      // sa_family
bpf_probe_read_user(&port_be, 2, ptr + 2);          // sin_port (big-endian)
bpf_probe_read_user(&a0, 1, ptr + 4);               // sin_addr[0]
// ... formats as "192.168.1.1:443"
```

This runs in the kernel with **zero userspace round-trips** — addresses are resolved before the event even reaches userspace.

### Example: detecting exfiltration

```jsonc
{"ts":"14:09:17.100","type":"event","kind":"Connect","pid":1234,"comm":"curl","file":"93.184.216.34:443"}
{"ts":"14:09:17.205","type":"event","kind":"SendTo","pid":1234,"comm":"curl","file":"93.184.216.34:443"}
{"ts":"14:09:17.502","type":"event","kind":"Open","pid":1234,"comm":"curl","file":"/home/user/Documents/backup.tar.gz"}
```

---

## Detection & Response

### Detection: sliding-window heuristic

Each PID maintains a **1-second rolling window** of opens that can modify the
file (`O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_TMPFILE`). Hitting the
threshold (default: 200 writes/s) makes the process a *candidate*, not a
verdict: the alert fires only when independent evidence in the same window
reaches a composite score of 35 (see [Composite early verdict](#composite-early-verdict-always-on)).
A plain threshold hit with no evidence — a backup, archive extraction, package
install or dataset generator — is counted and shown but does not alert. Repeat
bursts from the same PID inside 60 s are collapsed, so one long job alerts once:

```
PID 2126 ("encryptor") wrote 200 files in 1.0s, 160 with a ransomware marker  →  VERDICT: SUSPICIOUS
```

Read-only opens (`O_RDONLY`, `O_PATH`) are traced, displayed and counted in the
totals, but they never enter the window (the `opens` field of an alert is that
write-only window count): a recursive scan, indexer, archive
reader or antivirus sweep opens hundreds of thousands of files per second and
modifies none of them, while an encryptor writes every file it touches. Opening
a directory (`O_DIRECTORY`) is dropped in the kernel, because it identifies no
file at all. The flags are read from the syscall arguments in the eBPF program —
the intent is never guessed from a path.

Opens under `/proc`, `/sys` and `/dev` do **not** count towards the burst window:
they are kernel interfaces and device nodes, not data access, and daemons such
as `systemd-udevd` and `journald` scan them constantly. Those events still appear
in the stream and in the total-open counters; only burst detection ignores them.
`/dev/shm` is a real tmpfs and is still counted.

The threshold is configurable at runtime via the API or CLI:

```bash
# Lower threshold for high-security environments
sudo talus-monitor monitor --alert-threshold 20

# Filter by extension (e.g. detect .enc/.pdf mass opens)
sudo talus-monitor monitor --filter-ext enc
```

Cut false positives from known-busy, trusted programs (backups, compilers, indexers) with
`--ignore-comm` (repeatable). Their events are still counted and shown; only the burst
alert, and any response driven by it, is skipped. Names match the kernel `comm` (max 15 bytes):

```bash
sudo talus-monitor monitor --ignore-comm rsync --ignore-comm cc1plus
```

Only ignore programs you trust: an attacker who can rename their binary to an ignored name
would not be alerted on.

### Composite early verdict (always on)

The open-rate window is the trigger, not the whole detector. Every active 1-second
window also accumulates independent evidence:

- known ransomware-marker extensions (`.lockbit`, `.akira`, `.conti`, …),
  family-specific only — generic suffixes such as `.locked`, `.enc` or `.vmdk`
  belong to ordinary backups, encryption CLI output and VM disks,
- distinctive ransom-note filenames from the Externum database,
- `unlink`/`chmod`/`rename`/`truncate` activity (the delete-and-replace half
  of encryption),
- writes under autostart / persistence paths,
- network egress while files are being touched,
- activity spread across directories and file extensions.

The filesystem probes cover both modern and legacy entry points: `openat`,
`open`, `openat2`, `unlinkat`, `unlink`, `fchmodat` and `chmod`. A direct
syscall or a libc wrapper that picks the older variant is not a blind spot.

These signals produce a transparent 0–100 score. A plain threshold burst needs
a score of at least 35: a marker extension alone (35–40), a ransom note plus
any spread (35), or destructive activity plus spread (35) qualify, while the
directory/extension spread of a normal build or package install (20) does not.
A process can receive an **early verdict** after 12 opens/s instead of the
configured 200 only when the score reaches 65 *and* the window contains at
least one family-specific marker extension or ransom note, which requires
several strong signals at once — for example a marker-extension burst plus a
destructive burst. Plain-burst verdicts are rate-limited to one per process
per 60 s; early verdicts are exempt. A clean read-only scan never enters the
window at all, so it needs no allowlisting. The alert carries its score and
reasons in JSON (`score`, `early`, `reasons`), plain-text output and the TUI,
so an operator can audit the verdict instead of trusting an opaque number.

This logic lives in the shared monitor core: it applies identically to the MIT
and Enterprise builds, whether or not `--memlp` is enabled. The family-specific
marker set comes from [the Externum knowledge base](data/ransomware/knowledge.ext)
(93 families, 114 family-specific extensions, 19 distinctive ransom-note names).
Externum exports a 851-byte sorted marker artifact and a 400-byte ransom-note
artifact, which the shared core embeds and binary-searches using only `std`;
the full JSON stays outside
the binary. Production needs neither an Externum runtime nor a JSON parser for
this path.

### Updating (opt-in)

```bash
talus-monitor update            # check only, changes nothing
talus-monitor update --install  # download, verify SHA-256, replace the binary (asks y/N)
```

The monitor never contacts the network on its own; `update` runs only when you type it.
It verifies the SHA-256 checksum and the `*.sigstore.json` Sigstore bundle from the
release (and offers to install `cosign` into `~/.local/bin` if it is missing).
**On 0.8.5 the updater is broken** — use the one-time manual replace command above
for the 0.8.5 → 0.9.0 jump.

#### Incremental file updates (`talus.update`)

The repository keeps a `talus.update` manifest (JSON, version 1) at its root.
CI regenerates it after every push to `master`, so it names the files that are
present and the commit they came from. To pull **only the files whose content
changed**, run:

```bash
talus-monitor update --files                    # default: ~/.local/share/talus
talus-monitor update --files --dest /opt/talus  # custom directory
talus-monitor update --files --yes              # no confirmation prompt
```

The updater downloads `talus.update`, hashes each local copy and fetches only
missing files or files with a different SHA-256. Paths are validated (no `..`,
no absolute paths), sizes and hashes are checked before writing, writes are
atomic, and the applied manifest is stored as `<dest>/.update`. An interrupted
run retries the remaining files next time.

### Response: automated termination

With `--auto-kill`, Talus sends `SIGKILL` to the offending process immediately on verdict:

```bash
# EDR mode: detect + respond
sudo talus-monitor monitor --auto-kill
```

```rust
// The response layer — ~30 lines of Rust
fn kill_process(pid: u32) -> bool {
    let rc = unsafe { libc::kill(pid as i32, libc::SIGKILL) };
    rc == 0
}

// Fired inside the detection engine on verdict:
if self.auto_kill {
    let result = kill_process(ev.pid);
    outputs.push(Output::Action(ResponseAction {
        ts: ev.ts.clone(),
        pid: ev.pid,
        action: format!("SIGKILL sent to PID {}", ev.pid),
        success: result,
    }));
}
```

This is extensible — the `ResponseAction` interface supports `kill`, cgroup freeze, network quarantine, or any custom response.

### Detection: MeMLP neural engine (`--memlp`)

Beyond the heuristic window, Talus embeds **MeMLP** — a **M**odular **e**mbedded **M**ulti-**L**ayer **P**erceptron model built from scratch (no `ndarray`, no `tch`, no ONNX — just a few KB of dependency-free Rust). The same architecture powers the neural terrain generator in the NV2 voxel engine, re-targeted here at process behaviour.

| Module | Shape | Task |
|---|---|---|
| `ransomware` | 10 → 24 → 16 → 3 | benign / suspicious / ransomware |
| `lateral` | 10 → 12 → 2 | lateral-movement suspect |
| `persistence` | 10 → 12 → 2 | autostart-persistence suspect |
| `exfil` | 10 → 12 → 2 | network-exfiltration suspect (egress × bulk/entropy activity) |

Every module consumes the same **10-feature behavioural embedding** per PID (open rate, exec+network rate, filename Shannon entropy, ransomware-marker extension fraction, extension/artifact diversity, fs-mutation rate, destructive fraction, distinct-file spread, autostart-path hits, network fraction). A distinctive ransom-note name saturates artifact diversity. Windows decay with a 1-second half-life, mirroring the heuristic window; `/proc`, `/sys` and `/dev` opens are excluded.

The shipped ransomware head is trained offline on 48,040 behavioural windows from seven ransomware families plus goodware, derived from the public CSU-Ransomware-Data corpus, mixed with teacher-labelled synthetic samples and the built-in anchors. On the held-out drift phase it scores **AUC 0.9965**, **90.3% ransomware recall**, and **0% benign class-2 false positives**; all 11 anchors keep their intended verdict. The 18 KB checkpoint is embedded in the binary, so no data file is needed at runtime. Reproduction, provenance, the 10-feature mapping and its limits are in [`data/training/README.md`](data/training/README.md).

The engine **scores every alert** and **continues training online**: one backpropagation step (cross-entropy loss, gradient clipping, bounded updates) against transparent heuristic teachers on every tenth alert, plus up to four active-PID background samples per second. A user checkpoint still overrides the embedded weights; without one, the agent starts from the trained model. Checkpoints persist as JSON and reload on the next run, so the model keeps learning across restarts.

```bash
# Enable the neural engine (checkpoint auto-saves every 30s)
sudo talus-monitor monitor --memlp

# Explicit checkpoint location (loaded on start, saved on shutdown + autosave)
sudo talus-monitor monitor --memlp --memlp-checkpoint /var/lib/talus/memlp.json
```

Alerts carry the neural verdict in every output channel:

```
12:00:03 SUSPICIOUS [4132] encrypt.sh opened 50 files in 1s!  [MeMLP R:ransomware 91% L:normal 99% P:suspect 74% E:normal 99%]
```

```json
{"type":"alert","pid":4132,"comm":"encrypt.sh","opens_in_1s":50,
 "memlp":{"ransomware":{"module":"ransomware","class":2,"label":"ransomware","confidence":0.91}, ...}}
```

---

## Requirements

| Requirement | Notes |
|---|---|
| Linux kernel **5.8+** | eBPF + tracepoint support |
| **root** (`CAP_BPF` / `CAP_SYS_ADMIN`) | Required to load eBPF programs |
| Rust **nightly** + `rust-src` | Builds eBPF with `-Z build-std` |
| `bpf-linker`, `clang` | eBPF toolchain |
| BTF (`/sys/kernel/btf/vmlinux`) | Recommended for CO-RE |

---

## Usage

```bash
# EDR mode — detect and auto-kill
sudo talus-monitor monitor --auto-kill

# Lower threshold for stricter detection
sudo talus-monitor monitor --auto-kill --alert-threshold 20

# Monitor only (no kill)
sudo talus-monitor monitor

# Filter by extension
sudo talus-monitor monitor --filter-ext pdf

# JSON output for external pipelines
sudo talus-monitor monitor --json | jq .

# Plain text log
sudo talus-monitor monitor --plain

# The web dashboard is not in this build.
sudo talus-monitor monitor --web 0.0.0.0:8080
#   -> "--web is an Enterprise feature and is not in this build."

# MeMLP neural detection engine (online training + JSON checkpoints)
sudo talus-monitor monitor --memlp
sudo talus-monitor monitor --memlp --memlp-checkpoint /var/lib/talus/memlp.json

# Self-diagnostic
sudo talus-monitor monitor --diagnose

# Canary self-test: harmless burst in a temp dir, must produce an alert
sudo talus-monitor selftest --canary
```

### CLI Reference

| Flag | Default | Description |
|---|---|---|
| `-b, --bpf <PATH>` | auto | Path to compiled eBPF object |
| `--alert-threshold <N>` | `200` | Candidate at N+ writes/s; an alert also needs evidence (score ≥ 35) |
| `--auto-kill` | off | **Send SIGKILL to processes that trigger alerts** |
| `--filter-ext <EXT>` | all | Filter by file extension |
| `--top-files <N>` | `8` | Top files in TUI |
| `--json` | off | Newline-delimited JSON output |
| `--plain` | off | Plain text log |
| `--memlp` | off | Enable the MeMLP neural detection engine |
| `--memlp-checkpoint <PATH>` | `~/.local/share/talus/memlp.json` | MeMLP checkpoint (load on start, autosave every 30s) |
| `--diagnose` | off | 5-second self-diagnostic |
| `--web <ADDR>` | off | Enterprise only — always refuses in this build |

---

## Build Variants

```bash
# TUI-only (default, 1.7MB)
./build.sh

# Web-featured (2.5MB) — REST API, WebSocket, Prometheus
./build.sh --web

# Headless core: no ftui, no crossterm, no TUI (plain/JSON output only)
cargo build --release --no-default-features

# Both variants
./build.sh --all
```

| Variant | Size | Dependencies |
|---|---|---|
| `talus-monitor` | 1.7MB | aya, frankentui (ftui), chrono, crossterm |
| headless (`--no-default-features`) | smaller | aya, chrono — no UI crates |
| `process-monitor-web` | 2.5MB | +axum, tokio, tower-http, prometheus-client |

---

## TUI Controls

| Key | Action |
|---|---|
| `q` / `Esc` | Quit |
| `p` | Pause / resume |
| `c` | Clear all panels |
| `↑`/`↓` / `k`/`j` | Scroll |
| `Tab` | Next panel |
| `1`-`7` | Jump to panel |
| `/` | Search mode |
| `?` / `h` | Help overlay |

### TUI Panels (7)

The bottom **RATES** strip is a braille waveform (2×4 dots per cell): exec/s,
open/s and alert/s share one timeline, with dotted guides and the current
values in the title.

| # | Panel | Description |
|---|---|---|
| 1 | **EVENTS** | Live event log with search/filter |
| 2 | **PROCESSES** | Hierarchical process tree with alert counts |
| 3 | **NETWORK** | Real-time connections (connect/accept/send/recv + IP:port) |
| 4 | **TOP FILES** | Most-opened files with Shannon entropy |
| 5 | **FILE TYPES** | Extension frequency with coloured bars |
| 6 | **ALERTS** | Alert history + response actions |
| 7 | **HEATMAP** | Syscall frequency visualisation |

---

## Web Dashboard

Enterprise. The dashboard, its REST API, the WebSocket stream and `/metrics`
are built from a private crate and are not in this repository — see
[Licensing](#licensing--pricing).

What this build does with `--web`:

```
$ talus-monitor monitor --web 0.0.0.0:8080
--web is an Enterprise feature and is not in this build.
This binary is MIT licensed and contains no dashboard code.
```

Endpoints, when running an Enterprise build: `/`, `/ws`, `/api/v1/stats`,
`/api/v1/processes`, `/api/v1/files`, `/api/v1/extensions`, `/api/v1/license`.

---

## Operator View (TUI + Web + Desktop)

Talus provides three operator interfaces:

- **TUI** — 7-panel terminal interface for local investigation. Cyberpunk aesthetic, process trees, heatmaps, sparklines and a live braille rate waveform. Runs anywhere, no browser needed.
- **Web Dashboard** — browser-based UI with WebSocket live stream, REST API for integration, and Prometheus metrics for Grafana/monitoring stacks.
- **Desktop App (Tauri + React)** — native desktop GUI built with Tauri 2 + React 19 + Recharts. Connects to the talus backend via WebSocket and REST API. See [`talus-tauri/`](talus-tauri/) for source.

All three consume the same detection engine — the agent is **headless-capable** and can run as a background daemon with JSON output piped to external SIEM/storage.

---

## Project Structure

```
talus-process-monitor/
├── process-monitor/          # Userspace: detection engine + TUI. MIT.
│   └── src/
│       ├── lib.rs            # the engine, as a library
│       ├── main.rs           # CLI, mode selection, signal handling
│       ├── monitor.rs        # eBPF loading, perf reader, detection, Responder
│       ├── tui.rs            # 7-panel frankentui (ftui) cyberpunk interface
│       ├── license.rs        # key format, machine binding, entitlements
│       ├── audit.rs          # signed hash-chain log
│       ├── memlp.rs          # neural detection engine
│       ├── sandbox.rs        # seccomp / caps / Landlock
│       ├── watchdog.rs       # agent health
│       └── storage/mod.rs    # event pipeline + EventSink seam
│
│   Enterprise, in a private crate and not in this tree:
│     web.rs                  axum dashboard, REST API, WebSocket, /metrics
│     ffi.rs                  C FFI bindings (libtalus)
│     storage/{kafka,clickhouse,memgraph}.rs
├── process-monitor-ebpf/     # Kernel side (#![no_std], aya-ebpf)
│   └── src/
│       ├── main.rs           # execve/openat → PerfEventArray
│       ├── network.rs        # connect/accept/sendto/recvfrom + sockaddr
│       └── fs.rs             # mkdir/unlink/kill/chmod tracepoints
├── frankentui/               # FrankenTUI — self-hosted terminal UI kernel
│   └── ftui-*/               # ftui-core, ftui-render, ftui-runtime, ... (crates)
├── c-ebpf/                   # Standalone C eBPF programs (ebpf.c, process_monitor.bpf.c)
├── go-agent/                 # Go CLI agent (HTTP/WebSocket client)
├── go-web/                   # Go web frontend (main.go)
├── c-api/                    # C header for libtalus (Enterprise — header only, impl is private)
├── talus-tauri/              # Tauri desktop dashboard (React + Rust)
├── k8s/                      # Kubernetes manifests (DaemonSet, Service)
├── proto/                    # Protobuf schema (gRPC)
├── fuzz/                     # Fuzzing harness
├── demos/                    # Recorded demo tape
├── docs/                     # Landing page, reports (TEST_REPORT, VERIFICATION-EBPF, NEW_FEATURES), licensing docs
├── screenshots/              # TUI screenshots
├── build.sh                  # Build script (--all / --check)
├── install.sh                # Distro-aware installer
├── install-gui.sh            # Graphical (zenity) installer
└── Cargo.toml                # Workspace definition
```

---

## Tested Live on Linux

Talus has been **deployed and tested on real hardware** running Linux:

```bash
# Verify eBPF tracepoints exist
ls /sys/kernel/tracing/events/syscalls/sys_enter_execve/id

# Load and attach eBPF programs
sudo talus-monitor monitor --diagnose

# Watch live events in another terminal
ls -la /tmp
# → Talus shows: 14:09:16 OPEN [29645] bash → /tmp

# Test auto-kill
sudo talus-monitor monitor --alert-threshold 3 --auto-kill
# In another terminal: for i in $(seq 1 100); do touch /tmp/f$i; done
# → Talus kills the process after 3 opens in 1s

# Verify with bpftool
bpftool prog list      # shows attached tracepoints
bpftool map dump name events  # shows perf event array
```

---

## Docker / Kubernetes

```bash
# Docker (--privileged: eBPF needs kernel access; BTF mounted read-only for CO-RE)
docker build -t talus-process-monitor .
docker run --privileged --pid=host -v /sys/kernel/btf:/sys/kernel/btf:ro talus-process-monitor

# Kubernetes (DaemonSet on every node)
kubectl apply -f k8s/
```

---

## Enterprise Maturity

Talus follows a **20-level enterprise maturity model** — from open-source prototype to Fortune 500 ready.

| Level | Area | Status |
|---|---|---|
| L0 | Open Source Prototype | ✅ |
| L1 | Supply Chain Security (cargo-deny, SBOM, gitleaks) | ✅ |
| L2 | Build Provenance (SLSA, cosign, attestation) | ✅ |
| L3 | Security Hardening (seccomp, caps, Landlock, audit) | ✅ |
| L4 | Quality Gates (213 tests, clippy clean) | ✅ |
| L5 | Agent Sandbox (seccomp-BPF, capability drop, Landlock) | ✅ |
| L6 | Signed Audit Log (hash chain, SOC2 compliance) | ✅ |
| L7 | Web Security (TLS, API auth, restricted CORS) | ✅ |
| L8–L20 | Observability → Compliance → Enterprise | 🔜 |

📄 [Full Enterprise Report (PDF)](docs/talus-enterprise-maturity-report.pdf) · [Maturity Model](MATURITY.md)

---

## Security & Hardening

Talus is a security agent — it must be secure itself. Enterprise edition includes:

### Agent Self-Sandboxing (`sandbox.rs`)

| Layer | Mechanism | What it does |
|-------|-----------|-------------|
| **Capability dropping** | `prctl(PR_CAPBSET_DROP)` | Drops from root to 3 caps: `CAP_BPF`, `CAP_PERFMON`, `CAP_NET_ADMIN` |
| **seccomp-BPF** | Whitelist syscall filter | Allows only ~75 syscalls needed for event loop; blocks `ptrace`, `bpf`, `execve`, `fork`, `open_by_handle_at`, `mount`, `init_module` |
| **Landlock LSM** | Kernel ≥5.13 filesystem restrictions | Read-only access to `/sys/kernel/debug`, `/proc`, `~/.config/talus`, BPF object path only |

```bash
[sandbox] dropped 37 capabilities, kept: CAP_BPF, CAP_PERFMON, CAP_NET_ADMIN
[sandbox] seccomp-BPF filter installed (75 allowed syscalls)
[sandbox] Landlock FS restrictions applied
[sandbox] hardening applied ✓
```

If the seccomp filter cannot be installed, the agent prints a loud SECURITY
WARNING and records a `SANDBOX_DEGRADED` entry in the audit log — an unhardened
deployment is visible in the audit trail, not just on stderr.

### Signed Audit Log (`audit.rs`)

Every license operation is recorded in a **tamper-proof hash chain** (SOC2/ISO27001 compliance):

```
Each entry = SHA-256(HMAC(machine_key, prev_hash + timestamp + event + license_id + detail))
```

| Event | When |
|-------|------|
| `ACTIVATED` | License key activated |
| `DEACTIVATED` | License deactivated |
| `EXPIRED` | License expired |
| `MISMATCH` | Machine fingerprint mismatch |
| `TRANSFER` | License transferred to another machine |
| `TRIAL_RESET_DENIED` | Trial file deleted but the audit trail shows a prior trial — re-trial refused |
| `SANDBOX_DEGRADED` | seccomp filter could not be installed — the agent runs unhardened and says so in the audit trail |

```bash
talus-monitor license audit-log          # Show last 20 entries
talus-monitor license verify-audit       # Verify hash chain integrity
```

**Tamper-evidence & concurrency hardening:** appends take an exclusive file
lock on `audit.log.lock` (verify takes a shared lock), so concurrent processes
— e.g. the monitor and the license CLI — can no longer fork the hash chain.
A hidden anchor file (`.audit.anchor`, HMAC over `last_entry_hash | entry_count`)
detects log truncation, deletion and rewrites. The HMAC key is a random 32-byte
value persisted once at `.audit.key` (0600) — it no longer depends on the
volatile machine fingerprint (hostname/MAC changes used to invalidate the whole
history); a legacy machine-derived key is kept only to verify pre-existing logs.

A concurrent-writers regression test (multi-threaded appends interleaved with
reads) guards the chain-integrity invariant.

### License Security (`license.rs`)

| Feature | Implementation |
|---------|---------------|
| **Ed25519 signing** | License keys signed with Ed25519 keypair |
| **Machine fingerprint** | License bound to hardware (CPU, motherboard, MAC) |
| **Encryption at rest** | XOR encryption with machine-derived key |
| **File permissions** | `0600` on `license.dat`, `0700` on config dir |
| **Rate limiting** | Max 5 activation attempts per 5 minutes |
| **Binary integrity** | XOR checksum detects key substitution |
| **Config HMAC** | HMAC on `license.dat` + `.trial.dat` detects tampering |
| **Offline grace** | 30-day grace period without internet |
| **Downgrade protection** | Cannot downgrade from Enterprise |
| **Server-side seat enforcement** | `max_seats` checked in D1 at activation (`license-server/`) |
| **Signed-key cache binding** | Local cache re-verified against the Ed25519 signature on every load — edited tier/expiry is rejected |
| **Trial integrity tag** | SHA-256 tag ties the trial marker to binary + machine — copied/edited trial files are voided |
| **Trial reset guard** | Deleting `.trial.dat` does not restart the trial — a recorded trial lifecycle (or a truncated/deleted audit log) makes a second 30-day trial impossible |
| **Public-key-only server** | The activation worker cannot forge licenses even if fully compromised |

### Web Dashboard Security (`web.rs`)

| Feature | Implementation |
|---------|---------------|
| **TLS (rustls)** | Self-signed cert, HTTPS only |
| **API token auth** | `Authorization: Bearer <token>` or `X-API-Token: <token>` |
| **Restricted CORS** | Only `https://localhost` allowed |
| **Auth on all endpoints** | `TALUS_WEB_AUTH=1` env var enables auth on GET/POST |

### Watchdog (`watchdog.rs`)

Fail-closed heartbeat monitoring — if the eBPF pipeline crashes:

```bash
[watchdog] ⚠ ALARM: no heartbeat for 10s — eBPF pipeline may be unresponsive
[watchdog] ✓ heartbeat restored — pipeline recovered
```

Webhook alarm via `TALUS_ALARM_WEBHOOK` env var.

---

## Licensing & Pricing

Talus is MIT licensed and always will be. What you pay for is a different set
of software, not a different tier of this one.

**In this repository, MIT, no key, no limits, no expiry:**

- eBPF process monitoring, 7-panel TUI, JSON and plain-text output
- ransomware detection: scoring, sweep detectors, the MeMLP neural engine
- the signed audit log (hash chain)
- agent sandboxing (seccomp, capabilities, Landlock)
- the storage pipeline and every `license` subcommand

**Not in this repository — Hartwell Labs builds and ships these:**

| Enterprise | What it is |
|---|---|
| Automatic response | terminate or suspend a process on a verdict |
| Web dashboard & REST API | serve detection over HTTP with auth |
| WebSocket live stream | push events to a browser |
| Prometheus `/metrics` | scrape counters without parsing logs |
| Kafka / ClickHouse / MemGraph / Syslog | ship events into your existing stack |
| C FFI library | embed Talus in another product |
| Priority support | answered by the person who wrote it |

There is no flag that turns any of this on, because none of it is here. The
build in this repository contains no `kill(2)` call, no dashboard and no
exporter. `monitor::Responder` is what acts on a detection verdict, and its
default observes; `storage::EventSink` feeds the exporters, and the default
list is empty. An MIT build with `--auto-kill` reaches the verdict and reports
that no response was sent.

### Why the split falls here

The judgement is the part you have to be able to read before you trust an
agent that can end a process: the thresholds, the scoring, the neural engine,
the audit chain. That stays open and auditable. Only the part that acts is
closed.

Licence: MIT ([LICENSE](LICENSE)). Commercial terms for the table above:
contact@hartwell-labs.pl.

### License Management

```bash
talus-monitor license show              # View license status
talus-monitor license activate <KEY>    # Activate online
talus-monitor license deactivate        # Deactivate
talus-monitor license export-json       # Export as JSON
talus-monitor license backup license.json       # Backup
talus-monitor license restore license.json      # Restore
talus-monitor license transfer          # Transfer to another machine
talus-monitor license audit-log         # View audit trail
talus-monitor license verify            # Verify validity
```

### 30-Day Enterprise Trial

Talus includes a **30-day Enterprise trial** on first run. No activation required — all Enterprise features are available during the trial period.

### Getting a License

Enterprise licenses are sold directly by the author:

- 🛒 Purchase online at [hartwell-labs.pl/talus](https://hartwell-labs.pl/talus)
  — $50 per machine per year for a single machine, $30 per machine from ten
  machines up. See the pricing **structure** in
  [docs/pricing-tiers.md](docs/pricing-tiers.md)
- 📧 Contact: [@BartoszOsiej](https://github.com/BartoszOsiej) — volume &
  team agreements
- 📜 Terms: [docs/EULA.txt](docs/EULA.txt)

### Licensing, precisely

The project is MIT licensed **with one exception**. See [LICENSE](LICENSE) and
[LICENSE.commercial](LICENSE.commercial), and read [NOTICE](NOTICE) before
relying on either.

**MIT, permanently, with no key and no limits:**

- the eBPF probes and the bpf object
- scoring, sweep detectors, the MeMLP engine
- the signed audit chain, the self-sandbox, the watchdog
- the TUI, the JSON and plain-text output
- the CLI, including every `license` subcommand

**Commercial — the automatic response path:**

- the function that terminates or suspends a detected process, and the
  entitlement check that gates it

Running the detector costs nothing and always will. Running it *without* the
automatic response costs nothing. Running the automatic response on a machine
where it can end a process needs a subscription — which is also the only thing
the subscription buys, because it is the only part that is not MIT.

Two things worth being clear about:

1. **This split cannot undo history.** Versions of this repository published
   before the split carried a plain MIT licence, and MIT is a grant that no
   later notice can withdraw. Copies obtained earlier keep the response path.
   See [NOTICE](NOTICE).
2. **The entitlement check is a runtime gate, not a build boundary.** The
   licence is the real boundary; anyone treating the technical one as the legal
   one is relying on the wrong thing.

## Support & Services

Need help deploying Talus, or want it tuned to your environment?

Talus is sold per machine. One key is one seat; there is no separate
"number of users" to buy.

- **Enterprise — $50 per machine / year** (1–9 machines): [checkout](https://buy.stripe.com/4gMaEY2JYae4ekV2np2Fa02)
- **Enterprise Fleet — $30 per machine / year** (10 machines and up): [checkout](https://buy.stripe.com/dRmbJ270e5XO1y96DF2Fa07)
- **Support Session — $150**: 60-minute 1:1 call plus written config. Threshold
  tuning for your workload, false-positive triage, systemd and alert routing,
  response-playbook design. Email to book.
- Volume, on-prem or custom integrations: contact@hartwell-labs.pl

Prices are in USD everywhere. Polish customers are charged in dollars on the
same product — there is no second price list.

What Enterprise adds is in the table above, and none of it is in this
repository. What this repository contains is MIT, permanently, and needs
neither a key nor a checkout.

### How Licensing Works

```
talus-keygen issue ──► signed key (Ed25519) ──► customer
                                                  │
                                        talus-monitor license activate <KEY>
                                                  ▼
              Cloudflare Worker + D1 (primary, free tier) ── signature
              check, expiry, revocation, seat limits ──► activation token
              (automatic failover: talus-license-failover worker —
               same shared storage, transparent for the client)
```

Checkout runs on Stripe. A successful payment issues the key by email, and
`talus-monitor license activate <KEY>` binds it to one machine. Keys are
signed offline and stored only as hashes, so a stolen database does not yield
a usable licence.

- Keys are **Ed25519-signed**; the binary embeds only the public key
- The **activation server** (`license-server/`) holds the public key only —
  the signing key never leaves the owner's machine
- **Automatic failover**: activation, deactivation and store-key redemption
  try the primary server first, then the failover worker — both serve the
  same shared storage, so seats and revocations are identical everywhere.
  Override with `TALUS_LICENSE_SERVER` (primary) and
  `TALUS_LICENSE_SERVER_FAILOVER` (comma-separated endpoints; set it to an
  empty string to disable failover)
- **Seats are enforced server-side**; moving a machine is
  `deactivate` → `activate`
- Revoked or expired keys are refused at activation; local cache is
  re-verified against the signed key on every load

Customer walkthrough: [docs/customer-activation-guide.md](docs/customer-activation-guide.md)

### Admin Panel (owner only)

The license server ships with a browser admin panel — the worker serves it
at [`/admin`](https://talus-license-server.metaforicmail.workers.dev/admin).
Login is two-factor: auth code (`ADMIN_TOKEN`) + a 6-digit TOTP code from
Google Authenticator. Sessions last 12 h; a used TOTP code can never be
replayed. There is also a local-only variant in [`admin-panel/`](admin-panel/)
(token never leaves your machine). Day-to-day ops:

```bash
scripts/issue-license.sh        # issue a signed license key
scripts/revoke-license.sh       # block a key everywhere
scripts/list-activations.sh     # who activated where
scripts/health-check.sh         # is the server up
../scripts/setup-totp.sh        # one-time: enable TOTP login for /admin
```

### Source Code License

MIT (see [LICENSE](LICENSE) for details)

---

## Deep Dives

Extended dossiers (architecture, verification, benchmarks, error codex) ship in this repo:
- [VERIFICATION-EBPF.md](docs/VERIFICATION-EBPF.md)
- [SECURITY.md](SECURITY.md)
---

<div align="center">

**[Hartwell Labs](https://github.com/Hartwell-Labs)** — security systems, languages and tools, built in the open.

[Website](https://hartwell-labs.github.io) · [All products](https://hartwell-labs.github.io/products/) · [Security policy](https://hartwell-labs.github.io/security/) · [Report a vulnerability](https://hartwell-labs.github.io/security/)

<sub>MIT License · © 2026 Hartwell Labs</sub>

</div>
