# Changelog

All notable changes to talus-process-monitor will be documented in this file.

## [0.9.0] - 2026-12-21

### Added
- Braille rate strip: the three separate RATES line charts are replaced by one
  built-in braille waveform (2×4 dots per cell) overlay — exec/s (green),
  open/s (cyan) and alert/s (red) on a shared timeline with dotted guides.
  The renderer is a small self-contained module (`src/tui/braille.rs`), so it
  adds no dependency (the `dotmax` crate pulls Ratatui 0.29 and a second
  crossterm, which is why it was not used).
- MeMLP `exfil` head: a fourth specialist module (10 → 12 → 2) scores network
  egress paired with bulk or high-entropy file activity. Alerts now carry
  `E:normal/suspect`, `Assessment::is_threat()` covers it, and the model grows
  from 1,031 to 1,189 parameters. Existing checkpoints without the `exfil`
  field load with a deterministic pre-fitted head — no version bump needed.
- Ransomware knowledge base expanded from 76 to 93 families (80 → 114
  marker extensions, 15 → 19 ransom-note names): STOP/DjVu, Dharma/CrySiS,
  Zeppelin, Snatch, MegaCortex, BlueSky, Eldorado, Cerber, CryptXXX, Sage,
  Scarab, Globe, XData, SynAck, SamSam, Hermes and BitPaymer. `knowledge.ext`
  is the source; `.json`, `.markers` and `.notes` were regenerated from it.

### Changed
- FrankenTUI upgraded from 0.6.0 to 0.7.0 (the newest release that builds on
  stable Rust; 0.9+ uses nightly-only `#![feature]` gates).
- Core/TUI boundary: the monitor poll thread and the immutable snapshot types
  moved out of `tui.rs` into `src/dashboard.rs`. The dashboard only receives
  `DashboardSnapshot` values over a channel and never reads monitor internals.
- The TUI is now an optional feature (`tui`, enabled by default).
  `cargo build --no-default-features` builds the headless detection core with
  no ftui, no crossterm and no palette code; `talus-monitor` then supports
  `--plain` / `--json` and refuses TUI mode with a clear message, and
  `talus-config` / `talus config` fall back to printing the config.
- Palette gating: `theme::Background` stays in the core (config files use it),
  while `Theme` and the colour accessors compile only with the `tui` feature.
- Refactoring: removed the per-chart label overlay helper and the chart
  imports from the TUI; the rate strip is one render path instead of three.

### Fixed
- `talus update` no longer trusts GitHub's `/releases/latest` marker. The
  repository also publishes another product's releases
  (`plesk-extension-v0.9.0`), and when such a release was the newest one the
  updater compared Talus's version with that tag and failed with
  `could not compare versions`. It now lists releases and selects the highest
  published non-prerelease Talus tag (`vX.Y.Z`), ignoring drafts and other
  product tags.
- Refreshed vulnerable transitive crates in `Cargo.lock`: `curve25519-dalek`
  5.0.0 → 5.1.0, `serde_json` 1.0.154 → 1.0.157, `url` 2.5.8 → 2.5.9
  (fixes RUSTSEC-2026-0620, -0649, -0659, -0592 and related advisories that
  failed the Supply Chain Security audit).
- `installer/Cargo.lock` was stale (pinned the path crate at an older version
  and pulled an old dependency set), so the release workflow's `cargo build
  --release --locked --manifest-path installer/Cargo.toml` step failed and the
  release went out without `talus-tui`, `talus-installer` or checksums. The
  lockfile is regenerated to match the 0.9.0 tree.
- Release signing now writes a Sigstore bundle (`*.sigstore.json`, plus
  `*.pem` and `*.sig`) and the workflow fails when cosign signing fails instead
  of silently skipping it. `talus update --install` verifies the bundle with
  `cosign verify-blob --bundle`, and when `cosign` is missing it offers to
  download the official binary into `~/.local/bin` (checked against cosign's
  published SHA-256) instead of failing with an install instruction.

## [0.8.6] - 2026-11-16

### Changed
- A threshold burst is no longer a verdict on its own. A plain 200 writes/s
  with no independent evidence (`score: 0`, empty `reasons`) — a backup,
  archive extraction, `npm install` or dataset generator — is counted and
  shown but does not alert. A plain burst now needs a composite score of at
  least 35: a marker extension (35–40), a ransom note plus any spread (35), or
  destructive activity plus spread (35). Early verdicts are unchanged.
- Plain-burst verdicts for one PID are collapsed for 60 s, so a long job that
  pauses for a second and starts a fresh 1 s window no longer re-alerts on
  every burst. Early verdicts (score ≥ 65 plus marker or note) are exempt.
- `.trial.dat` is no longer part of the license integrity HMAC. The trial
  record has its own machine-bound checksum and is rewritten by the trial
  lifecycle, so hashing it here made the next startup log a bogus
  `CONFIG_TAMPERED` and refuse a valid license. The snapshot is now versioned
  (`v2:`), migrated once, and refreshed whenever `license.dat` is written or
  cleared.
- Only opens that can modify a file count towards the 1-second burst window.
  The eBPF program now reads the syscall flags and tags a plain `O_RDONLY`
  open as a separate event type (11, `EVENT_OPEN_READ`); the payload is
  unchanged, so an older userspace still parses it. Recursive scans, indexers,
  archive readers and antivirus sweeps open hundreds of thousands of files per
  second and write none, so they can no longer reach the threshold, while an
  encryptor still writes everything it encrypts. Directory traversal
  (`O_DIRECTORY`) is dropped in the kernel. Read-only events stay visible in
  the stream, the totals and the audit trail.
- Fewer false positives, same coverage. The marker list now has a single source
  of truth: the Externum artifact. The stale hard-coded table in `memlp.rs`
  kept matching `.locked`, `.encrypted`, `.enc`, `.crypt`, `.onion` and the
  VMware disk suffixes (`.vmdk`, `.vmx`, ...) long after they were dropped
  from the database; it is gone, so a legitimate encryption job, backup or VM
  host no longer reads as a family hit. 80 family-specific markers remain.
  Extensions that existed only in the deleted table (legacy Cerber, Nokoyawa
  and misc community lists) lose extension-only attribution; they are still
  covered by the burst, destructive-burst and ransom-note signals, and can be
  restored through `knowledge.ext`/Externum.
- An early verdict needs a marker extension or ransom note in the window on
  top of the score of 65, so a destructive burst alone cannot produce one.
  `.locked` and `.encrypted` are no longer markers at all: both were generic
  defaults (Hunters, BadRabbit) that collided with ordinary files.
- Default `--alert-threshold` is 200 opens/s (was 50), and the
  directory/extension-spread signals need 8 distinct values (were 3 and 5).
  Backups, indexers and compilers no longer trip a verdict on a normal pass.

## [0.8.5] - 2026-11-16

### Added
- Offline-trained MeMLP ransomware checkpoint embedded in the agent
  (`data/memlp/ransomware-v1.json`, 18 KB, 1,031 parameters). It is trained on
  48,040 windows from seven ransomware families plus goodware, derived from
  CSU-Ransomware-Data, mixed with
  teacher-labelled synthetic samples and anchor copies. Held-out drift phase
  3c: AUC 0.9965, ransomware recall 90.3%, benign class-2 false positives 0.0%,
  and 11/11 anchors correct. Coverage is seven families, not all 64 in MLRan.
  The reproducible pipeline, manifest, held-out report, feature mapping and
  licence caveat live in `data/training/`; no raw corpus is committed.
- Embedded ransomware knowledge base written in Externum at
  `data/ransomware/knowledge.ext`. It covers 76 families and 80
  family-specific marker extensions, with aliases, platforms, first-seen dates,
  ransom notes, initial access, ATT&CK techniques, targets and references.
  `generate.sh` exports deterministic JSON plus a 618-byte sorted marker set;
  only the marker set is embedded, using a std-only binary search. The full
  JSON stays outside the binary. This keeps MIT and Enterprise small, adds no
  dependency, and needs no Externum or JSON parser in production.
- Filesystem coverage now includes legacy `unlink`, `chmod` and `open`, plus
  `openat2`, `rename`, `renameat`, `renameat2` and `truncate`, alongside the
  existing `unlinkat`, `fchmodat` and `openat` tracepoints. Direct syscalls and
  libc wrappers that choose an older variant no longer bypass destructive/open
  detection.
- Distinctive ransom-note basenames from the Externum database are a new
  high-confidence signal. Generic names such as `README.txt` are excluded; the
  runtime artifact is 303 bytes and uses the same std-only binary search.
- Always-on composite verdicts in the shared monitor core. In addition to the
  open-rate threshold, each 1-second window tracks known ransomware-marker
  extensions, `unlink`/`chmod` activity, persistence-path writes, network
  egress, and directory/extension spread. An early verdict can fire at 12
  opens/s (instead of the configured threshold) only when independent signals
  reach a score of 65. Alerts now expose `score`, `early` and `reasons` in JSON,
  plain text and the TUI. This is shared by MIT and Enterprise and does not
  require `--memlp`.
- `talus-config` — a full-screen configurator (the same TUI as the dashboard)
  for Talus and Talus Enterprise, shipped as its own binary so the monitor
  carries no editor. It saves monitor flags (threshold, output mode, ignored
  comms, MeMLP, eBPF object, dashboard and SIEM sinks) to `config.conf` in the
  Talus config directory. The agent reads the file at start-up, so options are
  applied permanently without running the configurator at boot; flags typed on
  the command line still win for that run. `talus config` opens the same screen
  on a terminal and keeps `show`/`path`/`set`/`unset`/`reset` for scripts.
- TUI backgrounds: black, gray, white and navy (`--theme`, or
  `background = …` via `talus config`). Each choice swaps the whole palette, not
  only the fill, so text, borders and selection stay legible.

### Fixed
- MeMLP attached a neural verdict only when a per-PID alert counter reached a
  multiple of ten. A process normally alerts once, so nearly every alert had
  `memlp: null` and the model almost never trained. Verdicts now run on every
  alert, while training uses a global throttle.
- MeMLP feature extraction no longer counts `/proc`, `/sys` and `/dev` opens.
  Those are kernel/device traffic; letting a daemon's housekeeping inflate the
  open-rate feature could hide a real user-data burst.

### Changed
- MeMLP now starts from the embedded trained checkpoint instead of the
  heuristic pre-fit. A missing `--memlp-checkpoint` file falls back to that
  embedded model; an existing user checkpoint still overrides it. The old
  pre-fit remains available as `MeMLP::new()` for tests and recovery.
- MeMLP now trains from two sources: the global alert cadence (one step per ten
  alerts, so low-rate hosts still learn) and a bounded background sample of
  four active PIDs per second. Background samples teach ordinary benign
  behaviour; alert samples keep the high-signal cases sharp.
- A distinctive ransom-note basename now saturates MeMLP's artifact-diversity
  feature, so the neural head sees the same high-confidence signal as the
  heuristic.
- Release builds now strip symbols (`strip = true`) in both the MIT and
  Enterprise profiles. This removes debug/symbol payload without changing
  runtime behaviour; measured deployment binaries were 6.7 MB (MIT) and 21 MB
  (Enterprise) on the build host.

## [0.8.4] - 2026-11-11

### Fixed
- Burst detection no longer counts opens under `/proc`, `/sys` and `/dev` toward
  `--alert-threshold`. Daemons scanning those trees (`systemd-udevd`, `journald`)
  could cross the threshold without touching user data. The events are still
  streamed and included in the total-open counters; only the 1-second window
  skips them. `/dev/shm` remains counted because it is a real tmpfs.

## [0.8.2] - unreleased

### Security
- License keys: production Worker no longer trusts the `test` key ID and rejects
  it on `/activate` and `/download-grant`. v1 is verification-only and keys
  issued after 2026-10-29 are refused locally. Key lookup now pairs each `kid`
  with its parsed key instead of indexing a filtered list.
- `update --install` now requires a cosign signature and verifies the Fulcio
  certificate against this repository's GitHub Actions workflow; a missing
  signature or missing `cosign` refuses the install.
- PyPI wrapper verifies `checksums-sha256.txt` before replacing the binary.
- Sandbox drops the effective/permitted capability sets with `capset`, not just
  the bounding set, and keeps only `CAP_BPF`, `CAP_PERFMON`, `CAP_KILL`.
- eBPF events zero `comm`/`filename`/`argv` before submission instead of
  copying uninitialised stack bytes into the perf ring.
- Tauri: restrictive CSP; broker/topic arguments validated before spawning
  `sudo`/`systemctl`. Dashboard binds to loopback by default.
- License Worker and trial portal: per-IP rate limits and bounded request
  bodies; admin panel rejects cross-site requests; Go dashboard enforces
  same-origin WebSockets and escapes rendered fields.

### Changed
- Version 0.8.2 unified across Cargo.toml, CHANGELOG.md, and the v0.8.2 tag.
- TUI: 70/30 split (event stream | telemetry + detail panel), first-run gateway
  frame, live events/s and CPU%. `TALUS_TUI_DEMO=1` pins demo numbers and labels them DEMO.
- Performance: no per-event `String` allocation in the hot path; `top_files` selects the
  top-n before computing extension/entropy; the TUI poll thread builds full snapshots at
  most every 200 ms (line charts now advance ~5x/s, so 120 points span ~24 s).
- MeMLP: new `memlp.rs` (allocation-free inference/training, replay + anchor training,
  fixed backprop ordering, He init, structural checkpoint validation, atomic
  skip-if-unchanged saves, case-insensitive ransomware extensions). Checkpoint format
  is unchanged (version 1), so existing checkpoints still load.

### Added
- Detection data: the ransomware-extension table now covers the 2024–2026 families
  (BlackCat/ALPHV, BlackSuit, BianLian, Cactus, Chaos, NightSpire, Avaddon, Nefilim,
  Makop, Phobos, Mallox, 8Base, Trigona, and others).
- One Linux process whitelist: `monitor::SYSTEM_COMMS` + `is_system_comm` replaced the
  duplicated TUI/CLI arrays and covers kernel threads (`kworker/3:1`, `jbd2/sda1-8`, ...)
  plus core daemons; session daemons such as `sshd` stay visible.
- `talus-monitor update` — opt-in release check; `--install` downloads, verifies the
  SHA-256 from `checksums-sha256.txt` and replaces the binary (keeps `<exe>.prev`).
  Never runs automatically; the monitor itself makes no network calls.

- `--ignore-comm NAME` (repeatable): suppress burst alerts for trusted, busy programs
  without hiding their events. Off by default.
- `Monitor::stats_top(n)`: bounded top-N process stats; the TUI poll thread no longer
  clones every tracked process (and its extension map) five times a second.
- Fuzzing: real targets `fuzz_memlp_checkpoint` and `fuzz_event_decode` (via the new
  `MeMLP::from_json_bytes` and `monitor::decode_event_bytes`), plus unit tests for
  truncated / hostile checkpoints.

### Fixed
- Per-PID state (`stats`, windows, parent links, MeMLP features) was never freed; idle PIDs
  are now evicted (10 min TTL, 30 s while >65k PIDs are tracked).
- `window_opens` stayed at its peak after a process went quiet, so the TUI showed stale
  "hot" processes; it now decays every second.
- The fuzz workflow ran on stable and ignored failures (`|| true`), so it never fuzzed;
  it now uses the pinned nightly, runs both targets and fails on a crash.
- Build/packaging referenced a binary named `process-monitor`, but the bin target is
  `talus-monitor`: Dockerfile (also wrong `-p` package), release workflow, `build.sh`,
  `install.sh`, `install-gui.sh`, k8s DaemonSet and the READMEs now agree.
- `Cargo.toml` repository URL now matches the repo the README and updater point to.
- Global file/extension counters are bounded (50k paths / 4k extensions); hot keys are
  never evicted, so rankings stay accurate on long-running hosts.


### Security: cross-process audit locking (concurrency fix, 2026-09-28)
- `audit.rs`: `audit_log()` (read-tail → hash → append → anchor) is now
  serialized across processes with a `flock`-ed `audit.log.lock` (0600);
  concurrent writers (monitor + license CLI, parallel test binaries) used to
  read the same `prev_hash` and interleave entries, corrupting the chain.
- `verify_audit_log()` takes the lock shared — verification never observes a
  torn append. Lock acquisition failure = fail-closed (entry not recorded
  rather than chain corruption).
- New test `concurrent_writers_chain_stays_valid` (4 threads × 15 interleaved
  entries → chain verifies 100%).

### Security: sandbox degradation is audit-visible (2026-09-28)
- `sandbox.rs`: new `seccomp_is_degraded()` probe (NoNewPrivs + PR_GET_SECCOMP);
  when the syscall filter could not be installed, `apply()` now prints a loud
  SECURITY WARNING and records a `SANDBOX_DEGRADED` entry in the audit
  register — unhardened deployments are visible in the audit trail instead of
  silently relying on the WARN line on stderr.

### Security: stable audit key (2026-09-26)
- `audit.rs`: audit HMAC key no longer derived from the volatile machine
  fingerprint (hostname + MACs — a NIC change used to invalidate the entire
  audit history; the fingerprint is public, so the key was publicly
  recomputable). New random 32-byte key persisted once at
  `~/.config/talus/.audit.key` (0600), bounded read from /dev/urandom.
- Dual-key verification (`audit_verify_keys`): stable key first, legacy
  machine-derived key as fallback — mixed-era logs verify as VALID; new
  entries survive MAC/hostname changes. Length anchor verifies under both
  keys (seamless migration).
- Tests 102/102 PASS; live re-test: mixed machine-key/stable-key log →
  VALID 3/3, chain continues across eras.

### Security: trial reset prevention + honest banner (2026-09-26)
- `license.rs`: `is_trial_active()` refuses a second 30-day trial when the
  audit trail shows a prior trial lifecycle (`TRIAL_STARTED`/`TRIAL_EXPIRED`)
  or when the audit log/anchor pair indicates truncation before re-trial —
  audit event `TRIAL_RESET_DENIED`. Previously deleting `~/.config/talus/
  .trial.dat` restarted the trial window indefinitely (and an EXPIRED trial
  was recreated on every run — infinite trial loop).
- `audit.rs`: `trial_reset_suspected()` heuristic (trial lifecycle in log,
  deleted log with live anchor, or truncated log vs anchor count).
- `main.rs` banner: running trial shown as "Enterprise Trial (Nd left)"
  instead of "Community" + phantom "Org: Enterprise Trial" line.
- Residual risk documented: removing audit.log + .audit.anchor + .trial.dat
  on a machine that never contacted the license server leaves no trace —
  closed server-side (trial tracking keyed by machine_id).
- Tests 101/101 PASS; live re-test: clean machine → trial starts; log with
  TRIAL_STARTED + deleted trial file → re-trial refused, Community mode.

### Security: audit log length anchor (2026-09-26)
- `audit.rs`: new hidden anchor file `~/.config/talus/.audit.anchor` (0600)
  binding `last_entry_hash | entry_count` with an HMAC-SHA256 over the audit
  key (domain-separated: `talus-audit-anchor-v1`); refreshed on every append.
- `verify_audit_log()` now detects **truncation** (any cut), **full deletion**
  of the log while an anchor exists, and rewrites to a different entry count —
  the hash chain alone verified truncated logs as VALID — a HIGH-severity
  finding from the internal security review).
- Backward compatible: legacy logs without an anchor get anchored at first
  verification; a deleted anchor is treated as absent (no false fails),
  documented residual risk: attacker able to remove BOTH files erases history
  (user-level storage — host hardening / deployment-level controls cover the
  privileged-attacker case).
- Tests: `anchor_mac_binds_hash_and_count` added; suite 101/101 PASS;
  live re-test: truncate-to-zero / partial truncate / delete → exit 1 with
  explicit message; valid log → VALID, exit 0.
- An earlier reported issue with `verify` exit codes was withdrawn as a
  measurement artifact (a pipe
  swallowed the exit status; direct measurement shows correct exit 1).

### 0.8.2 (2026-09-23): unified versioning + fresh PyPI release
- Version unified across Cargo, PyPI package and git tags: **0.8.2** (the old
  `0.8.1-f` / `0.8.1.post2` split is gone — PEP 440 friendly from now on)
- PyPI package rebuilt from the current main; installer + TUI verified
- everything from 0.8.1-f included: embedded eBPF object (23.5 KB) for a true
  single-file deploy, per-CPU perf buffers, MeMLP online learning engine

### 0.8.1-f (2026-09-22): embedded eBPF object — true single-file deploy
- Agent binary embeds the compiled eBPF object (23.5 KB): download → run, no ./build.sh needed
- resolve_bpf_path returns <embedded> unless --bpf PATH is given; on-disk object still works as override
- PyPI installer 0.8.1.post2 with full project.urls (docs, comparison, changelog)
- CI: publish-pypi fixed (builds from pypi/ subdir); gitignore negation for the tracked .o

### License server failover — shared Turso storage, automatic server switchover

- **Storage decoupled from compute** (`license-server/src/db.js`): the worker
  now runs unchanged on the native D1 binding OR on Turso (libSQL) over HTTP
  — same D1-compatible surface (`.all()`, `.first()`, `.run()` with
  `meta.changes`, `.batch()`).
- **Failover worker** (`wrangler.failover.toml`):
  `https://talus-license-failover.metaforicmail.workers.dev` — identical API
  (activate/deactivate/admin/TOTP panel/webhooks/redeem) serving the SAME
  shared Turso database as the primary, so seats and revocations are
  identical on both.
- **Primary switched to the shared Turso database**; the previous D1
  database is kept as a frozen point-in-time snapshot (rollback instructions
  in `docs/ops.md`).
- **Client failover** (`process-monitor/src/license.rs`): activation,
  deactivation and store-key redemption try the primary server first, then
  the failover list — `TALUS_LICENSE_SERVER` (primary) and
  `TALUS_LICENSE_SERVER_FAILOVER` (comma-separated; empty string disables).
  Connection-level failures switch servers; HTTP-level answers (invalid
  key, rate limit, revoked) are authoritative and never retried elsewhere.
- Verified end-to-end: activation with a dead primary switches to the
  failover worker and the seat is visible in the primary's admin stats
  (shared state); `docs/ops.md` documents topology, secrets, recovery and
  free-tier limits.

## [0.8.0] - 2026-09-17

### Secure Licensing Backend — key rotation, activation server, sales docs ✅

**Security fixes**
- **KEY ROTATION (breaking for old keys):** the Ed25519 private signing key
  was committed in git history (`license-keygen/license-keys/`). A new keypair
  was generated **outside the repository**
  (`~/.secrets/talus/license-keys/`, 0700/0600); all previously issued
  licenses are void. `PUBLIC_KEY_BYTES` updated; `KEY_CHECKSUM` is now
  derived at compile time from the public key (no more hand-maintained XOR
  chain, immune to clippy-visible edit errors).
- `talus-keygen` no longer stores keys inside the repository — keys live in
  `~/.secrets/talus/license-keys/` (or `TALUS_KEYGEN_DIR`), written 0600,
  directory 0700. `license-keys/`, `signing_key*`, `*.pem`, `.dev.vars`,
  `.env` added to `.gitignore`.
- **License cache hardening:** the cached payload is re-verified against the
  signed license key on every load; any local edit to tier/expiry/features/
  seats invalidates the cache (fail-closed) and is audit-logged as
  `CACHE_TAMPERED`.
- **Trial marker hardening:** the 30-day trial record now carries a SHA-256
  integrity tag bound to binary + machine (replaces the non-cryptographic
  `DefaultHasher` checksum); edited or copied trial files are rejected
  (`TRIAL_TAMPERED`).

**New: activation server (`license-server/`)**
- Cloudflare Worker + D1 on the **free tier (no credit card)** —
  `https://talus-license-server.metaforicmail.workers.dev`
- `POST /api/v1/activate` — server-side Ed25519 verification (server holds
  the **public** key only), expiry/revocation checks, seat limits
  (`max_seats` from the signed payload), idempotent same-machine
  re-activation, D1-backed rate limiting (5 attempts / 5 min per machine +
  global abuse brake)
- `POST /api/v1/deactivate` — token-gated seat release
- `GET /api/v1/health` — service status
- Admin API (`/api/v1/admin/revoke`, `/api/v1/admin/activations`) gated by
  the `ADMIN_TOKEN` Worker secret; revocation covers never-seen keys via a
  `revocations` table and frees all seats
- Binary default endpoint switched to the worker; `TALUS_LICENSE_SERVER`
  override kept

**New: admin panel (`admin-panel/`)**
- Local web UI for the license server: overview cards (licenses, seats,
  7-day growth, revocations), recent activations, per-license seat lookup,
  revoke / restore / free-seat actions
- Runs on `localhost:8787` via a zero-dependency Node proxy; the
  `ADMIN_TOKEN` stays on the owner's machine and never reaches the browser
- Backed by new worker endpoints: `GET /api/v1/admin/stats`,
  `POST /api/v1/admin/unrevoke`, `POST /api/v1/admin/free-seat`

**New: hosted admin panel with TOTP (`/admin` on the worker)**
- The worker now serves the panel itself at `/admin` — browser access from
  anywhere, no local process required
- Two-factor login: `ADMIN_TOKEN` (auth code) + TOTP (Google Authenticator,
  RFC 6238, HMAC-SHA1 via WebCrypto); `scripts/setup-totp.sh` generates the
  seed, uploads it as a Worker secret and shows the QR code exactly once
- Sessions in D1 (12 h, only SHA-256 hashes stored; HttpOnly / Secure /
  SameSite=Strict cookie), TOTP replay protection (`totp_used`), failed
  login rate limiting (10 / 5 min)
- All `/api/v1/admin/*` endpoints accept bearer **or** session credentials;
  unit tests for the TOTP/base32 core (`license-server/test/`); E2E suite
  green 14/14 against production

**New: store integrations — buy on Polar / Gumroad / Lemon Squeezy**
- Signed platform webhooks (`/api/v1/webhook/{polar,gumroad,lemonsqueezy}`)
  create pending orders in D1; HMAC-verified per platform, idempotent,
  refund events automatically revoke the mapped license
- `POST /api/v1/redeem` + transparent client-side redemption: a customer
  pastes their **store** key into `talus license activate` and the server
  translates it into the real Ed25519-signed Talus license
- `scripts/issuer-daemon.mjs` (owner's machine) fulfills pending orders:
  signs a license, pre-registers it, maps store-key → Talus key
- Admin panel: store orders fulfillment queue; admin `orders`/`fulfill`
  endpoints
- Store keys are stored only as SHA-256 hashes; the signing key never
  leaves the owner's machine

**New: keygen & ops tooling**
- `talus-keygen issue --seats N` — seat count baked into the signed payload;
  `--json` flag for machine-readable output (used by automation)
- `scripts/issue-license.sh`, `scripts/revoke-license.sh`,
  `scripts/list-activations.sh`, `scripts/health-check.sh` (no secrets in
  scripts; admin token read from `~/.secrets/talus/admin_token`)
- **Automated issuing**: `issue-license.sh` signs locally, then
  pre-registers the key on the server (`POST /api/v1/admin/register`) so it
  is visible in the panel immediately; `--count N` issues N keys for one
  organization in one run; `--offline` skips registration (the key
  self-registers on first activation)

**New: sales-ready documentation**
- `docs/EULA.txt` — license agreement template (no amounts)
- `docs/pricing-tiers.md` — pricing **structure** (no amounts; owner sets
  prices per sale)
- `docs/customer-activation-guide.md` — buyer's step-by-step activation guide
- `docs/issue-first-license.md` — owner runbook: payment → issue → deliver →
  track, incl. optional payment-webhook automation notes
- `SECURITY.md` — licensing trust model, key storage/backup, rotation
  runbook, license-leak response
- README/README.pl licensing sections rewritten; `ARCHITECTURE.md` gained a
  licensing-subsystem section with the keygen → key → binary → server flow

### MeMLP — Neural Detection Engine (built from scratch) ✅

- New `memlp.rs`: modular embedded multi-layer perceptron stack — no ML
  dependencies, flat `Vec<f32>` storage, seeded deterministic init, ReLU/softmax
  forward pass, online backprop training (cross-entropy loss, gradient
  clipping, bounded per-parameter updates, NaN/Inf sanitisation)
- Three specialist heads on one shared 10-feature behavioural embedding:
  `ransomware` (10→24→16→3), `lateral` (10→12→2), `persistence` (10→12→2)
- Per-PID feature accumulator with 1-second half-life decay fed by the live
  eBPF event stream (opens, execs, network, fs mutations, filename entropy,
  ransomware-marker extensions, autostart paths)
- Online training on every alert against transparent heuristic teachers;
  neural verdicts attached to alerts in TUI, JSON, plain and WebSocket output
- JSON checkpoints: `--memlp` enables the engine, `--memlp-checkpoint PATH`
  sets the file (default `~/.local/share/talus/memlp.json`); autosave every
  30 s, reload on start, `training_samples` persists across restarts
- 21 unit tests (forward/training/checkpoint/feature tests)
- REST API: `GET /api/v1/stats` and `GET /api/v1/processes` now expose MeMLP
  state and per-PID verdicts

### Fixed

- `--features web`: axum 0.8 handler mismatch — auth checks moved from a
  body-consuming `Request` extractor to a stateless `Authed`
  (`FromRequestParts`) extractor; the TLS accept loop now serves each
  pre-wrapped TLS stream via `hyper-util`'s auto builder instead of the
  impossible `TcpStream → TcpListener` conversion (WebSockets preserved via
  `serve_connection_with_upgrades`)
- `--features clickhouse` / `--features memgraph`: `ClickHouseConfig` /
  `MemGraphConfig` now derive `Clone`; `MemGraphStore::cypher` returns
  `Result<(), String>` correctly
- `--features kafka`: removed unused imports; workspace compiles with
  **zero errors and zero warnings** on `--all-features` (previously 8 errors)

## [0.7.0] - 2026-08-30

### Enterprise Licensing System

**Commercial License Management** ✅
- Ed25519 license key signing and verification — cryptographically signed license keys
- Online activation via HTTP API — machine-bound license activation
- Feature gating — Community vs Enterprise tier with per-feature enable/disable
- 30-day Enterprise trial — automatic trial on first run
- Machine fingerprinting — MAC + hostname + CPU + systemd machine-id
- License cache — persistent activation state in `~/.config/talus/license.json`
- License CLI — `talus license activate/deactivate/show/verify/machine-id`

**Keygen CLI (`talus-keygen`)** ✅
- Ed25519 keypair generation for license signing
- License key issuance with configurable tier, expiry, features, organization
- License registry — tracks all issued licenses
- Public key export for binary embedding
- License revocation by ID

**CLI Redesign** ✅
- Proper subcommands: `talus license <cmd>` and `talus monitor [args]`
- Default to monitor mode when no subcommand given
- Professional startup banner with license tier display
- Enterprise license requirement messages for gated features

**Feature Gating** ✅
- `--auto-kill` requires Enterprise license
- `--web` requires Enterprise license
- `--kafka-brokers` requires Enterprise license
- `--clickhouse` requires Enterprise license
- `--memgraph` requires Enterprise license
- Graceful fallback to Community mode without license

**TUI Integration** ✅
- License tier badge in header (ENTERPRISE/COMMUNITY)
- License status in status bar
- Enhanced `talus license show` with colored Unicode box display
- Days-remaining countdown for expiring licenses

**New Dependencies**
- `ed25519-dalek` — Ed25519 signature verification
- `base64` — license key encoding
- `reqwest` (blocking) — HTTP activation client
- `dirs` — config directory resolution
- `hostname` — machine fingerprinting

**New Files**
- `process-monitor/src/license.rs` — core license module (types, validation, activation, feature gating)
- `license-keygen/` — standalone keygen CLI tool

### Changed
- Bumped version to 0.7.0
- Refactored CLI from flat flags to proper subcommands
- TUI `run()` now accepts `LicenseState` parameter
- All Enterprise features gated behind license check
- Startup banner shows license tier and organization

## [0.6.0] - 2026-08-28

### Enterprise Maturity Program

**Level 1 — Supply Chain Security Foundation** ✅
- `cargo-deny` CI gate — blocks PRs with forbidden licenses and known advisories
- CycloneDX SBOM generation — JSON + XML SBOM attached to every release
- gitleaks secret scanning — detects hardcoded secrets in CI
- Dependency review — automated review of new dependencies on PRs
- Enhanced SECURITY.md — enterprise-grade VDP with SLA timelines

**Level 2 — Build Provenance & Signing** ✅
- SLSA Level 2 provenance — `slsa-framework/slsa-github-generator` for all releases
- Sigstore cosign keyless signing — OIDC-based binary signing
- GitHub artifact attestation — `gh attestation write` for supply chain integrity
- SHA-256 + SHA-512 checksums — cryptographically verifiable release integrity
- SBOM signing — Cosign signs CycloneDX SBOM alongside binaries
- Full release flow — build → sign → attest → publish with provenance

**Level 3 — Security Hardening & Audit** ✅
- `#![warn(missing_docs)]` crate-level lint enforced
- SAFETY comments documented on every `unsafe` block (6 blocks audited)
- `SecurityHeadersLayer` middleware — CSP, X-Frame-Options: DENY, nosniff, referrer-policy, permissions-policy
- Added `tower` dependency for axum middleware layer
- Fixed 2 pre-existing clippy warnings (unused variables in storage/mod.rs, tui.rs)
- Crate-level doc comment and function docs on public API

**Level 4 — Testing & Quality Gates** ✅
- Test suite expanded: 13 → **36 tests** (+23 new, 177% increase)
- Edge case tests: extract_extension (8 cases), cstr_to_string (5 variants)
- Shannon entropy tests: uniform (=0), high (>0.5), single char
- Monitor invariants: window eviction, threshold=0 disable, auto-kill action
- Empty state tests: top_files, extension_counts, rate_history, stats_sorted
- Init state tests: uptime, total_events, total_lost
- Clippy: 0 warnings with `-D warnings`

**New Files**
- `MATURITY.md` — 20-level enterprise maturity model
- `.github/workflows/supply-chain.yml` — Supply chain security CI
- `.github/workflows/build-provenance.yml` — Build provenance & signing

### Changed
- Upgraded `SECURITY.md` to enterprise-grade VDP with CVSS-based SLAs
- Added Hall of Fame section for security researchers
- Added SAFETY documentation to all unsafe blocks in `main.rs` and `monitor.rs`
- Added security headers middleware to `web.rs`
- Added 23 new unit tests in `monitor.rs`

## [0.5.0] - 2026-08-20

### Added
- Network tracepoints (connect/accept/sendto/recvfrom) with in-kernel sockaddr parsing
- Kill tracepoint with signal name resolution
- Filesystem tracepoints (mkdir/unlinkat/fchmodat)
- Process tree hierarchical view with PPID resolution
- Shannon entropy scoring for top files
- Network panel with Canvas traffic flow visualization
- Heatmap panel (process × extension matrix)
- Kafka event streaming with lz4 compression
- ClickHouse batch storage backend
- MemGraph process relationship graph
- Tauri desktop dashboard (React 19 + Recharts)
- Go web frontend
- C eBPF standalone variant

### Fixed
- LLVM `.text.unlikely` cold-path sections for bpf_probe_read_user
- Network tracepoint byte-by-byte sockaddr reading (avoided array types/slice operations)
- Kill tracepoint PID formatting with direct pointer arithmetic
- BPF codegen-units changed from 4 to 1 for reduced duplication

## [0.4.0] - 2025-08-01

### Added
- Criterion benchmarks (JSON serialization, event filtering, TUI render, atomic ops)
- Landing page with glassmorphism design
- Published to crates.io

### Changed
- Improved CI/CD pipeline with Ultra CI
- Enhanced TUI panels

## [0.3.0] - 2025-07-01

### Added
- eBPF process monitoring
- Real-time TUI dashboard
- Ransomware detection heuristics
- Network connection tracking
- Docker container support
- Web server mode (axum)
- Prometheus metrics

## [0.2.0] - 2025-03-01

### Added
- File operation tracking (open, read, write)
- Process tree visualization

## [0.1.0] - 2025-01-01

### Added
- Initial eBPF probe
- Basic process exec tracking
