# Customer Activation Guide

You bought a Talus Process Monitor **Enterprise** license — thank you!
This guide takes you from download to a running Enterprise installation.

---

## 1. What you received

After payment you received an email containing:

- **License key** — a long string of the form
  `<base64 payload>.<base64 signature>`, for example:

  ```
  eyJsaWNlbnNlX2lkIjoiVEFMVVMtLi4uIn0=.pcyuHYvdga4Z3IIqjkK+rUw3xRN0AuVl488XBoOXmmQp==
  ```

  Treat it like a password: anyone who has it can use one of your seats.

- The **EULA** (`docs/EULA.txt`) — activating the key means you accept it.

---

## 2. Install the public build first

Start with the public MIT build from
[GitHub Releases](https://github.com/Hartwell-Labs/talus-process-monitor/releases).
You do not need to find the Enterprise download yourself: your key installs it.
Every release asset ships with SHA-256 checksums and Sigstore signatures —
verify before running:

```bash
sha256sum -c talus-x86_64-linux.tar.gz.sha256
```

## 3. Activate

On the machine you want to license (one key = one machine):

```bash
talus license activate <YOUR-KEY>
```

An Enterprise key does two things in one step:

1. It saves the activation for this machine.
2. It downloads the signed Enterprise build, checks its SHA-256 and signature,
   and replaces the running binary with it. The old binary is kept as
   `<name>.prev`.

You should see:

```
[talus] ✓ License TALUS-XXXX-XXXX-XXXX activated (Enterprise)
[talus] Enterprise key accepted — installing the Enterprise build...
[talus] downloading artifact from license server (12 MB)...
[talus] ✓ SHA-256 verified: ...
[talus] ✓ Enterprise v0.9.2 installed at /usr/local/bin/talus-monitor
[talus]   restart the Talus service (or the command) to run the Enterprise build
```

Then restart Talus. The same command now starts the Enterprise build.

If the binary lives in a root-owned directory, run the activation with `sudo`,
because the swap needs write access to that directory. Without it, the key is
still saved and the verified artifact is kept in `~/.cache/talus/`. The output
shows the exact `sudo install` command.

Useful variants:

```bash
talus license activate <KEY> --no-upgrade   # save the key only
sudo talus license upgrade                  # install or update the Enterprise build
talus license upgrade --download-only       # fetch and verify, install later
```

## 4. Verify

```bash
talus license show
```

Check that the box shows:

- **Tier: enterprise**
- Your **organization** name
- The **expiry** date you purchased
- **Activation: ✓ activated**

Also confirm Enterprise features now start, e.g.:

```bash
talus monitor --web --auto-kill   # both require Enterprise
```

## 5. Day-to-day

| Task | Command |
|---|---|
| Show license status | `talus license show` |
| Check machine fingerprint | `talus license machine-id` |
| Move to a new machine | `talus license deactivate` on the old one, then activate on the new one |
| Leave Enterprise | `talus license deactivate` — the license is removed and the build saved as `.prev` is put back |
| Backup your activation | `talus license backup ~/talus-license.bak` |
| Restore a backup | `talus license restore ~/talus-license.bak` |
| Export license info as JSON | `talus license export` |

Notes:

- The machine is fingerprinted from hostname, MAC addresses, CPU model and
  `/etc/machine-id`. Cloned VMs may look identical — deactivate the old clone
  first if you hit a machine mismatch.
- A valid signed key can be activated without the server. The agent then runs
  for the 30-day offline grace window. The Enterprise build download needs one
  online activation, because the server issues the short-lived artifact link.
- After activation the binary runs offline (30-day grace, then re-activation is
  requested).
- `talus license verify` re-checks the saved key, the machine binding and the
  expiry date. It is safe to run at any time.

## 6. Troubleshooting

| Symptom | Meaning | Fix |
|---|---|---|
| `license signature verification failed` | key was mistyped or damaged | copy the key again from the email, exactly as sent (it is one long line) |
| `seat limit reached (N)` | all seats are in use | free one with `talus license deactivate` on an old machine, or buy more seats |
| `license ... has been revoked` | key was revoked by the vendor | contact support with your order number |
| `license ... has expired` | term license past its date | renew to get a new key |
| `activation token has expired` | token refresh needed | run `talus license activate <KEY>` again |
| `license is activated for a different machine` | fingerprint changed (hardware change, VM clone) | deactivate and re-activate, or contact support |
| `no permission to write to /usr/local/bin` | the swap cannot replace a root-owned binary | run `sudo talus license activate <KEY>` or `sudo talus license upgrade` |
| `machine not activated — activate first` on upgrade | the key was activated offline, so the server has no seat for it | go online and run `talus license activate <KEY>` again |

Support: open a ticket via email (see your purchase email) or
[GitHub issues](https://github.com/Hartwell-Labs/talus-process-monitor/issues)
for non-sensitive questions.
