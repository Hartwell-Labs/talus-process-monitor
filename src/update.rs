//! Opt-in self-updater (GitHub Releases).
//!
//! Nothing here runs unless the user types `talus-monitor update`. The monitor
//! itself never contacts GitHub, so a root-owned eBPF agent makes no network
//! calls it was not asked to make.
//!
//! * `update`            - check only: report the latest release, change nothing.
//! * `update --install`  - download the release asset, verify its SHA-256
//!   against the release's `checksums-sha256.txt`, then
//!   atomically replace the running binary (the previous
//!   binary is kept next to it as `<name>.prev`).
//!
//! The checksum file is published in the same release as the binary, so it
//! detects corruption and truncated downloads. Releases are also signed with
//! cosign; `update --install` checks both the checksum and the signature. If
//! `cosign` is missing, the updater offers to download and install the
//! official cosign binary into `~/.local/bin` (verified against cosign's
//! published checksum).
//!
//! The repository also publishes releases for other products (for example
//! `plesk-extension-v0.9.0`), so the updater lists releases and picks the
//! highest Talus tag (`vX.Y.Z`) instead of trusting GitHub's `latest` marker.

use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::PermissionsExt;
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Default GitHub source (`owner/name`). Override with `--repo`.
pub const DEFAULT_REPO: &str = "Hartwell-Labs/talus-process-monitor";
/// Default release asset to install. Override with `--asset`.
pub const DEFAULT_ASSET: &str = "talus-tui";
/// Incremental file manifest kept at the repository root.
pub const UPDATE_MANIFEST: &str = "talus.update";
/// Branch the `.update` manifest is read from.
pub const UPDATE_BRANCH: &str = "master";
const CHECKSUMS_ASSET: &str = "checksums-sha256.txt";
const COSIGN_REPO: &str = "sigstore/cosign";
const MAX_DOWNLOAD_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    assets: Vec<Asset>,
}

/// Version of a Talus release tag (`v1.2.3`). Other product tags such as
/// `plesk-extension-v0.9.0` or two-part tags (`v1.0`) return `None`.
fn talus_release_version(tag: &str) -> Option<(u64, u64, u64)> {
    parse_version(tag.strip_prefix('v')?)
}

/// Pick the newest published, non-prerelease Talus release from a GitHub
/// release list. Non-Talus tags are ignored, so another product's release
/// can never shadow the Talus update channel.
fn select_latest(releases: Vec<Release>) -> Option<Release> {
    releases
        .into_iter()
        .filter(|r| !r.draft && !r.prerelease)
        .filter_map(|r| talus_release_version(&r.tag_name).map(|v| (v, r)))
        .max_by_key(|(v, _)| *v)
        .map(|(_, r)| r)
}

#[derive(Debug, Deserialize)]
struct Asset {
    name: String,
    browser_download_url: String,
}

/// Entry point for `talus-monitor update`.
pub fn run(repo: &str, install: bool, assume_yes: bool, asset: &str) -> Result<()> {
    validate_repo(repo)?;
    let current = env!("CARGO_PKG_VERSION");
    eprintln!("[talus] current version: {current}");
    eprintln!("[talus] checking https://github.com/{repo} ...");

    let client = http_client()?;
    let release = fetch_latest(&client, repo)?;
    let Some(cur_v) = parse_version(current) else {
        bail!("could not parse current version '{current}'");
    };
    let Some(new_v) = talus_release_version(&release.tag_name) else {
        bail!(
            "selected release has an unexpected tag '{}'",
            release.tag_name
        );
    };
    if new_v <= cur_v {
        eprintln!(
            "[talus] ✓ up to date (latest release: {})",
            release.tag_name
        );
        return Ok(());
    }
    eprintln!(
        "[talus] update available: {current} -> {}",
        release.tag_name
    );
    eprintln!("[talus] release notes: {}", release.html_url);

    if !install {
        eprintln!("[talus] run `talus-monitor update --install` to download and install it.");
        return Ok(());
    }

    if !assume_yes && !confirm(&format!("Install {} now?", release.tag_name))? {
        eprintln!("[talus] cancelled, nothing changed.");
        return Ok(());
    }

    let bin = find_asset(&release, repo, asset)?;
    let sums = find_asset(&release, repo, CHECKSUMS_ASSET)
        .context("release has no checksums-sha256.txt; refusing to install an unverified binary")?;

    eprintln!("[talus] downloading {} ...", bin.name);
    let data = download(&client, &bin.browser_download_url)?;
    let sums_text = String::from_utf8(download(&client, &sums.browser_download_url)?)
        .context("checksums file is not valid UTF-8")?;

    let expected = expected_checksum(&sums_text, &bin.name)
        .with_context(|| format!("no checksum for '{}' in {CHECKSUMS_ASSET}", bin.name))?;
    let actual = hex::encode(Sha256::digest(&data));
    if !actual.eq_ignore_ascii_case(&expected) {
        bail!(
            "checksum mismatch for {} (expected {expected}, got {actual}); nothing installed",
            bin.name
        );
    }
    eprintln!("[talus] ✓ sha256 verified: {actual}");

    verify_with_cosign(&client, &release, &data, repo, asset, assume_yes)?;

    replace_running_binary(&data)?;
    eprintln!(
        "[talus] ✓ updated to {}. Restart talus to use it.",
        release.tag_name
    );
    Ok(())
}

fn http_client() -> Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent(concat!("talus-monitor/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .build()
        .context("failed to build HTTP client")
}

fn fetch_latest(client: &reqwest::blocking::Client, repo: &str) -> Result<Release> {
    let url = format!("https://api.github.com/repos/{repo}/releases?per_page=100");
    let releases = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .with_context(|| format!("could not reach {url}"))?
        .error_for_status()
        .context("GitHub returned an error (is the repository public and does it have a release?)")?
        .json::<Vec<Release>>()
        .context("unexpected response from GitHub")?;
    select_latest(releases)
        .context("no published Talus release (vX.Y.Z) found in the repository's releases")
}

/// Only accept assets served from this repository's own release downloads.
fn find_asset<'a>(release: &'a Release, repo: &str, name: &str) -> Result<&'a Asset> {
    let prefix = format!("https://github.com/{repo}/releases/download/");
    let asset = release
        .assets
        .iter()
        .find(|a| a.name == name)
        .with_context(|| format!("release {} has no asset named '{name}'", release.tag_name))?;
    if !asset.browser_download_url.starts_with(&prefix) {
        bail!(
            "asset URL {} is outside {prefix}; refusing",
            asset.browser_download_url
        );
    }
    Ok(asset)
}

/// Supply-chain check for the release signature.
///
/// Every release publishes `{asset}.sigstore.json` (a Sigstore bundle from
/// cosign keyless signing) plus `{asset}.sig` and `{asset}.pem`. A binary
/// without a bundle is refused: the SHA-256 in `checksums-sha256.txt` comes
/// from the same release and cannot defend against a compromised repository
/// or release. `cosign` verifies the Fulcio certificate and transparency-log
/// proof in the bundle against the GitHub Actions OIDC issuer and this
/// repository's workflow path.
///
/// If `cosign` is not installed, offer to install the official binary into
/// `~/.local/bin/cosign` (unless `--yes` skips the prompt).
fn verify_with_cosign(
    client: &reqwest::blocking::Client,
    release: &Release,
    data: &[u8],
    repo: &str,
    asset: &str,
    assume_yes: bool,
) -> Result<()> {
    let prefix = format!("https://github.com/{repo}/releases/download/");
    let bundle = release
        .assets
        .iter()
        .find(|a| {
            a.name == format!("{asset}.sigstore.json")
                && a.browser_download_url.starts_with(&prefix)
        })
        .with_context(|| {
            format!(
                "release {} has no {asset}.sigstore.json bundle; refusing to install an unsigned binary",
                release.tag_name
            )
        })?;

    let cosign = ensure_cosign(client, assume_yes)?;

    let bundle_data = download(client, &bundle.browser_download_url)?;
    let dir = std::env::temp_dir();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let base = format!(".talus-verify-{}-{nonce}", std::process::id());
    let blob = dir.join(format!("{base}.blob"));
    let bundle_path = dir.join(format!("{base}.sigstore.json"));

    let write = |path: &std::path::Path, bytes: &[u8]| -> std::io::Result<()> {
        use std::io::Write as _;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        f.write_all(bytes)
    };
    if let Err(e) = write(&blob, data).and_then(|_| write(&bundle_path, &bundle_data)) {
        let _ = std::fs::remove_file(&blob);
        let _ = std::fs::remove_file(&bundle_path);
        bail!("cannot stage signature verification files: {e}");
    }

    let status = std::process::Command::new(&cosign)
        .arg("verify-blob")
        .arg(&blob)
        .arg("--bundle")
        .arg(&bundle_path)
        .arg("--certificate-identity-regexp")
        .arg(format!("^https://github.com/{repo}/.github/workflows/"))
        .arg("--certificate-oidc-issuer")
        .arg("https://token.actions.githubusercontent.com")
        .status();
    let _ = std::fs::remove_file(&blob);
    let _ = std::fs::remove_file(&bundle_path);

    let status = status.context("failed to run cosign")?;
    if !status.success() {
        bail!(
            "cosign signature verification FAILED for {asset} - release is not authentic; nothing installed"
        );
    }
    eprintln!("[talus] ✓ cosign signature verified for {asset}");
    Ok(())
}

#[derive(Debug, Deserialize)]
struct CosignRelease {
    tag_name: String,
    assets: Vec<Asset>,
}

fn cosign_asset_name() -> Result<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => Ok("cosign-linux-amd64"),
        ("linux", "aarch64") => Ok("cosign-linux-arm64"),
        ("macos", "x86_64") => Ok("cosign-darwin-amd64"),
        ("macos", "aarch64") => Ok("cosign-darwin-arm64"),
        (os, arch) => bail!(
            "cosign auto-install is not supported on {os}/{arch}; install it from \
             https://docs.sigstore.dev/cosign/installation/ and re-run"
        ),
    }
}

fn cosign_works(program: &std::path::Path) -> bool {
    std::process::Command::new(program)
        .arg("--version")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn cosign_install_dir() -> Result<std::path::PathBuf> {
    let home = std::env::var_os("HOME")
        .map(std::path::PathBuf::from)
        .context("cannot find HOME to install cosign into ~/.local/bin")?;
    Ok(home.join(".local").join("bin"))
}

/// Locate `cosign` on PATH, in `~/.local/bin`, or install the official binary
/// there after the user agrees.
fn ensure_cosign(
    client: &reqwest::blocking::Client,
    assume_yes: bool,
) -> Result<std::path::PathBuf> {
    let path_cosign = std::path::PathBuf::from("cosign");
    if cosign_works(&path_cosign) {
        return Ok(path_cosign);
    }
    let local = cosign_install_dir()?.join("cosign");
    if local.exists() && cosign_works(&local) {
        return Ok(local);
    }

    let dir = cosign_install_dir()?;
    eprintln!(
        "[talus] cosign is required to verify the release signature, but it is not installed."
    );
    if !assume_yes
        && !confirm_yes(&format!(
            "Download and install the official cosign binary to {}?",
            local.display()
        ))?
    {
        bail!(
            "cosign is required to verify the release signature; install it from \
             https://docs.sigstore.dev/cosign/installation/ and re-run"
        );
    }

    eprintln!("[talus] downloading cosign from GitHub ...");
    let url = format!("https://api.github.com/repos/{COSIGN_REPO}/releases/latest");
    let rel = client
        .get(&url)
        .header("Accept", "application/vnd.github+json")
        .send()
        .with_context(|| format!("could not reach {url}"))?
        .error_for_status()
        .context("GitHub returned an error while looking up the latest cosign release")?
        .json::<CosignRelease>()
        .context("unexpected cosign release response from GitHub")?;
    let asset_name = cosign_asset_name()?;
    let prefix = format!("https://github.com/{COSIGN_REPO}/releases/download/");
    let find = |name: &str| -> Result<&Asset> {
        rel.assets
            .iter()
            .find(|a| a.name == name && a.browser_download_url.starts_with(&prefix))
            .with_context(|| format!("cosign release {} has no asset {name}", rel.tag_name))
    };
    let bin_asset = find(asset_name)?;
    let sums_asset = find("cosign_checksums.txt")?;
    let data = download(client, &bin_asset.browser_download_url)?;
    let sums_text = String::from_utf8(download(client, &sums_asset.browser_download_url)?)
        .context("cosign checksums file is not valid UTF-8")?;
    let expected = expected_checksum(&sums_text, asset_name)
        .context("no checksum for cosign binary in cosign_checksums.txt")?;
    let actual = hex::encode(Sha256::digest(&data));
    if !actual.eq_ignore_ascii_case(&expected) {
        bail!("cosign checksum mismatch (expected {expected}, got {actual}); nothing installed");
    }
    eprintln!("[talus] ✓ cosign sha256 verified: {actual}");

    fs::create_dir_all(&dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let tmp = dir.join(".cosign-install.tmp");
    let write = || -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(&data)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        bail!("cannot install cosign into {}: {e}", dir.display());
    }
    if let Err(e) = fs::rename(&tmp, &local) {
        let _ = fs::remove_file(&tmp);
        bail!("cannot install cosign to {}: {e}", local.display());
    }
    if !cosign_works(&local) {
        bail!(
            "cosign was installed to {} but does not run; remove it and install cosign manually from \
             https://docs.sigstore.dev/cosign/installation/",
            local.display()
        );
    }
    eprintln!("[talus] ✓ cosign installed: {}", local.display());
    Ok(local)
}

fn download(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>> {
    let resp = client.get(url).send()?.error_for_status()?;
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_DOWNLOAD_BYTES)
    {
        bail!(
            "download is larger than {} MiB; refusing",
            MAX_DOWNLOAD_BYTES / 1024 / 1024
        );
    }
    let bytes = resp.bytes()?;
    if bytes.len() as u64 > MAX_DOWNLOAD_BYTES {
        bail!(
            "download is larger than {} MiB; refusing",
            MAX_DOWNLOAD_BYTES / 1024 / 1024
        );
    }
    Ok(bytes.to_vec())
}

/// Write next to the running binary, keep the old one as `.prev`, then
/// rename over it (atomic on the same filesystem; safe while running on Linux).
fn replace_running_binary(data: &[u8]) -> Result<()> {
    let exe = std::env::current_exe().context("cannot locate the running binary")?;
    let dir = exe
        .parent()
        .context("running binary has no parent directory")?;
    let tmp = dir.join(".talus-update.tmp");

    let write = || -> io::Result<()> {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
    };
    if let Err(e) = write() {
        let _ = fs::remove_file(&tmp);
        bail!(
            "cannot write to {} ({e}); re-run with sudo if the binary is in a system directory",
            dir.display()
        );
    }

    let prev = exe.with_extension("prev");
    let _ = fs::copy(&exe, &prev);
    if let Err(e) = fs::rename(&tmp, &exe) {
        let _ = fs::remove_file(&tmp);
        bail!("could not replace {}: {e}", exe.display());
    }
    Ok(())
}

fn confirm(question: &str) -> Result<bool> {
    eprint!("[talus] {question} [y/N] ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "y" | "yes"
    ))
}

fn confirm_yes(question: &str) -> Result<bool> {
    eprint!("[talus] {question} [Y/n] ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    Ok(answer.is_empty() || matches!(answer.as_str(), "y" | "yes"))
}

// ── Incremental file updates (`talus.update`) ─────────────────────────────
//
// The repository keeps a `talus.update` JSON manifest at its root. CI refreshes
// it on every push, so the manifest always names the files whose content is
// different and the commit they came from. `talus-monitor update --files`
// reads that manifest, hashes the local copies and downloads only the files
// that are missing or have a different SHA-256. The downloaded bytes are
// checked against the manifest before they are written atomically.

const MAX_SMALL_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Contents of a `.update` file.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct UpdateManifest {
    /// Manifest format version. Only 1 is understood.
    pub version: u32,
    /// Commit the listed files come from (used to build immutable URLs).
    pub commit: String,
    /// Files tracked by this manifest.
    pub files: Vec<UpdateFile>,
}

/// One file entry in a `.update` manifest.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq, Eq)]
pub struct UpdateFile {
    /// Repository-relative path, POSIX separators.
    pub path: String,
    /// Lower-case hex SHA-256 of the file content.
    pub sha256: String,
    /// Exact file size in bytes.
    pub size: u64,
}

fn is_safe_repo_path(path: &str) -> bool {
    !path.is_empty()
        && !path.starts_with('/')
        && !path.contains('\\')
        && !path.contains('\0')
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .chars()
                    .all(|c| c.is_ascii_graphic() && c != '?' && c != '#')
        })
}

/// Parse and validate a `.update` manifest.
fn parse_update_manifest(text: &str) -> Result<UpdateManifest> {
    let mut manifest: UpdateManifest =
        serde_json::from_str(text).context("invalid .update manifest JSON")?;
    if manifest.version != 1 {
        bail!(
            "unsupported .update manifest version {} (expected 1)",
            manifest.version
        );
    }
    let commit = manifest.commit.trim().to_ascii_lowercase();
    if commit.len() < 7 || commit.len() > 64 || !commit.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid commit '{}' in .update manifest", manifest.commit);
    }
    manifest.commit = commit;

    let mut seen = std::collections::HashSet::new();
    for file in &mut manifest.files {
        if !is_safe_repo_path(&file.path) {
            bail!("unsafe path '{}' in .update manifest", file.path);
        }
        file.sha256 = file.sha256.trim().to_ascii_lowercase();
        if file.sha256.len() != 64 || !file.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
            bail!("invalid sha256 for '{}' in .update manifest", file.path);
        }
        if file.size > MAX_SMALL_FILE_BYTES {
            bail!(
                "'{}' in .update manifest is larger than {} MiB; refusing",
                file.path,
                MAX_SMALL_FILE_BYTES / 1024 / 1024
            );
        }
        if !seen.insert(file.path.clone()) {
            bail!("duplicate path '{}' in .update manifest", file.path);
        }
    }
    Ok(manifest)
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Files that are missing locally or whose content hash differs from the manifest.
fn plan_file_update(manifest: &UpdateManifest, dest: &std::path::Path) -> Vec<UpdateFile> {
    manifest
        .files
        .iter()
        .filter(|entry| {
            let local = dest.join(&entry.path);
            match fs::read(&local) {
                Ok(bytes) => sha256_hex(&bytes) != entry.sha256,
                Err(_) => true,
            }
        })
        .cloned()
        .collect()
}

fn raw_file_url(repo: &str, commit: &str, path: &str) -> String {
    format!("https://raw.githubusercontent.com/{repo}/{commit}/{path}")
}

/// Verify one downloaded file and write it under `dest` atomically.
fn apply_update_file(dest: &std::path::Path, entry: &UpdateFile, data: &[u8]) -> Result<()> {
    if data.len() as u64 != entry.size {
        bail!(
            "size mismatch for {} (expected {} bytes, got {}); nothing written",
            entry.path,
            entry.size,
            data.len()
        );
    }
    let actual = sha256_hex(data);
    if actual != entry.sha256 {
        bail!(
            "sha256 mismatch for {} (expected {}, got {}); nothing written",
            entry.path,
            entry.sha256,
            actual
        );
    }
    let target = dest.join(&entry.path);
    let parent = target
        .parent()
        .context("update target has no parent directory")?;
    fs::create_dir_all(parent).with_context(|| format!("cannot create {}", parent.display()))?;
    let tmp = target.with_extension("talus-update.tmp");
    if let Err(e) = fs::write(&tmp, data) {
        let _ = fs::remove_file(&tmp);
        bail!("cannot write {}: {e}", tmp.display());
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        bail!("cannot replace {}: {e}", target.display());
    }
    Ok(())
}

/// `talus-monitor update --files` — pull only the files that changed in the
/// repository's `talus.update` manifest.
pub fn run_files(repo: &str, dest: Option<&std::path::Path>, assume_yes: bool) -> Result<()> {
    validate_repo(repo)?;
    let dest = match dest {
        Some(d) => d.to_path_buf(),
        None => dirs::home_dir()
            .context("cannot find HOME for the default update directory")?
            .join(".local")
            .join("share")
            .join("talus"),
    };
    fs::create_dir_all(&dest).with_context(|| format!("cannot create {}", dest.display()))?;

    let client = http_client()?;
    let manifest_url =
        format!("https://raw.githubusercontent.com/{repo}/{UPDATE_BRANCH}/{UPDATE_MANIFEST}");
    eprintln!("[talus] reading {manifest_url} ...");
    let manifest_text = String::from_utf8(download(&client, &manifest_url)?)
        .context("talus.update manifest is not valid UTF-8")?;
    let manifest = parse_update_manifest(&manifest_text)?;

    let state_path = dest.join(".update");
    let previous_commit = fs::read_to_string(&state_path)
        .ok()
        .and_then(|t| parse_update_manifest(&t).ok())
        .map(|m| m.commit);
    match previous_commit.as_deref() {
        Some(prev) if prev != manifest.commit => eprintln!(
            "[talus] manifest changed: {} -> {} ({} files listed)",
            &prev[..7.min(prev.len())],
            &manifest.commit[..7.min(manifest.commit.len())],
            manifest.files.len()
        ),
        _ => eprintln!(
            "[talus] manifest commit {} ({} files listed)",
            &manifest.commit[..7.min(manifest.commit.len())],
            manifest.files.len()
        ),
    }

    let changes = plan_file_update(&manifest, &dest);
    if changes.is_empty() {
        let _ = apply_update_file(
            &dest,
            &UpdateFile {
                path: ".update".into(),
                sha256: sha256_hex(manifest_text.as_bytes()),
                size: manifest_text.len() as u64,
            },
            manifest_text.as_bytes(),
        );
        eprintln!("[talus] ✓ all files are up to date");
        return Ok(());
    }

    eprintln!("[talus] {} file(s) to update:", changes.len());
    for entry in &changes {
        eprintln!("  ~ {}", entry.path);
    }
    if !assume_yes
        && !confirm(&format!(
            "Download and apply {} changed file(s)?",
            changes.len()
        ))?
    {
        eprintln!("[talus] cancelled, nothing changed.");
        return Ok(());
    }

    for entry in &changes {
        let url = raw_file_url(repo, &manifest.commit, &entry.path);
        let data = download(&client, &url)
            .with_context(|| format!("failed to download {}", entry.path))?;
        apply_update_file(&dest, entry, &data)?;
        eprintln!("[talus] ✓ {}", entry.path);
    }

    // Record the applied manifest last, so an interrupted run retries the rest.
    let state = UpdateFile {
        path: ".update".into(),
        sha256: sha256_hex(manifest_text.as_bytes()),
        size: manifest_text.len() as u64,
    };
    apply_update_file(&dest, &state, manifest_text.as_bytes())
        .context("files were updated but the local .update state could not be written")?;
    eprintln!(
        "[talus] ✓ updated {} file(s) to commit {}",
        changes.len(),
        &manifest.commit[..7.min(manifest.commit.len())]
    );
    Ok(())
}

// ── Pure helpers (unit-tested) ────────────────────────────────────────────

/// `owner/name`, GitHub-legal characters only: keeps user input out of the URL path.
fn validate_repo(repo: &str) -> Result<()> {
    let ok = repo.split('/').count() == 2
        && repo.split('/').all(|p| {
            !p.is_empty()
                && p != "."
                && p != ".."
                && p.chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        });
    if !ok {
        bail!("invalid repository '{repo}' (expected owner/name)");
    }
    Ok(())
}

/// `v1.2.3`, `1.2.3-rc1` -> (1, 2, 3). Pre-release suffixes are ignored.
fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches('v');
    let core = core.split(['-', '+']).next()?;
    let mut it = core.split('.');
    let major = it.next()?.parse().ok()?;
    let minor = it.next()?.parse().ok()?;
    let patch = it.next()?.parse().ok()?;
    if it.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

/// Parse `sha256sum` output (`<hex>  <name>` or `<hex> *<name>`).
fn expected_checksum(text: &str, name: &str) -> Option<String> {
    text.lines().find_map(|line| {
        let (hash, file) = line.split_once(char::is_whitespace)?;
        let file = file.trim().trim_start_matches('*');
        (file == name && hash.len() == 64 && hash.chars().all(|c| c.is_ascii_hexdigit()))
            .then(|| hash.to_ascii_lowercase())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_parse_and_compare() {
        assert_eq!(parse_version("v0.8.2"), Some((0, 8, 2)));
        assert_eq!(parse_version("1.2.3-rc1"), Some((1, 2, 3)));
        assert_eq!(parse_version("1.2"), None);
        assert_eq!(parse_version("1.2.3.4"), None);
        assert!(parse_version("0.9.0") > parse_version("0.8.12"));
        assert!(parse_version("0.8.2") <= parse_version("0.8.2"));
    }

    #[test]
    fn repo_validation() {
        assert!(validate_repo("Hartwell-Labs/talus-process-monitor").is_ok());
        assert!(validate_repo("a/b/c").is_err());
        assert!(validate_repo("../etc").is_err());
        assert!(validate_repo("owner/na me").is_err());
        assert!(validate_repo("owner").is_err());
    }

    #[test]
    fn checksum_lookup() {
        let h = "a".repeat(64);
        let text = format!("{h}  talus-tui\n{}  talus-web\n", "b".repeat(64));
        assert_eq!(expected_checksum(&text, "talus-tui"), Some(h.clone()));
        assert_eq!(
            expected_checksum(&format!("{h} *talus-tui"), "talus-tui"),
            Some(h)
        );
        assert_eq!(expected_checksum(&text, "missing"), None);
        assert_eq!(expected_checksum("short  talus-tui", "talus-tui"), None);
    }

    #[test]
    fn asset_urls_must_belong_to_the_repo() {
        let repo = "o/r";
        let mk = |url: &str| Release {
            tag_name: "v1.0.0".into(),
            html_url: String::new(),
            draft: false,
            prerelease: false,
            assets: vec![Asset {
                name: "talus-tui".into(),
                browser_download_url: url.into(),
            }],
        };
        assert!(find_asset(
            &mk("https://github.com/o/r/releases/download/v1/talus-tui"),
            repo,
            "talus-tui"
        )
        .is_ok());
        assert!(find_asset(&mk("https://evil.example/talus-tui"), repo, "talus-tui").is_err());
    }

    fn manifest_json(files: &[(&str, &str, u64)]) -> String {
        let entries: Vec<String> = files
            .iter()
            .map(|(path, sha, size)| {
                format!("{{\"path\":\"{path}\",\"sha256\":\"{sha}\",\"size\":{size}}}")
            })
            .collect();
        format!(
            "{{\"version\":1,\"commit\":\"ABCDEF1234567\",\"files\":[{}]}}",
            entries.join(",")
        )
    }

    #[test]
    fn update_manifest_parses_and_rejects_unsafe_entries() {
        let sha = sha256_hex(b"hello");
        let text = manifest_json(&[("data/a.txt", &sha, 5)]);
        let m = parse_update_manifest(&text).unwrap();
        assert_eq!(m.version, 1);
        assert_eq!(m.commit, "abcdef1234567");
        assert_eq!(m.files[0].path, "data/a.txt");
        assert_eq!(m.files[0].sha256, sha);

        for bad in [
            "../etc/passwd",
            "/etc/passwd",
            "a/../../b",
            "a\\b",
            "",
            "a/./b",
        ] {
            let text = manifest_json(&[(bad, &sha, 5)]);
            assert!(parse_update_manifest(&text).is_err(), "must reject {bad}");
        }
        // Wrong version, bad hash, duplicate path, oversized file.
        let valid = manifest_json(&[("data/a.txt", &sha, 5)]);
        assert!(parse_update_manifest(&valid.replace("\"version\":1", "\"version\":2")).is_err());
        let text = manifest_json(&[("a.txt", "zzzz", 5)]);
        assert!(parse_update_manifest(&text).is_err());
        let text = manifest_json(&[("a.txt", &sha, 5), ("a.txt", &sha, 5)]);
        assert!(parse_update_manifest(&text).is_err());
        let text = manifest_json(&[("a.txt", &sha, MAX_SMALL_FILE_BYTES + 1)]);
        assert!(parse_update_manifest(&text).is_err());
    }

    #[test]
    fn plan_lists_only_missing_or_changed_files() {
        let dir = std::env::temp_dir().join(format!("talus-update-plan-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::write(dir.join("data/same.txt"), b"same").unwrap();
        fs::write(dir.join("data/changed.txt"), b"old").unwrap();

        let same_sha = sha256_hex(b"same");
        let new_sha = sha256_hex(b"new");
        let manifest = UpdateManifest {
            version: 1,
            commit: "abcdef1234567".into(),
            files: vec![
                UpdateFile {
                    path: "data/same.txt".into(),
                    sha256: same_sha,
                    size: 4,
                },
                UpdateFile {
                    path: "data/changed.txt".into(),
                    sha256: new_sha,
                    size: 3,
                },
                UpdateFile {
                    path: "data/missing.txt".into(),
                    sha256: sha256_hex(b"m"),
                    size: 1,
                },
            ],
        };
        let plan = plan_file_update(&manifest, &dir);
        let paths: Vec<&str> = plan.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["data/changed.txt", "data/missing.txt"]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_verifies_size_and_hash_and_writes_atomically() {
        let dir = std::env::temp_dir().join(format!("talus-update-apply-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let entry = UpdateFile {
            path: "data/knowledge.txt".into(),
            sha256: sha256_hex(b"fresh"),
            size: 5,
        };
        assert!(apply_update_file(&dir, &entry, b"stale").is_err());
        assert!(
            !dir.join("data/knowledge.txt").exists(),
            "rejected bytes must not be written"
        );
        assert!(apply_update_file(&dir, &entry, b"fresh").is_ok());
        assert_eq!(fs::read(dir.join("data/knowledge.txt")).unwrap(), b"fresh");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn raw_url_uses_commit_and_path() {
        assert_eq!(
            raw_file_url("o/r", "abc1234", "data/a.txt"),
            "https://raw.githubusercontent.com/o/r/abc1234/data/a.txt"
        );
    }

    #[test]
    fn latest_release_ignores_other_products_and_prereleases() {
        let rel = |tag: &str, draft: bool, prerelease: bool| Release {
            tag_name: tag.into(),
            html_url: String::new(),
            draft,
            prerelease,
            assets: Vec::new(),
        };
        // Mirrors the real repository: another product's release was published
        // after the last Talus one and became GitHub's `/releases/latest`.
        let releases = vec![
            rel("plesk-extension-v0.9.0", false, false),
            rel("v0.9.1", false, true),
            rel("v0.9.2", true, false),
            rel("v0.8.6", false, false),
            rel("v0.8.5", false, false),
            rel("v1.0", false, false),
        ];
        let latest = select_latest(releases).expect("a Talus release must be selected");
        assert_eq!(latest.tag_name, "v0.8.6");
        assert_eq!(talus_release_version("v0.9.0"), Some((0, 9, 0)));
        assert_eq!(talus_release_version("plesk-extension-v0.9.0"), None);
        assert_eq!(talus_release_version("v1.0"), None);
        assert!(select_latest(Vec::new()).is_none());
    }
}
