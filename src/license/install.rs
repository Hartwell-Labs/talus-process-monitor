//! Automatic MIT → Enterprise build swap.
//!
//! The MIT binary cannot become the Enterprise binary by reading a key: the
//! code it would run is not in the public crate. What it can do is install the
//! signed Enterprise artifact for the same machine, atomically, next to the
//! running executable. The next start of the same command is then the licensed
//! build.
//!
//! Everything here runs only after a successful licence activation. The
//! artifact is fetched through `/api/v1/download-grant`, which enforces the
//! seat, the tier and revocation, and then checked again locally:
//!
//!   1. SHA-256 from the grant
//!   2. ELF64 magic
//!   3. the grant's signature (cosign or Ed25519)
//!   4. 0755 permissions on a private temp file in the destination directory
//!   5. atomic rename, with the previous binary kept as `<name>.prev`
//!
//! No step writes to the destination until every check has passed.

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use super::{download_artifact, LicenseCache, LicenseTier};

/// Result of a successful download and install.
pub struct InstallOutcome {
    /// Where the Enterprise binary now lives.
    pub path: PathBuf,
    /// Release version reported by the licence server.
    pub version: String,
    /// The replaced binary, kept for rollback.
    pub backup: Option<PathBuf>,
    /// True when `path` is the executable that started this process.
    pub running_copy: bool,
    /// Extra guidance for the operator (for example a PATH note).
    pub note: Option<String>,
}

/// Download the Enterprise build for the cached licence and install it.
///
/// `target_version` pins a release tag; `None` installs the latest release.
/// `download_only` leaves the verified artifact in the cache directory instead
/// of replacing a binary — useful on hosts where the operator installs with
/// `sudo` afterwards.
pub fn install_enterprise(
    target_version: Option<&str>,
    download_only: bool,
) -> Result<InstallOutcome> {
    let cache = LicenseCache::load()?
        .context("no license found — run `talus license activate <KEY>` first")?;
    if cache.payload.tier != LicenseTier::Enterprise {
        bail!(
            "the cached license is {}, not Enterprise — nothing to install",
            cache.payload.tier
        );
    }
    if cache.payload.is_expired() {
        bail!(
            "license {} has expired — renew it before installing the Enterprise build",
            cache.payload.license_id
        );
    }
    if cache.payload.machine_id.is_none() {
        bail!("license is not bound to this machine — run `talus license activate <KEY>`");
    }

    let current = env!("CARGO_PKG_VERSION");
    let (artifact, version) = download_artifact("enterprise", target_version, Some(current), true)?;

    if download_only {
        let dest = cache_path(&format!("talus-monitor-enterprise-{version}"));
        move_into_place(&artifact, &dest)?;
        return Ok(InstallOutcome {
            path: dest,
            version,
            backup: None,
            running_copy: false,
            note: Some(
                "artifact only — install it with `sudo install -m755 <path> <target>`".into(),
            ),
        });
    }

    let data = fs::read(&artifact).context("failed to read the downloaded Enterprise build")?;
    verify_elf(&data)?;

    let dest = match install_destination() {
        Ok(path) => path,
        Err(err) => {
            // Keep the verified artifact so the operator does not download
            // twice, and turn the failure into an exact command.
            let saved = cache_path(&format!("talus-monitor-enterprise-{version}"));
            let kept = move_into_place(&artifact, &saved).is_ok();
            let target = current_exe_path()?;
            if kept {
                bail!(
                    "{err}\n\
                     The verified Enterprise build is saved at:\n  {}\n\
                     Install it with:\n  sudo install -m755 {} {}",
                    saved.display(),
                    saved.display(),
                    target.display()
                );
            }
            return Err(err);
        }
    };

    let running_copy = same_file(&dest, &current_exe_path().ok());
    let backup = install_binary_at(&dest, &data)?;
    // Marker used by `license deactivate` to undo the swap. Best effort: a
    // failed marker must not fail an otherwise good install.
    let _ = fs::write(marker_path(&dest), format!("{version}\n"));

    let note = if running_copy {
        Some("restart the Talus service (or the command) to run the Enterprise build".into())
    } else {
        Some(format!(
            "the Enterprise build is at {} — run it as `{}`",
            dest.display(),
            dest.display()
        ))
    };

    Ok(InstallOutcome {
        path: dest,
        version,
        backup,
        running_copy,
        note,
    })
}

/// Undo the Enterprise swap: put the binary kept as `<name>.prev` back in
/// place, but only when this build wrote the `.enterprise` marker during
/// install. Returns the restored path, or `None` when no swap is recorded.
pub fn restore_previous() -> Result<Option<PathBuf>> {
    let dest = match std::env::var_os("TALUS_BIN_DIR") {
        Some(dir) => PathBuf::from(dir).join(binary_name()),
        None => current_exe_path()?,
    };
    restore_binary_at(&dest)
}

fn marker_path(dest: &Path) -> PathBuf {
    PathBuf::from(format!("{}.enterprise", dest.display()))
}

fn restore_binary_at(dest: &Path) -> Result<Option<PathBuf>> {
    let marker = marker_path(dest);
    if !marker.exists() {
        return Ok(None);
    }

    let backup = PathBuf::from(format!("{}.prev", dest.display()));
    if !backup.exists() {
        bail!(
            "the Enterprise build is installed, but its backup {} is gone — \
             install the community build with `talus update --files`",
            backup.display()
        );
    }

    let data = fs::read(&backup).context("failed to read the previous build")?;
    verify_elf(&data)?;
    fs::set_permissions(&backup, fs::Permissions::from_mode(0o755))?;
    fs::rename(&backup, dest).with_context(|| {
        format!(
            "failed to restore the previous build ({} -> {})",
            backup.display(),
            dest.display()
        )
    })?;
    if let Some(dir) = dest.parent() {
        sync_dir(dir);
    }
    let _ = fs::remove_file(&marker);
    Ok(Some(dest.to_path_buf()))
}

/// Path used for `--download-only` and for an artifact kept after a failed
/// install. Created if missing.
fn cache_path(name: &str) -> PathBuf {
    let dir = dirs::cache_dir()
        .or_else(|| dirs::home_dir().map(|h| h.join(".cache")))
        .unwrap_or_else(std::env::temp_dir)
        .join("talus");
    let _ = fs::create_dir_all(&dir);
    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
    dir.join(name)
}

fn current_exe_path() -> Result<PathBuf> {
    let exe = std::env::current_exe().context("cannot determine the running executable")?;
    Ok(fs::canonicalize(&exe).unwrap_or(exe))
}

/// Where the Enterprise binary should be installed.
///
/// In order of preference:
///   1. `TALUS_BIN_DIR` (automation, tests),
///   2. the directory of the running executable, replacing it in place,
///   3. a clear error that names the exact `sudo install` command.
///
/// There is deliberately no silent fallback to `~/.local/bin`: that directory
/// may not be on PATH, and reporting a swap that the next start does not see
/// is worse than reporting that root is needed.
fn install_destination() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("TALUS_BIN_DIR") {
        let dir = PathBuf::from(dir);
        fs::create_dir_all(&dir).with_context(|| format!("failed to create {}", dir.display()))?;
        return Ok(dir.join(binary_name()));
    }

    let exe = current_exe_path()?;
    let dir = exe
        .parent()
        .context("the running executable has no parent directory")?;
    if !dir_is_writable(dir) {
        bail!(
            "no permission to write to {} (it is owned by root or read-only)",
            dir.display()
        );
    }
    Ok(exe)
}

fn binary_name() -> String {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "talus-monitor".to_string())
}

/// Check writability without leaving files behind.
fn dir_is_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".talus-write-test-{}", std::process::id()));
    match File::create(&probe) {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

fn same_file(a: &Path, b: &Option<PathBuf>) -> bool {
    match b {
        Some(b) => fs::canonicalize(a).ok() == fs::canonicalize(b).ok(),
        None => false,
    }
}

fn verify_elf(data: &[u8]) -> Result<()> {
    if data.len() < 5 || data[..5] != [0x7f, b'E', b'L', b'F', 2] {
        bail!("downloaded file is not a valid ELF64 binary — refusing to install it");
    }
    Ok(())
}

/// Replace `dest` with `data` atomically and keep the old file as `.prev`.
fn install_binary_at(dest: &Path, data: &[u8]) -> Result<Option<PathBuf>> {
    verify_elf(data)?;
    let dir = dest
        .parent()
        .with_context(|| format!("{} has no parent directory", dest.display()))?;
    fs::create_dir_all(dir)?;

    let tmp = unique_temp_path(dir, dest);
    {
        let mut file = File::create(&tmp)
            .with_context(|| format!("failed to create a temp file in {}", dir.display()))?;
        file.write_all(data)
            .context("failed to write the Enterprise build")?;
        file.sync_all()
            .context("failed to flush the Enterprise build")?;
    }
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755))
        .context("failed to make the Enterprise build executable")?;

    let backup = PathBuf::from(format!("{}.prev", dest.display()));
    let had_old = dest.exists();
    if had_old {
        fs::rename(dest, &backup).with_context(|| {
            format!(
                "failed to move the current binary aside ({} -> {})",
                dest.display(),
                backup.display()
            )
        })?;
    }

    if let Err(err) = fs::rename(&tmp, dest) {
        if had_old {
            let _ = fs::rename(&backup, dest);
        }
        let _ = fs::remove_file(&tmp);
        return Err(err).with_context(|| format!("failed to install {}", dest.display()));
    }

    sync_dir(dir);
    Ok(had_old.then_some(backup))
}

fn unique_temp_path(dir: &Path, dest: &Path) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let name = dest
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "talus".to_string());
    dir.join(format!(".{name}.new-{}-{nanos}", std::process::id()))
}

/// Best-effort directory fsync so the rename survives a crash.
fn sync_dir(dir: &Path) {
    if let Ok(handle) = File::open(dir) {
        let _ = handle.sync_all();
    }
}

fn move_into_place(src: &Path, dest: &Path) -> Result<()> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    match fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Different filesystem — copy and remove.
            fs::copy(src, dest)
                .with_context(|| format!("failed to save artifact to {}", dest.display()))?;
            let _ = fs::remove_file(src);
            Ok(())
        }
    }
    .and_then(|()| {
        fs::set_permissions(dest, fs::Permissions::from_mode(0o755))
            .context("failed to set artifact permissions")
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("talus-install-{tag}-{nanos}"));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn elf() -> Vec<u8> {
        let mut data = vec![0x7f, b'E', b'L', b'F', 2];
        data.extend_from_slice(b"enterprise-build");
        data
    }

    #[test]
    fn install_replaces_the_binary_and_keeps_a_backup() {
        let dir = temp_dir("replace");
        let dest = dir.join("talus-monitor");
        fs::write(&dest, b"old-mit-binary").unwrap();
        fs::set_permissions(&dest, fs::Permissions::from_mode(0o755)).unwrap();

        let backup = install_binary_at(&dest, &elf()).unwrap().unwrap();

        assert_eq!(fs::read(&dest).unwrap(), elf());
        assert_eq!(fs::read(&backup).unwrap(), b"old-mit-binary");
        assert!(backup.to_string_lossy().ends_with(".prev"));
        let mode = fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn install_creates_the_binary_when_none_exists() {
        let dir = temp_dir("create");
        let dest = dir.join("talus");
        let backup = install_binary_at(&dest, &elf()).unwrap();
        assert!(backup.is_none());
        assert_eq!(fs::read(&dest).unwrap(), elf());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn non_elf_payload_is_refused_before_anything_changes() {
        let dir = temp_dir("bad-elf");
        let dest = dir.join("talus-monitor");
        fs::write(&dest, b"keep-me").unwrap();
        let err = install_binary_at(&dest, b"#!/bin/sh\necho no\n").unwrap_err();
        assert!(err.to_string().contains("ELF64"));
        assert_eq!(fs::read(&dest).unwrap(), b"keep-me");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn temp_files_do_not_remain_after_success() {
        let dir = temp_dir("clean");
        let dest = dir.join("talus-monitor");
        install_binary_at(&dest, &elf()).unwrap();
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().starts_with('.'))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp files left in the destination dir"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_puts_the_previous_build_back() {
        let dir = temp_dir("restore");
        let dest = dir.join("talus-monitor");
        let community = elf();
        let mut enterprise = elf();
        enterprise.extend_from_slice(b"-enterprise");
        fs::write(&dest, &community).unwrap();
        install_binary_at(&dest, &enterprise).unwrap().unwrap();
        fs::write(marker_path(&dest), "v9.9.9\n").unwrap();

        let restored = restore_binary_at(&dest).unwrap().unwrap();
        assert_eq!(restored, dest);
        assert_eq!(fs::read(&dest).unwrap(), community);
        assert!(!marker_path(&dest).exists());
        assert!(!PathBuf::from(format!("{}.prev", dest.display())).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_without_marker_is_a_no_op() {
        let dir = temp_dir("no-marker");
        let dest = dir.join("talus-monitor");
        fs::write(&dest, b"community").unwrap();
        assert!(restore_binary_at(&dest).unwrap().is_none());
        assert_eq!(fs::read(&dest).unwrap(), b"community");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn restore_with_marker_but_no_backup_keeps_the_binary() {
        let dir = temp_dir("no-backup");
        let dest = dir.join("talus-monitor");
        fs::write(&dest, b"enterprise").unwrap();
        fs::write(marker_path(&dest), "v9.9.9\n").unwrap();
        let err = restore_binary_at(&dest).unwrap_err();
        assert!(err.to_string().contains("backup"));
        assert_eq!(fs::read(&dest).unwrap(), b"enterprise");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writable_directory_is_detected() {
        let dir = temp_dir("writable");
        assert!(dir_is_writable(&dir));
        let _ = fs::remove_dir_all(&dir);
    }
}
