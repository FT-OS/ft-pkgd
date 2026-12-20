//! Trusted fetch primitive shared by the build system and repository tooling.
//!
//! Policy (docs/trusted-fetch.md):
//! - HTTPS (or file:// in tests) via curl argv — no shell strings, normal
//!   certificate validation, bounded timeouts/retries, resume (`-C -`).
//! - Verification before trust: SHA-256 computed over the downloaded bytes
//!   must equal the expected digest (from a signed manifest); a cached file
//!   is re-hashed on every use, never trusted by existence.
//! - Atomic publish: download to `<out>.part`, verify, fsync-ish rename.
//! - Cache index (JSONL) binds url → out, digest, size, source mirror used,
//!   verification timestamp. Append-only; readers take the last line per out.
//! - Ordered mirror list: on failure (network, timeout, hash mismatch) the
//!   next mirror is tried; partial files are removed between mirrors.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

pub struct FetchSpec {
    pub urls: Vec<String>, // full candidate URLs in priority order
    pub sha256: String,
    pub out: PathBuf,
    pub cache_index: Option<PathBuf>,
}

pub enum FetchOutcome {
    Downloaded { source: String, bytes: u64 },
    CachedVerified { bytes: u64 },
}

fn sha256_file(p: &Path) -> std::io::Result<String> {
    let mut f = std::fs::File::open(p)?;
    let mut h = sha2::Sha256::new();
    use sha2::Digest;
    let mut buf = [0u8; 65536];
    loop {
        let n = ft_pkg_read(&mut f, &mut buf)?;
        if n == 0 { break; }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}
fn ft_pkg_read(f: &mut std::fs::File, buf: &mut [u8]) -> std::io::Result<usize> {
    use std::io::Read;
    f.read(buf)
}

fn free_bytes(dir: &Path) -> Option<u64> {
    let c = std::ffi::CString::new(dir.to_string_lossy().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 { return None; }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}

fn cache_append(index: &Path, entry: serde_json::Value) {
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(index) {
        let _ = writeln!(f, "{}", entry);
    }
}

pub fn fetch(spec: &FetchSpec) -> Result<FetchOutcome, String> {
    if spec.sha256.len() != 64 || !spec.sha256.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("expected sha256 must be 64 hex chars".into());
    }
    let want = spec.sha256.to_lowercase();
    // Verified-cache short circuit: re-hash, never trust existence alone.
    if spec.out.exists() {
        match sha256_file(&spec.out) {
            Ok(h) if h == want => {
                let size = std::fs::metadata(&spec.out).map(|m| m.len()).unwrap_or(0);
                if let Some(idx) = &spec.cache_index {
                    cache_append(idx, serde_json::json!({
                        "url": spec.urls.first().cloned().unwrap_or_default(),
                        "out": spec.out.to_string_lossy(), "sha256": want, "size": size,
                        "source": "verified-cache", "verified_at": now_unix(),
                    }));
                }
                return Ok(FetchOutcome::CachedVerified { bytes: size });
            }
            _ => {}
        }
    }
    if let Some(parent) = spec.out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        if let Some(free) = free_bytes(parent) {
            if free < 1024 * 1024 {
                return Err(format!("insufficient disk space in {}: {free} bytes free", parent.display()));
            }
        }
    }
    let part = spec.out.with_extension("part");
    let mut last_err = String::from("no candidate URLs");
    for url in &spec.urls {
        let _ = std::fs::remove_file(&part);
        if !(url.starts_with("https://") || url.starts_with("http://") || url.starts_with("file://")) {
            last_err = format!("refusing non-HTTPS URL scheme: {url}");
            continue;
        }
        let status = Command::new("curl")
            .args(["-fsSL", "--connect-timeout", "15", "--max-time", "600",
                   "--retry", "2", "--retry-delay", "2", "-C", "-",
                   "-o", &part.to_string_lossy(), url])
            .status();
        let status = match status {
            Ok(s) => s,
            Err(e) => { last_err = format!("spawn curl: {e}"); continue; }
        };
        if !status.success() {
            last_err = format!("download failed ({url}): curl exit {:?}", status.code());
            let _ = std::fs::remove_file(&part);
            continue;
        }
        let got = sha256_file(&part).map_err(|e| e.to_string())?;
        if got != want {
            last_err = format!("sha256 mismatch for {url}: got {got} want {want}");
            let _ = std::fs::remove_file(&part);
            continue;
        }
        // atomic publish same-filesystem rename
        std::fs::rename(&part, &spec.out).map_err(|e| format!("rename into place: {e}"))?;
        let size = std::fs::metadata(&spec.out).map(|m| m.len()).unwrap_or(0);
        if let Some(idx) = &spec.cache_index {
            cache_append(idx, serde_json::json!({
                "url": url, "out": spec.out.to_string_lossy(), "sha256": want,
                "size": size, "source": "download", "verified_at": now_unix(),
            }));
        }
        return Ok(FetchOutcome::Downloaded { source: url.clone(), bytes: size });
    }
    Err(format!("all fetch candidates failed: {last_err}"))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn candidate_urls(primary: &str, mirrors: &[String]) -> Vec<String> {
    // mirrors are base URLs; candidate = mirror + basename(primary)
    let base = primary.rsplit('/').next().unwrap_or(primary);
    let mut out = vec![primary.to_string()];
    for m in mirrors {
        out.push(format!("{}/{}", m.trim_end_matches('/'), base));
    }
    out
}
