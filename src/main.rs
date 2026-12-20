//! ft-pkgd — privileged FT package daemon.
//!
//! Authority boundary: this process (running as root on a production system)
//! is the only supported writer of FT-owned package files in the host root.
//! UPM and other clients talk to it over the Unix socket below; they never
//! write protected paths themselves.
//!
//! D-Bus surface: see `docs/dbus-api.md` and `system/org.ftlinux.Package.xml`
//! (same methods, wrapped in D-Bus by the system integration). The socket
//! protocol implemented here is the testable core of that API:
//!   {"op":"ping"}  {"op":"list"}  {"op":"get","name":...}
//!   {"op":"search","query":...,"repos":["/path/repo.json",...]}
//!   {"op":"install","path":"/abs/pkg.ftpkg"}   (mutating: root only)
//!   {"op":"remove","name":...}                (mutating: root only)
//!   {"op":"verify","name":...}                (name optional)

use ft_pkg::*;
mod dbus;
mod fetch;
use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
struct Request {
    op: String,
    #[serde(default)] name: String,
    #[serde(default)] path: String,
    #[serde(default)] query: String,
    #[serde(default)] repos: Vec<String>,
    #[serde(default)] allow_protected: bool,
}
#[derive(Debug, Serialize)]
struct Response {
    ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")] result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")] error: Option<String>,
}
impl Response {
    fn ok(v: serde_json::Value) -> Self { Self { ok: true, result: Some(v), error: None } }
    fn err(e: impl std::fmt::Display) -> Self { Self { ok: false, result: None, error: Some(e.to_string()) } }
}

fn peer_uid(stream: &UnixStream) -> Option<u32> {
    use std::os::unix::io::AsRawFd;
    unsafe {
        let mut cred: libc::ucred = std::mem::zeroed();
        let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
        let r = libc::getsockopt(stream.as_raw_fd(), libc::SOL_SOCKET, libc::SO_PEERCRED, &mut cred as *mut _ as *mut libc::c_void, &mut len);
        if r == 0 { Some(cred.uid) } else { None }
    }
}

fn handle(engine: &Engine, req: &Request, uid: Option<u32>, allow_nonroot: bool) -> Response {
    let mutating = matches!(req.op.as_str(), "install" | "remove");
    if mutating && !allow_nonroot {
        match uid {
            Some(0) => {}
            _ => return Response::err("mutating operations require uid 0 (polkit-authenticated caller)"),
        }
    }
    match req.op.as_str() {
        "ping" => Response::ok(serde_json::json!({"pong": true, "version": env!("CARGO_PKG_VERSION"), "uid": uid})),
        "list" => match engine.list() {
            Ok(pkgs) => Response::ok(serde_json::to_value(pkgs).unwrap()),
            Err(e) => Response::err(e),
        },
        "get" => match engine.get(&req.name) {
            Ok(v) => Response::ok(serde_json::to_value(v).unwrap()),
            Err(e) => Response::err(e),
        },
        "verify" => match engine.verify_installed(if req.name.is_empty() { None } else { Some(&req.name) }) {
            Ok(bad) => Response::ok(serde_json::json!({"mismatches": bad, "ok": bad.is_empty()})),
            Err(e) => Response::err(e),
        },
        "install" => match engine.install(Path::new(&req.path)) {
            Ok(name) => Response::ok(serde_json::json!({"installed": name})),
            Err(e) => Response::err(e),
        },
        "remove" => match engine.remove(&req.name, req.allow_protected) {
            Ok(()) => Response::ok(serde_json::json!({"removed": req.name})),
            Err(e) => Response::err(e),
        },
        "search" => {
            let mut results = Vec::new();
            for repo_path in &req.repos {
                match load_repo(repo_path) {
                    Ok(idx) => {
                        for rp in &idx.packages {
                            let q = req.query.to_lowercase();
                            if q.is_empty() || rp.control.name.to_lowercase().contains(&q) || rp.control.summary.to_lowercase().contains(&q) {
                                results.push(serde_json::json!({
                                    "repo": idx.repo_id, "name": rp.control.name, "version": rp.control.version,
                                    "summary": rp.control.summary, "filename": rp.filename,
                                    "artifact_sha256": rp.artifact_sha256, "license": rp.control.license,
                                }));
                            }
                        }
                    }
                    Err(e) => return Response::err(format!("repo {repo_path}: {e}")),
                }
            }
            Response::ok(serde_json::json!(results))
        }
        other => Response::err(format!("unknown op {other}")),
    }
}

fn load_repo(path: &str) -> Result<RepoIndex> {
    let bytes = std::fs::read(path).map_err(PkgError::Io)?;
    serde_json::from_slice(&bytes).map_err(|e| PkgError::Invalid(format!("repo index: {e}")))
}

fn usage() -> ! {
    eprintln!("ft-pkgd — FT privileged package daemon");
    eprintln!("  ft-pkgd [--root DIR] [--policy strict|dev] [--pubkey HEX|@FILE] [--socket PATH] [--allow-nonroot-mutating]");
    eprintln!("  ft-pkgd pack --control control.json --data-dir DIR --out PKG.ftpkg [--hooks-dir DIR] [--sign-key HEX|@FILE]");
    eprintln!("  ft-pkgd repo build --dir DIR --out repo.json --repo-id ID [--sign-key HEX|@FILE] [--days N]");
    eprintln!("  ft-pkgd keygen [--write-secret FILE]");
    eprintln!("  ft-pkgd fetch --url URL --sha256 HEX --out FILE [--mirrors base1,base2] [--cache-index FILE]\n  ft-pkgd --dbus [--session-bus] [--allow-nonroot-mutating]  (D-Bus org.ftlinux.Package1)\n  ft-pkgd install --root DIR --policy dev PKG.ftpkg | remove --root DIR NAME | list --root DIR | verify --root DIR [NAME]");
    std::process::exit(2);
}

fn argval(args: &[String], flag: &str) -> Option<String> {
    args.windows(2).find(|w| w[0] == flag).map(|w| w[1].clone())
}
fn maybe_file(v: &str) -> String {
    if let Some(f) = v.strip_prefix('@') { std::fs::read_to_string(f).unwrap_or_default().trim().to_string() } else { v.to_string() }
}

fn policy_from(args: &[String]) -> Policy {
    let kind = argval(args, "--policy").unwrap_or_else(|| "strict".into());
    let pubkey = argval(args, "--pubkey").map(|v| maybe_file(&v)).unwrap_or_default();
    if kind == "dev" { Policy::dev_unsigned() } else { Policy::strict(pubkey) }
}

fn cmd_pack(args: &[String]) -> i32 {
    let control_path = argval(args, "--control").unwrap_or_else(|| usage());
    let data_dir = argval(args, "--data-dir").unwrap_or_else(|| usage());
    let out = argval(args, "--out").unwrap_or_else(|| usage());
    let mut control: Control = serde_json::from_slice(&std::fs::read(&control_path).unwrap()).unwrap();
    // collect payload files, computing hashes; directories recorded explicitly.
    let mut payload: Vec<(String, Vec<u8>, u32)> = Vec::new();
    let mut entries: Vec<FileEntry> = Vec::new();
    fn walk(dir: &Path, root: &Path, payload: &mut Vec<(String, Vec<u8>, u32)>, entries: &mut Vec<FileEntry>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let e = e.unwrap(); let p = e.path();
            let rel = format!("/{}", p.strip_prefix(root).unwrap().to_string_lossy());
            let md = std::fs::symlink_metadata(&p).unwrap();
            #[cfg(unix)]
            let mode = { use std::os::unix::fs::PermissionsExt; md.permissions().mode() & 0o7777 };
            #[cfg(not(unix))]
            let mode = 0o644u32;
            if md.file_type().is_symlink() {
                let target = std::fs::read_link(&p).unwrap().to_string_lossy().to_string();
                entries.push(FileEntry { path: rel.clone(), sha256: String::new(), mode: 0o777, size: 0, link_target: target, is_dir: false });
                payload.push((rel, Vec::new(), mode)); // placeholder; symlink payloads rebuilt by build_package paths not supported here
                // NOTE: symlink payload entries are recorded in control but stored as empty regular files by build_package;
                // install_package re-validates via control link_target and creates the symlink from control.
            } else if md.is_dir() {
                entries.push(FileEntry { path: rel, sha256: String::new(), mode: 0o755, size: 0, link_target: String::new(), is_dir: true });
                walk(&p, root, payload, entries);
            } else {
                let bytes = std::fs::read(&p).unwrap();
                entries.push(FileEntry { path: rel.clone(), sha256: sha256_hex(&bytes), mode, size: bytes.len() as u64, link_target: String::new(), is_dir: false });
                payload.push((rel, bytes, mode));
            }
        }
    }
    walk(Path::new(&data_dir), Path::new(&data_dir), &mut payload, &mut entries);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    control.files = entries;
    let mut hooks: std::collections::BTreeMap<String, Vec<u8>> = Default::default();
    if let Some(hd) = argval(args, "--hooks-dir") {
        for e in std::fs::read_dir(&hd).unwrap() {
            let e = e.unwrap();
            let bytes = std::fs::read(e.path()).unwrap();
            let name = e.file_name().to_string_lossy().to_string();
            control.hooks.insert(name.clone(), sha256_hex(&bytes));
            hooks.insert(name, bytes);
        }
    }
    let tar_bytes = build_package(&control, &payload, &hooks).unwrap();
    let final_bytes = if let Some(sk) = argval(args, "--sign-key") {
        let sk = maybe_file(&sk);
        let cj = serde_json::to_vec(&control).unwrap();
        // signature is over the exact control.json bytes build_package embedded
        let sig = sign_control(&cj, &sk).unwrap();
        add_signature(tar_bytes, &sig).unwrap()
    } else { tar_bytes };
    std::fs::write(&out, &final_bytes).unwrap();
    println!("wrote {out} ({} bytes, {} files)", final_bytes.len(), control.files.len());
    0
}

fn cmd_repo(args: &[String]) -> i32 {
    // repo build --dir DIR --out repo.json --repo-id ID [--sign-key ...] [--days N]
    let dir = argval(args, "--dir").unwrap_or_else(|| usage());
    let out = argval(args, "--out").unwrap_or_else(|| usage());
    let repo_id = argval(args, "--repo-id").unwrap_or_else(|| "ft-main".into());
    let days: u64 = argval(args, "--days").and_then(|v| v.parse().ok()).unwrap_or(90);
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let mut packages = Vec::new();
    let mut names: Vec<_> = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().map(|x| x == "ftpkg").unwrap_or(false)).collect();
    names.sort();
    for p in names {
        let pkg = read_package(&p).unwrap();
        let artifact = sha256_hex(&std::fs::read(&p).unwrap());
        packages.push(RepoPackage { control: pkg.control, artifact_sha256: artifact, filename: p.file_name().unwrap().to_string_lossy().to_string() });
    }
    let idx = RepoIndex { version: 1, repo_id, created_at: now, expires_at: now + days * 86400, packages };
    let bytes = serde_json::to_vec_pretty(&idx).unwrap();
    std::fs::write(&out, &bytes).unwrap();
    if let Some(sk) = argval(args, "--sign-key") {
        let sk = maybe_file(&sk);
        let sig = sign_control(&bytes, &sk).unwrap();
        std::fs::write(format!("{out}.sig"), &sig).unwrap();
        println!("wrote {out} + {out}.sig (signed, expires {})", idx.expires_at);
    } else { println!("wrote {out} (UNSIGNED — dev only)"); }
    0
}

fn cmd_keygen(args: &[String]) -> i32 {
    use ed25519_dalek::{SigningKey, VerifyingKey};
    use rand_core::OsRng;
    let sk = SigningKey::generate(&mut OsRng);
    let pk: VerifyingKey = sk.verifying_key();
    let pubhex: String = pk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let secrethex: String = sk.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    println!("public_key: {pubhex}");
    if let Some(f) = argval(args, "--write-secret") {
        std::fs::write(&f, &secrethex).unwrap();
        #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o600)); }
        eprintln!("secret written to {f} (mode 0600) — never commit this file");
    } else {
        // Do not print secret to stdout logs by default.
        eprintln!("secret not printed: rerun with --write-secret FILE");
        let _ = secrethex;
    }
    0
}

fn cmd_fetch(args: &[String]) -> i32 {
    let url = argval(args, "--url").unwrap_or_else(|| usage());
    let sha = argval(args, "--sha256").unwrap_or_else(|| usage());
    let out = argval(args, "--out").unwrap_or_else(|| usage());
    let mirrors: Vec<String> = argval(args, "--mirrors").map(|v| v.split(',').filter(|x| !x.trim().is_empty()).map(|x| x.trim().to_string()).collect()).unwrap_or_default();
    let spec = fetch::FetchSpec {
        urls: fetch::candidate_urls(&url, &mirrors),
        sha256: sha,
        out: PathBuf::from(&out),
        cache_index: argval(args, "--cache-index").map(PathBuf::from),
    };
    match fetch::fetch(&spec) {
        Ok(fetch::FetchOutcome::Downloaded { source, bytes }) => { println!("fetched {bytes} bytes from {source} -> {out}"); 0 }
        Ok(fetch::FetchOutcome::CachedVerified { bytes }) => { println!("verified cache {bytes} bytes -> {out}"); 0 }
        Err(e) => { eprintln!("fetch failed: {e}"); 1 }
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(|s| s.as_str()) == Some("pack") { std::process::exit(cmd_pack(&args)); }
    if args.first().map(|s| s.as_str()) == Some("repo") { std::process::exit(cmd_repo(&args)); }
    if args.first().map(|s| s.as_str()) == Some("keygen") { std::process::exit(cmd_keygen(&args)); }
    if args.first().map(|s| s.as_str()) == Some("fetch") { std::process::exit(cmd_fetch(&args)); }

    let root = PathBuf::from(argval(&args, "--root").unwrap_or_else(|| "/".into()));
    let policy = policy_from(&args);
    let engine = std::sync::Arc::new(Engine::new(root.clone(), policy).unwrap_or_else(|e| { eprintln!("engine: {e}"); std::process::exit(1); }));

    // One-shot CLI ops
    if let Some(pos) = args.iter().position(|a| a == "install") {
        let pkg = args.get(pos + 1).unwrap_or_else(|| usage());
        match engine.install(Path::new(pkg)) { Ok(n) => { println!("installed {n}"); return; } Err(e) => { eprintln!("error: {e}"); std::process::exit(1); } }
    }
    if let Some(pos) = args.iter().position(|a| a == "remove") {
        let name = args.get(pos + 1).unwrap_or_else(|| usage());
        let allow_prot = args.iter().any(|a| a == "--allow-protected");
        match engine.remove(name, allow_prot) { Ok(()) => { println!("removed {name}"); return; } Err(e) => { eprintln!("error: {e}"); std::process::exit(1); } }
    }
    if args.iter().any(|a| a == "list") {
        match engine.list() { Ok(v) => { println!("{}", serde_json::to_string_pretty(&v).unwrap()); return; } Err(e) => { eprintln!("{e}"); std::process::exit(1); } }
    }
    if let Some(pos) = args.iter().position(|a| a == "verify") {
        let name = args.get(pos + 1).filter(|s| !s.starts_with("--"));
        match engine.verify_installed(name.map(|s| s.as_str())) { Ok(bad) => { println!("{}", serde_json::json!({"mismatches":bad})); if !bad.is_empty() { std::process::exit(1); } return; } Err(e) => { eprintln!("{e}"); std::process::exit(1); } }
    }

    if args.iter().any(|a| a == "--dbus") {
        let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
        let eng = engine.clone();
        let allow_nr = args.iter().any(|a| a == "--allow-nonroot-mutating");
        let session = args.iter().any(|a| a == "--session-bus");
        let r = rt.block_on(dbus::run(eng, allow_nr, session));
        if let Err(e) = r { eprintln!("ft-pkgd dbus: {e:?}"); std::process::exit(1); }
        return;
    }

    // Daemon mode
    let socket_path = argval(&args, "--socket").unwrap_or_else(|| "/run/ftpkgd.sock".into());
    let allow_nonroot = args.iter().any(|a| a == "--allow-nonroot-mutating");
    if let Some(parent) = Path::new(&socket_path).parent() { let _ = std::fs::create_dir_all(parent); }
    let _ = std::fs::remove_file(&socket_path);
    let listener = UnixListener::bind(&socket_path).unwrap_or_else(|e| { eprintln!("bind {socket_path}: {e}"); std::process::exit(1); });
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; let _ = std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o660)); }
    eprintln!("ft-pkgd listening on {socket_path} root={} allow_nonroot_mutating={allow_nonroot}", root.display());
    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let uid = peer_uid(&s);
                let engine_ref = engine.clone();
                std::thread::spawn(move || {
                    let mut reader = BufReader::new(s.try_clone().unwrap());
                    let mut writer = s;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        match reader.read_line(&mut line) {
                            Ok(0) | Err(_) => break,
                            Ok(_) => {
                                if line.trim().is_empty() { continue; }
                                let resp = match serde_json::from_str::<Request>(&line) {
                                    Ok(req) => handle(&engine_ref, &req, uid, allow_nonroot),
                                    Err(e) => Response::err(format!("bad request: {e}")),
                                };
                                if writer.write_all(serde_json::to_string(&resp).unwrap().as_bytes()).is_err() { break; }
                                let _ = writer.write_all(b"\n");
                                let _ = writer.flush();
                            }
                        }
                    }
                });
            }
            Err(e) => eprintln!("accept: {e}"),
        }
    }
}
