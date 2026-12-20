//! D-Bus binding for ft-pkgd (org.ftlinux.Package1).
//!
//! The same `ft_pkg::Engine` backs both the Unix-socket API (main.rs) and
//! this interface — one transaction implementation. Mutating methods are
//! authorized server-side: the sender's uid is obtained from the bus
//! daemon (`GetConnectionUnixProcessID`), never from client-supplied data.
//! On a system bus only uid 0 may install/remove (production Polkit policy
//! in system/polkit/ gates the same actions at the D-Bus policy layer).
//! The `--allow-nonroot-mutating` dev flag exists for session-bus tests.

use ft_pkg::{Engine, PkgError};
use std::sync::Arc;

#[derive(Debug)]
#[derive(zbus::DBusError)]
#[zbus(prefix = "org.ftlinux.Package1")]
pub enum PkgErrorDbus {
    Failed(String),
}
impl From<PkgError> for PkgErrorDbus {
    fn from(e: PkgError) -> Self { PkgErrorDbus::Failed(e.to_string()) }
}
impl From<std::io::Error> for PkgErrorDbus {
    fn from(e: std::io::Error) -> Self { PkgErrorDbus::Failed(e.to_string()) }
}
impl From<zbus::Error> for PkgErrorDbus {
    fn from(e: zbus::Error) -> Self { PkgErrorDbus::Failed(e.to_string()) }
}
type Result<T> = std::result::Result<T, PkgErrorDbus>;

trait ResultExt<T> { fn pkg(self) -> Result<T>; }
impl<T, E: Into<PkgErrorDbus>> ResultExt<T> for std::result::Result<T, E> {
    fn pkg(self) -> Result<T> { self.map_err(Into::into) }
}

pub struct PackageInterface {
    engine: Arc<Engine>,
    allow_nonroot: bool,
    connection: std::sync::Arc<std::sync::OnceLock<zbus::Connection>>,
}

impl PackageInterface {
    pub fn new(engine: Arc<Engine>, allow_nonroot: bool) -> Self {
        Self { engine, allow_nonroot, connection: std::sync::Arc::new(std::sync::OnceLock::new()) }
    }
    pub fn connection_cell(&self) -> std::sync::Arc<std::sync::OnceLock<zbus::Connection>> {
        self.connection.clone()
    }
    async fn sender_uid(&self, header: zbus::message::Header<'_>) -> Option<u32> {
        let sender = header.sender()?.to_string();
        let conn = self.connection.get()?;
        let proxy = zbus::fdo::DBusProxy::new(conn).await.ok()?;
        let bus_name = zbus::names::BusName::try_from(sender.as_str()).ok()?;
        proxy.get_connection_unix_process_id(bus_name).await.ok()
    }
    async fn authorize(&self, header: zbus::message::Header<'_>) -> Result<()> {
        if self.allow_nonroot { return Ok(()); }
        match self.sender_uid(header).await {
            Some(0) => Ok(()),
            other => Err(PkgErrorDbus::Failed(format!(
                "mutating operations require uid 0 sender (got {other:?}); authenticate via PolicyKit/polkit agent"
            ))),
        }
    }
}

#[zbus::interface(name = "org.ftlinux.Package1")]
impl PackageInterface {
    fn version(&self) -> String { env!("CARGO_PKG_VERSION").to_string() }

    #[zbus(property)]
    fn installed_count(&self) -> u64 {
        self.engine.list().map(|v| v.len() as u64).unwrap_or(0)
    }

    async fn ping(&self) -> String { format!("ft-pkgd {}", env!("CARGO_PKG_VERSION")) }

    async fn list(&self) -> Result<Vec<(String, String)>> {
        let pkgs = self.engine.list().pkg()?;
        Ok(pkgs.into_iter().map(|p| (p.control.name, p.control.version)).collect())
    }

    async fn get(&self, name: &str) -> Result<(String, String, Vec<String>)> {
        let p = self.engine.get(name).pkg()?
            .ok_or_else(|| PkgErrorDbus::Failed(format!("not installed: {name}")))?;
        Ok((p.control.version.clone(), p.control.summary.clone(),
            p.files.iter().map(|f| f.path.clone()).collect()))
    }

    async fn search(&self, query: &str, repos: Vec<String>) -> Result<Vec<(String, String, String, String)>> {
        let mut out = Vec::new();
        for repo_path in &repos {
            let bytes = std::fs::read(repo_path).pkg()?;
            let idx: ft_pkg::RepoIndex = serde_json::from_slice(&bytes)
                .map_err(|e| PkgErrorDbus::Failed(format!("repo {repo_path}: {e}")))?;
            for rp in &idx.packages {
                if query.is_empty()
                    || rp.control.name.to_lowercase().contains(&query.to_lowercase())
                    || rp.control.summary.to_lowercase().contains(&query.to_lowercase())
                {
                    out.push((idx.repo_id.clone(), rp.control.name.clone(), rp.control.version.clone(), rp.control.summary.clone()));
                }
            }
        }
        Ok(out)
    }

    /// Repository metadata status: (repo_id, package_count, expires_at_unix)
    async fn repo_status(&self, repos: Vec<String>) -> Result<Vec<(String, u64, u64)>> {
        let mut out = Vec::new();
        for repo_path in &repos {
            let bytes = std::fs::read(repo_path).pkg()?;
            let idx: ft_pkg::RepoIndex = serde_json::from_slice(&bytes)
                .map_err(|e| PkgErrorDbus::Failed(format!("repo {repo_path}: {e}")))?;
            out.push((idx.repo_id.clone(), idx.packages.len() as u64, idx.expires_at));
        }
        Ok(out)
    }

    async fn install(&self, path: &str, #[zbus(header)] header: zbus::message::Header<'_>) -> Result<String> {
        self.authorize(header).await?;
        let p = std::path::Path::new(path);
        if !p.is_absolute() {
            return Err(PkgErrorDbus::Failed("install path must be absolute".into()));
        }
        self.engine.install(p).pkg()
    }

    async fn remove(&self, name: &str, allow_protected: bool, #[zbus(header)] header: zbus::message::Header<'_>) -> Result<bool> {
        self.authorize(header).await?;
        self.engine.remove(name, allow_protected).pkg()?;
        Ok(true)
    }

    async fn verify(&self, name: &str) -> Result<Vec<String>> {
        let n = if name.is_empty() { None } else { Some(name) };
        self.engine.verify_installed(n).pkg()
    }
}

pub async fn run(engine: Arc<Engine>, allow_nonroot: bool, session_bus: bool) -> Result<()> {
    let iface = PackageInterface::new(engine, allow_nonroot);
    let conn_cell = iface.connection_cell();
    let builder = (if session_bus {
        zbus::connection::Builder::session()
    } else {
        zbus::connection::Builder::system()
    }).map_err(PkgErrorDbus::from)?;
    let conn = builder
        .serve_at("/org/ftlinux/Package1", iface)
        .map_err(PkgErrorDbus::from)?
        .name("org.ftlinux.Package1")
        .map_err(PkgErrorDbus::from)?
        .build()
        .await
        .map_err(PkgErrorDbus::from)?;
    let _ = conn_cell.set(conn.clone());
    eprintln!("ft-pkgd D-Bus service org.ftlinux.Package1 acquired (session={session_bus}, allow_nonroot_mutating={allow_nonroot})");
    let _ = conn;
    std::future::pending::<()>().await;
    Ok(())
}
