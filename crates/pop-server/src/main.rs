use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
    time::Duration,
};

use anyhow::{Context, Result};
use clap::Parser;
use pop_api::AppState;
use pop_github::ForgeClient;
use pop_security::{AdminKey, CatalogSigner};
use pop_storage::Storage;
use tokio::net::TcpListener;
use tracing::{error, info};
use tracing_subscriber::EnvFilter;

#[derive(Debug, Parser)]
#[command(
    name = "popserver",
    about = "Official Pop releases and immutable Pop catalog"
)]
struct Config {
    #[arg(long, env = "POP_BIND", default_value = "0.0.0.0:80")]
    bind: SocketAddr,

    #[arg(
        long,
        env = "POP_RELEASE_DATABASE_URL",
        default_value = "sqlite://data/releases.db?mode=rwc"
    )]
    release_database_url: String,

    #[arg(
        long,
        env = "POP_CATALOG_DATABASE_URL",
        default_value = "sqlite://data/catalog.db?mode=rwc"
    )]
    catalog_database_url: String,

    #[arg(
        long,
        env = "POP_CATALOG_SIGNING_KEY",
        default_value = "data/catalog-signing.key"
    )]
    catalog_signing_key: PathBuf,

    #[arg(long, env = "POP_PACKAGE_ARCHIVE_DIR", default_value = "data/packages")]
    package_archive_dir: PathBuf,

    #[arg(long, env = "POP_BLOB_DIR", default_value = "data/blobs")]
    blob_dir: PathBuf,

    #[arg(long, env = "GITHUB_TOKEN")]
    github_token: Option<String>,

    #[arg(long, env = "GITLAB_TOKEN")]
    gitlab_token: Option<String>,

    #[arg(long, env = "CODEBERG_TOKEN")]
    codeberg_token: Option<String>,

    #[arg(long, env = "POP_ADMIN_API_KEY")]
    admin_api_key: Option<String>,

    #[arg(long, env = "POP_REQUIRE_GITHUB_SIGNATURE", default_value_t = false)]
    require_github_signature: bool,

    #[arg(long, env = "POP_REQUIRE_SOURCE_SIGNATURE", default_value_t = false)]
    require_source_signature: bool,

    #[arg(long, env = "POP_SYNC_INTERVAL_SECONDS", default_value_t = 900)]
    sync_interval_seconds: u64,

    #[arg(long, env = "POP_AUDIT_INTERVAL_SECONDS", default_value_t = 3600)]
    audit_interval_seconds: u64,

    #[arg(long, env = "POP_AUDIT_BATCH_SIZE", default_value_t = 100)]
    audit_batch_size: u32,

    #[arg(long, env = "POP_DISABLE_SYNC", default_value_t = false)]
    disable_sync: bool,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "popserver=info,tower_http=info".into()),
        )
        .init();
    let config = Config::parse();
    prepare_data_directories(
        [&config.release_database_url, &config.catalog_database_url],
        &config.blob_dir,
        &config.package_archive_dir,
    )
    .await?;

    let storage = Storage::connect(&config.release_database_url, &config.catalog_database_url)
        .await
        .context("connect to release and catalog databases")?;
    let forge = ForgeClient::new(
        config.github_token.as_deref(),
        config.gitlab_token.as_deref(),
        config.codeberg_token.as_deref(),
        config.require_source_signature || config.require_github_signature,
    )
    .context("create source forge clients")?;
    let signer = CatalogSigner::load_or_create(&config.catalog_signing_key)
        .context("load catalog signing key")?;
    let admin_key = config
        .admin_api_key
        .as_deref()
        .map(AdminKey::parse)
        .transpose()
        .context("parse POP_ADMIN_API_KEY")?;
    if admin_key.is_none() {
        tracing::warn!("admin API disabled because POP_ADMIN_API_KEY is not set");
    }
    if !config.disable_sync {
        spawn_release_sync(
            forge.clone(),
            storage.clone(),
            config.blob_dir.clone(),
            Duration::from_secs(config.sync_interval_seconds.max(60)),
        );
    }
    spawn_upstream_audit(
        forge.clone(),
        storage.clone(),
        Duration::from_secs(config.audit_interval_seconds.max(300)),
        config.audit_batch_size.clamp(1, 1000),
    );

    let application = pop_api::router(AppState::new(
        storage,
        forge,
        signer,
        admin_key,
        config.package_archive_dir,
    ));
    let listener = TcpListener::bind(config.bind)
        .await
        .with_context(|| format!("bind HTTP server to {}", config.bind))?;
    info!(address = %config.bind, "Pop Language Server listening");
    axum::serve(listener, application)
        .with_graceful_shutdown(shutdown_signal())
        .await
        .context("serve HTTP API")?;
    Ok(())
}

fn spawn_release_sync(forge: ForgeClient, storage: Storage, blob_dir: PathBuf, interval: Duration) {
    tokio::spawn(async move {
        loop {
            if let Err(error) = forge.sync_official_releases(&storage, &blob_dir).await {
                error!(%error, "official release synchronization failed");
            }
            tokio::time::sleep(interval).await;
        }
    });
}

fn spawn_upstream_audit(forge: ForgeClient, storage: Storage, interval: Duration, batch_size: u32) {
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(60)).await;
        loop {
            if let Err(error) = forge.audit_upstreams(&storage, batch_size).await {
                error!(%error, "upstream availability audit failed");
            }
            tokio::time::sleep(interval).await;
        }
    });
}

async fn prepare_data_directories<const N: usize>(
    database_urls: [&str; N],
    blob_dir: &Path,
    package_archive_dir: &Path,
) -> Result<()> {
    tokio::fs::create_dir_all(blob_dir)
        .await
        .with_context(|| format!("create blob directory {}", blob_dir.display()))?;
    tokio::fs::create_dir_all(package_archive_dir)
        .await
        .with_context(|| {
            format!(
                "create package archive directory {}",
                package_archive_dir.display()
            )
        })?;
    for database_url in database_urls {
        if let Some(path) = database_url
            .strip_prefix("sqlite://")
            .and_then(|value| value.split('?').next())
            .map(Path::new)
            .and_then(Path::parent)
            && !path.as_os_str().is_empty()
        {
            tokio::fs::create_dir_all(path)
                .await
                .with_context(|| format!("create database directory {}", path.display()))?;
        }
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}
