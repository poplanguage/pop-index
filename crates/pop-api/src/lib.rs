use std::{path::PathBuf, sync::Arc, time::Duration};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Path, Query, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post, put},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use pop_domain::{PopError, Result, SourceProvider};
use pop_github::ForgeClient;
use pop_security::{AdminKey, CatalogSigner};
use pop_storage::Storage;
use serde::{Deserialize, Serialize};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncSeekExt, SeekFrom},
    sync::Semaphore,
};
use tokio_util::io::ReaderStream;
use tower::limit::ConcurrencyLimitLayer;
use tower_http::{
    cors::{Any, CorsLayer},
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    trace::TraceLayer,
};

#[derive(Clone)]
pub struct AppState {
    pub storage: Storage,
    pub forge: ForgeClient,
    pub signer: CatalogSigner,
    pub admin_key: Option<AdminKey>,
    pub package_archive_dir: PathBuf,
    catalog_jobs: Arc<Semaphore>,
}

impl AppState {
    pub fn new(
        storage: Storage,
        forge: ForgeClient,
        signer: CatalogSigner,
        admin_key: Option<AdminKey>,
        package_archive_dir: PathBuf,
    ) -> Self {
        Self {
            storage,
            forge,
            signer,
            admin_key,
            package_archive_dir,
            catalog_jobs: Arc::new(Semaphore::new(8)),
        }
    }
}

pub fn router(state: AppState) -> Router {
    let request_id = header::HeaderName::from_static("x-request-id");
    Router::new()
        .route("/", get(service_info))
        .route("/releases", get(releases_page))
        .route("/health", get(health))
        .route("/v1/security/catalog-key", get(catalog_public_key))
        .route("/v1/admin/policies", get(admin_policies))
        .route("/v1/admin/audit", get(admin_audit))
        .route(
            "/v1/admin/packages/{owner}/{repository}/ban",
            put(ban_package).delete(unban_package),
        )
        .route(
            "/v1/admin/packages/{provider}/{owner}/{repository}/ban",
            put(ban_provider_package).delete(unban_provider_package),
        )
        .route(
            "/v1/admin/authors/{subject}/ban",
            put(ban_author).delete(unban_author),
        )
        .route(
            "/v1/admin/authors/{provider}/{subject}/ban",
            put(ban_provider_author).delete(unban_provider_author),
        )
        .route(
            "/v1/admin/users/{subject}/untrusted",
            put(mark_user_untrusted).delete(trust_user),
        )
        .route(
            "/v1/admin/users/{provider}/{subject}/untrusted",
            put(mark_provider_user_untrusted).delete(trust_provider_user),
        )
        .route(
            "/v1/admin/releases/{product}/{version}",
            delete(remove_release),
        )
        .route(
            "/v1/admin/releases/{product}/{version}/restore",
            put(restore_release),
        )
        .route("/v1/releases", get(list_releases))
        .route("/v1/releases/latest", get(latest_release))
        .route("/v1/releases/latest/manifest", get(latest_manifest))
        .route("/v1/releases/channels/{channel}", get(channel_release))
        .route(
            "/v1/releases/channels/{channel}/manifest",
            get(channel_manifest),
        )
        .route("/v1/releases/{version}", get(pop_release))
        .route("/v1/releases/{version}/manifest", get(release_manifest))
        .route(
            "/v1/releases/{version}/artifacts/{id}/{name}",
            get(download_release_artifact).head(head_release_artifact),
        )
        .route(
            "/v1/repositories/{owner}/{repository}/releases/{version}",
            get(get_release),
        )
        .route("/v1/blobs/{id}/{name}", get(download_blob).head(head_blob))
        .route("/v1/catalog", post(index_catalog))
        .route("/v1/catalog/search", get(search_catalog))
        .route("/v1/catalog/log", get(catalog_log))
        .route(
            "/v1/catalog/{owner}/{repository}/{version}",
            get(get_catalog),
        )
        .route(
            "/v1/catalog/{owner}/{repository}/{version}/sum",
            get(get_catalog_sum),
        )
        .route("/v1/packages", get(search_catalog).post(index_catalog))
        .route("/v1/packages/search", get(search_catalog))
        .route(
            "/v1/packages/{provider}/{owner}/{repository}",
            get(provider_package_versions),
        )
        .route(
            "/v1/packages/{provider}/{owner}/{repository}/{version}",
            get(get_provider_catalog).put(index_provider_package),
        )
        .route(
            "/v1/packages/{provider}/{owner}/{repository}/{version}/sum",
            get(get_provider_catalog_sum),
        )
        .route(
            "/v1/packages/{provider}/{owner}/{repository}/{version}/source.tar.gz",
            get(download_provider_package_source).head(head_provider_package_source),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
        .layer(PropagateRequestIdLayer::new(request_id.clone()))
        .layer(SetRequestIdLayer::new(request_id, MakeRequestUuid))
        .layer(TraceLayer::new_for_http())
        .layer(ConcurrencyLimitLayer::new(1024))
        .layer(
            CorsLayer::new()
                .allow_origin(Any)
                .allow_methods([
                    Method::GET,
                    Method::HEAD,
                    Method::POST,
                    Method::PUT,
                    Method::DELETE,
                ])
                .allow_headers([header::CONTENT_TYPE, header::RANGE]),
        )
        .with_state(state)
}

#[derive(Serialize)]
struct ServiceInfo {
    name: &'static str,
    version: &'static str,
    endpoints: [&'static str; 11],
}

async fn service_info() -> Json<ServiceInfo> {
    Json(ServiceInfo {
        name: "Pop Language Server",
        version: env!("CARGO_PKG_VERSION"),
        endpoints: [
            "/v1/releases",
            "/v1/releases/latest",
            "/v1/releases/latest/manifest",
            "/v1/releases/channels/{channel}/manifest",
            "/v1/releases/{version}/manifest",
            "/v1/releases/{version}/artifacts/{id}/{name}",
            "/v1/repositories/{owner}/{repository}/releases/{version}",
            "/v1/blobs/{id}/{name}",
            "/v1/packages/{owner}/{repository}/{version}",
            "/v1/security/catalog-key",
            "/v1/catalog",
        ],
    })
}

async fn releases_page() -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
        ),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    (headers, Html(include_str!("releases.html"))).into_response()
}

async fn health() -> &'static str {
    "ok"
}

async fn catalog_public_key(State(state): State<AppState>) -> ApiResult<Response> {
    let mut headers = HeaderMap::new();
    insert_header(&mut headers, header::CACHE_CONTROL, "public, max-age=3600")?;
    Ok((StatusCode::OK, headers, Json(state.signer.public_key())).into_response())
}

#[derive(Deserialize)]
struct AdminReason {
    reason: String,
}

#[derive(Deserialize)]
struct AdminRemoveQuery {
    reason: Option<String>,
}

async fn admin_policies(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    admin_json(StatusCode::OK, state.storage.admin_policies().await?)
}

async fn admin_audit(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<LogQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let page = state
        .storage
        .admin_audit(query.after, query.limit.unwrap_or(100).clamp(1, 1000))
        .await?;
    admin_json(StatusCode::OK, page)
}

async fn ban_package(
    State(state): State<AppState>,
    Path((owner, repository)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let reason = validate_admin_reason(&request.reason)?;
    let subject = normalize_package(SourceProvider::GitHub, &owner, &repository)?;
    let policy = state
        .storage
        .set_admin_policy("package", &subject, reason)
        .await?;
    admin_json(StatusCode::OK, policy)
}

async fn ban_provider_package(
    State(state): State<AppState>,
    Path((provider, owner, repository)): Path<(String, String, String)>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let reason = validate_admin_reason(&request.reason)?;
    let subject = normalize_package(provider.parse()?, &owner, &repository)?;
    let policy = state
        .storage
        .set_admin_policy("package", &subject, reason)
        .await?;
    admin_json(StatusCode::OK, policy)
}

async fn unban_package(
    State(state): State<AppState>,
    Path((owner, repository)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<AdminRemoveQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let subject = normalize_package(SourceProvider::GitHub, &owner, &repository)?;
    remove_policy(&state, "package", &subject, query.reason.as_deref()).await
}

async fn unban_provider_package(
    State(state): State<AppState>,
    Path((provider, owner, repository)): Path<(String, String, String)>,
    headers: HeaderMap,
    Query(query): Query<AdminRemoveQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let subject = normalize_package(provider.parse()?, &owner, &repository)?;
    remove_policy(&state, "package", &subject, query.reason.as_deref()).await
}

async fn ban_author(
    State(state): State<AppState>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    set_identity_policy(
        &state,
        "author",
        SourceProvider::GitHub,
        &subject,
        &request.reason,
    )
    .await
}

async fn ban_provider_author(
    State(state): State<AppState>,
    Path((provider, subject)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    set_identity_policy(
        &state,
        "author",
        provider.parse()?,
        &subject,
        &request.reason,
    )
    .await
}

async fn unban_author(
    State(state): State<AppState>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    Query(query): Query<AdminRemoveQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let subject = normalize_identity_subject(SourceProvider::GitHub, &subject)?;
    remove_policy(&state, "author", &subject, query.reason.as_deref()).await
}

async fn unban_provider_author(
    State(state): State<AppState>,
    Path((provider, subject)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<AdminRemoveQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let subject = normalize_identity_subject(provider.parse()?, &subject)?;
    remove_policy(&state, "author", &subject, query.reason.as_deref()).await
}

async fn mark_user_untrusted(
    State(state): State<AppState>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    set_identity_policy(
        &state,
        "untrusted_user",
        SourceProvider::GitHub,
        &subject,
        &request.reason,
    )
    .await
}

async fn mark_provider_user_untrusted(
    State(state): State<AppState>,
    Path((provider, subject)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    set_identity_policy(
        &state,
        "untrusted_user",
        provider.parse()?,
        &subject,
        &request.reason,
    )
    .await
}

async fn trust_user(
    State(state): State<AppState>,
    Path(subject): Path<String>,
    headers: HeaderMap,
    Query(query): Query<AdminRemoveQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let subject = normalize_identity_subject(SourceProvider::GitHub, &subject)?;
    remove_policy(&state, "untrusted_user", &subject, query.reason.as_deref()).await
}

async fn trust_provider_user(
    State(state): State<AppState>,
    Path((provider, subject)): Path<(String, String)>,
    headers: HeaderMap,
    Query(query): Query<AdminRemoveQuery>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    let subject = normalize_identity_subject(provider.parse()?, &subject)?;
    remove_policy(&state, "untrusted_user", &subject, query.reason.as_deref()).await
}

async fn remove_release(
    State(state): State<AppState>,
    Path((product, version)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    change_release_visibility(&state, &product, &version, true, &request.reason).await
}

async fn restore_release(
    State(state): State<AppState>,
    Path((product, version)): Path<(String, String)>,
    headers: HeaderMap,
    Json(request): Json<AdminReason>,
) -> ApiResult<Response> {
    require_admin(&state, &headers)?;
    change_release_visibility(&state, &product, &version, false, &request.reason).await
}

async fn set_identity_policy(
    state: &AppState,
    kind: &str,
    provider: SourceProvider,
    subject: &str,
    reason: &str,
) -> ApiResult<Response> {
    if kind == "untrusted_user" && provider == SourceProvider::GitLab {
        return Err(PopError::Invalid(
            "GitLab does not expose a stable account ID for a commit author; ban the owner or package instead"
                .into(),
        )
        .into());
    }
    let subject = normalize_identity_subject(provider, subject)?;
    let reason = validate_admin_reason(reason)?;
    let policy = state
        .storage
        .set_admin_policy(kind, &subject, reason)
        .await?;
    admin_json(StatusCode::OK, policy)
}

async fn remove_policy(
    state: &AppState,
    kind: &str,
    subject: &str,
    reason: Option<&str>,
) -> ApiResult<Response> {
    let reason = reason.unwrap_or("removed by administrator");
    let reason = validate_admin_reason(reason)?;
    let removed = state
        .storage
        .remove_admin_policy(kind, subject, reason)
        .await?;
    if !removed {
        return Err(PopError::NotFound(format!("policy {kind}:{subject}")).into());
    }
    admin_json(
        StatusCode::OK,
        serde_json::json!({ "removed": true, "kind": kind, "subject": subject }),
    )
}

async fn change_release_visibility(
    state: &AppState,
    product: &str,
    version: &str,
    removed: bool,
    reason: &str,
) -> ApiResult<Response> {
    let repository = repository_for_product(product, false)?
        .expect("a single release product always maps to a repository");
    let reason = validate_admin_reason(reason)?;
    state
        .storage
        .set_release_removed(repository, version, removed, reason)
        .await?;
    admin_json(
        StatusCode::OK,
        serde_json::json!({
            "product": product.to_ascii_lowercase(),
            "version": version,
            "removed": removed,
            "reason": reason,
        }),
    )
}

fn require_admin(state: &AppState, headers: &HeaderMap) -> Result<()> {
    let key = state
        .admin_key
        .as_ref()
        .ok_or_else(|| PopError::Policy("admin API is disabled".into()))?;
    let candidate = headers
        .get("x-api-key")
        .ok_or_else(|| PopError::Unauthorized("missing or invalid x-api-key".into()))?;
    if key.verify(candidate.as_bytes()) {
        Ok(())
    } else {
        Err(PopError::Unauthorized(
            "missing or invalid x-api-key".into(),
        ))
    }
}

fn validate_admin_reason(reason: &str) -> Result<&str> {
    let reason = reason.trim();
    if reason.is_empty() || reason.len() > 500 {
        return Err(PopError::Invalid(
            "admin reason must contain 1 to 500 bytes".into(),
        ));
    }
    Ok(reason)
}

fn normalize_package(provider: SourceProvider, owner: &str, repository: &str) -> Result<String> {
    if owner.is_empty()
        || repository.is_empty()
        || !owner.chars().all(valid_github_name_character)
        || !repository.chars().all(valid_github_name_character)
    {
        return Err(PopError::Invalid("invalid source package name".into()));
    }
    Ok(format!("{}/{owner}/{repository}", provider.host()).to_ascii_lowercase())
}

fn normalize_identity_subject(provider: SourceProvider, subject: &str) -> Result<String> {
    let subject = subject.trim();
    if subject.is_empty() || !subject.chars().all(valid_github_name_character) {
        return Err(PopError::Invalid("invalid source user or ID".into()));
    }
    if subject.chars().all(|character| character.is_ascii_digit()) {
        Ok(format!("{}:id:{subject}", provider.as_str()))
    } else {
        Ok(format!(
            "{}:{}",
            provider.as_str(),
            subject.to_ascii_lowercase()
        ))
    }
}

fn valid_github_name_character(character: char) -> bool {
    character.is_ascii_alphanumeric() || matches!(character, '-' | '_' | '.')
}

fn admin_json<T: Serialize>(status: StatusCode, value: T) -> ApiResult<Response> {
    let mut headers = HeaderMap::new();
    insert_header(&mut headers, header::CACHE_CONTROL, "no-store")?;
    Ok((status, headers, Json(value)).into_response())
}

#[derive(Deserialize)]
struct ReleaseQuery {
    repository: Option<String>,
    product: Option<String>,
    q: Option<String>,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    cursor: u64,
    limit: Option<u32>,
}

async fn list_releases(
    State(state): State<AppState>,
    Query(query): Query<ReleaseQuery>,
) -> ApiResult<impl IntoResponse> {
    let limit = query.limit.unwrap_or(30).clamp(1, 100);
    if query.repository.is_some() && query.product.is_some() {
        return Err(
            PopError::Invalid("use either `product` or `repository`, not both".into()).into(),
        );
    }
    let repository = if let Some(repository) = query.repository.as_deref() {
        validate_official_repository(repository)?;
        Some(repository)
    } else {
        repository_for_product(query.product.as_deref().unwrap_or("all"), true)?
    };
    let mut page = state
        .storage
        .releases(
            repository,
            query.q.as_deref(),
            query.prerelease,
            query.cursor,
            limit,
        )
        .await?;
    if !query.prerelease {
        page.items
            .retain(|release| release_channel(release) == "stable");
    }
    Ok(Json(page))
}

#[derive(Deserialize)]
struct ProductQuery {
    product: Option<String>,
}

async fn latest_release(
    State(state): State<AppState>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    let release = find_latest_release(&state, query.product.as_deref()).await?;
    let mut headers = HeaderMap::new();
    insert_header(&mut headers, header::CACHE_CONTROL, "public, max-age=60")?;
    Ok((StatusCode::OK, headers, Json(release)).into_response())
}

async fn channel_release(
    State(state): State<AppState>,
    Path(channel): Path<String>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    release_for_channel(state, query.product.as_deref(), &channel).await
}

async fn release_for_channel(
    state: AppState,
    product: Option<&str>,
    channel: &str,
) -> ApiResult<Response> {
    let release = find_channel_release(&state, product, channel).await?;
    let mut headers = HeaderMap::new();
    insert_header(&mut headers, header::CACHE_CONTROL, "public, max-age=60")?;
    Ok((StatusCode::OK, headers, Json(release)).into_response())
}

async fn find_channel_release(
    state: &AppState,
    product: Option<&str>,
    channel: &str,
) -> Result<pop_domain::Release> {
    let repository = repository_for_product(product.unwrap_or("pop"), false)?
        .expect("single product has a repository");
    validate_channel(channel)?;
    let releases = state
        .storage
        .releases(Some(repository), None, true, 0, 100)
        .await?;
    releases
        .items
        .into_iter()
        .find(|release| release_channel(release) == channel)
        .ok_or_else(|| {
            PopError::NotFound(format!(
                "{product} {channel} release",
                product = product.unwrap_or("pop")
            ))
        })
}

async fn find_latest_release(
    state: &AppState,
    product: Option<&str>,
) -> Result<pop_domain::Release> {
    let repository = repository_for_product(product.unwrap_or("pop"), false)?
        .expect("single product has a repository");
    let releases = state
        .storage
        .releases(Some(repository), None, true, 0, 100)
        .await?;
    releases
        .items
        .iter()
        .find(|release| release_channel(release) == "stable")
        .cloned()
        .or_else(|| releases.items.into_iter().next())
        .ok_or_else(|| {
            PopError::NotFound(format!(
                "latest {product} release",
                product = product.unwrap_or("pop")
            ))
        })
}

async fn pop_release(
    State(state): State<AppState>,
    Path(version): Path<String>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    let release = find_product_release(&state, query.product.as_deref(), &version).await?;
    let mut headers = HeaderMap::new();
    insert_header(&mut headers, header::CACHE_CONTROL, "public, max-age=300")?;
    Ok((StatusCode::OK, headers, Json(release)).into_response())
}

async fn find_product_release(
    state: &AppState,
    product: Option<&str>,
    version: &str,
) -> Result<pop_domain::Release> {
    let repository = repository_for_product(product.unwrap_or("pop"), false)?
        .expect("single product has a repository");
    state.storage.release(repository, version).await
}

#[derive(Serialize)]
struct DistributionManifest {
    schema_version: &'static str,
    product: String,
    repository: String,
    version: Option<String>,
    tag: String,
    channel: &'static str,
    published_at: Option<chrono::DateTime<chrono::Utc>>,
    notes: ReleaseNotes,
    artifacts: Vec<DistributionArtifact>,
}

#[derive(Serialize)]
struct ReleaseNotes {
    markdown: String,
    html: String,
}

#[derive(Serialize)]
struct DistributionArtifact {
    id: i64,
    name: String,
    target: ArtifactTarget,
    archive_format: Option<&'static str>,
    content_type: String,
    size: u64,
    sha256: Option<String>,
    integrity: Option<String>,
    available: bool,
    upstream_available: bool,
    url: String,
    supports_byte_ranges: bool,
}

#[derive(Serialize)]
struct ArtifactTarget {
    os: Option<&'static str>,
    arch: Option<&'static str>,
}

async fn release_manifest(
    State(state): State<AppState>,
    Path(version): Path<String>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    let product = query
        .product
        .as_deref()
        .unwrap_or("pop")
        .to_ascii_lowercase();
    let release = find_product_release(&state, Some(&product), &version).await?;
    manifest_response(product, release)
}

async fn latest_manifest(
    State(state): State<AppState>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    let product = query
        .product
        .as_deref()
        .unwrap_or("pop")
        .to_ascii_lowercase();
    let release = find_latest_release(&state, Some(&product)).await?;
    manifest_response(product, release)
}

async fn channel_manifest(
    State(state): State<AppState>,
    Path(channel): Path<String>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    let product = query
        .product
        .as_deref()
        .unwrap_or("pop")
        .to_ascii_lowercase();
    let release = find_channel_release(&state, Some(&product), &channel).await?;
    manifest_response(product, release)
}

fn manifest_response(product: String, release: pop_domain::Release) -> ApiResult<Response> {
    let version = release.version.as_deref().unwrap_or(&release.tag);
    let artifacts = release
        .assets
        .iter()
        .map(|asset| distribution_artifact(asset, &product, version))
        .collect::<Result<Vec<_>>>()?;
    let manifest = DistributionManifest {
        schema_version: "1",
        product,
        repository: release.repository.clone(),
        version: release.version.clone(),
        tag: release.tag.clone(),
        channel: release_channel(&release),
        published_at: release.published_at,
        notes: ReleaseNotes {
            markdown: release.description_markdown,
            html: release.description_html,
        },
        artifacts,
    };
    let mut headers = HeaderMap::new();
    insert_header(&mut headers, header::CACHE_CONTROL, "public, max-age=300")?;
    Ok((StatusCode::OK, headers, Json(manifest)).into_response())
}

fn distribution_artifact(
    asset: &pop_domain::ReleaseAsset,
    product: &str,
    version: &str,
) -> Result<DistributionArtifact> {
    let name = asset.name.to_ascii_lowercase();
    let os = if name.contains("windows") || name.contains("win32") {
        Some("windows")
    } else if name.contains("darwin") || name.contains("macos") || name.contains("apple") {
        Some("macos")
    } else if name.contains("linux") || name.contains("ubuntu") {
        Some("linux")
    } else if name.contains("freebsd") {
        Some("freebsd")
    } else {
        None
    };
    let arch = if name.contains("aarch64") || name.contains("arm64") {
        Some("aarch64")
    } else if name.contains("x86_64") || name.contains("amd64") || name.contains("x64") {
        Some("x86_64")
    } else if name.contains("armv7") {
        Some("armv7")
    } else if name.contains("i686") || name.contains("x86") {
        Some("x86")
    } else if name.starts_with("luau-") && os.is_some() {
        Some("x86_64")
    } else {
        None
    };
    let archive_format = if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Some("tar.gz")
    } else if name.ends_with(".tar.xz") {
        Some("tar.xz")
    } else if name.ends_with(".zip") {
        Some("zip")
    } else if name.ends_with(".gz") {
        Some("gzip")
    } else {
        None
    };
    let integrity = asset
        .sha256
        .as_deref()
        .map(hex_to_digest)
        .transpose()?
        .map(|digest| format!("sha256-{digest}"));
    Ok(DistributionArtifact {
        id: asset.id,
        name: asset.name.clone(),
        target: ArtifactTarget { os, arch },
        archive_format,
        content_type: asset.content_type.clone(),
        size: asset.size,
        sha256: asset.sha256.clone(),
        integrity,
        available: asset.mirrored,
        upstream_available: asset.upstream_available,
        url: format!(
            "/v1/releases/{}/artifacts/{}/{}{}",
            safe_header_filename(version),
            asset.id,
            safe_header_filename(&asset.name),
            if product == "pop" {
                String::new()
            } else {
                format!("?product={product}")
            }
        ),
        supports_byte_ranges: true,
    })
}

fn release_channel(release: &pop_domain::Release) -> &'static str {
    let value = format!("{} {}", release.tag, release.name).to_ascii_lowercase();
    if value.contains("nightly") {
        "nightly"
    } else if value.contains("alpha") {
        "alpha"
    } else if value.contains("beta") {
        "beta"
    } else if value.contains("-rc") || value.contains(" rc") {
        "rc"
    } else if release.prerelease {
        "preview"
    } else {
        "stable"
    }
}

fn validate_channel(channel: &str) -> Result<()> {
    if matches!(
        channel,
        "stable" | "preview" | "nightly" | "alpha" | "beta" | "rc"
    ) {
        Ok(())
    } else {
        Err(PopError::Invalid(format!(
            "unknown release channel `{channel}`"
        )))
    }
}

fn repository_for_product(product: &str, allow_all: bool) -> Result<Option<&'static str>> {
    match product.to_ascii_lowercase().as_str() {
        "pop" => Ok(Some("poplanguage/pop")),
        "popup" => Ok(Some("poplanguage/popup")),
        "jaci" => Ok(Some("jaci-lang/jaci")),
        "jaciup" => Ok(Some("jaci-lang/jaciup")),
        "klur" => Ok(Some("jaci-lang/klur")),
        "luau" => Ok(Some("jaci-lang/luau")),
        "all" if allow_all => Ok(None),
        _ => Err(PopError::Invalid(format!(
            "unknown release product `{product}`; expected pop, popup, jaci, jaciup, klur, luau{}",
            if allow_all {
                ", or all"
            } else {
                ""
            }
        ))),
    }
}

fn validate_official_repository(repository: &str) -> Result<()> {
    if matches!(
        repository.to_ascii_lowercase().as_str(),
        "poplanguage/pop"
            | "poplanguage/popup"
            | "jaci-lang/jaci"
            | "jaci-lang/jaciup"
            | "jaci-lang/klur"
            | "jaci-lang/luau"
    ) {
        Ok(())
    } else {
        Err(PopError::Invalid(
            "release API only serves poplanguage/pop, poplanguage/popup, jaci-lang/jaci, jaci-lang/jaciup, jaci-lang/klur, and jaci-lang/luau".into(),
        ))
    }
}

async fn get_release(
    State(state): State<AppState>,
    Path((owner, repository, version)): Path<(String, String, String)>,
) -> ApiResult<impl IntoResponse> {
    let release = state
        .storage
        .release(&format!("{owner}/{repository}"), &version)
        .await?;
    Ok(Json(release))
}

#[derive(Deserialize)]
struct IndexRequest {
    spec: String,
    provider: Option<SourceProvider>,
}

async fn index_catalog(
    State(state): State<AppState>,
    Json(request): Json<IndexRequest>,
) -> ApiResult<impl IntoResponse> {
    let (module, version) = request
        .spec
        .rsplit_once('@')
        .ok_or_else(|| PopError::Invalid("spec must be owner/repository@version".into()))?;
    let (owner, repository) = module
        .split_once('/')
        .ok_or_else(|| PopError::Invalid("spec must be owner/repository@version".into()))?;
    let module = index_package_candidate(
        &state,
        request.provider.unwrap_or(SourceProvider::GitHub),
        owner,
        repository,
        version,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(module)))
}

async fn index_provider_package(
    State(state): State<AppState>,
    Path((provider, owner, repository, version)): Path<(String, String, String, String)>,
) -> ApiResult<impl IntoResponse> {
    let module =
        index_package_candidate(&state, provider.parse()?, &owner, &repository, &version).await?;
    Ok((StatusCode::CREATED, Json(module)))
}

async fn index_package_candidate(
    state: &AppState,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    version: &str,
) -> Result<pop_domain::CatalogModule> {
    state
        .storage
        .ensure_package_preflight_allowed(
            provider,
            &format!("{}/{owner}/{repository}", provider.host()),
            owner,
        )
        .await?;
    let _permit = state
        .catalog_jobs
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| PopError::Io("catalog worker pool closed".into()))?;
    let mut candidate = tokio::time::timeout(
        Duration::from_secs(60),
        state.forge.catalog_candidate(
            provider,
            owner,
            repository,
            version,
            &state.package_archive_dir,
        ),
    )
    .await
    .map_err(|_| PopError::Upstream("catalog indexing timed out".into()))??;
    candidate.attestation = Some(state.signer.sign(&candidate));
    match state.storage.publish_catalog(&candidate).await {
        Ok(module) => Ok(module),
        Err(error) => {
            let referenced = state
                .storage
                .catalog(&candidate.module, &candidate.version)
                .await
                .ok()
                .flatten()
                .is_some_and(|module| {
                    module.provenance.archive_sha256 == candidate.provenance.archive_sha256
                });
            if !referenced {
                let _ = tokio::fs::remove_file(&candidate.recovery_path).await;
            }
            Err(error)
        }
    }
}

#[derive(Deserialize)]
struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    cursor: u64,
    limit: Option<u32>,
}

async fn search_catalog(
    State(state): State<AppState>,
    Query(query): Query<SearchQuery>,
) -> ApiResult<impl IntoResponse> {
    let page = state
        .storage
        .search_catalog(
            &query.q,
            query.cursor,
            query.limit.unwrap_or(30).clamp(1, 100),
        )
        .await?;
    Ok(Json(page))
}

#[derive(Deserialize)]
struct PackageVersionsQuery {
    #[serde(default)]
    cursor: u64,
    limit: Option<u32>,
}

async fn provider_package_versions(
    State(state): State<AppState>,
    Path((provider, owner, repository)): Path<(String, String, String)>,
    Query(query): Query<PackageVersionsQuery>,
) -> ApiResult<impl IntoResponse> {
    package_versions_for(&state, provider.parse()?, &owner, &repository, query).await
}

async fn package_versions_for(
    state: &AppState,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    query: PackageVersionsQuery,
) -> ApiResult<Json<pop_domain::Page<pop_domain::CatalogModule>>> {
    let page = state
        .storage
        .catalog_versions(
            &format!("{}/{owner}/{repository}", provider.host()),
            query.cursor,
            query.limit.unwrap_or(30).clamp(1, 100),
        )
        .await?;
    Ok(Json(page))
}

async fn get_catalog(
    State(state): State<AppState>,
    Path((owner, repository, version)): Path<(String, String, String)>,
) -> ApiResult<Response> {
    get_catalog_for(
        &state,
        SourceProvider::GitHub,
        &owner,
        &repository,
        &version,
    )
    .await
}

async fn get_provider_catalog(
    State(state): State<AppState>,
    Path((provider, owner, repository, version)): Path<(String, String, String, String)>,
) -> ApiResult<Response> {
    get_catalog_for(&state, provider.parse()?, &owner, &repository, &version).await
}

async fn get_catalog_for(
    state: &AppState,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    version: &str,
) -> ApiResult<Response> {
    let module_name = format!("{}/{owner}/{repository}", provider.host());
    let module = state
        .storage
        .catalog(&module_name, &version)
        .await?
        .ok_or_else(|| PopError::NotFound(format!("catalog module {module_name}@{version}")))?;
    let mut headers = HeaderMap::new();
    insert_header(
        &mut headers,
        header::CACHE_CONTROL,
        "public, max-age=31536000, immutable",
    )?;
    insert_header(
        &mut headers,
        header::ETAG,
        &format!("\"{}\"", module.attestation.signature),
    )?;
    Ok((StatusCode::OK, headers, Json(module)).into_response())
}

async fn get_catalog_sum(
    State(state): State<AppState>,
    Path((owner, repository, version)): Path<(String, String, String)>,
) -> ApiResult<Response> {
    get_catalog_sum_for(
        &state,
        SourceProvider::GitHub,
        &owner,
        &repository,
        &version,
    )
    .await
}

async fn get_provider_catalog_sum(
    State(state): State<AppState>,
    Path((provider, owner, repository, version)): Path<(String, String, String, String)>,
) -> ApiResult<Response> {
    get_catalog_sum_for(&state, provider.parse()?, &owner, &repository, &version).await
}

async fn get_catalog_sum_for(
    state: &AppState,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    version: &str,
) -> ApiResult<Response> {
    let module_name = format!("{}/{owner}/{repository}", provider.host());
    let module = state
        .storage
        .catalog(&module_name, &version)
        .await?
        .ok_or_else(|| PopError::NotFound(format!("catalog module {module_name}@{version}")))?;
    let mut headers = HeaderMap::new();
    insert_header(
        &mut headers,
        header::CONTENT_TYPE,
        "text/plain; charset=utf-8",
    )?;
    insert_header(
        &mut headers,
        header::CACHE_CONTROL,
        "public, max-age=31536000, immutable",
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-commit-sha"),
        &module.commit_sha,
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-tree-id"),
        &module.provenance.tree_id,
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-tag-id"),
        &module.provenance.tag_id,
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-repository-id"),
        &module.provenance.repository_id.to_string(),
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-source-provider"),
        module.provenance.provider.as_str(),
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-owner-id"),
        &module.provenance.owner_id.to_string(),
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-attestation-key"),
        &module.attestation.key_id,
    )?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-pop-attestation-signature"),
        &module.attestation.signature,
    )?;
    Ok((
        StatusCode::OK,
        headers,
        format!(
            "{} v{} {}\n",
            module.module, module.version, module.checksum
        ),
    )
        .into_response())
}

#[derive(Deserialize)]
struct LogQuery {
    #[serde(default)]
    after: u64,
    limit: Option<u32>,
}

async fn catalog_log(
    State(state): State<AppState>,
    Query(query): Query<LogQuery>,
) -> ApiResult<impl IntoResponse> {
    let page = state
        .storage
        .catalog_log(query.after, query.limit.unwrap_or(100).clamp(1, 1000))
        .await?;
    Ok(Json(page))
}

async fn head_blob(
    State(state): State<AppState>,
    Path((id, _name)): Path<(i64, String)>,
) -> ApiResult<Response> {
    let blob = state.storage.asset_blob(id).await?;
    head_blob_response(blob)
}

async fn head_release_artifact(
    State(state): State<AppState>,
    Path((version, id, _name)): Path<(String, i64, String)>,
    Query(query): Query<ProductQuery>,
) -> ApiResult<Response> {
    let repository = repository_for_product(query.product.as_deref().unwrap_or("pop"), false)?
        .expect("single product has a repository");
    let blob = state
        .storage
        .release_asset_blob(repository, &version, id)
        .await?;
    head_blob_response(blob)
}

async fn head_provider_package_source(
    State(state): State<AppState>,
    Path((provider, owner, repository, version)): Path<(String, String, String, String)>,
) -> ApiResult<Response> {
    head_package_source_for(&state, provider.parse()?, &owner, &repository, &version).await
}

async fn head_package_source_for(
    state: &AppState,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    version: &str,
) -> ApiResult<Response> {
    let blob = state
        .storage
        .catalog_recovery_blob(
            &format!("{}/{owner}/{repository}", provider.host()),
            version,
        )
        .await?;
    head_blob_response(blob)
}

fn head_blob_response(blob: pop_domain::AssetBlob) -> ApiResult<Response> {
    let headers = blob_headers(&blob, 0, blob.size.saturating_sub(1), false)?;
    Ok((StatusCode::OK, headers, Body::empty()).into_response())
}

async fn download_blob(
    State(state): State<AppState>,
    Path((id, _name)): Path<(i64, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let blob = state.storage.asset_blob(id).await?;
    download_blob_response(blob, headers).await
}

async fn download_release_artifact(
    State(state): State<AppState>,
    Path((version, id, _name)): Path<(String, i64, String)>,
    Query(query): Query<ProductQuery>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let repository = repository_for_product(query.product.as_deref().unwrap_or("pop"), false)?
        .expect("single product has a repository");
    let blob = state
        .storage
        .release_asset_blob(repository, &version, id)
        .await?;
    download_blob_response(blob, headers).await
}

async fn download_provider_package_source(
    State(state): State<AppState>,
    Path((provider, owner, repository, version)): Path<(String, String, String, String)>,
    headers: HeaderMap,
) -> ApiResult<Response> {
    download_package_source_for(
        &state,
        provider.parse()?,
        &owner,
        &repository,
        &version,
        headers,
    )
    .await
}

async fn download_package_source_for(
    state: &AppState,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    version: &str,
    headers: HeaderMap,
) -> ApiResult<Response> {
    let blob = state
        .storage
        .catalog_recovery_blob(
            &format!("{}/{owner}/{repository}", provider.host()),
            version,
        )
        .await?;
    download_blob_response(blob, headers).await
}

async fn download_blob_response(
    blob: pop_domain::AssetBlob,
    headers: HeaderMap,
) -> ApiResult<Response> {
    if headers
        .get(header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim_matches('"') == blob.sha256)
    {
        return Ok(StatusCode::NOT_MODIFIED.into_response());
    }
    let range = headers
        .get(header::RANGE)
        .map(|value| {
            value
                .to_str()
                .map_err(|_| PopError::Invalid("range header is not ASCII".into()))
                .and_then(|value| parse_range(value, blob.size))
        })
        .transpose()?;
    let (start, end, partial) = range.map(|(start, end)| (start, end, true)).unwrap_or((
        0,
        blob.size.saturating_sub(1),
        false,
    ));
    let mut file = File::open(&blob.local_path)
        .await
        .map_err(|error| PopError::Io(error.to_string()))?;
    file.seek(SeekFrom::Start(start))
        .await
        .map_err(|error| PopError::Io(error.to_string()))?;
    let length = if blob.size == 0 { 0 } else { end - start + 1 };
    let stream = ReaderStream::new(file.take(length));
    let response_headers = blob_headers(&blob, start, end, partial)?;
    let status = if partial {
        StatusCode::PARTIAL_CONTENT
    } else {
        StatusCode::OK
    };
    Ok((status, response_headers, Body::from_stream(stream)).into_response())
}

fn blob_headers(
    blob: &pop_domain::AssetBlob,
    start: u64,
    end: u64,
    partial: bool,
) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();
    let length = if blob.size == 0 { 0 } else { end - start + 1 };
    insert_header(&mut headers, header::CONTENT_TYPE, &blob.content_type)?;
    insert_header(&mut headers, header::CONTENT_LENGTH, &length.to_string())?;
    insert_header(&mut headers, header::ACCEPT_RANGES, "bytes")?;
    insert_header(
        &mut headers,
        header::CACHE_CONTROL,
        "public, max-age=31536000, immutable",
    )?;
    insert_header(&mut headers, header::ETAG, &format!("\"{}\"", blob.sha256))?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("x-checksum-sha256"),
        &blob.sha256,
    )?;
    let digest = hex_to_digest(&blob.sha256)?;
    insert_header(
        &mut headers,
        header::HeaderName::from_static("digest"),
        &format!("sha-256={digest}"),
    )?;
    insert_header(
        &mut headers,
        header::CONTENT_DISPOSITION,
        &format!(
            "attachment; filename=\"{}\"",
            safe_header_filename(&blob.name)
        ),
    )?;
    if partial {
        insert_header(
            &mut headers,
            header::CONTENT_RANGE,
            &format!("bytes {start}-{end}/{}", blob.size),
        )?;
    }
    Ok(headers)
}

fn parse_range(value: &str, size: u64) -> Result<(u64, u64)> {
    let range = value
        .strip_prefix("bytes=")
        .ok_or_else(|| PopError::Invalid("only byte ranges are supported".into()))?;
    if range.contains(',') || size == 0 {
        return Err(PopError::Invalid(
            "only one satisfiable range is supported".into(),
        ));
    }
    let (start, end) = range
        .split_once('-')
        .ok_or_else(|| PopError::Invalid("invalid byte range".into()))?;
    if start.is_empty() {
        let suffix: u64 = end
            .parse()
            .map_err(|_| PopError::Invalid("invalid byte range".into()))?;
        if suffix == 0 {
            return Err(PopError::Invalid("invalid byte range".into()));
        }
        return Ok((size.saturating_sub(suffix), size - 1));
    }
    let start: u64 = start
        .parse()
        .map_err(|_| PopError::Invalid("invalid byte range".into()))?;
    let end = if end.is_empty() {
        size - 1
    } else {
        end.parse()
            .map_err(|_| PopError::Invalid("invalid byte range".into()))?
    };
    if start >= size || start > end {
        return Err(PopError::Invalid("byte range is not satisfiable".into()));
    }
    Ok((start, end.min(size - 1)))
}

fn insert_header(headers: &mut HeaderMap, name: header::HeaderName, value: &str) -> Result<()> {
    let value = HeaderValue::from_str(value)
        .map_err(|error| PopError::Io(format!("invalid response header: {error}")))?;
    headers.insert(name, value);
    Ok(())
}

fn hex_to_digest(value: &str) -> Result<String> {
    if !value.len().is_multiple_of(2) {
        return Err(PopError::Io("stored checksum is invalid".into()));
    }
    let bytes = (0..value.len())
        .step_by(2)
        .map(|index| u8::from_str_radix(&value[index..index + 2], 16))
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| PopError::Io("stored checksum is invalid".into()))?;
    Ok(STANDARD.encode(bytes))
}

fn safe_header_filename(name: &str) -> String {
    name.chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect()
}

pub struct ApiError(PopError);

type ApiResult<T> = std::result::Result<T, ApiError>;

impl From<PopError> for ApiError {
    fn from(error: PopError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, code) = match self.0 {
            PopError::NotFound(_) => (StatusCode::NOT_FOUND, "not_found"),
            PopError::Invalid(_) => (StatusCode::BAD_REQUEST, "invalid_request"),
            PopError::ImmutableConflict(_) => (StatusCode::CONFLICT, "immutable_conflict"),
            PopError::Policy(_) => (StatusCode::FORBIDDEN, "policy_blocked"),
            PopError::Unauthorized(_) => (StatusCode::UNAUTHORIZED, "unauthorized"),
            PopError::Upstream(_) => (StatusCode::BAD_GATEWAY, "upstream_error"),
            PopError::Storage(_) | PopError::Io(_) => {
                tracing::error!(error = %self.0, "request failed");
                (StatusCode::INTERNAL_SERVER_ERROR, "internal_error")
            }
        };
        let message = if status == StatusCode::INTERNAL_SERVER_ERROR {
            "internal server error".to_string()
        } else {
            self.0.to_string()
        };
        (
            status,
            Json(serde_json::json!({ "error": code, "message": message })),
        )
            .into_response()
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::BodyExt;
    use pop_github::ForgeClient;
    use pop_security::CatalogSigner;
    use pop_storage::Storage;

    use super::{AppState, parse_range, releases_page, router};

    #[tokio::test]
    async fn provider_routes_have_no_path_conflicts() {
        let directory = tempfile::tempdir().unwrap();
        let storage = Storage::connect(
            &format!(
                "sqlite://{}?mode=rwc",
                directory.path().join("releases.db").to_string_lossy()
            ),
            &format!(
                "sqlite://{}?mode=rwc",
                directory.path().join("catalog.db").to_string_lossy()
            ),
        )
        .await
        .unwrap();
        let forge = ForgeClient::new(None, None, None, false).unwrap();
        let signer = CatalogSigner::load_or_create(&directory.path().join("signing.key")).unwrap();
        let state = AppState::new(
            storage,
            forge,
            signer,
            None,
            directory.path().join("packages"),
        );
        let _router = router(state);
    }

    #[test]
    fn parses_normal_open_and_suffix_ranges() {
        assert_eq!(parse_range("bytes=2-4", 10).unwrap(), (2, 4));
        assert_eq!(parse_range("bytes=8-", 10).unwrap(), (8, 9));
        assert_eq!(parse_range("bytes=-1", 10).unwrap(), (9, 9));
        assert_eq!(parse_range("bytes=-100", 10).unwrap(), (0, 9));
    }

    #[test]
    fn rejects_multiple_or_unsatisfied_ranges() {
        assert!(parse_range("bytes=0-1,3-4", 10).is_err());
        assert!(parse_range("bytes=10-", 10).is_err());
    }

    #[tokio::test]
    async fn release_audit_page_is_self_contained_and_hardened() {
        let response = releases_page().await;
        assert!(response.headers().contains_key("content-security-policy"));
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let html = std::str::from_utf8(&body).unwrap();
        assert!(html.contains("Pop Release Audit"));
        assert!(html.contains("/v1/releases/latest"));
        assert!(html.contains("<script data-cfasync=\"false\">"));
        assert!(!html.contains("<script src="));
        assert!(!html.contains("<link rel=\"stylesheet\""));
    }
}
