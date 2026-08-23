use std::{collections::BTreeMap, io::Read, path::PathBuf};

use base64::{Engine, engine::general_purpose::STANDARD};
use flate2::read::GzDecoder;
use futures_util::StreamExt;
use pop_domain::{
    CatalogCandidate, CatalogFile, CatalogProvenance, CommitSignature, PopError, Release,
    ReleaseAsset, Repository, Result, SourceIdentity, SourceProvider, canonical_version,
};
use pop_storage::Storage;
use pulldown_cmark::{Options, Parser, html};
use reqwest::{Client, StatusCode, header};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{fs, io::AsyncWriteExt};
use tracing::{info, warn};

const MAX_CATALOG_ARCHIVE_BYTES: usize = 64 * 1024 * 1024;
const MAX_CATALOG_FILE_BYTES: usize = 2 * 1024 * 1024;
const MAX_CATALOG_FILES: usize = 20_000;
const MAX_CATALOG_UNCOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;
pub const OFFICIAL_RELEASE_REPOSITORIES: [&str; 6] = ["poplanguage/pop", "poplanguage/popup", "jaci-lang/jaci", "jaci-lang/jaciup", "jaci-lang/klur", "jaci-lang/luau"];

#[derive(Clone)]
pub struct ForgeClient {
    github: GitHubClient,
    gitlab: GitLabClient,
    codeberg: CodebergClient,
}

impl ForgeClient {
    pub fn new(
        github_token: Option<&str>,
        gitlab_token: Option<&str>,
        codeberg_token: Option<&str>,
        require_signature: bool,
    ) -> Result<Self> {
        for (provider, token) in [
            ("GitHub", github_token),
            ("GitLab", gitlab_token),
            ("Codeberg", codeberg_token),
        ] {
            if let Some(token) = token {
                header::HeaderValue::from_str(token).map_err(|error| {
                    PopError::Invalid(format!("invalid {provider} token: {error}"))
                })?;
            }
        }
        Ok(Self {
            github: GitHubClient::new(github_token, require_signature)?,
            gitlab: GitLabClient::new(gitlab_token, require_signature)?,
            codeberg: CodebergClient::new(codeberg_token, require_signature)?,
        })
    }

    pub async fn sync_official_releases(
        &self,
        storage: &Storage,
        blob_dir: &std::path::Path,
    ) -> Result<()> {
        self.github.sync_official_releases(storage, blob_dir).await
    }

    pub async fn audit_upstreams(&self, storage: &Storage, batch_size: u32) -> Result<()> {
        self.github.audit_upstreams(storage, batch_size).await?;
        self.gitlab.audit_upstreams(storage, batch_size).await?;
        self.codeberg.audit_upstreams(storage, batch_size).await
    }

    pub async fn catalog_candidate(
        &self,
        provider: SourceProvider,
        owner: &str,
        repository: &str,
        requested_version: &str,
        recovery_dir: &std::path::Path,
    ) -> Result<CatalogCandidate> {
        match provider {
            SourceProvider::GitHub => {
                self.github
                    .catalog_candidate(owner, repository, requested_version, recovery_dir)
                    .await
            }
            SourceProvider::GitLab => {
                self.gitlab
                    .catalog_candidate(owner, repository, requested_version, recovery_dir)
                    .await
            }
            SourceProvider::Codeberg => {
                self.codeberg
                    .catalog_candidate(owner, repository, requested_version, recovery_dir)
                    .await
            }
        }
    }
}

#[derive(Clone)]
pub struct GitHubClient {
    client: Client,
    api_base: String,
    require_signature: bool,
}

impl GitHubClient {
    pub fn new(token: Option<&str>, require_signature: bool) -> Result<Self> {
        let mut headers = header::HeaderMap::new();
        headers.insert(
            header::ACCEPT,
            header::HeaderValue::from_static("application/vnd.github+json"),
        );
        headers.insert(
            "x-github-api-version",
            header::HeaderValue::from_static("2022-11-28"),
        );
        if let Some(token) = token {
            let value = header::HeaderValue::from_str(&format!("Bearer {token}"))
                .map_err(|error| PopError::Invalid(format!("invalid GitHub token: {error}")))?;
            headers.insert(header::AUTHORIZATION, value);
        }
        let client = Client::builder()
            .default_headers(headers)
            .user_agent("popserver/0.1")
            .redirect(reqwest::redirect::Policy::limited(10))
            .build()
            .map_err(upstream_error)?;
        Ok(Self {
            client,
            api_base: "https://api.github.com".into(),
            require_signature,
        })
    }

    pub async fn sync_official_releases(
        &self,
        storage: &Storage,
        blob_dir: &std::path::Path,
    ) -> Result<()> {
        fs::create_dir_all(blob_dir)
            .await
            .map_err(|error| PopError::Io(error.to_string()))?;
        for repository in OFFICIAL_RELEASE_REPOSITORIES {
            if let Err(error) = self.sync_repository(storage, blob_dir, repository).await {
                warn!(repository, %error, "release synchronization failed");
            }
        }
        Ok(())
    }

    pub async fn audit_upstreams(&self, storage: &Storage, batch_size: u32) -> Result<()> {
        for release in storage.release_audit_refs(batch_size).await? {
            let url = format!(
                "{}/repos/{}/releases/{}",
                self.api_base, release.repository, release.github_id
            );
            match self.client.get(url).send().await {
                Ok(response) if response.status().is_success() => {
                    storage
                        .mark_release_upstream(release.github_id, "available")
                        .await?;
                }
                Ok(response) if response.status() == StatusCode::NOT_FOUND => {
                    storage
                        .mark_release_upstream(release.github_id, "deleted")
                        .await?;
                    warn!(
                        repository = release.repository,
                        github_id = release.github_id,
                        "upstream release deleted; local mirror retained"
                    );
                }
                Ok(response) => warn!(
                    repository = release.repository,
                    github_id = release.github_id,
                    status = %response.status(),
                    "could not audit upstream release"
                ),
                Err(error) => warn!(
                    repository = release.repository,
                    github_id = release.github_id,
                    %error,
                    "could not audit upstream release"
                ),
            }
        }

        for package in storage.package_audit_refs(batch_size).await? {
            if package.provider != SourceProvider::GitHub {
                continue;
            }
            let url = format!("{}/repositories/{}", self.api_base, package.repository_id);
            match self.get_json_optional::<GitHubRepository>(&url).await {
                Ok(Some(repository)) => {
                    let status = if repository.full_name == package.module
                        && repository.owner.id == package.owner_id
                    {
                        "available"
                    } else {
                        "identity_changed"
                    };
                    storage
                        .mark_package_upstream(&package.module, status)
                        .await?;
                    if status != "available" {
                        warn!(
                            module = package.module,
                            current_name = repository.full_name,
                            "package repository identity changed; recovery archive retained"
                        );
                    }
                }
                Ok(None) => {
                    storage
                        .mark_package_upstream(&package.module, "deleted")
                        .await?;
                    warn!(
                        module = package.module,
                        "package repository deleted; recovery archive retained"
                    );
                }
                Err(error) => warn!(
                    module = package.module,
                    %error,
                    "could not audit package repository"
                ),
            }
        }
        Ok(())
    }

    async fn sync_repository(
        &self,
        storage: &Storage,
        blob_dir: &std::path::Path,
        repository: &str,
    ) -> Result<()> {
        validate_slug(repository)?;
        let repo: GitHubRepository = self
            .get_json(&format!("{}/repos/{repository}", self.api_base))
            .await?;
        storage
            .upsert_repository(&Repository {
                slug: repo.full_name.clone(),
                description: repo.description,
                html_url: repo.html_url,
            })
            .await?;

        let mut page = 1;
        loop {
            let releases: Vec<GitHubRelease> = self
                .get_json(&format!(
                    "{}/repos/{repository}/releases?per_page=100&page={page}",
                    self.api_base
                ))
                .await?;
            let count = releases.len();
            for release in releases.into_iter().filter(|release| !release.draft) {
                let release = convert_release(repository, release);
                if let Some(original_id) = storage
                    .release_tag_github_id(repository, &release.tag)
                    .await?
                    && original_id != release.github_id
                {
                    storage
                        .mark_release_upstream(original_id, "replaced")
                        .await?;
                    warn!(
                        repository,
                        tag = release.tag,
                        original_id,
                        replacement_id = release.github_id,
                        "release tag was recreated; original local release retained"
                    );
                    continue;
                }
                let release_directory = release_blob_directory(blob_dir, repository, &release);
                let expected_assets: Vec<_> = release
                    .assets
                    .iter()
                    .map(|asset| (asset.id, asset.size))
                    .collect();
                if storage
                    .release_is_fully_mirrored(
                        release.github_id,
                        &expected_assets,
                        &release_directory,
                    )
                    .await?
                {
                    info!(
                        repository,
                        tag = release.tag,
                        "reached fully synchronized release; older releases skipped"
                    );
                    return Ok(());
                }
                storage.upsert_release(&release).await?;
                for asset in &release.assets {
                    self.mirror_asset(storage, &release_directory, asset)
                        .await?;
                }
            }
            if count < 100 {
                break;
            }
            page += 1;
        }
        info!(repository, "release synchronization complete");
        Ok(())
    }

    async fn mirror_asset(
        &self,
        storage: &Storage,
        release_directory: &std::path::Path,
        asset: &ReleaseAsset,
    ) -> Result<()> {
        let safe_name = sanitize_filename(&asset.name);
        let destination = release_directory.join(safe_name);
        if let Ok(blob) = storage.asset_blob(asset.id).await
            && fs::metadata(&blob.local_path)
                .await
                .is_ok_and(|metadata| metadata.len() == blob.size)
        {
            if std::path::Path::new(&blob.local_path) != destination {
                fs::create_dir_all(release_directory)
                    .await
                    .map_err(|error| PopError::Io(error.to_string()))?;
                fs::rename(&blob.local_path, &destination)
                    .await
                    .map_err(|error| PopError::Io(error.to_string()))?;
                storage
                    .mark_asset_mirrored(
                        asset.id,
                        &destination.to_string_lossy(),
                        &blob.sha256,
                        blob.size,
                    )
                    .await?;
            }
            return Ok(());
        }
        let parent = destination
            .parent()
            .ok_or_else(|| PopError::Io("asset destination has no parent".into()))?;
        fs::create_dir_all(parent)
            .await
            .map_err(|error| PopError::Io(error.to_string()))?;
        let temporary = destination.with_extension("part");
        let response = self
            .client
            .get(&asset.download_url)
            .send()
            .await
            .map_err(upstream_error)?
            .error_for_status()
            .map_err(upstream_error)?;
        let mut stream = response.bytes_stream();
        let mut file = fs::File::create(&temporary)
            .await
            .map_err(|error| PopError::Io(error.to_string()))?;
        let mut hash = Sha256::new();
        let mut size = 0_u64;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(upstream_error)?;
            size += chunk.len() as u64;
            hash.update(&chunk);
            file.write_all(&chunk)
                .await
                .map_err(|error| PopError::Io(error.to_string()))?;
        }
        file.flush()
            .await
            .map_err(|error| PopError::Io(error.to_string()))?;
        drop(file);
        if size != asset.size {
            let _ = fs::remove_file(&temporary).await;
            return Err(PopError::Upstream(format!(
                "asset {} expected {} bytes, received {size}",
                asset.name, asset.size
            )));
        }
        fs::rename(&temporary, &destination)
            .await
            .map_err(|error| PopError::Io(error.to_string()))?;
        let checksum = hex::encode(hash.finalize());
        storage
            .mark_asset_mirrored(asset.id, &destination.to_string_lossy(), &checksum, size)
            .await
    }

    pub async fn catalog_candidate(
        &self,
        owner: &str,
        repository: &str,
        requested_version: &str,
        recovery_dir: &std::path::Path,
    ) -> Result<CatalogCandidate> {
        validate_component(owner)?;
        validate_component(repository)?;
        let version = canonical_version(requested_version)?;
        let slug = format!("{owner}/{repository}");
        let module = format!("{}/{slug}", SourceProvider::GitHub.host());
        let repo: GitHubRepository = self
            .get_json(&format!("{}/repos/{slug}", self.api_base))
            .await?;
        let tags = candidate_tags(requested_version, &version);
        let mut resolved = None;
        for tag in tags {
            match self.resolve_exact_tag(&slug, &tag).await? {
                Some(tag) => {
                    resolved = Some(tag);
                    break;
                }
                None => continue,
            }
        }
        let resolved = resolved
            .ok_or_else(|| PopError::NotFound(format!("no tag for {slug}@{requested_version}")))?;
        if self.require_signature
            && !resolved.commit.commit.verification.verified
            && !resolved
                .tag_verification
                .as_ref()
                .is_some_and(|verification| verification.verified)
        {
            return Err(PopError::Invalid(format!(
                "{slug}@{} has neither a verified tag nor a verified commit signature",
                resolved.tag
            )));
        }
        let url = format!(
            "{}/repos/{slug}/tarball/{}",
            self.api_base, resolved.commit.sha
        );
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(upstream_error)?
            .error_for_status()
            .map_err(upstream_error)?;
        if response
            .content_length()
            .is_some_and(|length| length as usize > MAX_CATALOG_ARCHIVE_BYTES)
        {
            return Err(PopError::Invalid("repository archive is too large".into()));
        }
        let bytes = response.bytes().await.map_err(upstream_error)?;
        if bytes.len() > MAX_CATALOG_ARCHIVE_BYTES {
            return Err(PopError::Invalid("repository archive is too large".into()));
        }
        let archive_sha256 = hex::encode(Sha256::digest(&bytes));
        let (snapshot, bytes) = tokio::task::spawn_blocking(move || {
            let snapshot = inspect_archive(&bytes)?;
            Ok::<_, PopError>((snapshot, bytes))
        })
        .await
        .map_err(|error| PopError::Io(error.to_string()))??;
        let rechecked = self
            .resolve_exact_tag(&slug, &resolved.tag)
            .await?
            .ok_or_else(|| {
                PopError::ImmutableConflict(format!("tag {} disappeared", resolved.tag))
            })?;
        if rechecked.tag_object_sha != resolved.tag_object_sha
            || rechecked.commit.sha != resolved.commit.sha
        {
            return Err(PopError::ImmutableConflict(format!(
                "tag {} moved while it was being indexed",
                resolved.tag
            )));
        }
        let rechecked_repo: GitHubRepository = self
            .get_json(&format!("{}/repos/{slug}", self.api_base))
            .await?;
        if rechecked_repo.id != repo.id || rechecked_repo.owner.id != repo.owner.id {
            return Err(PopError::ImmutableConflict(format!(
                "repository identity changed while {slug}@{version} was being indexed"
            )));
        }
        let recovery_path = persist_recovery_archive(
            recovery_dir,
            SourceProvider::GitHub,
            owner,
            repository,
            &version,
            &archive_sha256,
            &bytes,
        )
        .await?;
        Ok(CatalogCandidate {
            module,
            version,
            repository_url: repo.html_url,
            tag: resolved.tag,
            commit_sha: resolved.commit.sha,
            checksum: snapshot.checksum,
            description: repo.description,
            bubble_toml: snapshot.bubble_toml,
            pop_files: snapshot.pop_files,
            provenance: CatalogProvenance {
                provider: SourceProvider::GitHub,
                repository_id: repo.id,
                owner_id: repo.owner.id,
                owner_login: repo.owner.login,
                tag_id: resolved.tag_object_sha,
                tree_id: resolved.commit.commit.tree.sha,
                archive_sha256,
                tag_signature: resolved
                    .tag_verification
                    .map(|verification| CommitSignature {
                        verified: verification.verified,
                        reason: verification.reason,
                        verified_at: verification.verified_at,
                    }),
                commit_signature: CommitSignature {
                    verified: resolved.commit.commit.verification.verified,
                    reason: resolved.commit.commit.verification.reason,
                    verified_at: resolved.commit.commit.verification.verified_at,
                },
                commit_author: resolved.commit.author.map(github_identity),
                commit_committer: resolved.commit.committer.map(github_identity),
                files: snapshot.files,
            },
            attestation: None,
            recovery_path: recovery_path.to_string_lossy().into_owned(),
            recovery_size: bytes.len() as u64,
        })
    }

    async fn resolve_exact_tag(&self, slug: &str, tag: &str) -> Result<Option<ResolvedTag>> {
        let url = format!("{}/repos/{slug}/git/ref/tags/{tag}", self.api_base);
        let Some(reference) = self.get_json_optional::<GitReference>(&url).await? else {
            return Ok(None);
        };
        let tag_object_sha = reference.object.sha.clone();
        let mut object = reference.object;
        let mut tag_verification = None;
        for _ in 0..5 {
            match object.kind.as_str() {
                "commit" => {
                    let commit: GitHubCommit = self
                        .get_json(&format!(
                            "{}/repos/{slug}/commits/{}",
                            self.api_base, object.sha
                        ))
                        .await?;
                    if commit.sha != object.sha {
                        return Err(PopError::ImmutableConflict(format!(
                            "GitHub returned mismatched commit identity for {slug}@{tag}"
                        )));
                    }
                    return Ok(Some(ResolvedTag {
                        tag: tag.to_string(),
                        tag_object_sha,
                        commit,
                        tag_verification,
                    }));
                }
                "tag" => {
                    let annotated: GitTag = self
                        .get_json(&format!(
                            "{}/repos/{slug}/git/tags/{}",
                            self.api_base, object.sha
                        ))
                        .await?;
                    if tag_verification.is_none() {
                        tag_verification = Some(annotated.verification);
                    }
                    object = annotated.object;
                }
                kind => {
                    return Err(PopError::Invalid(format!(
                        "tag {slug}@{tag} points to unsupported Git object `{kind}`"
                    )));
                }
            }
        }
        Err(PopError::Invalid(format!(
            "tag {slug}@{tag} has too many indirections"
        )))
    }

    async fn get_json<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T> {
        self.client
            .get(url)
            .send()
            .await
            .map_err(upstream_error)?
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map_err(upstream_error)
    }

    async fn get_json_optional<T: for<'de> Deserialize<'de>>(
        &self,
        url: &str,
    ) -> Result<Option<T>> {
        let response = self.client.get(url).send().await.map_err(upstream_error)?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map(Some)
            .map_err(upstream_error)
    }
}

#[derive(Clone)]
struct GitLabClient {
    client: Client,
    token: Option<String>,
    require_signature: bool,
}

impl GitLabClient {
    fn new(token: Option<&str>, require_signature: bool) -> Result<Self> {
        Ok(Self {
            client: forge_http_client()?,
            token: token.map(str::to_owned),
            require_signature,
        })
    }

    async fn audit_upstreams(&self, storage: &Storage, batch_size: u32) -> Result<()> {
        for package in storage.package_audit_refs(batch_size).await? {
            if package.provider != SourceProvider::GitLab {
                continue;
            }
            let url = format!(
                "https://gitlab.com/api/v4/projects/{}",
                package.repository_id
            );
            match self.get_optional::<GitLabProject>(&url).await {
                Ok(Some(repository)) => {
                    let expected = package
                        .module
                        .strip_prefix("gitlab.com/")
                        .unwrap_or(&package.module);
                    let status = if repository
                        .path_with_namespace
                        .eq_ignore_ascii_case(expected)
                        && repository.namespace.id == package.owner_id
                    {
                        "available"
                    } else {
                        "identity_changed"
                    };
                    storage
                        .mark_package_upstream(&package.module, status)
                        .await?;
                }
                Ok(None) => {
                    storage
                        .mark_package_upstream(&package.module, "deleted")
                        .await?
                }
                Err(error) => {
                    warn!(module = package.module, %error, "could not audit GitLab package")
                }
            }
        }
        Ok(())
    }

    async fn catalog_candidate(
        &self,
        owner: &str,
        repository: &str,
        requested_version: &str,
        recovery_dir: &std::path::Path,
    ) -> Result<CatalogCandidate> {
        validate_component(owner)?;
        validate_component(repository)?;
        let version = canonical_version(requested_version)?;
        let slug = format!("{owner}/{repository}");
        let encoded_project = encode_segment(&slug);
        let project: GitLabProject = self
            .get(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_project}"
            ))
            .await?;
        let mut resolved = None;
        for tag in candidate_tags(requested_version, &version) {
            let url = format!(
                "https://gitlab.com/api/v4/projects/{encoded_project}/repository/tags/{}",
                encode_segment(&tag)
            );
            if let Some(value) = self.get_optional::<GitLabTag>(&url).await? {
                resolved = Some(value);
                break;
            }
        }
        let tag = resolved
            .ok_or_else(|| PopError::NotFound(format!("no tag for gitlab.com/{slug}@{version}")))?;
        let signature = self
            .get_optional::<serde_json::Value>(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_project}/repository/commits/{}/signature",
                tag.commit.id
            ))
            .await?;
        if self.require_signature && signature.is_none() {
            return Err(PopError::Invalid(format!(
                "gitlab.com/{slug}@{} has no verified commit signature",
                tag.name
            )));
        }
        let bytes = self
            .get_bytes(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_project}/repository/archive.tar.gz?sha={}",
                tag.commit.id
            ))
            .await?;
        let archive_sha256 = hex::encode(Sha256::digest(&bytes));
        let (snapshot, bytes) = inspect_archive_async(bytes).await?;
        let rechecked: GitLabTag = self
            .get(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_project}/repository/tags/{}",
                encode_segment(&tag.name)
            ))
            .await?;
        let rechecked_project: GitLabProject = self
            .get(&format!(
                "https://gitlab.com/api/v4/projects/{encoded_project}"
            ))
            .await?;
        if rechecked.commit.id != tag.commit.id
            || rechecked.target != tag.target
            || rechecked_project.id != project.id
            || rechecked_project.namespace.id != project.namespace.id
        {
            return Err(PopError::ImmutableConflict(format!(
                "GitLab source identity changed while {slug}@{version} was indexed"
            )));
        }
        let recovery_path = persist_recovery_archive(
            recovery_dir,
            SourceProvider::GitLab,
            owner,
            repository,
            &version,
            &archive_sha256,
            &bytes,
        )
        .await?;
        Ok(CatalogCandidate {
            module: format!("gitlab.com/{slug}"),
            version,
            repository_url: project.web_url,
            tag: tag.name,
            commit_sha: tag.commit.id.clone(),
            checksum: snapshot.checksum,
            description: project.description,
            bubble_toml: snapshot.bubble_toml,
            pop_files: snapshot.pop_files,
            provenance: CatalogProvenance {
                provider: SourceProvider::GitLab,
                repository_id: project.id,
                owner_id: project.namespace.id,
                owner_login: project.namespace.full_path,
                tag_id: tag.target.unwrap_or_else(|| tag.commit.id.clone()),
                tree_id: snapshot.tree_sha,
                archive_sha256,
                tag_signature: None,
                commit_signature: CommitSignature {
                    verified: signature.is_some(),
                    reason: if signature.is_some() {
                        "signature returned by GitLab".into()
                    } else {
                        "unsigned".into()
                    },
                    verified_at: None,
                },
                commit_author: None,
                commit_committer: None,
                files: snapshot.files,
            },
            attestation: None,
            recovery_path: recovery_path.to_string_lossy().into_owned(),
            recovery_size: bytes.len() as u64,
        })
    }

    fn request(&self, url: &str) -> reqwest::RequestBuilder {
        let request = self.client.get(url);
        match &self.token {
            Some(token) => request.header("PRIVATE-TOKEN", sensitive_header(token)),
            None => request,
        }
    }

    async fn get<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T> {
        self.request(url)
            .send()
            .await
            .map_err(upstream_error)?
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map_err(upstream_error)
    }

    async fn get_optional<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<Option<T>> {
        let response = self.request(url).send().await.map_err(upstream_error)?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map(Some)
            .map_err(upstream_error)
    }

    async fn get_bytes(&self, url: &str) -> Result<bytes::Bytes> {
        checked_archive_response(self.request(url).send().await.map_err(upstream_error)?).await
    }
}

#[derive(Clone)]
struct CodebergClient {
    client: Client,
    token: Option<String>,
    require_signature: bool,
}

impl CodebergClient {
    fn new(token: Option<&str>, require_signature: bool) -> Result<Self> {
        Ok(Self {
            client: forge_http_client()?,
            token: token.map(str::to_owned),
            require_signature,
        })
    }

    async fn audit_upstreams(&self, storage: &Storage, batch_size: u32) -> Result<()> {
        for package in storage.package_audit_refs(batch_size).await? {
            if package.provider != SourceProvider::Codeberg {
                continue;
            }
            let url = format!(
                "https://codeberg.org/api/v1/repositories/{}",
                package.repository_id
            );
            match self.get_optional::<CodebergRepository>(&url).await {
                Ok(Some(repository)) => {
                    let expected = package
                        .module
                        .strip_prefix("codeberg.org/")
                        .unwrap_or(&package.module);
                    let status = if repository.full_name.eq_ignore_ascii_case(expected)
                        && repository.owner.id == package.owner_id
                    {
                        "available"
                    } else {
                        "identity_changed"
                    };
                    storage
                        .mark_package_upstream(&package.module, status)
                        .await?;
                }
                Ok(None) => {
                    storage
                        .mark_package_upstream(&package.module, "deleted")
                        .await?
                }
                Err(error) => {
                    warn!(module = package.module, %error, "could not audit Codeberg package")
                }
            }
        }
        Ok(())
    }

    async fn catalog_candidate(
        &self,
        owner: &str,
        repository: &str,
        requested_version: &str,
        recovery_dir: &std::path::Path,
    ) -> Result<CatalogCandidate> {
        validate_component(owner)?;
        validate_component(repository)?;
        let version = canonical_version(requested_version)?;
        let slug = format!("{owner}/{repository}");
        let repository_data: CodebergRepository = self
            .get(&format!("https://codeberg.org/api/v1/repos/{slug}"))
            .await?;
        let mut resolved = None;
        for tag in candidate_tags(requested_version, &version) {
            if let Some(value) = self.resolve_exact_tag(&slug, &tag).await? {
                resolved = Some(value);
                break;
            }
        }
        let resolved = resolved.ok_or_else(|| {
            PopError::NotFound(format!("no tag for codeberg.org/{slug}@{version}"))
        })?;
        if self.require_signature
            && !resolved
                .commit
                .commit
                .verification
                .as_ref()
                .is_some_and(|signature| signature.verified)
            && !resolved
                .tag_verification
                .as_ref()
                .is_some_and(|signature| signature.verified)
        {
            return Err(PopError::Invalid(format!(
                "codeberg.org/{slug}@{} has neither a verified tag nor commit signature",
                resolved.tag
            )));
        }
        let bytes = self
            .get_bytes(&format!(
                "https://codeberg.org/api/v1/repos/{slug}/archive/{}.tar.gz",
                resolved.commit.sha
            ))
            .await?;
        let archive_sha256 = hex::encode(Sha256::digest(&bytes));
        let (snapshot, bytes) = inspect_archive_async(bytes).await?;
        let rechecked = self
            .resolve_exact_tag(&slug, &resolved.tag)
            .await?
            .ok_or_else(|| {
                PopError::ImmutableConflict(format!("tag {} disappeared", resolved.tag))
            })?;
        let rechecked_repository: CodebergRepository = self
            .get(&format!("https://codeberg.org/api/v1/repos/{slug}"))
            .await?;
        if rechecked.tag_object_sha != resolved.tag_object_sha
            || rechecked.commit.sha != resolved.commit.sha
            || rechecked_repository.id != repository_data.id
            || rechecked_repository.owner.id != repository_data.owner.id
        {
            return Err(PopError::ImmutableConflict(format!(
                "Codeberg source identity changed while {slug}@{version} was indexed"
            )));
        }
        let recovery_path = persist_recovery_archive(
            recovery_dir,
            SourceProvider::Codeberg,
            owner,
            repository,
            &version,
            &archive_sha256,
            &bytes,
        )
        .await?;
        Ok(CatalogCandidate {
            module: format!("codeberg.org/{slug}"),
            version,
            repository_url: repository_data.html_url,
            tag: resolved.tag,
            commit_sha: resolved.commit.sha,
            checksum: snapshot.checksum,
            description: repository_data.description,
            bubble_toml: snapshot.bubble_toml,
            pop_files: snapshot.pop_files,
            provenance: CatalogProvenance {
                provider: SourceProvider::Codeberg,
                repository_id: repository_data.id,
                owner_id: repository_data.owner.id,
                owner_login: repository_data.owner.login,
                tag_id: resolved.tag_object_sha,
                tree_id: resolved.commit.commit.tree.sha,
                archive_sha256,
                tag_signature: resolved.tag_verification.map(codeberg_signature),
                commit_signature: codeberg_signature(
                    resolved.commit.commit.verification.unwrap_or_default(),
                ),
                commit_author: resolved.commit.author.map(codeberg_identity),
                commit_committer: resolved.commit.committer.map(codeberg_identity),
                files: snapshot.files,
            },
            attestation: None,
            recovery_path: recovery_path.to_string_lossy().into_owned(),
            recovery_size: bytes.len() as u64,
        })
    }

    async fn resolve_exact_tag(
        &self,
        slug: &str,
        tag: &str,
    ) -> Result<Option<CodebergResolvedTag>> {
        let url = format!(
            "https://codeberg.org/api/v1/repos/{slug}/git/refs/tags/{}",
            encode_segment(tag)
        );
        let Some(references) = self.get_optional::<Vec<CodebergReference>>(&url).await? else {
            return Ok(None);
        };
        let Some(reference) = references
            .into_iter()
            .find(|reference| reference.reference == format!("refs/tags/{tag}"))
        else {
            return Ok(None);
        };
        let tag_object_sha = reference.object.sha.clone();
        let mut object = reference.object;
        let mut tag_verification = None;
        for _ in 0..5 {
            match object.kind.as_str() {
                "commit" => {
                    let commit: CodebergCommit = self
                        .get(&format!(
                            "https://codeberg.org/api/v1/repos/{slug}/git/commits/{}",
                            object.sha
                        ))
                        .await?;
                    return Ok(Some(CodebergResolvedTag {
                        tag: tag.into(),
                        tag_object_sha,
                        commit,
                        tag_verification,
                    }));
                }
                "tag" => {
                    let annotated: CodebergTag = self
                        .get(&format!(
                            "https://codeberg.org/api/v1/repos/{slug}/git/tags/{}",
                            object.sha
                        ))
                        .await?;
                    tag_verification = annotated.verification;
                    object = annotated.object;
                }
                kind => {
                    return Err(PopError::Invalid(format!(
                        "Codeberg tag {slug}@{tag} points to unsupported object `{kind}`"
                    )));
                }
            }
        }
        Err(PopError::Invalid(format!(
            "Codeberg tag {slug}@{tag} has too many indirections"
        )))
    }

    fn request(&self, url: &str) -> reqwest::RequestBuilder {
        let request = self.client.get(url);
        match &self.token {
            Some(token) => request.header(header::AUTHORIZATION, format!("token {token}")),
            None => request,
        }
    }

    async fn get<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<T> {
        self.request(url)
            .send()
            .await
            .map_err(upstream_error)?
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map_err(upstream_error)
    }

    async fn get_optional<T: for<'de> Deserialize<'de>>(&self, url: &str) -> Result<Option<T>> {
        let response = self.request(url).send().await.map_err(upstream_error)?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        response
            .error_for_status()
            .map_err(upstream_error)?
            .json()
            .await
            .map(Some)
            .map_err(upstream_error)
    }

    async fn get_bytes(&self, url: &str) -> Result<bytes::Bytes> {
        checked_archive_response(self.request(url).send().await.map_err(upstream_error)?).await
    }
}

async fn persist_recovery_archive(
    root: &std::path::Path,
    provider: SourceProvider,
    owner: &str,
    repository: &str,
    version: &str,
    sha256: &str,
    bytes: &[u8],
) -> Result<PathBuf> {
    let directory = root
        .join(provider.as_str())
        .join(sanitize_filename(owner))
        .join(sanitize_filename(repository))
        .join(sanitize_filename(version));
    fs::create_dir_all(&directory)
        .await
        .map_err(|error| PopError::Io(error.to_string()))?;
    let destination = directory.join(format!("{sha256}.tar.gz"));
    if fs::metadata(&destination)
        .await
        .is_ok_and(|metadata| metadata.len() == bytes.len() as u64)
    {
        return Ok(destination);
    }
    let temporary = directory.join(format!(".{sha256}.{}.part", uuid::Uuid::new_v4()));
    fs::write(&temporary, bytes)
        .await
        .map_err(|error| PopError::Io(error.to_string()))?;
    match fs::rename(&temporary, &destination).await {
        Ok(()) => Ok(destination),
        Err(_)
            if fs::metadata(&destination)
                .await
                .is_ok_and(|metadata| metadata.len() == bytes.len() as u64) =>
        {
            let _ = fs::remove_file(&temporary).await;
            Ok(destination)
        }
        Err(error) => {
            let _ = fs::remove_file(&temporary).await;
            Err(PopError::Io(error.to_string()))
        }
    }
}

#[derive(Deserialize)]
struct GitHubRepository {
    id: i64,
    full_name: String,
    description: Option<String>,
    html_url: String,
    owner: GitHubOwner,
}

#[derive(Deserialize)]
struct GitLabProject {
    id: i64,
    path_with_namespace: String,
    description: Option<String>,
    web_url: String,
    namespace: GitLabNamespace,
}

#[derive(Deserialize)]
struct GitLabNamespace {
    id: i64,
    full_path: String,
}

#[derive(Deserialize)]
struct GitLabTag {
    name: String,
    target: Option<String>,
    commit: GitLabCommit,
}

#[derive(Deserialize)]
struct GitLabCommit {
    id: String,
}

#[derive(Deserialize)]
struct CodebergRepository {
    id: i64,
    full_name: String,
    description: Option<String>,
    html_url: String,
    owner: CodebergUser,
}

#[derive(Deserialize)]
struct CodebergUser {
    id: i64,
    login: String,
}

#[derive(Deserialize)]
struct CodebergReference {
    #[serde(rename = "ref")]
    reference: String,
    object: GitObject,
}

#[derive(Deserialize)]
struct CodebergTag {
    object: GitObject,
    #[serde(default)]
    verification: Option<CodebergVerification>,
}

#[derive(Deserialize)]
struct CodebergCommit {
    sha: String,
    commit: CodebergCommitData,
    author: Option<CodebergUser>,
    committer: Option<CodebergUser>,
}

#[derive(Deserialize)]
struct CodebergCommitData {
    tree: GitTree,
    #[serde(default)]
    verification: Option<CodebergVerification>,
}

#[derive(Default, Deserialize)]
struct CodebergVerification {
    #[serde(default)]
    verified: bool,
    #[serde(default = "unsigned_reason")]
    reason: String,
}

struct CodebergResolvedTag {
    tag: String,
    tag_object_sha: String,
    commit: CodebergCommit,
    tag_verification: Option<CodebergVerification>,
}

fn codeberg_identity(user: CodebergUser) -> SourceIdentity {
    SourceIdentity {
        id: user.id,
        login: user.login,
    }
}

fn codeberg_signature(verification: CodebergVerification) -> CommitSignature {
    CommitSignature {
        verified: verification.verified,
        reason: verification.reason,
        verified_at: None,
    }
}

fn unsigned_reason() -> String {
    "unsigned".into()
}

#[derive(Deserialize)]
struct GitHubCommit {
    sha: String,
    commit: GitCommitData,
    author: Option<GitHubOwner>,
    committer: Option<GitHubOwner>,
}

#[derive(Deserialize)]
struct GitHubOwner {
    id: i64,
    login: String,
}

#[derive(Deserialize)]
struct GitCommitData {
    tree: GitTree,
    verification: GitVerification,
}

#[derive(Deserialize)]
struct GitTree {
    sha: String,
}

#[derive(Clone, Deserialize)]
struct GitVerification {
    verified: bool,
    reason: String,
    verified_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Deserialize)]
struct GitReference {
    object: GitObject,
}

#[derive(Deserialize)]
struct GitTag {
    object: GitObject,
    verification: GitVerification,
}

#[derive(Deserialize)]
struct GitObject {
    sha: String,
    #[serde(rename = "type")]
    kind: String,
}

struct ResolvedTag {
    tag: String,
    tag_object_sha: String,
    commit: GitHubCommit,
    tag_verification: Option<GitVerification>,
}

fn github_identity(owner: GitHubOwner) -> SourceIdentity {
    SourceIdentity {
        id: owner.id,
        login: owner.login,
    }
}

#[derive(Deserialize)]
struct GitHubRelease {
    id: i64,
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    draft: bool,
    prerelease: bool,
    published_at: Option<chrono::DateTime<chrono::Utc>>,
    assets: Vec<GitHubAsset>,
}

#[derive(Deserialize)]
struct GitHubAsset {
    id: i64,
    name: String,
    content_type: String,
    size: u64,
    browser_download_url: String,
}

fn convert_release(repository: &str, release: GitHubRelease) -> Release {
    let markdown = release.body.unwrap_or_default();
    let mut rendered = String::new();
    html::push_html(&mut rendered, Parser::new_ext(&markdown, Options::all()));
    let rendered = ammonia::clean(&rendered);
    Release {
        repository: repository.into(),
        github_id: release.id,
        version: canonical_version(&release.tag_name).ok(),
        name: release.name.unwrap_or_else(|| release.tag_name.clone()),
        tag: release.tag_name,
        description_markdown: markdown,
        description_html: rendered,
        prerelease: release.prerelease,
        published_at: release.published_at,
        upstream: pop_domain::UpstreamStatus::available_now(),
        assets: release
            .assets
            .into_iter()
            .map(|asset| ReleaseAsset {
                id: asset.id,
                name: asset.name,
                content_type: asset.content_type,
                size: asset.size,
                download_url: asset.browser_download_url,
                source_url: None,
                sha256: None,
                mirrored: false,
                upstream_available: true,
            })
            .collect(),
    }
}

struct CatalogSnapshot {
    checksum: String,
    tree_sha: String,
    bubble_toml: String,
    pop_files: Vec<String>,
    files: Vec<CatalogFile>,
}

fn inspect_archive(bytes: &[u8]) -> Result<CatalogSnapshot> {
    let decoder = GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(decoder);
    let mut relevant = BTreeMap::<String, Vec<u8>>::new();
    let mut uncompressed_size = 0_u64;
    let entries = archive
        .entries()
        .map_err(|error| PopError::Invalid(format!("invalid repository archive: {error}")))?;
    for (index, entry) in entries.enumerate() {
        if index >= MAX_CATALOG_FILES {
            return Err(PopError::Invalid(
                "repository contains too many files".into(),
            ));
        }
        let mut entry =
            entry.map_err(|error| PopError::Invalid(format!("invalid archive entry: {error}")))?;
        uncompressed_size = uncompressed_size
            .checked_add(entry.size())
            .ok_or_else(|| PopError::Invalid("repository archive size overflow".into()))?;
        if uncompressed_size > MAX_CATALOG_UNCOMPRESSED_BYTES {
            return Err(PopError::Invalid(
                "repository expands beyond the catalog size limit".into(),
            ));
        }
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry
            .path()
            .map_err(|error| PopError::Invalid(format!("invalid archive path: {error}")))?;
        if path.components().any(|component| {
            matches!(
                component,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        }) {
            return Err(PopError::Invalid(
                "repository contains an unsafe path".into(),
            ));
        }
        let relative: PathBuf = path.components().skip(1).collect();
        let relative = relative
            .to_str()
            .ok_or_else(|| PopError::Invalid("repository contains a non-UTF-8 path".into()))?
            .replace('\\', "/");
        if relative != "bubble.toml" && !relative.ends_with(".pop") {
            continue;
        }
        if entry.size() as usize > MAX_CATALOG_FILE_BYTES {
            return Err(PopError::Invalid(format!(
                "catalog file `{relative}` is too large"
            )));
        }
        let mut content = Vec::with_capacity(entry.size() as usize);
        entry
            .read_to_end(&mut content)
            .map_err(|error| PopError::Invalid(format!("cannot read `{relative}`: {error}")))?;
        if relative != "bubble.toml" && relative != "Packagefile" && !relative.ends_with(".pop") && !relative.ends_with(".luau") {
            continue;
        }
        if relevant.insert(relative.to_string(), content.to_vec()).is_some() {
            return Err(PopError::Invalid(format!(
                "repository contains duplicate path `{relative}`"
            )));
        }
    }
    let is_pop = relevant.contains_key("bubble.toml");
    let is_klur = relevant.contains_key("Packagefile");
    let (manifest_file, source_ext) = if is_pop {
        ("bubble.toml", ".pop")
    } else if is_klur {
        ("Packagefile", ".luau")
    } else {
        return Err(PopError::Invalid("repository root has no bubble.toml or Packagefile".into()));
    };

    let manifest_bytes = relevant.get(manifest_file).unwrap();
    let bubble_toml = String::from_utf8(manifest_bytes.clone())
        .map_err(|_| PopError::Invalid(format!("{manifest_file} is not UTF-8")))?;
    
    if is_pop {
        toml::from_str::<toml::Value>(&bubble_toml)
            .map_err(|error| PopError::Invalid(format!("invalid bubble.toml: {error}")))?;
    }

    let pop_files: Vec<String> = relevant
        .keys()
        .filter(|path| path.ends_with(source_ext))
        .cloned()
        .collect();
    if pop_files.is_empty() {
        return Err(PopError::Invalid(format!("repository has no {source_ext} files")));
    }
    let mut manifest = Vec::new();
    let mut files = Vec::with_capacity(relevant.len());
    for (path, content) in relevant {
        let file_hash = hex::encode(Sha256::digest(&content));
        manifest.extend_from_slice(format!("{file_hash}  {path}\n").as_bytes());
        files.push(CatalogFile {
            path,
            size: content.len() as u64,
            sha256: file_hash,
        });
    }
    Ok(CatalogSnapshot {
        checksum: format!("h1:{}", STANDARD.encode(Sha256::digest(&manifest))),
        tree_sha: hex::encode(Sha256::digest(&manifest)),
        bubble_toml,
        pop_files,
        files,
    })
}

fn forge_http_client() -> Result<Client> {
    Client::builder()
        .user_agent("popserver/0.1")
        .redirect(reqwest::redirect::Policy::limited(10))
        .build()
        .map_err(upstream_error)
}

fn sensitive_header(value: &str) -> header::HeaderValue {
    let mut value = header::HeaderValue::from_str(value)
        .expect("tokens accepted by configuration must be valid HTTP header values");
    value.set_sensitive(true);
    value
}

fn encode_segment(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

async fn checked_archive_response(response: reqwest::Response) -> Result<bytes::Bytes> {
    let response = response.error_for_status().map_err(upstream_error)?;
    if response
        .content_length()
        .is_some_and(|length| length as usize > MAX_CATALOG_ARCHIVE_BYTES)
    {
        return Err(PopError::Invalid("repository archive is too large".into()));
    }
    let bytes = response.bytes().await.map_err(upstream_error)?;
    if bytes.len() > MAX_CATALOG_ARCHIVE_BYTES {
        return Err(PopError::Invalid("repository archive is too large".into()));
    }
    Ok(bytes)
}

async fn inspect_archive_async(bytes: bytes::Bytes) -> Result<(CatalogSnapshot, bytes::Bytes)> {
    tokio::task::spawn_blocking(move || {
        let snapshot = inspect_archive(&bytes)?;
        Ok::<_, PopError>((snapshot, bytes))
    })
    .await
    .map_err(|error| PopError::Io(error.to_string()))?
}

fn candidate_tags(requested: &str, canonical: &str) -> Vec<String> {
    let mut tags = Vec::new();
    for tag in [
        requested.to_string(),
        format!("v{canonical}"),
        canonical.to_string(),
    ] {
        if !tags.contains(&tag) {
            tags.push(tag);
        }
    }
    tags
}

fn validate_slug(slug: &str) -> Result<()> {
    let (owner, repository) = slug
        .split_once('/')
        .ok_or_else(|| PopError::Invalid("repository must be owner/name".into()))?;
    validate_component(owner)?;
    validate_component(repository)
}

fn validate_component(component: &str) -> Result<()> {
    if component.is_empty()
        || !component
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
    {
        return Err(PopError::Invalid(format!(
            "invalid GitHub component `{component}`"
        )));
    }
    Ok(())
}

fn sanitize_filename(name: &str) -> String {
    let value: String = name
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '-' | '_') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if value.is_empty() {
        "asset".into()
    } else {
        value
    }
}

fn release_blob_directory(
    blob_dir: &std::path::Path,
    repository: &str,
    release: &Release,
) -> PathBuf {
    let product = repository.rsplit('/').next().unwrap_or(repository);
    let version = release.version.as_deref().unwrap_or(&release.tag);
    blob_dir
        .join(sanitize_filename(product))
        .join(sanitize_filename(version))
}

fn upstream_error(error: reqwest::Error) -> PopError {
    PopError::Upstream(error.to_string())
}

#[cfg(test)]
mod tests {
    use flate2::{Compression, write::GzEncoder};
    use pop_domain::SourceProvider;
    use sha2::Digest;

    use super::{candidate_tags, inspect_archive, persist_recovery_archive, sanitize_filename};

    fn archive(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let encoder = GzEncoder::new(Vec::new(), Compression::default());
        let mut archive = tar::Builder::new(encoder);
        for (path, content) in entries {
            let mut header = tar::Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            archive.append_data(&mut header, path, *content).unwrap();
        }
        archive.into_inner().unwrap().finish().unwrap()
    }

    #[test]
    fn version_tags_are_unique_and_prefer_input() {
        assert_eq!(candidate_tags("1.2.3", "1.2.3"), ["1.2.3", "v1.2.3"]);
        assert_eq!(candidate_tags("v1.2.3", "1.2.3"), ["v1.2.3", "1.2.3"]);
    }

    #[test]
    fn asset_names_cannot_escape_blob_directory() {
        assert_eq!(
            sanitize_filename("../../pop linux.tgz"),
            ".._.._pop_linux.tgz"
        );
    }

    #[test]
    fn catalog_snapshot_returns_deterministic_file_provenance() {
        let bytes = archive(&[
            ("root/bubble.toml", b"name = \"hello\""),
            ("root/src/main.pop", b"print(\"hello\")"),
        ]);
        let snapshot = inspect_archive(&bytes).unwrap();
        assert!(snapshot.checksum.starts_with("h1:"));
        assert_eq!(snapshot.files.len(), 2);
        assert_eq!(snapshot.files[1].path, "src/main.pop");
        assert_eq!(snapshot.files[1].sha256.len(), 64);
    }

    #[test]
    fn catalog_rejects_ambiguous_or_invalid_manifests() {
        let duplicate = archive(&[
            ("root/bubble.toml", b"name = \"hello\""),
            ("root/main.pop", b"one"),
            ("root/main.pop", b"two"),
        ]);
        assert!(inspect_archive(&duplicate).is_err());

        let invalid = archive(&[
            ("root/bubble.toml", b"not valid = ["),
            ("root/main.pop", b"one"),
        ]);
        assert!(inspect_archive(&invalid).is_err());
    }

    #[tokio::test]
    async fn recovery_archives_are_content_addressed_and_reusable() {
        let directory = tempfile::tempdir().unwrap();
        let bytes = b"immutable archive";
        let checksum = hex::encode(sha2::Sha256::digest(bytes));
        let first = persist_recovery_archive(
            directory.path(),
            SourceProvider::GitHub,
            "owner",
            "repository",
            "1.2.3",
            &checksum,
            bytes,
        )
        .await
        .unwrap();
        let second = persist_recovery_archive(
            directory.path(),
            SourceProvider::GitHub,
            "owner",
            "repository",
            "1.2.3",
            &checksum,
            bytes,
        )
        .await
        .unwrap();
        assert_eq!(first, second);
        assert_eq!(tokio::fs::read(first).await.unwrap(), bytes);
    }
}
