use pop_domain::{
    AdminAuditEvent, AdminPolicy, AssetBlob, CatalogAttestation, CatalogCandidate, CatalogFile,
    CatalogLogEntry, CatalogModule, CatalogProvenance, CatalogRecovery, CommitSignature, Page,
    PopError, Release, ReleaseAsset, Repository, Result, SourceProvider, UpstreamStatus,
};
use sha2::{Digest, Sha256};
use sqlx::{Row, SqlitePool, sqlite::SqlitePoolOptions};

async fn open_pool(database_url: &str) -> Result<SqlitePool> {
    let pool = SqlitePoolOptions::new()
        .max_connections(16)
        .connect(database_url)
        .await
        .map_err(storage_error)?;
    sqlx::query("PRAGMA journal_mode = WAL")
        .execute(&pool)
        .await
        .map_err(storage_error)?;
    sqlx::query("PRAGMA foreign_keys = ON")
        .execute(&pool)
        .await
        .map_err(storage_error)?;
    Ok(pool)
}

#[derive(Clone)]
pub struct Storage {
    release_pool: SqlitePool,
    catalog_pool: SqlitePool,
}

#[derive(Debug, Clone)]
pub struct ReleaseUpstreamRef {
    pub repository: String,
    pub github_id: i64,
}

#[derive(Debug, Clone)]
pub struct PackageUpstreamRef {
    pub module: String,
    pub provider: SourceProvider,
    pub repository_id: i64,
    pub owner_id: i64,
}

impl Storage {
    pub async fn connect(release_database_url: &str, catalog_database_url: &str) -> Result<Self> {
        let release_pool = open_pool(release_database_url).await?;
        let catalog_pool = open_pool(catalog_database_url).await?;
        let storage = Self {
            release_pool,
            catalog_pool,
        };
        storage.migrate().await?;
        Ok(storage)
    }

    async fn migrate(&self) -> Result<()> {
        for statement in RELEASE_MIGRATIONS {
            sqlx::query(statement)
                .execute(&self.release_pool)
                .await
                .map_err(storage_error)?;
        }
        for statement in CATALOG_MIGRATIONS {
            sqlx::query(statement)
                .execute(&self.catalog_pool)
                .await
                .map_err(storage_error)?;
        }
        ensure_column(
            &self.release_pool,
            "releases",
            "upstream_status",
            "TEXT NOT NULL DEFAULT 'available'",
        )
        .await?;
        ensure_column(&self.release_pool, "releases", "last_checked_at", "TEXT").await?;
        ensure_column(&self.release_pool, "releases", "unavailable_since", "TEXT").await?;
        ensure_column(
            &self.release_pool,
            "assets",
            "upstream_available",
            "INTEGER NOT NULL DEFAULT 1",
        )
        .await?;
        ensure_column(
            &self.release_pool,
            "releases",
            "admin_removed",
            "INTEGER NOT NULL DEFAULT 0",
        )
        .await?;
        ensure_column(&self.release_pool, "releases", "admin_reason", "TEXT").await?;
        ensure_column(&self.release_pool, "releases", "admin_removed_at", "TEXT").await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_repositories",
            "provider",
            "TEXT NOT NULL DEFAULT 'github'",
        )
        .await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_repositories",
            "upstream_status",
            "TEXT NOT NULL DEFAULT 'available'",
        )
        .await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_repositories",
            "last_checked_at",
            "TEXT",
        )
        .await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_repositories",
            "unavailable_since",
            "TEXT",
        )
        .await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_repositories",
            "github_owner_login",
            "TEXT NOT NULL DEFAULT ''",
        )
        .await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_modules",
            "recovery_path",
            "TEXT NOT NULL DEFAULT ''",
        )
        .await?;
        ensure_column(
            &self.catalog_pool,
            "catalog_modules",
            "recovery_size",
            "INTEGER NOT NULL DEFAULT 0",
        )
        .await?;
        for (column, definition) in [
            ("provider", "TEXT NOT NULL DEFAULT 'github'"),
            ("github_owner_login", "TEXT NOT NULL DEFAULT ''"),
            ("commit_author_id", "INTEGER"),
            ("commit_author_login", "TEXT"),
            ("commit_committer_id", "INTEGER"),
            ("commit_committer_login", "TEXT"),
        ] {
            ensure_column(&self.catalog_pool, "catalog_modules", column, definition).await?;
        }
        ensure_column(
            &self.catalog_pool,
            "catalog_log",
            "provider",
            "TEXT NOT NULL DEFAULT 'github'",
        )
        .await?;
        migrate_catalog_repository_provider_key(&self.catalog_pool).await?;
        sqlx::query(
            "UPDATE releases SET last_checked_at = COALESCE(last_checked_at, CURRENT_TIMESTAMP)",
        )
        .execute(&self.release_pool)
        .await
        .map_err(storage_error)?;
        sqlx::query(
            "UPDATE catalog_repositories SET last_checked_at = COALESCE(last_checked_at, CURRENT_TIMESTAMP)",
        )
        .execute(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub async fn upsert_repository(&self, repository: &Repository) -> Result<()> {
        sqlx::query(
            "INSERT INTO repositories (slug, description, html_url) VALUES (?, ?, ?) \
             ON CONFLICT(slug) DO UPDATE SET description=excluded.description, html_url=excluded.html_url",
        )
        .bind(&repository.slug)
        .bind(&repository.description)
        .bind(&repository.html_url)
        .execute(&self.release_pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub async fn upsert_release(&self, release: &Release) -> Result<()> {
        let mut transaction = self.release_pool.begin().await.map_err(storage_error)?;
        let repository_id: i64 = sqlx::query_scalar("SELECT id FROM repositories WHERE slug = ?")
            .bind(&release.repository)
            .fetch_one(&mut *transaction)
            .await
            .map_err(storage_error)?;
        sqlx::query(
            "INSERT INTO releases \
             (repository_id, github_id, tag, version, name, body_markdown, body_html, prerelease, published_at) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) \
             ON CONFLICT(github_id) DO UPDATE SET tag=excluded.tag, version=excluded.version, \
             name=excluded.name, body_markdown=excluded.body_markdown, body_html=excluded.body_html, \
             prerelease=excluded.prerelease, published_at=excluded.published_at, \
             upstream_status='available', last_checked_at=CURRENT_TIMESTAMP, unavailable_since=NULL",
        )
        .bind(repository_id)
        .bind(release.github_id)
        .bind(&release.tag)
        .bind(&release.version)
        .bind(&release.name)
        .bind(&release.description_markdown)
        .bind(&release.description_html)
        .bind(release.prerelease)
        .bind(release.published_at)
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
        let release_id: i64 = sqlx::query_scalar("SELECT id FROM releases WHERE github_id = ?")
            .bind(release.github_id)
            .fetch_one(&mut *transaction)
            .await
            .map_err(storage_error)?;
        sqlx::query("UPDATE assets SET upstream_available = 0 WHERE release_id = ?")
            .bind(release_id)
            .execute(&mut *transaction)
            .await
            .map_err(storage_error)?;
        for asset in &release.assets {
            sqlx::query(
                "INSERT INTO assets \
                 (release_id, github_id, name, content_type, size, download_url) VALUES (?, ?, ?, ?, ?, ?) \
                 ON CONFLICT(github_id) DO UPDATE SET name=excluded.name, content_type=excluded.content_type, \
                 size=excluded.size, download_url=excluded.download_url, upstream_available=1",
            )
            .bind(release_id)
            .bind(asset.id)
            .bind(&asset.name)
            .bind(&asset.content_type)
            .bind(asset.size as i64)
            .bind(asset.source_url.as_ref().unwrap_or(&asset.download_url))
            .execute(&mut *transaction)
            .await
            .map_err(storage_error)?;
        }
        transaction.commit().await.map_err(storage_error)?;
        Ok(())
    }

    pub async fn release_tag_github_id(&self, repository: &str, tag: &str) -> Result<Option<i64>> {
        sqlx::query_scalar(
            "SELECT r.github_id FROM releases r JOIN repositories p ON p.id = r.repository_id \
             WHERE p.slug = ? AND r.tag = ?",
        )
        .bind(repository)
        .bind(tag)
        .fetch_optional(&self.release_pool)
        .await
        .map_err(storage_error)
    }

    pub async fn release_is_fully_mirrored(
        &self,
        github_id: i64,
        expected_assets: &[(i64, u64)],
        expected_directory: &std::path::Path,
    ) -> Result<bool> {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM releases WHERE github_id = ?)")
                .bind(github_id)
                .fetch_one(&self.release_pool)
                .await
                .map_err(storage_error)?;
        if !exists {
            return Ok(false);
        }
        let rows = sqlx::query(
            "SELECT a.github_id, a.size, a.local_path, a.sha256 FROM assets a \
             JOIN releases r ON r.id = a.release_id \
             WHERE r.github_id = ? AND a.upstream_available = 1",
        )
        .bind(github_id)
        .fetch_all(&self.release_pool)
        .await
        .map_err(storage_error)?;
        if rows.len() != expected_assets.len() {
            return Ok(false);
        }
        for (asset_id, size) in expected_assets {
            let Some(row) = rows.iter().find(|row| {
                row.get::<i64, _>("github_id") == *asset_id
                    && row.get::<i64, _>("size") as u64 == *size
                    && row.get::<Option<String>, _>("local_path").is_some()
                    && row.get::<Option<String>, _>("sha256").is_some()
            }) else {
                return Ok(false);
            };
            let path: String = row.get("local_path");
            let path = std::path::Path::new(&path);
            if path.parent() != Some(expected_directory) {
                return Ok(false);
            }
            let metadata = match tokio::fs::metadata(path).await {
                Ok(metadata) => metadata,
                Err(_) => return Ok(false),
            };
            if metadata.len() != *size {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub async fn release_audit_refs(&self, limit: u32) -> Result<Vec<ReleaseUpstreamRef>> {
        let rows = sqlx::query(
            "SELECT p.slug, r.github_id FROM releases r \
             JOIN repositories p ON p.id = r.repository_id \
             ORDER BY COALESCE(r.last_checked_at, '') ASC LIMIT ?",
        )
        .bind(limit as i64)
        .fetch_all(&self.release_pool)
        .await
        .map_err(storage_error)?;
        Ok(rows
            .into_iter()
            .map(|row| ReleaseUpstreamRef {
                repository: row.get("slug"),
                github_id: row.get("github_id"),
            })
            .collect())
    }

    pub async fn mark_release_upstream(&self, github_id: i64, status: &str) -> Result<()> {
        sqlx::query(
            "UPDATE releases SET upstream_status = CASE \
             WHEN upstream_status = 'replaced' AND ? = 'deleted' THEN 'replaced' ELSE ? END, \
             last_checked_at = CURRENT_TIMESTAMP, unavailable_since = CASE WHEN ? = 'available' THEN NULL \
             ELSE COALESCE(unavailable_since, CURRENT_TIMESTAMP) END WHERE github_id = ?",
        )
        .bind(status)
        .bind(status)
        .bind(status)
        .bind(github_id)
        .execute(&self.release_pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub async fn mark_asset_mirrored(
        &self,
        github_id: i64,
        local_path: &str,
        sha256: &str,
        size: u64,
    ) -> Result<()> {
        sqlx::query("UPDATE assets SET local_path = ?, sha256 = ?, size = ? WHERE github_id = ?")
            .bind(local_path)
            .bind(sha256)
            .bind(size as i64)
            .bind(github_id)
            .execute(&self.release_pool)
            .await
            .map_err(storage_error)?;
        Ok(())
    }

    pub async fn asset_blob(&self, id: i64) -> Result<AssetBlob> {
        let row = sqlx::query(
            "SELECT a.github_id, a.name, a.content_type, a.size, a.sha256, a.local_path \
             FROM assets a JOIN releases r ON r.id = a.release_id \
             WHERE a.github_id = ? AND NOT r.admin_removed",
        )
        .bind(id)
        .fetch_optional(&self.release_pool)
        .await
        .map_err(storage_error)?
        .ok_or_else(|| PopError::NotFound(format!("asset {id}")))?;
        blob_from_row(row, id)
    }

    pub async fn release_asset_blob(
        &self,
        repository: &str,
        version_or_tag: &str,
        asset_id: i64,
    ) -> Result<AssetBlob> {
        let canonical = pop_domain::canonical_version(version_or_tag).ok();
        let row = sqlx::query(
            "SELECT a.github_id, a.name, a.content_type, a.size, a.sha256, a.local_path \
             FROM assets a JOIN releases r ON r.id = a.release_id \
             JOIN repositories p ON p.id = r.repository_id \
             WHERE p.slug = ? AND (r.tag = ? OR r.version = ?) AND a.github_id = ? \
             AND NOT r.admin_removed",
        )
        .bind(repository)
        .bind(version_or_tag)
        .bind(canonical)
        .bind(asset_id)
        .fetch_optional(&self.release_pool)
        .await
        .map_err(storage_error)?
        .ok_or_else(|| {
            PopError::NotFound(format!(
                "asset {asset_id} in release {repository}@{version_or_tag}"
            ))
        })?;
        blob_from_row(row, asset_id)
    }

    pub async fn releases(
        &self,
        repository: Option<&str>,
        search: Option<&str>,
        include_prerelease: bool,
        cursor: u64,
        limit: u32,
    ) -> Result<Page<Release>> {
        let pattern = format!("%{}%", search.unwrap_or_default());
        let rows = sqlx::query(
            "SELECT r.id, p.slug, r.github_id, r.tag, r.version, r.name, r.body_markdown, r.body_html, \
             r.prerelease, r.published_at, r.upstream_status, r.last_checked_at, r.unavailable_since \
             FROM releases r JOIN repositories p ON p.id = r.repository_id \
             WHERE (? IS NULL OR p.slug = ?) AND (? = '' OR r.name LIKE ? OR r.tag LIKE ? OR r.body_markdown LIKE ?) \
             AND (? OR NOT r.prerelease) AND NOT r.admin_removed \
             ORDER BY r.published_at DESC, r.id DESC LIMIT ? OFFSET ?",
        )
        .bind(repository)
        .bind(repository)
        .bind(search.unwrap_or_default())
        .bind(&pattern)
        .bind(&pattern)
        .bind(&pattern)
        .bind(include_prerelease)
        .bind((limit + 1) as i64)
        .bind(cursor as i64)
        .fetch_all(&self.release_pool)
        .await
        .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        let mut items = Vec::with_capacity(rows.len().min(limit as usize));
        for row in rows.into_iter().take(limit as usize) {
            let release_id: i64 = row.get("id");
            items.push(self.release_from_row(row, release_id).await?);
        }
        Ok(Page {
            items,
            next_cursor: has_more.then_some(cursor + limit as u64),
        })
    }

    pub async fn release(&self, repository: &str, version_or_tag: &str) -> Result<Release> {
        let canonical = pop_domain::canonical_version(version_or_tag).ok();
        let row = sqlx::query(
            "SELECT r.id, p.slug, r.github_id, r.tag, r.version, r.name, r.body_markdown, r.body_html, \
             r.prerelease, r.published_at, r.upstream_status, r.last_checked_at, r.unavailable_since \
             FROM releases r JOIN repositories p ON p.id = r.repository_id \
             WHERE p.slug = ? AND (r.tag = ? OR r.version = ?) AND NOT r.admin_removed LIMIT 1",
        )
        .bind(repository)
        .bind(version_or_tag)
        .bind(canonical)
        .fetch_optional(&self.release_pool)
        .await
        .map_err(storage_error)?
        .ok_or_else(|| PopError::NotFound(format!("release {repository}@{version_or_tag}")))?;
        let release_id: i64 = row.get("id");
        self.release_from_row(row, release_id).await
    }

    async fn release_from_row(
        &self,
        row: sqlx::sqlite::SqliteRow,
        release_id: i64,
    ) -> Result<Release> {
        let asset_rows = sqlx::query(
            "SELECT github_id, name, content_type, size, download_url, sha256, local_path, upstream_available \
             FROM assets WHERE release_id = ? ORDER BY name",
        )
        .bind(release_id)
        .fetch_all(&self.release_pool)
        .await
        .map_err(storage_error)?;
        let repository: String = row.get("slug");
        let tag: String = row.get("tag");
        let version: Option<String> = row.get("version");
        let route_version = version.as_deref().unwrap_or(&tag);
        let product_query = match repository.as_str() {
            "poplanguage/popup" => "?product=popup",
            "jaci-lang/jaci" => "?product=jaci",
            "jaci-lang/jaciup" => "?product=jaciup",
            "jaci-lang/klur" => "?product=klur",
            "jaci-lang/luau" => "?product=luau",
            _ => "",
        };
        let assets = asset_rows
            .into_iter()
            .map(|asset| ReleaseAsset {
                id: asset.get("github_id"),
                name: asset.get("name"),
                content_type: asset.get("content_type"),
                size: asset.get::<i64, _>("size") as u64,
                download_url: format!(
                    "/v1/releases/{}/artifacts/{}/{}{}",
                    safe_url_filename(route_version),
                    asset.get::<i64, _>("github_id"),
                    safe_url_filename(&asset.get::<String, _>("name")),
                    product_query,
                ),
                source_url: Some(asset.get("download_url")),
                sha256: asset.get("sha256"),
                mirrored: asset.get::<Option<String>, _>("local_path").is_some(),
                upstream_available: asset.get("upstream_available"),
            })
            .collect();
        Ok(Release {
            repository,
            github_id: row.get("github_id"),
            tag,
            version,
            name: row.get("name"),
            description_markdown: row.get("body_markdown"),
            description_html: row.get("body_html"),
            prerelease: row.get("prerelease"),
            published_at: row.get("published_at"),
            assets,
            upstream: UpstreamStatus {
                status: row.get("upstream_status"),
                last_checked_at: row.get("last_checked_at"),
                unavailable_since: row.get("unavailable_since"),
            },
        })
    }

    pub async fn publish_catalog(&self, candidate: &CatalogCandidate) -> Result<CatalogModule> {
        self.ensure_candidate_allowed(candidate).await?;
        let attestation = candidate.attestation.as_ref().ok_or_else(|| {
            PopError::Invalid("catalog candidate has no signed attestation".into())
        })?;
        pop_security::verify_attestation(candidate, attestation)?;
        if let Some(existing) = self.catalog(&candidate.module, &candidate.version).await? {
            if existing.commit_sha != candidate.commit_sha
                || existing.checksum != candidate.checksum
                || existing.provenance.provider != candidate.provenance.provider
                || existing.provenance.repository_id != candidate.provenance.repository_id
                || existing.provenance.owner_id != candidate.provenance.owner_id
                || existing.provenance.tag_id != candidate.provenance.tag_id
                || existing.provenance.tree_id != candidate.provenance.tree_id
                || existing.provenance.archive_sha256 != candidate.provenance.archive_sha256
            {
                return Err(PopError::ImmutableConflict(format!(
                    "{}@{} already resolves to {}",
                    candidate.module, candidate.version, existing.commit_sha
                )));
            }
            return Ok(existing);
        }
        let files = serde_json::to_string(&candidate.pop_files)
            .map_err(|error| PopError::Storage(error.to_string()))?;
        let file_hashes = serde_json::to_string(&candidate.provenance.files)
            .map_err(|error| PopError::Storage(error.to_string()))?;
        let mut transaction = self.catalog_pool.begin().await.map_err(storage_error)?;
        if let Some(row) = sqlx::query(
            "SELECT provider, github_repository_id, github_owner_id FROM catalog_repositories WHERE module = ?",
        )
        .bind(&candidate.module)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage_error)?
            && (row.get::<String, _>("provider") != candidate.provenance.provider.as_str()
                || row.get::<i64, _>("github_repository_id")
                    != candidate.provenance.repository_id
                || row.get::<i64, _>("github_owner_id") != candidate.provenance.owner_id)
        {
            return Err(PopError::ImmutableConflict(format!(
                "repository identity for {} changed",
                candidate.module
            )));
        }
        if let Some(existing_module) = sqlx::query_scalar::<_, String>(
            "SELECT module FROM catalog_repositories WHERE provider = ? AND github_repository_id = ?",
        )
        .bind(candidate.provenance.provider.as_str())
        .bind(candidate.provenance.repository_id)
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage_error)?
            && existing_module != candidate.module
        {
            return Err(PopError::ImmutableConflict(format!(
                "{} repository {} is already pinned as {existing_module}",
                candidate.provenance.provider, candidate.provenance.repository_id
            )));
        }
        sqlx::query(
            "INSERT OR IGNORE INTO catalog_repositories \
             (module, provider, github_repository_id, github_owner_id, github_owner_login) VALUES (?, ?, ?, ?, ?)",
        )
        .bind(&candidate.module)
        .bind(candidate.provenance.provider.as_str())
        .bind(candidate.provenance.repository_id)
        .bind(candidate.provenance.owner_id)
        .bind(&candidate.provenance.owner_login)
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
        sqlx::query(
            "UPDATE catalog_repositories SET upstream_status='available', \
             last_checked_at=CURRENT_TIMESTAMP, unavailable_since=NULL WHERE module = ?",
        )
        .bind(&candidate.module)
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
        sqlx::query(
            "INSERT INTO catalog_modules \
             (module, version, repository_url, tag, commit_sha, checksum, description, bubble_toml, pop_files, \
              provider, github_repository_id, github_owner_id, tag_object_sha, tree_sha, archive_sha256, \
              tag_verified, tag_verification_reason, tag_verified_at, \
              commit_verified, commit_verification_reason, commit_verified_at, \
              github_owner_login, commit_author_id, commit_author_login, \
              commit_committer_id, commit_committer_login, file_hashes, \
              attestation_algorithm, attestation_key_id, attestation_public_key, attestation_statement, attestation_signature, \
              recovery_path, recovery_size) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(&candidate.module)
        .bind(&candidate.version)
        .bind(&candidate.repository_url)
        .bind(&candidate.tag)
        .bind(&candidate.commit_sha)
        .bind(&candidate.checksum)
        .bind(&candidate.description)
        .bind(&candidate.bubble_toml)
        .bind(files)
        .bind(candidate.provenance.provider.as_str())
        .bind(candidate.provenance.repository_id)
        .bind(candidate.provenance.owner_id)
        .bind(&candidate.provenance.tag_id)
        .bind(&candidate.provenance.tree_id)
        .bind(&candidate.provenance.archive_sha256)
        .bind(
            candidate
                .provenance
                .tag_signature
                .as_ref()
                .map(|signature| signature.verified),
        )
        .bind(
            candidate
                .provenance
                .tag_signature
                .as_ref()
                .map(|signature| &signature.reason),
        )
        .bind(
            candidate
                .provenance
                .tag_signature
                .as_ref()
                .and_then(|signature| signature.verified_at),
        )
        .bind(candidate.provenance.commit_signature.verified)
        .bind(&candidate.provenance.commit_signature.reason)
        .bind(candidate.provenance.commit_signature.verified_at)
        .bind(&candidate.provenance.owner_login)
        .bind(
            candidate
                .provenance
                .commit_author
                .as_ref()
                .map(|identity| identity.id),
        )
        .bind(
            candidate
                .provenance
                .commit_author
                .as_ref()
                .map(|identity| &identity.login),
        )
        .bind(
            candidate
                .provenance
                .commit_committer
                .as_ref()
                .map(|identity| identity.id),
        )
        .bind(
            candidate
                .provenance
                .commit_committer
                .as_ref()
                .map(|identity| &identity.login),
        )
        .bind(file_hashes)
        .bind(&attestation.algorithm)
        .bind(&attestation.key_id)
        .bind(&attestation.public_key)
        .bind(&attestation.statement)
        .bind(&attestation.signature)
        .bind(&candidate.recovery_path)
        .bind(candidate.recovery_size as i64)
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
        let previous = sqlx::query(
            "SELECT sequence, record_hash FROM catalog_log ORDER BY sequence DESC LIMIT 1",
        )
        .fetch_optional(&mut *transaction)
        .await
        .map_err(storage_error)?;
        let (sequence, previous_hash) = previous
            .map(|row| {
                (
                    row.get::<i64, _>("sequence") as u64 + 1,
                    row.get::<String, _>("record_hash"),
                )
            })
            .unwrap_or((1, "0".repeat(64)));
        let record = format!(
            "{sequence}\n{} v{} {} {} {} {} {} {} {}\n",
            candidate.module,
            candidate.version,
            candidate.checksum,
            candidate.provenance.provider,
            candidate.provenance.repository_id,
            candidate.provenance.tag_id,
            candidate.commit_sha,
            candidate.provenance.tree_id,
            attestation.signature,
        );
        let mut hasher = Sha256::new();
        hasher.update(previous_hash.as_bytes());
        hasher.update(record.as_bytes());
        let record_hash = hex::encode(hasher.finalize());
        sqlx::query(
            "INSERT INTO catalog_log \
             (sequence, module, version, checksum, commit_sha, tree_sha, tag_object_sha, \
              provider, github_repository_id, attestation_key_id, attestation_signature, previous_hash, record_hash) \
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        )
        .bind(sequence as i64)
        .bind(&candidate.module)
        .bind(&candidate.version)
        .bind(&candidate.checksum)
        .bind(&candidate.commit_sha)
        .bind(&candidate.provenance.tree_id)
        .bind(&candidate.provenance.tag_id)
        .bind(candidate.provenance.provider.as_str())
        .bind(candidate.provenance.repository_id)
        .bind(&attestation.key_id)
        .bind(&attestation.signature)
        .bind(previous_hash)
        .bind(record_hash)
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
        transaction.commit().await.map_err(storage_error)?;
        self.catalog(&candidate.module, &candidate.version)
            .await?
            .ok_or_else(|| PopError::Storage("catalog insert disappeared".into()))
    }

    pub async fn catalog(&self, module: &str, version: &str) -> Result<Option<CatalogModule>> {
        let version = pop_domain::canonical_version(version)?;
        let row = sqlx::query(
            "SELECT m.*, r.upstream_status, r.last_checked_at, r.unavailable_since \
             FROM catalog_modules m JOIN catalog_repositories r ON r.module = m.module \
             WHERE m.module = ? AND m.version = ?",
        )
        .bind(module)
        .bind(version)
        .fetch_optional(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        let catalog = row.map(catalog_from_row).transpose()?;
        if let Some(catalog) = &catalog {
            self.ensure_catalog_allowed(catalog).await?;
        }
        Ok(catalog)
    }

    pub async fn search_catalog(
        &self,
        query: &str,
        cursor: u64,
        limit: u32,
    ) -> Result<Page<CatalogModule>> {
        let pattern = format!("%{query}%");
        let rows = sqlx::query(
            "SELECT m.*, r.upstream_status, r.last_checked_at, r.unavailable_since \
             FROM catalog_modules m JOIN catalog_repositories r ON r.module = m.module \
             WHERE m.module LIKE ? OR m.description LIKE ? \
             ORDER BY m.module, m.version DESC LIMIT ? OFFSET ?",
        )
        .bind(&pattern)
        .bind(&pattern)
        .bind((limit + 1) as i64)
        .bind(cursor as i64)
        .fetch_all(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        let catalogs = rows
            .into_iter()
            .map(catalog_from_row)
            .collect::<Result<Vec<_>>>()?;
        let policies = self.admin_policies().await?;
        let items = catalogs
            .into_iter()
            .filter(|catalog| catalog_policy_violation(catalog, &policies).is_none())
            .take(limit as usize)
            .collect();
        Ok(Page {
            items,
            next_cursor: has_more.then_some(cursor + limit as u64),
        })
    }

    pub async fn catalog_versions(
        &self,
        module: &str,
        cursor: u64,
        limit: u32,
    ) -> Result<Page<CatalogModule>> {
        let rows = sqlx::query(
            "SELECT m.*, r.upstream_status, r.last_checked_at, r.unavailable_since \
             FROM catalog_modules m JOIN catalog_repositories r ON r.module = m.module \
             WHERE m.module = ? ORDER BY m.indexed_at DESC LIMIT ? OFFSET ?",
        )
        .bind(module)
        .bind((limit + 1) as i64)
        .bind(cursor as i64)
        .fetch_all(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        let catalogs = rows
            .into_iter()
            .map(catalog_from_row)
            .collect::<Result<Vec<_>>>()?;
        let policies = self.admin_policies().await?;
        if let Some(reason) = package_policy_violation(module, &policies) {
            return Err(PopError::Policy(reason));
        }
        let items = catalogs
            .into_iter()
            .filter(|catalog| catalog_policy_violation(catalog, &policies).is_none())
            .take(limit as usize)
            .collect();
        Ok(Page {
            items,
            next_cursor: has_more.then_some(cursor + limit as u64),
        })
    }

    pub async fn catalog_log(&self, after: u64, limit: u32) -> Result<Page<CatalogLogEntry>> {
        let rows =
            sqlx::query("SELECT * FROM catalog_log WHERE sequence > ? ORDER BY sequence LIMIT ?")
                .bind(after as i64)
                .bind((limit + 1) as i64)
                .fetch_all(&self.catalog_pool)
                .await
                .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        let items = rows
            .into_iter()
            .take(limit as usize)
            .map(|row| {
                Ok(CatalogLogEntry {
                    sequence: row.get::<i64, _>("sequence") as u64,
                    module: row.get("module"),
                    version: row.get("version"),
                    checksum: row.get("checksum"),
                    commit_sha: row.get("commit_sha"),
                    tree_id: row.get("tree_sha"),
                    tag_id: row.get("tag_object_sha"),
                    provider: parse_provider(&row.get::<String, _>("provider"))?,
                    repository_id: row.get("github_repository_id"),
                    attestation_key_id: row.get("attestation_key_id"),
                    attestation_signature: row.get("attestation_signature"),
                    previous_hash: row.get("previous_hash"),
                    record_hash: row.get("record_hash"),
                    published_at: row.get("published_at"),
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Page {
            items,
            next_cursor: has_more.then(|| items_last_sequence(after, limit)),
        })
    }

    pub async fn package_audit_refs(&self, limit: u32) -> Result<Vec<PackageUpstreamRef>> {
        let rows = sqlx::query(
            "SELECT module, provider, github_repository_id, github_owner_id FROM catalog_repositories \
             ORDER BY COALESCE(last_checked_at, '') ASC LIMIT ?",
        )
        .bind(limit as i64)
        .fetch_all(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        Ok(rows
            .into_iter()
            .map(|row| PackageUpstreamRef {
                module: row.get("module"),
                provider: parse_provider(&row.get::<String, _>("provider"))
                    .expect("stored source provider was validated on write"),
                repository_id: row.get("github_repository_id"),
                owner_id: row.get("github_owner_id"),
            })
            .collect())
    }

    pub async fn mark_package_upstream(&self, module: &str, status: &str) -> Result<()> {
        sqlx::query(
            "UPDATE catalog_repositories SET upstream_status = ?, last_checked_at = CURRENT_TIMESTAMP, \
             unavailable_since = CASE WHEN ? = 'available' THEN NULL \
             ELSE COALESCE(unavailable_since, CURRENT_TIMESTAMP) END WHERE module = ?",
        )
        .bind(status)
        .bind(status)
        .bind(module)
        .execute(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        Ok(())
    }

    pub async fn catalog_recovery_blob(&self, module: &str, version: &str) -> Result<AssetBlob> {
        let version = pop_domain::canonical_version(version)?;
        self.catalog(module, &version)
            .await?
            .ok_or_else(|| PopError::NotFound(format!("package {module}@{version}")))?;
        let row = sqlx::query(
            "SELECT recovery_path, recovery_size, archive_sha256 FROM catalog_modules \
             WHERE module = ? AND version = ?",
        )
        .bind(module)
        .bind(&version)
        .fetch_optional(&self.catalog_pool)
        .await
        .map_err(storage_error)?
        .ok_or_else(|| PopError::NotFound(format!("package {module}@{version}")))?;
        Ok(AssetBlob {
            id: 0,
            name: format!("{}-{version}-source.tar.gz", module.replace('/', "-")),
            content_type: "application/gzip".into(),
            size: row.get::<i64, _>("recovery_size") as u64,
            sha256: row.get("archive_sha256"),
            local_path: row.get("recovery_path"),
        })
    }

    pub async fn set_admin_policy(
        &self,
        kind: &str,
        subject: &str,
        reason: &str,
    ) -> Result<AdminPolicy> {
        validate_policy(kind, subject, reason)?;
        let mut transaction = self.catalog_pool.begin().await.map_err(storage_error)?;
        sqlx::query(
            "INSERT INTO admin_policies (kind, subject, reason) VALUES (?, ?, ?) \
             ON CONFLICT(kind, subject) DO UPDATE SET reason=excluded.reason, created_at=CURRENT_TIMESTAMP",
        )
        .bind(kind)
        .bind(subject)
        .bind(reason)
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
        append_admin_event(
            &mut transaction,
            "policy.set",
            &format!("{kind}:{subject}"),
            reason,
        )
        .await?;
        transaction.commit().await.map_err(storage_error)?;
        self.admin_policy(kind, subject)
            .await?
            .ok_or_else(|| PopError::Storage("admin policy insert disappeared".into()))
    }

    pub async fn remove_admin_policy(
        &self,
        kind: &str,
        subject: &str,
        reason: &str,
    ) -> Result<bool> {
        validate_policy(kind, subject, reason)?;
        let mut transaction = self.catalog_pool.begin().await.map_err(storage_error)?;
        let result = sqlx::query("DELETE FROM admin_policies WHERE kind = ? AND subject = ?")
            .bind(kind)
            .bind(subject)
            .execute(&mut *transaction)
            .await
            .map_err(storage_error)?;
        if result.rows_affected() > 0 {
            append_admin_event(
                &mut transaction,
                "policy.remove",
                &format!("{kind}:{subject}"),
                reason,
            )
            .await?;
        }
        transaction.commit().await.map_err(storage_error)?;
        Ok(result.rows_affected() > 0)
    }

    pub async fn admin_policy(&self, kind: &str, subject: &str) -> Result<Option<AdminPolicy>> {
        let row = sqlx::query(
            "SELECT kind, subject, reason, created_at FROM admin_policies \
             WHERE kind = ? AND subject = ?",
        )
        .bind(kind)
        .bind(subject)
        .fetch_optional(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        Ok(row.map(admin_policy_from_row))
    }

    pub async fn admin_policies(&self) -> Result<Vec<AdminPolicy>> {
        let rows = sqlx::query(
            "SELECT kind, subject, reason, created_at FROM admin_policies \
             ORDER BY kind, subject",
        )
        .fetch_all(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        Ok(rows.into_iter().map(admin_policy_from_row).collect())
    }

    pub async fn admin_audit(&self, after: u64, limit: u32) -> Result<Page<AdminAuditEvent>> {
        let rows = sqlx::query(
            "SELECT sequence, action, subject, reason, created_at FROM admin_audit_log \
             WHERE sequence > ? ORDER BY sequence LIMIT ?",
        )
        .bind(after as i64)
        .bind((limit + 1) as i64)
        .fetch_all(&self.catalog_pool)
        .await
        .map_err(storage_error)?;
        let has_more = rows.len() > limit as usize;
        let items = rows
            .into_iter()
            .take(limit as usize)
            .map(|row| AdminAuditEvent {
                sequence: row.get::<i64, _>("sequence") as u64,
                action: row.get("action"),
                subject: row.get("subject"),
                reason: row.get("reason"),
                created_at: row.get("created_at"),
            })
            .collect::<Vec<_>>();
        let next_cursor =
            has_more.then(|| items.last().map(|event| event.sequence).unwrap_or(after));
        Ok(Page { items, next_cursor })
    }

    pub async fn ensure_package_preflight_allowed(
        &self,
        provider: SourceProvider,
        module: &str,
        owner: &str,
    ) -> Result<()> {
        let policies = self.admin_policies().await?;
        if let Some(reason) = package_policy_violation(module, &policies) {
            return Err(PopError::Policy(reason));
        }
        if let Some(policy) = identity_policy("author", provider, owner, None, &policies) {
            return Err(PopError::Policy(format!(
                "repository owner `{owner}` is banned: {}",
                policy.reason
            )));
        }
        Ok(())
    }

    pub async fn set_release_removed(
        &self,
        repository: &str,
        version_or_tag: &str,
        removed: bool,
        reason: &str,
    ) -> Result<()> {
        if reason.trim().is_empty() {
            return Err(PopError::Invalid("admin reason cannot be empty".into()));
        }
        let canonical = pop_domain::canonical_version(version_or_tag).ok();
        let result = sqlx::query(
            "UPDATE releases SET admin_removed = ?, admin_reason = ?, \
             admin_removed_at = CASE WHEN ? THEN CURRENT_TIMESTAMP ELSE NULL END \
             WHERE repository_id = (SELECT id FROM repositories WHERE slug = ?) \
             AND (tag = ? OR version = ?)",
        )
        .bind(removed)
        .bind(removed.then_some(reason))
        .bind(removed)
        .bind(repository)
        .bind(version_or_tag)
        .bind(canonical)
        .execute(&self.release_pool)
        .await
        .map_err(storage_error)?;
        if result.rows_affected() == 0 {
            return Err(PopError::NotFound(format!(
                "release {repository}@{version_or_tag}"
            )));
        }
        let action = if removed {
            "release.remove"
        } else {
            "release.restore"
        };
        let mut transaction = self.catalog_pool.begin().await.map_err(storage_error)?;
        append_admin_event(
            &mut transaction,
            action,
            &format!("{repository}@{version_or_tag}"),
            reason,
        )
        .await?;
        transaction.commit().await.map_err(storage_error)?;
        Ok(())
    }

    async fn ensure_candidate_allowed(&self, candidate: &CatalogCandidate) -> Result<()> {
        let policies = self.admin_policies().await?;
        candidate_policy_violation(candidate, &policies)
            .map_or(Ok(()), |reason| Err(PopError::Policy(reason)))
    }

    async fn ensure_catalog_allowed(&self, catalog: &CatalogModule) -> Result<()> {
        let policies = self.admin_policies().await?;
        catalog_policy_violation(catalog, &policies)
            .map_or(Ok(()), |reason| Err(PopError::Policy(reason)))
    }
}

async fn append_admin_event(
    transaction: &mut sqlx::Transaction<'_, sqlx::Sqlite>,
    action: &str,
    subject: &str,
    reason: &str,
) -> Result<()> {
    sqlx::query("INSERT INTO admin_audit_log (action, subject, reason) VALUES (?, ?, ?)")
        .bind(action)
        .bind(subject)
        .bind(reason)
        .execute(&mut **transaction)
        .await
        .map_err(storage_error)?;
    Ok(())
}

fn validate_policy(kind: &str, subject: &str, reason: &str) -> Result<()> {
    if !matches!(kind, "package" | "author" | "untrusted_user") {
        return Err(PopError::Invalid(format!("unknown policy kind `{kind}`")));
    }
    if subject.trim().is_empty() || reason.trim().is_empty() {
        return Err(PopError::Invalid(
            "policy subject and reason cannot be empty".into(),
        ));
    }
    Ok(())
}

fn admin_policy_from_row(row: sqlx::sqlite::SqliteRow) -> AdminPolicy {
    AdminPolicy {
        kind: row.get("kind"),
        subject: row.get("subject"),
        reason: row.get("reason"),
        created_at: row.get("created_at"),
    }
}

fn package_policy_violation(module: &str, policies: &[AdminPolicy]) -> Option<String> {
    let subject = module.to_ascii_lowercase();
    policies
        .iter()
        .find(|policy| policy.kind == "package" && policy.subject == subject)
        .map(|policy| format!("package `{module}` is banned: {}", policy.reason))
}

fn identity_policy<'a>(
    kind: &str,
    provider: SourceProvider,
    login: &str,
    id: Option<i64>,
    policies: &'a [AdminPolicy],
) -> Option<&'a AdminPolicy> {
    let login = format!("{}:{}", provider.as_str(), login.to_ascii_lowercase());
    let id = id.map(|id| format!("{}:id:{id}", provider.as_str()));
    policies.iter().find(|policy| {
        policy.kind == kind && (policy.subject == login || id.as_ref() == Some(&policy.subject))
    })
}

fn candidate_policy_violation(
    candidate: &CatalogCandidate,
    policies: &[AdminPolicy],
) -> Option<String> {
    package_policy_violation(&candidate.module, policies)
        .or_else(|| {
            identity_policy(
                "author",
                candidate.provenance.provider,
                &candidate.provenance.owner_login,
                Some(candidate.provenance.owner_id),
                policies,
            )
            .map(|policy| {
                format!(
                    "repository owner `{}` is banned: {}",
                    candidate.provenance.owner_login, policy.reason
                )
            })
        })
        .or_else(|| {
            [
                candidate.provenance.commit_author.as_ref(),
                candidate.provenance.commit_committer.as_ref(),
            ]
            .into_iter()
            .flatten()
            .find_map(|identity| {
                identity_policy(
                    "untrusted_user",
                    candidate.provenance.provider,
                    &identity.login,
                    Some(identity.id),
                    policies,
                )
                .map(|policy| {
                    format!(
                        "pinned commit was authored or committed by untrusted {} user `{}` (id {}): {}",
                        candidate.provenance.provider, identity.login, identity.id, policy.reason
                    )
                })
            })
        })
}

fn catalog_policy_violation(catalog: &CatalogModule, policies: &[AdminPolicy]) -> Option<String> {
    let candidate = CatalogCandidate {
        module: catalog.module.clone(),
        version: catalog.version.clone(),
        repository_url: catalog.repository_url.clone(),
        tag: catalog.tag.clone(),
        commit_sha: catalog.commit_sha.clone(),
        checksum: catalog.checksum.clone(),
        description: catalog.description.clone(),
        bubble_toml: catalog.bubble_toml.clone(),
        pop_files: catalog.pop_files.clone(),
        provenance: catalog.provenance.clone(),
        attestation: Some(catalog.attestation.clone()),
        recovery_path: String::new(),
        recovery_size: catalog.recovery.size,
    };
    candidate_policy_violation(&candidate, policies)
}

fn items_last_sequence(after: u64, limit: u32) -> u64 {
    after + limit as u64
}

fn catalog_from_row(row: sqlx::sqlite::SqliteRow) -> Result<CatalogModule> {
    let files: String = row.get("pop_files");
    let file_hashes: String = row.get("file_hashes");
    let recovery_path: String = row.get("recovery_path");
    let module: String = row.get("module");
    let version: String = row.get("version");
    let provider = parse_provider(&row.get::<String, _>("provider"))?;
    let source_path = module
        .strip_prefix(&format!("{}/", provider.host()))
        .unwrap_or(&module)
        .to_string();
    Ok(CatalogModule {
        module,
        version: version.clone(),
        repository_url: row.get("repository_url"),
        tag: row.get("tag"),
        commit_sha: row.get("commit_sha"),
        checksum: row.get("checksum"),
        description: row.get("description"),
        bubble_toml: row.get("bubble_toml"),
        pop_files: serde_json::from_str(&files)
            .map_err(|error| PopError::Storage(error.to_string()))?,
        provenance: CatalogProvenance {
            provider,
            repository_id: row.get("github_repository_id"),
            owner_id: row.get("github_owner_id"),
            owner_login: row.get("github_owner_login"),
            tag_id: row.get("tag_object_sha"),
            tree_id: row.get("tree_sha"),
            archive_sha256: row.get("archive_sha256"),
            tag_signature: row.get::<Option<bool>, _>("tag_verified").map(|verified| {
                CommitSignature {
                    verified,
                    reason: row
                        .get::<Option<String>, _>("tag_verification_reason")
                        .unwrap_or_else(|| "unknown".into()),
                    verified_at: row.get("tag_verified_at"),
                }
            }),
            commit_signature: CommitSignature {
                verified: row.get("commit_verified"),
                reason: row.get("commit_verification_reason"),
                verified_at: row.get("commit_verified_at"),
            },
            commit_author: optional_identity(&row, "commit_author_id", "commit_author_login"),
            commit_committer: optional_identity(
                &row,
                "commit_committer_id",
                "commit_committer_login",
            ),
            files: serde_json::from_str::<Vec<CatalogFile>>(&file_hashes)
                .map_err(|error| PopError::Storage(error.to_string()))?,
        },
        attestation: CatalogAttestation {
            algorithm: row.get("attestation_algorithm"),
            key_id: row.get("attestation_key_id"),
            public_key: row.get("attestation_public_key"),
            statement: row.get("attestation_statement"),
            signature: row.get("attestation_signature"),
        },
        recovery: CatalogRecovery {
            available: !recovery_path.is_empty() && std::path::Path::new(&recovery_path).is_file(),
            size: row.get::<i64, _>("recovery_size") as u64,
            sha256: row.get("archive_sha256"),
            url: format!(
                "/v1/packages/{}/{}/{}/source.tar.gz",
                provider.as_str(),
                source_path,
                version
            ),
        },
        upstream: UpstreamStatus {
            status: row.get("upstream_status"),
            last_checked_at: row.get("last_checked_at"),
            unavailable_since: row.get("unavailable_since"),
        },
        indexed_at: row.get("indexed_at"),
    })
}

fn blob_from_row(row: sqlx::sqlite::SqliteRow, id: i64) -> Result<AssetBlob> {
    let sha256: Option<String> = row.get("sha256");
    let local_path: Option<String> = row.get("local_path");
    Ok(AssetBlob {
        id: row.get("github_id"),
        name: row.get("name"),
        content_type: row.get("content_type"),
        size: row.get::<i64, _>("size") as u64,
        sha256: sha256.ok_or_else(|| PopError::NotFound(format!("asset {id} is not mirrored")))?,
        local_path: local_path
            .ok_or_else(|| PopError::NotFound(format!("asset {id} is not mirrored")))?,
    })
}

fn optional_identity(
    row: &sqlx::sqlite::SqliteRow,
    id_column: &str,
    login_column: &str,
) -> Option<pop_domain::SourceIdentity> {
    row.get::<Option<i64>, _>(id_column)
        .zip(row.get::<Option<String>, _>(login_column))
        .map(|(id, login)| pop_domain::SourceIdentity { id, login })
}

fn parse_provider(value: &str) -> Result<SourceProvider> {
    value.parse()
}

fn storage_error(error: sqlx::Error) -> PopError {
    PopError::Storage(error.to_string())
}

async fn ensure_column(
    pool: &SqlitePool,
    table: &str,
    column: &str,
    definition: &str,
) -> Result<()> {
    let rows = sqlx::query(&format!("PRAGMA table_info({table})"))
        .fetch_all(pool)
        .await
        .map_err(storage_error)?;
    if rows
        .iter()
        .any(|row| row.get::<String, _>("name") == column)
    {
        return Ok(());
    }
    sqlx::query(&format!(
        "ALTER TABLE {table} ADD COLUMN {column} {definition}"
    ))
    .execute(pool)
    .await
    .map_err(storage_error)?;
    Ok(())
}

async fn migrate_catalog_repository_provider_key(pool: &SqlitePool) -> Result<()> {
    let schema: String = sqlx::query_scalar(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'catalog_repositories'",
    )
    .fetch_one(pool)
    .await
    .map_err(storage_error)?;
    if !schema
        .to_ascii_lowercase()
        .contains("github_repository_id integer not null unique")
    {
        return Ok(());
    }
    let mut transaction = pool.begin().await.map_err(storage_error)?;
    sqlx::query(
        "CREATE TABLE catalog_repositories_v2 (\
         module TEXT PRIMARY KEY, provider TEXT NOT NULL, github_repository_id INTEGER NOT NULL,\
         github_owner_id INTEGER NOT NULL, github_owner_login TEXT NOT NULL,\
         upstream_status TEXT NOT NULL DEFAULT 'available',\
         last_checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, unavailable_since TEXT,\
         UNIQUE(provider, github_repository_id))",
    )
    .execute(&mut *transaction)
    .await
    .map_err(storage_error)?;
    sqlx::query(
        "INSERT INTO catalog_repositories_v2 \
         (module, provider, github_repository_id, github_owner_id, github_owner_login, \
          upstream_status, last_checked_at, unavailable_since) \
         SELECT module, provider, github_repository_id, github_owner_id, github_owner_login, \
          upstream_status, last_checked_at, unavailable_since FROM catalog_repositories",
    )
    .execute(&mut *transaction)
    .await
    .map_err(storage_error)?;
    sqlx::query("DROP TABLE catalog_repositories")
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
    sqlx::query("ALTER TABLE catalog_repositories_v2 RENAME TO catalog_repositories")
        .execute(&mut *transaction)
        .await
        .map_err(storage_error)?;
    transaction.commit().await.map_err(storage_error)
}

fn safe_url_filename(name: &str) -> String {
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

const RELEASE_MIGRATIONS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS repositories (\
        id INTEGER PRIMARY KEY, slug TEXT NOT NULL UNIQUE, description TEXT, html_url TEXT NOT NULL\
    )",
    "CREATE TABLE IF NOT EXISTS releases (\
        id INTEGER PRIMARY KEY, repository_id INTEGER NOT NULL REFERENCES repositories(id),\
        github_id INTEGER NOT NULL UNIQUE, tag TEXT NOT NULL, version TEXT, name TEXT NOT NULL,\
        body_markdown TEXT NOT NULL, body_html TEXT NOT NULL, prerelease INTEGER NOT NULL,\
        published_at TEXT, upstream_status TEXT NOT NULL DEFAULT 'available',\
        last_checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, unavailable_since TEXT,\
        admin_removed INTEGER NOT NULL DEFAULT 0, admin_reason TEXT, admin_removed_at TEXT,\
        UNIQUE(repository_id, tag)\
    )",
    "CREATE INDEX IF NOT EXISTS releases_lookup ON releases(repository_id, version, tag)",
    "CREATE TABLE IF NOT EXISTS assets (\
        id INTEGER PRIMARY KEY, release_id INTEGER NOT NULL REFERENCES releases(id),\
        github_id INTEGER NOT NULL UNIQUE, name TEXT NOT NULL, content_type TEXT NOT NULL,\
        size INTEGER NOT NULL, download_url TEXT NOT NULL, local_path TEXT, sha256 TEXT,\
        upstream_available INTEGER NOT NULL DEFAULT 1\
    )",
];

const CATALOG_MIGRATIONS: &[&str] = &[
    "CREATE TABLE IF NOT EXISTS admin_policies (\
        kind TEXT NOT NULL, subject TEXT NOT NULL, reason TEXT NOT NULL,\
        created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY(kind, subject)\
    )",
    "CREATE TABLE IF NOT EXISTS admin_audit_log (\
        sequence INTEGER PRIMARY KEY, action TEXT NOT NULL, subject TEXT NOT NULL,\
        reason TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP\
    )",
    "CREATE TABLE IF NOT EXISTS catalog_repositories (\
        module TEXT PRIMARY KEY, provider TEXT NOT NULL, github_repository_id INTEGER NOT NULL,\
        github_owner_id INTEGER NOT NULL, github_owner_login TEXT NOT NULL,\
        upstream_status TEXT NOT NULL DEFAULT 'available',\
        last_checked_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, unavailable_since TEXT,\
        UNIQUE(provider, github_repository_id)\
    )",
    "CREATE TABLE IF NOT EXISTS catalog_modules (\
        id INTEGER PRIMARY KEY, module TEXT NOT NULL, version TEXT NOT NULL, repository_url TEXT NOT NULL,\
        tag TEXT NOT NULL, commit_sha TEXT NOT NULL, checksum TEXT NOT NULL, description TEXT,\
        bubble_toml TEXT NOT NULL, pop_files TEXT NOT NULL,\
        provider TEXT NOT NULL, github_repository_id INTEGER NOT NULL, github_owner_id INTEGER NOT NULL,\
        github_owner_login TEXT NOT NULL,\
        tag_object_sha TEXT NOT NULL, tree_sha TEXT NOT NULL, archive_sha256 TEXT NOT NULL,\
        tag_verified INTEGER, tag_verification_reason TEXT, tag_verified_at TEXT,\
        commit_verified INTEGER NOT NULL, commit_verification_reason TEXT NOT NULL, commit_verified_at TEXT,\
        commit_author_id INTEGER, commit_author_login TEXT,\
        commit_committer_id INTEGER, commit_committer_login TEXT,\
        file_hashes TEXT NOT NULL, attestation_algorithm TEXT NOT NULL, attestation_key_id TEXT NOT NULL,\
        attestation_public_key TEXT NOT NULL, attestation_statement TEXT NOT NULL,\
        attestation_signature TEXT NOT NULL, recovery_path TEXT NOT NULL, recovery_size INTEGER NOT NULL,\
        indexed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,\
        UNIQUE(module, version)\
    )",
    "CREATE INDEX IF NOT EXISTS catalog_search ON catalog_modules(module, version)",
    "CREATE TABLE IF NOT EXISTS catalog_log (\
        sequence INTEGER PRIMARY KEY, module TEXT NOT NULL, version TEXT NOT NULL, checksum TEXT NOT NULL,\
        commit_sha TEXT NOT NULL, tree_sha TEXT NOT NULL, tag_object_sha TEXT NOT NULL,\
        provider TEXT NOT NULL, github_repository_id INTEGER NOT NULL, attestation_key_id TEXT NOT NULL,\
        attestation_signature TEXT NOT NULL, previous_hash TEXT NOT NULL, record_hash TEXT NOT NULL UNIQUE,\
        published_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(module, version)\
    )",
];

#[cfg(test)]
mod tests {
    use pop_domain::{
        CatalogCandidate, CatalogFile, CatalogProvenance, CommitSignature, PopError, Release,
        ReleaseAsset, Repository, SourceIdentity, SourceProvider, UpstreamStatus,
    };
    use pop_security::CatalogSigner;

    use super::Storage;

    fn candidate(commit_sha: &str, checksum: &str) -> CatalogCandidate {
        let mut candidate = CatalogCandidate {
            module: "github.com/example/hello".into(),
            version: "1.2.3".into(),
            repository_url: "https://github.com/example/hello".into(),
            tag: "v1.2.3".into(),
            commit_sha: commit_sha.into(),
            checksum: checksum.into(),
            description: Some("Hello Pop".into()),
            bubble_toml: "name = \"hello\"".into(),
            pop_files: vec!["src/main.pop".into()],
            provenance: CatalogProvenance {
                provider: SourceProvider::GitHub,
                repository_id: 1,
                owner_id: 2,
                owner_login: "example".into(),
                tag_id: "b".repeat(40),
                tree_id: "c".repeat(40),
                archive_sha256: "d".repeat(64),
                tag_signature: None,
                commit_signature: CommitSignature {
                    verified: true,
                    reason: "valid".into(),
                    verified_at: None,
                },
                commit_author: None,
                commit_committer: None,
                files: vec![CatalogFile {
                    path: "src/main.pop".into(),
                    size: 3,
                    sha256: "e".repeat(64),
                }],
            },
            attestation: None,
            recovery_path: "/tmp/source.tar.gz".into(),
            recovery_size: 1,
        };
        let directory = tempfile::tempdir().unwrap();
        let signer = CatalogSigner::load_or_create(&directory.path().join("key")).unwrap();
        candidate.attestation = Some(signer.sign(&candidate));
        candidate
    }

    #[tokio::test]
    async fn catalog_versions_are_idempotent_and_immutable() {
        let directory = tempfile::tempdir().unwrap();
        let releases = directory.path().join("releases.db");
        let catalog = directory.path().join("catalog.db");
        let storage = Storage::connect(
            &format!("sqlite://{}?mode=rwc", releases.to_string_lossy()),
            &format!("sqlite://{}?mode=rwc", catalog.to_string_lossy()),
        )
        .await
        .unwrap();
        let first = candidate("abc123", "h1:one");

        let release_has_catalog: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'catalog_modules')",
        )
        .fetch_one(&storage.release_pool)
        .await
        .unwrap();
        let catalog_has_releases: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE name = 'releases')",
        )
        .fetch_one(&storage.catalog_pool)
        .await
        .unwrap();
        assert!(!release_has_catalog);
        assert!(!catalog_has_releases);

        storage.publish_catalog(&first).await.unwrap();
        storage.publish_catalog(&first).await.unwrap();
        let conflict = storage
            .publish_catalog(&candidate("def456", "h1:two"))
            .await
            .unwrap_err();
        assert!(matches!(conflict, PopError::ImmutableConflict(_)));

        let mut takeover = candidate("fff999", "h1:three");
        takeover.version = "2.0.0".into();
        takeover.provenance.repository_id = 99;
        let signing_directory = tempfile::tempdir().unwrap();
        let signer = CatalogSigner::load_or_create(&signing_directory.path().join("key")).unwrap();
        takeover.attestation = Some(signer.sign(&takeover));
        let conflict = storage.publish_catalog(&takeover).await.unwrap_err();
        assert!(matches!(conflict, PopError::ImmutableConflict(_)));

        let log = storage.catalog_log(0, 10).await.unwrap();
        assert_eq!(log.items.len(), 1);
        assert_eq!(log.items[0].previous_hash, "0".repeat(64));

        storage
            .mark_package_upstream("github.com/example/hello", "deleted")
            .await
            .unwrap();
        let published = storage
            .catalog("github.com/example/hello", "1.2.3")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(published.upstream.status, "deleted");
        assert!(published.upstream.unavailable_since.is_some());
        assert_eq!(published.recovery.size, 1);
        let recovery = storage
            .catalog_recovery_blob("github.com/example/hello", "1.2.3")
            .await
            .unwrap();
        assert_eq!(recovery.local_path, "/tmp/source.tar.gz");
    }

    #[tokio::test]
    async fn admin_policies_block_packages_and_untrusted_committers() {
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

        storage
            .set_admin_policy("package", "github.com/example/hello", "malware report")
            .await
            .unwrap();
        let blocked = storage
            .publish_catalog(&candidate("abc123", "h1:one"))
            .await
            .unwrap_err();
        assert!(matches!(blocked, PopError::Policy(message) if message.contains("malware report")));
        storage
            .remove_admin_policy("package", "github.com/example/hello", "report resolved")
            .await
            .unwrap();

        storage
            .set_admin_policy("untrusted_user", "github:id:42", "account compromised")
            .await
            .unwrap();
        let mut untrusted = candidate("abc123", "h1:one");
        untrusted.provenance.commit_committer = Some(SourceIdentity {
            id: 42,
            login: "attacker".into(),
        });
        let signing_directory = tempfile::tempdir().unwrap();
        let signer = CatalogSigner::load_or_create(&signing_directory.path().join("key")).unwrap();
        untrusted.attestation = Some(signer.sign(&untrusted));
        let blocked = storage.publish_catalog(&untrusted).await.unwrap_err();
        assert!(
            matches!(blocked, PopError::Policy(message) if message.contains("attacker") && message.contains("account compromised"))
        );

        let policies = storage.admin_policies().await.unwrap();
        assert_eq!(policies.len(), 1);
        assert_eq!(policies[0].subject, "github:id:42");
        let audit = storage.admin_audit(0, 10).await.unwrap();
        assert_eq!(audit.items.len(), 3);
        assert_eq!(audit.items[0].action, "policy.set");
        assert_eq!(audit.items[1].action, "policy.remove");
    }

    #[tokio::test]
    async fn repository_ids_are_scoped_by_provider() {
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
        storage
            .publish_catalog(&candidate("github-commit", "h1:github"))
            .await
            .unwrap();

        let mut gitlab = candidate("gitlab-commit", "h1:gitlab");
        gitlab.module = "gitlab.com/example/hello".into();
        gitlab.repository_url = "https://gitlab.com/example/hello".into();
        gitlab.provenance.provider = SourceProvider::GitLab;
        let signing_directory = tempfile::tempdir().unwrap();
        let signer = CatalogSigner::load_or_create(&signing_directory.path().join("key")).unwrap();
        gitlab.attestation = Some(signer.sign(&gitlab));
        storage.publish_catalog(&gitlab).await.unwrap();

        assert!(
            storage
                .catalog("github.com/example/hello", "1.2.3")
                .await
                .unwrap()
                .is_some()
        );
        assert!(
            storage
                .catalog("gitlab.com/example/hello", "1.2.3")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn fully_mirrored_requires_exact_assets_and_version_directory() {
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
        storage
            .upsert_repository(&Repository {
                slug: "poplanguage/pop".into(),
                description: None,
                html_url: "https://github.com/poplanguage/pop".into(),
            })
            .await
            .unwrap();
        storage
            .upsert_release(&Release {
                repository: "poplanguage/pop".into(),
                github_id: 10,
                tag: "v1.0.0".into(),
                version: Some("1.0.0".into()),
                name: "Pop 1.0.0".into(),
                description_markdown: String::new(),
                description_html: String::new(),
                prerelease: false,
                published_at: None,
                upstream: UpstreamStatus::available_now(),
                assets: vec![ReleaseAsset {
                    id: 20,
                    name: "pop.zip".into(),
                    content_type: "application/zip".into(),
                    size: 3,
                    download_url: "https://example.invalid/pop.zip".into(),
                    source_url: None,
                    sha256: None,
                    mirrored: false,
                    upstream_available: true,
                }],
            })
            .await
            .unwrap();
        let version_directory = directory.path().join("blobs/pop/1.0.0");
        tokio::fs::create_dir_all(&version_directory).await.unwrap();
        let blob = version_directory.join("pop.zip");
        tokio::fs::write(&blob, b"pop").await.unwrap();
        storage
            .mark_asset_mirrored(20, &blob.to_string_lossy(), "abc", 3)
            .await
            .unwrap();

        assert!(
            storage
                .release_is_fully_mirrored(10, &[(20, 3)], &version_directory)
                .await
                .unwrap()
        );
        assert!(
            !storage
                .release_is_fully_mirrored(10, &[(20, 4)], &version_directory)
                .await
                .unwrap()
        );
        assert!(
            !storage
                .release_is_fully_mirrored(10, &[(20, 3)], directory.path())
                .await
                .unwrap()
        );

        let mut updated = storage.release("poplanguage/pop", "1.0.0").await.unwrap();
        updated.assets.clear();
        storage.upsert_release(&updated).await.unwrap();
        let retained = storage.release("poplanguage/pop", "1.0.0").await.unwrap();
        assert_eq!(retained.assets.len(), 1);
        assert!(!retained.assets[0].upstream_available);
        assert!(
            storage
                .release_is_fully_mirrored(10, &[], &version_directory)
                .await
                .unwrap()
        );

        storage.mark_release_upstream(10, "deleted").await.unwrap();
        let release = storage.release("poplanguage/pop", "1.0.0").await.unwrap();
        assert_eq!(release.upstream.status, "deleted");
        assert!(release.upstream.unavailable_since.is_some());
        assert_eq!(storage.release_audit_refs(10).await.unwrap().len(), 1);

        storage
            .set_release_removed("poplanguage/pop", "1.0.0", true, "security incident")
            .await
            .unwrap();
        assert!(matches!(
            storage.release("poplanguage/pop", "1.0.0").await,
            Err(PopError::NotFound(_))
        ));
        assert!(matches!(
            storage.asset_blob(20).await,
            Err(PopError::NotFound(_))
        ));
        storage
            .set_release_removed("poplanguage/pop", "1.0.0", false, "incident resolved")
            .await
            .unwrap();
        assert!(storage.release("poplanguage/pop", "1.0.0").await.is_ok());
        let audit = storage.admin_audit(0, 10).await.unwrap();
        assert_eq!(audit.items[0].action, "release.remove");
        assert_eq!(audit.items[1].action, "release.restore");
    }
}
