use std::{fmt, str::FromStr};

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PopError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("invalid request: {0}")]
    Invalid(String),
    #[error("immutable version conflict: {0}")]
    ImmutableConflict(String),
    #[error("blocked by policy: {0}")]
    Policy(String),
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("upstream error: {0}")]
    Upstream(String),
    #[error("storage error: {0}")]
    Storage(String),
    #[error("I/O error: {0}")]
    Io(String),
}

pub type Result<T> = std::result::Result<T, PopError>;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Repository {
    pub slug: String,
    pub description: Option<String>,
    pub html_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Release {
    pub repository: String,
    pub github_id: i64,
    pub tag: String,
    pub version: Option<String>,
    pub name: String,
    pub description_markdown: String,
    pub description_html: String,
    pub prerelease: bool,
    pub published_at: Option<DateTime<Utc>>,
    pub assets: Vec<ReleaseAsset>,
    pub upstream: UpstreamStatus,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub id: i64,
    pub name: String,
    pub content_type: String,
    pub size: u64,
    pub download_url: String,
    pub source_url: Option<String>,
    pub sha256: Option<String>,
    pub mirrored: bool,
    pub upstream_available: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetBlob {
    pub id: i64,
    pub name: String,
    pub content_type: String,
    pub size: u64,
    pub sha256: String,
    pub local_path: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogModule {
    pub module: String,
    pub version: String,
    pub repository_url: String,
    pub tag: String,
    pub commit_sha: String,
    pub checksum: String,
    pub description: Option<String>,
    pub bubble_toml: String,
    pub pop_files: Vec<String>,
    pub provenance: CatalogProvenance,
    pub attestation: CatalogAttestation,
    pub recovery: CatalogRecovery,
    pub upstream: UpstreamStatus,
    pub indexed_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogCandidate {
    pub module: String,
    pub version: String,
    pub repository_url: String,
    pub tag: String,
    pub commit_sha: String,
    pub checksum: String,
    pub description: Option<String>,
    pub bubble_toml: String,
    pub pop_files: Vec<String>,
    pub provenance: CatalogProvenance,
    pub attestation: Option<CatalogAttestation>,
    #[serde(skip)]
    pub recovery_path: String,
    pub recovery_size: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogRecovery {
    pub available: bool,
    pub size: u64,
    pub sha256: String,
    pub url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpstreamStatus {
    pub status: String,
    pub last_checked_at: Option<DateTime<Utc>>,
    pub unavailable_since: Option<DateTime<Utc>>,
}

impl UpstreamStatus {
    pub fn available_now() -> Self {
        Self {
            status: "available".into(),
            last_checked_at: Some(Utc::now()),
            unavailable_since: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogProvenance {
    pub provider: SourceProvider,
    pub repository_id: i64,
    pub owner_id: i64,
    pub owner_login: String,
    pub tag_id: String,
    pub tree_id: String,
    pub archive_sha256: String,
    pub tag_signature: Option<CommitSignature>,
    pub commit_signature: CommitSignature,
    pub commit_author: Option<SourceIdentity>,
    pub commit_committer: Option<SourceIdentity>,
    pub files: Vec<CatalogFile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SourceIdentity {
    pub id: i64,
    pub login: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceProvider {
    GitHub,
    GitLab,
    Codeberg,
}

impl SourceProvider {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::GitHub => "github",
            Self::GitLab => "gitlab",
            Self::Codeberg => "codeberg",
        }
    }

    pub fn host(self) -> &'static str {
        match self {
            Self::GitHub => "github.com",
            Self::GitLab => "gitlab.com",
            Self::Codeberg => "codeberg.org",
        }
    }
}

impl fmt::Display for SourceProvider {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for SourceProvider {
    type Err = PopError;

    fn from_str(value: &str) -> Result<Self> {
        match value.to_ascii_lowercase().as_str() {
            "github" | "github.com" => Ok(Self::GitHub),
            "gitlab" | "gitlab.com" => Ok(Self::GitLab),
            "codeberg" | "codeberg.org" => Ok(Self::Codeberg),
            _ => Err(PopError::Invalid(format!(
                "unknown source provider `{value}`; expected github, gitlab, or codeberg"
            ))),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitSignature {
    pub verified: bool,
    pub reason: String,
    pub verified_at: Option<DateTime<Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogFile {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogAttestation {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
    pub statement: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogPublicKey {
    pub algorithm: String,
    pub key_id: String,
    pub public_key: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPolicy {
    pub kind: String,
    pub subject: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAuditEvent {
    pub sequence: u64,
    pub action: String,
    pub subject: String,
    pub reason: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CatalogLogEntry {
    pub sequence: u64,
    pub module: String,
    pub version: String,
    pub checksum: String,
    pub commit_sha: String,
    pub tree_id: String,
    pub tag_id: String,
    pub provider: SourceProvider,
    pub repository_id: i64,
    pub attestation_key_id: String,
    pub attestation_signature: String,
    pub previous_hash: String,
    pub record_hash: String,
    pub published_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<u64>,
}

pub fn canonical_version(input: &str) -> Result<String> {
    let value = input.strip_prefix('v').unwrap_or(input);
    let parsed = match semver::Version::parse(value) {
        Ok(v) => Ok(v),
        Err(e) if value.chars().filter(|&c| c == '.').count() == 1 => {
            semver::Version::parse(&format!("{value}.0"))
                .map_err(|_| PopError::Invalid(format!("invalid semantic version `{input}`: {e}")))
        }
        Err(e) => Err(PopError::Invalid(format!("invalid semantic version `{input}`: {e}"))),
    }?;
    Ok(parsed.to_string())
}

#[cfg(test)]
mod tests {
    use super::SourceProvider;

    #[test]
    fn source_provider_accepts_names_and_hosts() {
        assert_eq!(
            "github".parse::<SourceProvider>().unwrap(),
            SourceProvider::GitHub
        );
        assert_eq!(
            "gitlab.com".parse::<SourceProvider>().unwrap(),
            SourceProvider::GitLab
        );
        assert_eq!(
            "codeberg".parse::<SourceProvider>().unwrap(),
            SourceProvider::Codeberg
        );
        assert!("unknown".parse::<SourceProvider>().is_err());
    }
}
