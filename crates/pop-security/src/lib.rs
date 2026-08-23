use std::{fs, io::Write, path::Path, sync::Arc};

use base64::{Engine, engine::general_purpose::STANDARD};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use pop_domain::{CatalogAttestation, CatalogCandidate, CatalogPublicKey, PopError, Result};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

#[derive(Clone)]
pub struct CatalogSigner {
    key: Arc<SigningKey>,
}

#[derive(Clone)]
pub struct AdminKey {
    bytes: Arc<[u8; 64]>,
}

impl AdminKey {
    pub fn parse(value: &str) -> Result<Self> {
        let bytes: [u8; 64] = value
            .as_bytes()
            .try_into()
            .map_err(|_| PopError::Invalid("POP_ADMIN_API_KEY must be exactly 64 bytes".into()))?;
        Ok(Self {
            bytes: Arc::new(bytes),
        })
    }

    pub fn verify(&self, candidate: &[u8]) -> bool {
        candidate.len() == 64 && self.bytes.as_slice().ct_eq(candidate).into()
    }
}

impl CatalogSigner {
    pub fn load_or_create(path: &Path) -> Result<Self> {
        let key = if path.exists() {
            let metadata =
                fs::symlink_metadata(path).map_err(|error| PopError::Io(error.to_string()))?;
            if !metadata.file_type().is_file() || metadata.file_type().is_symlink() {
                return Err(PopError::Invalid(
                    "catalog signing key must be a regular file".into(),
                ));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if metadata.permissions().mode() & 0o777 != 0o600 {
                    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(
                        |error| {
                            PopError::Io(format!(
                                "set catalog signing key permissions to 0600: {error}"
                            ))
                        },
                    )?;
                }
            }
            let encoded =
                fs::read_to_string(path).map_err(|error| PopError::Io(error.to_string()))?;
            let bytes = STANDARD.decode(encoded.trim()).map_err(|error| {
                PopError::Invalid(format!("invalid catalog signing key: {error}"))
            })?;
            let bytes: [u8; 32] = bytes.try_into().map_err(|_| {
                PopError::Invalid("catalog signing key must contain exactly 32 bytes".into())
            })?;
            SigningKey::from_bytes(&bytes)
        } else {
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).map_err(|error| PopError::Io(error.to_string()))?;
            }
            let key = SigningKey::from_bytes(&rand::random());
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut file = options
                .open(path)
                .map_err(|error| PopError::Io(error.to_string()))?;
            file.write_all(STANDARD.encode(key.to_bytes()).as_bytes())
                .map_err(|error| PopError::Io(error.to_string()))?;
            file.sync_all()
                .map_err(|error| PopError::Io(error.to_string()))?;
            key
        };
        Ok(Self { key: Arc::new(key) })
    }

    pub fn sign(&self, candidate: &CatalogCandidate) -> CatalogAttestation {
        let statement = statement(candidate);
        let public_key = self.key.verifying_key().to_bytes();
        let signature = self.key.sign(statement.as_bytes()).to_bytes();
        CatalogAttestation {
            algorithm: "ed25519".into(),
            key_id: hex::encode(Sha256::digest(public_key)),
            public_key: STANDARD.encode(public_key),
            statement,
            signature: STANDARD.encode(signature),
        }
    }

    pub fn public_key(&self) -> CatalogPublicKey {
        let public_key = self.key.verifying_key().to_bytes();
        CatalogPublicKey {
            algorithm: "ed25519".into(),
            key_id: hex::encode(Sha256::digest(public_key)),
            public_key: STANDARD.encode(public_key),
        }
    }
}

pub fn verify_attestation(
    candidate: &CatalogCandidate,
    attestation: &CatalogAttestation,
) -> Result<()> {
    if attestation.algorithm != "ed25519" || attestation.statement != statement(candidate) {
        return Err(PopError::Invalid(
            "catalog attestation statement does not match package provenance".into(),
        ));
    }
    let public_key: [u8; 32] = STANDARD
        .decode(&attestation.public_key)
        .map_err(|_| PopError::Invalid("invalid attestation public key".into()))?
        .try_into()
        .map_err(|_| PopError::Invalid("invalid attestation public key length".into()))?;
    if attestation.key_id != hex::encode(Sha256::digest(public_key)) {
        return Err(PopError::Invalid(
            "attestation key ID does not match its public key".into(),
        ));
    }
    let signature = Signature::from_slice(
        &STANDARD
            .decode(&attestation.signature)
            .map_err(|_| PopError::Invalid("invalid attestation signature".into()))?,
    )
    .map_err(|_| PopError::Invalid("invalid attestation signature length".into()))?;
    VerifyingKey::from_bytes(&public_key)
        .map_err(|_| PopError::Invalid("invalid Ed25519 public key".into()))?
        .verify(attestation.statement.as_bytes(), &signature)
        .map_err(|_| PopError::Invalid("catalog attestation verification failed".into()))
}

fn statement(candidate: &CatalogCandidate) -> String {
    format!(
        "pop-catalog-attestation-v2\nmodule={}\nversion={}\nprovider={}\nrepository_id={}\nowner_id={}\nowner_login={}\ntag={}\ntag_object={}\ntag_verified={}\ncommit={}\ncommit_verified={}\ncommit_author={}\ncommit_committer={}\ntree={}\nh1={}\narchive_sha256={}\n",
        candidate.module,
        candidate.version,
        candidate.provenance.provider,
        candidate.provenance.repository_id,
        candidate.provenance.owner_id,
        candidate.provenance.owner_login,
        candidate.tag,
        candidate.provenance.tag_id,
        candidate
            .provenance
            .tag_signature
            .as_ref()
            .is_some_and(|signature| signature.verified),
        candidate.commit_sha,
        candidate.provenance.commit_signature.verified,
        identity_statement(candidate.provenance.commit_author.as_ref()),
        identity_statement(candidate.provenance.commit_committer.as_ref()),
        candidate.provenance.tree_id,
        candidate.checksum,
        candidate.provenance.archive_sha256,
    )
}

fn identity_statement(identity: Option<&pop_domain::SourceIdentity>) -> String {
    identity
        .map(|identity| format!("{}:{}", identity.id, identity.login.to_ascii_lowercase()))
        .unwrap_or_else(|| "none".into())
}

#[cfg(test)]
mod tests {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};
    use pop_domain::{
        CatalogCandidate, CatalogFile, CatalogProvenance, CommitSignature, SourceProvider,
    };

    use super::{AdminKey, CatalogSigner, verify_attestation};

    #[test]
    fn generated_attestations_verify() {
        let directory = tempfile::tempdir().unwrap();
        let signer = CatalogSigner::load_or_create(&directory.path().join("key")).unwrap();
        let candidate = CatalogCandidate {
            module: "owner/repository".into(),
            version: "1.2.3".into(),
            repository_url: "https://github.com/owner/repository".into(),
            tag: "v1.2.3".into(),
            commit_sha: "a".repeat(40),
            checksum: "h1:checksum".into(),
            description: None,
            bubble_toml: "name = \"example\"".into(),
            pop_files: vec!["main.pop".into()],
            provenance: CatalogProvenance {
                provider: SourceProvider::GitHub,
                repository_id: 1,
                owner_id: 2,
                owner_login: "owner".into(),
                tag_id: "b".repeat(40),
                tree_id: "c".repeat(40),
                archive_sha256: "d".repeat(64),
                tag_signature: None,
                commit_signature: CommitSignature {
                    verified: false,
                    reason: "unsigned".into(),
                    verified_at: None,
                },
                commit_author: None,
                commit_committer: None,
                files: vec![CatalogFile {
                    path: "main.pop".into(),
                    size: 3,
                    sha256: "e".repeat(64),
                }],
            },
            attestation: None,
            recovery_path: "/tmp/source.tar.gz".into(),
            recovery_size: 1,
        };
        let attestation = signer.sign(&candidate);
        let public_key: [u8; 32] = STANDARD
            .decode(&attestation.public_key)
            .unwrap()
            .try_into()
            .unwrap();
        let signature =
            Signature::from_slice(&STANDARD.decode(&attestation.signature).unwrap()).unwrap();
        VerifyingKey::from_bytes(&public_key)
            .unwrap()
            .verify(attestation.statement.as_bytes(), &signature)
            .unwrap();
        verify_attestation(&candidate, &attestation).unwrap();

        let mut tampered = candidate;
        tampered.commit_sha = "f".repeat(40);
        assert!(verify_attestation(&tampered, &attestation).is_err());
    }

    #[test]
    fn admin_keys_require_and_compare_all_64_bytes() {
        let value = "a".repeat(64);
        let key = AdminKey::parse(&value).unwrap();
        assert!(key.verify(value.as_bytes()));
        assert!(!key.verify("a".repeat(63).as_bytes()));
        assert!(!key.verify(format!("{}b", "a".repeat(63)).as_bytes()));
        assert!(AdminKey::parse("short").is_err());
    }

    #[cfg(unix)]
    #[test]
    fn existing_catalog_key_permissions_are_hardened() {
        use std::{fs, os::unix::fs::PermissionsExt};

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("key");
        fs::write(&path, STANDARD.encode([7_u8; 32])).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        CatalogSigner::load_or_create(&path).unwrap();

        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
