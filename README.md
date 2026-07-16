# Pop Language Index Server

One HTTP service for Pop releases and the Pop package catalog. Built with Rust and Tokio.

## What It Does

| Service | Purpose |
| --- | --- |
| Releases | Mirrors binaries from `poplanguage/pop` and `poplanguage/popup` only. |
| Catalog | Indexes tagged Pop repositories from GitHub, GitLab, or Codeberg. |

Release files support byte ranges, SHA-256, `ETag`, and long-lived caching. Catalog versions are immutable and receive a Go-style `h1:` checksum.

Startup sync checks releases from newest to oldest and stops at the first complete local release. Later syncs only download new work.

## Run

```sh
GITHUB_TOKEN=github_token GITLAB_TOKEN=gitlab_token CODEBERG_TOKEN=codeberg_token \
  cargo run -p pop-server --release
```

The server listens on `http://localhost:80` and stores data in `data/`.

Open `http://localhost/releases` for the human-readable release audit page.

## Releases

Pop is the default product, so no repository name is required.

```sh
# List stable Pop and Popup releases
curl http://localhost/v1/releases

# Get the latest stable release
curl http://localhost/v1/releases/latest

# Get a toolchain-friendly manifest
curl http://localhost/v1/releases/latest/manifest

# Get a specific version
curl http://localhost/v1/releases/1.2.3/manifest

# Get a release channel
curl http://localhost/v1/releases/channels/beta/manifest
```

The release list is cross-product and stable-only by default. Use `?product=pop` or `?product=popup` to narrow it, and `?prerelease=true` to include preview channels. Product-specific routes default to Pop. `/v1/releases/latest` prefers stable but returns the newest prerelease when no stable release exists. A manifest includes release notes and every published archive with target OS, architecture, format, size, local URL, SHA-256, integrity, and availability.

Example manifest response:

```json
{
  "schema_version": "1",
  "product": "pop",
  "repository": "poplanguage/pop",
  "version": "1.2.3",
  "tag": "v1.2.3",
  "channel": "stable",
  "published_at": "2026-07-16T12:00:00Z",
  "notes": {
    "markdown": "Release notes",
    "html": "<p>Release notes</p>"
  },
  "artifacts": [{
    "id": 123,
    "name": "pop-linux-x86_64.tar.gz",
    "target": { "os": "linux", "arch": "x86_64" },
    "archive_format": "tar.gz",
    "size": 1048576,
    "sha256": "0123456789abcdef...",
    "integrity": "sha256-ASNFZ4mrze8=",
    "available": true,
    "upstream_available": true,
    "url": "/v1/releases/1.2.3/artifacts/123/pop-linux-x86_64.tar.gz",
    "supports_byte_ranges": true
  }]
}
```

Download URLs include the release version:

```sh
# Full file
curl -O http://localhost/v1/releases/1.2.3/artifacts/123/pop-linux-x86_64.tar.gz

# Last byte or a resumed range
curl -H 'Range: bytes=-1' \
  http://localhost/v1/releases/1.2.3/artifacts/123/pop-linux-x86_64.tar.gz
```

Every blob response includes `Digest`, `ETag`, `X-Checksum-Sha256`, and `Accept-Ranges: bytes`. Files live at `data/blobs/{product}/{version}/{filename}`.

## Catalog

A catalog entry must reference a semantic-version tag. The repository must contain a root `bubble.toml` and at least one `.pop` file.

```sh
# Index a version from an explicit provider
curl -X PUT http://localhost/v1/packages/github/owner/repository/1.2.3
curl -X PUT http://localhost/v1/packages/gitlab/owner/repository/1.2.3
curl -X PUT http://localhost/v1/packages/codeberg/owner/repository/1.2.3

# List versions, read metadata, or get its checksum
curl http://localhost/v1/packages/gitlab/owner/repository
curl http://localhost/v1/packages/gitlab/owner/repository/1.2.3
curl http://localhost/v1/packages/gitlab/owner/repository/1.2.3/sum

# Search and verify publication history
curl 'http://localhost/v1/packages?q=repository'
curl 'http://localhost/v1/catalog/log?after=0&limit=100'
```

Provider names are `github`, `gitlab`, and `codeberg`. Package routes always include the provider. The canonical module name includes the forge host, such as `gitlab.com/owner/repository`, so repositories on different forges never collide.

The JSON indexing route accepts the provider separately:

```sh
curl -X POST -H 'content-type: application/json' \
  -d '{"provider":"codeberg","spec":"owner/repository@1.2.3"}' \
  http://localhost/v1/packages
```

### What Indexing Does

For `PUT /v1/packages/{provider}/owner/repository/1.2.3`:

1. Validates `owner/repository` and semantic version `1.2.3`.
2. Searches only exact Git tags: `1.2.3`, then `v1.2.3`. Branches and the default branch are never accepted.
3. Reads `refs/tags/{tag}` and peels annotated tag objects until it reaches a commit.
4. Records the provider, stable repository and owner IDs, tag identity, commit SHA, tree identity, and signature results.
5. Downloads the provider archive by commit SHA, not by a mutable branch or tag name.
6. Rejects unsafe paths, duplicate files, invalid `bubble.toml`, oversized archives, or repositories without `.pop` files.
7. Calculates the archive SHA-256, each package-file SHA-256, and the canonical `h1:` checksum.
8. Resolves the tag and repository identity again. Any change during indexing aborts the request.
9. Stores the recovery archive atomically, signs the provenance with Ed25519, and publishes metadata plus the log entry in one SQLite transaction.

If the version is already indexed, the server performs the same verification. An exact match returns the existing immutable record. A changed tag, commit, tree, archive, checksum, repository ID, or owner ID returns `409 Conflict` and keeps the original record.

### Git Objects

| Field | Meaning |
| --- | --- |
| `provider` | `github`, `gitlab`, or `codeberg`. |
| `repository_id` | Stable provider repository identity; detects deletion and name reuse. |
| `owner_id` | Stable owner or namespace identity; detects transfer. |
| `tag_id` | Provider tag identity pinned during indexing; rechecked after archive download. |
| `commit_sha` | Commit reached after peeling the tag. This is the source revision. |
| `tree_id` | Git tree SHA on GitHub/Codeberg; deterministic indexed-content tree digest on GitLab. |

### Checksums

| Field | Covers |
| --- | --- |
| `provenance.files[].sha256` | One root `bubble.toml` or `.pop` file. |
| `checksum` | Go-style `h1:` checksum over sorted package paths and file hashes. |
| `archive_sha256` | Exact retained GitHub recovery archive. |
| `attestation.signature` | Module, version, provider IDs, tag, commit, tree, `h1`, signature status, and archive hash. |
| `record_hash` | One entry in the append-only hash-chained catalog log. |

### Index Results

| Result | Meaning |
| --- | --- |
| `201 Created` | Version indexed, or an existing version verified as identical. |
| `400 Bad Request` | Invalid version, manifest, archive, path, or required signature. |
| `404 Not Found` | Repository or semantic-version tag does not exist. |
| `409 Conflict` | Published identity or content changed. The original remains active. |
| `502 Bad Gateway` | The selected provider failed before a safe result could be produced. Nothing is published. |

The source archive is inspected, attested, and retained under `data/packages/`. After publication, the same version cannot resolve to a different commit or checksum.

Every package response includes:

- Provider, repository, and owner IDs, preventing cross-forge collision and name takeover.
- Exact tag object, commit, and tree SHAs.
- Archive SHA-256, `h1:` checksum, and SHA-256 for each indexed file.
- Provider tag/commit signature status when exposed by that forge.
- An Ed25519 attestation covering the complete package identity.

Example package response:

```json
{
  "module": "github.com/owner/repository",
  "version": "1.2.3",
  "tag": "v1.2.3",
  "commit_sha": "8f4c...",
  "checksum": "h1:base64-checksum",
  "pop_files": ["src/main.pop"],
  "provenance": {
    "provider": "github",
    "repository_id": 123456,
    "owner_id": 789,
    "owner_login": "owner",
    "tag_id": "e21a...",
    "tree_id": "60ba...",
    "archive_sha256": "4b7f...",
    "tag_signature": null,
    "commit_signature": { "verified": true, "reason": "valid", "verified_at": null },
    "commit_author": { "id": 789, "login": "owner" },
    "commit_committer": { "id": 789, "login": "owner" },
    "files": [{ "path": "src/main.pop", "size": 420, "sha256": "84af..." }]
  },
  "attestation": {
    "algorithm": "ed25519",
    "key_id": "ab12...",
    "public_key": "base64-public-key",
    "statement": "pop-catalog-attestation-v1\n...",
    "signature": "base64-signature"
  },
  "recovery": {
    "available": true,
    "size": 8192,
    "sha256": "4b7f...",
    "url": "/v1/packages/github/owner/repository/1.2.3/source.tar.gz"
  },
  "upstream": { "status": "available", "last_checked_at": "2026-07-16T12:00:00Z", "unavailable_since": null }
}
```

```sh
# Pin this key ID in clients, then verify package attestations
curl http://localhost/v1/security/catalog-key

# The compact sum response also returns provenance in X-Pop-* headers
curl -i http://localhost/v1/packages/owner/repository/1.2.3/sum
```

Back up `data/catalog-signing.key`; changing it changes the catalog trust root. Set `POP_REQUIRE_SOURCE_SIGNATURE=true` to require a signature recognized by the selected forge. GitLab does not link REST commit authors to stable account IDs, so its untrusted-user rule is rejected explicitly; use a package or owner ban instead.

## Admin API

Set one secret containing exactly 64 bytes. A 32-byte random value encoded as hex is convenient:

```sh
export POP_ADMIN_API_KEY="$(openssl rand -hex 32)"
cargo run -p pop-server --release
```

Every admin request requires `x-api-key`. If the variable is absent, all admin routes are disabled. Responses use `Cache-Control: no-store`, and every change is written to the audit log.

```sh
# Inspect active policies and audit events
curl -H "x-api-key: $POP_ADMIN_API_KEY" http://localhost/v1/admin/policies
curl -H "x-api-key: $POP_ADMIN_API_KEY" 'http://localhost/v1/admin/audit?after=0&limit=100'

# Ban or unban one package (the provider is always explicit)
curl -X PUT -H "x-api-key: $POP_ADMIN_API_KEY" -H 'content-type: application/json' \
  -d '{"reason":"malicious source"}' http://localhost/v1/admin/packages/codeberg/owner/repository/ban
curl -X DELETE -H "x-api-key: $POP_ADMIN_API_KEY" \
  'http://localhost/v1/admin/packages/codeberg/owner/repository/ban?reason=reviewed'

# Ban a repository owner, using a login or stable provider ID
curl -X PUT -H "x-api-key: $POP_ADMIN_API_KEY" -H 'content-type: application/json' \
  -d '{"reason":"compromised account"}' http://localhost/v1/admin/authors/gitlab/123456/ban

# Reject packages whose pinned commit author or committer is this user
curl -X PUT -H "x-api-key: $POP_ADMIN_API_KEY" -H 'content-type: application/json' \
  -d '{"reason":"untrusted commits"}' http://localhost/v1/admin/users/codeberg/123456/untrusted

# Hide and later restore an official release; retained files are never deleted
curl -X DELETE -H "x-api-key: $POP_ADMIN_API_KEY" -H 'content-type: application/json' \
  -d '{"reason":"security incident"}' http://localhost/v1/admin/releases/pop/1.2.3
curl -X PUT -H "x-api-key: $POP_ADMIN_API_KEY" -H 'content-type: application/json' \
  -d '{"reason":"incident resolved"}' http://localhost/v1/admin/releases/pop/1.2.3/restore
```

Package and author bans reject new indexing and block direct access to existing entries; search omits them. Policies are provider-scoped, so equal user IDs on different forges never collide. Untrusted-user rules inspect the pinned commit's linked author and committer on GitHub and Codeberg. Use numeric IDs when possible so username changes cannot bypass a rule. A blocked request returns `403` with `policy_blocked` and the exact reason.

## If Upstream Disappears

| Situation | Behavior |
| --- | --- |
| A Pop release is deleted | Local artifacts and metadata remain downloadable. `upstream.status` becomes `deleted`. |
| A release tag is deleted and recreated | The original GitHub release ID remains authoritative; the replacement is flagged and ignored. |
| A package repository is deleted | Its immutable record, checksums, attestation, and recovery archive remain available. |
| A package is renamed or transferred | The pinned provider IDs detect it and set `upstream.status` to `identity_changed`. |
| A tag is moved | Reindexing returns a conflict; the original commit and archive remain authoritative. |
| A source provider is temporarily unavailable | The previous status is kept; transient failures never create tombstones. |
| A local disk or database is lost | Restore the complete `data/` directory from backup. |

Audits check a bounded batch of the least-recently-checked records each hour. Nothing is automatically deleted.

## Configuration

| Variable | Default |
| --- | --- |
| `POP_BIND` | `0.0.0.0:80` |
| `POP_RELEASE_DATABASE_URL` | `sqlite://data/releases.db?mode=rwc` |
| `POP_CATALOG_DATABASE_URL` | `sqlite://data/catalog.db?mode=rwc` |
| `POP_CATALOG_SIGNING_KEY` | `data/catalog-signing.key` |
| `POP_ADMIN_API_KEY` | unset; admin API disabled; must be exactly 64 bytes |
| `POP_PACKAGE_ARCHIVE_DIR` | `data/packages` |
| `POP_REQUIRE_GITHUB_SIGNATURE` | `false` |
| `POP_REQUIRE_SOURCE_SIGNATURE` | `false`; applies to all package providers |
| `POP_BLOB_DIR` | `data/blobs` |
| `POP_SYNC_INTERVAL_SECONDS` | `900` |
| `POP_AUDIT_INTERVAL_SECONDS` | `3600` |
| `POP_AUDIT_BATCH_SIZE` | `100` |
| `GITHUB_TOKEN` | optional, recommended |
| `GITLAB_TOKEN` | optional |
| `CODEBERG_TOKEN` | optional |

## Workspace

| Crate | Responsibility |
| --- | --- |
| `pop-api` | HTTP routes and download streaming |
| `pop-domain` | Shared API models and errors |
| `pop-github` | GitHub releases plus GitHub, GitLab, and Codeberg package sources |
| `pop-security` | Package attestation signing |
| `pop-storage` | SQLite release and catalog indexes |
| `pop-server` | Configuration and Tokio runtime |

## License

MIT © Julia Klee. See [`LICENSE`](LICENSE).
