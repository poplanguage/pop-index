FROM rust:1.96-bookworm AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release -p pop-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/popserver /usr/local/bin/popserver
VOLUME ["/data"]
ENV POP_RELEASE_DATABASE_URL=sqlite:///data/releases.db?mode=rwc \
    POP_CATALOG_DATABASE_URL=sqlite:///data/catalog.db?mode=rwc \
    POP_CATALOG_SIGNING_KEY=/data/catalog-signing.key \
    POP_REQUIRE_GITHUB_SIGNATURE=false \
    POP_BLOB_DIR=/data/blobs \
    POP_PACKAGE_ARCHIVE_DIR=/data/packages \
    POP_AUDIT_INTERVAL_SECONDS=3600 \
    POP_AUDIT_BATCH_SIZE=100 \
    POP_BIND=0.0.0.0:80
EXPOSE 80
ENTRYPOINT ["popserver"]
