FROM rust:1.85-bookworm AS builder
WORKDIR /build
COPY schema.sql /build/schema.sql
COPY server /build/server
WORKDIR /build/server
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/server/target/release/holo-sync-server /usr/local/bin/holo-sync-server
ENV SYNC_BIND=0.0.0.0:8787
ENV SYNC_DB=/data/holo-sync.db
VOLUME ["/data"]
EXPOSE 8787
CMD ["holo-sync-server"]
