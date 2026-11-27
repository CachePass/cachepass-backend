# syntax=docker/dockerfile:1.7
# CachePass API — multi-stage build producing a small, non-root image.

FROM rust:1.97-slim-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rustfmt.toml ./
COPY crates crates
COPY migrations migrations
COPY src src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin cachepass-backend \
 && install -D target/release/cachepass-backend /out/cachepass-backend

# Distroless: no shell, no package manager; runs as uid 65532.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /out/cachepass-backend /usr/local/bin/cachepass-backend
USER nonroot:nonroot
ENV CACHEPASS_BIND_ADDR=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=20s --retries=3 \
  CMD ["/usr/local/bin/cachepass-backend", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/cachepass-backend"]
CMD ["serve"]
