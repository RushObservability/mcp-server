# Build a static-ish release binary, then copy it into a minimal non-root image.
FROM rust:1.88-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY src ./src
COPY contracts ./contracts
RUN cargo build --locked --release && strip target/release/rush-mcp

FROM cgr.dev/chainguard/glibc-dynamic:latest@sha256:1b4cf2ab0f4b5757fa656026cc2aec75a823fd535f22aca7dc55249ffc3ed4d2
COPY --from=build --chown=65532:65532 /src/target/release/rush-mcp /usr/local/bin/rush-mcp
USER 65532:65532
# stdio by default; use `--transport http --listen 0.0.0.0:8090` for HTTP.
ENTRYPOINT ["/usr/local/bin/rush-mcp"]
