# Multi-stage Dockerfile for building Hyperion from source (`docker build -t hyperion .`).
FROM oven/bun:1-slim AS ui-builder
WORKDIR /src/ui
COPY ui/package.json ui/bun.lock ./
RUN bun install --frozen-lockfile
COPY ui/ ./
RUN bun run build

FROM rust:1.89-bookworm AS rust-builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY vendor ./vendor
COPY --from=ui-builder /src/ui/dist ./ui/dist
RUN cargo build --release --locked --bin hyperion

FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --create-home --uid 10001 hyperion

COPY --from=rust-builder /src/target/release/hyperion /usr/local/bin/hyperion
RUN ln -s /usr/local/bin/hyperion /usr/local/bin/hyp

USER hyperion
WORKDIR /home/hyperion
ENV HYPERION_DATA_DIR=/home/hyperion/.hyperion

EXPOSE 8787 8788
ENTRYPOINT ["/usr/local/bin/hyperion"]
CMD ["gateway", "--listen", "0.0.0.0:8787"]
