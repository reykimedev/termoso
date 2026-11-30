# syntax=docker/dockerfile:1.7
#
# One image: the API server plus the built web cabinet (served on `/`).
#
#   server ─┐
#   wasm ───┴─> web ──> runtime (distroless)

ARG WASM_PACK_VERSION=0.15.0
# CI builds the binaries and the web cabinet on the runner, where its Rust cache survives between
# runs (.github/actions/server-prebuilt), and passes SERVER_STAGE=server-prebuilt and WEB_STAGE=web-prebuilt; a plain `docker build` compiles
# everything here.
ARG SERVER_STAGE=server
ARG WEB_STAGE=web

# ── labterm-crypto → WebAssembly for the browser ─────────────────────────────
FROM rust:1-bookworm AS wasm
ARG WASM_PACK_VERSION
WORKDIR /src
RUN rustup target add wasm32-unknown-unknown
RUN set -eu; \
    arch="$(uname -m)"; \
    case "$arch" in \
      x86_64)  sum=c09f971ecaed9a2efc80fdcea7a00ef6b53c7fadc8c57d1f61b53a6aa66b668a ;; \
      aarch64) sum=e17ef0806381c3a0acb9c9ddad643a49facaa5a2ecf657a421d4d8f3357a24b7 ;; \
      *) echo "unsupported build arch: $arch" >&2; exit 1 ;; \
    esac; \
    name="wasm-pack-v${WASM_PACK_VERSION}-${arch}-unknown-linux-musl"; \
    curl -fsSLo /tmp/wp.tgz "https://github.com/wasm-bindgen/wasm-pack/releases/download/v${WASM_PACK_VERSION}/${name}.tar.gz"; \
    echo "${sum}  /tmp/wp.tgz" | sha256sum -c -; \
    tar -xzf /tmp/wp.tgz -C /tmp; \
    install -m 0755 "/tmp/${name}/wasm-pack" /usr/local/bin/wasm-pack; \
    rm -rf /tmp/wp.tgz "/tmp/${name}"
COPY Cargo.toml Cargo.lock ./
# wasm-bindgen at the lockfile's version, built here: wasm-pack would otherwise download a
# prebuilt one, and the aarch64 build of 0.2.130 needs a newer glibc than bookworm has.
RUN --mount=type=cache,id=cargo-registry-wasm,target=/usr/local/cargo/registry \
    v="$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/version = |"/, ""); print; exit }' Cargo.lock)" \
 && cargo install wasm-bindgen-cli --locked --version "$v"
COPY crates ./crates
COPY plugins ./plugins
COPY apps/desktop/src-tauri ./apps/desktop/src-tauri
RUN --mount=type=cache,id=cargo-registry-wasm,target=/usr/local/cargo/registry \
    --mount=type=cache,id=target-wasm,target=/src/target \
    wasm-pack build crates/labterm-wasm --release --target web \
      --out-dir /out/pkg --out-name labterm_wasm

# ── web cabinet (Vite) ───────────────────────────────────────────────────────
FROM node:22-bookworm-slim AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN --mount=type=cache,target=/root/.npm npm ci --no-audit --no-fund
COPY web ./
COPY --from=wasm /out/pkg ./src/crypto/pkg
RUN npm run build

# ── API server ───────────────────────────────────────────────────────────────
FROM rust:1-bookworm AS server
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY plugins ./plugins
COPY apps/desktop/src-tauri ./apps/desktop/src-tauri
RUN --mount=type=cache,id=cargo-registry-server,target=/usr/local/cargo/registry \
    --mount=type=cache,id=target-server,target=/src/target \
    cargo build --release --locked -p labterm-server \
    && cp target/release/labterm-server /labterm-server

# ── prebuilt by CI (only used when selected above) ──────────────────────────
FROM scratch AS server-prebuilt
COPY deploy/prebuilt/labterm-server /labterm-server
FROM scratch AS web-prebuilt
COPY deploy/prebuilt/web /web/dist
FROM ${SERVER_STAGE} AS server-out
FROM ${WEB_STAGE} AS web-out

# ── runtime ──────────────────────────────────────────────────────────────────
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=server-out /labterm-server /usr/local/bin/labterm-server
COPY --from=web-out /web/dist /app/web
ENV LABTERM_BIND=0.0.0.0:8080 \
    LABTERM_WEB_DIR=/app/web
EXPOSE 8080
USER nonroot
ENTRYPOINT ["/usr/local/bin/labterm-server"]
