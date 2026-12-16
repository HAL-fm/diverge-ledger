# The diverge-ledger tool image: the ledger's tool server alone, a musl
# binary on Alpine. Its program is `diverge-ledger serve`.
#
# The container proxy is NOT in this image. The host injects it at run time,
# and the program touches nothing of the proxy's until a call first needs it.
#
# Build from the REPOSITORY ROOT, which is this crate (the release workflow's
# FOLDER is `.`):
#
#     podman build -f Containerfile .
#
# Digests are the ones local-llm-keyring and the unofficial Diverge images pin
# (Docker Hub); bump deliberately, in a commit of their own. Both are
# multi-platform indexes, so the same file builds linux/amd64 and linux/arm64.

# rust:1.98.0-alpine3.24: the musl toolchain is the image's default target.
FROM docker.io/library/rust:1.98.0-alpine3.24@sha256:a10e64dd139b7387337c7fbe8aca31b959b57b2fd4c8ae20a02cf1d6ea424dce AS build

# `aws-lc-sys` and `ring` compile C; build-base is the musl C toolchain.
RUN apk add --no-cache build-base

WORKDIR /build
COPY Cargo.toml Cargo.lock README.md ./
COPY src src
RUN cargo build --release --locked --bin diverge-ledger

# alpine:latest, by digest.
FROM docker.io/library/alpine@sha256:28bd5fe8b56d1bd048e5babf5b10710ebe0bae67db86916198a6eec434943f8b

COPY --from=build /build/target/release/diverge-ledger /usr/local/bin/diverge-ledger

# Where the ledger and its key live unless the `directory` argument says
# otherwise. Mount a volume here to keep them across redeploys.
RUN mkdir -p /var/lib/diverge-ledger && chmod 0700 /var/lib/diverge-ledger

# The image's arguments schema and description, read by the proxy. Copied
# from the source, so every platform ships it byte for byte.
COPY .diverge /.diverge

# The server is on the loopback, 8080 or whatever PORT names. Nothing is exposed.
ENTRYPOINT ["/usr/local/bin/diverge-ledger", "serve"]
