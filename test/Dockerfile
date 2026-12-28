# Compiles the BPF programs and runs the live tests. From the repository root:
#   docker build -t whouses-test test
#   docker run --rm --privileged -v "$PWD:/src" whouses-test go generate ./tlsprobe
#   docker run --rm --privileged -v "$PWD:/src" whouses-test go test ./...
FROM rust:1-slim-bookworm AS rustls
WORKDIR /client
COPY rustls .
RUN cargo build --release --locked

FROM golang:1.27-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev python3-requests curl \
 && rm -rf /var/lib/apt/lists/*
# The official Node build links OpenSSL statically, which Debian's does not.
COPY --from=node:24-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=rustls /client/target/release/rustls-client /usr/local/bin/rustls-client
ENV WHOUSES_TEST_BPF=1
WORKDIR /src
