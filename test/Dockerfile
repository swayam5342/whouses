# Compiles the BPF programs and runs the live tests. From the repository root:
#   docker build -t whouses-test test
#   docker run --rm --privileged -v "$PWD:/src" whouses-test go generate ./tlsprobe
#   docker run --rm --privileged -v "$PWD:/src" whouses-test go test ./...
FROM rust:1-slim-bookworm AS rustls
WORKDIR /client
COPY rustls .
RUN cargo build --release --locked

# Go 1.16 passes arguments on the stack, so its programs can't be read. Go 1.22
# stands for the releases since.
FROM golang:1.16-alpine AS go116
COPY goclient /src
RUN cd /src && CGO_ENABLED=0 go build -o /goclient-go1.16 .
COPY overhead /overhead
RUN cd /overhead && CGO_ENABLED=0 go build -o /overhead-go1.16 .
FROM golang:1.22-alpine AS go122
COPY goclient /src
RUN cd /src && CGO_ENABLED=0 go build -ldflags="-s -w" -o /goclient-go1.22 .

FROM golang:1.27-bookworm
RUN apt-get update \
 && apt-get install -y --no-install-recommends clang llvm libbpf-dev python3-requests curl nginx-light openssl \
 && rm -rf /var/lib/apt/lists/*
# The official Node build links OpenSSL statically, which Debian's does not.
COPY --from=node:24-bookworm-slim /usr/local/bin/node /usr/local/bin/node
COPY --from=rustls /client/target/release/rustls-client /usr/local/bin/rustls-client
COPY --from=go116 /goclient-go1.16 /overhead-go1.16 /usr/local/bin/
COPY --from=go122 /goclient-go1.22 /usr/local/bin/
COPY goclient /tmp/goclient
COPY goxnet /tmp/goxnet
COPY overhead /tmp/overhead
# In a cgo program C code comes before Go's, which moves every Go function.
RUN cd /tmp/goclient && export CGO_ENABLED=0 \
 && go build -o /usr/local/bin/goclient . \
 && go build -ldflags="-s -w" -o /usr/local/bin/goclient-stripped . \
 && go build -buildmode=pie -ldflags="-s -w" -o /usr/local/bin/goclient-pie . \
 && (cd /tmp/goxnet && go build -o /usr/local/bin/goxnet .) \
 && (cd /tmp/overhead && go build -o /usr/local/bin/overhead .) \
 && printf 'package main\nimport "C"\n' > cgo.go && export CGO_ENABLED=1 \
 && go build -ldflags="-linkmode=external -s -w" -o /usr/local/bin/goclient-cgo . \
 && go build -buildmode=pie -ldflags="-linkmode=external -s -w" -o /usr/local/bin/goclient-cgo-pie . \
 && rm -r /tmp/goclient /tmp/goxnet /tmp/overhead
ENV WHOUSES_TEST_BPF=1
WORKDIR /src
