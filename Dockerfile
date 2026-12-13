# syntax=docker/dockerfile:1
# Base images are pinned by digest. Renovate/dependabot or a deliberate manual
# update should refresh these together with Cargo.lock.
FROM rust:1.100-bookworm@sha256:544d4010f765adba2f996d292a7c7e17ba6e980e9e55752568d861fa292bd601 AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
# Fetch dependencies in their own layer so source changes do not re-download
# the whole crates.io graph.
RUN cargo fetch --locked

COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

COPY --from=builder /build/target/release/acme-solver /usr/local/bin/acme-solver

EXPOSE 8443
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/acme-solver"]
