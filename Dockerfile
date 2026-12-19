# syntax=docker/dockerfile:1
# Base images are pinned by digest. Renovate/dependabot or a deliberate manual
# update should refresh these together with Cargo.lock.
FROM rust:1.100-bookworm@sha256:e8e9a26557403bec5a37ba8b0c3f57ec0992f984ade7dee820071ab418a86b85 AS builder

WORKDIR /build
COPY Cargo.toml Cargo.lock ./
# Fetch dependencies in their own layer so source changes do not re-download
# the whole crates.io graph.
RUN cargo fetch --locked

COPY src ./src
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:777e96cf322c46bc32aca926c263624c4dc8d7cf37e2fa65ba2c7e697318ebbb

COPY --from=builder /build/target/release/acme-solver /usr/local/bin/acme-solver

EXPOSE 8443
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/acme-solver"]
