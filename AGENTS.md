# AGENTS.md

Rust cert-manager ACME DNS-01 solver for NordName. The crate is `acme-solver`
(lib `acme_solver`), a Kubernetes aggregated-API backend rather than a
conventional admission webhook.

## Commands

Run from the repo root, in this order:

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo audit
```

- No cluster, TLS certs, env vars, or network services are needed for tests;
  they use `wiremock` doubles.
- Focused tests: `cargo test --test webhook_api rate_limited` or
  `cargo test --test nordname_provider cleanup`. Unit tests are inside modules
  (`cargo test --lib config::`).
- All four commands above were verified on Rust 1.100. The Dockerfile pins
  `rust:1.100-bookworm`; do not rely on newer compiler features.
- Container build: `docker build -t cert-manager-webhook-nordname:0.2.5 .`
  (uses `cargo build --release --locked` on a distroless nonroot runtime).
- `.github/workflows/container.yaml` publishes the multi-arch image to GHCR
  and then creates a GitHub Release with generated changelog notes only when a
  `v*` tag is pushed; branch pushes and pull requests do not publish images or
  releases.
- On every version bump, commit the change and create an annotated `vX.Y.Z` tag
  for that commit (for example `git tag -a v0.2.5 -m v0.2.5`), then push the
  commit and tag so the container workflow can publish the release.
- `.github/workflows/ci.yaml` runs formatting, clippy, tests, and `cargo audit`.
- Helm chart: `charts/cert-manager-webhook-nordname`. Validate changes with
  `helm lint charts/cert-manager-webhook-nordname` and
  `helm template acme-solver charts/cert-manager-webhook-nordname --namespace cert-manager-acme-nordname`.
  The chart defaults to a standard NetworkPolicy; Cilium is opt-in via
  `networkPolicy.cilium.enabled=true`.

## Architecture

- cert-manager does not call the Service directly. The kube-apiserver proxies
  `POST /apis/{GROUP_NAME}/v1alpha1/{SOLVER_NAME}` to this process after
  removing the caller's Authorization header. It connects with its
  `front-proxy-client` certificate and sets `X-Remote-*` headers. The handler
  loads `kube-system/extension-apiserver-authentication`, the TLS listener
  verifies the proxy client certificate against `requestheader-client-ca-file`,
  `src/auth.rs` checks the certificate common name against
  `requestheader-allowed-names`, extracts the forwarded identity, and calls
  `SubjectAccessReview` (`src/auth.rs`).
- `src/webhook/` owns protocol types and routing; `src/solver.rs` owns
  provider-independent validation, DNS scope policy, and dispatch;
  `src/provider/nordname/` owns NordName HTTP details. Registrar changes belong
  behind `DnsProvider` (`src/provider/mod.rs`).
- NordName is the only shipped provider. The internal `DnsProvider` boundary
  keeps registrar code isolated; adding another would require registering it in
  `src/main.rs` and updating RBAC and the `ClusterIssuer` example.
- `cleanup` must match record **name and value** (duplicate validations for one
  name coexist); `present` must be idempotent.
- Response contract: malformed/invalid requests → 400; policy denial → 403;
  unknown group/solver → 404; auth failure → 401/403; rate limit → 429.
  Provider failures are deliberately HTTP 200 with `response.success=false`,
  because cert-manager surfaces that message on the `Challenge`.
- One replica is intentional: duplicate-present serialization is in-process.
  Adding replicas requires a distributed lock or provider-level deduplication.

## Configuration traps

- `NORDNAME_ALLOWED_ZONES` defaults to empty, which denies every challenge. The
  Deployment sets `example.com`; preserve that default, do not "fix" it in code.
- Challenge TTL is clamped to 60–3600 seconds (`MIN_TTL`/`MAX_TTL`); per-Issuer
  config may only lower it.
- TLS is required unless `ALLOW_INSECURE_HTTP=true`. The NordName API requires
  HTTPS and an exact host allowlist unless the corresponding opt-out is set.
- `rustls` is configured with the `ring` provider; the provider is installed
  explicitly in `src/main.rs`.
- NordName uses `Authorization: token <key>`. Never log the API key or TXT
  value; the `Debug` impls redact them.
- `manifests/networkpolicy.yaml` is Cilium-specific (`CiliumNetworkPolicy`),
  not a standard Kubernetes NetworkPolicy. `APIService.spec.group` must match
  `GROUP_NAME` and the Issuer `groupName`.
- The chart's Cilium DNS egress rule must allow both the upstream
  `k8s-app: kube-dns` label and the CoreDNS Helm-chart `k8s-app: coredns` label
  (used by UpCloud UKS); otherwise FQDN egress never populates its DNS cache
  and NordName API requests time out.
- The chart's Cilium policy defaults to ingress from the `kube-apiserver` and
  `host` entities. Managed control planes that proxy kube-apiserver traffic
  through an in-cluster agent (for example UpCloud UKS
  `kube-system/konnectivity-agent`) must add that agent's selector to
  `networkPolicy.cilium.ingressFromEndpoints`; `ingressFromCIDRs` renders
  `fromCIDR` peers for control planes not recognized as `kube-apiserver`.

## Security invariants

- Never make `AUTH_MODE=disabled` the default or remove the request-header
  certificate verification, allowed-name check, or SubjectAccessReview check.
  `disabled` exists only for local development. Do not authenticate webhook
  callers from an `Authorization` header: kube-apiserver strips it before
  proxying aggregated API requests.
- Keep the empty `NORDNAME_ALLOWED_ZONES` default a deny-all; do not widen it in
  code. The Deployment selects the allowed zone explicitly.
- Preserve the ACME prefix, 43-character digest, TTL, and exact-domain scope
  checks in `src/solver.rs`; they are server-side controls independent of Issuer
  config. A configured allowed domain may be a subdomain of the authoritative
  provider zone (the FQDN is checked against the allowed domain, while the
  provider still receives the authoritative `resolvedZone`).
- Do not log the API key, customer UUID, TXT value, service-account tokens,
  request bodies, or query strings. New error paths must redact/truncate like
  the NordName client and auth authorizer.
- Keep response-size caps, redirect disabling, auth response limits, and the
  response-bytes/concurrency budget. Removing them reopens memory and SSRF
  classes of bugs.
- Keep `cleanup` matching both record name and value; never delete by name
  alone.
- Keep the single-replica assumption unless a distributed lock is added.

## Repository state

- `api-nordname.yaml` is the upstream NordName API v3 specification; consult it
  before changing endpoint paths or payload fields.
- Integration tests live in `tests/`; each test crate pulls in the shared
  stateful double via `mod support;`, so `tests/support/mod.rs` is compiled per
  test binary (hence its `#![allow(dead_code)]`).
