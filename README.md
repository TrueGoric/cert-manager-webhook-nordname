# cert-manager-webhook-nordname

A [cert-manager](https://cert-manager.io/) ACME DNS-01 webhook solver for
[NordName](https://www.nordname.fi/) DNS, written in Rust. It presents and
cleans up the `_acme-challenge` TXT record through the NordName DNS API.

Source: <https://github.com/TrueGoric/cert-manager-webhook-nordname>

## Features

- DNS-01 solving through the NordName v3 API.
- Kubernetes-native authorization: the kube-apiserver proxy client
  certificate and forwarded identity headers are verified, then authorized
  with `SubjectAccessReview`.
- Server-side DNS scope policy: exact domain allowlist, `_acme-challenge` name
  prefix, ACME digest validation, and a TTL cap.
- Idempotent record handling, including wildcard and apex challenges that share
  the same TXT record name.
- TLS serving with automatic certificate reload and graceful shutdown.
- Wiremock-based integration tests; no cluster or network access required.

## How cert-manager finds the solver

cert-manager does **not** call the webhook Service directly. It creates a
Kubernetes `ChallengePayload` against an aggregated API group; the
kube-apiserver authorizes the call and proxies it to this Service over TLS:

```text
cert-manager controller
        │  POST /apis/acme.example.com/v1alpha1/nordname
        ▼
kube-apiserver (aggregation, authentication, RBAC)
        │  HTTPS, APIService + injected CA
        ▼
webhook Deployment ──► NordName API ──► _acme-challenge TXT
```

The wire format is cert-manager's
[`ChallengePayload`](https://github.com/cert-manager/cert-manager/blob/master/pkg/acme/webhook/apis/acme/v1alpha1/types.go).
The solver answers `POST` at the path above. `response.success` reports the
result; NordName API failures are returned as HTTP 200 with
`response.success=false` and `response.status.message`, which is what
cert-manager surfaces on the `Challenge` resource.

## Deploy with Helm

Prerequisites:

- A Kubernetes cluster with cert-manager installed.
- Helm 3 or newer.
- A NordName API key.
- A DNS zone hosted by NordName.

Create the namespace and the API-key Secret, then install the chart:

```sh
kubectl create namespace cert-manager-acme-nordname
kubectl label namespace cert-manager-acme-nordname \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted
kubectl -n cert-manager-acme-nordname create secret generic nordname-api-key \
  --from-literal=api-key='<your-nordname-api-key>'

helm upgrade --install acme-solver charts/cert-manager-webhook-nordname \
  --namespace cert-manager-acme-nordname \
  --set config.groupName=acme.example.com \
  --set config.allowedZones[0]=example.com
```

The chart defaults to the published image
`ghcr.io/truegoric/cert-manager-webhook-nordname` with `appVersion` as the tag.
If that tag has not been published yet, pass `--set image.tag=<published-tag>`.
For production, pin the image with `--set image.digest=sha256:...`; the digest
takes precedence over the tag. Override `image.repository` if you use a fork.

Key values:

| Value | Default | Meaning |
| --- | --- | --- |
| `config.groupName` | `acme.example.com` | Aggregated API group and Issuer `groupName` |
| `config.allowedZones` | `[example.com]` | Zones the solver may modify |
| `nordname.existingSecret` | `nordname-api-key` | Secret containing the NordName API key |
| `nordname.secretKey` | `api-key` | Key inside that Secret |
| `rbac.certManagerServiceAccount.namespace` | `cert-manager` | Namespace of the cert-manager controller service account |
| `networkPolicy.enabled` | `true` | Installs a network policy |
| `networkPolicy.cilium.enabled` | `false` | Replaces the standard policy with CiliumNetworkPolicies |
| `networkPolicy.cilium.ingressFromEndpoints` | `[]` | Additional Cilium endpoint selectors allowed to reach the webhook port |
| `networkPolicy.cilium.ingressFromCIDRs` | `[]` | Additional CIDR peers allowed to reach the webhook port |

The default policy is a portable Kubernetes `NetworkPolicy` that restricts
ingress to the webhook port, so the chart works on clusters without Cilium. For
Cilium clusters, enable the optional policy to restrict ingress to the
kube-apiserver and host entities and to restrict NordName egress by FQDN:

```sh
helm upgrade --install acme-solver charts/cert-manager-webhook-nordname \
  --namespace cert-manager-acme-nordname \
  --set config.groupName=acme.example.com \
  --set config.allowedZones[0]=example.com \
  --set networkPolicy.cilium.enabled=true
```

When the cluster’s managed control plane proxies kube-apiserver requests through
an in-cluster agent, add that agent’s endpoint selector to
`networkPolicy.cilium.ingressFromEndpoints` (or use `ingressFromCIDRs` when the
API server is not recognized as the `kube-apiserver` entity). For example, on
UpCloud UKS where the kube-apiserver uses `kube-system/konnectivity-agent`:

```yaml
networkPolicy:
  cilium:
    enabled: true
    ingressFromEndpoints:
      - matchLabels:
          io.kubernetes.pod.namespace: kube-system
          umami.upcloud.com/app: konnectivity-agent
```

See `charts/cert-manager-webhook-nordname/values.yaml` for the full set of
tuning options.

Check the rollout:

```sh
kubectl -n cert-manager-acme-nordname get deploy,pod,svc,certificate
kubectl get apiservice v1alpha1.acme.example.com
kubectl -n cert-manager-acme-nordname logs -l app.kubernetes.io/instance=acme-solver -f
```

The APIService should report `Available=True` once the serving certificate is
issued and cainjector has injected it into the APIService `caBundle`.

## Deploy with Kustomize

The raw manifests in `manifests/` are the reference for the Helm chart and can
still be applied directly. They ship with `acme.example.com` as the API group
and `example.com` as the allowed zone. If you change either, update the
Deployment, APIService, RBAC, and Issuer together.

```sh
kubectl apply -f manifests/namespace.yaml
kubectl -n cert-manager-acme-nordname create secret generic nordname-api-key \
  --from-literal=api-key='<your-nordname-api-key>'

# For a fork, point the Deployment at your image first:
sed -i 's|ghcr.io/truegoric/|ghcr.io/your-user/|' manifests/deployment.yaml

kubectl apply -k manifests
```

`manifests/networkpolicy.yaml` is a CiliumNetworkPolicy. On clusters without
Cilium, remove it from `manifests/kustomization.yaml` or replace it with an
equivalent standard `NetworkPolicy`.

## Configuration

All configuration is through environment variables. The Deployment manifest and
the Helm chart contain production-oriented defaults.

| Variable | Default | Meaning |
| --- | --- | --- |
| `GROUP_NAME` | `acme.example.com` | Aggregated API group; must match `APIService.spec.group` and the Issuer `groupName` |
| `SOLVER_NAME` | `nordname` | API resource and Issuer `solverName` |
| `AUTH_MODE` | `kubernetes` | `kubernetes` enables request-header certificate/identity verification and SAR; `disabled` is local-development only |
| `KUBERNETES_API_URL` | derived | In-cluster API URL override; must be HTTPS |
| `KUBERNETES_CA_FILE` | service-account CA | Kubernetes API CA bundle |
| `KUBERNETES_TOKEN_FILE` | service-account token | Token used to read `extension-apiserver-authentication` and call SubjectAccessReview |
| `BIND_ADDR` | `0.0.0.0:8443` | Listen address |
| `TLS_CERT_FILE` / `TLS_KEY_FILE` | unset | Serving certificate; required unless `ALLOW_INSECURE_HTTP=true` |
| `ALLOW_INSECURE_HTTP` | `false` | Allow plaintext serving for local development only |
| `NORDNAME_API_KEY` | required | NordName API key |
| `NORDNAME_API_KEY_FILE` | unset | Read the key from a file instead of the environment |
| `NORDNAME_API_URL` | `https://api.nordname.fi/api/v3` | API base URL; HTTPS is required unless `NORDNAME_ALLOW_INSECURE_HTTP=true` |
| `NORDNAME_ALLOWED_HOSTS` | `api.nordname.fi,api.ote.nordname.fi` | Exact API host allowlist |
| `NORDNAME_ALLOW_INSECURE_HTTP` | `false` | Allow an HTTP NordName API URL for local development only |
| `NORDNAME_ALLOWED_ZONES` | empty | Exact DNS domains the solver may modify; a challenge FQDN must be inside one of them. An entry may be a subdomain of the authoritative provider zone. Empty denies every challenge; the Deployment sets `example.com` |
| `NORDNAME_REQUIRE_ACME_PREFIX` | `true` | Require the record name to be `_acme-challenge` or `_acme-challenge.*` |
| `NORDNAME_VALIDATE_ACME_VALUE` | `true` | Require a 43-character base64url ACME digest |
| `NORDNAME_CUSTOMER_UUID` | unset | Optional `X-Customer-UUID` header for multi-customer accounts |
| `NORDNAME_TTL` | `3600` | Default TTL; per-Issuer overrides are capped at 3600 |
| `NORDNAME_HTTP_TIMEOUT_SECS` | `10` | Per-attempt NordName request timeout |
| `NORDNAME_MAX_RETRIES` | `2` | Retries for idempotent GET/DELETE requests |
| `NORDNAME_RETRY_BASE_MS` | `200` | Exponential backoff base (capped at 5s, plus jitter) |
| `NORDNAME_MAX_CONCURRENT` | `8` | Maximum concurrent challenge operations |
| `NORDNAME_REQUEST_TIMEOUT_SECS` | `30` | Total challenge-processing deadline |
| `NORDNAME_RATE_LIMIT_PER_MINUTE` | `60` | Global challenge rate limit |
| `NORDNAME_MAX_RESPONSE_BYTES` | `4194304` | Maximum NordName response body |
| `NORDNAME_MAX_ZONE_RECORDS` | `10000` | Maximum records accepted from a zone listing |
| `RUST_LOG` | `info` | `tracing` filter |

`NORDNAME_MAX_RESPONSE_BYTES × NORDNAME_MAX_CONCURRENT` is capped at 128 MiB so
a configuration change cannot let in-flight responses exhaust the container
memory limit.

The NordName API uses `Authorization: token <key>`, as documented by the
upstream lego provider. The client calls:

- `GET  /domain/{zone}/get_dns_zone`
- `POST /domain/{zone}/add_dns_record?name=&type=TXT&ttl=&content=`
- `DELETE /domain/{zone}/delete_dns_record?id=`

`resolvedFQDN` and `resolvedZone` come from cert-manager, which resolves the
authoritative zone (including delegated `_acme-challenge` CNAMEs when
`cnameStrategy: Follow` is configured). The solver derives the relative record
name from them and rejects a mismatch instead of guessing. The zone must be
hosted by NordName's DNS: the API edits records in a NordName zone and returns
`404` for zones it does not serve.

## Authorization and DNS scope

The challenge endpoint is protected twice:

1. The optional CiliumNetworkPolicy allows ingress only from the kube-apiserver
   (and kubelet probes from the host entity), plus any explicitly configured
   `networkPolicy.cilium.ingressFromEndpoints`/`ingressFromCIDRs` peers. Managed
   control planes that proxy kube-apiserver requests through an in-cluster agent
   (for example UpCloud UKS `kube-system/konnectivity-agent`) must allow that
   agent here, or the aggregated APIService will time out. It also restricts
   egress to the kube-apiserver, cluster DNS, and the NordName API FQDN.
2. kube-apiserver authenticates the caller, removes the original credentials,
   and proxies the request with the caller identity in `X-Remote-*` headers.
   kube-apiserver presents its `front-proxy-client` TLS client certificate.
   The solver loads `kube-system/extension-apiserver-authentication`, verifies
   the client certificate chain against `requestheader-client-ca-file`, checks
   its common name against `requestheader-allowed-names`, and only then trusts
   the forwarded headers. It then checks `create` on the solver resource with
   `SubjectAccessReview`. A direct caller without a verified proxy
   certificate, or a caller that lacks RBAC permission, is rejected. In
   particular, the raw `Authorization` header is not forwarded by
   kube-apiserver and must not be used for webhook authentication.

The webhook service account can read only the
`kube-system/extension-apiserver-authentication` ConfigMap and has `create` on
`subjectaccessreviews`; it does not read Secrets or call TokenReview.

Independently of cert-manager Issuer selectors, the solver enforces:

- an exact domain allowlist (`NORDNAME_ALLOWED_ZONES`), default deny; the
  challenge record FQDN must be inside an allowed domain, which may be a
  subdomain of the authoritative DNS zone (for example
  `internal.example.com` inside `example.com`);
- an ACME challenge name prefix (`_acme-challenge`), default on;
- a 43-character base64url ACME digest, default on;
- a TTL cap of 3600 seconds.

These controls mean a caller that can create its own `Issuer` still cannot
widen the set of zones or record names the solver will change.

## Security

- Keep `AUTH_MODE=kubernetes` in any cluster that accepts untrusted workloads.
  `disabled` bypasses request-header certificate verification, identity
  extraction, and SubjectAccessReview.
- The solver never logs the NordName API key, customer UUID, TXT values,
  bearer tokens, request bodies, or query strings. NordName error details are
  redacted and truncated; Kubernetes auth error bodies are not logged.
- Kubernetes API and NordName responses are size-capped, redirects are disabled,
  and the HTTP server enforces HTTP/1 header-read and request timeouts.
- The bundled manifests run with the `restricted` Pod Security Standard. Helm
  users should label the release namespace as shown in the deployment section.
  The pod runs as non-root with a read-only root filesystem, no Linux
  capabilities, and a `RuntimeDefault` seccomp profile.
- Report vulnerabilities using the process in [SECURITY.md](SECURITY.md).

## Logging

`RUST_LOG` defaults to `info`. At that level the solver logs startup
configuration, challenge lifecycle, authorization denials, provider retries,
record creation/deletion, certificate reloads, and status/latency for `/apis/`
requests. Set `RUST_LOG=debug` for Kubernetes auth call timings, NordName
endpoint timings, zone record counts, match counts, and health/readiness
request logs.

Logs redact or omit secrets: the API key, customer UUID, TXT values, bearer
tokens, request bodies, and query strings never appear. NordName error details
are redacted and truncated, transport failures are reduced to a safe error
kind, and control characters are escaped. Do not add secrets to new log fields
or error messages. Third-party HTTP client debug logs are suppressed so their
request URLs cannot bypass these redaction rules; use the webhook's own debug
output instead.

For Helm, use `--set config.rustLog=debug`. For Kustomize, set
`RUST_LOG=debug` in `manifests/deployment.yaml`.

## Certificate policy

- The solver serving `Certificate` is self-signed, has a lifetime of
  **168 hours (7 days)**, renews 48 hours before expiry, and uses
  **ECDSA P-384**.
- cert-manager writes the same certificate to `ca.crt`; cainjector injects it
  into the APIService `caBundle`. There is no separate CA key to protect or
  rotate.
- The solver reloads the serving certificate within 30 seconds of the mounted
  Secret changing.

## NordName integration

NordName is the only shipped DNS provider. Its HTTP client, retry policy, and
record matching live in `src/provider/nordname/`; the webhook and challenge
policy layers stay independent of the registrar implementation.

## Build and test

```sh
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo audit
```

The test suite covers:

- protocol decoding, action aliases and failure responses,
- FQDN/zone normalisation, apex and wildcard-shaped names, invalid values,
- NordName request construction, auth header and query encoding,
- idempotent present, exact-value cleanup, multiple values for one name,
- missing-zone cleanup, authentication errors, retryable 5xx and non-retryable 4xx,
- concurrent duplicate presents within one process,
- request-header certificate/identity verification and SubjectAccessReview outcomes,
- zone allowlist, ACME prefix, digest-value and TTL policy enforcement,
- rate limiting, response-size caps and log sanitisation,
- the full webhook path against a stateful NordName API double.

## Container image

The GitHub Actions workflow in `.github/workflows/container.yaml` builds and
publishes the image to GitHub Container Registry only when a `v*` tag is
pushed, then creates a GitHub Release for that tag with changelog generated
from the commit history. Branch pushes and pull requests do not publish images
or releases.

This repository publishes the image as
`ghcr.io/truegoric/cert-manager-webhook-nordname`. The Helm chart uses that
repository by default. Manual build:

```sh
docker build -t ghcr.io/truegoric/cert-manager-webhook-nordname:0.2.5 .
docker push ghcr.io/truegoric/cert-manager-webhook-nordname:0.2.5
```

The Dockerfile pins base images by digest and runs as a distroless non-root
user.

## Issuer configuration

See `examples/clusterissuer.yaml`. The important fields are `groupName` and
`solverName`:

```yaml
solvers:
  - selector:
      dnsZones:
        - example.com
    dns01:
      webhook:
        groupName: acme.example.com
        solverName: nordname
        config:
          ttl: 3600
```

`ttl` is optional. Everything under `config` is passed to the webhook; the
current implementation only reads `ttl`. Credentials are deliberately **not**
passed through the Issuer: they stay in the Deployment's mounted Secret.

## Operational notes

- **Single replica.** Duplicate `present` calls are serialised with per-record
  in-process locks. Running more replicas would need a distributed lock or a
  provider-level deduplication guarantee.
- **Restart-safe cleanup.** The solver does not remember record IDs. It lists
  the zone and deletes by name plus value, so a restart between present and
  cleanup is safe.
- **Wildcard certificates.** A wildcard and its apex produce two TXT records
  with the same name and different values. Cleanup matches only its own value.
- **TTL.** 3600 seconds is the maximum accepted for a challenge record. Lower
  TTLs can be configured, but the authoritative nameservers may reject values
  below their minimum.
- **DNS propagation.** cert-manager performs its own DNS01 self-check. If
  NordName uses a different authoritative nameserver set than the delegated
  zone, check `resolvedZone` in the webhook logs.
- **API egress.** If you change `NORDNAME_API_URL` or `NORDNAME_ALLOWED_HOSTS`,
  update the Cilium `toFQDNs` egress rule in `manifests/networkpolicy.yaml`, or
  `networkPolicy.cilium.nordnameHosts` in the Helm chart, to the same hostname.
  The Cilium DNS egress rule allows both `k8s-app: kube-dns` and
  `k8s-app: coredns` in `kube-system`, covering upstream CoreDNS manifests and
  Helm-based CoreDNS distributions such as UpCloud UKS.
- **Kubernetes API access.** The pod mounts a service account token solely to
  read `kube-system/extension-apiserver-authentication` and call
  SubjectAccessReview. It has no permission to read Secrets or modify other
  resources.
- **Short-lived TLS.** The self-signed serving certificate is valid for seven
  days and renews 48 hours before expiry. cainjector and the solver both react
  to the Secret update; the solver reloads within 30 seconds.
- **Pod Security.** The Deployment is compatible with the `restricted` Pod
  Security Standard.
- **One account per deployment.** The NordName key and optional
  `NORDNAME_CUSTOMER_UUID` are process-wide. To use several NordName accounts,
  run a second Deployment under a different API group and solver name, or
  extend the provider config to fetch a per-Issuer Secret reference.

## Troubleshooting

```sh
# Is the aggregation healthy?
kubectl get apiservice v1alpha1.acme.example.com -o yaml

# Did cert-manager get an RBAC denial?
kubectl -n cert-manager logs deploy/cert-manager | grep -i challenge

# Challenge state and reason
kubectl get challenges -A
kubectl describe challenge -n <namespace> <name>

# Webhook logs (never log the API key or TXT value)
kubectl -n cert-manager-acme-nordname logs -l app.kubernetes.io/instance=acme-solver -f
```

A `404` from the aggregated API usually means the `APIService` name/group and
the Issuer `groupName` do not match. A TLS error means cainjector has not
injected the serving certificate or the certificate does not include the
Service DNS names. A `401` from the webhook means the request did not arrive
over a verified kube-apiserver proxy client certificate or lacked the
request-header identity; check the `extension-apiserver-authentication`
ConfigMap and the solver's `extension-apiserver-authentication-reader`
RoleBinding in `kube-system`. A `403` means SubjectAccessReview denied
`create` on the solver resource. Check the `acme-solver:nordname`
ClusterRoleBinding and the cert-manager service account. A `401`/`403` from
NordName is reported as a credentials error; rotate `nordname-api-key` and
restart the Deployment.

If every challenge is rejected with “no allowed DNS zones are configured”,
check that the Deployment still sets `NORDNAME_ALLOWED_ZONES` to the zone you
host at NordName.

## Layout

| Path | Purpose |
| --- | --- |
| `src/webhook/` | ChallengePayload types, authenticated challenge handler, discovery and health endpoints |
| `src/auth.rs` | Request-header proxy certificate/identity checks + SubjectAccessReview authorization |
| `src/solver.rs` | Provider-independent validation, DNS scope policy and dispatch |
| `src/rate_limit.rs` | Global challenge rate limiter |
| `src/logging.rs` | Log injection sanitisation |
| `src/provider/` | `DnsProvider` trait, registry, and the NordName implementation |
| `src/provider/nordname/` | NordName HTTP client, retry policy and record matching |
| `src/config.rs` | Environment configuration |
| `src/server.rs` | TLS serving, certificate reload and graceful shutdown |
| `tests/` | Wiremock integration tests and the stateful NordName API double |
| `manifests/` | Reference Kustomize deployment, RBAC, TLS bootstrap, APIService, CiliumNetworkPolicy |
| `charts/cert-manager-webhook-nordname/` | Helm chart; standard NetworkPolicy by default, optional Cilium policy |
| `examples/` | Example `ClusterIssuer` and `Certificate` (not applied by Kustomize or Helm) |
| `api-nordname.yaml` | The NordName API v3 specification used for this client |
| `.github/workflows/` | CI checks and multi-arch container publishing |
| `SECURITY.md` | Vulnerability reporting and deployment hardening guidance |

## Contributing

Issues and pull requests are welcome. Run the format, lint, test, and audit
commands above before submitting a change.

## License

[MIT](LICENSE)
