# Security Policy

## Supported versions

Security fixes are provided for the latest `0.1.x` release.

## Reporting a vulnerability

Please use GitHub's private vulnerability reporting for this repository
(**Security** tab → **Report a vulnerability**). Do not open a public issue for
a suspected vulnerability.

Include the affected version, a description of the impact, reproduction steps,
and any suggested mitigation. You can expect an acknowledgement and a
coordinated disclosure timeline.

## Deployment hardening

- Keep `AUTH_MODE=kubernetes`; `disabled` is for local development only.
- Restrict `NORDNAME_ALLOWED_ZONES` to the zones you host at NordName.
- Keep `NORDNAME_REQUIRE_ACME_PREFIX=true` and
  `NORDNAME_VALIDATE_ACME_VALUE=true`.
- Pin the container image by digest in production.
- Run a single replica unless you add distributed locking for duplicate
  `present` calls.
- Apply the bundled `CiliumNetworkPolicy`, or an equivalent policy for your CNI,
  so only the kube-apiserver (and, on managed clusters that proxy aggregated API
  traffic in-cluster, the trusted control-plane proxy agent) can reach the
  challenge endpoint.
