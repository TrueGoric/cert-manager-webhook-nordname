# cert-manager-webhook-nordname Helm chart

Helm chart for the NordName cert-manager ACME DNS-01 webhook solver.

## Install

The chart requires cert-manager and an existing Secret containing the NordName
API key.

```sh
kubectl create namespace cert-manager-acme-nordname
kubectl label namespace cert-manager-acme-nordname \
  pod-security.kubernetes.io/enforce=restricted \
  pod-security.kubernetes.io/audit=restricted \
  pod-security.kubernetes.io/warn=restricted
kubectl -n cert-manager-acme-nordname create secret generic nordname-api-key \
  --from-literal=api-key='<your-nordname-api-key>'

helm upgrade --install acme-solver . \
  --namespace cert-manager-acme-nordname \
  --set config.groupName=acme.example.com \
  --set config.allowedZones[0]=example.com
```

## Network policies

The chart works on clusters without Cilium:

- By default it installs a standard Kubernetes `NetworkPolicy` that restricts
  ingress to the webhook port. Set `networkPolicy.ingress.from` to a list of
  `NetworkPolicyPeer` objects to narrow the sources.
- Set `networkPolicy.cilium.enabled=true` on Cilium clusters. This replaces the
  standard policy with `CiliumNetworkPolicy` resources that restrict ingress to
  the kube-apiserver/host entities and restrict NordName egress by FQDN. DNS
  egress allows both the upstream `k8s-app=kube-dns` and CoreDNS Helm-chart
  `k8s-app=coredns` labels in `kube-system`.
  Managed control planes that proxy kube-apiserver traffic through an in-cluster
  agent (for example UpCloud UKS `kube-system/konnectivity-agent`) also need
  that agent allowed via `networkPolicy.cilium.ingressFromEndpoints`;
  `networkPolicy.cilium.ingressFromCIDRs` adds control-plane CIDR peers when the
  API server is not recognized as the `kube-apiserver` entity.
- Set `networkPolicy.enabled=false` to install no policy.

## Key values

| Value | Default |
| --- | --- |
| `image.repository` | `ghcr.io/truegoric/cert-manager-webhook-nordname` |
| `image.tag` | `.Chart.AppVersion` |
| `image.digest` | empty (digest takes precedence over tag) |
| `config.groupName` | `acme.example.com` |
| `config.allowedZones` | `[example.com]` |
| `nordname.existingSecret` | `nordname-api-key` |
| `nordname.secretKey` | `api-key` |
| `rbac.certManagerServiceAccount.namespace` | `cert-manager` |
| `networkPolicy.enabled` | `true` |
| `networkPolicy.cilium.enabled` | `false` |
| `networkPolicy.cilium.ingressFromEndpoints` | `[]` |
| `networkPolicy.cilium.ingressFromCIDRs` | `[]` |
| `certificate.create` | `true` |
| `apiservice.create` | `true` |

See `values.yaml` for the full configuration and
[the repository README](https://github.com/TrueGoric/cert-manager-webhook-nordname)
for deployment and troubleshooting guidance.
