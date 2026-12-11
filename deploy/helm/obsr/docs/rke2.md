# RKE2: Traefik Gateway API and CloudNativePG

Use an RKE2 release with packaged Traefik **3.8 or newer** for HTTPRoute
request timeouts. Install the Gateway API Standard CRDs at a version
supported by that controller. The cluster administrator owns the RKE2
`HelmChartConfig`, Gateway, TLS Secret and CNPG Cluster.

## Separate the worker listener

This `HelmChartConfig` enables the Gateway provider and exposes a dedicated
worker TLS port. Leave the existing `websecure` settings unchanged. Allow
TCP 9443 only from the intended worker networks on your firewall/load
balancer.

```yaml
apiVersion: helm.cattle.io/v1
kind: HelmChartConfig
metadata:
  name: rke2-traefik
  namespace: kube-system
spec:
  valuesContent: |-
    providers:
      kubernetesGateway:
        enabled: true
    ports:
      obsr-grpc:
        port: 9443
        hostPort: 9443
        exposedPort: 9443
        expose:
          default: true
        transport:
          respondingTimeouts:
            readTimeout: 0s
            writeTimeout: 0s
```

Use the GatewayClass installed by the Traefik release (adjust
`gatewayClassName` if yours differs) and put `obsr-tls` in `kube-system`.
Label the OBSR namespace `obsr.dev/gateway-access=true`. The certificate
must cover the route hostnames, including the separate `worker` hostname.

```yaml
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: obsr
  namespace: kube-system
spec:
  gatewayClassName: traefik
  listeners:
    - name: obsr-web
      protocol: HTTPS
      port: 8443 # Match the existing Traefik websecure entryPoint port.
      allowedRoutes:
        kinds:
          - kind: HTTPRoute
        namespaces:
          from: Selector
          selector:
            matchLabels:
              obsr.dev/gateway-access: "true"
      tls:
        mode: Terminate
        certificateRefs:
          - name: obsr-tls
    - name: obsr-worker
      protocol: HTTPS
      port: 9443
      hostname: worker.build.example.org
      allowedRoutes:
        kinds:
          - kind: GRPCRoute
        namespaces:
          from: Selector
          selector:
            matchLabels:
              obsr.dev/gateway-access: "true"
      tls:
        mode: Terminate
        certificateRefs:
          - name: obsr-tls
```

Set Helm `global.domain: build.example.org`. For both
`routing.gateway.parentRefs` and `routing.gateway.grpcParentRefs`, set
`name: obsr` and `namespace: kube-system`; use `sectionName: obsr-web` for
HTTP and `sectionName: obsr-worker` for gRPC. Advertise the worker endpoint
with `:9443`. If the data plane uses different Pod labels from the RKE2
defaults, set `networkPolicy.gatewayFrom` explicitly.

## Provision PostgreSQL separately

With the CNPG operator already installed, create this example in the Helm
release namespace. Choose your supported PostgreSQL major and a suitable
replicated StorageClass. Configure backup and recovery separately.

```yaml
apiVersion: postgresql.cnpg.io/v1
kind: Cluster
metadata:
  name: obsr-pg
  namespace: obsr
spec:
  instances: 2
  bootstrap:
    initdb:
      database: obsr
      owner: obsr
  storage:
    size: 20Gi
```

Use the `<cluster>-rw` Service hostname in `database.url`; the hostname
must match a server certificate SAN. Do not include a password or TLS
query parameters in the URL:

```yaml
database:
  url: postgresql://obsr@obsr-pg-rw.obsr.svc.cluster.local/obsr
  existingSecret: obsr-pg-app
  passwordKey: password
  tls:
    caSecret: obsr-pg-ca
```

Adjust the hostname if your cluster uses a different DNS suffix.
The chart reads the password from the app Secret and configures `verify-full`
with the CA from the CA Secret. For optional egress policies, allow TCP 5432
only to Pods labeled `cnpg.io/cluster: obsr-pg` in the database namespace,
and allow DNS.

For example, this grants database access to the API only. Add DNS, OIDC,
Valkey and other required flows before enabling egress isolation:

```yaml
networkPolicy:
  egress:
    enabled: true
  allow:
    api:
      egress:
        - to:
            - podSelector:
                matchLabels:
                  cnpg.io/cluster: obsr-pg
          ports:
            - protocol: TCP
              port: 5432
```

## Provision Valkey or Redis separately

Provide a TLS-enabled endpoint and create its password Secret and, for a
private CA, its PEM CA Secret in the OBSR release namespace. For example:

```yaml
redis:
  url: rediss://valkey.cache.svc.cluster.local:6380/0
  username: obsr
  existingSecret: obsr-valkey-auth
  tls:
    caSecret: obsr-valkey-ca
```

Use the TLS listener port from your Valkey deployment. The Service DNS
name in the URL must match a DNS SAN on the server certificate. Keep
credentials out of the URL: the password comes from the `password` key and
the CA from `ca.crt` by default. Omit `redis.username` when using the default
ACL user. If using a certificate trusted by the OBSR image, omit
`redis.tls.caSecret`.

If you enable egress isolation, allow DNS and the Redis service's TCP
listener (6380 in this example) from each component that needs Redis. For
example, in `networkPolicy.allow.scheduler.egress`, use a peer combining a
`namespaceSelector` for `cache` with a `podSelector` for the Valkey Pods.
If you also isolate ingress to the Redis Pods, allow matching traffic there.

Under the CIS profile, keep the OBSR control plane under the restricted
Pod Security Standard. Only workers whose executor actually requires
privileges should run in a separately configured worker namespace and on
dedicated, tainted nodes. Do not relax admission for the entire cluster.
