def api_ports:
  if (.ports | length) == 0 then error("API EndpointSlice has no ports") else . end
  | [.ports[] | {protocol: (.protocol // "TCP"),
                 port: (.port // error("API EndpointSlice has an unspecified port"))}]
  | unique;

# Keep each slice's addresses paired with its own backend ports.
def api_rule:
  select(.addressType == "IPv4" or .addressType == "IPv6")
  | (if .addressType == "IPv4" then "/32" else "/128" end) as $mask
  | ([.endpoints[] | select(.conditions.ready != false) | .addresses[]
      | {ipBlock: {cidr: (. + $mask)}}] | unique) as $peers
  | select($peers != [])
  | {to: $peers, ports: api_ports};

[.items[] | api_rule] | sort_by(.to, .ports)
| if length == 0 then error("no ready Kubernetes API endpoint addresses") else . end
| {
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: {
      namespace: "obsr",
      name: "obsr-kind-signer-kube-api",
      labels: {"app.kubernetes.io/managed-by": "obsr-kind"}
    },
    spec: {
      podSelector: {
        matchLabels: {
          "app.kubernetes.io/instance": $release,
          "app.kubernetes.io/part-of": "obsr"
        },
        matchExpressions: [
          {key: "app.kubernetes.io/component", operator: "In", values: ["signer", "signer-key"]}
        ]
      },
      policyTypes: ["Egress"],
      egress: .
    }
  }
