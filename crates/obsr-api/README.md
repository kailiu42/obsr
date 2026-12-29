# OBSR API

## Enable Project SCC policies in a deployment (RFC-0008)

Without `OBSR_API_SCC_CAPABILITIES_FILE`, the API does not allow new `observe`
or `bounded` policies. To make activation available, point this variable on
**every** API replica at the same deployment proof, on a read-only mount
controlled by the release operator. Mount the containing directory, not an
individual file pinned to an inode, so all replicas can see replacements.
The API trusts the publisher of this file; tenants and API clients must not be
able to modify it.

Before publishing or refreshing a proof:

1. Inventory **all** in-service scheduler replicas, repository shards,
   dispatchers, publishers and other roles that read or write private SCC views.
   Use stable, distinct IDs within each role group. Include all architectures
   and all traffic-serving replicas, including any older ones during a rollout.
2. Confirm each scheduler build supports side-effect-free `observe`. To offer
   `bounded`, also confirm each scheduler supports bounded execution. Record
   only verified support; neither a healthy process nor its advertised version
   alone is a substitute for checking the release that is actually running.
3. For `bounded`, run `StorageClient::check_scc_readiness` against each
   repository shard (the authenticated `GET /v1/scc/readiness` on the shard).
   Record the actual status and **all** values of `x-obsr-scc-scheduler`.
   Only `204` and exactly one value `1` count. A response from a shared load
   balancer does not establish coverage. Confirm each dispatcher, publisher
   and other relevant replica enforces private-view isolation.

The following is an example inventory format, not evidence for a real
deployment. Write your measured inventory as `checked-inventory.json`.

```json
{
  "version": 1,
  "deployment": "release-42",
  "schedulers": {
    "expected": ["scheduler-x86_64-0"],
    "reports": [{"id":"scheduler-x86_64-0","deployment":"release-42","evidence":{"observe":true,"bounded":true}}]
  },
  "repository_shards": {
    "expected": ["repo-0"],
    "reports": [{"id":"repo-0","deployment":"release-42","evidence":{"status":204,"scheduler_headers":["1"]}}]
  },
  "dispatchers": {
    "expected": ["dispatcher-0"],
    "reports": [{"id":"dispatcher-0","deployment":"release-42","evidence":{"private_view_isolation":true}}]
  },
  "publishers": {
    "expected": ["publisher-0"],
    "reports": [{"id":"publisher-0","deployment":"release-42","evidence":{"private_view_isolation":true}}]
  },
  "other_isolation": {"expected": [], "reports": []}
}
```

For observe-only activation, only the scheduler group is needed. For bounded
activation, include every group; `other_isolation` may be explicitly empty if
the verified inventory has no other isolation roles. Missing, duplicate,
unexpected or cross-deployment IDs cannot prove coverage. The API does not
activate `rpm-interface-v1`.

After checking the live inventory, stamp the proof with Unix seconds and
publish it atomically on the same filesystem. For example, from the publishing
side of a mount, using a directory whose access is restricted to the release
operator and API readers:

```sh
set -eu
proof=/srv/obsr-proof/capabilities.json
tmp=$(mktemp "${proof}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
issued=$(date +%s)
jq --argjson issued "$issued" \
  '. + {issued_at: $issued, expires_at: ($issued + 180)}' \
  checked-inventory.json > "$tmp"
chmod 0444 "$tmp"
mv -f "$tmp" "$proof"
```

The file must be regular, at most 256 KiB, and valid for no more than five
minutes. Keep publisher and API clocks in sync. Refresh only after rechecking
the live deployment; failed or expired reads never reuse a previous proof.
Publishing the file does not change any Project. Use an explicit policy write
with the current ETag to activate an eligible Project.

**Before changing membership, rolling out mixed versions, or downgrading:**
stop refreshing and withdraw the file on all API replicas. Confirm all
replicas reject new activation and drain requests that could have read the
old proof, including requests waiting on a Project write lock. Existing
policies remain in effect on withdrawal. Explicitly move affected Projects to
`legacy` or reset them, and finish RFC-0008 private-candidate isolation and
disposition before rolling back any role that enforces it. Republish only
after checking the new complete serving inventory.
