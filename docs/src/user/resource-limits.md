# Resource Limit Hierarchies

When a container sits inside a stack of platform layers (host cgroup,
platform policy, cluster node, OCI bundle), a limit declared in an inner
layer can accidentally be inherited as a *wider* value than the outer layer
declared. Youki can expand such a hierarchy into a deterministic
**layer × limit item × effective value** table and enforce a
**strictest-wins (monotonic tightening)** rule at container creation time:

- An outer layer declares a ceiling.
- An inner layer may omit an item (or one of its soft/hard fields) to inherit
  the current effective value.
- An inner layer may only keep or tighten a ceiling. A wider value is rejected
  before any container directory or cgroup is created.
- For every item the invariant `soft <= hard` is checked after each merge; a
  soft limit raised above the inherited (or merged) hard limit is rejected.
- Parent links are resolved into root-to-leaf order; missing parents,
  duplicate layer ids, multiple unresolved leaves, disconnected layers and
  inheritance cycles are all reported with a precise error.

The engine lives in `libcontainer::resource_limits` and is used by the
`youki create` and `youki run` paths. Existing OCI `process.rlimits` are
always appended as the innermost compatibility layer, so a plain OCI
`config.json` without any hierarchy keeps working unchanged.

## Chain document

A chain is a JSON document. The simplest form is a bare array of layers in
root-to-leaf order:

```json
[
  {
    "id": "host",
    "limits": {
      "RLIMIT_NOFILE": { "soft": 8192, "hard": 16384 }
    }
  },
  {
    "id": "platform",
    "limits": {
      "RLIMIT_NOFILE": { "soft": 2048, "hard": 4096 }
    }
  },
  {
    "id": "container",
    "limits": {
      "RLIMIT_NOFILE": { "soft": 1024, "hard": 2048 }
    }
  }
]
```

Layers may also carry explicit `parent` links. In that form the document is an
object with an optional `target` (the innermost layer):

```json
{
  "target": "container",
  "layers": [
    { "id": "container", "parent": "platform",
      "limits": { "RLIMIT_NOFILE": { "soft": 1024, "hard": 2048 } } },
    { "id": "platform", "parent": "host",
      "limits": { "RLIMIT_NOFILE": { "soft": 2048, "hard": 4096 } } },
    { "id": "host",
      "limits": { "RLIMIT_NOFILE": { "soft": 8192, "hard": 16384 } } }
  ]
}
```

Each limit declaration has optional `soft` and `hard` fields. `u64::MAX`
represents the Linux unlimited value. A layer that omits a field inherits the
current effective field; a layer that omits the whole item inherits both.

## Inspecting the effective table

Use the standalone `youki resource-limits` command to expand and validate a
chain without creating a container:

```bash
youki resource-limits --chain chain.json
youki resource-limits --chain chain.json --format json
youki resource-limits --chain chain.json --output resource-limits.json
youki resource-limits --bundle /path/to/bundle
```

The text table has one row per `(layer, limit item)` and shows the declared
values together with the effective soft/hard values after merging. A violation
(relaxation, inconsistent soft/hard, cycle, ...) prints the detailed error and
exits with a non-zero status.

The `--bundle` mode reads the hierarchy from the
`youki.dev/resource-limit-hierarchy` OCI annotation (an inline chain JSON
string) and merges the bundle's existing `process.rlimits` as the final layer.

## Using it with `create` and `run`

Pass a chain file to the container creation path; the expanded report is
written as `resource-limits.json` inside the container state directory (or to
the path given by `--resource-limit-report`):

```bash
youki create --bundle /path/to/bundle \
  --resource-limit-chain chain.json \
  --resource-limit-report /tmp/resource-limits.json <container-id>

youki run --bundle /path/to/bundle \
  --resource-limit-chain chain.json <container-id>
```

When the chain uses `RLIMIT_*` item names, the strictest effective values are
written back into `process.rlimits` before the process is set up, so the
kernel rlimit enforcement matches the table. Generic item names (for example
cgroup-style caps) are carried in the report and table for downstream policy
integration without affecting the OCI rlimit bridge.

## Performance

Expansion is linear in the number of layers times the number of items and
allocates exactly one table row per `(layer, item)`. A 1000-layer chain with
one item expands in well under 1 ms in debug builds; a 1000-layer chain with
16 items (16 000 rows) expands in about 10 ms in debug builds. The unit test
`thousand_layer_chain_expands_within_100_milliseconds` enforces the 100 ms
budget.
