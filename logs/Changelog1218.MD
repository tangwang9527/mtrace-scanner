# Changelog

## 2026-12-18

### Scanner (`mtrace.go`)

**Form classification**

- The form of an M1 candidate is decided by the carrier, the object whose metadata is read:
  - `M1-A`: the carrier is a Namespace.
  - `M1-B`: the carrier is another object in the tenant's namespace (a workload, Secret, ConfigMap or custom resource).
  - `M1-?`: the carrier kind cannot be resolved statically (a generic interface such as `client.Object` or `Unstructured`, or an unknown type). Stage 2 resolves these.
  - `out-of-scope`: the carrier is cluster-scoped (for example Node or ClusterRole). An ordinary tenant cannot write it, so C1 fails. These candidates stay in the output with the score lowered by 1, so the exclusion can be counted.
- Previously only Namespace and workload kinds had a form. Every other carrier became `M1-?`.
- Set `MTRACE_FORM=legacy` to use the old rule.

**New output fields**

- `carrier_class`: `namespace | workload | namespaced | custom | cluster | generic | unknown`
- `carrier_scope`: `namespaced | cluster | unknown`. The scope of a custom resource is read from the CRD manifests in the repository.

**Type inference**

- Resolves the declared types of struct fields, for example `h.secrets.Get(...)` and `infra.meta.GetLabels()`.
- Maps cache, lister and client types to their object kind, for example `SecretCache` to `Secret` and `PodList` to `Pod`.
- Resolves slice and map element types, for example `pods[i]` and `map[string]*v1.Secret`.
- `x.DeepCopy()` keeps the kind of `x`. A reassignment no longer overwrites a type that is already known.
- Records the result type of any helper function. A name that is shared by functions with different result types is marked ambiguous and ignored.
- Uses the parameter position that a helper reads metadata from to fill in the carrier kind. A kind that is already resolved is kept.
- Logger, Recorder, Scheme and similar helper objects are no longer treated as carriers.
- Adds more client-go accessors (Secrets, ConfigMaps, Services, Nodes, ...).

**Other**

- Skips the `tests/` directory.

**Effect on 6 repositories** (istio, rancher, cert-manager, k3s, consul, kubeflow)

| | before | after |
|---|---:|---:|
| candidates | 283 | 278 (the 5 removed were in `tests/`) |
| M1-A | 10 | 10 |
| M1-B | 12 | 160 |
| M1-? | 242 | 69 |
| out-of-scope | – | 20 |
| M2 | 19 | 19 |

- Apart from `tests/`, every sink found before is still found.
- No kind that was resolved before became unknown. 10 wrong kinds were corrected.
- The new M1-B candidates are not additional findings. They are earlier `M1-?` candidates whose carrier now has a form.

### LLM stage (`llm/llm_assess.py`)

- The API key is read only from the `ANTHROPIC_API_KEY` environment variable. The script no longer holds a key.
- Reads both `report/typed/` and `report/unresolved/`. `M1-?` candidates are now assessed; before, they were silently skipped.
- For `M1-?` candidates, the model also reports `source_kind`, which is mapped to a form with the same rule as the scanner (`resolved_form` column).
- `carrier_class` and `carrier_scope` are included in the evidence package and in the review CSV.
- A `LIKELY_SAFE` verdict with missing or invalid citations, or with no failed condition, is downgraded to `UNKNOWN` and is no longer hidden in P5.
- Citations must point inside the checkout, and line ranges are checked at both ends.
- Each result records a hash of the model settings and the exact prompt variant. Cached results from another configuration are ignored instead of being mixed in.
- `llm_summary.json` reports funnel counts (input, type filter, score filter, deduplication, kept by the LLM, marked safe), truncated answers, and parameters the API rejected.
- RBAC rules that mention the candidate's resource type are placed first, so truncation drops unrelated rules.
- Notes are added when the answer is truncated at `max_tokens` or the evidence is truncated.
- File reads are cached, which speeds up large repositories.
- `LIMIT` defaults to `0` (all candidates).

### Batch pipeline (`scripts/batch.py`)

- Failure messages include the command's stderr, and a timeout is reported as such.
- Timeouts are increased: fetch to 300 s, scan to 600 s.
- `summary.json` adds candidate counts by form and score, carrier class counts for M1, and the number of cluster-scoped carriers.
- The CSV and HTML reports include `carrier_class` and `carrier_scope`.

### Documentation (`README.md`)

- Corrected the sampling description: the model's default sampling with effort `medium` is used, not temperature 0.
- Documented `carrier_class`, `carrier_scope` and the form rule.

### Known limitations

- Helper summaries and result types are keyed by the short function name, so functions with the same name in different packages can be confused.
- `M1-?` remains for carriers passed as generic interfaces; their kind is only known at the call site.
