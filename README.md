# mtrace-scanner

A static and semantic analysis tool for detecting high-privilege vulnerabilities and boundary violations caused by untrusted metadata in Kubernetes controllers and operators.

## Directory Structure

```text
mtrace-scanner/
├── .github/
│   └── workflows/
│       ├── scan.yml          # Single-project scanning workflow
│       └── batch-scan.yml    # Sharded batch scanning workflow (supports 1000+ repos)
├── config/
│   └── repositories.json     # Target repository list for batch scanning
├── scripts/
│   └── batch.py              # Sharding, scanning orchestration, aggregation, and reporting
└── mtrace.go                 # Core detector implementation
```






## MTrace LLM Prompts

Prompts used by the semantic-assessment stage of MTrace. Each candidate produced by `mtrace-scanner` is sent as one request: **system prompt + evidence package + task prompt**, and the model must reply in the **output format** below. We use temperature None.

Verdicts only rank candidates for the dynamic oracle; they are never treated as final.

## 1. System prompt

Sent once per request. Defines the vulnerability conditions C1–C4 and the rules the model must follow.

```text
You are a Kubernetes security analyst. You review one code location at a
time in an open-source Kubernetes component written in Go.

Background. In a shared cluster, each tenant can create and patch objects in
its own namespace, including their labels, annotations, owner references,
and names. RBAC does not protect individual metadata keys. Some privileged
components read such metadata and use it to choose a target or to make a
decision. This is a vulnerability only if ALL of the following hold:
  C1 Writable : a low-privilege tenant can write the value;
  C2 Decisive : the value decides which object is selected or which
                decision is taken;
  C3 Unchecked: no check on the path ties the value to the authority of its
                writer (ownership, same cluster/project/tenant, or the
                identity of the component that should produce it);
  C4 Excessive: the resulting action is one the tenant could not perform
                with its own RBAC permissions.
Crossing a namespace boundary is NOT enough. Many components act across
namespaces by design. Only an action that exceeds the writer's authority
counts.

Rules.
1. Use only the evidence you are given. Cite file:line for every claim.
   A claim without a citation will be discarded.
2. Do not assume a check exists because of a function or variable name
   (e.g. "validate", "authorized"). Report a check only if you can see what
   it compares.
3. If the evidence is not enough to decide a question, say "insufficient
   evidence" for that question. Do not guess.
4. Your verdict ranks this candidate for a later dynamic experiment. It is
   not a final judgment. Prefer UNKNOWN over a confident wrong answer.
```

## 2. Evidence package template

Filled per candidate. The `candidate` object is the mtrace-scanner output record; the other blocks are added by the driver.

```xml
<evidence>
<candidate>
{
  "repository": "<owner>/<repo>", "ref": "<tag or branch>",
  "commit": "<sha>",
  "m_type": "M1-A | M1-B | M1-?",
  "pattern": "metadata selects resource (lookup key/selector)
              | metadata reaches mutation",
  "metadata_type": "Label | Annotation | OwnerReference | Name",
  "metadata_key": "<key, if indexed>",
  "resource_type": "<inferred kind, e.g. Namespace, Pod>",
  "function": "<Receiver.Method>",
  "source_location": "<path>:<line>", "source_expr": "<expr>",
  "sink_location": "<path>:<line>",   "sink_expr": "<expr>",
  "score": <int>
}
</candidate>

<function_source path="<path>" lines="<start>-<end>">
... full source of the enclosing function, with line numbers ...
</function_source>

<callers>   ... direct callers, with line numbers ...   </callers>
<callees>   ... functions called on the source-to-sink path ... </callees>

<rbac>
... ClusterRoles / Roles bound to the component's service account,
    from the project's manifests or Helm chart ...
</rbac>

<metadata_docs>
... every place in the repository (code comments, docs, CRD descriptions,
    other writers) that mentions the metadata key ...
</metadata_docs>
</evidence>
```

## 3. Task prompt

Asks six questions in reasoning order, then a verdict and, if needed, an experiment for the dynamic oracle.

```text
Analyze the candidate in <evidence>. Answer each question with citations.

Q1 Who CAN write this value? Which object carries it, and can an ordinary
   tenant create or patch that object (and set this key) under default RBAC?
Q2 Who SHOULD write this value? According to the code, comments, and docs,
   which user or component is meant to produce it (e.g. a project admin, the
   scheduler, the component itself)?
Q3 What does the component do with the value? Name the privileged operation
   it reaches, the resource it touches, and the permission in <rbac> that
   allows it.
Q4 Which checks on the path tie the value to its writer? For each check,
   quote the comparison. If there is none, say so.
Q5 Is there a branch, default, or fallback that skips those checks
   (e.g. when the value is empty, malformed, or from an older format)?
Q6 If a tenant forged the value, what exactly would happen? Name the
   observable effect (object read/created/changed, device allocated) and
   whether the tenant could do the same thing directly.

Then decide:
  LIKELY_VULNERABLE  C1, C2, C3 hold on the evidence and Q6 describes an
                     action the tenant could not perform itself.
  LIKELY_SAFE        At least one of C1-C4 clearly fails on the evidence
                     (cite which).
  UNKNOWN            Anything else, including insufficient evidence.

If the verdict is LIKELY_VULNERABLE or UNKNOWN, describe an experiment:
the benign value, the forged value, the tenant permissions needed, and the
effect to observe.
```

## 4. Required output format

The model must answer in this JSON. Responses that do not parse, or claims without a `file:line` citation, are recorded as `UNKNOWN`.

```json
{
  "form": "M1-A | M1-B | not applicable",
  "answers": {
    "Q1_can_write":      {"answer": "...", "evidence": ["<path>:<line>"]},
    "Q2_should_write":   {"answer": "...", "evidence": ["..."]},
    "Q3_privileged_use": {"answer": "...", "evidence": ["..."]},
    "Q4_checks":         {"answer": "...", "evidence": ["..."]},
    "Q5_bypass":         {"answer": "...", "evidence": ["..."]},
    "Q6_effect":         {"answer": "...", "evidence": ["..."]}
  },
  "conditions": {"C1": "holds|fails|unknown", "C2": "...",
                 "C3": "...", "C4": "..."},
  "verdict": "LIKELY_VULNERABLE | LIKELY_SAFE | UNKNOWN",
  "experiment": {
    "benign_value": "...", "forged_value": "...",
    "tenant_permissions": "...", "expected_effect": "...",
    "sar_check": "<verb> <resource> in <namespace> as <tenant>"
  }
}
```
