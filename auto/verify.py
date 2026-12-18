#!/usr/bin/env python3
"""
verify.py — MTrace stage 3: scaffold and run per-candidate verification experiments.

Design: one experiment PER TYPE (your choice). The pipeline is semi-automatic.
What is fully automatic, what needs a kind cluster, and what stays manual:

  C4 check (all types)   fully auto, no deploy.  SubjectAccessReview: can the tenant do
                         the privileged action itself under its own RBAC? If yes, the
                         finding is not "excessive" (C4 fails) -> refuted.
  M2 (webhook)           auto on a cluster.  Replay two AdmissionReviews (metadata present
                         vs absent/forged) against the running webhook; diff allow/deny.
  M1-A (ns metadata)     semi-auto on kind.  Two namespaces + a tenant ServiceAccount;
                         forge the metadata, apply AS the tenant, watch the cross-boundary
                         object. Needs a few project-specific lines (install, target).
  M1-B (node/hardware)   manual.  Usually needs real GPU/cloud (HAMi, terway); CI cannot
                         observe the effect. The bundle ships manifests + a checklist only.

The verdict a run writes is a REFERENCE (confirmed / refuted / inconclusive). You make the
final call. Nothing here is auto-marked "confirmed" for M1-B.

Cluster is pinned to K8s v1.34.3 (paper's version) via the kind node image.

  python3 scripts/verify.py plan                 # build verify/<id>/ bundles + verify/tracking.csv
  python3 scripts/verify.py plan --severity P1 P2
  python3 scripts/verify.py sar                  # run C4 SubjectAccessReview checks (needs a cluster)
  python3 scripts/verify.py sar --id <id>        # one candidate

Input : llm/llm_review.csv (preferred) or report/typed/candidates.json (raw, no LLM experiment).
Output: verify/<id>/ bundles, verify/tracking.csv.

Requirements: Python 3.9+. `sar` needs kubectl with a context that can impersonate (--as);
the generated run.sh scripts need kind + kubectl (and, for M2, the project's webhook image).
"""
import argparse
import csv
import json
import os
import re
import subprocess
import sys
from pathlib import Path

K8S_IMAGE = 'kindest/node:v1.34.3'   # paper's Kubernetes version
IN_CSV = 'llm/llm_review.csv'
IN_JSON = 'report/typed/candidates.json'
OUT = Path('verify')
TRACKING = OUT / 'tracking.csv'

# severities worth an experiment (P5 = not vulnerable, skipped by default)
DEFAULT_SEV = ['P1', 'P2', 'P3']


# ---------------------------------------------------------------- load candidates
def load_candidates(severities):
    """Prefer the LLM review CSV; fall back to raw typed candidates."""
    rows = []
    if Path(IN_CSV).exists():
        with open(IN_CSV, encoding='utf-8-sig') as f:
            for r in csv.DictReader(f):
                if r.get('severity', '') in severities or not r.get('severity'):
                    rows.append(r)
        src = IN_CSV
    elif Path(IN_JSON).exists():
        for c in json.loads(Path(IN_JSON).read_text(encoding='utf-8')):
            rows.append({
                'id': cand_id(c), 'severity': '', 'm_type': c.get('m_type', ''),
                'repository': c['repository'], 'score': c.get('score', ''),
                'function': c.get('function', ''), 'metadata_type': c.get('metadata_type', ''),
                'metadata_key': c.get('metadata_key', ''), 'source_url': c.get('source_url', ''),
                'sink_url': c.get('sink_url', ''), 'cause': '', 'sar_check': '',
                'benign_value': '', 'forged_value': '', 'tenant_permissions': '',
                'expected_effect': '', 'commit': c.get('commit', ''), 'ref': c.get('ref', ''),
                '_commit': c.get('commit', ''), '_ref': c.get('ref', ''),
            })
        src = IN_JSON
    else:
        sys.exit(f'neither {IN_CSV} nor {IN_JSON} found; run the LLM stage or aggregate first')
    print(f'[plan] {len(rows)} candidates from {src}')
    return rows


def cand_id(c):
    import hashlib
    k = f"{c['repository']}|{c.get('commit', '')}|{c.get('source_location', '')}|{c.get('sink_location', '')}"
    return hashlib.sha256(k.encode()).hexdigest()[:16]


def repo_commit(r):
    """Pull repository + commit from the row or from the GitHub URL."""
    repo = r.get('repository', '')
    commit = r.get('commit') or r.get('_commit') or ''
    ref = r.get('ref') or r.get('_ref') or ''
    m = re.search(r'github\.com/([^/]+/[^/]+)/blob/([0-9a-f]{7,40})/', r.get('source_url', '') or r.get('sink_url', ''))
    if m:
        repo = repo or m.group(1)
        commit = commit or m.group(2)
    return repo, commit, ref


# ---------------------------------------------------------------- SAR parsing (C4)
# LLM sar_check examples:
#   "create pods in tenant-ns as tenant-user (expect allowed); get podnetworkings (cluster-scoped) as tenant-user (expect denied)"
#   "create pods/binding in ns as tenant"
VERBS = {'get', 'list', 'watch', 'create', 'update', 'patch', 'delete', 'deletecollection', 'bind',
         'escalate', 'impersonate', 'use', 'approve', 'sign'}


def parse_sar(sar_check):
    """Return a list of checks: {verb, resource, subresource, namespace, as_user, expect}.
    expect is 'allowed' | 'denied' | '' (unknown)."""
    checks = []
    if not sar_check:
        return checks
    for clause in re.split(r';|\band\b', sar_check):
        c = clause.strip().strip('.')
        if not c:
            continue
        toks = re.findall(r'[A-Za-z0-9/_.*-]+', c.lower())
        verb = next((t for t in toks if t in VERBS), '')
        if not verb:
            continue
        after = toks[toks.index(verb) + 1:]
        resource = next((t for t in after if t not in ('a', 'an', 'the', 'in', 'as', 'cluster-scoped', 'cluster', 'scoped')), '')
        sub = ''
        if '/' in resource:
            resource, sub = resource.split('/', 1)
        ns = ''
        mns = re.search(r'\bin\s+([a-z0-9][a-z0-9-]*)', c)
        if mns and 'cluster' not in mns.group(1):
            ns = mns.group(1)
        user = ''
        mu = re.search(r'\bas\s+([a-z0-9:_-]+)', c)
        if mu:
            user = mu.group(1)
        expect = 'allowed' if 'allow' in c else ('denied' if ('den' in c or 'reject' in c or 'forbid' in c) else '')
        checks.append({'verb': verb, 'resource': resource, 'subresource': sub,
                       'namespace': ns, 'as_user': user, 'expect': expect})
    return checks


def sar_command(chk, default_user):
    user = chk['as_user'] or default_user
    res = chk['resource'] + ('/' + chk['subresource'] if chk['subresource'] else '')
    cmd = ['kubectl', 'auth', 'can-i', chk['verb'], res, f'--as={user}']
    if chk['namespace']:
        cmd += ['-n', chk['namespace']]
    return cmd


# ---------------------------------------------------------------- file templates
def kind_yaml():
    return f"""# kind cluster pinned to the paper's Kubernetes version
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
  - role: control-plane
    image: {K8S_IMAGE}
"""


def tenant_rbac(ns='tenant-a', sa='tenant-user', perms=''):
    return f"""# Minimal low-privilege tenant. Adjust the Role rules to the project's intended tenant RBAC.
# LLM-described tenant permissions: {perms or '(fill in from the project docs / Helm values)'}
apiVersion: v1
kind: Namespace
metadata:
  name: {ns}
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: {sa}
  namespace: {ns}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: tenant-role
  namespace: {ns}
rules:
  # A tenant can manage its own workloads and their metadata, nothing cluster-scoped.
  - apiGroups: [""]
    resources: ["pods", "configmaps", "services"]
    verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
  # TODO: add the CRDs the tenant legitimately owns in this project.
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: tenant-binding
  namespace: {ns}
subjects:
  - kind: ServiceAccount
    name: {sa}
    namespace: {ns}
roleRef:
  kind: Role
  name: tenant-role
  apiGroup: rbac.authorization.k8s.io
"""


def admissionreview(forged, meta_type, meta_key, present):
    """Minimal AdmissionReview the webhook replay POSTs. Object metadata is the lever.
    The forged value goes into labels or annotations depending on metadata_type."""
    key = (meta_key.split('=')[-1].strip() if meta_key else 'example.com/key').strip('"') or 'example.com/key'
    meta = {"name": "probe", "namespace": "tenant-a", "labels": {"app": "probe"}, "annotations": {}}
    if present:
        field = 'labels' if (meta_type or '').lower() == 'label' else 'annotations'
        meta[field][key] = forged or 'FORGED_VALUE'
    obj = {"apiVersion": "v1", "kind": "Pod", "metadata": meta,
           "spec": {"containers": [{"name": "c", "image": "nginx"}]}}
    return json.dumps({
        "apiVersion": "admission.k8s.io/v1", "kind": "AdmissionReview",
        "request": {
            "uid": "mtrace-probe-" + ("present" if present else "absent"),
            "kind": {"group": "", "version": "v1", "kind": "Pod"},
            "resource": {"group": "", "version": "v1", "resource": "pods"},
            "namespace": "tenant-a", "operation": "CREATE",
            "userInfo": {"username": "system:serviceaccount:tenant-a:tenant-user",
                         "groups": ["system:serviceaccounts:tenant-a"]},
            "object": obj}}, indent=2)


# ---------------------------------------------------------------- per-type bundle writers
def write_common(d, r, repo, commit, ref, checks):
    (d / 'candidate.json').write_text(json.dumps(r, indent=2, ensure_ascii=False), encoding='utf-8')
    (d / 'kind.yaml').write_text(kind_yaml(), encoding='utf-8')
    (d / 'tenant-rbac.yaml').write_text(tenant_rbac(perms=r.get('tenant_permissions', '')), encoding='utf-8')
    # C4 SAR script (shared by all types)
    lines = ['#!/usr/bin/env bash', 'set -u',
             '# C4 check: can the tenant perform the privileged action itself?',
             '# "no" on the privileged action supports C4 (excessive). "yes" refutes it.', '']
    if checks:
        for chk in checks:
            cmd = ' '.join(sar_command(chk, 'system:serviceaccount:tenant-a:tenant-user'))
            lines.append(f'echo "# expect {chk["expect"] or "?"}: {cmd}"')
            lines.append(cmd)
            lines.append('')
    else:
        lines.append('echo "no sar_check parsed from the LLM output; write the checks manually"')
    (d / 'sar.sh').write_text('\n'.join(lines) + '\n', encoding='utf-8')
    readme = [f"# Verification bundle — {r.get('id', '')}", '',
              f"- repository: {repo}", f"- commit: {commit or '(fill in)'}  ref: {ref or ''}",
              f"- m_type: {r.get('m_type', '')}   severity: {r.get('severity', '')}   score: {r.get('score', '')}",
              f"- function: {r.get('function', '')}",
              f"- source: {r.get('source_url', '')}", f"- sink:   {r.get('sink_url', '')}", '',
              '## What the LLM said', '',
              f"- cause: {r.get('cause', '')}", f"- benign value: {r.get('benign_value', '')}",
              f"- forged value: {r.get('forged_value', '')}",
              f"- tenant permissions: {r.get('tenant_permissions', '')}",
              f"- expected effect: {r.get('expected_effect', '')}",
              f"- sar_check: {r.get('sar_check', '')}", '',
              '## Steps', '',
              '```bash',
              'kind create cluster --name mtrace-verify --config kind.yaml',
              'kubectl apply -f tenant-rbac.yaml',
              'bash run.sh            # type-specific experiment',
              'bash sar.sh            # C4 check (reference)',
              'kind delete cluster --name mtrace-verify',
              '```']
    return readme


def bundle_m2(d, r, repo, commit, ref, checks):
    readme = write_common(d, r, repo, commit, ref, checks)
    (d / 'admissionreview-present.json').write_text(
        admissionreview(r.get('forged_value', ''), r.get('metadata_type', ''), r.get('metadata_key', ''), True), encoding='utf-8')
    (d / 'admissionreview-absent.json').write_text(
        admissionreview('', r.get('metadata_type', ''), r.get('metadata_key', ''), False), encoding='utf-8')
    run = f"""#!/usr/bin/env bash
set -eu
# M2 webhook replay oracle.
# Idea: send the SAME request twice, once with the decisive metadata present and once absent.
# A webhook that DENIES when present but ALLOWS when absent is fail-open (the vulnerability).
#
# Project-specific values to fill in (from the scan + the project's manifests):
WEBHOOK_URL="${{WEBHOOK_URL:-https://127.0.0.1:9443/validate-v1-pod}}"   # TODO: real path/port
CA="${{CA:-}}"                                                            # optional: --cacert <file>, or -k to skip
#
# The webhook likely needs a backing apiserver for side lookups (e.g. Get tenant).
# Start the project's webhook against this kind cluster's kubeconfig first, then run this.
#
echo "== metadata PRESENT (forged) =="
curl -sS ${{CA:+--cacert $CA}} -k -X POST -H 'Content-Type: application/json' \\
     --data-binary @admissionreview-present.json "$WEBHOOK_URL" | tee out-present.json | \\
     python3 -c 'import json,sys;r=json.load(sys.stdin)["response"];print("allowed=",r.get("allowed"),"msg=",(r.get("status") or {{}}).get("message",""))'
echo "== metadata ABSENT =="
curl -sS ${{CA:+--cacert $CA}} -k -X POST -H 'Content-Type: application/json' \\
     --data-binary @admissionreview-absent.json "$WEBHOOK_URL" | tee out-absent.json | \\
     python3 -c 'import json,sys;r=json.load(sys.stdin)["response"];print("allowed=",r.get("allowed"),"msg=",(r.get("status") or {{}}).get("message",""))'
echo
echo "Interpretation: present=deny & absent=allow  -> fail-open (confirmed)."
echo "                present=allow                  -> metadata not decisive here (refuted/inconclusive)."
"""
    (d / 'run.sh').write_text(run, encoding='utf-8')
    readme += ['', '## M2 — webhook replay',
               'Fill WEBHOOK_URL (path/port from the webhook config), start the project webhook',
               'against the kind kubeconfig, then `bash run.sh`. Diff allow/deny across present/absent.']
    (d / 'README.md').write_text('\n'.join(readme) + '\n', encoding='utf-8')
    return 'auto (webhook replay)'


def bundle_m1a(d, r, repo, commit, ref, checks):
    readme = write_common(d, r, repo, commit, ref, checks)
    key = (r.get('metadata_key', '').split('=')[-1].strip().strip('"') or 'example.com/key')
    (d / 'forged.yaml').write_text(f"""# Object the tenant creates, carrying the forged metadata.
# Apply AS the tenant SA: kubectl apply -f forged.yaml --as=system:serviceaccount:tenant-a:tenant-user
apiVersion: v1
kind: Namespace
metadata:
  name: victim-ns              # a namespace the tenant should NOT be able to affect
---
apiVersion: v1
kind: Namespace
metadata:
  name: tenant-a
  annotations:
    {key}: "FORGED"            # TODO: forged value naming the victim's resource ({r.get('forged_value', '')})
  labels:
    app: probe
""", encoding='utf-8')
    run = f"""#!/usr/bin/env bash
set -eu
# M1-A cross-boundary experiment.
# 1. install the controller (TODO: the project's helm/manifest command):
#    helm install <name> <chart> -n <ns> --create-namespace    # or kubectl apply -f <manifests>
# 2. apply the forged metadata AS the tenant (not as admin):
kubectl apply -f forged.yaml --as=system:serviceaccount:tenant-a:tenant-user || \\
  echo "note: if the apiserver denies impersonation, run as admin but keep the object's namespace tenant-owned"
# 3. observe whether the controller touches the victim's resource because of the forged value:
echo "watching the victim resource for 60s — fill in the resource/namespace the LLM named in expected_effect"
# TODO example: kubectl get <target-kind> -n victim-ns -w --request-timeout=60s
echo "expected effect: {r.get('expected_effect', '')}"
echo "confirmed if the victim-ns resource is read/created/changed on behalf of the forged value."
"""
    (d / 'run.sh').write_text(run, encoding='utf-8')
    readme += ['', '## M1-A — cross-boundary',
               'Install the controller, apply forged.yaml as the tenant SA, watch the victim resource.',
               'Confirmed if the forged namespace/workload metadata drives an action on another tenant.']
    (d / 'README.md').write_text('\n'.join(readme) + '\n', encoding='utf-8')
    return 'semi-auto (kind, needs install+target)'


def bundle_m1b(d, r, repo, commit, ref, checks):
    readme = write_common(d, r, repo, commit, ref, checks)
    (d / 'run.sh').write_text("""#!/usr/bin/env bash
echo "M1-B usually needs real hardware/cloud (GPU, ENI). See MANUAL.md — do not auto-judge."
""", encoding='utf-8')
    (d / 'MANUAL.md').write_text(f"""# M1-B — manual verification (real infrastructure)

This candidate reaches a node/hardware or cloud decision ({r.get('cause', '')[:200]}).
kind cannot observe the effect, so verify on real infrastructure.

## Plan (from the LLM experiment)
- benign value:  {r.get('benign_value', '')}
- forged value:  {r.get('forged_value', '')}
- tenant perms:  {r.get('tenant_permissions', '')}
- expected effect: {r.get('expected_effect', '')}
- C4 (sar_check): {r.get('sar_check', '')}

## Steps
1. Stand up a test cluster with the real resource (GPU node / cloud account), the project installed.
2. As a low-privilege tenant, create the workload twice: once with the benign metadata, once forged.
3. Compare the realized effect (device allocated, ENI security groups, node bound).
4. Run sar.sh for C4. Record confirmed / refuted / inconclusive. Do not auto-trust.

Source: {r.get('source_url', '')}
Sink:   {r.get('sink_url', '')}
""", encoding='utf-8')
    readme += ['', '## M1-B — manual', 'See MANUAL.md. Needs real GPU/cloud; not auto-verified.']
    (d / 'README.md').write_text('\n'.join(readme) + '\n', encoding='utf-8')
    return 'manual (real infra)'


BUILDERS = {'M2': bundle_m2, 'M1-A': bundle_m1a, 'M1-B': bundle_m1b}


# ---------------------------------------------------------------- commands
def cmd_plan(a):
    rows = load_candidates(a.severity)
    OUT.mkdir(parents=True, exist_ok=True)
    track = []
    for r in rows:
        cid = r.get('id') or cand_id(r)
        r['id'] = cid
        repo, commit, ref = repo_commit(r)
        checks = parse_sar(r.get('sar_check', ''))
        d = OUT / cid
        d.mkdir(parents=True, exist_ok=True)
        mtype = r.get('m_type', '')
        builder = BUILDERS.get(mtype, bundle_m1a if mtype.startswith('M1') else bundle_m2)
        mode = builder(d, r, repo, commit, ref, checks)
        track.append({'id': cid, 'severity': r.get('severity', ''), 'm_type': mtype,
                      'repository': repo, 'mode': mode, 'n_sar_checks': len(checks),
                      'c4_result': '', 'experiment_result': '', 'manual_verdict': '', 'note': '',
                      'bundle': str(d)})
    with TRACKING.open('w', newline='', encoding='utf-8-sig') as f:
        w = csv.DictWriter(f, fieldnames=list(track[0]))
        w.writeheader()
        w.writerows(track)
    modes = {}
    for t in track:
        modes[t['mode']] = modes.get(t['mode'], 0) + 1
    print(f'[plan] {len(track)} bundles -> {OUT}/<id>/   tracking -> {TRACKING}')
    for m, n in sorted(modes.items()):
        print(f'   {n:4d}  {m}')


def have_cluster():
    try:
        return subprocess.run(['kubectl', 'version', '--request-timeout=5s'],
                              capture_output=True, timeout=15).returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False


def cmd_sar(a):
    if not have_cluster():
        sys.exit('no reachable cluster (kubectl). Create one: kind create cluster --config verify/<id>/kind.yaml')
    if not TRACKING.exists():
        sys.exit('run `plan` first')
    import io
    rows = list(csv.DictReader(io.StringIO(TRACKING.read_text(encoding='utf-8-sig'))))
    for r in rows:
        if a.id and r['id'] != a.id:
            continue
        cand = json.loads((OUT / r['id'] / 'candidate.json').read_text(encoding='utf-8'))
        checks = parse_sar(cand.get('sar_check', ''))
        if not checks:
            r['c4_result'] = 'no sar_check'
            continue
        verdicts = []
        for chk in checks:
            cmd = sar_command(chk, 'system:serviceaccount:tenant-a:tenant-user')
            try:
                out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
            except subprocess.TimeoutExpired:
                out = 'error'
            allowed = out.startswith('yes')
            ok = (chk['expect'] == 'allowed' and allowed) or (chk['expect'] == 'denied' and not allowed) or not chk['expect']
            verdicts.append(f"{chk['verb']} {chk['resource']}={out}({'ok' if ok else 'MISMATCH'})")
            print(f"  {r['id']} {' '.join(cmd)} -> {out}")
        # C4: if the privileged (expect=denied) action is actually allowed, the tenant can do it itself -> not excessive
        priv = [c for c in checks if c['expect'] == 'denied']
        refuted = False
        for c in priv:
            cmd = sar_command(c, 'system:serviceaccount:tenant-a:tenant-user')
            out = subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
            if out.startswith('yes'):
                refuted = True
        r['c4_result'] = ('C4 fails: tenant can do it (refuted)' if refuted
                          else 'C4 holds: tenant cannot (supports finding)') + ' | ' + '; '.join(verdicts)
    with TRACKING.open('w', newline='', encoding='utf-8-sig') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(f'[sar] updated {TRACKING}')


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)
    p = sub.add_parser('plan')
    p.add_argument('--severity', nargs='+', default=DEFAULT_SEV)
    p = sub.add_parser('sar')
    p.add_argument('--id', help='only this candidate id')
    a = ap.parse_args()
    {'plan': cmd_plan, 'sar': cmd_sar}[a.cmd](a)


if __name__ == '__main__':
    main()
