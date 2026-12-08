
#!/usr/bin/env python3
"""
discover.py — collect, screen and classify candidate projects for MTrace.

Pipeline
  1. collect  : candidates from the CNCF landscape + GitHub search (+ optional seed list)
  2. screen   : shallow-clone each candidate and run lightweight static checks
  3. export   : write config/repositories.json for `scripts/batch.py`

  python3 scripts/discover.py all                # collect + screen + export
  python3 scripts/discover.py collect            # -> data/candidates.json
  python3 scripts/discover.py screen -j 8        # -> data/screening.{json,csv}
  python3 scripts/discover.py export             # -> config/repositories.json

Screening criteria (paper, Table "screening criteria"):
  M1-A  Namespace metadata read (required)  + tenant-writable metadata
        + privilege that is cross-namespace or cluster-level
  M1-B  workload metadata read (required)   + tenant-writable metadata
        + privilege that is cluster-level or node/hardware
  M2    admission webhook that reads object metadata in its decision path

Projects are NOT excluded in advance by name or category; the category is only a
label for the report. Every exclusion is recorded with its reason.
This is a coarse, recall-oriented screen. Precise source->sink analysis is MTrace's job.

Requirements: Python 3.9+, git, PyYAML (pip install pyyaml).
Set GITHUB_TOKEN for the GitHub API (search needs it; 5000 req/h vs 60).
"""
import argparse
import csv
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path

try:
    import yaml
except ImportError:  # pragma: no cover
    sys.exit('PyYAML is required: pip install pyyaml')

# ================================================================ PyCharm 直接运行的配置
# 不要把真实 token 提交到 GitHub 仓库
GITHUB_TOKEN = ''          # 'ghp_xxx'；留空则读取环境变量 GITHUB_TOKEN

# 不带命令行参数运行时（例如在 PyCharm 中点 Run）使用这组参数：
#   第一步：只做 GitHub 搜索并统计数量（不克隆、不筛选）
PYCHARM_ARGS = ['collect', '--no-cncf', '--min-stars', '100', '--active-days', '730']
#   第二步：数量合适后，改成下面这行再运行（读取上一步的 data/candidates.json）
# PYCHARM_ARGS = ['screen', '-j', '8']
#   第三步：
# PYCHARM_ARGS = ['export']
#   或者跳过筛选，把 collect 得到的全部候选直接导出：
PYCHARM_ARGS = ['export', '--no-screen']
# ================================================================

DATA = Path('data')
CACHE = DATA / 'screen_cache'
CANDIDATES = DATA / 'candidates.json'
SCREENING_JSON = DATA / 'screening.json'
SCREENING_CSV = DATA / 'screening.csv'
REPOS_OUT = Path('config/repositories.json')

LANDSCAPE_URL = 'https://raw.githubusercontent.com/cncf/landscape/master/landscape.yml'
GITHUB_API = 'https://api.github.com'

# GitHub search queries (language:Go added automatically). Broad on purpose.
SEARCH_QUERIES = [
    'topic:kubernetes-operator', 'topic:kubernetes-controller', 'topic:k8s-operator',
    'topic:operator topic:kubernetes', 'topic:kubernetes-scheduler', 'topic:scheduler topic:kubernetes',
    'topic:admission-webhook', 'topic:admission-controller', 'topic:kubernetes-webhook',
    'topic:multi-tenancy topic:kubernetes', 'topic:device-plugin', 'topic:gpu topic:kubernetes',
    'topic:service-mesh', 'topic:gitops', 'topic:cni', 'topic:csi', 'topic:policy topic:kubernetes',
    'controller-runtime in:readme', 'kubebuilder in:readme', 'operator-sdk in:readme',
]

# ---------------------------------------------------------------- categories (labels only)
CATEGORIES = [
    ('multi-tenancy', ['multi-tenan', 'tenant', 'cluster management', 'rancher', 'virtual cluster']),
    ('scheduling', ['schedul', 'batch', 'queue', 'job management']),
    ('gpu', ['gpu', 'device plugin', 'accelerator', 'vgpu', 'nvidia', 'npu']),
    ('storage', ['storage', 'volume', 'csi', 'backup', 'ceph']),
    ('networking', ['network', 'cni', 'ingress', 'gateway', 'load balanc', 'dns', 'ebpf']),
    ('service-mesh', ['service mesh', 'mesh', 'proxy', 'sidecar']),
    ('observability', ['observab', 'monitor', 'logging', 'tracing', 'metrics', 'telemetry']),
    ('gitops', ['gitops', 'continuous delivery', 'deploy']),
    ('database', ['database', 'sql', 'postgres', 'mysql', 'redis', 'kafka', 'streaming', 'messaging']),
    ('ci-cd', ['ci/cd', 'continuous integration', 'pipeline', 'workflow', 'build']),
    ('ai-ml', ['machine learning', 'ml', 'ai ', 'inference', 'training', 'llm', 'model serving']),
    ('infrastructure', ['provision', 'infrastructure', 'cluster api', 'automation', 'configuration']),
    ('serverless', ['serverless', 'function', 'faas', 'event']),
    ('policy-security', ['policy', 'security', 'compliance', 'admission', 'secret', 'certificate', 'key management']),
    ('container-runtime', ['runtime', 'container runtime', 'sandbox']),
    ('container-registry', ['registry', 'image distribution', 'artifact']),
]


def categorize(*texts):
    blob = ' '.join(t for t in texts if t).lower()
    for name, keys in CATEGORIES:
        if any(k in blob for k in keys):
            return name
    return 'other'


# ---------------------------------------------------------------- HTTP helpers
def _get(url, token=None, accept='application/vnd.github+json'):
    headers = {'Accept': accept, 'User-Agent': 'mtrace-discover'}
    if token and 'api.github.com' in url:
        headers['Authorization'] = f'Bearer {token}'
    for attempt in range(6):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=headers), timeout=60) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (403, 429) and 'api.github.com' in url:
                reset = e.headers.get('X-RateLimit-Reset')
                retry = e.headers.get('Retry-After')
                wait = int(retry) if retry else max(5, int(reset) - int(time.time()) + 2) if reset else 30 * (attempt + 1)
                if not token and attempt == 0:
                    print('  ! GitHub API limited; set GITHUB_TOKEN', file=sys.stderr)
                print(f'  rate limited, sleeping {min(wait, 900)}s', file=sys.stderr)
                time.sleep(min(wait, 900))
                continue
            if e.code in (404, 451):
                return None
            if e.code >= 500:
                time.sleep(5 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError):
            time.sleep(5 * (attempt + 1))
    return None


def gh_json(path, token):
    raw = _get(GITHUB_API + path, token)
    return json.loads(raw) if raw else None


REPO_RE = re.compile(r'github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?(?:[#?].*)?$')


def norm_repo(url):
    m = REPO_RE.search(url or '')
    if not m or m.group(2) in ('.', '..'):
        return None
    return f'{m.group(1)}/{m.group(2)}'


# ---------------------------------------------------------------- 1. collect
def collect_cncf():
    print('[collect] CNCF landscape ...')
    raw = _get(LANDSCAPE_URL, accept='text/plain')
    if not raw:
        print('  ! could not fetch landscape.yml', file=sys.stderr)
        return {}
    doc = yaml.safe_load(raw)
    out = {}
    for cat in doc.get('landscape', []):
        for sub in cat.get('subcategories', []) or []:
            for item in sub.get('items', []) or []:
                urls = [item.get('repo_url')] + [r.get('url') for r in item.get('additional_repos', []) or []]
                for u in urls:
                    repo = norm_repo(u)
                    if not repo:
                        continue
                    out.setdefault(repo.lower(), {
                        'repository': repo, 'sources': [],
                        'cncf_project': item.get('project'),  # graduated/incubating/sandbox/None
                        'cncf_category': f"{cat.get('name')} / {sub.get('name')}",
                        'category': categorize(sub.get('name'), cat.get('name'), item.get('name')),
                    })['sources'].append('cncf')
    print(f'  {len(out)} repos')
    return out


def _search_page(query, page, token):
    time.sleep(2.1)  # search API: 30 req/min with a token
    return gh_json('/search/repositories?' + urllib.parse.urlencode(
        {'q': query, 'sort': 'stars', 'order': 'desc', 'per_page': 100, 'page': page}), token) or {}


def _search_range(q, lo, hi, pushed_after, token):
    """All results for one query. The search API returns at most 1000 hits per query,
    so ranges above that are split by star count until each part fits."""
    stars = f'{lo}..{hi}' if hi is not None else f'>={lo}'
    query = f'{q} language:Go stars:{stars} pushed:>={pushed_after} archived:false fork:false'
    first = _search_page(query, 1, token)
    total, items = first.get('total_count', 0), list(first.get('items') or [])
    if total > 1000:
        if hi is None:  # open range: bound it by the top result's stars
            hi = max((it['stargazers_count'] for it in items), default=lo)
        if hi > lo:
            mid = (lo + hi) // 2
            return _search_range(q, lo, mid, pushed_after, token) + _search_range(q, mid + 1, hi, pushed_after, token)
        print(f'  ! {q!r} stars={lo}: {total} hits, only 1000 reachable', file=sys.stderr)
    for page in range(2, min(10, (total + 99) // 100) + 1):
        items += (_search_page(query, page, token).get('items') or [])
    return items


def collect_github(token, min_stars, pushed_after):
    print(f'[collect] GitHub search (language:Go, stars>={min_stars}, pushed>={pushed_after}) ...')
    out = {}
    for q in SEARCH_QUERIES:
        items = _search_range(q, min_stars, None, pushed_after, token)
        for it in items:
            e = out.setdefault(it['full_name'].lower(), {
                'repository': it['full_name'], 'sources': [],
                'category': categorize(' '.join(it.get('topics') or []), it.get('description')),
                # search results already carry the metadata `screen` needs
                'default_branch': it.get('default_branch'), 'language': it.get('language'),
                'stars': it.get('stargazers_count', 0), 'archived': it.get('archived', False),
                'fork': it.get('fork', False), 'size_kb': it.get('size', 0),
                'pushed_at': it.get('pushed_at'), 'description': (it.get('description') or '')[:200],
            })
            e['sources'].append(f'gh:{q}')
        print(f'  {len(items):5d}  {q}')
    print(f'  {len(out)} unique repos')
    return out


def print_stats(entries):
    from collections import Counter
    print('\n========== 候选项目统计 ==========')
    print(f'总数（去重后）: {len(entries)}')
    bins = [(100, 299), (300, 999), (1000, 4999), (5000, None)]
    print('按 star 分布:')
    for lo, hi in bins:
        n = sum(1 for e in entries if (e.get('stars') or 0) >= lo and (hi is None or (e.get('stars') or 0) <= hi))
        print(f'  {lo}-{hi or "∞"}: {n}')
    n_small = sum(1 for e in entries if (e.get('stars') or 0) < 100)
    if n_small:
        print(f'  <100: {n_small}')
    print('按类别（标签，仅供参考）:')
    for c, n in Counter(e.get('category', 'other') for e in entries).most_common():
        print(f'  {c:20s} {n}')
    print('按命中查询数（越多越像 operator/controller）:')
    for k, n in sorted(Counter(len(e['sources']) for e in entries).items()):
        print(f'  命中 {k} 个查询: {n}')
    size = sum(e.get('size_kb') or 0 for e in entries) / 1024 / 1024
    print(f'仓库总大小约 {size:.1f} GB（GitHub 统计值，浅克隆会小很多）')
    print('==================================\n')


def collect_seed(path):
    out = {}
    for line in Path(path).read_text(encoding='utf-8').splitlines():
        line = line.split('#', 1)[0].strip()
        if not line:
            continue
        repo = norm_repo(line) or (line if re.fullmatch(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+', line) else None)
        if repo:
            out.setdefault(repo.lower(), {'repository': repo, 'sources': [], 'category': 'other'})['sources'].append('seed')
    print(f'[collect] seed: {len(out)} repos')
    return out


def enrich(entries, token, workers):
    """Fetch repo metadata (default branch, language, stars, archived, size). Follows renames."""
    print(f'[collect] repo metadata for {len(entries)} repos ...')

    def one(e):
        meta = gh_json(f"/repos/{e['repository']}", token) if token else None
        if meta:
            e.update({
                'repository': meta['full_name'],
                'default_branch': meta.get('default_branch'),
                'language': meta.get('language'),
                'stars': meta.get('stargazers_count', 0),
                'archived': meta.get('archived', False),
                'fork': meta.get('fork', False),
                'size_kb': meta.get('size', 0),
                'pushed_at': meta.get('pushed_at'),
                'description': (meta.get('description') or '')[:200],
            })
            if e.get('category') == 'other':
                e['category'] = categorize(' '.join(meta.get('topics') or []), meta.get('description'))
        else:  # no token / API failure: fall back to git
            e.setdefault('default_branch', default_branch_git(e['repository']))
        return e

    with ThreadPoolExecutor(max_workers=workers) as ex:
        res = list(ex.map(one, entries))
    # renames can produce duplicates
    merged = {}
    for e in res:
        k = e['repository'].lower()
        if k in merged:
            merged[k]['sources'] = sorted(set(merged[k]['sources']) | set(e['sources']))
        else:
            merged[k] = e
    return list(merged.values())


def default_branch_git(repo):
    try:
        out = subprocess.run(['git', 'ls-remote', '--symref', f'https://github.com/{repo}.git', 'HEAD'],
                             capture_output=True, text=True, timeout=60).stdout
        m = re.search(r'ref: refs/heads/(\S+)\s+HEAD', out)
        return m.group(1) if m else None
    except subprocess.TimeoutExpired:
        return None


def cmd_collect(a):
    token = GITHUB_TOKEN or os.environ.get('GITHUB_TOKEN')
    pool = {}

    def add(d):
        for k, v in d.items():
            if k in pool:
                pool[k]['sources'] = sorted(set(pool[k]['sources']) | set(v['sources']))
                for f in ('cncf_project', 'cncf_category'):
                    if v.get(f):
                        pool[k][f] = v[f]
                if pool[k].get('category') == 'other':
                    pool[k]['category'] = v.get('category', 'other')
            else:
                pool[k] = v

    if not a.no_cncf:
        add(collect_cncf())
    if not a.no_github:
        if not token:
            print('[collect] skipping GitHub search: GITHUB_TOKEN not set', file=sys.stderr)
        else:
            pushed_after = (datetime.now(timezone.utc) - timedelta(days=a.active_days)).strftime('%Y-%m-%d')
            add(collect_github(token, a.min_stars, pushed_after))
    for s in a.seed or []:
        add(collect_seed(s))

    have = [e for e in pool.values() if e.get('default_branch')]
    need = [e for e in pool.values() if not e.get('default_branch')]
    entries = have + (enrich(need, token, a.workers) if need else [])
    DATA.mkdir(exist_ok=True)
    CANDIDATES.write_text(json.dumps(sorted(entries, key=lambda e: e['repository'].lower()), indent=2), encoding='utf-8')
    with (DATA / 'candidates.csv').open('w', newline='', encoding='utf-8') as f:
        w = csv.writer(f)
        w.writerow(['repository', 'stars', 'category', 'pushed_at', 'n_queries', 'description'])
        for e in sorted(entries, key=lambda e: -(e.get('stars') or 0)):
            w.writerow([e['repository'], e.get('stars'), e.get('category'), e.get('pushed_at'),
                        len(e['sources']), e.get('description', '')])
    print_stats(entries)
    print(f'[collect] {len(entries)} candidates -> {CANDIDATES}, {DATA / "candidates.csv"}')


# ---------------------------------------------------------------- 2. screen (static heuristics)
SKIP_DIRS = {'vendor', 'third_party', 'testdata', 'test', 'tests', 'e2e', 'hack', 'examples', 'example', 'docs', 'node_modules'}
K8S_DEPS = ('k8s.io/client-go', 'sigs.k8s.io/controller-runtime', 'k8s.io/apimachinery')

META_READ = re.compile(r'\.(?:Get)?(Annotations|Labels|OwnerReferences)\b(\(\))?')
META_WRITE_TAIL = re.compile(r'^\s*(?:\[[^\]]*\])?\s*=(?!=)')
NS_CTX = re.compile(r'\b(?:corev1|v1|core|api)\.Namespace\b(?!d)|\bNamespaces\(\)|\bNamespaceList\b|\bgetNamespace\w*\(|\bns\.(?:Get)?(?:Labels|Annotations)')
WL_CTX = re.compile(r'\b(?:corev1|v1|core|appsv1|batchv1|batchv1beta1|api)\.(?:Pod|PodSpec|PodTemplateSpec|Deployment|StatefulSet|DaemonSet|Job|CronJob|ReplicaSet)\b|\bPods\(|\bpod\.(?:Get)?(?:Labels|Annotations)')
CLIENT_CALL = re.compile(r'\.(Create|Update|Patch|Delete|DeleteAllOf|Get|List|Bind|Allocate)\(\s*(?:ctx|context|r\.ctx|c\.ctx|\w*[Cc]tx)')
WEBHOOK_FILE = re.compile(r'sigs\.k8s\.io/controller-runtime/pkg/webhook|k8s\.io/api/admission/|AdmissionReview|admission\.Request|admission\.Handler|webhook\.Validator|webhook\.Defaulter|CustomValidator|CustomDefaulter')
METADATA_KEY = re.compile(r'"((?:[a-z0-9-]+\.)+[a-z]{2,}/[A-Za-z0-9._-]+)"')
DEVICE_PLUGIN = re.compile(r'k8s\.io/kubelet/pkg/apis/deviceplugin|k8s\.io/kube-scheduler/extender|k8s\.io/kubernetes/pkg/scheduler/framework|resource\.k8s\.io|ExtenderFilterResult')
KUBEBUILDER_RBAC = re.compile(r'//\s*\+kubebuilder:rbac:([^\n]+)')

SENSITIVE_XNS = {'secrets', 'configmaps', 'pods', 'pods/exec', 'pods/attach', 'serviceaccounts',
                 'serviceaccounts/token', 'roles', 'rolebindings', 'deployments', 'daemonsets',
                 'statefulsets', 'jobs', 'cronjobs', 'persistentvolumeclaims', 'services', 'endpoints', '*'}
NODE_HW = {'nodes', 'nodes/status', 'pods/binding', 'bindings', 'pods/eviction', 'resourceclaims',
           'resourceclaims/status', 'resourceslices', 'deviceclasses', 'persistentvolumes', 'csinodes'}
CLUSTER_SCOPED = {'namespaces', 'nodes', 'clusterroles', 'clusterrolebindings', 'persistentvolumes',
                  'customresourcedefinitions', 'mutatingwebhookconfigurations',
                  'validatingwebhookconfigurations', 'storageclasses', 'priorityclasses', '*'}
WRITE_VERBS = {'create', 'update', 'patch', 'delete', 'deletecollection', '*'}
ESCALATE_VERBS = {'escalate', 'bind', 'impersonate'}


def iter_files(root, exts):
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if not d.startswith('.') and d not in SKIP_DIRS]
        for f in fns:
            if f.endswith(exts):
                yield Path(dp) / f


def split_funcs(src):
    """Split Go source into top-level func blocks (heuristic; good enough for screening)."""
    parts = re.split(r'(?m)^(?=func )', src)
    return [p for p in parts if p.startswith('func ')]


def meta_reads(block):
    n = 0
    for line in block.splitlines():
        for m in META_READ.finditer(line):
            if not META_WRITE_TAIL.match(line[m.end():]):
                n += 1
    return n


def scan_go(root):
    r = {'go_files': 0, 'ns_meta_funcs': [], 'wl_meta_funcs': [], 'webhook_meta_funcs': [],
         'meta_keys': set(), 'device_or_sched_api': False, 'kb_rules': [], 'webhook_code': False}
    for p in iter_files(root, ('.go',)):
        if p.name.endswith('_test.go') or p.name.startswith('zz_generated'):
            continue
        try:
            src = p.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        r['go_files'] += 1
        rel = str(p.relative_to(root))
        if DEVICE_PLUGIN.search(src):
            r['device_or_sched_api'] = True
        for m in KUBEBUILDER_RBAC.finditer(src):
            r['kb_rules'].append(m.group(1))
        is_webhook = bool(WEBHOOK_FILE.search(src))
        r['webhook_code'] |= is_webhook
        if '.Annotations' not in src and '.Labels' not in src and 'GetAnnotations' not in src \
                and 'GetLabels' not in src and 'OwnerReferences' not in src:
            continue
        file_has_client = bool(CLIENT_CALL.search(src))
        for blk in split_funcs(src):
            k = meta_reads(blk)
            if not k:
                continue
            name = re.match(r'func\s+(?:\([^)]*\)\s*)?(\w+)', blk)
            where = f'{rel}:{name.group(1) if name else "?"}'
            sink = bool(CLIENT_CALL.search(blk)) or file_has_client
            keys = METADATA_KEY.findall(blk)
            r['meta_keys'].update(keys)
            if NS_CTX.search(blk) and sink:
                r['ns_meta_funcs'].append(where)
            if WL_CTX.search(blk) and sink:
                r['wl_meta_funcs'].append(where)
            if is_webhook:
                r['webhook_meta_funcs'].append(where)
    r['meta_keys'] = sorted(r['meta_keys'])
    return r


def _as_list(v):
    if v is None:
        return []
    return [str(x).strip().lower() for x in (v if isinstance(v, list) else [v])]


HELM_EXPR = re.compile(r'\{\{-?.*?-?\}\}')


def load_yaml_docs(text):
    # neutralise Helm templating so the YAML parser survives most charts
    lines = []
    for ln in text.splitlines():
        s = ln.strip()
        if s.startswith('{{') and s.endswith('}}'):
            continue  # control lines: if/range/end/include
        lines.append(HELM_EXPR.sub('x', ln))
    for chunk in re.split(r'(?m)^---\s*$', '\n'.join(lines)):
        try:
            d = yaml.safe_load(chunk)
        except yaml.YAMLError:
            d = None
        if isinstance(d, dict):
            yield d, chunk
        elif d is None and re.search(r'(?m)^kind:\s*(Cluster)?Role\s*$', chunk):
            yield {'kind': 'unparsed'}, chunk


def regex_rules(chunk):
    """Fallback for RBAC docs the parser could not load."""
    rules, cur = [], None
    for ln in chunk.splitlines():
        m = re.match(r'\s*-?\s*(resources|verbs):\s*(.*)$', ln)
        if m:
            key, val = m.group(1), m.group(2).strip()
            if key == 'resources' or cur is None:
                cur = {'resources': [], 'verbs': []}
                rules.append(cur)
            if val.startswith('['):
                cur[key] = [x.strip(' "\'').lower() for x in val.strip('[]').split(',') if x.strip()]
            continue
        m = re.match(r'\s*-\s*["\']?([A-Za-z/*]+)["\']?\s*$', ln)
        if m and cur is not None:
            # append to whichever list was opened last
            (cur['verbs'] if cur['verbs'] or 'verbs' in ln else cur['resources']).append(m.group(1).lower())
    return rules


def scan_manifests(root, kb_rules):
    """Return RBAC rules (scope, resources, verbs) and webhook/CRD facts from YAML + kubebuilder markers."""
    rules, webhooks, ns_crds, privileged_ds = [], 0, 0, False
    for p in iter_files(root, ('.yaml', '.yml', '.tpl')):
        try:
            if p.stat().st_size > 2_000_000:
                continue
            text = p.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        if not re.search(r'(?m)^kind:', text):
            continue
        for d, chunk in load_yaml_docs(text):
            kind = d.get('kind')
            if kind in ('ClusterRole', 'Role'):
                for rule in d.get('rules') or []:
                    if isinstance(rule, dict):
                        rules.append((kind, _as_list(rule.get('resources')), _as_list(rule.get('verbs'))))
            elif kind == 'unparsed':
                scope = 'ClusterRole' if re.search(r'(?m)^kind:\s*ClusterRole', chunk) else 'Role'
                rules += [(scope, r['resources'], r['verbs']) for r in regex_rules(chunk)]
            elif kind in ('ValidatingWebhookConfiguration', 'MutatingWebhookConfiguration'):
                webhooks += 1
            elif kind == 'CustomResourceDefinition':
                if str((d.get('spec') or {}).get('scope', '')).lower() == 'namespaced':
                    ns_crds += 1
            elif kind == 'DaemonSet' and re.search(r'privileged:\s*true|device-plugins|/dev\b', chunk):
                privileged_ds = True
    for marker in kb_rules:  # controller-gen emits a ClusterRole unless namespace= is set
        kv = dict(x.split('=', 1) for x in marker.split(',') if '=' in x)
        scope = 'Role' if kv.get('namespace') else 'ClusterRole'
        rules.append((scope, [x.lower() for x in kv.get('resources', '').split(';') if x],
                      [x.lower() for x in kv.get('verbs', '').split(';') if x]))
    return rules, webhooks, ns_crds, privileged_ds


def classify_privilege(rules, device_api, privileged_ds):
    cluster, xns, nodehw = [], [], []
    for scope, res, verbs in rules:
        vs = set(verbs)
        if scope != 'ClusterRole' or not vs:
            continue
        for r in res:
            if r in NODE_HW and (vs & (WRITE_VERBS | {'get', 'list'})):
                nodehw.append(f'{r}:{",".join(sorted(vs))}')
            if r in SENSITIVE_XNS and (vs & (WRITE_VERBS | {'get', 'list'})):
                xns.append(f'{r}:{",".join(sorted(vs))}')
            if (r in CLUSTER_SCOPED and vs & WRITE_VERBS) or vs & ESCALATE_VERBS or r.startswith('clusterrole'):
                cluster.append(f'{r}:{",".join(sorted(vs))}')
    if device_api:
        nodehw.append('device-plugin/scheduler/DRA API in code')
    if privileged_ds:
        nodehw.append('privileged/device DaemonSet')
    return sorted(set(cluster)), sorted(set(xns)), sorted(set(nodehw))


def has_k8s_deps(root):
    for gm in list(Path(root).glob('go.mod')) + list(Path(root).glob('*/go.mod')) + list(Path(root).glob('*/*/go.mod')):
        try:
            txt = gm.read_text(encoding='utf-8', errors='ignore')
        except OSError:
            continue
        if any(d in txt for d in K8S_DEPS):
            return True
    return False


def screen_one(e, a):
    repo, ref = e['repository'], e.get('default_branch')
    res = {k: e.get(k) for k in ('repository', 'category', 'cncf_project', 'stars', 'sources')}
    res.update({'ref': ref, 'commit': None, 'classes': [], 'excluded': None, 'evidence': {}})

    def out(reason):
        res['excluded'] = reason
        return res

    if e.get('archived'):
        return out('archived')
    if e.get('fork'):
        return out('fork')
    if not ref or not re.fullmatch(r'[A-Za-z0-9_./-]+', ref) or ref.startswith('-') or '..' in ref:
        return out(f'no usable ref ({ref!r})')
    if a.max_size_mb and (e.get('size_kb') or 0) > a.max_size_mb * 1024:
        return out(f"repo larger than {a.max_size_mb} MB; screen manually")

    tmp = Path(tempfile.mkdtemp(prefix='disc-'))
    try:
        p = subprocess.run(['git', 'clone', '--quiet', '--depth=1', '--single-branch', '--no-tags',
                            '--branch', ref, f'https://github.com/{repo}.git', str(tmp / 'src')],
                           capture_output=True, text=True, timeout=a.clone_timeout,
                           env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'})
        if p.returncode:
            return out('clone failed: ' + p.stderr.strip().splitlines()[-1][:160] if p.stderr.strip() else 'clone failed')
        src = tmp / 'src'
        res['commit'] = subprocess.run(['git', '-C', str(src), 'rev-parse', 'HEAD'],
                                       capture_output=True, text=True).stdout.strip()
        if not has_k8s_deps(src):
            return out('no go.mod depending on client-go/controller-runtime/apimachinery')
        go = scan_go(src)
        if go['go_files'] == 0:
            return out('no non-test Go files')
        rules, webhooks, ns_crds, priv_ds = scan_manifests(src, go['kb_rules'])
        cluster, xns, nodehw = classify_privilege(rules, go['device_or_sched_api'], priv_ds)

        ns_meta, wl_meta = go['ns_meta_funcs'], go['wl_meta_funcs']
        tenant_writable = bool(ns_meta or wl_meta or ns_crds)
        cls = []
        if ns_meta and tenant_writable and (xns or cluster):
            cls.append('M1-A')
        if wl_meta and tenant_writable and (cluster or nodehw):
            cls.append('M1-B')
        if (webhooks or go['webhook_code']) and go['webhook_meta_funcs']:
            cls.append('M2')
        res['classes'] = cls
        res['evidence'] = {
            'go_files': go['go_files'],
            'namespace_metadata_reads': ns_meta[:a.max_evidence],
            'workload_metadata_reads': wl_meta[:a.max_evidence],
            'webhook_metadata_reads': go['webhook_meta_funcs'][:a.max_evidence],
            'metadata_keys': go['meta_keys'][:a.max_evidence],
            'priv_cluster': cluster[:a.max_evidence],
            'priv_cross_namespace': xns[:a.max_evidence],
            'priv_node_hardware': nodehw[:a.max_evidence],
            'webhook_configs': webhooks, 'namespaced_crds': ns_crds,
            'counts': {'ns': len(ns_meta), 'wl': len(wl_meta), 'wh': len(go['webhook_meta_funcs']),
                       'rbac_rules': len(rules)},
        }
        if not cls:
            missing = []
            if not (ns_meta or wl_meta or go['webhook_meta_funcs']):
                missing.append('no Namespace/workload/webhook metadata read near a client call')
            elif not (cluster or xns or nodehw):
                missing.append('no cross-namespace, cluster-level or node/hardware privilege found')
            else:
                missing.append('metadata context and privilege do not match any form')
            res['excluded'] = '; '.join(missing)
        return res
    except subprocess.TimeoutExpired:
        return out('clone timeout')
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def cmd_screen(a):
    if not CANDIDATES.exists():
        sys.exit(f'{CANDIDATES} missing; run `collect` first')
    entries = json.loads(CANDIDATES.read_text(encoding='utf-8'))
    if a.limit:
        entries = entries[:a.limit]
    CACHE.mkdir(parents=True, exist_ok=True)
    results, todo = [], []
    for e in entries:
        c = CACHE / (e['repository'].replace('/', '__') + '.json')
        if c.exists() and not a.force:
            results.append(json.loads(c.read_text(encoding='utf-8')))
        else:
            todo.append(e)
    print(f'[screen] {len(results)} cached, {len(todo)} to screen with {a.workers} workers')
    with ThreadPoolExecutor(max_workers=a.workers) as ex:
        futs = {ex.submit(screen_one, e, a): e for e in todo}
        for i, f in enumerate(as_completed(futs), 1):
            e = futs[f]
            try:
                r = f.result()
            except Exception as exc:  # keep going; record the failure
                r = {'repository': e['repository'], 'ref': e.get('default_branch'), 'classes': [],
                     'excluded': f'error: {exc!r}'[:200], 'category': e.get('category'), 'evidence': {}}
            (CACHE / (e['repository'].replace('/', '__') + '.json')).write_text(json.dumps(r, indent=2), encoding='utf-8')
            results.append(r)
            tag = ','.join(r['classes']) or f"-- {r['excluded']}"
            print(f'  [{i}/{len(todo)}] {r["repository"]}: {tag}')
    write_report(results)


def write_report(results):
    results.sort(key=lambda r: (-len(r.get('classes') or []), -(r.get('stars') or 0), r['repository'].lower()))
    SCREENING_JSON.write_text(json.dumps(results, indent=2), encoding='utf-8')
    fields = ['repository', 'ref', 'commit', 'category', 'cncf_project', 'stars', 'classes', 'excluded',
              'n_ns_reads', 'n_wl_reads', 'n_webhook_reads', 'priv_cluster', 'priv_cross_namespace',
              'priv_node_hardware', 'metadata_keys', 'example_reads']
    with SCREENING_CSV.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for r in results:
            ev = r.get('evidence') or {}
            c = ev.get('counts') or {}
            w.writerow({
                'repository': r['repository'], 'ref': r.get('ref'), 'commit': r.get('commit'),
                'category': r.get('category'), 'cncf_project': r.get('cncf_project'), 'stars': r.get('stars'),
                'classes': ' '.join(r.get('classes') or []), 'excluded': r.get('excluded') or '',
                'n_ns_reads': c.get('ns', 0), 'n_wl_reads': c.get('wl', 0), 'n_webhook_reads': c.get('wh', 0),
                'priv_cluster': '; '.join(ev.get('priv_cluster', [])[:5]),
                'priv_cross_namespace': '; '.join(ev.get('priv_cross_namespace', [])[:5]),
                'priv_node_hardware': '; '.join(ev.get('priv_node_hardware', [])[:5]),
                'metadata_keys': '; '.join(ev.get('metadata_keys', [])[:8]),
                'example_reads': '; '.join((ev.get('namespace_metadata_reads', []) + ev.get('workload_metadata_reads', [])
                                            + ev.get('webhook_metadata_reads', []))[:3]),
            })
    inc = [r for r in results if r.get('classes')]
    by = {k: sum(k in r['classes'] for r in inc) for k in ('M1-A', 'M1-B', 'M2')}
    print(f'[screen] {len(inc)}/{len(results)} included  (M1-A {by["M1-A"]}, M1-B {by["M1-B"]}, M2 {by["M2"]})')
    print(f'         report -> {SCREENING_JSON}, {SCREENING_CSV}')


# ---------------------------------------------------------------- 3. export
def cmd_export(a):
    if a.no_screen:  # export every collected candidate, skipping the screening step
        if not CANDIDATES.exists():
            sys.exit(f'{CANDIDATES} missing; run `collect` first')
        cands = json.loads(CANDIDATES.read_text(encoding='utf-8'))
        cands = [e for e in cands if not e.get('archived') and not e.get('fork')]
        cands.sort(key=lambda e: -(e.get('stars') or 0))
        sel = [{'repository': e['repository'], 'ref': e.get('default_branch')} for e in cands]
        want = {'all candidates (no screening)'}
    else:
        if not SCREENING_JSON.exists():
            sys.exit(f'{SCREENING_JSON} missing; run `screen` first, or use --no-screen')
        results = json.loads(SCREENING_JSON.read_text(encoding='utf-8'))
        want = set(a.forms)
        sel = [r for r in results if want & set(r.get('classes') or [])]
    # use the exact commit that was screened when --pin is set, else the branch name
    out, seen = [], set()
    for r in sel:
        ref = r.get('commit') if a.pin and r.get('commit') else r.get('ref')
        key = (r['repository'].lower(), ref)
        if ref and re.fullmatch(r'[A-Za-z0-9_./-]+', ref) and not ref.startswith('-') and '..' not in ref and key not in seen:
            seen.add(key)
            out.append({'repository': r['repository'], 'ref': ref})
    if not out:
        sys.exit('no repositories selected')
    if len(out) > 1000:
        print(f'[export] {len(out)} repos > batch.py limit 1000; keeping the top 1000', file=sys.stderr)
        out = out[:1000]
    REPOS_OUT.parent.mkdir(parents=True, exist_ok=True)
    if REPOS_OUT.exists() and not a.overwrite:
        backup = REPOS_OUT.with_suffix('.json.bak')
        shutil.copy(REPOS_OUT, backup)
        print(f'[export] previous list backed up -> {backup}')
    REPOS_OUT.write_text(json.dumps(out, indent=2) + '\n', encoding='utf-8')
    print(f'[export] {len(out)} repos ({", ".join(sorted(want))}) -> {REPOS_OUT}')


# ---------------------------------------------------------------- CLI
def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest='cmd', required=True)

    def collect_args(p):
        p.add_argument('--seed', action='append', help='file with owner/repo or GitHub URLs, one per line (repeatable)')
        p.add_argument('--no-cncf', action='store_true')
        p.add_argument('--no-github', action='store_true')
        p.add_argument('--min-stars', type=int, default=100, help='GitHub search only (default 100)')
        p.add_argument('--active-days', type=int, default=730, help='GitHub search: pushed within N days (default 730)')

    def screen_args(p):
        p.add_argument('--limit', type=int, help='screen only the first N candidates (testing)')
        p.add_argument('--force', action='store_true', help='ignore cache')
        p.add_argument('--clone-timeout', type=int, default=600)
        p.add_argument('--max-size-mb', type=int, default=2000, help='skip larger repos (0 = no limit)')
        p.add_argument('--max-evidence', type=int, default=20)

    def export_args(p):
        p.add_argument('--forms', nargs='+', default=['M1-A', 'M1-B', 'M2'], choices=['M1-A', 'M1-B', 'M2'])
        p.add_argument('--pin', action='store_true', help='export the screened commit SHA instead of the branch')
        p.add_argument('--overwrite', action='store_true', help='do not back up the existing repositories.json')
        p.add_argument('--no-screen', action='store_true', help='export all collected candidates without screening')

    for name, fns in (('collect', [collect_args]), ('screen', [screen_args]), ('export', [export_args]),
                      ('all', [collect_args, screen_args, export_args])):
        p = sub.add_parser(name)
        p.add_argument('-j', '--workers', type=int, default=8)
        for fn in fns:
            fn(p)

    a = ap.parse_args(sys.argv[1:] or PYCHARM_ARGS)
    if a.cmd in ('collect', 'all'):
        cmd_collect(a)
    if a.cmd in ('screen', 'all'):
        cmd_screen(a)
    if a.cmd in ('export', 'all'):
        cmd_export(a)


if __name__ == '__main__':
    main()
