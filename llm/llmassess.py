#!/usr/bin/env python3
"""
llm_assess.py — MTrace stage 2: LLM semantic assessment of static candidates.

For every candidate in report/typed/candidates.json:
  1. fetch the repository at the scanned commit (shallow, cached; never built or executed)
  2. build the evidence package: function source, callers, callees, RBAC, metadata docs
  3. send  system prompt + evidence + task prompt  to the model (temperature 0)
  4. parse the JSON answer, check every file:line citation against the checkout
  5. map verdict + C1-C4 to a severity level and write a ranked CSV for manual review

Severity (derived deterministically from the model's answer, not asked from the model):
  P1 高危  LIKELY_VULNERABLE, C1-C4 all "holds", citations valid
  P2 危险  LIKELY_VULNERABLE, no condition "fails", at least one "unknown"
  P3 中危  UNKNOWN with C1 and C2 "holds" and no condition "fails";
           or LIKELY_VULNERABLE whose own conditions contradict it
  P4 一般  UNKNOWN otherwise (incl. unparsable answer, missing/invalid citations)
  P5 不是  LIKELY_SAFE (the failed condition is reported in the remark)

Outputs (OUT_DIR):
  llm_results.jsonl   raw request metadata + model answer per candidate (also the resume cache)
  llm_review.csv      ranked list for manual verification (UTF-8 with BOM, opens in Excel)
  llm_summary.json    counts per severity / m_type

Requirements: Python 3.9+, git. No third-party packages.
"""
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

# ================================================================ 配置（PyCharm 直接运行）
ANTHROPIC_API_KEY = 'xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx'                  # 留空则读取环境变量 ANTHROPIC_API_KEY；不要提交到 GitHub
MODEL = 'claude-sonnet-5-5'             # 论文中使用的模型
TEMPERATURE = None                      # Sonnet 5.5 不接受 temperature 参数（发送会 400），保持 None
EFFORT = 'medium'                       # 自适应思考深度：low / medium / high；None = 不发送（API 默认 high，输出 token 更多）
MAX_TOKENS = 16000                      # 含思考 token 的输出上限；只按实际用量计费

INPUT = 'report/typed/candidates.json'  # batch.py aggregate 生成的 typed 候选
OUT_DIR = 'llm'                         # 输出目录
REPO_CACHE = 'llm/repos'                # 仓库缓存（按 commit 浅克隆）

M_TYPES = ['M1-A', 'M1-B', 'M2']        # 要分析的类型
MIN_SCORE = 3                           # 只分析 score >= MIN_SCORE 的候选（2/3/4/6）；3 = M1 主要候选 + M2 的 4/6 分
LIMIT = 10                               # 只分析前 N 条（0 = 全部），先用小数字试跑
WORKERS = 4                             # 并发请求数
DRY_RUN = False                         # True：只构建证据包并估算 token，不调用 API
# ================================================================

API_URL = 'https://api.anthropic.com/v1/messages'
MAX_FUNC_LINES = 400
MAX_EVIDENCE_CHARS = 60000
STOP = threading.Event()  # set when the account runs out of credit or hits a hard limit

# ---------------------------------------------------------------- prompts (README / paper appendix)
SYSTEM_PROMPT = """You are a Kubernetes security analyst. You review one code location at a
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
   not a final judgment. Prefer UNKNOWN over a confident wrong answer."""

TASK_PROMPT = """Analyze the candidate in <evidence>. Answer each question with citations.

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

Answer only with this JSON, no other text:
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
}"""

# M2 candidates are admission-webhook decisions; this note is appended only for them.
M2_NOTE = """
Note: this candidate is an admission-webhook decision (m_type M2). Here the
"decision" in C2 is whether the webhook allows or denies the request, and C3
asks whether the allow path is reached without checking the requester's
identity (e.g. when the metadata is absent). Use "M2" as the form."""

SEVERITY = {
    'P1': '高危 Critical', 'P2': '危险 High', 'P3': '中危 Medium', 'P4': '一般 Low', 'P5': '不是 Not vulnerable',
}

# ---------------------------------------------------------------- repository checkout
_repo_locks = defaultdict(threading.Lock)


def git(args, cwd=None, timeout=600):
    return subprocess.run(['git'] + args, cwd=cwd, capture_output=True, text=True,
                          encoding='utf-8', errors='replace', timeout=timeout,
                          env={**os.environ, 'GIT_TERMINAL_PROMPT': '0'})


def checkout(repo, commit):
    """Shallow fetch of exactly the scanned commit. Source only; nothing is built or run."""
    d = Path(REPO_CACHE) / (repo.replace('/', '__') + '@' + commit[:12])
    with _repo_locks[str(d)]:
        if (d / '.mtrace_ok').exists():
            return d
        d.mkdir(parents=True, exist_ok=True)
        git(['init', '-q', str(d)])
        r = git(['fetch', '--depth=1', '--no-tags', f'https://github.com/{repo}.git', commit], cwd=d)
        if r.returncode:
            raise RuntimeError(f'fetch {repo}@{commit[:12]} failed: {r.stderr.strip()[-300:]}')
        git(['checkout', '-q', '--detach', 'FETCH_HEAD'], cwd=d)
        (d / '.mtrace_ok').write_text(commit)
        return d


# ---------------------------------------------------------------- evidence package
SKIP = {'vendor', '.git', 'node_modules', 'third_party'}
_file_cache = {}


def go_files(root):
    key = str(root)
    if key not in _file_cache:
        files = []
        for dp, dns, fns in os.walk(root):
            dns[:] = [x for x in dns if x not in SKIP and not x.startswith('.')]
            files += [Path(dp) / f for f in fns if f.endswith('.go') and not f.endswith('_test.go')]
        _file_cache[key] = files
    return _file_cache[key]


def read_lines(p):
    try:
        return Path(p).read_text(encoding='utf-8', errors='replace').splitlines()
    except OSError:
        return []


def numbered(lines, start, end):
    return '\n'.join(f'{i + 1:5d}  {lines[i]}' for i in range(max(0, start), min(len(lines), end)))


def split_loc(loc):
    path, _, line = (loc or '').rpartition(':')
    return path, int(line) if line.isdigit() else 0


def enclosing_function(lines, line_no):
    """Top-level func containing line_no (gofmt puts its closing brace in column 0)."""
    i = line_no - 1
    start = next((k for k in range(min(i, len(lines) - 1), -1, -1) if lines[k].startswith('func ')), max(0, i - 40))
    end = next((k for k in range(start + 1, len(lines)) if lines[k] == '}'), min(len(lines) - 1, i + 60))
    return start, end + 1


def func_short_name(function):
    if function.startswith('func@'):
        return None
    return function.split('.')[-1]


def find_callers(root, name, limit=5):
    if not name:
        return 'func literal; callers not resolved'
    pat = re.compile(r'[.\s(]' + re.escape(name) + r'\(')
    defn = re.compile(r'^func\s+(\([^)]*\)\s*)?' + re.escape(name) + r'\(')
    out = []
    for p in go_files(root):
        ls = read_lines(p)
        for i, ln in enumerate(ls):
            if pat.search(' ' + ln) and not defn.match(ln):
                rel = p.relative_to(root).as_posix()
                s, _ = enclosing_function(ls, i + 1)
                out.append(f'--- {rel} (in: {ls[s].strip()[:120]})\n{numbered(ls, i - 3, i + 4)}')
                if len(out) >= limit:
                    return '\n'.join(out)
    return '\n'.join(out) or 'none found in repository'


def find_callees(root, body, limit=4, max_lines=80):
    names = []
    for m in re.finditer(r'\b([A-Za-z_]\w*)\(', body):
        n = m.group(1)
        if n not in names and n not in ('if', 'for', 'switch', 'func', 'len', 'append', 'make', 'new', 'string',
                                        'Errorf', 'Sprintf', 'Infof', 'Errorf', 'V', 'Info', 'Error', 'Get', 'List'):
            names.append(n)
    out = []
    for n in names:
        defn = re.compile(r'^func\s+(\([^)]*\)\s*)?' + re.escape(n) + r'\(')
        for p in go_files(root):
            ls = read_lines(p)
            hit = next((i for i, ln in enumerate(ls) if defn.match(ln)), None)
            if hit is not None:
                s, e = enclosing_function(ls, hit + 1)
                out.append(f'--- {p.relative_to(root).as_posix()}\n{numbered(ls, s, min(e, s + max_lines))}')
                break
        if len(out) >= limit:
            break
    return '\n'.join(out) or 'none resolved in repository'


def find_rbac(root, max_chars=12000):
    docs, seen = [], set()
    for dp, dns, fns in os.walk(root):
        dns[:] = [x for x in dns if x not in SKIP and not x.startswith('.')]
        for f in fns:
            if not f.endswith(('.yaml', '.yml', '.tpl')):
                continue
            p = Path(dp) / f
            try:
                if p.stat().st_size > 1_000_000:
                    continue
                text = p.read_text(encoding='utf-8', errors='replace')
            except OSError:
                continue
            for chunk in re.split(r'(?m)^---\s*$', text):
                if re.search(r'(?m)^kind:\s*(Cluster)?Role(Binding)?\s*$', chunk):
                    c = chunk.strip()
                    h = hashlib.md5(c.encode()).hexdigest()
                    if h not in seen:
                        seen.add(h)
                        docs.append(f'# {p.relative_to(root).as_posix()}\n{c}')
    for p in go_files(root):  # kubebuilder markers
        for i, ln in enumerate(read_lines(p)):
            if '+kubebuilder:rbac:' in ln:
                docs.append(f'# {p.relative_to(root).as_posix()}:{i + 1}\n{ln.strip()}')
    text = '\n---\n'.join(docs)
    return (text[:max_chars] + '\n... (truncated)') if len(text) > max_chars else (text or 'no RBAC manifests found')


def find_key_mentions(root, key, limit=40):
    if not key:
        return 'metadata key not resolved statically'
    terms = [t.strip().strip('"') for t in key.split('=') if t.strip()]
    terms = [t.split('.')[-1] if '/' not in t else t for t in terms]  # pkg.Const -> Const
    out = []
    for dp, dns, fns in os.walk(root):
        dns[:] = [x for x in dns if x not in SKIP and not x.startswith('.')]
        for f in fns:
            if not f.endswith(('.go', '.md', '.yaml', '.yml')) or f.endswith('_test.go'):
                continue
            p = Path(dp) / f
            for i, ln in enumerate(read_lines(p)):
                if any(t and t in ln for t in terms):
                    out.append(f'{p.relative_to(root).as_posix()}:{i + 1}: {ln.strip()[:200]}')
                    if len(out) >= limit:
                        return '\n'.join(out) + '\n... (more mentions omitted)'
    return '\n'.join(out) or 'no other mentions found'


def build_evidence(c, root):
    cand = {k: c.get(k) for k in ('repository', 'ref', 'commit', 'm_type', 'pattern', 'metadata_type', 'metadata_key',
                                  'resource_type', 'function', 'source_location', 'source_expr', 'sink_location',
                                  'sink_expr', 'score')}
    spath, sline = split_loc(c['source_location'])
    kpath, kline = split_loc(c['sink_location'])
    lines = read_lines(root / spath)
    s, e = enclosing_function(lines, sline)
    if e - s > MAX_FUNC_LINES:  # long function: keep the source-to-sink window
        lo = min(sline, kline if kpath == spath else sline) - 60
        hi = max(sline, kline if kpath == spath else sline) + 60
        s, e = max(s, lo), min(e, hi)
    body = '\n'.join(lines[s:e])
    parts = [
        '<evidence>',
        '<candidate>\n' + json.dumps(cand, indent=2) + '\n</candidate>',
        f'<function_source path="{spath}" lines="{s + 1}-{e}">\n{numbered(lines, s, e)}\n</function_source>',
    ]
    if kpath and kpath != spath:
        kl = read_lines(root / kpath)
        ks, ke = enclosing_function(kl, kline)
        parts.append(f'<function_source path="{kpath}" lines="{ks + 1}-{ke}">\n{numbered(kl, ks, min(ke, ks + MAX_FUNC_LINES))}\n</function_source>')
    parts += [
        '<callers>\n' + find_callers(root, func_short_name(c.get('function', ''))) + '\n</callers>',
        '<callees>\n' + find_callees(root, body) + '\n</callees>',
        '<rbac>\n' + find_rbac(root) + '\n</rbac>',
        '<metadata_docs>\n' + find_key_mentions(root, c.get('metadata_key', '')) + '\n</metadata_docs>',
        '</evidence>',
    ]
    ev = '\n\n'.join(parts)
    if len(ev) > MAX_EVIDENCE_CHARS:
        ev = ev[:MAX_EVIDENCE_CHARS] + '\n... (evidence truncated)\n</evidence>'
    return ev


# ---------------------------------------------------------------- model call
def call_model(user_text):
    key = ANTHROPIC_API_KEY or os.environ.get('ANTHROPIC_API_KEY')
    if not key:
        sys.exit('ANTHROPIC_API_KEY not set')
    payload = {'model': MODEL, 'max_tokens': MAX_TOKENS,
               'system': SYSTEM_PROMPT, 'messages': [{'role': 'user', 'content': user_text}]}
    if TEMPERATURE is not None:
        payload['temperature'] = TEMPERATURE
    if EFFORT:
        payload['output_config'] = {'effort': EFFORT}
    headers = {'x-api-key': key, 'anthropic-version': '2023-06-01', 'content-type': 'application/json'}
    for attempt in range(8):
        body = json.dumps(payload).encode()
        try:
            req = urllib.request.Request(API_URL, data=body, headers=headers, method='POST')
            with urllib.request.urlopen(req, timeout=300) as r:
                resp = json.loads(r.read())
            text = ''.join(b.get('text', '') for b in resp.get('content', []) if b.get('type') == 'text')
            usage = dict(resp.get('usage', {}))
            usage['stop_reason'] = resp.get('stop_reason')
            return text, usage
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 529):
                wait = int(e.headers.get('retry-after') or 0) or min(120, 5 * 2 ** attempt)
                time.sleep(wait)
                continue
            msg = e.read()[:500].decode('utf-8', 'replace')
            # parameters a model does not accept: drop them once and retry
            dropped = [k for k in ('temperature', 'output_config') if k in payload and k.split('_')[0] in msg]
            if e.code == 400 and dropped:
                for k in dropped:
                    payload.pop(k)
                print(f'  note: model rejected {dropped}; retrying without', file=sys.stderr)
                continue
            if e.code in (400, 401, 402, 403) and any(k in msg.lower() for k in ('credit', 'billing', 'balance', 'quota', 'api key', 'authentication')):
                STOP.set()  # stop the whole run; already finished results stay cached
            raise RuntimeError(f'API {e.code}: {msg}')
        except (urllib.error.URLError, TimeoutError):
            time.sleep(min(120, 5 * 2 ** attempt))
    raise RuntimeError('API retries exhausted')


def parse_answer(text):
    t = text.strip()
    t = re.sub(r'^```(?:json)?\s*|\s*```$', '', t)
    i, j = t.find('{'), t.rfind('}')
    if i < 0 or j <= i:
        return None
    try:
        return json.loads(t[i:j + 1])
    except json.JSONDecodeError:
        return None


# ---------------------------------------------------------------- citation check + severity
CITE = re.compile(r'^(.+?):(\d+)(?:-(\d+))?$')


def check_citations(ans, root):
    """Returns (n_cited, invalid_list, uncited_questions)."""
    n, invalid, uncited = 0, [], []
    for q, v in (ans.get('answers') or {}).items():
        ev = (v or {}).get('evidence') or []
        txt = str((v or {}).get('answer', '')).lower()
        if not ev and 'insufficient evidence' not in txt:
            uncited.append(q)
        for cite in ev:
            m = CITE.match(str(cite).strip())
            if not m:
                invalid.append(str(cite))
                continue
            n += 1
            lines = read_lines(root / m.group(1))
            if not lines or int(m.group(2)) > len(lines):
                invalid.append(str(cite))
    return n, invalid, uncited


def severity(ans, invalid, uncited):
    if ans is None:
        return 'P4', 'UNKNOWN', ['answer did not parse -> UNKNOWN']
    verdict = str(ans.get('verdict', 'UNKNOWN')).strip().upper()
    cond = {k: str((ans.get('conditions') or {}).get(k, 'unknown')).lower() for k in ('C1', 'C2', 'C3', 'C4')}
    notes = []
    if verdict == 'LIKELY_VULNERABLE' and (invalid or uncited):
        notes.append(f'downgraded to UNKNOWN: invalid citations {invalid[:3]} / uncited {uncited}')
        verdict = 'UNKNOWN'
    fails = [k for k, v in cond.items() if v.startswith('fail')]
    holds = [k for k, v in cond.items() if v.startswith('hold')]
    if verdict == 'LIKELY_VULNERABLE':
        if fails:
            notes.append(f'model verdict contradicts its own conditions ({",".join(fails)} fails)')
            return 'P3', verdict, notes
        return ('P1' if len(holds) == 4 else 'P2'), verdict, notes
    if verdict == 'LIKELY_SAFE':
        notes.append('fails: ' + (','.join(fails) or 'not stated'))
        return 'P5', verdict, notes
    if {'C1', 'C2'} <= set(holds) and not fails:
        return 'P3', 'UNKNOWN', notes
    return 'P4', 'UNKNOWN', notes


def short(s, n=400):
    s = ' '.join(str(s or '').split())
    return s if len(s) <= n else s[:n] + '…'


# ---------------------------------------------------------------- driver
def cand_id(c):
    k = f"{c['repository']}|{c['commit']}|{c['source_location']}|{c['sink_location']}|{c['pattern']}|{c['metadata_type']}"
    return hashlib.sha256(k.encode()).hexdigest()[:16]


def assess(c):
    if STOP.is_set():
        raise RuntimeError('skipped: run stopped (credit/limit)')
    root = checkout(c['repository'], c['commit'])
    evidence = build_evidence(c, root)
    task = TASK_PROMPT + (M2_NOTE if c['m_type'] == 'M2' else '')
    user = evidence + '\n\n' + task
    rec = {'id': cand_id(c), 'candidate': c, 'model': MODEL, 'temperature': TEMPERATURE, 'effort': EFFORT,
           'evidence_chars': len(evidence), 'est_input_tokens': (len(SYSTEM_PROMPT) + len(user)) // 4}
    if DRY_RUN:
        rec['dry_run'] = True
        (Path(OUT_DIR) / 'evidence').mkdir(parents=True, exist_ok=True)
        (Path(OUT_DIR) / 'evidence' / f"{rec['id']}.txt").write_text(user, encoding='utf-8')
        return rec
    text, usage = call_model(user)
    ans = parse_answer(text)
    n, invalid, uncited = check_citations(ans, root) if ans else (0, [], [])
    sev, verdict, notes = severity(ans, invalid, uncited)
    rec.update({'raw': text, 'answer': ans, 'usage': usage, 'n_citations': n, 'invalid_citations': invalid,
                'uncited_questions': uncited, 'severity': sev, 'final_verdict': verdict, 'notes': notes})
    return rec


def review_row(rec):
    c, a = rec['candidate'], rec.get('answer') or {}
    ans = a.get('answers') or {}
    get = lambda q: (ans.get(q) or {}).get('answer', '')
    cond = a.get('conditions') or {}
    exp = a.get('experiment') or {}
    cause = f"[Q3] {short(get('Q3_privileged_use'), 300)}  [Q6] {short(get('Q6_effect'), 300)}"
    remark = '; '.join(rec.get('notes', []) + [
        f"checks: {short(get('Q4_checks'), 200)}",
        f"bypass: {short(get('Q5_bypass'), 200)}",
        f"should write: {short(get('Q2_should_write'), 150)}",
    ])
    return {
        'severity': rec['severity'], 'level': SEVERITY[rec['severity']], 'verdict': rec['final_verdict'],
        'model_verdict': a.get('verdict', ''), 'form': a.get('form', ''),
        'C1': cond.get('C1', ''), 'C2': cond.get('C2', ''), 'C3': cond.get('C3', ''), 'C4': cond.get('C4', ''),
        'repository': c['repository'], 'm_type': c['m_type'], 'score': c['score'], 'pattern': c['pattern'],
        'metadata_type': c['metadata_type'], 'metadata_key': c['metadata_key'], 'function': c['function'],
        'source_url': c.get('source_url', ''), 'sink_url': c.get('sink_url', ''),
        'cause': cause, 'remark': remark,
        'who_can_write': short(get('Q1_can_write'), 250),
        'benign_value': short(exp.get('benign_value'), 150), 'forged_value': short(exp.get('forged_value'), 150),
        'tenant_permissions': short(exp.get('tenant_permissions'), 150),
        'expected_effect': short(exp.get('expected_effect'), 250), 'sar_check': short(exp.get('sar_check'), 150),
        'n_citations': rec.get('n_citations', 0), 'invalid_citations': len(rec.get('invalid_citations', [])),
        'manual_result': '', 'manual_note': '', 'id': rec['id'],
    }


def write_outputs(records):
    done = [r for r in records if not r.get('dry_run') and not r.get('error')]
    order = {'P1': 0, 'P2': 1, 'P3': 2, 'P4': 3, 'P5': 4}
    done.sort(key=lambda r: (order[r['severity']], -r['candidate']['score'], r['candidate']['repository']))
    rows = [review_row(r) for r in done]
    if rows:
        with (Path(OUT_DIR) / 'llm_review.csv').open('w', encoding='utf-8-sig', newline='') as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            for row in rows:
                w.writerow({k: ("'" + v if isinstance(v, str) and v.lstrip().startswith(('=', '+', '-', '@')) else v)
                            for k, v in row.items()})
    summ = {
        'model': MODEL, 'assessed': len(done), 'errors': sum(1 for r in records if r.get('error')),
        'severity': {f'{k} {SEVERITY[k]}': n for k, n in sorted(Counter(r['severity'] for r in done).items())},
        'by_m_type': {m: dict(Counter(r['severity'] for r in done if r['candidate']['m_type'] == m))
                      for m in sorted({r['candidate']['m_type'] for r in done})},
        'repositories_with_P1_P2': sorted({r['candidate']['repository'] for r in done if r['severity'] in ('P1', 'P2')}),
        'input_tokens': sum((r.get('usage') or {}).get('input_tokens', 0) for r in done),
        'output_tokens': sum((r.get('usage') or {}).get('output_tokens', 0) for r in done),
    }
    (Path(OUT_DIR) / 'llm_summary.json').write_text(json.dumps(summ, indent=2, ensure_ascii=False), encoding='utf-8')
    return summ


def alarm(done, total):
    """Loud notice when the run stops for credit/limit reasons."""
    msg = (f'额度不足或 API key 无效，运行已停止。\n'
           f'已完成 {done}/{total} 条，结果已保存在 {Path(OUT_DIR).resolve()}。\n'
           f'充值后直接重新运行本脚本，会自动跳过已完成的部分，从断点继续。\n'
           f'时间: {time.strftime("%Y-%m-%d %H:%M:%S")}\n')
    (Path(OUT_DIR) / 'STOPPED_NO_CREDIT.txt').write_text(msg, encoding='utf-8')
    print('\n' + '!' * 70 + '\n' + msg + '!' * 70)
    try:
        import winsound  # Windows: three beeps
        for _ in range(3):
            winsound.Beep(1000, 400)
    except Exception:
        print('\a\a\a', end='', flush=True)


def main():
    out = Path(OUT_DIR)
    out.mkdir(parents=True, exist_ok=True)
    (out / 'STOPPED_NO_CREDIT.txt').unlink(missing_ok=True)
    cands = json.loads(Path(INPUT).read_text(encoding='utf-8'))
    cands = [c for c in cands if c.get('m_type') in M_TYPES and c.get('score', 0) >= MIN_SCORE]
    uniq = {}
    for c in cands:  # identical source/sink/pattern pairs are assessed once
        uniq.setdefault(cand_id(c), c)
    cands = sorted(uniq.values(), key=lambda c: (-c['score'], c['repository'], c['source_location']))
    if LIMIT:
        cands = cands[:LIMIT]

    cache_path = out / 'llm_results.jsonl'
    cache = {}
    if cache_path.exists():
        for ln in cache_path.read_text(encoding='utf-8').splitlines():
            r = json.loads(ln)
            if not r.get('error') and not r.get('dry_run'):
                cache[r['id']] = r
    todo = [c for c in cands if cand_id(c) not in cache]
    print(f'{len(cands)} candidates selected, {len(cache)} already assessed, {len(todo)} to go'
          + ('  [DRY RUN]' if DRY_RUN else f'  model={MODEL}'))

    lock = threading.Lock()
    records = [cache[cand_id(c)] for c in cands if cand_id(c) in cache]
    with ThreadPoolExecutor(max_workers=WORKERS) as ex, cache_path.open('a', encoding='utf-8') as f:
        futs = {ex.submit(assess, c): c for c in todo}
        for i, fu in enumerate(as_completed(futs), 1):
            c = futs[fu]
            try:
                rec = fu.result()
            except Exception as e:
                rec = {'id': cand_id(c), 'candidate': c, 'error': str(e)[:500]}
            records.append(rec)
            with lock:
                if not rec.get('dry_run'):
                    f.write(json.dumps(rec, ensure_ascii=False) + '\n')
                    f.flush()
            tag = (rec.get('error') and 'ERROR ' + rec['error'][:80]) or \
                  (rec.get('dry_run') and f"~{rec['est_input_tokens']} tokens") or \
                  f"{rec['severity']} {SEVERITY[rec['severity']]}"
            print(f"  [{i}/{len(todo)}] {c['repository']} {c['m_type']} {c['sink_location']}: {tag}")

    if DRY_RUN:
        tok = sum(r.get('est_input_tokens', 0) for r in records if r.get('dry_run'))
        print(f'\nDRY RUN: about {tok:,} input tokens for {len(todo)} requests; evidence saved in {out / "evidence"}')
        return
    s = write_outputs(records)  # partial results are written too, so the CSV is usable after a stop
    print('\n' + json.dumps(s, indent=2, ensure_ascii=False))
    print(f'\nreview list -> {out / "llm_review.csv"}')
    if STOP.is_set():
        alarm(s['assessed'], len(cands))


if __name__ == '__main__':
    main()
