"""Построение графа доказательств по описанию конвейера.

Шаг 1. Признаки задач: сборка, публикация, проверки, внешние входы, права, обмен артефактами.
Шаг 2. Линия происхождения целевого артефакта: задачи публикации и все задачи, результаты
       которых им передаются (needs, артефакты, вызовы workflow_run).
Шаг 3. Детальный граф H = (W, F): исток, группы внешних входов, задачи, хранилища, устройство;
       у каждого ребра признаки Ц и К и класс по шкале табл. 2.2 диссертации.
Шаг 4. Свёртка по стадиям в профиль из пяти вершин v1..v5 и перечень свидетельств,
       которые конвейер способен породить, с отметкой зависимых (требование Т7).
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field

from . import rules
from .workflow import Job, Workflow, has_write

CODES = {3: 1.0, 2: 0.8, 1: 0.5, 0: 0.2}          # класс -> код веса ребра (табл. 2.2)
CLASS_NAME = {3: "критическая", 2: "сильная", 1: "средняя", 0: "слабая"}


def edge_class(c: int, k: int) -> int:
    """Номер класса = Ц + 2 - К (табл. 2.2)."""
    return c + 2 - k


@dataclass
class JobFacts:
    job: Job
    third_party: list = field(default_factory=list)   # Ref
    containers: list = field(default_factory=list)    # (образ, закреплён)
    downloads: list = field(default_factory=list)     # (url, проверен)
    pipe_shell: int = 0
    clones: list = field(default_factory=list)        # (url, закреплён)
    pkg_unpinned: int = 0
    pkg_hashed: int = 0
    system_pkg: bool = False
    evidence: set = field(default_factory=set)
    source_verify: set = field(default_factory=set)
    build: bool = False
    publish: bool = False
    docs_publish: bool = False
    channels: set = field(default_factory=set)
    sign_secrets: set = field(default_factory=set)
    uploads: list = field(default_factory=list)
    downloads_art: list = field(default_factory=list)  # имена или шаблоны; "*" - все
    cross_run_download: bool = False
    cache: bool = False
    verify: bool = False
    digest_from_needs: bool = False
    compare: bool = False
    ext_reference: bool = False
    pr_head_checkout: bool = False
    injection: int = 0
    checkout_self: bool = False
    text: str = ""

    @property
    def unpinned_code(self) -> list:
        """Незакреплённый сторонний код, исполняемый в задаче (причины для Т7)."""
        r = [f"действие {x.raw}" for x in self.third_party if not x.pinned and not x.platform]
        r += [f"образ {i}" for i, p in self.containers if not p]
        r += [f"загрузка {u}" for u, ok in self.downloads if not ok]
        if self.pipe_shell:
            r.append("загрузка с исполнением (curl | sh)")
        r += [f"репозиторий {u}" for u, p in self.clones if not p]
        if self.pkg_unpinned:
            r.append("пакеты без хешей")
        return r


def _job_text(j: Job) -> str:
    parts = [s.run for s in j.steps if s.run]
    for s in j.steps:
        parts += [f"{k}={v}" for k, v in (s.env or {}).items()]
        parts += [f"{k}={v}" for k, v in (s.with_ or {}).items()]
    return "\n".join(parts).replace("\\\n", " ")


def job_facts(j: Job) -> JobFacts:
    f = JobFacts(j)
    f.text = _job_text(j)
    f.containers = list(j.containers)
    if j.uses:  # вызов внешнего повторно используемого рабочего процесса
        f.third_party.append(j.uses)
        ev = rules.ACTION_EVIDENCE.get(_prefix(j.uses.name))
        if ev:
            f.evidence.add(ev)
    names = " ".join([j.id, j.name, j.wf]).lower()
    for s in j.steps:
        r = s.uses
        if r:
            if r.kind in ("action", "reusable"):
                f.third_party.append(r)
            elif r.kind == "docker":
                f.containers.append((r.raw, r.pinned))
            pre = _prefix(r.name)
            ev = rules.ACTION_EVIDENCE.get(pre)
            if ev:
                f.evidence.add(ev)
            if pre == "actions/attest":
                # actions/attest: по умолчанию аттестация происхождения SLSA, с sbom-path - аттестация SBOM
                if s.with_.get("sbom-path"):
                    f.evidence.add("s41")
                elif not any(s.with_.get(x) for x in ("predicate-type", "predicate", "predicate-path")) or \
                        "slsa.dev/provenance" in str(s.with_.get("predicate-type", "")):
                    f.evidence.add("s22")
                else:
                    f.evidence.add("s21")
            if r.name.startswith("fsfe/reuse-action") and "spdx" in str(s.with_.get("args", "")):
                f.evidence.add("s41")
            if r.name.startswith("aquasecurity/trivy-action") and str(s.with_.get("format", "")).lower() in ("cyclonedx", "spdx", "spdx-json"):
                f.evidence.add("s41")
            if r.name.startswith(rules.BUILD_ACTIONS):
                f.build = True
            if rules.PUBLISH_DOCS_ACTIONS.match(r.name):
                f.docs_publish = True
            for ch, ax, _ in rules.CHANNELS:
                if ax.match(r.name):
                    if ch == "container" and str(s.with_.get("push", "")).lower() in ("", "false"):
                        continue
                    f.channels.add(ch)
            if r.name.startswith("actions/upload-artifact"):
                f.uploads.append(str(s.with_.get("name", "artifact")))
            if r.name.startswith("actions/download-artifact") or r.name.startswith("dawidd6/action-download-artifact"):
                if s.with_.get("run-id") or s.with_.get("run_id") or r.name.startswith("dawidd6/"):
                    f.cross_run_download = True
                f.downloads_art.append(str(s.with_.get("name") or s.with_.get("pattern") or "*"))
            if r.name.startswith(rules.CACHE_ACTIONS) or (r.name.startswith(rules.SETUP_WITH_CACHE) and
                                                         (s.with_.get("cache") not in (None, False, "false", "")
                                                          or r.name.startswith(("swatinem/", "hendrikmuhs/", "mozilla-actions/")))):
                f.cache = True
            if r.name.startswith("actions/checkout"):
                repo = str(s.with_.get("repository", ""))
                ref = str(s.with_.get("ref", ""))
                if not repo or repo in ("${{ github.repository }}",):
                    f.checkout_self = True
                    if rules.PR_HEAD_REF.search(ref):
                        f.pr_head_checkout = True
                else:
                    f.clones.append((f"checkout {repo}", bool(rules.SHA40.match(ref))))
            if r.name.startswith(rules.VERIFY_ACTIONS[0]):
                f.verify = True
        if s.run:
            run = s.run.replace("\\\n", " ")
            for code, rx in rules.RUN_EVIDENCE:
                if rx.search(run):
                    f.evidence.add(code)
            f.evidence |= rules.command_evidence(run)
            for code, rx in rules.RUN_SOURCE_VERIFY:
                if rx.search(run):
                    f.source_verify.add(code)
            if rules.BUILD_RUN.search(run):
                f.build = True
            for ch, _, rx in rules.CHANNELS:
                if rx.search(run):
                    f.channels.add(ch)
            checksum_here = bool(rules.CHECKSUM.search(run))
            for m in rules.DOWNLOAD.finditer(run):
                url = re.search(r"https?://[^\s'\"|;&)]+", m.group(0)).group(0)
                f.downloads.append((url, checksum_here))
            f.pipe_shell += len(rules.PIPE_SHELL.findall(run))
            for m in rules.GIT_CLONE.finditer(run):
                url = re.search(r"(https?://|git@|git://)[^\s'\"]+", m.group(0)).group(0)
                f.clones.append((url, bool(rules.GIT_PINNED.search(run))))
            for line in run.splitlines():
                if rules.PIP_INSTALL.search(line) and not rules.PIP_HASHED.search(line) and "-r " not in line:
                    f.pkg_unpinned += 1
                elif rules.PIP_HASHED.search(line):
                    f.pkg_hashed += 1
                if rules.NPM_INSTALL.search(line) or rules.OTHER_PKG.search(line):
                    f.pkg_unpinned += 1
            if rules.SYSTEM_PKG.search(run):
                f.system_pkg = True
            if rules.VERIFY_RUN.search(run):
                f.verify = True
            if rules.COMPARE_RUN.search(run):
                f.compare = True
            f.injection += len(rules.INJECTION.findall(run))
    # публикация ПО: выпуск, хранилище, реестр пакетов; документация и отчёты исключаются
    step_names = " ".join(st.name for st in j.steps)
    if rules.DOCS_HINT.search(names) or (f.channels and rules.DOCS_HINT.search(step_names) and not (f.channels & {"release", "package"})):
        if f.channels:
            f.docs_publish = True
        f.channels = set()
    if f.channels == {"storage"} and rules.NOT_SOFTWARE_HINT.search(names):
        f.channels = set()
    f.publish = bool(f.channels - {"container"})
    # задача сборки по имени (build, rebuild, build-firmware ...), если команда сборки скрыта во входах
    if re.search(r"(^|[-_ /])(re)?build(s|er|ing)?($|[-_ /])", j.id.lower()) or \
            re.search(r"(^|[-_ /])(re)?build(s|er|ing)?($|[-_ /])", j.name.lower()):
        if any(st.run for st in j.steps) or any(st.uses for st in j.steps):
            f.build = True
    if re.search(r"needs\.[\w-]+\.outputs\.[\w-]*(digest|sha|hash)", f.text):
        f.digest_from_needs = True
    for m in rules.SIGN_SECRET.finditer(f.text):
        f.sign_secrets.add(m.group(1))
        f.evidence.add("s51" if rules.BOOT_SECRET.search(m.group(1)) else "s42")
    # сверка результата сборки с внешним эталоном (дайджест официального выпуска)
    envs = {**(j.wf_env or {}), **(j.job_env or {})}
    refs = [k for k, v in envs.items() if re.search(r"(OFFICIAL|REFERENCE|EXPECTED|GOLDEN|UPSTREAM)\w*(SHA|DIGEST|HASH)", str(k))
            and rules.HEX64.search(str(v))]
    if refs and f.build and any(r in f.text for r in refs):
        f.ext_reference = True
    return f


def _run(j: Job) -> str:
    """Запуск, в котором выполняется задача: корневой рабочий процесс (артефакты видны только внутри запуска)."""
    return j.key.split(":", 1)[0]


def _prefix(name: str) -> str:
    parts = name.split("/")
    key3 = "/".join(parts[:3])
    if key3 in rules.ACTION_EVIDENCE:
        return key3
    return "/".join(parts[:2])


# --------------------------------------------------------------------------- анализ репозитория
def edges_from(ev: set, flags: dict) -> dict:
    """Классы рёбер свёрнутого профиля по наличию проверок (табл. 2.2: класс = Ц + 2 - К, Ц = 1)."""
    k12 = 1 if (ev & {"s11", "s14"} or flags["src_pinned"]) else 0
    why12 = ("внешний исходный код закреплён по коммиту" if flags["src_pinned"] and not ev & {"s11", "s14"}
             else "проверка подписи коммита или тега") if k12 else "исходный код не проверяется"
    k34, why34 = 0, "получатель не проверяет результат из хранилища"
    if "s31" in ev:
        k34, why34 = 1, "сверка с дайджестом или аттестацией"
    if "s23" in ev and flags["s23_consumer"]:
        k34, why34 = 2, "сравнение с повторной сборкой"
    k45 = 1 if "s51" in ev else 0
    edges = {
        "e12": {"c": 1, "k": k12, "why": why12},
        "e23": {"c": 1, "k": 0, "why": "хранилище не проверяет результат сборки"},
        "e34": {"c": 1, "k": k34, "why": why34},
        "e45": {"c": 1, "k": k45, "why": "подпись образа для загрузчика" if k45 else "подписи для загрузчика нет"},
    }
    for e in edges.values():
        e["class"] = edge_class(e["c"], e["k"])
        e["w"] = CODES[e["class"]]
    return edges


@dataclass
class RepoResult:
    name: str
    workflows: int
    jobs: int
    category: str
    target_jobs: list
    lineage: list
    build_jobs: list
    evidence: dict          # тип -> {"jobs": [...], "dependent": [причины]}
    edges: dict             # e12, e23, e34, e45 -> {"c":..,"k":..,"class":..,"why":..}
    edges_t7: dict          # те же рёбра, если зависимые свидетельства не учитываются
    inputs: dict            # статистика внешних входов
    hygiene: dict           # диагностика конвейера
    detailed: dict          # детальный граф для рисунков
    errors: list


def _match_artifact(pattern: str, names: list) -> list:
    if pattern == "*":
        return names
    if "${{" in pattern:  # выражение: не вычисляется, консервативно считаем совпадением любое имя
        return names
    return [n for n in names if fnmatch.fnmatch(n, pattern) or n == pattern]


def analyze_repo(name: str, workflows: list[Workflow]) -> RepoResult:
    wfs = [w for w in workflows if not w.callable_only]
    errors = [e for w in workflows for e in w.errors]
    jobs = [j for w in wfs for j in w.jobs]
    facts = {j.key: job_facts(j) for j in jobs}
    by_key = {j.key: j for j in jobs}
    wf_of = {j.key: next(w for w in wfs if j in w.jobs) for j in jobs}

    def trusted_trigger(j: Job) -> bool:
        ev = j.events
        return bool(ev) and not ev <= {"pull_request", "pull_request_target", "merge_group", "issue_comment",
                                        "pull_request_review", "pull_request_review_comment", "issues"}

    # производители артефактов (по рабочему процессу)
    producers = {}
    for j in jobs:
        for n in facts[j.key].uploads:
            producers.setdefault((_run(j), n), []).append(j.key)

    # целевые задачи
    pub = [j.key for j in jobs if facts[j.key].publish and trusted_trigger(j)]
    cont = [j.key for j in jobs if "container" in facts[j.key].channels and trusted_trigger(j)]
    if pub:
        category, targets = "publish", pub
    elif False and cont:
        category, targets = "container", cont
    else:
        targets = [j.key for j in jobs if trusted_trigger(j) and facts[j.key].uploads and
                   (facts[j.key].build or any(n for n in facts[j.key].uploads))
                   and (facts[j.key].build or facts[j.key].evidence & {"s22", "s42", "s51"})]
        category = "artifacts" if targets else "checks"

    # линия происхождения: обратное замыкание по needs, артефактам и workflow_run
    lineage, stack = set(), list(targets)
    while stack:
        k = stack.pop()
        if k in lineage or k not in by_key:
            continue
        lineage.add(k)
        j = by_key[k]
        stack += [n for n in j.needs if n in by_key]
        f = facts[k]
        for pat in f.downloads_art:
            for (wf, n), ks in producers.items():
                if wf == _run(j) and _match_artifact(pat, [n]):
                    stack += ks
        if f.cross_run_download or "workflow_run" in j.events:
            ups = (wf_of[k].raw_on or {}).get("workflow_run") or {}
            up_names = ups.get("workflows", []) if isinstance(ups, dict) else []
            for w in wfs:
                if w.name in up_names or w.path.split("/")[-1] in up_names:
                    stack += [x.key for x in w.jobs if facts[x.key].uploads]
    lineage = sorted(lineage)
    builds = [k for k in lineage if facts[k].build]

    # свидетельства и их зависимость (Т7)
    evidence = {}
    # задачи, выполняемые на ревизии ветки или тега (с учётом условия if задачи)
    pushed_jobs = [j for j in jobs if "push" in j.events or (j.tag_push and bool(j.events))]
    def add(code, k, dep=None):
        e = evidence.setdefault(code, {"jobs": [], "dependent": []})
        if k not in e["jobs"]:
            e["jobs"].append(k)
        if dep:
            e["dependent"].append(f"{k}: {dep}")
    for k in lineage:
        f = facts[k]
        for code in f.evidence:
            dep = None
            if code in ("s21", "s22", "s42", "s51") and f.unpinned_code:
                dep = "; ".join(f.unpinned_code[:3]) + (" …" if len(f.unpinned_code) > 3 else "")
            add(code, k, dep)
        for code in f.source_verify:
            add(code, k)
    # s13 и s43 засчитываются и вне линии, если запускаются на ревизии ветки или тега (не только PR)
    for j in pushed_jobs:
        for code in ("s13", "s43"):
            if code in facts[j.key].evidence and code not in evidence:
                add(code, j.key)
                evidence[code]["outside_lineage"] = True
    # s23: потребитель сравнивает результаты двух задач сборки
    cache_poison = _cache_poisoning(wfs, facts)
    for k in lineage:
        f = facts[k]
        if not f.compare:
            continue
        srcs = set()
        for pat in f.downloads_art:
            for (wf, n), ks in producers.items():
                if wf == _run(by_key[k]) and _match_artifact(pat, [n]):
                    srcs |= {x for x in ks if facts[x].build}
        if len(srcs) >= 2:
            shared = _shared_unpinned([facts[x] for x in srcs])
            if all(facts[x].cache for x in srcs) and cache_poison:
                shared.append("общий кэш, доступный недоверенным запускам")
            add("s23", k, ("; ".join(shared)) if shared else None)
        if f.build and ("reprotest" in f.text or "diffoscope" in f.text):
            add("s23", k)
    for k in lineage:
        if facts[k].ext_reference:
            add("s24", k)
    # s31: потребитель сверяет полученный из хранилища результат с дайджестом или аттестацией
    for k in lineage:
        f = facts[k]
        if f.downloads_art and f.verify:
            add("s31", k)
    # s32: права заданы явно, запись в хранилище выпуска только у задач публикации
    if lineage and all(by_key[k].perms_explicit for k in lineage) and \
            not any(has_write(by_key[k].permissions, "contents") or has_write(by_key[k].permissions, "packages")
                    for k in lineage if not facts[k].publish):
        add("s32", lineage[0])
    if cache_poison:
        for k in lineage:
            if facts[k].cache:
                for code in ("s21", "s22", "s42", "s51"):
                    if code in evidence and k in evidence[code]["jobs"]:
                        evidence[code]["dependent"].append(f"{k}: кэш, доступный недоверенным запускам")

    # рёбра свёрнутого профиля
    ext_src = [p for k in builds for _, p in facts[k].clones]
    flags = {"src_pinned": bool(ext_src) and all(ext_src),
             "s23_consumer": any(facts[x].downloads_art for x in evidence.get("s23", {}).get("jobs", []))}
    edges = edges_from(set(evidence), flags)
    independent = {c for c, e in evidence.items() if not e["dependent"]}
    edges_t7 = edges_from(independent, flags)

    # внешние входы задач линии (или всех задач, если линии нет)
    scope = lineage or [j.key for j in jobs]
    tp = [r for k in scope for r in facts[k].third_party]
    inputs = {
        "third_party_refs": len(tp),
        "third_party_unpinned": sum(not r.pinned for r in tp),
        "third_party_unpinned_nonplatform": sum(not r.pinned and not r.platform for r in tp),
        "containers": sum(len(facts[k].containers) for k in scope),
        "containers_unpinned": sum(not p for k in scope for _, p in facts[k].containers),
        "downloads": sum(len(facts[k].downloads) for k in scope),
        "downloads_unverified": sum(not ok for k in scope for _, ok in facts[k].downloads),
        "pipe_shell": sum(facts[k].pipe_shell for k in scope),
        "clones": sum(len(facts[k].clones) for k in scope),
        "clones_unpinned": sum(not p for k in scope for _, p in facts[k].clones),
        "pkg_unpinned": sum(facts[k].pkg_unpinned for k in scope),
        "jobs_with_unpinned_code": sum(bool(facts[k].unpinned_code) for k in scope),
        "scope_jobs": len(scope),
    }
    all_tp = [r for j in jobs for r in facts[j.key].third_party]
    hygiene = {
        "all_third_party_refs": len(all_tp),
        "all_third_party_unpinned": sum(not r.pinned for r in all_tp),
        "pwn_request_jobs": [j.key for j in jobs if (j.events & {"pull_request_target", "issue_comment", "workflow_run"})
                             and facts[j.key].pr_head_checkout],
        "workflow_run_artifacts": [j.key for j in jobs if "workflow_run" in j.events and facts[j.key].cross_run_download],
        "cache_poisoning_path": cache_poison,
        "lineage_cache_jobs": [k for k in lineage if facts[k].cache],
        "injection_points": sum(facts[j.key].injection for j in jobs),
        "jobs_explicit_permissions": sum(j.perms_explicit for j in jobs),
        "jobs_total": len(jobs),
        "write_all": [j.key for j in jobs if j.permissions == "write-all"],
        "idtoken_unpinned": [k for k in lineage if has_write(by_key[k].permissions, "id-token") and facts[k].unpinned_code],
        "self_hosted_pr": [j.key for j in jobs if j.self_hosted and j.events & {"pull_request", "pull_request_target"}],
        "self_hosted": sum(j.self_hosted for j in jobs),
    }
    detailed = _detailed_graph(lineage, facts, by_key, producers, evidence)
    return RepoResult(name, len(wfs), len(jobs), category, sorted(targets), lineage, builds, evidence, edges,
                      edges_t7, inputs, hygiene, detailed, errors)


def _shared_unpinned(fs: list) -> list:
    sets = []
    for f in fs:
        s = {x.raw for x in f.third_party if not x.pinned} | {i for i, p in f.containers if not p} | \
            {u for u, ok in f.downloads if not ok} | {u for u, p in f.clones if not p}
        sets.append(s)
    common = set.intersection(*sets) if sets else set()
    return [f"общий незакреплённый вход {x}" for x in sorted(common)][:3]


def _cache_poisoning(wfs: list, facts: dict) -> bool:
    """Есть задача в недоверенном контексте, исполняющая код запроса на слияние и пишущая кэш."""
    for w in wfs:
        if w.events & {"pull_request_target", "workflow_run", "issue_comment"}:
            for j in w.jobs:
                if facts[j.key].cache and facts[j.key].pr_head_checkout:
                    return True
    return False


def _detailed_graph(lineage, facts, by_key, producers, evidence) -> dict:
    """Детальный граф для рисунков: исток, группы входов, задачи, хранилища, выпуск, устройство."""
    nodes, edges = [], []
    if not lineage:
        return {"nodes": nodes, "edges": edges}
    nodes.append({"id": "SRC", "label": "исходный код (ревизия запуска)", "stage": "ИК"})
    sv = 1 if evidence.get("s11") or evidence.get("s14") else 0
    pinned_any = unpinned_any = False
    for k in lineage:
        f = facts[k]
        st = "Р4" if f.publish else ("С" if f.build else "Р4/контроль")
        nodes.append({"id": k, "label": by_key[k].id, "stage": st,
                      "evidence": sorted(c for c in evidence if k in evidence[c]["jobs"])})
        if f.checkout_self:
            edges.append({"u": "SRC", "v": k, "c": 1 if f.build else 0, "k": sv})
        pin = [x for x in f.third_party if x.pinned] + [1 for _, p in f.containers if p] + [1 for _, ok in f.downloads if ok]
        unp = f.unpinned_code
        if pin:
            pinned_any = True
            edges.append({"u": "INP", "v": k, "c": 1, "k": 1})
        if unp:
            unpinned_any = True
            edges.append({"u": "INU", "v": k, "c": 1, "k": 0})
        for n in by_key[k].needs:
            if n in facts and n in lineage and not (facts[n].uploads and set(facts[k].downloads_art)):
                edges.append({"u": n, "v": k, "c": 0, "k": 0})
        for pat in f.downloads_art:
            for (wf, n), ks in producers.items():
                if wf == _run(by_key[k]) and _match_artifact(pat, [n]) and any(x in lineage for x in ks):
                    sid = f"A:{wf}:{n}"
                    if not any(x["id"] == sid for x in nodes):
                        nodes.append({"id": sid, "label": f"артефакт {n}", "stage": "Р3"})
                        for x in ks:
                            if x in lineage:
                                edges.append({"u": x, "v": sid, "c": 1, "k": 0})
                    kk = 2 if (f.compare and len(ks) >= 1 and "s23" in evidence and k in evidence["s23"]["jobs"]) else \
                        (1 if (f.verify or f.digest_from_needs) else 0)
                    edges.append({"u": sid, "v": k, "c": 1, "k": kk})
        if f.publish:
            edges.append({"u": k, "v": "REL", "c": 1, "k": 0})
    if pinned_any:
        nodes.append({"id": "INP", "label": "закреплённые внешние входы", "stage": "С"})
    if unpinned_any:
        nodes.append({"id": "INU", "label": "незакреплённые внешние входы", "stage": "С"})
    if any(e["v"] == "REL" for e in edges):
        nodes.append({"id": "REL", "label": "хранилище выпусков", "stage": "Р4"})
        nodes.append({"id": "DEV", "label": "устройство", "stage": "О"})
        edges.append({"u": "REL", "v": "DEV", "c": 1, "k": 1 if "s51" in evidence else 0})
    for e in edges:
        e["class"] = edge_class(e["c"], e["k"])
    return {"nodes": nodes, "edges": edges}
