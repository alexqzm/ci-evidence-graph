"""Разбор описаний конвейеров GitHub Actions в модель: рабочие процессы, задачи, шаги.

Повторно используемые рабочие процессы и составные действия из того же репозитория
подставляются на место вызова. Внешние ссылки остаются ссылками с признаком закрепления.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from . import rules

EXPR = re.compile(r"\$\{\{.*?\}\}", re.S)


@dataclass
class Ref:
    raw: str
    kind: str          # action | reusable | local | docker
    name: str          # owner/repo[/path] в нижнем регистре, локальный путь или образ
    ref: str
    pinned: bool
    platform: bool = False
    locked: bool = False   # закреплена записью lock-файла (.github/workflows/actions.lock), а не хешем в uses:


@dataclass
class Step:
    name: str
    uses: Ref | None
    run: str
    with_: dict
    env: dict
    origin: str = "job"
    if_: str = ""                  # условие шага
    continue_on_error: bool = False
    shell: str = ""                # shell: шага или defaults.run.shell задачи и процесса


@dataclass
class Job:
    key: str
    wf: str
    id: str
    name: str
    needs: list
    runs_on: str
    self_hosted: bool
    permissions: object
    perms_explicit: bool
    if_: str
    steps: list
    containers: list            # [(образ, закреплён)]
    uses: Ref | None            # внешний повторно используемый рабочий процесс
    outputs: dict
    environment: str | None
    events: set
    tag_push: bool
    wf_env: dict
    job_env: dict
    matrix_text: str = ""
    continue_on_error: bool = False


@dataclass
class Workflow:
    path: str
    name: str
    events: set
    tag_push: bool
    raw_on: object
    jobs: list = field(default_factory=list)
    callable_only: bool = False
    errors: list = field(default_factory=list)
    lock: bool = False     # процесс подключён к lock-файлу


def parse_ref(uses: str) -> Ref:
    u = uses.strip()
    if u.startswith("./"):
        return Ref(u, "local", u, "", True)
    if u.startswith("$/"):
        # ссылка на тот же репозиторий (с июля 2026 г.): действие или процесс из исполняемого коммита, без checkout
        return Ref(u, "local", "./" + u[2:], "", True)
    if u.startswith("docker://"):
        img = u[len("docker://"):]
        return Ref(u, "docker", img.split("@")[0].split(":")[0].lower(), img, bool(rules.DIGEST.search(u)))
    name, _, ref = u.partition("@")
    name_l = name.lower()
    kind = "reusable" if re.search(r"\.github/workflows/[^/]+\.ya?ml$", name_l) else "action"
    owner = name_l.split("/")[0]
    return Ref(u, kind, name_l, ref, bool(rules.SHA40.match(ref)), owner in rules.PLATFORM_OWNERS)


EVENT_EQ = re.compile(r"github\.event_name\s*==\s*['\"]([\w-]+)['\"]")
EVENT_NE = re.compile(r"^\s*\(?\s*github\.event_name\s*!=\s*['\"]([\w-]+)['\"]\s*\)?\s*$")


def narrow_events(events: set, cond) -> set:
    """Сужение событий задачи по её условию if на github.event_name.

    Сужение выполняется, только если каждая альтернатива (||) требует определённого события,
    а исключение события (!=) учитывается только в чистой конъюнкции. Иначе события не меняются.
    """
    c = str(cond or "").replace("${{", "").replace("}}", "").strip()
    ev = set(events)
    if not c or not ev:
        return ev
    alts = c.split("||")
    eqs = [EVENT_EQ.findall(a) for a in alts]
    if all(eqs):
        ev &= {e for x in eqs for e in x}
    if "||" not in c:
        for part in c.split("&&"):
            m = EVENT_NE.match(part)
            if m:
                ev.discard(m.group(1))
    return ev


def _events(on) -> tuple[set, bool, dict]:
    if on is None:
        return set(), False, {}
    if isinstance(on, str):
        return {on}, False, {on: None}
    if isinstance(on, list):
        return {str(e) for e in on}, False, {str(e): None for e in on}
    if isinstance(on, dict):
        ev = {str(k) for k in on}
        push = on.get("push") or {}
        tag_push = isinstance(push, dict) and ("tags" in push or "tags-ignore" in push)
        return ev, tag_push, on
    return set(), False, {}


def _perm(p) -> tuple[object, bool]:
    if p is None:
        return None, False
    return p, True


def has_write(perms, scope: str | None = None) -> bool:
    if perms in ("write-all",):
        return True
    if isinstance(perms, dict):
        if scope:
            return perms.get(scope) == "write"
        return any(v == "write" for v in perms.values())
    return False


def _container_images(job: dict) -> list:
    out = []
    c = job.get("container")
    img = c.get("image") if isinstance(c, dict) else c
    if isinstance(img, str) and img.strip():
        out.append((img, bool(rules.DIGEST.search(img)) or "${{" in img))
    for _, s in (job.get("services") or {}).items():
        if isinstance(s, dict) and isinstance(s.get("image"), str):
            out.append((s["image"], bool(rules.DIGEST.search(s["image"]))))
    return out


def _load_yaml(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    return yaml.safe_load(text)


def _composite_steps(root: Path, local: str, depth: int, seen: set) -> list | None:
    p = (root / local[2:]).resolve()
    for cand in (p / "action.yml", p / "action.yaml"):
        if cand.exists() and str(cand) not in seen:
            try:
                d = _load_yaml(cand) or {}
            except Exception:
                return None
            runs = d.get("runs") or {}
            if runs.get("using") != "composite":
                return []
            seen = seen | {str(cand)}
            return _steps(root, runs.get("steps") or [], f"composite:{local}", depth + 1, seen)
    return None


def _truthy(v) -> bool:
    """continue-on-error: выражение считается возможной истиной (консервативно для проверок)."""
    return v is not None and v is not False and str(v).strip().lower() not in ("false", "0", "")


def _default_shell(d) -> str:
    """defaults.run.shell процесса или задачи."""
    run = ((d.get("defaults") or {}) if isinstance(d.get("defaults"), dict) else {}).get("run")
    return str(run.get("shell") or "") if isinstance(run, dict) else ""


def _steps(root: Path, raw: list, origin: str, depth: int = 0, seen: set = frozenset(),
           default_shell: str = "") -> list:
    out = []
    for s in raw or []:
        if not isinstance(s, dict):
            continue
        ref = parse_ref(str(s["uses"])) if s.get("uses") else None
        run = s.get("run") if isinstance(s.get("run"), str) else ""
        w = s.get("with") if isinstance(s.get("with"), dict) else {}
        env = s.get("env") if isinstance(s.get("env"), dict) else {}
        cond = s.get("if")
        coe = s.get("continue-on-error")
        step = Step(str(s.get("name") or (ref.raw if ref else run.split("\n")[0][:60])), ref, run, w, env, origin,
                    "" if cond is None else str(cond), _truthy(coe), str(s.get("shell") or default_shell or ""))
        out.append(step)
        if ref and ref.kind == "local" and depth < 4:
            inner = _composite_steps(root, ref.name, depth, set(seen))
            if inner:
                for st in inner:            # условие и continue-on-error вызова действуют на все его шаги
                    if step.if_.strip():
                        st.if_ = f"({step.if_}) && ({st.if_})" if st.if_.strip() else step.if_
                    st.continue_on_error = st.continue_on_error or step.continue_on_error
                out.extend(inner)
    return out


def load_workflow(root: Path, path: Path, caller: dict | None = None, depth: int = 0) -> Workflow:
    rel = str(path.relative_to(root))
    try:
        d = _load_yaml(path) or {}
    except Exception as e:  # синтаксическая ошибка YAML
        return Workflow(rel, rel, set(), False, None, errors=[f"yaml: {e.__class__.__name__}"])
    if not isinstance(d, dict):
        return Workflow(rel, rel, set(), False, None, errors=["not a mapping"])
    on = d.get("on", d.get(True))
    events, tag_push, on_d = _events(on)
    wf = Workflow(rel, str(d.get("name") or rel), events, tag_push, on_d)
    wf.callable_only = events <= {"workflow_call"} and bool(events)
    top_perm, top_explicit = _perm(d.get("permissions"))
    wf_env = d.get("env") if isinstance(d.get("env"), dict) else {}
    if caller:  # подстановка вызова: события и права берутся у вызывающего
        events, tag_push = caller["events"], caller["tag_push"]
        if not top_explicit and caller["perms_explicit"]:
            top_perm, top_explicit = caller["permissions"], True
    for jid, j in (d.get("jobs") or {}).items():
        if not isinstance(j, dict):
            continue
        prefix = f"{caller['key']}/" if caller else f"{rel}:"
        key = f"{prefix}{jid}"
        needs = j.get("needs") or []
        needs = [needs] if isinstance(needs, str) else list(needs)
        needs = [f"{prefix}{n}" for n in needs]
        jp, jexp = _perm(j.get("permissions"))
        perms, explicit = (jp, True) if jexp else (top_perm, top_explicit)
        runs_on = j.get("runs-on")
        ro = " ".join(map(str, runs_on)) if isinstance(runs_on, list) else str(runs_on or "")
        if isinstance(runs_on, dict):
            ro = " ".join(map(str, runs_on.get("labels", []) if isinstance(runs_on.get("labels"), list) else [runs_on.get("labels", "")])) + " " + str(runs_on.get("group", ""))
        matrix_text = str((j.get("strategy") or {}).get("matrix") or "")
        if "${{" in ro:
            self_hosted = "self-hosted" in matrix_text
        else:
            labels = ro.split()
            self_hosted = "self-hosted" in labels or (bool(labels) and not all(rules.GITHUB_HOSTED.match(x) for x in labels))
        uses = j.get("uses")
        jref = parse_ref(str(uses)) if uses else None
        jev = narrow_events(events, j.get("if"))
        jif = str(j.get("if") or "")
        if caller and caller.get("if"):    # условие вызывающей задачи действует на все задачи процесса
            jif = f"({caller['if']}) && ({jif})" if jif.strip() else caller["if"]
        job = Job(key, rel, str(jid), str(j.get("name") or jid), needs, ro, self_hosted, perms, explicit,
                  jif, _steps(root, j.get("steps") or [], "job", default_shell=_default_shell(j) or _default_shell(d)),
                  _container_images(j),
                  None, j.get("outputs") if isinstance(j.get("outputs"), dict) else {},
                  (j.get("environment") if isinstance(j.get("environment"), str)
                   else (j.get("environment") or {}).get("name") if isinstance(j.get("environment"), dict) else None),
                  jev, tag_push, wf_env, j.get("env") if isinstance(j.get("env"), dict) else {}, matrix_text,
                  _truthy(j.get("continue-on-error")))
        if jref and jref.kind == "local" and depth < 3:
            target = (root / jref.name[2:]).resolve()
            if not str(target).startswith(str(root)):
                target = root / "__outside__"
            if target.exists():
                sub = load_workflow(root, target, {"key": key, "events": jev, "tag_push": tag_push,
                                                   "permissions": perms, "perms_explicit": explicit,
                                                   "if": jif}, depth + 1)
                for sj in sub.jobs:
                    if not sj.needs:
                        sj.needs = list(needs)
                wf.jobs.extend(sub.jobs)
                wf.jobs.append(Job(key, rel, str(jid), str(j.get("name") or jid), needs + [x.key for x in sub.jobs],
                                   "", False, perms, explicit, "", [], [], None, {}, None, set(jev), tag_push,
                                   wf_env, {}, ""))
                continue
            wf.errors.append(f"unresolved local workflow {jref.name}")
        elif jref:
            job.uses = jref
        wf.jobs.append(job)
    return wf


LOCK_COMMIT = re.compile(r"^(?:sha1-)?([0-9a-f]{40})$")


@dataclass
class Lock:
    """Lock-файл GitHub Actions (.github/workflows/actions.lock, создаётся gh actions-lock).

    workflows: путь подключённого процесса -> ключи его зависимостей «owner/repo@ref»;
    commits: ключ -> записанный коммит. Для подключённого процесса GitHub исполняет записанный коммит
    каждой зависимости, даже если в uses: стоит тег или ветка."""
    workflows: dict
    commits: dict
    error: str = ""


def lock_key(ref: Ref) -> str:
    """Ключ записи lock-файла: репозиторий действия без подкаталога и ссылка (actions/cache/restore@v6 -> actions/cache@v6)."""
    return f"{'/'.join(ref.name.split('/')[:2])}@{ref.ref}"


def _lock_entry_key(s: str) -> str:
    name, _, ref = str(s).strip().partition("@")
    return f"{'/'.join(name.lower().split('/')[:2])}@{ref}"


def load_lock(root: Path) -> Lock | None:
    p = Path(root) / ".github" / "workflows" / "actions.lock"
    if not p.exists():
        return None
    try:
        d = _load_yaml(p) or {}
    except Exception as e:
        return Lock({}, {}, f"actions.lock: {e.__class__.__name__}")
    if not isinstance(d, dict):
        return Lock({}, {}, "actions.lock: not a mapping")
    wfs = {}
    for path, deps in (d.get("workflows") or {}).items():
        key = str(path)[2:] if str(path).startswith("./") else str(path)
        wfs[key] = {_lock_entry_key(x) for x in (deps or []) if isinstance(x, str)}
    commits = {}
    for k, v in (d.get("dependencies") or {}).items():
        m = LOCK_COMMIT.match(str((v or {}).get("commit", "")).strip()) if isinstance(v, dict) else None
        if m:
            commits[_lock_entry_key(k)] = m.group(1)
    return Lock(wfs, commits)


def apply_lock(wf: Workflow, lock: Lock) -> None:
    """Ссылка на действие или процесс в подключённом процессе закреплена, если она записана в lock-файле с коммитом:
    в списке самого процесса или процесса, из которого подставлены задачи (вызовы ./.github/workflows/…).
    Пакеты, образы, загрузки и клонирование lock-файл не охватывает."""
    if wf.path not in lock.workflows:
        return
    wf.lock = True
    for j in wf.jobs:
        allowed = lock.workflows.get(wf.path, set()) | lock.workflows.get(j.wf, set())
        refs = [s.uses for s in j.steps if s.uses] + ([j.uses] if j.uses else [])
        for r in refs:
            if r.kind in ("action", "reusable") and not r.pinned:
                k = lock_key(r)
                if k in allowed and k in lock.commits:
                    r.pinned = r.locked = True


def load_repo(root: Path) -> list[Workflow]:
    root = Path(root).resolve()
    wdir = root / ".github" / "workflows"
    files = sorted(list(wdir.glob("*.yml")) + list(wdir.glob("*.yaml"))) if wdir.exists() else []
    wfs = [load_workflow(root, f) for f in files]
    lock = load_lock(root)
    if lock:
        if lock.error and wfs:
            wfs[0].errors.append(lock.error)
        for wf in wfs:
            apply_lock(wf, lock)
    return wfs
