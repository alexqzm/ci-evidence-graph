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

# события, по которым код и данные могут прийти от недоверенного участника
PR_LIKE = {"pull_request", "pull_request_target", "merge_group", "issue_comment",
           "pull_request_review", "pull_request_review_comment", "issues"}
CODES = {3: 1.0, 2: 0.8, 1: 0.5, 0: 0.2}          # класс -> код веса ребра (табл. 2.2)
CLASS_NAME = {3: "критическая", 2: "сильная", 1: "средняя", 0: "слабая"}


def edge_class(t: int, c: int) -> int:
    """Номер класса = T + 2 - C (T - результат передаётся целиком, C - уровень контроля)."""
    return t + 2 - c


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
    # строгое засчитывание контроля: шаг безусловный, без continue-on-error и подавления кода возврата
    verify_strict: bool = False
    compare_strict: bool = False
    source_verify_strict: set = field(default_factory=set)
    first_check_step: int = 10 ** 6       # номер первого шага строгой сверки или сравнения
    first_publish_step: int = 10 ** 6     # номер первого шага публикации
    publish_unguarded: bool = False       # шаг публикации может выполниться после проваленного шага (always() и др.)
    first_download_step: int = 10 ** 6    # первая загрузка артефакта из хранилища запуска
    download_steps: list = field(default_factory=list)         # все загрузки артефакта (алгоритм 2, шаг 3)
    verify_bound_steps: list = field(default_factory=list)     # все строгие сверки с эталоном вне хранилища
    compare_strict_steps: list = field(default_factory=list)   # все строгие сравнения файлов
    first_build_step: int = 10 ** 6       # первый шаг сборки
    first_sign_step: int = 10 ** 6        # первый шаг, создающий подпись или аттестацию (R16)
    verify_bound_step: int = 10 ** 6      # первая строгая сверка с эталоном вне хранилища артефактов запуска
    bound_output_steps: list = field(default_factory=list)   # (шаг, задачи): сверки с дайджестами из выходных значений
    compare_strict_step: int = 10 ** 6    # первое строгое сравнение файлов (cmp, diffoscope, diff -r, -q)
    compare_cmd: bool = False             # команда сравнения файлов (без sha256sum -c)
    device_sign: bool = False             # подпись образа ключом загрузчика или агента обновления
    s42_explicit: bool = False            # подпись пакета явной командой или действием, а не только ключ в секретах
    cache_save: bool = False              # задача может записать кэш
    implicit: set = field(default_factory=set)   # свидетельства, создаваемые действием по умолчанию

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


def _digest_output_refs(s, j: Job) -> set:
    """Задачи, дайджест из выходных значений которых использует шаг сверки (в команде или окружении шага, задачи)."""
    text = "\n".join([s.run or ""] + [str(v) for v in (s.env or {}).values()] +
                      [str(v) for v in (j.job_env or {}).values()])
    return {m.group(1) for m in rules.DIGEST_OUTPUT_REF.finditer(text)}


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
    for i, s in enumerate(j.steps):
        strict = (not s.if_ or bool(rules.TRIVIAL_IF.match(s.if_))) and not s.continue_on_error and not j.continue_on_error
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
                if ev == "s42":
                    f.s42_explicit = True
            if pre == "actions/attest":
                # actions/attest: по умолчанию аттестация происхождения SLSA, с sbom-path - аттестация SBOM
                if s.with_.get("sbom-path"):
                    f.evidence.add("s41")
                elif not any(s.with_.get(x) for x in ("predicate-type", "predicate", "predicate-path")) or \
                        "slsa.dev/provenance" in str(s.with_.get("predicate-type", "")):
                    f.evidence.add("s22")
                else:
                    f.evidence.add("s21")
            if r.name.startswith("pypa/gh-action-pypi-publish") and _pep740_default(r.ref, s.with_, j):
                # аттестация публикации PEP 740 по умолчанию (версия 1.11.0 и новее, доверенная публикация):
                # подпись дистрибутива удостоверением рабочего процесса, а не аттестация происхождения
                f.evidence.add("s42")
                f.s42_explicit = True
                f.implicit.add("s42: аттестация публикации PEP 740 по умолчанию")
            if r.name.startswith("fsfe/reuse-action") and "spdx" in str(s.with_.get("args", "")):
                f.evidence.add("s41")
            if r.name.startswith("aquasecurity/trivy-action") and str(s.with_.get("format", "")).lower() in ("cyclonedx", "spdx", "spdx-json"):
                f.evidence.add("s41")
            if r.name.startswith(rules.BUILD_ACTIONS):
                f.build = True
                f.first_build_step = min(f.first_build_step, i)
            if rules.PUBLISH_DOCS_ACTIONS.match(r.name):
                f.docs_publish = True
            for ch, ax, _ in rules.CHANNELS:
                if ax.match(r.name):
                    if ch == "container" and str(s.with_.get("push", "")).lower() in ("", "false"):
                        continue
                    f.channels.add(ch)
                    f.first_publish_step = min(f.first_publish_step, i)
                    f.publish_unguarded |= not rules.implies_success(s.if_)
            if r.name.startswith("actions/upload-artifact"):
                f.uploads.append(str(s.with_.get("name", "artifact")))
            if r.name.startswith("actions/download-artifact") or r.name.startswith("dawidd6/action-download-artifact"):
                if s.with_.get("run-id") or s.with_.get("run_id") or r.name.startswith("dawidd6/"):
                    f.cross_run_download = True
                f.downloads_art.append(str(s.with_.get("name") or s.with_.get("pattern") or "*"))
                f.first_download_step = min(f.first_download_step, i)
                f.download_steps.append(i)
            if r.name.startswith(rules.CACHE_ACTIONS) or (r.name.startswith(rules.SETUP_WITH_CACHE) and
                                                         (s.with_.get("cache") not in (None, False, "false", "")
                                                          or r.name.startswith(("swatinem/", "hendrikmuhs/", "mozilla-actions/")))):
                f.cache = True
                if not r.name.startswith("actions/cache/restore"):
                    f.cache_save = True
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
                if strict and f.first_sign_step > i:                     # R16: аттестация не создана в этой задаче
                    f.verify_strict = True
                    f.first_check_step = min(f.first_check_step, i)
                    f.verify_bound_step = min(f.verify_bound_step, i)      # проверка аттестации SLSA
                    f.verify_bound_steps.append(i)
        if s.run:
            run = s.run.replace("\\\n", " ")
            e, pf = rules.shell_props(s.shell, j.runs_on, j.matrix_text)    # errexit и pipefail оболочки (R12, R15)
            for code, rx in rules.RUN_EVIDENCE:
                if rx.search(run):
                    f.evidence.add(code)
                    if code == "s42":
                        f.s42_explicit = True
            if rules.DEVICE_SIGN.search(run):
                f.device_sign = True
            f.evidence |= rules.command_evidence(run)
            for code, rx in rules.RUN_SOURCE_VERIFY:
                if rx.search(run):
                    f.source_verify.add(code)
                    if strict and _strict_line(rx, run, e, pf):
                        f.source_verify_strict.add(code)
            if rules.BUILD_RUN.search(run):
                f.build = True
                f.first_build_step = min(f.first_build_step, i)
            for ch, _, rx in rules.CHANNELS:
                if rx.search(run):
                    f.channels.add(ch)
                    f.first_publish_step = min(f.first_publish_step, i)
                    f.publish_unguarded |= not rules.implies_success(s.if_)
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
                # R16: проверка подписи или аттестации не засчитывается, если их создала эта же задача раньше
                sig_ok = strict and f.first_sign_step > i and \
                    _strict_line(rules.VERIFY_SIG_RUN, run, e, pf, made_here=rules.SIGN_CREATE_RUN)
                dig_ok = strict and _strict_line(rules.VERIFY_DIGEST_RUN, run, e, pf)
                other_ok = strict and _strict_line(rules.VERIFY_OTHER_RUN, run, e, pf)   # сверки и команды организации
                if sig_ok or other_ok:
                    f.verify_strict = True
                    f.first_check_step = min(f.first_check_step, i)
                # эталон вне хранилища артефактов: аттестация или подпись; контрольная сумма - из выходных значений
                if sig_ok:
                    f.verify_bound_step = min(f.verify_bound_step, i)
                    f.verify_bound_steps.append(i)
                elif dig_ok:
                    refs = _digest_output_refs(s, j)
                    if refs:
                        f.bound_output_steps.append((i, refs))
                        f.verify_bound_step = min(f.verify_bound_step, i)
                        f.verify_bound_steps.append(i)
            if rules.COMPARE_RUN.search(run):
                f.compare = True
            if rules.COMPARE_STRICT_RUN.search(run):
                f.compare_cmd = True
                if strict and _strict_line(rules.COMPARE_STRICT_RUN, run, e, pf):
                    f.compare_strict = True
                    f.first_check_step = min(f.first_check_step, i)
                    f.compare_strict_step = min(f.compare_strict_step, i)
                    f.compare_strict_steps.append(i)
            f.injection += len(rules.INJECTION.findall(run))
        # R16: шаг, создающий подпись или аттестацию (действие или команда)
        if (r and (rules.ACTION_EVIDENCE.get(_prefix(r.name)) in ("s21", "s22", "s42") or r.name.startswith("actions/attest"))) \
                or (s.run and rules.SIGN_CREATE_RUN.search(s.run)):
            f.first_sign_step = min(f.first_sign_step, i)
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
        # ключ в секретах - признак возможной подписи (полный поиск), но не сама подпись
        f.sign_secrets.add(m.group(1))
        if rules.BOOT_SECRET.search(m.group(1)):
            f.device_sign = True
        else:
            f.evidence.add("s42")
    # сверка результата сборки с внешним эталоном (дайджест официального выпуска)
    envs = {**(j.wf_env or {}), **(j.job_env or {})}
    refs = [k for k, v in envs.items() if re.search(r"(OFFICIAL|REFERENCE|EXPECTED|GOLDEN|UPSTREAM)\w*(SHA|DIGEST|HASH)", str(k))
            and rules.HEX64.search(str(v))]
    if refs and f.build and any(r in f.text for r in refs):
        f.ext_reference = True
    return f


def _pep740_default(ref: str, with_: dict, j: Job) -> bool:
    """pypa/gh-action-pypi-publish создаёт аттестации PEP 740 по умолчанию начиная с версии 1.11.0,
    если публикация доверенная (OIDC, без пароля) и аттестации не отключены."""
    if str(with_.get("attestations", "true")).lower() == "false" or with_.get("password"):
        return False
    if not has_write(j.permissions, "id-token"):
        return False
    m = re.match(r"^v?(\d+)\.(\d+)", ref or "")
    return not m or (int(m.group(1)), int(m.group(2))) >= (1, 11)


def _mask(s: str) -> str:
    """Содержимое кавычек заменяется на _, чтобы | && || ; # внутри строк не считались синтаксисом оболочки."""
    out, q = [], None
    for ch in s:
        if q:
            out.append(ch if ch == q else "_")
            if ch == q:
                q = None
        else:
            if ch in "'\"":
                q = ch
            out.append(ch)
    return "".join(out)


def _statements(run: str) -> list:
    """Простые команды сценария по строкам и «;»: [(номер строки, начало, текст, текст с маской)] без комментариев."""
    out = []
    for li, line in enumerate(run.splitlines()):
        m = _mask(line)
        h = re.search(r"(^|\s)#", m)
        end = h.start() if h else len(m)
        start = 0
        for k in range(end + 1):
            if k == end or (m[k] == ";" and m[k - 1:k] != ";" and m[k + 1:k + 2] != ";"):
                if line[start:k].strip():
                    out.append((li, start, line[start:k], m[start:k]))
                start = k + 1
    return out


def _head(m: str) -> str:
    w = m.strip()
    return w.split(None, 1)[0] if w else ""


def _rest(m: str) -> str:
    """Команда после ключевого слова в той же простой команде: «then exit 1» -> «exit 1»."""
    parts = m.strip().split(None, 1)
    return parts[1] if len(parts) > 1 else ""


def _parse_if(ms: list, i: int) -> tuple:
    """Ветви условной команды, условие которой --- ms[i] (if или elif): ([(вид, [команды])], индекс после fi);
    вид --- then (первая ветвь), elif или else."""
    branches, cur, depth, j = [], None, 0, i + 1
    while j < len(ms):
        m, h = ms[j], _head(ms[j])
        if depth == 0 and h in ("then", "else", "elif", "fi"):
            if cur is not None:
                branches.append(cur)
            if h == "fi":
                return branches, j + 1
            cur = None if h == "elif" else ("else" if h == "else" else ("elif" if branches else "then"),
                                            [_rest(m)] if _rest(m) else [])
        elif cur is not None:
            cur[1].append(m)
            depth += (h == "if") - (h == "fi")
        j += 1
    if cur is not None:
        branches.append(cur)
    return branches, j


def _block_exits(ms: list) -> bool:
    """Завершает ли блок команд шаг с ненулевым кодом на каждом пути: exit с ненулевым кодом на верхнем уровне
    блока или во всех ветвях вложенного if, у которого есть else."""
    j = 0
    while j < len(ms):
        if _head(ms[j]) == "if":
            br, j = _parse_if(ms, j)
            if any(k == "else" for k, _ in br) and all(_block_exits(b) for _, b in br):
                return True
            continue
        if rules.EXIT_FAIL.search(ms[j]):
            return True
        j += 1
    return False


def _branch_exits(st: list, k: int, negated: bool) -> bool:
    """R14: провал проверки в условии if (elif), начатого командой k, ведёт в ветвь then (при отрицании) или во
    все остальные ветви; каждая из них должна завершать шаг с ненулевым кодом, а без отрицания нужна ветвь else."""
    br, _ = _parse_if([x[3] for x in st], k)
    if negated:
        return bool(br) and br[0][0] == "then" and _block_exits(br[0][1])
    rest = [b for kind, b in br if kind != "then"]
    return any(kind == "else" for kind, _ in br) and all(_block_exits(b) for b in rest)


def _group_exits(st: list, k: int, rest: str) -> bool:
    """Группа { …; exit 1; } после || : есть ли в ней выход с ненулевым кодом."""
    if rules.EXIT_FAIL.search(rest):
        return True
    if "}" in rest:
        return False
    for _, _, _, m in st[k + 1:]:
        if rules.EXIT_FAIL.search(m):
            return True
        if "}" in m:
            return False
    return False


def _check_blocks(st: list, k: int, pos: int, errexit: bool, pipefail: bool) -> bool:
    """Прекращает ли провал проверки (команда k, позиция pos в ней) шаг: правила R12--R15."""
    m = st[k][3]
    parts, cur, i = [], 0, 0              # элементы списка && / || : (начало, конец, оператор после)
    while i < len(m):
        if m[i:i + 2] in ("&&", "||"):
            parts.append((cur, i, m[i:i + 2]))
            cur, i = i + 2, i + 2
            continue
        i += 1
    parts.append((cur, len(m), ""))
    idx = next((n for n, (a, b, _) in enumerate(parts) if a <= pos < b), len(parts) - 1)
    a, b, op_after = parts[idx]
    elem = m[a:b]
    pipes = [j for j, ch in enumerate(elem) if ch == "|"]
    in_last_segment = not pipes or pos - a > pipes[-1]
    last = k == len(st) - 1
    head = m.strip()
    cond = re.match(r"(if|elif|while|until)\b", head)
    body = re.sub(r"^\s*(if|elif|while|until)\s+", "", elem) if idx == 0 else elem
    negated = body.lstrip().startswith("!")
    # R12: провал команды внутри конвейера виден только при pipefail
    if not in_last_segment and not pipefail:
        return False
    # R14: проверка в условии или с отрицанием: только if/elif с выходом с ненулевым кодом в ветке неудачи
    if cond or negated:
        if not (cond and cond.group(1) in ("if", "elif")):
            return False
        return _branch_exits(st, k, negated)
    # R13: после && провал не прерывает шаг (кроме последней команды сценария); после || --- только exit с ненулевым кодом
    if op_after == "&&":
        return last
    if op_after == "||":
        rest = m[b + 2:].strip()
        if re.match(r"(exit(\s+([1-9]\d*|\$\?))?\s*$|return\s+[1-9])", rest):   # exit без числа: код провала
            return True
        if re.match(r"false\s*$", rest):
            return errexit or last
        return rest.startswith("{") and _group_exits(st, k, rest)
    # R15: без errexit провал прекращает шаг, только если проверка --- последняя команда сценария
    return errexit or last


def _strict_line(rx, run: str, errexit: bool = True, pipefail: bool = False, made_here=None) -> bool:
    """Строгая проверка: R3 (код возврата не подавлен, нет set +e перед ней) и R12--R15 (провал прекращает шаг
    в данной оболочке); с made_here --- R16: до проверки в том же сценарии не создаются подпись или аттестация."""
    st = _statements(run)
    lines = run.splitlines()
    e, pf, signed = errexit, pipefail, False
    for k, (li, start, text, masked) in enumerate(st):
        mm = rx.search(text)
        if mm and not rules.SUPPRESS_LINE.search(lines[li]) and \
                not rules.SET_PLUS_E.search("\n".join(lines[:li])) and not signed and \
                not (made_here and made_here.search(text[:mm.start()])) and _check_blocks(st, k, mm.start(), e, pf):
            return True
        s = masked.strip()
        if rules.SET_ERREXIT_ON.match(s):
            e = True
        if rules.SET_PIPEFAIL_ON.match(s):
            pf = True
        if rules.SET_PIPEFAIL_OFF.match(s):
            pf = False
        if made_here and made_here.search(text):
            signed = True
    return False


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
def edges_from(ctrl: dict) -> dict:
    """Классы рёбер профиля: класс = T + 2 - C, все рёбра передают результат целиком (T = 1).
    Контроль C засчитывается только строгими правилами; e23 и e45 критические по построению:
    хранилище артефактов результат не проверяет, а проверка на устройстве в описании не видна."""
    why34 = {2: "блокирующее сравнение с повторной сборкой перед каждой публикацией",
             1: "блокирующая сверка с дайджестом или аттестацией перед каждой публикацией",
             0: "нет блокирующей проверки перед каждой публикацией"}
    spec = {
        "e12": (ctrl["c12"], "подписи коммитов или тега проверяются в каждой задаче сборки" if ctrl["c12"]
                else "подписи исходного кода не проверяются"),
        "e23": (0, "хранилище артефактов не проверяет результат сборки (свойство модели)"),
        "e34": (ctrl["c34"], why34[ctrl["c34"]]),
        "e45": (0, "проверка подписи на устройстве в описании не видна (свойство модели)"),
    }
    edges = {}
    for e, (c, why) in spec.items():
        cls = edge_class(1, c)
        edges[e] = {"t": 1, "c": c, "class": cls, "w": CODES[cls], "why": why}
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
    edges: dict             # e12, e23, e34, e45 -> {"t":..,"c":..,"class":..,"w":..,"why":..}
    edges_t7: dict          # те же рёбра, если зависимые свидетельства не учитываются
    inputs: dict            # статистика внешних входов
    hygiene: dict           # диагностика конвейера
    detailed: dict          # детальный граф для рисунков
    errors: list
    controls: dict = field(default_factory=dict)   # строго засчитанный контроль (все и независимые свидетельства)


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

    def ancestors(k: str) -> list:
        """Задачи, от которых k зависит через needs (в пределах запуска)."""
        out, stack = [], list(by_key[k].needs) if k in by_key else []
        while stack:
            n = stack.pop()
            if n in by_key and n not in out:
                out.append(n)
                stack += by_key[n].needs
        return out

    def run_source_trusted(j: Job) -> bool:
        """workflow_run: результаты запуска-источника доверенные, если условие задачи или её предшественников
        ограничивает событие источника доверенными событиями либо все процессы-источники запускаются только ими."""
        text = " ".join(c for c in [j.if_] + [by_key[a].if_ for a in ancestors(j.key)] if c)
        if rules.WFRUN_UNTRUSTED.search(text):
            return False
        if rules.WFRUN_TRUSTED.search(text):
            return True
        ups = (wf_of[j.key].raw_on or {}).get("workflow_run") or {}
        up_names = ups.get("workflows", []) if isinstance(ups, dict) else []
        srcs = [w for w in wfs if w.name in up_names or w.path.split("/")[-1] in up_names]
        return bool(srcs) and all(not (w.events & PR_LIKE) for w in srcs)

    def trusted_trigger(j: Job) -> bool:
        """Задача запускается хотя бы одним доверенным событием; workflow_run доверенный, только если
        доверенный запуск-источник (результаты недоверенных запусков выпуском не считаются)."""
        ev = set(j.events) - PR_LIKE
        if "workflow_run" in ev and not run_source_trusted(j):
            ev.discard("workflow_run")
        return bool(ev)

    # производители артефактов (по рабочему процессу)
    producers = {}
    for j in jobs:
        for n in facts[j.key].uploads:
            producers.setdefault((_run(j), n), []).append(j.key)

    # целевые задачи
    pub = [j.key for j in jobs if facts[j.key].publish and trusted_trigger(j)]
    untrusted_wfrun_publish = [j.key for j in jobs if facts[j.key].publish and "workflow_run" in j.events
                               and not run_source_trusted(j)]
    if pub:
        category, targets = "publish", pub
    else:
        targets = [j.key for j in jobs if trusted_trigger(j) and facts[j.key].uploads and
                   (facts[j.key].build or any(n for n in facts[j.key].uploads))
                   and (facts[j.key].build or facts[j.key].evidence & {"s22", "s42"} or facts[j.key].device_sign)]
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

    # свидетельства (полный поиск) и их зависимость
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
        for code in sorted(f.evidence):         # порядок ключей не зависит от хеширования строк
            dep = None
            if code in ("s21", "s22", "s42") and f.unpinned_code:
                dep = "; ".join(f.unpinned_code[:3]) + (" …" if len(f.unpinned_code) > 3 else "")
            add(code, k, dep)
    if "s42" in evidence:
        # подпись пакета только по ключу в секретах: признак возможной подписи, сама подпись не видна
        evidence["s42"]["key_only"] = not any(facts[k].s42_explicit for k in evidence["s42"]["jobs"])
        evidence["s42"]["implicit"] = [x for k in evidence["s42"]["jobs"] for x in facts[k].implicit]
    # s13 и s43 засчитываются и вне линии, если запускаются на ревизии ветки или тега (не только PR);
    # с выпускаемым артефактом они не связаны, поэтому отмечаются отдельно
    for j in pushed_jobs:
        for code in ("s13", "s43"):
            if code in facts[j.key].evidence and code not in evidence:
                add(code, j.key)
                evidence[code]["outside_lineage"] = True
    # s23: потребитель сравнивает результаты двух задач сборки или пересобирает и сравнивает с загруженным
    cache_poison = _cache_poisoning(wfs, facts)

    def build_sources(k: str) -> list:
        """Задачи сборки того же запуска, артефакты которых загружает задача k (кроме самой k)."""
        out = set()
        for pat in facts[k].downloads_art:
            for (wf, n), ks in producers.items():
                if wf == _run(by_key[k]) and _match_artifact(pat, [n]):
                    out |= {x for x in ks if facts[x].build and x != k}
        return sorted(out)

    def dependence(group: list) -> list:
        """Общие незакреплённые входы (кроме действий платформы) и кэш, доступный недоверенным запускам."""
        shared = _shared_unpinned([facts[x] for x in group])
        if all(facts[x].cache for x in group) and cache_poison:
            shared.append("общий кэш, доступный на запись недоверенным запускам")
        return shared

    s23_consumers = {}                      # задача сравнения -> признак независимости
    for k in lineage:
        f = facts[k]
        if not f.compare:
            continue
        srcs = build_sources(k)
        group = srcs if len(srcs) >= 2 else ([k] + srcs if f.build and f.compare_cmd and srcs else None)
        if group:
            shared = dependence(group)
            add("s23", k, ("; ".join(shared)) if shared else None)
            s23_consumers[k] = not shared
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
    if cache_poison:
        for k in lineage:
            if facts[k].cache:
                for code in ("s21", "s22", "s42"):
                    if code in evidence and k in evidence[code]["jobs"]:
                        evidence[code]["dependent"].append(f"{k}: кэш, доступный на запись недоверенным запускам")

    # строгое засчитывание контроля и свёртка детального графа: класс ребра профиля - наибольший по путям H
    pubs = [k for k in targets if k in lineage]

    def job_control(p: str, independent_only: bool) -> int:
        """Признак C ребра «хранилище артефактов -> задача публикации p» (строгий детектор).
        Засчитывается только проверка в самой задаче публикации: после последней загрузки артефакта, до первого шага
        публикации, и ни один шаг публикации не может выполниться после её провала. Эталон проверки не должен
        проходить через хранилище артефактов запуска: его может заменить любая задача запуска.
        C = 1: сверка с дайджестом из выходных значений задачи сборки или проверка аттестации либо подписи;
        C = 2: сравнение с независимой сборкой, минующей хранилище (пересборка в задаче публикации), либо
               сравнение результатов двух независимых сборок, сверенных с дайджестами из их выходных значений;
        сравнение зависимых сборок (общий незакреплённый вход, кроме действий платформы, или кэш) даёт не больше
        C = 1, а в варианте только независимых свидетельств не засчитывается."""
        f = facts[p]
        if not f.downloads_art or f.publish_unguarded:
            return 0
        # алгоритм 2: d --- последняя загрузка артефакта до первого шага публикации k; учитывается каждая проверка между d и k
        pub = f.first_publish_step
        dl = max((d for d in f.download_steps if d < pub), default=None)
        if dl is None:
            return 0
        c = 1 if any(dl < s < pub for s in f.verify_bound_steps) else 0
        compares = [s for s in f.compare_strict_steps if dl < s < pub]
        if compares:
            srcs = build_sources(p)
            group = None
            if f.build and f.first_build_step < max(compares) and srcs:
                group = [p] + srcs                              # пересборка в задаче публикации
            else:
                ids = set().union(*(refs for s, refs in f.bound_output_steps if dl < s < pub))
                bound = [x for x in srcs if by_key[x].id in ids]
                if len(bound) >= 2:
                    group = bound                               # две сборки, сверенные с дайджестами
            if group:
                if not dependence(group):
                    c = 2
                elif not independent_only:
                    c = max(c, 1)
        return c

    def controls(independent_only: bool) -> dict:
        cs = [job_control(p, independent_only) for p in pubs]
        c34 = min(cs) if cs else 0
        c12 = 1 if builds and all(facts[b].source_verify_strict for b in builds) else 0
        return {"c12": c12, "c34": c34}
    ctrl, ctrl_ind = controls(False), controls(True)
    edges, edges_t7 = edges_from(ctrl), edges_from(ctrl_ind)

    # внешние входы задач линии (или всех задач, если линии нет)
    scope = lineage or [j.key for j in jobs]
    tp = [r for k in scope for r in facts[k].third_party]
    inputs = {
        "third_party_refs": len(tp),
        "third_party_unpinned": sum(not r.pinned for r in tp),
        "third_party_unpinned_nonplatform": sum(not r.pinned and not r.platform for r in tp),
        "third_party_locked": sum(r.locked for r in tp),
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
        "all_third_party_locked": sum(r.locked for r in all_tp),
        "lock_workflows": sum(w.lock for w in workflows),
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
        "all_third_party_unpinned_nonplatform": sum(not r.pinned and not r.platform for r in all_tp),
        # прежнее правило s32: права заданы явно, запись в хранилище выпусков только у задач публикации.
        # Права GITHUB_TOKEN не ограничивают запись артефактов и кэша, поэтому s32 из них не следует.
        "perm_release_write_only_publish": bool(lineage) and all(by_key[k].perms_explicit for k in lineage) and
        not any(has_write(by_key[k].permissions, "contents") or has_write(by_key[k].permissions, "packages")
                for k in lineage if not facts[k].publish),
        "device_sign_jobs": [k for k in lineage if facts[k].device_sign],
        "untrusted_wfrun_publish": untrusted_wfrun_publish,
        "strict_checks": {"verify": [k for k in lineage if facts[k].verify_strict],
                          "verify_bound": [k for k in lineage if facts[k].verify_bound_step < 10 ** 6],
                          "compare": [k for k in lineage if facts[k].compare_strict],
                          "source": [k for k in lineage if facts[k].source_verify_strict]},
        "liberal_checks": {"verify": [k for k in lineage if facts[k].verify],
                           "compare": [k for k in lineage if facts[k].compare],
                           "source": [k for k in lineage if facts[k].source_verify]},
    }
    ctrl_jobs = {p: job_control(p, False) for p in pubs}
    detailed = _detailed_graph(lineage, facts, by_key, producers, evidence, ctrl_jobs)
    return RepoResult(name, len(wfs), len(jobs), category, sorted(targets), lineage, builds, evidence, edges,
                      edges_t7, inputs, hygiene, detailed, errors, {"all": ctrl, "independent": ctrl_ind})


def _shared_unpinned(fs: list) -> list:
    sets = []
    for f in fs:
        s = {x.raw for x in f.third_party if not x.pinned and not x.platform} | {i for i, p in f.containers if not p} | \
            {u for u, ok in f.downloads if not ok} | {u for u, p in f.clones if not p}
        sets.append(s)
    common = set.intersection(*sets) if sets else set()
    return [f"общий незакреплённый вход {x}" for x in sorted(common)][:3]


def _cache_poisoning(wfs: list, facts: dict) -> bool:
    """Кэш доступен на запись недоверенному запуску: задача на pull_request_target, workflow_run или
    issue_comment извлекает код запроса на слияние и может сохранить кэш в области основной ветки."""
    for w in wfs:
        if w.events & {"pull_request_target", "workflow_run", "issue_comment"}:
            for j in w.jobs:
                if facts[j.key].cache_save and facts[j.key].pr_head_checkout:
                    return True
    return False


def _detailed_graph(lineage, facts, by_key, producers, evidence, ctrl_jobs) -> dict:
    """Детальный граф H: исток, группы внешних входов, задачи, хранилища, выпуск, устройство.
    У ребра признаки T и C и класс T + 2 - C; T = 1 у всех рёбер: и задача, не выполняющая сборку, может передать
    исходный код или его производные дальше по линии, поэтому преобразованием, выявляющим дефект, она не считается.
    Закрепление внешнего входа обеспечивает неизменность ссылки, но не подлинность кода, и контролем не считается."""
    nodes, edges = [], []
    if not lineage:
        return {"nodes": nodes, "edges": edges}
    nodes.append({"id": "SRC", "label": "исходный код (ревизия запуска)", "stage": "v1"})
    pinned_any = unpinned_any = False
    for k in lineage:
        f = facts[k]
        st = "publish" if f.publish else ("build" if f.build else "check")
        nodes.append({"id": k, "label": by_key[k].id, "stage": st, "device_sign": f.device_sign,
                      "evidence": sorted(c for c in evidence if k in evidence[c]["jobs"])})
        if f.checkout_self:
            edges.append({"u": "SRC", "v": k, "t": 1, "c": 1 if f.source_verify_strict else 0})
        pin = [x for x in f.third_party if x.pinned] + [1 for _, p in f.containers if p] + [1 for _, ok in f.downloads if ok]
        if pin:
            pinned_any = True
            edges.append({"u": "INP", "v": k, "t": 1, "c": 0})
        if f.unpinned_code:
            unpinned_any = True
            edges.append({"u": "INU", "v": k, "t": 1, "c": 0})
        for n in by_key[k].needs:
            if n in facts and n in lineage and not (facts[n].uploads and set(facts[k].downloads_art)):
                edges.append({"u": n, "v": k, "t": 1, "c": 0})
        for pat in f.downloads_art:
            for (wf, n), ks in producers.items():
                if wf == _run(by_key[k]) and _match_artifact(pat, [n]) and any(x in lineage for x in ks):
                    sid = f"A:{wf}:{n}"
                    if not any(x["id"] == sid for x in nodes):
                        nodes.append({"id": sid, "label": f"артефакт {n}", "stage": "v3"})
                        for x in ks:
                            if x in lineage:
                                edges.append({"u": x, "v": sid, "t": 1, "c": 0})
                    c = ctrl_jobs.get(k, 0)     # контроль засчитывается только в задаче публикации
                    edges.append({"u": sid, "v": k, "t": 1, "c": c})
        if f.publish:
            edges.append({"u": k, "v": "REL", "t": 1, "c": 0})
    if pinned_any:
        nodes.append({"id": "INP", "label": "закреплённые внешние входы", "stage": "input"})
    if unpinned_any:
        nodes.append({"id": "INU", "label": "незакреплённые внешние входы", "stage": "input"})
    if any(e["v"] == "REL" for e in edges):
        nodes.append({"id": "REL", "label": "хранилище выпусков", "stage": "v4"})
        nodes.append({"id": "DEV", "label": "устройство", "stage": "v5"})
        edges.append({"u": "REL", "v": "DEV", "t": 1, "c": 0})
    for e in edges:
        e["class"] = edge_class(e["t"], e["c"])
    return {"nodes": nodes, "edges": edges}
