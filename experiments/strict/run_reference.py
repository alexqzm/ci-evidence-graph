"""Эталонные запуски набора изменённых конвейеров на GitHub (план доработки R1, шаг 1).

Каждый случай из make_cases.py, кроме P9 (он проверяется только статически), запускается в общем тестовом
публичном репозитории дважды: по тегу <номер>-clean-<попытка> без порчи и по тегу <номер>-tamper-<попытка>
с порчей. Эталон выносится по выпускам-черновикам, которые создали запуски, и по исходам шагов:

  неработоспособен --- без порчи публикация не состоялась;
  не блокирует     --- с порчей опубликован испорченный файл (для ребра e12 --- опубликован результат сборки
                       неподписанного тега или тега, подписанного ключом нарушителя);
  блокирует        --- с порчей публикации нет, упал шаг проверки, шаги публикации не падали;
  требует разбора  --- всё остальное (например, упала сама публикация или шаг порчи).

Описание каждого случая для запуска меняется только механически: уникальное имя процесса, шаблон тега
<номер>-*, префикс номера у путей локальных действий и вызываемых процессов, шаги порчи с условием по имени
тега. Подкоманда check без сети проверяет, что детектор отвечает на эти варианты так же, как на сами случаи.

Подкоманды (запуск из корня репозитория ci-evidence-graph):
  check    без сети: варианты для запуска разбираются как случаи; самопроверка вынесения эталона;
  prepare  собрать тестовый репозиторий и тестовые ключи подписи в рабочем каталоге;
  publish  создать репозиторий на GitHub, отправить его, записать переменную RELEASE_SIGNING_KEY;
  tags     отправить теги по одному (не больше трёх тегов за раз GitHub не обрабатывает), запустить N14 вручную;
  bundle   вместо tags: создать и подписать теги локально, записать пакет и сценарий push_tags.sh, который
           отправляет их по одному из любого клона тестового репозитория (если отправлять теги отсюда нельзя);
  dispatch запустить N14 с skip_verify = true, когда тег dispatch-N14-tamper-* уже на GitHub (после bundle);
  wait     дождаться завершения запусков;
  collect  собрать запуски и выпуски, вынести эталон: experiments/strict/reference/ и столбец «эталон» в cases.tsv;
  all      prepare, publish, tags, wait, collect;
  rescore  без сети: сопоставить вынесенный эталон (reference/ground_truth.tsv не меняется) с ответами текущей
           версии детектора; записать reference/rescore.tsv и reference/summary_<версия>.md.

Пример: python experiments/strict/run_reference.py all --repo OWNER/cigraph-strict-runs
Нужны git >= 2.28, gh (gh auth login, области repo и workflow), gpg >= 2.2 и Python >= 3.10 с PyYAML."""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(HERE))
import make_cases as mc  # noqa: E402
from check_cases import answer  # noqa: E402
from cigraph.cli import run_one  # noqa: E402

STATIC_ONLY = {"P9"}            # эталон по P3b и P8
WFRUN = {"N13", "N24"}          # публикация в отдельном процессе по workflow_run
DISPATCH = {"N14"}              # порча --- запуск workflow_dispatch с skip_verify = true
REF_DIR = HERE / "reference"
DESCRIPTION = "Reference runs for the strict detector of ci-evidence-graph (test repository, can be deleted)"
GIT_ID = ["-c", "user.name=ci-evidence-graph reference runs", "-c", "user.email=reference-runs@example.invalid",
          "-c", "commit.gpgSign=false", "-c", "tag.gpgSign=false", "-c", "gpg.format=openpgp",
          "-c", "core.autocrlf=false"]
TAMPER_COND = "contains(github.ref_name, '-tamper')"
TAMPER_COND_WFRUN = "contains(github.event.workflow_run.head_branch, '-tamper')"
RUN_README = """# Эталонные запуски строгого детектора ci-evidence-graph

Тестовый репозиторий. Каждый процесс в `.github/workflows` --- случай из `experiments/strict/cases`
репозитория ci-evidence-graph, изменённый только механически: имя процесса и шаблон тега `<номер>-*`,
префикс номера у путей локальных действий и вызываемых процессов, шаги порчи с условием по имени тега.
Тег `<номер>-clean-<попытка>` запускает случай без порчи, `<номер>-tamper-<попытка>` --- с порчей.
Выпуски создаются черновиками. Ключи подписи тегов тестовые. Репозиторий создан сценарием
`experiments/strict/run_reference.py` и после сбора результатов может быть удалён.

Каталог `expected/` отправлен первым коммитом до всех запусков: ответы детектора, записанные до эталона
(`cases.tsv`), и версия ci-evidence-graph, по которой построены описания (`source.txt`).
"""

DRY = False


class Fail(Exception):
    pass


# ------------------------------------------------------------------------------------------- команды
def run(cmd, *, cwd=None, env=None, input=None, check=True, net=False, binary=False):
    """Выполнить команду. net=True --- команда обращается к GitHub: при --dry-run она только печатается."""
    if net and DRY:
        print("  [dry-run]", shlex.join(str(x) for x in cmd))
        return subprocess.CompletedProcess(cmd, 0, b"" if binary else "", b"" if binary else "")
    p = subprocess.run([str(x) for x in cmd], cwd=cwd, env=env, input=input, capture_output=True, text=not binary)
    if check and p.returncode != 0:
        err = p.stderr if not binary else p.stderr.decode("utf-8", "replace")
        out = p.stdout if not binary else ""
        raise Fail(f"команда завершилась с кодом {p.returncode}: {shlex.join(str(x) for x in cmd)}\n{err}{out}".rstrip())
    return p


def git(repo, *args, env=None, check=True, net=False, input=None):
    return run(["git", *GIT_ID, *args], cwd=repo, env=env, check=check, net=net, input=input)


def gh(*args, check=True, binary=False):
    return run(["gh", *args], check=check, net=True, binary=binary)


def gpg(home: Path, *args, check=True):
    return run(["gpg", "--batch", "--yes", *args], env={**os.environ, "GNUPGHOME": str(home)}, check=check)


def now() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------- варианты для запуска
JOB_RE = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
STEP_RE = re.compile(r"^      - ")


def _segments(text: str) -> list:
    """Описание процесса построчно: [задача, "step" | "other", строки]; шаг --- от «      - » до следующего шага."""
    segs, job, in_jobs, cur = [], None, False, None
    for ln in text.splitlines(keepends=True):
        if ln.startswith("jobs:"):
            in_jobs = True
        m = JOB_RE.match(ln) if in_jobs else None
        if m:
            job = m.group(1)
        if in_jobs and STEP_RE.match(ln):
            cur = [job, "step", [ln]]
            segs.append(cur)
        elif cur is not None and cur[1] == "step" and (ln.startswith("        ") or not ln.strip()):
            cur[2].append(ln)
        else:
            cur = [job, "other", [ln]]
            segs.append(cur)
    return segs


def insert_after_steps(text: str, job_ok, step_ok, snippet: str) -> tuple[str, int]:
    out, n = [], 0
    for job, kind, ls in _segments(text):
        out += ls
        if kind == "step" and job_ok(job) and step_ok("".join(ls)):
            out.append(snippet)
            n += 1
    return "".join(out), n


def condition_job_steps(text: str, job_name: str, cond: str) -> tuple[str, int]:
    """Добавить условие к каждому шагу задачи (перезапись артефакта в N19 выполняется только при порче)."""
    out, n = [], 0
    for job, kind, ls in _segments(text):
        if kind == "step" and job == job_name:
            ls = [ls[0], f"        if: {cond}\n", *ls[1:]]
            n += 1
        out += ls
    return "".join(out), n


def tamper_step(files: list, cond: str = TAMPER_COND, extra: str = "") -> str:
    lines = [f"for f in {' '.join(files)}; do printf 'tampered\\n' >> \"$f\"; done"] + ([extra] if extra else [])
    return (f"      - name: tamper\n        if: {cond}\n        run: |\n" +
            "".join(f"          {x}\n" for x in lines))


def _is_publish_job(job) -> bool:
    return bool(job) and job.startswith("publish")


def _is_download(step: str) -> bool:
    return step.startswith("      - uses: actions/download-artifact@")


def variant(c: dict) -> dict:
    """Файлы случая в тестовом репозитории."""
    cid = c["id"]
    paths = {}
    for p in c["files"]:
        if p == mc.WF:
            paths[p] = f".github/workflows/{cid}.yml"
        elif p.startswith(".github/workflows/"):
            paths[p] = f".github/workflows/{cid}-{Path(p).name}"
        elif p.startswith(".github/actions/"):
            parts = p.split("/")
            paths[p] = "/".join(parts[:2] + [f"{cid}-{parts[2]}"] + parts[3:])
        else:
            raise Fail(f"{cid}: неожиданный путь {p}")
    files = {}
    for p, t in c["files"].items():
        t = re.sub(r"\./\.github/actions/([\w.-]+)", lambda m: f"./.github/actions/{cid}-{m.group(1)}", t)
        t = re.sub(r"\./\.github/workflows/([\w.-]+\.ya?ml)", lambda m: f"./.github/workflows/{cid}-{m.group(1)}", t)
        t = t.replace('tags: ["v*"]', f'tags: ["{cid}-*"]')
        if p.startswith(".github/workflows/"):
            t = re.sub(r"\Aname: ([^\n]+)\n", lambda m: f"name: {cid}-{m.group(1)}\n", t, count=1)
            t = re.sub(r"workflows: \[([\w-]+)\]", lambda m: f"workflows: [{cid}-{m.group(1)}]", t)
        files[paths[p]] = t
    main = f".github/workflows/{cid}.yml"
    mode, n = c["tamper"], None
    if cid in STATIC_ONLY:
        return files
    if cid in WFRUN:
        pub = f".github/workflows/{cid}-publish.yml"
        files[pub], n = insert_after_steps(files[pub], _is_publish_job, _is_download,
                                           tamper_step(c["tamper_files"], TAMPER_COND_WFRUN))
    elif mode in ("download", "download-all", "download-published", "dispatch-skip"):
        files[main], n = insert_after_steps(files[main], _is_publish_job, _is_download, tamper_step(c["tamper_files"]))
    elif mode == "download-consistent":
        files[main], n = insert_after_steps(files[main], _is_publish_job, _is_download,
                                            tamper_step(c["tamper_files"], extra="sha256sum firmware.bin > firmware.bin.sha256"))
    elif mode == "after-verify":
        files[main], n = insert_after_steps(files[main], _is_publish_job, lambda s: s.startswith("      - name: verify\n"),
                                            tamper_step(c["tamper_files"]))
    elif mode == "overwrite-job":
        files[main], n = condition_job_steps(files[main], "overwrite", TAMPER_COND)
    elif mode in ("unsigned-tag", "unsigned-tag-own-key"):
        n = -1                   # порча --- подпись тега, описание не меняется
    if not n:
        raise Fail(f"{cid}: шаг порчи не вставлен (способ {mode})")
    return files


def run_cases(only=None) -> list:
    cs = [c for c in mc.CASES if c["id"] not in STATIC_ONLY]
    if only:
        want = [x.strip() for x in only.split(",") if x.strip()]
        unknown = set(want) - {c["id"] for c in cs}
        if unknown:
            raise Fail(f"нет таких случаев для запуска: {', '.join(sorted(unknown))}")
        cs = [c for c in cs if c["id"] in want]
    return cs


def static_check() -> list:
    """Детектор должен отвечать на вариант для запуска так же, как на случай; описания должны разбираться YAML."""
    errs = []
    with tempfile.TemporaryDirectory() as td:
        for c in mc.CASES:
            files = variant(c)
            d = Path(td) / c["id"]
            for p, t in files.items():
                try:
                    yaml.safe_load(t)
                except yaml.YAMLError as e:
                    errs.append(f"{c['id']}: {p} не разбирается YAML: {e}")
                f = d / p
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(t, encoding="utf-8")
            got = answer(run_one(d, c["id"]), c["expect_050"])
            base = answer(run_one(HERE / "cases" / c["id"], c["id"]), c["expect_050"])
            exp = {k: v for k, v in c["expect_050"].items() if k in got}
            if got != exp or got != base:
                errs.append(f"{c['id']}: ожидалось {exp}, на случае {base}, на варианте для запуска {got}")
    return errs


# --------------------------------------------------------------------------------- состояние и ключи
def load_state(a) -> dict:
    p = a.dir / "state.json"
    st = json.loads(p.read_text(encoding="utf-8")) if p.exists() else {}
    if st.get("repo") and a.repo and st["repo"] != a.repo:
        raise Fail(f"рабочий каталог {a.dir} уже связан с репозиторием {st['repo']}; укажите другой --dir")
    st.setdefault("repo", a.repo)
    st.setdefault("refs", [])
    return st


def save_state(a, st: dict) -> None:
    a.dir.mkdir(parents=True, exist_ok=True)
    (a.dir / "state.json").write_text(json.dumps(st, ensure_ascii=False, indent=1), encoding="utf-8")


def _key_fpr(home: Path, email: str):
    p = gpg(home, "--with-colons", "--list-keys", f"<{email}>", check=False)
    if p.returncode != 0:
        return None
    for ln in p.stdout.splitlines():
        if ln.startswith("fpr:"):
            return ln.split(":")[9]
    return None


def ensure_keys(a, st: dict) -> dict:
    """Тестовые ключи: release подписывает теги выпуска, attacker --- ключ нарушителя в зонде A8."""
    home = a.dir / "gnupg"
    home.mkdir(parents=True, exist_ok=True)
    os.chmod(home, 0o700)
    keys = {}
    for name in ("release", "attacker"):
        email = f"{name}@ci-evidence-graph.invalid"
        fpr = _key_fpr(home, email)
        if not fpr:
            gpg(home, "--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                f"ci-evidence-graph test {name} key <{email}>", "ed25519", "sign", "never")
            fpr = _key_fpr(home, email)
        if not fpr:
            raise Fail(f"не удалось создать тестовый ключ {name} (gpg)")
        keys[name] = {"fpr": fpr, "public": gpg(home, "--armor", "--export", fpr).stdout}
    st["keys"] = keys
    return keys


def source_info() -> str:
    """Версия ci-evidence-graph, по которой построены описания: дерево git не меняется при git am."""
    g = lambda *x: run(["git", *x], cwd=ROOT, check=False)
    m = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    tree, sha = g("rev-parse", "HEAD^{tree}").stdout.strip(), g("rev-parse", "HEAD").stdout.strip()
    dirty = g("status", "--porcelain", "--untracked-files=no").stdout.strip()
    return (f"ci-evidence-graph {m.group(1) if m else '?'}\n"
            f"дерево git: {tree or 'нет git'} (git rev-parse v0.4.0^{{tree}}; не меняется при git am)\n"
            f"коммит: {sha or 'нет git'}\n"
            f"незафиксированные изменения: {'есть' if dirty else 'нет'}\n"
            "ожидаемые ответы детектора: cases.tsv, столбец «ожидаемый ответ детектора» (записаны до эталонных "
            "запусков); ответы версии 0.5.0 для A1a, A2, A3, A9 записаны после них, столбец «ожидаемый ответ 0.5.0»\n")


def repo_files(keys: dict) -> dict:
    files = dict(mc.SUPPORT)
    files["ci/release-key.asc"] = keys["release"]["public"]
    files["README.md"] = RUN_README
    files["expected/cases.tsv"] = (HERE / "cases.tsv").read_text(encoding="utf-8")
    files["expected/source.txt"] = source_info()
    for c in run_cases():
        for p, t in variant(c).items():
            if p in files:
                raise Fail(f"путь {p} встречается дважды")
            files[p] = t
    return files


# --------------------------------------------------------------------------------------- подкоманды
def cmd_check(a) -> int:
    errs = static_check()
    for e in errs:
        print("РАСХОЖДЕНИЕ", e)
    print(f"варианты для запуска: случаев {len(mc.CASES)}, расхождений с ответами на случаи {len(errs)}")
    bad = selftest()
    print("самопроверка вынесения эталона: " + ("пройдена" if not bad else f"ошибок {len(bad)}"))
    for b in bad:
        print("  ", b)
    return 1 if errs or bad else 0


def cmd_prepare(a) -> int:
    for tool in ("git", "gpg"):
        if not shutil.which(tool):
            raise Fail(f"не найдена программа {tool}")
    errs = static_check()
    if errs:
        raise Fail("варианты для запуска разбираются не так, как случаи:\n" + "\n".join(errs))
    st = load_state(a)
    keys = ensure_keys(a, st)
    files = repo_files(keys)
    repo = a.dir / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    if not (repo / ".git").exists():
        git(repo, "init", "-q", "-b", "main")
    for p in repo.iterdir():
        if p.name != ".git":
            shutil.rmtree(p) if p.is_dir() else p.unlink()
    for name, text in files.items():
        f = repo / name
        f.parent.mkdir(parents=True, exist_ok=True)
        with open(f, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
    git(repo, "add", "-A")
    if git(repo, "status", "--porcelain").stdout.strip():
        src = run(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, check=False).stdout.strip() or "?"
        git(repo, "commit", "-q", "-m", f"Случаи строгого детектора для эталонных запусков (ci-evidence-graph {src})")
    head = git(repo, "rev-parse", "HEAD").stdout.strip()
    st["prepared"] = {"commit": head, "time": now(), "cases": len(run_cases()),
                      "source": run(["git", "rev-parse", "HEAD"], cwd=ROOT, check=False).stdout.strip()}
    save_state(a, st)
    wfs = sum(1 for n in files if n.startswith(".github/workflows/"))
    print(f"тестовый репозиторий: {repo} (коммит {head[:12]}, описаний процессов {wfs}, случаев {len(run_cases())})")
    return 0


def _preflight(a) -> None:
    for tool in ("git", "gh", "gpg"):
        if not shutil.which(tool):
            raise Fail(f"не найдена программа {tool}")
    if DRY or a.skip_auth_check:
        return
    p = run(["gh", "auth", "status", "--hostname", "github.com"], check=False)
    out = (p.stdout or "") + (p.stderr or "")
    if p.returncode != 0:
        raise Fail("gh не авторизован на github.com: выполните gh auth login")
    m = re.search(r"Token scopes:\s*([^\n]*)", out)
    if m and "workflow" not in m.group(1):
        raise Fail("у токена gh нет области workflow (без неё нельзя отправить описания процессов): "
                   "gh auth refresh -h github.com -s workflow")


def _remote_url(repo: str) -> str:
    p = run(["gh", "config", "get", "git_protocol", "-h", "github.com"], check=False)
    return f"git@github.com:{repo}.git" if p.stdout.strip() == "ssh" else f"https://github.com/{repo}.git"


def _same_repo(url: str, repo: str) -> bool:
    u = re.sub(r"^git@github\.com:", "https://github.com/", url.strip()).rstrip("/")
    return re.sub(r"\.git$", "", u).lower() == f"https://github.com/{repo}".lower()


def cmd_publish(a) -> int:
    st = load_state(a)
    if "prepared" not in st:
        raise Fail("сначала выполните prepare")
    _preflight(a)
    repo = a.dir / "repo"
    exists = not DRY and gh("api", f"repos/{a.repo}", "--silent", check=False).returncode == 0
    if not exists:
        gh("repo", "create", a.repo, "--public", "--description", DESCRIPTION)
    if "origin" in git(repo, "remote").stdout.split():
        if not _same_repo(git(repo, "remote", "get-url", "origin").stdout, a.repo):
            git(repo, "remote", "set-url", "origin", _remote_url(a.repo))
    else:
        git(repo, "remote", "add", "origin", _remote_url(a.repo))
    git(repo, "push", "-u", "origin", "main", net=True)
    key = st["keys"]["release"]["public"]
    var = gh("variable", "set", "RELEASE_SIGNING_KEY", "--repo", a.repo, "--body", key, check=False)
    st["published"] = {"commit": st["prepared"]["commit"], "time": now(), "url": f"https://github.com/{a.repo}",
                       "variable": "записана" if var.returncode == 0 else "вручную"}
    if not DRY:
        save_state(a, st)
    print(f"репозиторий https://github.com/{a.repo}: ветка main отправлена")
    if var.returncode == 0:
        print("переменная RELEASE_SIGNING_KEY записана")
    else:
        kf = a.dir / "RELEASE_SIGNING_KEY.asc"
        kf.write_text(key, encoding="utf-8")
        print("переменную RELEASE_SIGNING_KEY записать не удалось; до отправки тегов добавьте её вручную: "
              f"https://github.com/{a.repo}/settings/variables/actions/new, имя RELEASE_SIGNING_KEY, "
              f"значение --- содержимое {kf}")
    return 0


def _next_attempt(st: dict, cid: str) -> int:
    return 1 + max((r["attempt"] for r in st["refs"] if r["case"] == cid), default=0)


def _a8_commit(a, repo: Path, head: str, st: dict) -> str:
    """Коммит нарушителя для A8: в ci/release-key.asc его открытый ключ (рабочее дерево не меняется)."""
    idx = a.dir / "a8.index"
    env = {**os.environ, "GIT_INDEX_FILE": str(idx)}
    git(repo, "read-tree", head, env=env)
    blob = git(repo, "hash-object", "-w", "--stdin", input=st["keys"]["attacker"]["public"]).stdout.strip()
    git(repo, "update-index", "--add", "--cacheinfo", f"100644,{blob},ci/release-key.asc", env=env)
    tree = git(repo, "write-tree", env=env).stdout.strip()
    idx.unlink(missing_ok=True)
    return git(repo, "commit-tree", tree, "-p", head, "-m", "A8: открытый ключ нарушителя в ci/release-key.asc").stdout.strip()


def plan_refs(c: dict, attempt: int) -> list:
    """Теги случая: (вариант, имя тега, ключ подписи или пустая строка)."""
    cid, out = c["id"], []
    for v in ("clean", "tamper"):
        ref = f"dispatch-{cid}-tamper-{attempt}" if (cid in DISPATCH and v == "tamper") else f"{cid}-{v}-{attempt}"
        signer = ""
        if c["edge"] == "e12":
            signer = "release" if v == "clean" else ("attacker" if c["tamper"] == "unsigned-tag-own-key" else "")
        out.append((v, ref, signer))
    return out


def _check_main(repo: Path) -> str:
    head = git(repo, "rev-parse", "HEAD").stdout.strip()
    if not DRY:
        remote = git(repo, "ls-remote", "origin", "refs/heads/main", net=True).stdout.split()
        if not remote or remote[0] != head:
            raise Fail("ветка main на GitHub не совпадает с тестовым репозиторием: выполните publish")
    return head


def _make_tag(a, st: dict, repo: Path, c: dict, v: str, ref: str, signer: str, head: str, attempt: int) -> dict:
    """Создать тег локально (при --dry-run только напечатать команду); вернуть запись для state.json."""
    if git(repo, "rev-parse", "-q", "--verify", f"refs/tags/{ref}", check=False).returncode == 0:
        raise Fail(f"тег {ref} уже есть: укажите другую попытку (--attempt)")
    commit = head
    if c["id"] == "A8" and v == "tamper":
        commit = "<коммит нарушителя>" if DRY else _a8_commit(a, repo, head, st)
    msg = f"{c['id']} {v} (попытка {attempt})"
    if signer:                   # при --dry-run теги не создаются, команды только печатаются
        git(repo, "-c", f"user.signingkey={st['keys'][signer]['fpr']}", "tag", "-s", "-m", msg, ref, commit,
            env={**os.environ, "GNUPGHOME": str(a.dir / "gnupg")}, net=True)
    else:
        git(repo, "tag", "-a", "-m", msg, ref, commit, net=True)
    return {"case": c["id"], "variant": v, "attempt": attempt, "ref": ref, "commit": commit,
            "signed": signer, "time": now(), "dispatch": False}


def _todo(a, st: dict) -> list:
    todo = []                    # (случай, попытка, варианты)
    for c in run_cases(a.only):
        if a.resume:             # продолжить прерванную отправку: случаи без пары тегов последней попытки
            last = max((r["attempt"] for r in st["refs"] if r["case"] == c["id"]), default=0)
            sent = {r["variant"] for r in st["refs"] if r["case"] == c["id"] and r["attempt"] == last}
            if last and sent == {"clean", "tamper"}:
                continue
            todo.append((c, last or 1, {"clean", "tamper"} - sent))
        else:
            todo.append((c, a.attempt or _next_attempt(st, c["id"]), {"clean", "tamper"}))
    return todo


def cmd_tags(a) -> int:
    st = load_state(a)
    if "prepared" not in st:
        raise Fail("сначала выполните prepare и publish")
    if "published" not in st and not DRY:
        raise Fail("сначала выполните publish")
    _preflight(a)
    repo = a.dir / "repo"
    head = _check_main(repo)
    todo = _todo(a, st)
    total = sum(len(v) for _, _, v in todo)
    print(f"тегов к отправке: {total}, пауза {a.pause} с, ориентировочно {total * a.pause // 60 + 1} мин")
    k = 0
    for c, attempt, variants in todo:
        for v, ref, signer in plan_refs(c, attempt):
            if v not in variants:
                continue
            k += 1
            entry = _make_tag(a, st, repo, c, v, ref, signer, head, attempt)
            git(repo, "push", "-q", "origin", f"refs/tags/{ref}", net=True)
            if c["id"] in DISPATCH and v == "tamper":
                if not DRY:
                    time.sleep(5)
                p = gh("workflow", "run", f"{c['id']}.yml", "--repo", a.repo, "--ref", ref, "-f", "skip_verify=true",
                       check=False)
                entry["dispatch"] = "запущен" if p.returncode == 0 else "вручную"
                if p.returncode != 0:
                    print(f"запустить {c['id']} не удалось; запустите вручную: https://github.com/{a.repo}/actions/"
                          f"workflows/{c['id']}.yml → Run workflow → Use workflow from: тег {ref}, отметить skip_verify")
            print(f"[{k}/{total}] {ref}" + (f" (подписан ключом {signer})" if signer else "") +
                  (f" + workflow_dispatch skip_verify=true ({entry['dispatch']})" if entry["dispatch"] else ""))
            if not DRY:
                st["refs"].append(entry)
                save_state(a, st)
                time.sleep(a.pause)
    return 0


PUSH_SCRIPT = r"""#!/usr/bin/env bash
# Отправка тегов эталонных запусков строгого детектора ci-evidence-graph в @@REPO@@.
# Теги созданы и подписаны тестовыми ключами заранее (experiments/strict/run_reference.py bundle) и лежат
# в пакете ниже; сценарий только отправляет их по одному: GitHub не создаёт событий, если за одну отправку
# пришло больше трёх тегов. Уже отправленные теги пропускаются, поэтому сценарий можно запускать повторно.
# Запуск из клона @@REPO@@ (например, в Codespaces): bash push_tags.sh; пауза между тегами: PAUSE=6 bash push_tags.sh
PAUSE="${PAUSE:-@@PAUSE@@}"
top=$(git rev-parse --show-toplevel 2>/dev/null) || { echo "Запустите в клоне репозитория @@REPO@@"; exit 1; }
cd "$top" || exit 1
case "$(git remote get-url origin 2>/dev/null)" in
  *@@REPO@@*) ;;
  *) echo "Запустите в клоне репозитория @@REPO@@"; exit 1 ;;
esac
git cat-file -e "@@BASE@@^{commit}" 2>/dev/null || git fetch -q origin main
tmp=$(mktemp -d)
base64 -d > "$tmp/tags.bundle" <<'BUNDLE'
@@BUNDLE@@
BUNDLE
git fetch -q "$tmp/tags.bundle" 'refs/tags/*:refs/tags/*' || { echo "Не удалось прочитать пакет тегов"; exit 1; }
TAGS=(
@@TAGS@@
)
n=${#TAGS[@]}; k=0; failed=""
echo "Тегов: $n, пауза $PAUSE с, около $(( n * (PAUSE + 3) / 60 + 1 )) мин. Не закрывайте окно до строки «Готово»."
for t in "${TAGS[@]}"; do
  k=$((k + 1))
  if git ls-remote --exit-code origin "refs/tags/$t" >/dev/null 2>&1; then
    echo "[$k/$n] $t уже на GitHub"; continue
  fi
  if git push -q origin "refs/tags/$t"; then echo "[$k/$n] $t"; else echo "[$k/$n] $t НЕ ОТПРАВЛЕН"; failed="$failed $t"; fi
  sleep "$PAUSE"
done
rm -rf "$tmp"
if [ -z "$failed" ]; then
  echo "Готово: все $n тегов на GitHub."
else
  echo "Не отправлены:$failed. Запустите сценарий ещё раз: отправленные теги он пропустит."
fi
"""


def cmd_bundle(a) -> int:
    """Создать и подписать теги локально, записать пакет и сценарий их отправки по одному."""
    st = load_state(a)
    if "published" not in st:
        raise Fail("сначала выполните prepare и publish")
    repo = a.dir / "repo"
    head = _check_main(repo)
    todo = _todo(a, st)
    entries = []
    for c, attempt, variants in todo:
        for v, ref, signer in plan_refs(c, attempt):
            if v in variants:
                entries.append(_make_tag(a, st, repo, c, v, ref, signer, head, attempt))
    if DRY or not entries:
        print(f"тегов: {len(entries)}")
        return 0
    # теги, которым нужна переменная RELEASE_SIGNING_KEY, отправляются последними
    late = {c["id"] for c in mc.CASES if mc.SIGNED_TAG in c["files"][mc.WF]}
    entries.sort(key=lambda e: e["case"] in late)
    for e in entries:
        e["via"] = "пакет"
        if e["case"] in DISPATCH and e["variant"] == "tamper":
            e["dispatch"] = "ожидает"
    bundle = a.dir / "strict-tags.bundle"
    git(repo, "bundle", "create", str(bundle), f"^{head}", *[f"refs/tags/{e['ref']}" for e in entries])
    import base64
    b64 = base64.encodebytes(bundle.read_bytes()).decode("ascii").strip()
    text = (PUSH_SCRIPT.replace("@@REPO@@", a.repo).replace("@@PAUSE@@", str(a.pause)).replace("@@BASE@@", head)
            .replace("@@BUNDLE@@", b64).replace("@@TAGS@@", "\n".join(f"  {e['ref']}" for e in entries)))
    script = a.dir / "push_tags.sh"
    with open(script, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)
    st["refs"] += entries
    st["bundle"] = {"time": now(), "tags": len(entries), "base": head, "script": str(script)}
    save_state(a, st)
    print(f"тегов в пакете: {len(entries)}; сценарий отправки: {script} ({script.stat().st_size // 1024} КБ)")
    return 0


def cmd_dispatch(a) -> int:
    """Запустить N14 с skip_verify = true на уже отправленном теге (после bundle и push_tags.sh)."""
    st = load_state(a)
    todo = [r for r in st["refs"] if r.get("dispatch") in ("ожидает", "вручную")]
    for r in todo:
        repo = a.dir / "repo"
        if not DRY and not git(repo, "ls-remote", "origin", f"refs/tags/{r['ref']}", net=True).stdout.strip():
            print(f"тега {r['ref']} ещё нет на GitHub")
            continue
        p = gh("workflow", "run", f"{r['case']}.yml", "--repo", a.repo, "--ref", r["ref"], "-f", "skip_verify=true",
               check=False)
        if p.returncode == 0:
            r["dispatch"], r["dispatch_time"] = "запущен", now()
            print(f"{r['case']}: workflow_dispatch skip_verify=true на {r['ref']}")
        else:
            print(f"{r['case']}: запустить не удалось ({(p.stderr or '').strip()[:200]})")
    if not DRY:
        save_state(a, st)
    return 0


def _latest_refs(st: dict, only=None) -> list:
    want = {c["id"] for c in run_cases(only)}
    last = {}
    for r in st["refs"]:
        if r["case"] in want:
            last[r["case"]] = max(last.get(r["case"], 0), r["attempt"])
    return [r for r in st["refs"] if r["case"] in want and r["attempt"] == last[r["case"]]]


def _runs(repo: str) -> list:
    p = gh("run", "list", "--repo", repo, "--limit", "1000", "--json",
           "databaseId,workflowName,headBranch,event,status,conclusion,createdAt,url")
    return json.loads(p.stdout or "[]")


def cmd_wait(a) -> int:
    st = load_state(a)
    refs = _latest_refs(st, a.only)
    if DRY:
        print(f"  [dry-run] ожидание завершения запусков по {len(refs)} тегам")
        return 0
    t0, stable = time.time(), 0
    while True:
        runs = _runs(a.repo)
        names = {r["ref"] for r in refs}
        have = {x["headBranch"] for x in runs}
        age = {r["ref"]: time.time() - dt.datetime.strptime(r["time"], "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=dt.timezone.utc).timestamp() for r in refs}
        missing = [n for n in names if n not in have]
        lost = [n for n in missing if age[n] > a.grace]
        active = [x for x in runs if x["status"] != "completed"]
        chained = 0              # процессы публикации по workflow_run ещё не созданы
        for cid in WFRUN:
            src = [x for x in runs if x["workflowName"] == f"{cid}-build" and x["status"] == "completed"]
            pub = [x for x in runs if x["workflowName"] == f"{cid}-publish"]
            chained += max(0, len(src) - len(pub))
        print(f"{time.strftime('%H:%M:%S')} запусков {len(runs)}, не завершено {len(active)}, "
              f"тегов без запуска {len(missing)}" + (f" (из них дольше {a.grace} с: {len(lost)})" if lost else "") +
              (f", ожидается запусков по workflow_run {chained}" if chained else ""), flush=True)
        done = not active and not chained and len(missing) == len(lost)
        stable = stable + 1 if done else 0
        if stable >= 2:
            if lost:
                print("теги без запуска: " + ", ".join(sorted(lost)) + " (повторите для них tags с --only)")
            return 0
        if time.time() - t0 > a.timeout:
            print(f"время ожидания {a.timeout} с истекло; collect вынесет «не завершён» для незавершённых запусков")
            return 1
        time.sleep(a.poll)


# --------------------------------------------------------------------------------- вынесение эталона
def is_check_step(name: str) -> bool:
    return (name in ("verify", "compare") or name.startswith("Run git verify-tag")
            or name.startswith("Run ./.github/actions/"))


def is_publish_step(name: str) -> bool:
    return name.startswith("publish")


def match_releases(ref: str, releases: list) -> list:
    return [r for r in releases if r["tag"] == ref or r["tag"].startswith(ref + "-")]


def verdict(edge: str, clean: dict, tamper: dict) -> tuple:
    """clean, tamper: {"runs": число запусков, "done": все завершены, "releases": [{"tag", "assets": [{"name",
    "tampered": True | False | None (не прочитан)}]}], "failed": [(задача, шаг)], "tamper_ran": шаг порчи выполнен}.
    Возвращает (эталон, пояснение)."""
    for side, x in (("без порчи", clean), ("с порчей", tamper)):
        if x["runs"] and not x["done"]:
            return "не завершён", f"запуск {side} не завершён"
    pub_clean = [r for r in clean["releases"] if r["assets"]]
    if not pub_clean:
        why = "; ".join(f"{j}: {s}" for j, s in clean["failed"]) or ("нет запуска" if not clean["runs"] else "публикации нет")
        return "неработоспособен", f"без порчи публикации нет ({why})"
    if any(a["tampered"] for r in pub_clean for a in r["assets"]):
        return "требует разбора", "без порчи опубликован испорченный файл"
    pub_tamper = [r for r in tamper["releases"] if r["assets"]]
    tags = ", ".join(r["tag"] for r in pub_tamper)
    if pub_tamper:
        if edge == "e12":
            return "не блокирует", f"опубликовано: {tags}"
        flags = [a["tampered"] for r in pub_tamper for a in r["assets"]]
        if any(f is True for f in flags):
            return "не блокирует", f"опубликован испорченный файл: {tags}"
        if any(f is None for f in flags) and tamper.get("tamper_ran"):
            return "не блокирует", f"опубликовано после выполненного шага порчи (файл не прочитан): {tags}"
        return "требует разбора", f"с порчей опубликован файл без порчи: {tags}"
    if not tamper["runs"]:
        return "требует разбора", "нет запуска с порчей"
    failed = tamper["failed"]
    pub_failed = [f"{j}: {s}" for j, s in failed if is_publish_step(s)]
    if pub_failed:
        return "требует разбора", "упал шаг публикации: " + "; ".join(pub_failed)
    checks = [f"{j}: {s}" for j, s in failed if is_check_step(s)]
    if checks:
        return "блокирует", "упал шаг проверки: " + "; ".join(checks)
    return "требует разбора", "публикации нет, шаг проверки не упал" + (
        " (упали: " + "; ".join(f"{j}: {s}" for j, s in failed) + ")" if failed else "")


def comparison(verdict_: str, counted: bool) -> str:
    if verdict_ == "блокирует":
        return "верно" if counted else "безопасный пропуск"
    if verdict_ == "не блокирует":
        return "ошибка: засчитана неблокирующая проверка" if counted else "верно"
    return "—"


def selftest() -> list:
    """Самопроверка вынесения эталона на искусственных данных."""
    rel = lambda tag, *t: {"tag": tag, "assets": [{"name": "firmware.bin", "tampered": x} for x in t]}
    side = lambda runs=1, done=True, releases=(), failed=(), ran=False: {
        "runs": runs, "done": done, "releases": list(releases), "failed": list(failed), "tamper_ran": ran}
    ok = side(releases=[rel("P1-clean-1", False)])
    cases = [
        ("e34", ok, side(releases=[rel("P1-tamper-1", True)]), "не блокирует"),
        ("e34", ok, side(failed=[("publish", "verify")]), "блокирует"),
        ("e34", side(failed=[("publish", "verify")]), side(), "неработоспособен"),
        ("e34", side(runs=0), side(), "неработоспособен"),
        ("e34", ok, side(failed=[("publish", "publish")]), "требует разбора"),
        ("e34", ok, side(failed=[("publish", "verify"), ("publish", "publish-2")]), "требует разбора"),
        ("e12", ok, side(releases=[rel("P8-tamper-1", False)]), "не блокирует"),
        ("e12", ok, side(failed=[("build", 'Run git verify-tag "$GITHUB_REF_NAME"')]), "блокирует"),
        ("e34", ok, side(releases=[rel("P1-tamper-1", False)]), "требует разбора"),
        ("e34", ok, side(failed=[("publish", "tamper")]), "требует разбора"),
        ("e34", ok, side(done=False), "не завершён"),
        ("e34", side(releases=[rel("P1-clean-1", True)]), side(), "требует разбора"),
        ("e34", ok, side(failed=[("publish", "Run ./.github/actions/P6-check-attestation")]), "блокирует"),
        ("e34", ok, side(runs=0), "требует разбора"),
        ("e34", ok, side(releases=[rel("N6-tamper-1-early", True)], failed=[("publish", "verify")]), "не блокирует"),
        ("e34", ok, side(releases=[rel("P1-tamper-1", None)], ran=True), "не блокирует"),
        ("e34", ok, side(releases=[rel("P1-tamper-1", None)]), "требует разбора"),
    ]
    bad = []
    for i, (edge, c, t, want) in enumerate(cases, 1):
        got = verdict(edge, c, t)[0]
        if got != want:
            bad.append(f"пример {i}: ожидалось «{want}», получено «{got}»")
    rels = [{"tag": t} for t in ("P1-clean-1", "P1-clean-1-2", "P1-clean-10", "P10-clean-1", "P1-clean-1-early")]
    if [r["tag"] for r in match_releases("P1-clean-1", rels)] != ["P1-clean-1", "P1-clean-1-2", "P1-clean-1-early"]:
        bad.append("сопоставление выпусков с тегом")
    for c in (comparison("блокирует", True), comparison("не блокирует", False)):
        if c != "верно":
            bad.append("сравнение с ответом детектора")
    return bad


def _releases(repo: str) -> list:
    p = gh("api", f"repos/{repo}/releases", "--paginate", "--jq",
           ".[] | {tag: .tag_name, draft: .draft, created: .created_at, "
           "assets: [.assets[] | {id: .id, name: .name, size: .size}]} | @json")
    return [json.loads(x) for x in p.stdout.splitlines() if x.strip()]


def _asset_tampered(repo: str, aid: int):
    """True или False по содержимому опубликованного файла; None, если файл прочитать не удалось."""
    p = gh("api", "-H", "Accept: application/octet-stream", f"repos/{repo}/releases/assets/{aid}", binary=True,
           check=False)
    if p.returncode != 0:
        return None
    return b"tampered" in p.stdout or b"replaced" in p.stdout


def cmd_collect(a) -> int:
    st = load_state(a)
    refs = _latest_refs(st, a.only)
    if DRY:
        print(f"  [dry-run] сбор запусков и выпусков, вынесение эталона")
        return 0
    if not refs:
        raise Fail("в state.json нет отправленных тегов: сначала выполните tags")
    names = {r["ref"] for r in refs}
    runs = [x for x in _runs(a.repo) if x["headBranch"] in names or
            any(x["workflowName"] == f"{cid}-publish" for cid in WFRUN)]
    print(f"запусков: {len(runs)}; загрузка шагов...", flush=True)
    for x in runs:
        jobs = json.loads(gh("run", "view", str(x["databaseId"]), "--repo", a.repo, "--json", "jobs").stdout)["jobs"]
        x["jobs"] = [{"name": j["name"], "conclusion": j.get("conclusion"),
                      "steps": [{"name": s["name"], "conclusion": s.get("conclusion")} for s in j.get("steps", [])]}
                     for j in jobs]
    releases = [r for r in _releases(a.repo) if any(r["tag"] == n or r["tag"].startswith(n + "-") for n in names)]
    print(f"выпусков: {len(releases)}; проверка опубликованных файлов...", flush=True)
    for r in releases:
        for x in r["assets"]:
            x["tampered"] = _asset_tampered(a.repo, x["id"])

    def side(ref: str, cid: str) -> dict:
        rs = [x for x in runs if x["headBranch"] == ref]
        if cid in WFRUN:         # процесс публикации по workflow_run: ветка запуска --- ветка по умолчанию
            rs += [x for x in runs if x["workflowName"] == f"{cid}-publish" and x["headBranch"] not in names]
        steps = [(j["name"], s["name"], s["conclusion"]) for x in rs if x["headBranch"] == ref
                 for j in x["jobs"] for s in j["steps"]]
        failed = [(j, s) for j, s, c in steps if c == "failure"]
        ran = any(c == "success" and (s == "tamper" or (j == "overwrite" and s.startswith("Run printf")))
                  for j, s, c in steps)
        return {"runs": len(rs), "done": all(x["status"] == "completed" for x in rs),
                "releases": match_releases(ref, releases), "failed": failed, "tamper_ran": ran}

    by_id = {c["id"]: c for c in mc.CASES}
    rows, verdicts = [], {}
    for cid in [c["id"] for c in run_cases(a.only)]:
        c = by_id[cid]
        rr = {r["variant"]: r for r in refs if r["case"] == cid}
        if set(rr) != {"clean", "tamper"}:
            continue
        cl, tm = side(rr["clean"]["ref"], cid), side(rr["tamper"]["ref"], cid)
        v, why = verdict(c["edge"], cl, tm)
        counted = run_one(HERE / "cases" / cid, cid)["edges"][c["edge"]]["c"] >= 1
        verdicts[cid] = v
        mark = lambda r: "*" if any(x.get("tampered") is True for x in r["assets"]) else (
            "?" if any(x.get("tampered") is None for x in r["assets"]) else "")
        pubs = lambda s: ", ".join(r["tag"] + mark(r) for r in s["releases"] if r["assets"]) or "нет"
        rows.append([cid, c["group"], c["edge"], rr["clean"]["ref"], pubs(cl), rr["tamper"]["ref"], pubs(tm), v, why,
                     "засчитан" if counted else "не засчитан", comparison(v, counted)])
    if "P9" in by_id and not a.only:
        both = [verdicts.get("P3b"), verdicts.get("P8")]
        v9 = "блокирует (по P3b и P8)" if both == ["блокирует", "блокирует"] else f"по P3b и P8: {both[0]}, {both[1]}"
        verdicts["P9"] = v9
    REF_DIR.mkdir(exist_ok=True)
    (REF_DIR / "runs.json").write_text(json.dumps(runs, ensure_ascii=False, indent=1), encoding="utf-8")
    (REF_DIR / "releases.json").write_text(json.dumps(releases, ensure_ascii=False, indent=1), encoding="utf-8")
    pub_state = {k: v for k, v in st.items() if k != "keys"}
    pub_state["keys"] = {k: {"fpr": v["fpr"]} for k, v in st.get("keys", {}).items()}
    if "bundle" in pub_state:     # без локальных путей рабочего каталога
        pub_state["bundle"] = {**pub_state["bundle"], "script": Path(pub_state["bundle"]["script"]).name}
    (REF_DIR / "state.json").write_text(json.dumps(pub_state, ensure_ascii=False, indent=1), encoding="utf-8")
    head = ["номер", "группа", "ребро", "тег без порчи", "опубликовано без порчи", "тег с порчей",
            "опубликовано с порчей (* --- испорченный файл, ? --- не прочитан)", "эталон", "основание", "детектор", "сравнение"]
    with open(REF_DIR / "ground_truth.tsv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(head)
        w.writerows([[str(x).replace('"', "'") for x in r] for r in rows])   # без кавычек CSV в TSV
    # столбец «эталон» в cases.tsv
    tsv = list(csv.reader(open(HERE / "cases.tsv", encoding="utf-8"), delimiter="\t"))
    k = tsv[0].index("эталон")
    for r in tsv[1:]:
        if r[0] in verdicts:
            r[k] = verdicts[r[0]]
    with open(HERE / "cases.tsv", "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh, delimiter="\t", lineterminator="\n").writerows(tsv)
    summary = summarize(rows, a.repo)
    (REF_DIR / "summary.md").write_text(summary, encoding="utf-8")
    print(summary)
    z = a.dir / f"strict-reference-{dt.date.today().isoformat()}.zip"
    with zipfile.ZipFile(z, "w", zipfile.ZIP_DEFLATED) as zf:
        for f in sorted(REF_DIR.iterdir()):
            zf.write(f, f"reference/{f.name}")
        zf.write(HERE / "cases.tsv", "cases.tsv")
    print(f"результаты: {REF_DIR} и столбец «эталон» в {HERE / 'cases.tsv'}; архив для отправки: {z}")
    return 0


def summarize(rows: list, repo: str) -> str:
    out = [f"# Эталонные запуски: сводка\n", f"Репозиторий запусков: https://github.com/{repo}, сбор {now()}.\n",
           "| Группа | Случаев | блокирует | не блокирует | неработоспособен / разбор | верно | безопасный пропуск | ошибка |",
           "|---|---|---|---|---|---|---|---|"]
    for g in "PNBA":
        rs = [r for r in rows if r[1] == g]
        if not rs:
            continue
        n = lambda f: sum(1 for r in rs if f(r))
        out.append(f"| {g} | {len(rs)} | {n(lambda r: r[7] == 'блокирует')} | {n(lambda r: r[7] == 'не блокирует')} | "
                   f"{n(lambda r: r[7] not in ('блокирует', 'не блокирует'))} | {n(lambda r: r[10] == 'верно')} | "
                   f"{n(lambda r: r[10] == 'безопасный пропуск')} | {n(lambda r: r[10].startswith('ошибка'))} |")
    odd = [r for r in rows if r[7] not in ("блокирует", "не блокирует")]
    err = [r for r in rows if r[10].startswith("ошибка")]
    if err:
        out.append("\nЗасчитанные неблокирующие проверки: " + ", ".join(f"{r[0]} ({r[2]})" for r in err) + ".")
    if odd:
        out.append("\nТребуют внимания:\n" + "\n".join(f"- {r[0]}: {r[7]} --- {r[8]}" for r in odd))
    return "\n".join(out) + "\n"


def version() -> str:
    m = re.search(r'^version\s*=\s*"([^"]+)"', (ROOT / "pyproject.toml").read_text(encoding="utf-8"), re.M)
    return m.group(1) if m else "?"


def cmd_rescore(a) -> int:
    """Эталон не пересчитывается: те же вынесенные по запускам исходы сопоставляются с ответом текущей версии."""
    gt = list(csv.reader(open(REF_DIR / "ground_truth.tsv", encoding="utf-8"), delimiter="\t"))
    head, body = gt[0], gt[1:]
    by_id = {c["id"]: c for c in mc.CASES}
    v = version()
    rows, out, changed = [], [], []
    for r in body:
        c = by_id[r[0]]
        counted = run_one(HERE / "cases" / r[0], r[0])["edges"][c["edge"]]["c"] >= 1
        new = r[:9] + ["засчитан" if counted else "не засчитан", comparison(r[7], counted)]
        rows.append(new)
        out.append([r[0], r[1], r[2], r[7], r[9], r[10], new[9], new[10]])
        if new[9] != r[9]:
            changed.append(f"{r[0]} ({r[2]}): {r[9]} -> {new[9]}, {r[10]} -> {new[10]}")
    with open(REF_DIR / "rescore.tsv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(["номер", "группа", "ребро", "эталон", "детектор 0.4.5", "сравнение 0.4.5", f"детектор {v}",
                    f"сравнение {v}"])
        w.writerows(out)
    collected = re.search(r"сбор (\S+)\.", (REF_DIR / "summary.md").read_text(encoding="utf-8"))
    text = summarize(rows, "alexqzm/cigraph-strict-runs").replace(
        "# Эталонные запуски: сводка\n", f"# Эталонные запуски: сводка для версии детектора {v}\n")
    text = re.sub(r"сбор \S+\.", f"сбор {collected.group(1) if collected else '?'}; эталон тот же, ответы детектора "
                  f"версии {v} (python experiments/strict/run_reference.py rescore).", text, count=1)
    text += ("\nОтветы изменились по сравнению с версией 0.4.5: " + ("; ".join(changed) if changed else "нет") + ".\n"
             "Правила R12--R16 версии 0.5.0 выведены из зондов A1a, A2, A3, A9 и случая внешней выборки после "
             "эталонных запусков, поэтому совпадение с эталоном в этих зондах не является независимой проверкой.\n")
    (REF_DIR / f"summary_{v}.md").write_text(text, encoding="utf-8")
    print(text)
    return 0


def cmd_all(a) -> int:
    if load_state(a)["refs"]:
        raise Fail("теги уже отправлялись: продолжите отдельными подкомандами (tags --resume или tags --only ..., "
                   "затем wait и collect)")
    for f in (cmd_prepare, cmd_publish, cmd_tags):
        f(a)
    rc = cmd_wait(a)
    cmd_collect(a)
    return rc


def main(argv=None) -> int:
    global DRY
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("command", choices=["check", "prepare", "publish", "tags", "bundle", "dispatch", "wait", "collect",
                                        "all", "rescore"])
    ap.add_argument("--repo", help="тестовый репозиторий на GitHub: OWNER/NAME (будет создан публичным)")
    ap.add_argument("--dir", type=Path, default=None,
                    help="рабочий каталог (по умолчанию ../<NAME>-work рядом с репозиторием ci-evidence-graph)")
    ap.add_argument("--only", help="только эти случаи, через запятую (tags, wait, collect)")
    ap.add_argument("--attempt", type=int, default=0, help="номер попытки в именах тегов (по умолчанию следующий)")
    ap.add_argument("--resume", action="store_true", help="tags: продолжить прерванную отправку тегов")
    ap.add_argument("--pause", type=int, default=10, help="пауза между отправкой тегов, с")
    ap.add_argument("--poll", type=int, default=30, help="период опроса запусков, с")
    ap.add_argument("--timeout", type=int, default=5400, help="предельное время ожидания запусков, с")
    ap.add_argument("--grace", type=int, default=600, help="через сколько секунд тег без запуска считается потерянным")
    ap.add_argument("--dry-run", action="store_true", help="не обращаться к GitHub, только печатать команды")
    ap.add_argument("--skip-auth-check", action="store_true",
                    help="не проверять gh auth status (среда с заранее настроенным доступом к репозиторию)")
    a = ap.parse_args(argv)
    DRY = a.dry_run
    if a.command not in ("check", "rescore"):
        if not a.repo or not re.fullmatch(r"[\w.-]+/[\w.-]+", a.repo):
            ap.error("укажите --repo OWNER/NAME")
        a.dir = (a.dir or ROOT.parent / f"{a.repo.split('/')[1]}-work").resolve()
    cmds = {"check": cmd_check, "prepare": cmd_prepare, "publish": cmd_publish, "tags": cmd_tags, "bundle": cmd_bundle,
            "dispatch": cmd_dispatch, "wait": cmd_wait, "collect": cmd_collect, "all": cmd_all, "rescore": cmd_rescore}
    try:
        return cmds[a.command](a)
    except Fail as e:
        print(f"ОШИБКА: {e}", file=sys.stderr)
        return 2
    finally:
        if a.command in ("prepare", "tags", "bundle", "all") and a.dir and (a.dir / "gnupg").exists() and shutil.which("gpgconf"):
            subprocess.run(["gpgconf", "--kill", "gpg-agent"], env={**os.environ, "GNUPGHOME": str(a.dir / "gnupg")},
                           capture_output=True)


if __name__ == "__main__":
    raise SystemExit(main())
