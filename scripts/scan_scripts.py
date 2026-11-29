"""Оценка полноты: свидетельства и проверки внутри сценариев, которые вызывают задачи линии происхождения.

Для каждого публикующего конвейера корпуса сценарии (файлы .sh, .py, .ps1 и др., на которые есть путь
в командах задач линии) берутся из репозитория проекта на коммите снимка через git и проверяются теми же
правилами, что и описание. Вложенные вызовы учитываются на один уровень. Результат - список срабатываний
для ручной проверки (review/scripts_review_<метка>.txt) и сводка results/scripts_<метка>.json.

Запуск: python3 scripts/scan_scripts.py [results/corpus.json corpus/data/snapshot.tsv corpus/data/repos corpus]
"""
from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cigraph import rules  # noqa: E402
from cigraph.workflow import load_repo  # noqa: E402

CACHE = ROOT / "corpus" / "scripts_cache"
# путь к файлу репозитория в команде: с расширением сценария или любой путь с каталогом (script/build, ./fbt)
PATH_TOKEN = re.compile(r"(?<![\w$/.:-])(\./[\w.-]+(?:/[\w.-]+)*|[\w.-]+(?:/[\w.-]+)+|[\w.-]+\.(?:sh|bash|py|ps1|pl|rb|js|mjs|cmd|bat))\b")
TEXT_EXT = re.compile(r"\.(sh|bash|py|ps1|pl|rb|js|mjs|cmd|bat)$|(^|/)[^./]+$")
NAMES = {"s21": "подписанные сведения о шаге", "s22": "аттестация происхождения", "s23": "сравнение сборок",
         "s31": "сверка с дайджестом или аттестацией", "s41": "SBOM", "s42": "подпись пакета", "s13": "анализ",
         "s43": "тесты", "dev": "подпись образа для устройства"}


def git(repo: Path, *args, check=True) -> str:
    r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, timeout=600)
    if check and r.returncode:
        raise RuntimeError(r.stderr[-500:])
    return r.stdout


def fetch(name: str, sha: str) -> Path:
    d = CACHE / name.replace("/", "__")
    if not (d / ".git").exists():
        d.mkdir(parents=True, exist_ok=True)
        git(d, "init", "-q")
        git(d, "remote", "add", "origin", f"https://github.com/{name}")
    if git(d, "cat-file", "-t", sha, check=False).strip() != "commit":
        git(d, "fetch", "-q", "--depth", "1", "--filter=blob:none", "origin", sha)
    return d


def normalize(text: str, path: str) -> str:
    """Списки аргументов в Python (["gh", "attestation", "verify"]) сводятся к строке команды."""
    if path.endswith(".py"):
        text = re.sub(r"""["']\s*,\s*["']""", " ", text)
    return text.replace("\\\n", " ")


def scan_text(text: str) -> dict:
    hits = {}
    for i, line in enumerate(text.splitlines(), 1):
        s = line.strip()
        if not s or s.startswith(("#", "//", "echo ", "print(")):
            continue
        found = set()
        for code, rx in rules.RUN_EVIDENCE:
            if rx.search(line):
                found.add(code)
        found |= rules.command_evidence(s)
        if rules.VERIFY_RUN.search(line) or re.search(r"\battestation\s+verify\b|verify_attestation|verify_sha256", line):
            found.add("s31")
        if rules.COMPARE_RUN.search(line):
            found.add("s23")
        if rules.DEVICE_SIGN.search(line):
            found.add("dev")
        for c in found:
            hits.setdefault(c, []).append((i, s[:160]))
    return hits


def main(res="results/corpus.json", snap="corpus/data/snapshot.tsv", repos="corpus/data/repos", tag="corpus"):
    R = json.load(open(ROOT / res, encoding="utf-8"))
    shas = {l.split("\t")[0]: l.split("\t")[2] for l in open(ROOT / snap, encoding="utf-8") if l.strip()}
    out, sheet = {}, []
    for d in R:
        if d.get("category") != "publish":
            continue
        name, sha = d["name"], shas[d["name"]]
        wfs = load_repo(ROOT / repos / name.replace("/", "__"))
        jobs = {j.key: j for w in wfs for j in w.jobs}
        texts = {k: "\n".join(s.run for s in jobs[k].steps if s.run) for k in d["lineage"] if k in jobs}
        repo = fetch(name, sha)
        tree = set(git(repo, "ls-tree", "-r", "--name-only", sha).splitlines())
        found, todo, seen = {}, [], set()
        for k, t in texts.items():
            for m in PATH_TOKEN.finditer(t):
                p = m.group(1)[2:] if m.group(1).startswith("./") else m.group(1)
                if p in tree:
                    todo.append((p, k, 0))
        res_p = {"scripts": [], "hits": {}}
        while todo:
            p, k, depth = todo.pop(0)
            if p in seen:
                continue
            seen.add(p)
            if not TEXT_EXT.search(p):
                continue
            try:
                raw = git(repo, "show", f"{sha}:{p}")
            except (RuntimeError, UnicodeDecodeError):
                continue
            if "\x00" in raw[:2000] or len(raw) > 400_000:
                continue
            text = normalize(raw, p)
            res_p["scripts"].append(p)
            for c, lines in scan_text(text).items():
                res_p["hits"].setdefault(c, []).append({"file": p, "job": k, "lines": lines[:5]})
            if depth < 1:
                for m in PATH_TOKEN.finditer(text):
                    q = m.group(1)[2:] if m.group(1).startswith("./") else m.group(1)
                    if q in tree:
                        todo.append((q, k, depth + 1))
                    else:   # путь относительно каталога сценария
                        q2 = str(Path(p).parent / q)
                        if q2 in tree:
                            todo.append((q2, k, depth + 1))
        res_p["new_types"] = sorted(c for c in res_p["hits"] if c != "dev" and c not in d["evidence"])
        out[name] = res_p
        sheet.append(f"\n##### {name}  сценариев: {len(res_p['scripts'])}  свидетельства описания: {sorted(d['evidence'])}")
        for c, items in sorted(res_p["hits"].items()):
            mark = "" if c in d["evidence"] else "  [нет в описании]"
            sheet.append(f"  {c} {NAMES.get(c, c)}{mark}")
            for it in items[:6]:
                for ln, s in it["lines"][:3]:
                    sheet.append(f"      {it['file']}:{ln} | {s}")
        print(name, len(res_p["scripts"]), res_p["new_types"], flush=True)
    (ROOT / f"results/scripts_{tag}.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    (ROOT / f"review/scripts_review_{tag}.txt").write_text("\n".join(sheet) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:5])
