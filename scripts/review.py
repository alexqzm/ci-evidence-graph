"""Лист ручной проверки: каждое срабатывание правила свидетельства в конвейерах с публикацией
и строки с ключевыми словами, которые правилом не засчитаны (поиск пропусков)."""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cigraph import rules  # noqa: E402
from cigraph.analyze import job_facts  # noqa: E402
from cigraph.workflow import load_repo  # noqa: E402

KW = re.compile(r"sign|attest|sbom|spdx|cyclonedx|cosign|gpg|minisign|sha(256|512)sum|verify|provenance|slsa|in-toto|"
                r"reproduc|diffoscope|codeql|cppcheck|clang-tidy|coverity|sonar|pytest|ctest|unittest|test", re.I)


def trigger_lines(j, code):
    out = []
    for s in j.steps:
        if s.uses:
            pre = "/".join(s.uses.name.split("/")[:3])
            pre2 = "/".join(s.uses.name.split("/")[:2])
            if rules.ACTION_EVIDENCE.get(pre) == code or rules.ACTION_EVIDENCE.get(pre2) == code or \
                    (pre2 == "actions/attest" and code in ("s21", "s22", "s41")):
                out.append("uses " + s.uses.raw)
        if s.run:
            run = s.run.replace("\\\n", " ")
            for c, rx in rules.RUN_EVIDENCE:
                if c == code:
                    m = rx.search(run)
                    if m:
                        out.append("run …" + run[max(0, m.start() - 30):m.end() + 40].replace("\n", " ⏎ "))
            for seg in run.splitlines():
                if code in rules.command_evidence(seg):
                    out.append("cmd " + seg.strip()[:110])
    if code == "s42":
        for m in rules.SIGN_SECRET.finditer(job_facts(j).text):
            if not rules.BOOT_SECRET.search(m.group(1)):
                out.append("secret " + m.group(1))
        for s in j.steps:
            if s.uses and s.uses.name.startswith("pypa/gh-action-pypi-publish"):
                out.append("uses " + s.uses.raw + " (аттестация PEP 740 по умолчанию)")
    if code == "s31":
        for s in j.steps:
            if s.run and rules.VERIFY_RUN.search(s.run):
                out.append("run …" + s.run.strip()[:110].replace("\n", " ⏎ "))
    return out[:3]


def main():
    res = sys.argv[1] if len(sys.argv) > 1 else "results/corpus.json"
    repos = sys.argv[2] if len(sys.argv) > 2 else "corpus/data/repos"
    R = json.load(open(ROOT / res, encoding="utf-8"))
    n_det = 0
    for d in R:
        if d.get("category") != "publish":
            continue
        root = ROOT / repos / d["name"].replace("/", "__")
        wfs = load_repo(root)
        jobs = {j.key: j for w in wfs for j in w.jobs}
        print(f"\n##### {d['name']}  линия={len(d['lineage'])} сборок={len(d['build_jobs'])}")
        for code, e in sorted(d["evidence"].items()):
            for k in e["jobs"]:
                n_det += 1
                tag = " [вне линии]" if e.get("outside_lineage") else ""
                print(f"  {code}{tag} {k.split('workflows/')[-1]}")
                for t in trigger_lines(jobs[k], code) if k in jobs else []:
                    print(f"      ← {t}")
            for r in e["dependent"][:2]:
                print(f"      Т7: {r[:160]}")
        for k in d["lineage"]:
            j = jobs[k]
            f = job_facts(j)
            for s in j.steps:
                txt = (s.uses.raw if s.uses else "") + " " + (s.run or "")
                for line in txt.splitlines():
                    if KW.search(line) and not line.strip().startswith(("echo", "#")):
                        print(f"    KW {k.split('workflows/')[-1]} | {line.strip()[:120]}")
                        break
    print("\nсрабатываний:", n_det)


if __name__ == "__main__":
    main()
