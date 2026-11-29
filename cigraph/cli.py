"""Командная строка: анализ одного репозитория или корпуса.

python -m cigraph.cli REPO_DIR [--name NAME] [--out OUT] [--org-ext]
python -m cigraph.cli --corpus SNAPSHOT.tsv REPOS_DIR --out RESULTS.json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from dataclasses import asdict
from pathlib import Path

from . import rules, scii
from .analyze import analyze_repo
from .workflow import load_repo

THETA_STAND = 0.496   # порог стенда ArduPilot (п. 4.3.1 диссертации)
# Свидетельства вне описания конвейера: подписи коммитов и тегов, рецензирование (стадия ИК)
# и проверки на стороне получателя и устройства. Для верхней оценки R+ они считаются подтверждёнными.
OUTSIDE = {"s11", "s12", "s14", "s52", "s53", "s54"}
PIPELINE = set(scii.ALPHA) - OUTSIDE


def profile_numbers(res) -> dict:
    """Свидетельства, которые конвейер способен породить, и индекс при их подтверждении (R+)."""
    all_ev = set(res.evidence)
    independent = {c for c, e in res.evidence.items() if not e["dependent"]}
    out = {}
    for tag, ev, edges in (("all", all_ev, res.edges), ("t7", independent, res.edges_t7)):
        w = {e: edges[e]["w"] for e in ("e12", "e23", "e34", "e45")}
        conf = (ev & PIPELINE) | OUTSIDE
        lo, hi = scii.bounds_neigh(conf, w)
        out[tag] = {
            "w": w,
            "evidence": sorted(ev & PIPELINE),
            "r_v4": round(scii.index(conf, w, upto="v4"), 4),
            "R_plus": round(scii.index(conf, w), 4),
            "R_plus_min": round(lo, 4), "R_plus_max": round(hi, 4),
            "gate": scii.gate(conf),
            "decision_stand": scii.decision(conf, w, THETA_STAND),
            "labels": scii.labels(conf),
            "R_plus_demo_w": round(scii.index(conf, scii.DEMO_W), 4),
        }
    return out


def run_one(path: Path, name: str) -> dict:
    t0 = time.perf_counter()
    wfs = load_repo(path)
    res = analyze_repo(name, wfs)
    dt = time.perf_counter() - t0
    d = asdict(res)
    d["profile"] = profile_numbers(res)
    d["seconds"] = round(dt, 4)
    d["workflow_files"] = len(wfs)
    d["steps"] = sum(len(j.steps) for w in wfs if not w.callable_only for j in w.jobs)
    return d


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("repo", nargs="?")
    ap.add_argument("--name", default=None)
    ap.add_argument("--corpus", nargs=2, metavar=("SNAPSHOT", "REPOS"))
    ap.add_argument("--out", default=None)
    ap.add_argument("--org-ext", action="store_true", help="включить расширение каталога для средств организации")
    a = ap.parse_args(argv)
    rules.set_org_extension(a.org_ext)
    if a.corpus:
        snap, repos = a.corpus
        rows = [l.rstrip("\n").split("\t") for l in open(snap, encoding="utf-8") if l.strip()]
        results = []
        for r in rows:
            name, cat, sha, date = r[0], r[1], r[2], r[3]
            d = Path(repos) / name.replace("/", "__")
            if sha == "ERROR" or not (d / ".github" / "workflows").exists():
                results.append({"name": name, "group": cat, "sha": sha, "date": date, "excluded": "нет описаний конвейера"})
                continue
            x = run_one(d, name)
            x.update({"group": cat, "sha": sha, "date": date})
            results.append(x)
        out = json.dumps(results, ensure_ascii=False, indent=1, default=str)
    else:
        x = run_one(Path(a.repo), a.name or Path(a.repo).name)
        out = json.dumps(x, ensure_ascii=False, indent=1, default=str)
    if a.out:
        Path(a.out).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
