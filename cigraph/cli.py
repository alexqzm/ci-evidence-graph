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

THETA_STAND = 0.496   # порог стенда ArduPilot при U = N (процедура по эталонной записи)
THETA_STAND_BOX = 0.270   # порог той же процедуры при U = B
# Свидетельства вне описания конвейера поставщика (O): подписи коммитов и тегов, рецензирование, пересборка
# другим поставщиком (s24 по определению выполняет не поставщик) и проверки на устройстве (проверка подписи
# образа, защита от отката, привязка, аппаратная аттестация). Для оценки по описанию они считаются подтверждёнными.
# Контроль записи s32 для хранилища артефактов запуска GitHub недостижим: служебный токен ACTIONS_RUNTIME_TOKEN,
# которым действия записывают артефакты и кэш, выдаётся каждой задаче запуска и ключом permissions не
# ограничивается, а внутри задачи рабочий каталог доступен на запись каждому шагу. Вариант OUTSIDE_ALT считает
# s32 установленным вне описания (например, хранилищем с разграничением записи вне GitHub).
OUTSIDE = {"s11", "s12", "s14", "s24", "s51", "s52", "s53", "s54"}
UNREACHABLE = {"s32"}
OUTSIDE_ALT = OUTSIDE | UNREACHABLE
PIPELINE = set(scii.ALPHA) - OUTSIDE - UNREACHABLE
ADDABLE = ["s13", "s21", "s22", "s23", "s31", "s41", "s42", "s43"]


def weights(ctrl: dict) -> dict:
    """Коды весов рёбер профиля по строго засчитанному контролю (класс = 1 + 2 - C)."""
    cls = {"e12": 3 - ctrl["c12"], "e23": 3, "e34": 3 - ctrl["c34"], "e45": 3}
    return {e: scii.LADDER[c] for e, c in cls.items()}


def decisions(conf: set, w: dict) -> dict:
    return {"N": scii.decision(conf, w, THETA_STAND),
            "B": scii.decision(conf, w, THETA_STAND_BOX, box=True),
            "B_0.496": scii.decision(conf, w, THETA_STAND, box=True)}


def min_addition(ev: set, ctrl: dict, variant: str, outside: set = frozenset(OUTSIDE)) -> dict:
    """Наименьшие дополнения конвейера, после которых наилучший выпуск допускается. Добавляемые s23 и s31
    считаются блокирующими проверками перед каждой публикацией; отдельный элемент - проверка подписей
    исходного кода в задачах сборки (C12 = 1). Перебираются только изменения конвейера поставщика (ADDABLE)."""
    import itertools
    items = [x for x in ADDABLE if x not in ev] + (["src-verify"] if not ctrl["c12"] else [])
    theta, box = {"N": (THETA_STAND, False), "B": (THETA_STAND_BOX, True), "B_0.496": (THETA_STAND, True)}[variant]
    for size in range(len(items) + 1):
        sols = []
        for add in itertools.combinations(items, size):
            e2 = ev | set(add)
            c = dict(ctrl)
            if "s23" in add:
                c["c34"] = 2
            elif "s31" in add:
                c["c34"] = max(c["c34"], 1)
            if "src-verify" in add:
                c["c12"] = 1
            if scii.decision((e2 & PIPELINE) | set(outside), weights(c), theta, box=box) == "допуск":
                sols.append(sorted(add))
        if sols:
            return {"size": size, "types": min(len([x for x in s if x != "src-verify"]) for s in sols), "sets": sols}
    return {"size": None, "types": None, "sets": []}


def profile_numbers(res) -> dict:
    """Свидетельства, которые конвейер способен породить, метки стадий и оценка по описанию R̄ = R(A+).
    Основной вариант: s32 недостижимо; вариант alt: s32 входит в O."""
    all_ev = set(res.evidence)
    independent = {c for c, e in res.evidence.items() if not e["dependent"]}
    out = {}
    for tag, ev, ctrl in (("all", all_ev, res.controls["all"]), ("t7", independent, res.controls["independent"])):
        w = weights(ctrl)
        conf = (ev & PIPELINE) | OUTSIDE
        conf_alt = (ev & PIPELINE) | OUTSIDE_ALT
        lo, hi = scii.bounds_neigh(conf, w)
        blo, bhi = scii.bounds_box(conf, w)
        alo, ahi = scii.bounds_neigh(conf_alt, w)
        out[tag] = {
            "w": w,
            "controls": ctrl,
            "evidence": sorted(ev & PIPELINE),
            "labels": scii.labels(conf),
            "R_plus": round(scii.index(conf, w), 4),
            "R_plus_min": round(lo, 4), "R_plus_max": round(hi, 4),
            "R_plus_box": [round(blo, 4), round(bhi, 4)],
            "gate": scii.gate(conf),
            "decision_stand": scii.decision(conf, w, THETA_STAND),
            "decisions": decisions(conf, w),
            "R_plus_demo_w": round(scii.index(conf, scii.DEMO_W), 4),
            "min_add": {v: min_addition(ev & PIPELINE, ctrl, v) for v in ("N", "B", "B_0.496")},
            "alt": {"labels": scii.labels(conf_alt), "R_plus": round(scii.index(conf_alt, w), 4),
                    "R_plus_N": [round(alo, 4), round(ahi, 4)], "decisions": decisions(conf_alt, w),
                    "min_add": {v: min_addition(ev & PIPELINE, ctrl, v, OUTSIDE_ALT) for v in ("N", "B", "B_0.496")}},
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
