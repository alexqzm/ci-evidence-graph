"""Чувствительность наименьших дополнений к порогу и весам свидетельств (замечание 3 рецензии статьи
в журнале «Информатика и автоматизация»).

Порог: θ от 0,30 до 0,60 при U = N и при U = B. Веса свидетельств: 35 переносов 0,1 между типами одной вершины
(донор сохраняет положительный вес) и равные веса внутри вершины; для каждого варианта наименьшие дополнения
считаются при прежнем пороге и при пороге, заново назначенном процедурой модели (наименьший индекс эталонной
записи стенда на U(w), округлённый вниз до 0,001). Эталонная запись стенда подтверждает все типы, кроме s11, s12,
s54; веса рёбер стенда w12 = w34 = w45 = 0,8, w23 = 1,0.

Запуск из корня репозитория: python experiments/sensitivity/sensitivity.py"""
from __future__ import annotations

import json
import math
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from cigraph import cli, scii  # noqa: E402

HERE = Path(__file__).resolve().parent
R = [d for d in json.load(open(ROOT / "results/corpus.json", encoding="utf-8")) if d.get("category") == "publish"]
REFERENCE = set(scii.ALPHA) - {"s11", "s12", "s54"}
BASE_ALPHA = dict(scii.ALPHA)


def theta_by_procedure(box: bool) -> float:
    lo, _ = (scii.bounds_box if box else scii.bounds_neigh)(REFERENCE, scii.DEMO_W)
    return math.floor(lo * 1000 + 1e-9) / 1000


def min_add(d: dict, theta: float, box: bool) -> dict:
    """Наименьшие дополнения конвейера d при заданном пороге и U (как cli.min_addition)."""
    p = d["profile"]["all"]
    ev, ctrl = set(p["evidence"]) & cli.PIPELINE, p["controls"]
    old = (cli.THETA_STAND, cli.THETA_STAND_BOX)
    try:
        cli.THETA_STAND, cli.THETA_STAND_BOX = theta, theta
        return cli.min_addition(ev, ctrl, "B" if box else "N")
    finally:
        cli.THETA_STAND, cli.THETA_STAND_BOX = old


def variants() -> list:
    out = []
    by_v = {}
    for s, a in BASE_ALPHA.items():
        by_v.setdefault(scii.vertex(s), []).append(s)
    for v, ss in sorted(by_v.items()):
        for a in ss:
            for b in ss:
                if a != b and BASE_ALPHA[a] >= 0.2 - 1e-9:
                    al = dict(BASE_ALPHA)
                    al[a] = round(al[a] - 0.1, 10)
                    al[b] = round(al[b] + 0.1, 10)
                    out.append((f"{a}->{b}", al))
    al = dict(BASE_ALPHA)
    for v, ss in by_v.items():
        for s in ss:
            al[s] = 1 / len(ss)
    out.append(("равные", al))
    return out


def stable_interval(theta: float, box: bool) -> list:
    """Промежуток (a, b] порогов, в котором наименьшие дополнения всех конвейеров те же, что при theta: множество
    допускаемых вариантов меняется только при переходе порога через нижнюю границу индекса одного из вариантов."""
    import itertools
    lows = set()
    for d in R:
        p = d["profile"]["all"]
        ev, ctrl = set(p["evidence"]) & cli.PIPELINE, p["controls"]
        items = [x for x in cli.ADDABLE if x not in ev] + (["src-verify"] if not ctrl["c12"] else [])
        for k in range(len(items) + 1):
            for add in itertools.combinations(items, k):
                c = dict(ctrl)
                if "s23" in add:
                    c["c34"] = 2
                elif "s31" in add:
                    c["c34"] = max(c["c34"], 1)
                if "src-verify" in add:
                    c["c12"] = 1
                conf = ((ev | set(add)) & cli.PIPELINE) | cli.OUTSIDE
                if scii.gate(conf) != 1:
                    continue
                lo, _ = (scii.bounds_box if box else scii.bounds_neigh)(conf, cli.weights(c))
                lows.add(round(lo, 10))
    return [max(x for x in lows if x < theta), min(x for x in lows if x >= theta)]


def run():
    names = [d["name"] for d in R]
    base = {}
    for box, th in ((False, cli.THETA_STAND), (True, cli.THETA_STAND_BOX)):
        base[box] = {d["name"]: min_add(d, th, box) for d in R}
    rep = {"base_theta": {"N": theta_by_procedure(False), "B": theta_by_procedure(True)}}
    # 1. порог
    rows = []
    for box in (False, True):
        for th in [x / 100 for x in range(30, 61, 5)] + ([0.496] if not box else [0.27]):
            m = {d["name"]: min_add(d, th, box) for d in R}
            sizes = [m[n]["size"] for n in names if m[n]["size"] is not None]
            none = sum(m[n]["size"] is None for n in names)
            s31_all = all(all("s31" in s for s in m[n]["sets"]) for n in names if m[n]["sets"])
            rows.append({"U": "B" if box else "N", "theta": th, "min": min(sizes) if sizes else None,
                         "max": max(sizes) if sizes else None, "unreachable": none, "s31_in_all": s31_all,
                         "per": {n: m[n]["size"] for n in names}})
    rep["threshold"] = rows
    rep["stable"] = {"N": stable_interval(cli.THETA_STAND, False), "B": stable_interval(cli.THETA_STAND_BOX, True)}
    # 2. веса свидетельств
    vrows = []
    for tag, al in variants():
        scii.ALPHA.clear()
        scii.ALPHA.update(al)
        try:
            th_n, th_b = theta_by_procedure(False), theta_by_procedure(True)
            res = {}
            for label, box, th in (("N, прежний", False, cli.THETA_STAND), ("B, прежний", True, cli.THETA_STAND_BOX),
                                   ("N, по процедуре", False, th_n), ("B, по процедуре", True, th_b)):
                m = {d["name"]: min_add(d, th, box) for d in R}
                b = base[box]
                diffs = [abs((m[n]["size"] or 99) - (b[n]["size"] or 99)) for n in names]
                sizes = [m[n]["size"] for n in names if m[n]["size"] is not None]
                res[label] = {"theta": th, "max_change": max(diffs), "changed": sum(x > 0 for x in diffs),
                              "range": [min(sizes), max(sizes)] if sizes else None,
                              "unreachable": sum(m[n]["size"] is None for n in names),
                              "s31_in_all": all(all("s31" in s for s in m[n]["sets"]) for n in names if m[n]["sets"])}
            vrows.append({"variant": tag, **res})
        finally:
            scii.ALPHA.clear()
            scii.ALPHA.update(BASE_ALPHA)
    rep["weights"] = vrows
    (HERE / "sensitivity.json").write_text(json.dumps(rep, ensure_ascii=False, indent=1), encoding="utf-8")
    return rep


if __name__ == "__main__":
    rep = run()
    print("порог по процедуре (база):", rep["base_theta"])
    print("дополнения те же при пороге в (a, b]:", rep["stable"])
    for r in rep["threshold"]:
        print(f"U={r['U']} θ={r['theta']:.3f}: Δmin {r['min']}–{r['max']}, недостижимо {r['unreachable']}, s31 во всех {r['s31_in_all']}")
    for label in ("N, прежний", "B, прежний", "N, по процедуре", "B, по процедуре"):
        mc = Counter(v[label]["max_change"] for v in rep["weights"])
        rng = (min(v[label]["range"][0] for v in rep["weights"]), max(v[label]["range"][1] for v in rep["weights"]))
        ths = sorted({v[label]["theta"] for v in rep["weights"]})
        print(f"{label}: вариантов {len(rep['weights'])}, наибольшее изменение {dict(mc)}, диапазон {rng}, "
              f"недостижимо {max(v[label]['unreachable'] for v in rep['weights'])}, s31 всегда {all(v[label]['s31_in_all'] for v in rep['weights'])}, θ {ths[0]}–{ths[-1]}")
