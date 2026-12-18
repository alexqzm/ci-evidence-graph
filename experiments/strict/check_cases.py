"""Статический прогон строгого детектора по набору случаев experiments/strict/cases/.

Для каждого случая записывает в cases.tsv ответ детектора текущей версии (классы рёбер e34 и e12, для P9 ---
оценку по описанию, её границы и решение стенда) в столбец «ответ детектора 0.5.0» (пометка набора правил
R1--R16) и сверяет его с ожидаемым ответом версии 0.5.0 (он совпадает с записанным до эталонных запусков,
кроме A1a, A2, A3, A9; см. make_cases.py). Столбец ответов версии 0.4.5 не меняется.
Код возврата 1, если хотя бы один ответ не совпал с ожидаемым.

Запуск из корня репозитория: python experiments/strict/check_cases.py"""
from __future__ import annotations

import csv
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
from cigraph.cli import run_one  # noqa: E402

sys.path.insert(0, str(HERE))
from make_cases import CASES, expect_str  # noqa: E402


def answer(d: dict, exp: dict) -> dict:
    out = {"e34": d["edges"]["e34"]["class"]}
    if "e12" in exp:
        out["e12"] = d["edges"]["e12"]["class"]
    if "R_plus" in exp:
        p = d["profile"]["all"]
        out.update(R_plus=round(p["R_plus"], 2), bounds=[round(p["R_plus_min"], 2), round(p["R_plus_max"], 2)],
                   decision=p["decision_stand"])
    return out


def main() -> int:
    rows = list(csv.reader(open(HERE / "cases.tsv", encoding="utf-8"), delimiter="\t"))
    head, body = rows[0], rows[1:]
    col = head.index("ответ детектора 0.5.0")
    col45 = head.index("ответ детектора 0.4.5")
    changed = []
    by_id = {c["id"]: c for c in CASES}
    bad, cat = [], {}
    for r in body:
        c = by_id[r[0]]
        d = run_one(HERE / "cases" / c["id"], c["id"])
        if d["category"] != "publish":
            bad.append((c["id"], f"не распознан как публикующий конвейер ({d['category']})"))
        exp = c["expect_050"]
        got = answer(d, exp)
        r[col] = expect_str({**exp, **got})
        if r[col45] and r[col45] != r[col]:
            changed.append(f"{c['id']}: {r[col45]} -> {r[col]}")
        if got != {k: v for k, v in exp.items() if k in got}:
            bad.append((c["id"], f"ожидалось «{expect_str(exp)}», получено «{r[col]}»"))
        cat.setdefault(c["group"], [0, 0])
        cat[c["group"]][0] += 1
        cat[c["group"]][1] += got == {k: v for k, v in exp.items() if k in got}
    with open(HERE / "cases.tsv", "w", encoding="utf-8", newline="") as fh:
        csv.writer(fh, delimiter="\t", lineterminator="\n").writerows([head] + body)
    for g, (n, k) in cat.items():
        print(f"группа {g}: случаев {n}, ответ совпал с ожидаемым в {k}")
    print("ответ изменился по сравнению с 0.4.5: " + ("; ".join(changed) if changed else "нет"))
    for cid, msg in bad:
        print(f"РАСХОЖДЕНИЕ {cid}: {msg}")
    print("ответы детектора совпадают с ожидаемыми" if not bad else f"расхождений: {len(bad)}")
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
