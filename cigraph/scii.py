"""Индекс обоснованности доверия и правило допуска по формулам (2.1)–(2.5) диссертации.

Профиль по умолчанию - демонстрационный (табл. 2.4): пять вершин цепочкой v1 -> v5,
17 типов свидетельств, обязательные s22 и s42. Веса рёбер передаются извне.
"""
from __future__ import annotations

ORDER = ["v1", "v2", "v3", "v4", "v5"]
ALPHA = {"s11": .4, "s12": .3, "s13": .2, "s14": .1,
         "s21": .3, "s22": .3, "s23": .3, "s24": .1,
         "s31": .5, "s32": .5,
         "s41": .3, "s42": .4, "s43": .3,
         "s51": .4, "s52": .3, "s53": .2, "s54": .1}
MANDATORY = {"s22", "s42"}
MANDATORY_V = {"v2", "v4"}
LADDER = [0.2, 0.5, 0.8, 1.0]            # коды классов от слабого к критическому
DEMO_W = {"e12": 0.8, "e23": 1.0, "e34": 0.8, "e45": 0.8}
EDGE_OF = {"v2": "e12", "v3": "e23", "v4": "e34", "v5": "e45"}


def vertex(s: str) -> str:
    return "v" + s[1]


def labels(confirmed: set, refuted: set = frozenset()) -> dict:
    lab = {}
    for v in ORDER:
        c = sum(a for s, a in ALPHA.items() if vertex(s) == v and s in confirmed)
        e = 0 if any(vertex(s) == v for s in refuted) else 1
        lab[v] = round(c, 12) * e
    return lab


def index(confirmed: set, w: dict, refuted: set = frozenset(), upto: str = "v5") -> float:
    """Рекурсия (2.2) по цепочке v1..v5; upto - вершина, оценка которой возвращается."""
    lab = labels(confirmed, refuted)
    r = lab["v1"]
    for v in ORDER[1:]:
        r = lab[v] * (1 - w[EDGE_OF[v]] * (1 - r))
        if v == upto:
            return r
    return r if upto == "v5" else lab["v1"]


def shift(code: float, step: int) -> float:
    i = LADDER.index(code) + step
    return LADDER[min(max(i, 0), len(LADDER) - 1)]


def bounds_box(confirmed: set, w: dict, refuted: set = frozenset(), upto: str = "v5") -> tuple:
    """Границы (2.4) на ящике B(w): крайние значения в угловых наборах (следствие свойства 2.3)."""
    lo = {e: shift(c, +1) for e, c in w.items()}
    hi = {e: shift(c, -1) for e, c in w.items()}
    return index(confirmed, lo, refuted, upto), index(confirmed, hi, refuted, upto)


def bounds_neigh(confirmed: set, w: dict, refuted: set = frozenset(), upto: str = "v5") -> tuple:
    """Границы (2.4) на окрестности N(w): сдвиг класса одного ребра на соседний."""
    vals = [index(confirmed, w, refuted, upto)]
    for e, c in w.items():
        for st in (-1, 1):
            if 0 <= LADDER.index(c) + st < len(LADDER):
                ww = dict(w)
                ww[e] = shift(c, st)
                vals.append(index(confirmed, ww, refuted, upto))
    return min(vals), max(vals)


def gate(confirmed: set, refuted: set = frozenset()):
    """Блокирующее условие (2.3): 0 - вето, None - запрос (⊥), 1 - выполнено."""
    if any(vertex(s) in MANDATORY_V for s in refuted):
        return 0
    if any(s not in confirmed and s not in refuted for s in MANDATORY):
        return None
    return 1


def decision(confirmed: set, w: dict, theta: float, refuted: set = frozenset(), box: bool = False) -> str:
    g = gate(confirmed, refuted)
    lo, hi = (bounds_box if box else bounds_neigh)(confirmed, w, refuted)
    binary = 1 if (g == 1 and not refuted) else 0
    if g is None:
        return "запрос свидетельств"
    if g == 0 or hi < theta:
        return "отказ"
    if binary == 1 and lo >= theta:
        return "допуск"
    return "ручное рассмотрение"
