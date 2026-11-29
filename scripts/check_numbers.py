"""Сверка чисел статьи с результатами анализа.

Запуск: python3 scripts/check_numbers.py [путь к тексту статьи в Markdown]

Числа пересчитываются из results/*.json и validation/*.json. Если указан текст статьи,
каждое число ищется в нём в той записи, в какой оно приведено в статье.
"""
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from cigraph import scii  # noqa: E402

S = json.load(open(ROOT / "results/summary.json", encoding="utf-8"))
C = json.load(open(ROOT / "results/corpus.json", encoding="utf-8"))
V = {n: json.load(open(ROOT / f"validation/{n}.json", encoding="utf-8"))
     for n in ("scii-gate", "rbpo-pipeline", "rbpo-pipeline_generic")}
pub = [d for d in C if d.get("category") == "publish"]


def ru(x, nd):
    """Число в записи статьи: запятая и пробел между разрядами."""
    s = f"{x:,.{nd}f}".replace(",", " ").replace(".", ",")
    return s


def callee(j):
    return "/" in j.split(":", 1)[1]


def short(n):
    return n.split("/")[1]


qgc = next(d for d in pub if d["name"] == "mavlink/qgroundcontrol")
w_qgc = dict(qgc["profile"]["all"]["w"])
ev_qgc = set(qgc["profile"]["all"]["evidence"]) | {"s11", "s12", "s14", "s52", "s53", "s54"}
w_qgc31 = dict(w_qgc, e34=0.8)                     # с пропущенной сверкой s31: К34 = 1, класс 2
r31 = scii.index(ev_qgc | {"s31"}, w_qgc31)
hi31 = scii.bounds_neigh(ev_qgc | {"s31"}, w_qgc31)[1]
demo = [d["profile"]["all"]["R_plus_demo_w"] for d in pub]
cls = lambda v, e: v["edges"][e]["class"]           # noqa: E731
H = S["hygiene"]
HO = S["holdout"]
MR = S["manual_review"]
pct = 100 * H["tp_unpinned"] / H["tp_refs"]
other = sorted({x for t in S["min_admission_sets"] for x in t} - set(S["min_admission_core"]))
loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "cigraph").glob("*.py"))
loc_aux = sum(len(p.read_text(encoding="utf-8").splitlines())
              for p in list((ROOT / "tests").glob("*.py")) + list((ROOT / "scripts").glob("*")) if p.is_file())

checks = [
    # (что проверяется, вычисленное значение, ожидаемое значение, запись в тексте или None)
    ("проектов в корпусе", S["projects_total"], 37, "37 открытых проектов"),
    ("проанализировано", S["analyzed"], 36, "36 проектах"),
    ("исключён OpenPLC_v3", S["excluded"], ["thiagoralves/OpenPLC_v3"], "OpenPLC_v3"),
    ("группы", [S["groups"][g] for g in ("autopilot", "gcs", "rtos", "iot", "fab")] + [S["groups"]["auto"] + 1],
     [7, 3, 12, 8, 4, 3], "автомобильные и промышленные системы (3)"),
    ("файлов процессов", S["workflow_files"], 581, "581 файл"),
    ("задач", S["jobs"], 1202, "1202 задачи"),
    ("шагов", ru(S["steps"], 0), "10 576", "10 576 шагов"),
    ("время анализа, с", ru(S["seconds_total"], 1), "7,7", "7,7 с"),
    ("наибольшее время, с", ru(S["seconds_max"][0], 1), "2,0", "2,0 с"),
    ("медиана, с", ru(S["seconds_median"], 2), "0,06", "0,06 с"),
    ("снимок: самый ранний коммит", S["snapshot_dates"][0][:10], "2026-09-04", "04.09.2026"),
    ("снимок: самый поздний коммит", S["snapshot_dates"][1][:10], "2026-11-29", "29.11.2026"),
    ("публикуют / выгружают / проверяют", [S["categories"][k] for k in ("publish", "artifacts", "checks")],
     [20, 9, 7], "в 9 конвейер только выгружает"),
    ("выпускают собранное ПО", len(S["publish_binary"]), 17, "17 выпускают собранное ПО"),
    ("только исходный код", sorted(short(n) for n in S["publish_source_only"]),
     ["openthread", "openwrt", "zephyr"], "Zephyr, OpenThread и OpenWrt"),
    ("линия через вызываемые процессы", sum(any(callee(j) for j in d["lineage"]) for d in pub), 5, "в 5 из 20"),
    ("сборка в вызываемом процессе", sum(any(callee(j) for j in d["build_jobs"]) for d in pub), 4, "а в 4 из них"),
    ("нет свидетельств стадии сборки", len(S["build_stage_none"]), 19, "19 конвейеров не порождают ни одного"),
    ("s22 только у QGroundControl", S["evidence_counts"]["s22"]["projects"], ["mavlink/qgroundcontrol"], None),
    ("s23 нет ни в одном", S["evidence_counts"]["s23"]["produced"], 0, None),
    ("s42: порождают / зависимы", [S["evidence_counts"]["s42"]["produced"], S["evidence_counts"]["s42"]["dependent"]],
     [4, 3], "Подпись пакета порождают 4 конвейера, но в 3"),
    ("оба обязательных", S["mandatory_both"], ["mavlink/qgroundcontrol"], None),
    ("e12, e23, e34 критические", [S["edge_classes"][e] for e in ("e12", "e23", "e34")], [{"3": 20}] * 3, None),
    ("e45 сильная только у HAOS", S["edge_classes"]["e45"], {"3": 19, "2": 1}, None),
    ("R+ HAOS и независимый", S["R_plus"]["home-assistant/operating-system"], [0.2, 0.0], "$R^{+}=0{,}2$"),
    ("R+ = 0", sum(1 for v in S["R_plus"].values() if v[0] == 0), 18, "Для 18 конвейеров"),
    ("решения стенда", S["decisions_stand"], {"запрос свидетельств": 19, "отказ": 1}, "19 конвейеров получает запрос"),
    ("R+ QGroundControl", qgc["profile"]["all"]["R_plus"], 0.09, "$R^{+}=0{,}09$"),
    ("R+max QGroundControl", round(qgc["profile"]["all"]["R_plus_max"], 3), 0.192, "0,192"),
    ("QGroundControl с s31", round(r31, 3), 0.264, "0,264"),
    ("граница QGroundControl с s31", round(hi31, 3), 0.39, "0,39"),
    ("порог стенда", S["theta_stand"], 0.496, "0{,}496"),
    ("веса типового профиля", scii.DEMO_W, {"e12": .8, "e23": 1.0, "e34": .8, "e45": .8}, None),
    ("R+ с типовыми весами: от", round(min(demo), 3), 0.12, "от 0,12 до 0,274"),
    ("R+ с типовыми весами: до", round(max(demo), 3), 0.274, None),
    ("ссылки на действия", [H["tp_refs"], H["tp_unpinned"], ru(pct, 1)], [4120, 2982, "72,4"], "2982 (72,4 %)"),
    ("все ссылки закреплены", sorted(short(n) for n in S["projects_all_pinned"]), ["openthread", "zephyr"],
     "только Zephyr и OpenThread"),
    ("задачи линий с незакреплённым кодом", [H["lin_jobs_with_unpinned_code"], H["lin_scope_jobs"],
                                            H["lin_projects_unpinned_code"]], [55, 135, 16], "55 из 135 задач в 16 из 20"),
    ("загрузки без сверки", [H["lin_downloads"], H["lin_downloads_unverified"]], [6, 6], "все 6 загрузок"),
    ("контрольная выборка", [HO["projects_total"], HO["analyzed"], HO["categories"]["publish"]], [10, 9, 7],
     "из 10 проектов"),
    ("контрольная выборка: ссылки", HO["tp_unpinned"], [541, 550], "541 из 550"),
    ("контрольная выборка: решения", HO["decisions_stand"], {"запрос свидетельств": 7}, None),
    ("ручная проверка, корпус", [MR["corpus"][k] for k in ("detections", "fp", "misses")] + [ru(MR["corpus"]["precision"], 2)],
     [33, 2, 1, "0,94"], None),
    ("ручная проверка, выборка", [MR["holdout"][k] for k in ("detections", "fp", "misses")] + [ru(MR["holdout"]["precision"], 2)],
     [10, 2, 1, "0,80"], None),
    ("наименьший набор", [S["min_admission_size"], len(S["min_admission_sets"])], [7, 4], "содержит 7 типов"),
    ("ядро набора", S["min_admission_core"], ["s22", "s23", "s42", "s51"], "{s22, s23, s42, s51}"),
    ("добавки к ядру", other, ["s31", "s32", "s41", "s43"], "любые три из s31, s32, s41, s43"),
    ("набор при типовых весах", S["min_admission_size_demo_w"], 8, "содержит 8 типов"),
    ("стенд: классы и R+", [cls(V["scii-gate"], e) for e in ("e12", "e34", "e45")]
     + [round(V["scii-gate"]["profile"]["all"]["R_plus"], 3), round(V["scii-gate"]["profile"]["t7"]["R_plus"], 3)],
     [2, 3, 3, 0.03, 0.03], "0,030 и 0,030"),
    ("rbpo: общий каталог", sorted(V["rbpo-pipeline_generic"]["evidence"])
     + [round(V["rbpo-pipeline_generic"]["profile"]["all"]["R_plus"], 3), V["rbpo-pipeline_generic"]["profile"]["t7"]["R_plus"]],
     ["s13", "s22", "s32", "s41", "s43", 0.054, 0], "0,054 и 0"),
    ("rbpo: с расширением", [cls(V["rbpo-pipeline"], e) for e in ("e12", "e34", "e45")]
     + [V["rbpo-pipeline"]["profile"]["all"]["R_plus"], V["rbpo-pipeline"]["profile"]["t7"]["R_plus"]],
     [3, 1, 3, 0.288, 0.234], "0,288 и 0,234"),
    ("строк анализатора", round(loc, -2), 1200, "около 1200 строк"),
    ("строк тестов и сценариев", round(loc_aux, -2), 900, "ещё около 900"),
    ("типов свидетельств в каталоге", len(scii.ALPHA), 17, "17 типов"),
]

text = None
if len(sys.argv) > 1:
    text = pathlib.Path(sys.argv[1]).read_text(encoding="utf-8").replace(" ", " ")

bad = 0
for what, got, exp, quote in checks:
    ok = got == exp
    found = "" if text is None or quote is None else ("в тексте" if quote in text else "НЕТ В ТЕКСТЕ")
    if not ok or found == "НЕТ В ТЕКСТЕ":
        bad += 1
    print(f"{'ok ' if ok else 'ОШИБКА'} {what}: {got} {found}")
print(f"проверок: {len(checks)}, расхождений: {bad}")
sys.exit(1 if bad else 0)
