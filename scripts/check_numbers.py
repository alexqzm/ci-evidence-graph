"""Сверка чисел статьи с результатами анализа.

Запуск: python3 scripts/check_numbers.py [путь к тексту статьи в Markdown]

Числа пересчитываются из results/*.json, validation/*.json и review/manual_review.json. Если указан текст
статьи, каждое число ищется в нём в той записи, в какой оно приведено в статье.
"""
import json
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from cigraph import scii  # noqa: E402
from cigraph.cli import THETA_STAND, THETA_STAND_BOX  # noqa: E402

S = json.load(open(ROOT / "results/summary.json", encoding="utf-8"))
C = json.load(open(ROOT / "results/corpus.json", encoding="utf-8"))
pub = [d for d in C if d.get("category") == "publish"]
MR = S["manual_review"]
H = S["hygiene"]
V = S["validation"]


def ru(x, nd):
    """Число в записи статьи: запятая и пробел между разрядами."""
    return f"{x:,.{nd}f}".replace(",", " ").replace(".", ",")


def callee(j):
    return "/" in j.split(":", 1)[1]


# порог стенда: эталонная запись B1 (нет s11, s12, s54), демонстрационные веса
b1 = set(scii.ALPHA) - {"s11", "s12", "s54"}
b1_n = scii.bounds_neigh(b1, scii.DEMO_W)
b1_b = scii.bounds_box(b1, scii.DEMO_W)
loc = sum(len(p.read_text(encoding="utf-8").splitlines()) for p in (ROOT / "cigraph").glob("*.py"))
tests = sum(len(re.findall(r"^def test_|^    \(", p.read_text(encoding="utf-8"), flags=re.M))
            for p in (ROOT / "tests").glob("test_*.py"))
lab = lambda n: S["labels"][n]                                     # noqa: E731
q = S["qgc_with_script"]
mp = next(d for d in pub if d["name"] == "ArduPilot/MissionPlanner")
sc = S["scorecard"]
demo = list(S["R_plus_demo_w"].values())
ch = S["channels"]

checks = [
    # (что проверяется, вычисленное значение, ожидаемое значение, запись в тексте или None)
    ("порог N", round(b1_n[0], 4), 0.4968, "0,4968"),
    ("θ стенда", THETA_STAND, 0.496, "0{,}496"),
    ("порог при U=B", round(b1_b[0], 3), THETA_STAND_BOX, "0,270"),
    ("проектов в корпусе", S["projects_total"], 37, "37 широко используемых"),
    ("группы", [S["groups"][g] for g in ("autopilot", "gcs", "rtos", "iot", "fab")] + [S["groups"]["auto"] + 1],
     [7, 3, 12, 8, 4, 3], "автомобильные и промышленные системы (3)"),
    ("исключён OpenPLC_v3", S["excluded"], ["thiagoralves/OpenPLC_v3"], "OpenPLC_v3"),
    ("файлов процессов", S["workflow_files"], 581, "581 файл"),
    ("задач", S["jobs"], 1202, "1202 задачи"),
    ("шагов", S["steps"], 10576, "10 576 шагов"),
    ("время всего", ru(S["seconds_total"], 1), "8,0", "8,0 с"),
    ("время наибольшее", ru(S["seconds_max"][0], 1), "2,2", "2,2 с"),
    ("время медиана", ru(S["seconds_median"], 2), "0,07", "0,07 с"),
    ("публикующих", S["categories"]["publish"], 20, "Задачи публикации есть в 20 проектах"),
    ("типы выпуска", [len(sum(ch[t].values(), [])) for t in ("device", "host", "source")], [12, 5, 3], "12 конвейеров встроенного ПО"),
    ("официальные выпуски", [len(ch["device"]["official"]), len(ch["host"]["official"])], [10, 4], "в 10 проектах встроенного ПО и 4 для ПК"),
    ("только сборки разработки", ch["device"]["dev"] + ch["host"]["dev"], ["iNavFlight/inav", "ArduPilot/MissionPlanner"], "INAV (выпуски выгружаются вручную)"),
    ("вызываемые процессы в линии", len([d for d in pub if any(callee(j) for j in d["lineage"])]), 5, "в 5 из 20 публикующих"),
    ("сборка в вызываемых", len([d for d in pub if any(callee(j) for j in d["build_jobs"])]), 4, "в 4 из них так вызывается сама сборка"),
    ("публикаций Mission Planner", len(mp["target_jobs"]), 4, "одной публикацией из четырёх"),
    ("s22 только QGC", S["evidence_counts"]["s22"]["projects"], ["mavlink/qgroundcontrol"], "аттестацию происхождения порождает только QGroundControl"),
    ("s21, s23, s24 ни один", [S["evidence_counts"][c]["produced"] for c in ("s21", "s23", "s24")], [0, 0, 0], "s21, s23 и s24 --- ни один"),
    ("s42 порождают", S["evidence_counts"]["s42"]["produced"], 5, "Подпись пакета порождают 5 конвейеров"),
    ("s42 зависимо", S["evidence_counts"]["s42"]["dependent"], 4, "4 из них зависимо"),
    ("оба обязательных", S["mandatory_both"], ["mavlink/qgroundcontrol"], "Оба обязательных свидетельства порождает только QGroundControl"),
    ("официальное встроенное ПО: s22", S["mandatory_official"]["device"]["s22"], [], "$s_{22}$ не порождает ни один"),
    ("официальное встроенное ПО: s42", S["mandatory_official"]["device"]["s42"],
     ["home-assistant/operating-system", "meshtastic/firmware"], "(Home Assistant OS, Meshtastic)"),
    ("R̄ = 0 у всех", S["R_plus_positive"], [], "Оценка $\\bar R$ равна нулю у всех 20 конвейеров"),
    ("ℓ(v3) = 0 у всех", S["stage_nonzero"]["v3"], 0, "$\\ell(v_3)=0$"),
    ("метка сборки только QGC", S["stage_nonzero"]["v2"], 1, "метка сборки ненулевая только у QGroundControl"),
    ("метка пакета ненулевая", S["stage_nonzero"]["v4"], 12, "метка пакета --- у 12 конвейеров"),
    ("классы рёбер", S["edge_classes"], {e: {"3": 20} for e in ("e12", "e23", "e34", "e45")}, "рёбра критические"),
    ("Δmin диапазон N", S["min_add_range"]["N"], [3, 8], "от 3 изменений у QGroundControl до 8"),
    ("Δmin QGC", S["min_add"]["mavlink/qgroundcontrol"]["N"], 3, None),
    ("QGC с s31, C34=0", [q["c34=0"]["R"]] + q["c34=0"]["N"], [0.15, 0.15, 0.32], "$\\bar R=0{,}15$ (границы 0,15--0,32)"),
    ("QGC с s31, C34=1", [q["c34=1"]["R"]] + q["c34=1"]["N"] + [q["c34=1"]["decisions"]["N"]],
     [0.32, 0.15, 0.575, "ручное рассмотрение"], "0,32 (границы 0,15--0,575)"),
    ("Δmin пустого N", [S["min_admission"]["N"]["size"], S["min_admission"]["N"]["types"]], [8, 7], "нужно 8 изменений при $U=N$"),
    ("ядро N", S["min_admission_core"]["N"], ["s21", "s22", "s23", "s31", "s41", "s42", "s43"], "ядро s21, s22, s23, s31, s41, s42, s43"),
    ("Δmin пустого B", S["min_admission"]["B"]["size"], 5, "5 типов при $U=B$"),
    ("наборы B", S["min_admission"]["B"]["sets"], [["s22", "s23", "s31", "s41", "s42"], ["s22", "s23", "s31", "s42", "s43"]],
     "(s22, s23, s31, s42 и s41 или s43)"),
    ("Δmin пустого B 0,496", S["min_admission"]["B_0.496"]["size"], 8, "и 8 при $U=B$, $\\mathrm{\\theta}=0{,}496$"),
    ("наилучший конвейер", [S["best_possible"]["R"]] + S["best_possible"]["bounds_N"], [0.75, 0.6, 0.9], "0,75 (границы 0,6--0,9)"),
    ("решения QGC", [S["decisions"]["N"].get("отказ"), S["decisions"]["B"].get("ручное рассмотрение")], [1, 1],
     "QGroundControl на окрестности получает отказ, на ящике --- ручное рассмотрение"),
    ("типовые веса", [min(demo), max(demo)], [0.2, 0.36], "оценки 0,2--0,36"),
    ("ссылки корпуса", [H["tp_refs"], H["tp_unpinned"], ru(100 * H["tp_unpinned"] / H["tp_refs"], 1)], [4120, 2982, "72,4"], "2982 (72,4 %)"),
    ("не платформы", H["tp_unpinned_nonplatform"], 639, "639 из них"),
    ("линии: задачи", [H["lin_jobs_with_unpinned_code"], H["lin_scope_jobs"], H["lin_projects_unpinned_code"]], [54, 126, 16], "54 из 126 задач в 16 из 20"),
    ("загрузки", [H["lin_downloads"], H["lin_downloads_unverified"]], [6, 6], "все 6 загрузок"),
    ("К1 ссылки", S["holdout"]["tp_unpinned"], [541, 550], "541 из 550"),
    ("К2 ссылки", S["holdout2"]["tp_unpinned"], [567, 686], "567 из 686"),
    ("выборки: оба обязательных", S["holdout"]["mandatory_both"] + S["holdout2"]["mandatory_both"], [], None),
    ("К1 и К2 размер", [S["holdout"]["projects_total"], S["holdout2"]["projects_total"]], [10, 19], "К1 из 10 проектов"),
    ("К1 и К2 исключено", [len(S["holdout"]["excluded"]), len(S["holdout2"]["excluded"])], [1, 1], "В каждой один проект"),
    ("точность корпус", [MR["corpus"]["tp"], MR["corpus"]["detections"], ru(MR["corpus"]["precision"], 2)] + [ru(x, 2) for x in MR["corpus"]["ci95"]],
     [24, 26, "0,92", "0,76", "0,98"], "0,92 на корпусе (24 из 26, 95%-й интервал Уилсона 0,76--0,98)"),
    ("точность К1", [MR["holdout"]["tp"], MR["holdout"]["detections"], ru(MR["holdout"]["precision"], 2)], [7, 9, "0,78"], "0,78 на К1 (7 из 9)"),
    ("точность К2", [MR["holdout2"]["tp"], MR["holdout2"]["detections"]], [4, 4], "1,0 на К2 (4 из 4)"),
    ("точность К1+К2", [MR["holdout_all"]["tp"], MR["holdout_all"]["detections"], ru(MR["holdout_all"]["precision"], 2)] + [ru(x, 2) for x in MR["holdout_all"]["ci95"]],
     [11, 13, "0,85", "0,58", "0,96"], "0,85 (11 из 13, интервал 0,58--0,96)"),
    ("ложные", sorted(MR["corpus"]["fp_list"] + MR["holdout"]["fp_list"]),
     sorted([["s43", "PX4/PX4-Autopilot"], ["s43", "esphome/esphome"], ["s31", "OpenHD/OpenHD"], ["s43", "wled/WLED"]]), "(PX4, ESPHome, WLED)"),
    ("пометки зависимости", sum(MR[k]["dependency_marks"] for k in ("corpus", "holdout", "holdout2")), 5, "Все 5 пометок зависимости верны"),
    ("засчитанный контроль", S["controls"]["c12"] + S["controls"]["c34"], 0, "не засчитал контроля ни в одном"),
    ("сценарии", [S["scripts"][k]["files"] for k in ("corpus", "holdout", "holdout2")], [122, 29, 11], "122 сценария в корпусе, 29 и 11"),
    ("новые срабатывания в сценариях", [S["scripts"]["corpus"]["hits_new"], len(S["scripts"]["corpus"]["confirmed"])], [3, 1], "дала 3 новых срабатывания"),
    ("распознано каналов", [sum(v["recognized"] for v in S["channel_recall"].values()),
                            sum(v["recognized"] + v["missed"] for v in S["channel_recall"].values())], [35, 40], "Распознано 35 из 40"),
    ("Scorecard", [sc["available"]] + sc["dates"], [15, "2026-04-27", "2026-11-29"], "есть для 15 из 20"),
    ("Signed-Releases совпало", len(sc["signed_vs_s42_s22"]["both"]) + sc["signed_vs_s42_s22"]["neither"], 11, "для 11 проектов"),
    ("Signed-Releases только Scorecard", sc["signed_vs_s42_s22"]["scorecard_only"], ["PX4/PX4-Autopilot"], "Scorecard засчитал PX4"),
    ("Signed-Releases только наши", sc["signed_vs_s42_s22"]["ours_only"],
     ["ArduPilot/MissionPlanner", "esphome/esphome", "mavlink/qgroundcontrol"], "QGroundControl, Mission Planner и ESPHome"),
    ("SAST совпало", len(sc["sast_vs_s13"]["both"]) + sc["sast_vs_s13"]["neither"], 12, "для 12 проектов"),
    ("Scorecard OpenThread и QGC", [sc["overall"]["openthread/openthread"], sc["overall"]["mavlink/qgroundcontrol"]], [9.6, 5.6], "9,6"),
    ("zizmor: кэш", S["zizmor_cache_extra_dependent"], {"mavlink/qgroundcontrol": ["s22", "s42"]}, "$s_{22}$ и $s_{42}$ QGroundControl зависимы"),
    ("zizmor: независимо оба", S["mandatory_both_t7_zizmor"], [], None),
    ("пути отравления кэша", H["projects_cache_poison"], 0, "таких путей в корпусе нет"),
    ("строк анализатора", round(loc, -2), 1400, "около 1400 строк"),
    ("стенд: свидетельства", V["scii-gate"]["evidence"], ["s22", "s24", "s43"], "s22, s24; s43° ложное"),
    ("стенд: метки", [V["scii-gate"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [0.8, 0.4, 0, 0.3, 1.0], "0,8; 0,4; 0; 0,3; 1"),
    ("rbpo общий: метки", [V["rbpo-pipeline_generic"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [1.0, 0.3, 0, 0.6, 1.0], "1; 0,3; 0; 0,6; 1"),
    ("rbpo расширение: метки", [V["rbpo-pipeline"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [1.0, 0.6, 0.5, 0.6, 1.0], "1; 0,6; 0,5; 0,6; 1"),
    ("rbpo R̄", [V["rbpo-pipeline"]["R_all"], V["rbpo-pipeline"]["R_t7"], V["rbpo-pipeline_generic"]["R_all"]], [0.18, 0.09, 0.0], "0,18 и 0,09"),
    ("rbpo зависимое s22", V["rbpo-pipeline"]["dependent"], ["s22"], "s13, s22\\*, s41"),
]

text = open(sys.argv[1], encoding="utf-8").read() if len(sys.argv) > 1 else None
bad = 0
for name, got, exp, needle in checks:
    ok = got == exp
    found = None if text is None or needle is None else (needle in text)
    if not ok or found is False:
        bad += 1
    print(f"{'OK ' if ok else 'ОШИБКА'} {'' if found is None else ('в тексте' if found else 'НЕТ В ТЕКСТЕ'):12s} {name}: {got}")
# таблица 3 статьи совпадает со сгенерированной
if text is not None:
    t4 = (ROOT / "results/table3.md").read_text(encoding="utf-8").strip()
    ok = t4 in text
    bad += not ok
    print(f"{'OK ' if ok else 'ОШИБКА'} таблица 3 совпадает с results/table3.md")
print("расхождений:", bad)
sys.exit(1 if bad else 0)
