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

import datetime as _dt  # noqa: E402
STARS = {l.split("\t")[0]: int(l.split("\t")[1]) for l in open(ROOT / "corpus/stars.tsv", encoding="utf-8")
         if l.strip() and not l.startswith("#")}
_corpus = [l.split("\t")[0] for l in open(ROOT / "corpus/projects.tsv", encoding="utf-8") if l.strip() and not l.startswith("#")]
_snap = [l.rstrip("\n").split("\t") for l in open(ROOT / "corpus/data/snapshot.tsv", encoding="utf-8") if l.strip()]
_age = max((_dt.datetime(2026, 11, 29, tzinfo=_dt.timezone.utc) - _dt.datetime.fromisoformat(r[3])).days
           for r in _snap if r[5] != "0")
_cs = sorted(STARS[n] for n in _corpus)

checks = [
    # (что проверяется, вычисленное значение, ожидаемое значение, запись в тексте или None)
    ("порог N", round(b1_n[0], 4), 0.4968, "0,4968"),
    ("θ стенда", THETA_STAND, 0.496, "0{,}496"),
    ("порог при U=B", round(b1_b[0], 3), THETA_STAND_BOX, "0,270"),
    ("проектов в корпусе", S["projects_total"], 37, "37 известных открытых проектов"),
    ("группы", [S["groups"][g] for g in ("autopilot", "gcs", "rtos", "iot", "fab")] + [S["groups"]["auto"] + 1],
     [7, 3, 12, 8, 4, 3], "автомобильные и промышленные системы (3)"),
    ("исключён OpenPLC_v3", S["excluded"], ["thiagoralves/OpenPLC_v3"], "архивный OpenPLC_v3"),
    ("звёзды корпуса", [_cs[0], ru(_cs[len(_cs) // 2] / 1000, 1), ru(_cs[-1] / 1000, 1)], [603, "5,8", "64,2"],
     "от 603 до 64,2 тыс. (медиана 5,8 тыс.)"),
    ("давность последнего коммита", _age, 85, "не старше 85 дней"),
    ("файлов процессов", S["workflow_files"], 581, "581 файл"),
    ("задач", S["jobs"], 1202, "1202 задачи"),
    ("шагов", S["steps"], 10576, "10 576 шагов"),
    ("время всего", ru(S["seconds_total"], 1), "8,3", "8,3 с"),
    ("время наибольшее", ru(S["seconds_max"][0], 1), "2,1", "2,1 с"),
    ("время медиана", ru(S["seconds_median"], 2), "0,06", "0,06 с"),
    ("публикующих", S["categories"]["publish"], 20, "Задачи публикации анализатор нашёл в 20 проектах"),
    ("публикующих с пропущенным", S["categories"]["publish"] + len(MR["corpus"]["channel_misses"]), 21, "публикующих конвейеров в корпусе 21"),
    ("mcuboot без обязательных", MR["corpus"]["channel_misses"][0][2], [], "конвейер mcuboot не порождает ни $s_{22}$, ни $s_{42}$"),
    ("аннотация: 21", S["categories"]["publish"] + len(MR["corpus"]["channel_misses"]), 21, "Из 21 публикующего конвейера"),
    ("типы выпуска", [len(sum(ch[t].values(), [])) for t in ("device", "host", "source")], [12, 5, 3], "12 конвейеров встроенного ПО"),
    ("официальные выпуски", [len(ch["device"]["official"]), len(ch["host"]["official"])], [10, 4], "в 10 проектах встроенного ПО и 4 для ПК"),
    ("только сборки разработки", ch["device"]["dev"] + ch["host"]["dev"], ["iNavFlight/inav", "ArduPilot/MissionPlanner"], "INAV (выпуски выгружаются вручную)"),
    ("вызываемые процессы в линии", len([d for d in pub if any(callee(j) for j in d["lineage"])]), 5, None),
    ("сборка в вызываемых", len([d for d in pub if any(callee(j) for j in d["build_jobs"])]), 4, None),
    ("публикаций Mission Planner", len(mp["target_jobs"]), 4, "одной публикацией из четырёх"),
    ("s22 только QGC", S["evidence_counts"]["s22"]["projects"], ["mavlink/qgroundcontrol"], "аттестацию происхождения порождает только QGroundControl"),
    ("s21, s23 ни один", [S["evidence_counts"][c]["produced"] for c in ("s21", "s23", "s24")], [0, 0, 0], "s21 и s23 --- ни один"),
    ("s42 порождают", S["evidence_counts"]["s42"]["produced"], 5, "Подпись пакета порождают 5 конвейеров"),
    ("s42 зависимо", S["evidence_counts"]["s42"]["dependent"], 4, "4 из них зависимо"),
    ("оба обязательных", S["mandatory_both"], ["mavlink/qgroundcontrol"], "Оба обязательных свидетельства порождает только QGroundControl"),
    ("официальное встроенное ПО: s22", S["mandatory_official"]["device"]["s22"], [], "$s_{22}$ не порождает ни один"),
    ("официальное встроенное ПО: s42", S["mandatory_official"]["device"]["s42"],
     ["home-assistant/operating-system", "meshtastic/firmware"], "(Home Assistant OS, Meshtastic)"),
    ("R̄ = 0 у всех", S["R_plus_positive"], [], "Оценка $\\bar R$ равна нулю у всех 20 конвейеров"),
    ("ℓ(v3) = 0 у всех", S["stage_nonzero"]["v3"], 0, "$\\ell(v_3)=0$"),
    ("метка сборки сверх s24 только QGC", [n for n, l in S["labels"].items() if l[1] > 0.1 + 1e-9], ["mavlink/qgroundcontrol"], None),
    ("ℓ(v2) = 0,1 у 19", sum(abs(l[1] - 0.1) < 1e-9 for l in S["labels"].values()), 19, "У 19 конвейеров нет и собственных свидетельств сборки"),
    ("метка пакета ненулевая", S["stage_nonzero"]["v4"], 12, "метка пакета ненулевая у 12 конвейеров"),
    ("классы рёбер", S["edge_classes"], {e: {"3": 20} for e in ("e12", "e23", "e34", "e45")}, "рёбра критические"),
    ("Δmin диапазон N", S["min_add_range"]["N"], [3, 7], "от 3 изменений у QGroundControl до 7"),
    ("Δmin всегда с s31", S["min_add_s31_always"], True, "всегда включает блокирующую сверку $s_{31}$"),
    ("Δmin диапазон N, аннотация", S["min_add_range"]["N"], [3, 7], "по политике стенда нужно от 3 до 7 изменений"),
    ("Δmin диапазон N, abstract", S["min_add_range"]["N"], [3, 7], "comprises 3 to 7 pipeline changes"),
    ("вариант s32 в O, abstract", S["alt"]["min_add_range"]["N"], [2, 6], "2 to 6 changes suffice"),
    ("Δmin QGC", S["min_add"]["mavlink/qgroundcontrol"]["N"], 3, None),
    ("QGC с s31, C34=0", [q["c34=0"]["R"]] + q["c34=0"]["N"], [0.2, 0.2, 0.36], "$\\bar R=0{,}2$ (границы 0,2--0,36)"),
    ("QGC с s31, C34=1", [q["c34=1"]["R"]] + q["c34=1"]["N"] + [q["c34=1"]["decisions"]["N"]],
     [0.36, 0.2, 0.6, "ручное рассмотрение"], "0,36 (границы 0,2--0,6)"),
    ("Δmin пустого N", [S["min_admission"]["N"]["size"], S["min_admission"]["N"]["types"]], [7, 7], "Конвейеру без свидетельств нужно 7 изменений"),
    ("ядро N", S["min_admission"]["N"]["sets"], [["s21", "s22", "s23", "s31", "s41", "s42", "s43"]], "7 изменений (s21, s22, s23, s31, s41, s42, s43)"),
    ("Δmin пустого B", S["min_admission"]["B"]["size"], 5, "5 при $U=B$, $\\mathrm{\\theta}=0{,}270$"),
    ("наборы B", S["min_admission"]["B"]["sets"], [["s22", "s23", "s31", "s41", "s42"], ["s22", "s23", "s31", "s42", "s43"]],
     "(s22, s23, s31, s42 и s41 или s43)"),
    ("Δmin пустого B 0,496", S["min_admission"]["B_0.496"]["size"], 7, "и при $U=B$, $\\mathrm{\\theta}=0{,}496$"),
    ("вариант s32 в O: R̄ > 0", len(S["alt"]["R_plus_positive"]), 12, "$\\bar R$ положительна у 12 конвейеров"),
    ("вариант: наибольшая R̄", [S["alt"]["R_plus_range"][1], S["alt"]["qgc"]["R"], S["alt"]["qgc"]["decisions"]["N"]], [0.2, 0.2, "отказ"],
     "не превышает 0,2 (QGroundControl, на окрестности --- отказ)"),
    ("вариант: дополнения", [S["alt"]["min_add_range"]["N"], S["alt"]["min_add_range"]["B"]], [[2, 6], [1, 4]],
     "2--6 изменений при $U=N$ и 1--4 при $U=B$"),
    ("вариант: наборы без s31", [len(S["alt"]["without_s31_N"]), len(S["alt"]["without_s31_B"])], [15, 20],
     "у 15 конвейеров при $U=N$ и у всех при $U=B$"),
    ("наилучший конвейер", [S["best_possible"]["R"]] + S["best_possible"]["bounds_N"], [0.75, 0.6, 0.9], "0,75 (границы 0,6--0,9)"),
    ("решения QGC", [S["decisions"]["N"].get("отказ"), S["decisions"]["B"].get("ручное рассмотрение")], [1, 1],
     "QGroundControl на окрестности получает отказ, на ящике --- ручное рассмотрение"),
    ("типовые веса", [min(demo), max(demo)], [0.2, 0.36], "оценки 0,2--0,36"),
    ("ссылки корпуса", [H["tp_refs"], H["tp_unpinned"], ru(100 * H["tp_unpinned"] / H["tp_refs"], 1)], [4120, 2982, "72,4"], "2982 из 4120 ссылок корпуса (72,4 %)"),
    ("не платформы", H["tp_unpinned_nonplatform"], 639, "лишь 639 ссылок на действия не платформы"),
    ("линии: задачи", [H["lin_jobs_with_unpinned_code"], H["lin_scope_jobs"], H["lin_projects_unpinned_code"]], [54, 126, 16], "54 из 126 задач в 16 из 20"),
    ("загрузки", [H["lin_downloads"], H["lin_downloads_unverified"]], [6, 6], "все 6 загрузок"),
    ("К1 ссылки", S["holdout"]["tp_unpinned"], [541, 550], None),
    ("К2 ссылки", S["holdout2"]["tp_unpinned"], [567, 686], None),
    ("выборки: оба обязательных", S["holdout"]["mandatory_both"] + S["holdout2"]["mandatory_both"], [], None),
    ("К1 и К2 размер", [S["holdout"]["projects_total"], S["holdout2"]["projects_total"]], [10, 19], "К1 из 10 проектов"),
    ("К1 и К2 исключено", [len(S["holdout"]["excluded"]), len(S["holdout2"]["excluded"])], [1, 1], "В каждой один проект"),
    ("точность корпус", [MR["corpus"]["tp"], MR["corpus"]["detections"], ru(MR["corpus"]["precision"], 2)] + [ru(x, 2) for x in MR["corpus"]["ci95"]],
     [24, 26, "0,92", "0,76", "0,98"], "0,92 на корпусе (24 из 26, 95%-й интервал Уилсона 0,76--0,98)"),
    ("точность К1", [MR["holdout"]["tp"], MR["holdout"]["detections"], ru(MR["holdout"]["precision"], 2)], [7, 9, "0,78"], "на К1 --- 0,78 (7 из 9)"),
    ("точность К2", [MR["holdout2"]["tp"], MR["holdout2"]["detections"]] + MR["holdout2"]["ci95"], [4, 4, 0.51, 1.0],
     "1,0 на независимой К2 (4 из 4, интервал 0,51--1,0)"),
    ("аннотация: К2", [MR["holdout2"]["tp"], MR["holdout2"]["detections"]], [4, 4], "4 из 4 на независимой контрольной выборке"),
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
    ("каналы по выборкам", [[v["recognized"], v["recognized"] + v["missed"]] for v in S["channel_recall"].values()],
     [[20, 21], [7, 7], [8, 12]], "20 из 21 в корпусе, 7 из 7 в К1 и 8 из 12 в К2"),
    ("Scorecard", [sc["available"]] + sc["dates"], [14, "2026-10-19", "2026-11-29"], "получены для 14 из 20"),
    ("Scorecard: версии", sc["versions"], ["v5.5.0", "v5.6.0", "v5.7.0"], "версий 5.5.0--5.7.0"),
    ("Signed-Releases совпало", len(sc["signed_vs_s42_s22"]["both"]) + sc["signed_vs_s42_s22"]["neither"], 10, "для 10 проектов"),
    ("Signed-Releases только Scorecard", sc["signed_vs_s42_s22"]["scorecard_only"], ["PX4/PX4-Autopilot"], "PX4 Scorecard засчитал"),
    ("Signed-Releases только наши", sc["signed_vs_s42_s22"]["ours_only"],
     ["ArduPilot/MissionPlanner", "esphome/esphome", "mavlink/qgroundcontrol"], "Mission Planner (подпись пакетов Android)"),
    ("SAST совпало", len(sc["sast_vs_s13"]["both"]) + sc["sast_vs_s13"]["neither"], 12, "для 12 проектов"),
    ("SAST расхождения", [sc["sast_vs_s13"]["scorecard_only"], sc["sast_vs_s13"]["ours_only"]],
     [["PX4/PX4-Autopilot"], ["LinuxCNC/linuxcnc"]], "не засчитал cppcheck LinuxCNC"),
    ("Scorecard OpenThread и QGC", [sc["overall"]["openthread/openthread"], sc["overall"]["mavlink/qgroundcontrol"]], [9.6, 5.8], None),
    ("zizmor: кэш", S["zizmor_cache_extra_dependent"], {"mavlink/qgroundcontrol": ["s22", "s42"]}, "$s_{22}$ и $s_{42}$ QGroundControl зависимы"),
    ("zizmor: независимо оба", S["mandatory_both_t7_zizmor"], [], None),
    ("пути отравления кэша", H["projects_cache_poison"], 0, "таких путей в корпусе нет"),
    ("строк анализатора", round(loc, -2), 1400, "около 1400 строк"),
    ("стенд: свидетельства", V["scii-gate"]["evidence"], ["s22", "s24", "s43"], "s22 и s24, найдены"),
    ("стенд: метки", [V["scii-gate"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [0.8, 0.4, 0, 0.3, 1.0], None),
    ("rbpo общий: метки", [V["rbpo-pipeline_generic"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [1.0, 0.4, 0, 0.6, 1.0], None),
    ("rbpo расширение: метки", [V["rbpo-pipeline"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [1.0, 0.7, 0.5, 0.6, 1.0], None),
    ("rbpo R̄", [V["rbpo-pipeline"]["R_all"], V["rbpo-pipeline"]["R_t7"], V["rbpo-pipeline_generic"]["R_all"]], [0.21, 0.12, 0.0], "0,21 и 0,12"),
    ("rbpo зависимое s22", V["rbpo-pipeline"]["dependent"], ["s22"], "s13, s22\\* и s41"),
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
