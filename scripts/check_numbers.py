"""Сверка чисел статьи с результатами анализа.

Запуск: python3 scripts/check_numbers.py [путь к тексту статьи в Markdown]

Числа пересчитываются из results/*.json, validation/*.json и review/manual_review.json. Если указан текст
статьи, каждое число ищется в нём в той записи, в какой оно приведено в статье.
"""
import json
import subprocess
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
_collect = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", str(ROOT / "tests")], cwd=ROOT,
                          capture_output=True, text=True).stdout
n_tests = int(re.search(r"(\d+) tests? collected", _collect).group(1))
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
    ("шагов", S["steps"], 10770, "10 770 шагов"),
    ("время всего", ru(S["seconds_total"], 1), "5,4", "анализ занял 5,4 с"),
    ("время наибольшее", ru(S["seconds_max"][0], 1), "1,4", "наибольшее время --- 1,4 с"),
    ("время медиана", ru(S["seconds_median"], 2), "0,04", "медиана --- 0,04 с"),
    ("публикующих", S["categories"]["publish"], 20, "Задачи публикации анализатор нашёл в 20 проектах"),
    ("публикующих с пропущенным", S["categories"]["publish"] + len(MR["corpus"]["channel_misses"]), 21, "публикующих конвейеров в корпусе 21"),
    ("mcuboot без обязательных", MR["corpus"]["channel_misses"][0][2], [], "конвейер mcuboot не порождает ни s22, ни s42"),
    ("аннотация: 21", S["categories"]["publish"] + len(MR["corpus"]["channel_misses"]), 21, "аттестацию происхождения порождает один конвейер из 21"),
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
    ("официальное встроенное ПО: s22", S["mandatory_official"]["device"]["s22"], [], "s22 не порождает ни один"),
    ("официальное встроенное ПО: s42", S["mandatory_official"]["device"]["s42"],
     ["home-assistant/operating-system", "meshtastic/firmware"], "(Home Assistant OS, Meshtastic;"),
    ("R̄ = 0 у всех", S["R_plus_positive"], [], "Оценка $\\bar R$ равна нулю у всех 20 конвейеров"),
    ("ℓ(v3) = 0 у всех", S["stage_nonzero"]["v3"], 0, "$\\ell(v_3)=0$"),
    ("метка сборки сверх s24 только QGC", [n for n, l in S["labels"].items() if l[1] > 0.1 + 1e-9], ["mavlink/qgroundcontrol"], None),
    ("ℓ(v2) = 0,1 у 19", sum(abs(l[1] - 0.1) < 1e-9 for l in S["labels"].values()), 19, "У 19 конвейеров нет и собственных свидетельств сборки"),
    ("метка пакета ненулевая", S["stage_nonzero"]["v4"], 12, "метка пакета ненулевая у 12 конвейеров"),
    ("классы рёбер", S["edge_classes"], {e: {"3": 20} for e in ("e12", "e23", "e34", "e45")}, "рёбра критические"),
    ("Δmin диапазон N", S["min_add_range"]["N"], [3, 7], "от 3 изменений у QGroundControl до 7"),
    ("Δmin всегда с s31", S["min_add_s31_always"], True, "всегда включает блокирующую сверку s31"),
    ("Δmin диапазон N, аннотация", S["min_add_range"]["N"], [3, 7], "по политике стенда нужно от 3 до 7 изменений"),
    ("Δmin диапазон N, abstract", S["min_add_range"]["N"], [3, 7], "requires 3 to 7 pipeline changes"),
    ("Δmin QGC", S["min_add"]["mavlink/qgroundcontrol"]["N"], 3, None),
    ("QGC с s31, C34=0", [q["c34=0"]["R"]] + q["c34=0"]["N"], [0.2, 0.2, 0.36], "$\\bar R=0{,}2$ (границы 0,2--0,36)"),
    ("QGC с s31, C34=1", [q["c34=1"]["R"]] + q["c34=1"]["N"] + [q["c34=1"]["decisions"]["N"]],
     [0.36, 0.2, 0.6, "ручное рассмотрение"], "0,36 (границы 0,2--0,6)"),
    ("Δmin пустого N", [S["min_admission"]["N"]["size"], S["min_admission"]["N"]["types"]], [7, 7], "до 7 у конвейеров без свидетельств"),
    ("ядро N", S["min_admission"]["N"]["sets"], [["s21", "s22", "s23", "s31", "s41", "s42", "s43"]], None),
    ("Δmin пустого B", S["min_admission"]["B"]["size"], 5, None),
    ("наборы B", S["min_admission"]["B"]["sets"], [["s22", "s23", "s31", "s41", "s42"], ["s22", "s23", "s31", "s42", "s43"]],
     None),
    ("Δmin пустого B 0,496", S["min_admission"]["B_0.496"]["size"], 7, None),
    ("вариант s32 в O: R̄ > 0", len(S["alt"]["R_plus_positive"]), 12, "$\\bar R$ положительна у 12 конвейеров"),
    ("вариант: наибольшая R̄", [S["alt"]["R_plus_range"][1], S["alt"]["qgc"]["R"], S["alt"]["qgc"]["decisions"]["N"]], [0.2, 0.2, "отказ"],
     "не превышает 0,2 (QGroundControl, на окрестности --- отказ)"),
    ("вариант: дополнения", [S["alt"]["min_add_range"]["N"], S["alt"]["min_add_range"]["B"]], [[2, 6], [1, 4]],
     "2--6 изменений при $U=N$ и 1--4 при $U=B$"),
    ("вариант: наборы без s31", [len(S["alt"]["without_s31_N"]), len(S["alt"]["without_s31_B"])], [15, 20],
     "у 15 конвейеров при $U=N$ и у всех при $U=B$"),
    ("наилучший конвейер", [S["best_possible"]["R"]] + S["best_possible"]["bounds_N"], [0.75, 0.6, 0.9], "0,75 (границы 0,6--0,9)"),
    ("решения QGC", [S["decisions"]["N"].get("отказ"), S["decisions"]["B"].get("ручное рассмотрение")], [1, 1],
     "На брусе границы 0--0,36 охватывают порог 0,270, и решение --- ручное рассмотрение"),
    ("типовые веса", [min(demo), max(demo)], [0.2, 0.36], "оценки 0,2--0,36"),
    ("ссылки корпуса", [H["tp_refs"], H["tp_unpinned"], ru(100 * H["tp_unpinned"] / H["tp_refs"], 1)], [4174, 2710, "64,9"], None),
    ("не платформы", H["tp_unpinned_nonplatform"], 543, None),
    ("линии: задачи", [H["lin_jobs_with_unpinned_code"], H["lin_scope_jobs"], H["lin_projects_unpinned_code"]], [53, 126, 16], "53 из 126 задач в 16 из 20"),
    ("загрузки", [H["lin_downloads"], H["lin_downloads_unverified"]], [6, 6], "все 6 загрузок"),
    ("К1 ссылки", S["holdout"]["tp_unpinned"], [541, 550], None),
    ("К2 ссылки", S["holdout2"]["tp_unpinned"], [567, 686], None),
    ("выборки: оба обязательных", S["holdout"]["mandatory_both"] + S["holdout2"]["mandatory_both"], [], None),
    ("К1 и К2 размер", [S["holdout"]["projects_total"], S["holdout2"]["projects_total"]], [10, 19], "К1 из 10 проектов"),
    ("К1 и К2 исключено", [len(S["holdout"]["excluded"]), len(S["holdout2"]["excluded"])], [1, 1], "В каждой выборке один проект"),
    ("точность корпус", [MR["corpus"]["tp"], MR["corpus"]["detections"], ru(MR["corpus"]["precision"], 2)] + [ru(x, 2) for x in MR["corpus"]["ci95"]],
     [24, 26, "0,92", "0,76", "0,98"], "0,92 на корпусе (24 из 26, 95%-й интервал Уилсона 0,76--0,98)"),
    ("точность К1", [MR["holdout"]["tp"], MR["holdout"]["detections"]] + [ru(x, 2) for x in MR["holdout"]["ci95"]], [7, 9, "0,45", "0,94"], "на К1 --- 7 из 9 (0,45--0,94)"),
    ("точность К2", [MR["holdout2"]["tp"], MR["holdout2"]["detections"]] + MR["holdout2"]["ci95"], [4, 4, 0.51, 1.0],
     "4 из 4 на независимой К2 (0,51--1,0)"),
    ("аннотация: К2", [MR["holdout2"]["tp"], MR["holdout2"]["detections"]], [4, 4], "и 4 из 4 на независимой выборке"),
    ("точность К1+К2", [MR["holdout_all"]["tp"], MR["holdout_all"]["detections"], ru(MR["holdout_all"]["precision"], 2)] + [ru(x, 2) for x in MR["holdout_all"]["ci95"]],
     [11, 13, "0,85", "0,58", "0,96"], None),
    ("ложные", sorted(MR["corpus"]["fp_list"] + MR["holdout"]["fp_list"]),
     sorted([["s43", "PX4/PX4-Autopilot"], ["s43", "esphome/esphome"], ["s31", "OpenHD/OpenHD"], ["s43", "wled/WLED"]]), "(PX4, ESPHome, WLED)"),
    ("пометки зависимости", sum(MR[k]["dependency_marks"] for k in ("corpus", "holdout", "holdout2")), 5, "Все 5 пометок зависимости верны"),
    ("засчитанный контроль", S["controls"]["c12"] + S["controls"]["c34"], 0, "не засчитал контроля ни в одном"),
    ("сценарии", [S["scripts"][k]["files"] for k in ("corpus", "holdout", "holdout2")], [122, 29, 11], "122 сценария в корпусе, 29 и 11"),
    ("новые срабатывания в сценариях", [S["scripts"]["corpus"]["hits_new"], len(S["scripts"]["corpus"]["confirmed"])], [3, 1], "дала 3 новых срабатывания"),
    ("распознано каналов", [sum(v["recognized"] for v in S["channel_recall"].values()),
                            sum(v["recognized"] + v["missed"] for v in S["channel_recall"].values())], [35, 40], None),
    ("каналы по выборкам", [[v["recognized"], v["recognized"] + v["missed"]] for v in S["channel_recall"].values()],
     [[20, 21], [7, 7], [8, 12]], "20 из 21 на корпусе (0,77--0,99), 7 из 7 на К1 (0,65--1,0) и 8 из 12 на К2 (0,39--0,86)"),
    ("Scorecard", [sc["available"]] + sc["dates"], [14, "2026-10-19", "2026-11-29"], "для 14 из 20 публикующих конвейеров (прогоны с 19.10.2026 по 29.11.2026)"),
    ("Scorecard: версии", sc["versions"], ["v5.5.0", "v5.6.0", "v5.7.0"], "версий 5.5.0--5.7.0"),
    ("Signed-Releases совпало", len(sc["signed_vs_s42_s22"]["both"]) + sc["signed_vs_s42_s22"]["neither"], 10, "для 10 проектов"),
    ("Signed-Releases только Scorecard", sc["signed_vs_s42_s22"]["scorecard_only"], ["PX4/PX4-Autopilot"], "PX4 Scorecard засчитал"),
    ("Signed-Releases только наши", sc["signed_vs_s42_s22"]["ours_only"],
     ["ArduPilot/MissionPlanner", "esphome/esphome", "mavlink/qgroundcontrol"], "Mission Planner (подпись пакетов Android)"),
    ("SAST совпало", len(sc["sast_vs_s13"]["both"]) + sc["sast_vs_s13"]["neither"], 12, "для 12 проектов"),
    ("SAST расхождения", [sc["sast_vs_s13"]["scorecard_only"], sc["sast_vs_s13"]["ours_only"]],
     [["PX4/PX4-Autopilot"], ["LinuxCNC/linuxcnc"]], "Анализ cppcheck в LinuxCNC она не засчитала"),
    ("Scorecard OpenThread и QGC", [sc["overall"]["openthread/openthread"], sc["overall"]["mavlink/qgroundcontrol"]], [9.6, 5.8], None),
    ("zizmor (по документации): кэш", S["zizmor_cache_extra_dependent"], {"mavlink/qgroundcontrol": ["s22", "s42"]}, None),
    ("zizmor: независимо оба", S["mandatory_both_t7_zizmor"], [], None),
    ("пути отравления кэша", H["projects_cache_poison"], 0, "наш более узкий критерий (запись в кэш недоверенными запусками) таких путей не находит"),
    ("строк анализатора", round(loc, -2), 1800, "около 1800 строк"),
    ("модульных тестов", n_tests, 119, "119 модульных тестов"),
    ("стенд: свидетельства", V["scii-gate"]["evidence"], ["s22", "s24", "s43"], "Анализатор нашёл оба свидетельства"),
    ("стенд: метки", [V["scii-gate"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [0.8, 0.4, 0, 0.3, 1.0], None),
    ("rbpo общий: метки", [V["rbpo-pipeline_generic"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [1.0, 0.4, 0, 0.6, 1.0], None),
    ("rbpo расширение: метки", [V["rbpo-pipeline"]["labels"][v] for v in ("v1", "v2", "v3", "v4", "v5")], [1.0, 0.7, 0.5, 0.6, 1.0], None),
    ("rbpo R̄", [V["rbpo-pipeline"]["R_all"], V["rbpo-pipeline"]["R_t7"], V["rbpo-pipeline_generic"]["R_all"]], [0.21, 0.12, 0.0], "0,21 и 0,12"),
    ("rbpo зависимое s22", V["rbpo-pipeline"]["dependent"], ["s22"], "s13, s22\\* и s41"),
]

# --- доработка R1: эксперименты со строгим детектором, чувствительность, zizmor, внешняя выборка ---
import csv  # noqa: E402
from collections import Counter  # noqa: E402
from math import sqrt  # noqa: E402

from cigraph import cli  # noqa: E402


def tsv(path):
    return list(csv.DictReader(open(ROOT / path, encoding="utf-8"), delimiter="\t"))


def wilson(k, n, z=1.959964):
    p_, d = k / n, 1 + z * z / n
    c, h = p_ + z * z / (2 * n), z * sqrt(p_ * (1 - p_) / n + z * z / (4 * n * n))
    return [ru((c - h) / d, 2), ru((c + h) / d, 2)]


cases = tsv("experiments/strict/cases.tsv")
grp = Counter(r["группа"] for r in cases)
V45, V50 = "ответ детектора 0.4.5", "ответ детектора 0.5.0"      # правила R1--R11 и R1--R16
credited = lambda r, v: "класс 3" not in r[v]  # noqa: E731
blocks = lambda r: r["эталон"].startswith("блокирует")  # noqa: E731
sk = {v: {g: [sum(1 for r in cases if r["группа"] == g), sum(blocks(r) for r in cases if r["группа"] == g),
              sum(credited(r, v) for r in cases if r["группа"] == g)] for g in "PNBA"} for v in (V45, V50)}
a_bad = {v: sorted(r["номер"] for r in cases if r["группа"] == "A" and credited(r, v) and not blocks(r)) for v in (V45, V50)}
same_answers = sum(r[V45] == r[V50] for r in cases)
cc = [r for r in tsv("experiments/strict/corpus_cases.tsv") if r["эталон (наследуется)"] != "—"]
cg = {v: {g: [sum(1 for r in cc if r["случай скелета"][0] == g),
              sum(1 for r in cc if r["случай скелета"][0] == g and "класс 3" not in r[v])] for g in "PNA"} for v in (V45, V50)}
clo = tsv("experiments/closure/closure.tsv")
obs = tsv("experiments/closure/obstacles.tsv")
obst = [r for r in obs if any(r[k] not in ("—", "") for k in list(r)[2:4])]
less_n = [r for r in obs if r["Δmin U=N"] != r["Δmin U=N без контроля"]]
less_b = [r for r in obs if r["Δmin U=B"] != r["Δmin U=B без контроля"]]
SEN = json.load(open(ROOT / "experiments/sensitivity/sensitivity.json", encoding="utf-8"))
thr = {(r["U"], r["theta"]): (r["min"], r["max"]) for r in SEN["threshold"]}
noev = ["iNavFlight/inav", "EdgeTX/edgetx", "ArduPilot/MAVProxy", "arendst/Tasmota", "openwrt/openwrt", "OpenIPC/firmware"]
noev_range = sorted({r["per"][n] for r in SEN["threshold"] if r["U"] == "N" and 0.3 <= r["theta"] <= 0.6 for n in noev})
qgc_range = sorted({r["per"]["mavlink/qgroundcontrol"] for r in SEN["threshold"] if 0.3 <= r["theta"] <= 0.6})
W = SEN["weights"]
wsum = {lab: [max(v[lab]["max_change"] for v in W), sum(v[lab]["changed"] > 0 for v in W),
              min(v[lab]["range"][0] for v in W), max(v[lab]["range"][1] for v in W),
              min(v[lab]["theta"] for v in W), max(v[lab]["theta"] for v in W)] for lab in W[0] if lab != "variant"}
no_s31 = [v["variant"] for v in W if not v["B, по процедуре"]["s31_in_all"]]
ZS = json.load(open(ROOT / "experiments/zizmor/summary.json", encoding="utf-8"))["sets"]
ZL = json.load(open(ROOT / "experiments/zizmor/summary_lock.json", encoding="utf-8"))["sets"]
zc = ZS["corpus"]
zrows = tsv("experiments/zizmor/findings.tsv")
zpub_lin = [r for r in zrows if r["publishing"] == "True" and r["in_lineage"] == "True"]
z_cache = {(r["repo"], r["file"], r["job"]) for r in zpub_lin if r["ident"] == "cache-poisoning" and r["level"] == "job"}
z_ti = [r for r in zpub_lin if r["set"] == "corpus" and r["ident"] == "template-injection" and r["severity"] == "High"]
z_ap = {(r["repo"], r["file"], r["job"]) for r in zpub_lin if r["set"] == "corpus" and r["ident"] == "artipacked" and r["level"] == "job"}
z_dep, z_dep_lock = Counter(), Counter()
for sets, cnt in ((ZS, z_dep), (ZL, z_dep_lock)):
    for t in sets.values():
        for e in t["evidence_jobs"]:
            z = bool(e["zizmor_unpinned_nonplatform"] or e["zizmor_cache_poisoning"] or e["zizmor_unpinned_images"])
            cnt[(e["ours_dependent"], z)] += 1
search = tsv("experiments/strict/external/search/counts.tsv")
hits = len(tsv("experiments/strict/external/search/hits.tsv"))
repos = len(tsv("experiments/strict/external/search/repos.tsv"))
sample = tsv("experiments/strict/external/sample.tsv")
# внешняя выборка после раскрытия ответов детектора: разметка версии 2, ответы закрыты хешем в репозитории запусков
import hashlib  # noqa: E402
import importlib.util  # noqa: E402

_spec = importlib.util.spec_from_file_location("external", ROOT / "experiments/strict/external/external.py")
EXT = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(EXT)
ext_rows = tsv("experiments/strict/external/external_results.tsv")
ext50 = tsv("experiments/strict/external/external_results_0.5.0.tsv")
ext50_cred = [r for r in ext50 if r["детектор"].startswith("засчитан")]
ext50_changed = [r["репозиторий"] for r, o in zip(ext50, ext_rows) if r["e34"] != o["e34"]]
ext_lab = Counter(r["разметка"] for r in ext_rows)
ext_cred = [r for r in ext_rows if r["детектор"].startswith("засчитан")]
ext_by = {lab: [r["репозиторий"] for r in ext_cred if r["разметка"] == lab] for lab in ("да", "нет")}
ext_miss = [r for r in ext_rows if r["сравнение"] == "пропуск блокирующей"]
ext_hash = hashlib.sha256((ROOT / "experiments/strict/external/analysis.json").read_bytes()).hexdigest()
ext_ci = lambda k, n: "--".join(EXT.pct(x) for x in EXT.cp(k, n))  # noqa: E731
ext_changed = [r for r in tsv("experiments/strict/external/labels_changes_v1_v2.tsv") if r["ответ изменён"] == "да"]


def dmin(ev):
    out = []
    for outside in (cli.OUTSIDE, cli.OUTSIDE_ALT):
        out += [cli.min_addition(set(ev), {"c12": 0, "c34": 0}, v, frozenset(outside))["size"] for v in ("N", "B")]
    return out


b1_labels = [scii.labels(b1)[v] for v in scii.ORDER]
q_conf = {"s13", "s22", "s41", "s42", "s43"} | cli.OUTSIDE
q_w = {e: 1.0 for e in ("e12", "e23", "e34", "e45")}
q_add = q_conf | {"s21", "s23", "s31"}
q_w2 = dict(q_w, e34=0.5)

checks += [
    ("эталонная запись: метки, индекс", [round(x, 3) for x in b1_labels] + [round(scii.index(b1, scii.DEMO_W), 3)],
     [0.3, 1.0, 1.0, 1.0, 0.9, 0.577], "Её метки стадий равны $0{,}3$; $1$; $1$; $1$; $0{,}9$, а индекс по (1) --- 0,577"),
    ("скелет, R1--R11: P, N, B, A [случаев, блокируют, засчитано]", [sk[V45][g] for g in "PNBA"],
     [[11, 11, 11], [26, 0, 0], [7, 7, 1], [11, 2, 8]], "| P: блокирует, в правилах R1--R11 | 11 | 11 | 11 / 11 | 13 | 10 / 10 |"),
    ("скелет, R1--R16: P, N, B, A [случаев, блокируют, засчитано]", [sk[V50][g] for g in "PNBA"],
     [[11, 11, 11], [26, 0, 0], [7, 7, 1], [11, 2, 4]], "| A: зонды допущения 2 | 11 | 2 | 8 / 4 | 12 | 9 / 0 |"),
    ("скелет: всего случаев", sum(grp.values()), 55, "получены 55 случаев четырёх групп"),
    ("засчитанные неблокирующие зонды A, R1--R11", a_bad[V45], ["A1a", "A2", "A3", "A6", "A7", "A8", "A9"],
     "детектор с правилами R1--R11 засчитал семь"),
    ("засчитанные неблокирующие зонды A, R1--R16", a_bad[V50], ["A6", "A7", "A8"], "Остаются три зонда"),
    ("ответ не изменился", same_answers, 51, "ответы на остальные 51 случай не изменились"),
    ("засчитанные с R1--R16", sorted(r["номер"] for r in cases if r["группа"] == "A" and credited(r, V50)),
     ["A1b", "A6", "A7", "A8"], "С правилами R1--R16 засчитаны A1b, A6, A7 и A8"),
    ("описания корпуса, R1--R11: P, N, A [случаев, засчитано]", [cg[V45][g] for g in "PNA"], [[13, 10], [28, 0], [12, 9]], None),
    ("описания корпуса, R1--R16: P, N, A [случаев, засчитано]", [cg[V50][g] for g in "PNA"], [[13, 10], [28, 0], [12, 0]],
     "(0 из 12 против 9 из 12)"),
    ("описания корпуса: применимых", len(cc), 53, "53 применимых случая"),
    ("граница ложных засчитываний, %", ru(100 * (1 - 0.05 ** (1 / 54)), 1), "5,4", "составляет 5,4 %"),
    ("замыкание EdgeTX и Meshtastic", sorted({(r["уровень"], r["R̄ (границы)"], r["решение"]) for r in clo
                                             if r["конвейер"] != "mavlink/qgroundcontrol"}),
     [("A", "0.4 (0.4–0.52)", "ручное рассмотрение"), ("B", "0.7 (0.52–0.88)", "допуск")],
     "оценку 0,40 (границы 0,40--0,52) и ручное рассмотрение"),
    ("препятствия; уменьшает Δmin при N и B", [len(obst), len(obs), len(less_n), len(less_b),
                                              len([r for r in less_n if r in obst])], [14, 20, 13, 18, 8],
     "есть у 14 из 20 конвейеров корпуса, в том числе у 8 из 13"),
    ("чувствительность: порог", [thr[("N", t)] for t in (0.3, 0.4, 0.45, 0.5, 0.55, 0.6)],
     [(2, 6), (2, 6), (2, 7), (3, 7), (3, 8), (3, 8)], "от 2 до 7 при 0,45, от 3 до 7 при 0,50 и от 3 до 8 при 0,55--0,60"),
    ("чувствительность: N и B совпадают", all(thr[("N", t)] == thr[("B", t)] for t in (0.3, 0.35, 0.4, 0.45, 0.5, 0.55, 0.6)),
     True, "дополнения при $U=N$ и $U=B$ совпадают"),
    ("без свидетельств и QGC", [noev_range[0], noev_range[-1], qgc_range], [6, 8, [2, 3]],
     "Конвейерам без свидетельств нужно от 6 до 8 изменений, QGroundControl --- 2 или 3"),
    ("промежутки устойчивости", [SEN["stable"]["N"], SEN["stable"]["B"]], [[0.48, 0.52], [0.245, 0.28]],
     "при пороге выше 0,48 и не выше 0,52, при $U=B$ --- выше 0,245 и не выше 0,28"),
    ("веса: прежний порог N, B", [wsum["N, прежний"][:4], wsum["B, прежний"][:4]], [[1, 8, 2, 8], [1, 3, 2, 6]],
     "(в 8 вариантах при $U=N$ и в 3 при $U=B$), диапазоны по корпусу --- 2--8 и 2--6"),
    ("веса: порог по процедуре", [wsum["N, по процедуре"][4:], wsum["B, по процедуре"][4:], wsum["N, по процедуре"][:1] + wsum["N, по процедуре"][2:4],
                                 wsum["B, по процедуре"][:1] + wsum["B, по процедуре"][2:4]],
     [[0.439, 0.554], [0.18, 0.375], [1, 2, 8], [1, 1, 6]], "0,439--0,554 при $U=N$ и 0,18--0,375 при $U=B$"),
    ("веса: s31 выпадает", no_s31, ["s13->s11", "s13->s12"], "лишь в двух вариантах при $U=B$ и $\\mathrm{\\theta}=0{,}18$"),
    ("исправленные строки PX4 и ESPHome", [dmin({"s13"}), dmin({"s13", "s42"})], [[7, 5, 5, 4], [6, 4, 4, 3]],
     "строки PX4 и ESPHome дают $\\mathrm{\\Delta}_{\\min}$ 7; 5 (5; 4) и 6; 4 (4; 3)"),
    ("QGC: метки, R̄, границы N и B", [[scii.labels(q_conf)[v] for v in scii.ORDER], scii.index(q_conf, q_w),
                                      [round(x, 3) for x in scii.bounds_neigh(q_conf, q_w)], [round(x, 3) for x in scii.bounds_box(q_conf, q_w)]],
     [[1.0, 0.4, 0, 1.0, 1.0], 0.0, [0.0, 0.2], [0.0, 0.36]], "На брусе границы 0--0,36 охватывают порог 0,270"),
    ("QGC после s21, s23, s31", [round(scii.index(q_add, q_w2), 3)] + [round(x, 3) for x in scii.bounds_neigh(q_add, q_w2)],
     [0.75, 0.6, 0.9], "$\\bar R=0{,}75$ при границах 0,6--0,9"),
    ("полнота свидетельств: корпус, К1, К2, автор", [wilson(24, 26), wilson(7, 8), wilson(4, 7), wilson(5, 8)],
     [["0,76", "0,98"], ["0,53", "0,98"], ["0,25", "0,84"], ["0,31", "0,86"]],
     "24 из 26 на корпусе (0,76--0,98), 7 из 8 на К1 (0,53--0,98) и 4 из 7 на К2 (0,25--0,84)"),
    ("полнота каналов: интервалы", [wilson(20, 21), wilson(7, 7), wilson(8, 12)],
     [["0,77", "0,99"], ["0,65", "1,00"], ["0,39", "0,86"]], None),
    ("zizmor: находки, проекты, корпус", [sum(t["findings"] for t in ZS.values()), sum(t["with_result"] for t in ZS.values()), zc["findings"]],
     [5894, 63, 3721], "Он выдал 5894 находки в 63 проектах, из них 3721 в корпусе"),
    ("zizmor: ссылки платформы", [zc["unpinned_uses"]["platform"], zc["unpinned_uses"]["all"],
                                 ru(100 * zc["unpinned_uses"]["platform"] / zc["unpinned_uses"]["all"], 1)], [1134, 1459, "77,7"],
     "1134 из 1459 находок незакреплённых ссылок в корпусе (77,7 %)"),
    ("zizmor: зависимость [зав. и есть, незав. и нет, расхождения]",
     [z_dep[(True, True)], z_dep[(False, False)], z_dep[(True, False)] + z_dep[(False, True)]], [6, 7, 0],
     "во всех 13 задачах, порождающих s21, s22, s23 или s42"),
    ("zizmor: задачи линий с незакреплённым кодом [zizmor, общие, только анализатор, только zizmor]",
     [sum(t["unpinned_code_jobs"]["zizmor"] for t in ZS.values()), sum(t["unpinned_code_jobs"]["both"] for t in ZS.values()),
      sum(t["unpinned_code_jobs"]["ours"] - t["unpinned_code_jobs"]["both"] for t in ZS.values()),
      sum(len(t["unpinned_code_jobs"]["zizmor_only"]) for t in ZS.values())], [82, 81, 18, 1],
     "в 82 задачах. Анализатор отмечает незакреплённый код в 81 из них и ещё в 18"),
    ("zizmor: только у zizmor", [x for t in ZS.values() for x in t["unpinned_code_jobs"]["zizmor_only"]],
     [["home-assistant/operating-system", ".github/workflows/build.yaml:prepare"]], "Единственное расхождение --- задача `prepare`"),
    ("zizmor с lock-файлами: [задач, только zizmor]",
     [sum(t["unpinned_code_jobs"]["zizmor"] for t in ZL.values()), sum(len(t["unpinned_code_jobs"]["zizmor_only"]) for t in ZL.values())],
     [78, 0], "находки zizmor --- 78 задач, все отмечены анализатором"),
    ("zizmor с lock-файлами: зависимые [с находками, без находок]", [z_dep_lock[(True, True)], z_dep_lock[(True, False)]], [4, 2],
     "В двух из шести совпадение формальное"),
    ("zizmor: отравление кэша в линиях", [len(z_cache), len({x[0] for x in z_cache})], [11, 8], "срабатывает в 11 задачах линий 8 проектов"),
    ("zizmor: внедрение High в линиях корпуса", [len({(r["repo"], r["file"], r["job"]) for r in z_ti if r["level"] == "job"}), len({r["repo"] for r in z_ti})],
     [14, 10], "есть в 14 задачах линий 10 проектов корпуса"),
    ("zizmor: artipacked в линиях корпуса", [len(z_ap), zc["lineage_jobs_total"]], [72, 126], "в 72 из 126 задач линий"),
    ("поиск: совпадения, репозитории", [hits, repos, [int(r["total_count"]) for r in search]],
     [3584, 2544, [15104, 381, 3760, 56448, 203]], "всего получено 3584 совпадения в 2544 репозиториях"),
    ("внешняя выборка: единиц", len(sample), 30, "отобраны 30 единиц анализа"),
    ("внешняя выборка: SHA-256 ответов детектора", ext_hash,
     "ff410d2c92c2a6465c0ec5fb4f7db692608da0b71ddc8c6e943c21b5b2bd5c27", "ответы детектора совпали с записанным хешем"),
    ("внешняя выборка: сверка разметки [изменено, из них «да» → «нет»]",
     [len(ext_changed), sum(r["ответ, версия 1"] == "да" and r["ответ, версия 2"] == "нет" for r in ext_changed)], [11, 3],
     "ответ изменён в 11 единицах, из них в трёх --- с «да» на «нет»"),
    ("внешняя выборка: разметка [нет, да, нет пути, неясно]",
     [ext_lab["нет"], ext_lab["да"], ext_lab["нет пути"], ext_lab["неясно"]], [18, 2, 9, 1],
     "в 18 единицах проверка подмену не останавливает, в двух останавливает, а в девяти публикации не берут файлов из хранилища"),
    ("внешняя выборка: засчитано [всего, среди «нет», среди «да»]", [len(ext_cred), len(ext_by["нет"]), len(ext_by["да"])],
     [1, 1, 0], "ложно засчитана 1 из 18 неблокирующих проверок"),
    ("внешняя выборка: засчитанная неблокирующая", ext_by["нет"], ["ublue-os/bazzite"], "Задача публикации Bazzite"),
    ("внешняя выборка: интервал для 1 из 18, %", ext_ci(1, 18), "0,1--27,3", "Клоппера --- Пирсона 0,1--27,3 %"),
    ("внешняя выборка: интервал для 0 из 2, %", ext_ci(0, 2), "0--84,2", "(0 из 2, интервал 0--84,2 %)"),
    ("внешняя выборка: пропуски блокирующих и причина",
     [sorted(r["репозиторий"] for r in ext_miss), all("(R4)" in x for r in ext_miss for x in r["почему не засчитан"].split("; "))],
     [["aoci-spec/aoci-code", "jeremylongshore/tons-of-skills-marketplace"], True], "контроля в них не засчитал (R4)"),
    ("внешняя выборка: «нет пути» и «неясно» не засчитаны",
     sum(r["разметка"] in ("нет пути", "неясно") and r["детектор"].startswith("засчитан") for r in ext_rows), 0,
     "В девяти единицах без пути через хранилище и в Homebox контроль не засчитан"),
    ("внешняя выборка в аннотации", [len(ext_by["нет"]), ext_lab["нет"]], [1, 18],
     "а в конвейерах других проектов --- одну из 18 неблокирующих"),
    ("внешняя выборка, R1--R16: [засчитано, изменились]", [len(ext50_cred), ext50_changed], [0, ["ublue-os/bazzite"]],
     "изменил ответ только у Bazzite"),
    ("внешняя выборка, R1--R16: интервал для 0 из 18, %", ext_ci(0, 18), "0--18,5", "засчитано 0 из 18 неблокирующих проверок (0--18,5 %)"),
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
