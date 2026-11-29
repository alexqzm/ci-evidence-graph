"""Сводка результатов для статьи: все числа текста и таблиц берутся отсюда (results/summary.json)."""
from __future__ import annotations

import json
import math
import statistics as st
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cigraph import scii  # noqa: E402
from cigraph.cli import (OUTSIDE, OUTSIDE_ALT, PIPELINE, THETA_STAND, THETA_STAND_BOX,  # noqa: E402
                         min_addition, weights)

R = json.load(open(ROOT / "results/corpus.json", encoding="utf-8"))
V = {n: json.load(open(ROOT / f"validation/{n}.json", encoding="utf-8"))
     for n in ("scii-gate", "rbpo-pipeline", "rbpo-pipeline_generic")}
an = [d for d in R if not d.get("excluded")]
pub = [d for d in an if d["category"] == "publish"]
EV = ["s13", "s21", "s22", "s23", "s24", "s31", "s41", "s42", "s43"]

# Тип выпуска и канал публикующих конвейеров (corpus/release_channels.tsv, проверено вручную):
# device - встроенное ПО и образы ОС устройств, host - ПО для ПК и серверов, source - только исходный код;
# official - конвейер публикует официальные выпуски, dev - только ночные и предварительные сборки,
# unused - задача публикации есть, но выпуски создаются без неё.
RELEASE_TYPE, CHANNEL = {}, {}
for _l in open(ROOT / "corpus/release_channels.tsv", encoding="utf-8"):
    if _l.startswith("#") or not _l.strip():
        continue
    _n, _t, _c, _ = _l.rstrip("\n").split("\t")
    RELEASE_TYPE[_n], CHANNEL[_n] = _t, _c


def wilson(k: int, n: int, z: float = 1.959964) -> list:
    """95%-й интервал Уилсона для доли k/n."""
    if not n:
        return [None, None]
    p = k / n
    c = (p + z * z / (2 * n)) / (1 + z * z / n)
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [round(c - h, 3), round(c + h, 3)]


S = {}
S["projects_total"] = len(R)
S["excluded"] = [d["name"] for d in R if d.get("excluded")]
S["analyzed"] = len(an)
S["groups"] = dict(Counter(d["group"] for d in an))
S["workflow_files"] = sum(d["workflow_files"] for d in an)
S["jobs"] = sum(d["jobs"] for d in an)
S["steps"] = sum(d["steps"] for d in an)
S["seconds_total"] = round(sum(d["seconds"] for d in an), 2)
S["seconds_max"] = max((d["seconds"], d["name"]) for d in an)
S["seconds_median"] = round(st.median(d["seconds"] for d in an), 3)
S["categories"] = dict(Counter(d["category"] for d in an))
S["snapshot_dates"] = [min(d["date"] for d in an), max(d["date"] for d in an)]
assert set(RELEASE_TYPE) == {d["name"] for d in pub}, {d["name"] for d in pub} ^ set(RELEASE_TYPE)
S["release_types"] = {t: [d["name"] for d in pub if RELEASE_TYPE[d["name"]] == t] for t in ("device", "host", "source")}
S["channels"] = {t: {c: [d["name"] for d in pub if RELEASE_TYPE[d["name"]] == t and CHANNEL[d["name"]] == c]
                     for c in ("official", "dev", "unused")} for t in ("device", "host", "source")}
S["publish_binary"] = [d["name"] for d in pub if d["build_jobs"]]
S["publish_source_only"] = [d["name"] for d in pub if not d["build_jobs"]]

# свидетельства по публикующим конвейерам (полный поиск)
cnt = {}
for c in EV:
    rows = [d for d in pub if c in d["evidence"]]
    cnt[c] = {"produced": len(rows), "dependent": sum(bool(d["evidence"][c]["dependent"]) for d in rows),
              "outside_lineage": sum(bool(d["evidence"][c].get("outside_lineage")) for d in rows),
              "key_only": sum(bool(d["evidence"][c].get("key_only")) for d in rows),
              "implicit": sum(bool(d["evidence"][c].get("implicit")) for d in rows),
              "projects": [d["name"] for d in rows],
              "by_type": {t: sum(RELEASE_TYPE[d["name"]] == t for d in rows) for t in ("device", "host", "source")}}
S["evidence_counts"] = cnt
S["build_stage_none"] = [d["name"] for d in pub if not set(d["evidence"]) & {"s21", "s22", "s23", "s24"}]
S["mandatory"] = {t: {"total": len(S["release_types"][t]),
                      "s22": sum("s22" in d["evidence"] for d in pub if RELEASE_TYPE[d["name"]] == t),
                      "s42": sum("s42" in d["evidence"] for d in pub if RELEASE_TYPE[d["name"]] == t),
                      "both": [d["name"] for d in pub if RELEASE_TYPE[d["name"]] == t and {"s22", "s42"} <= set(d["evidence"])]}
                  for t in ("device", "host", "source")}
S["mandatory_official"] = {t: {"total": sum(RELEASE_TYPE[d["name"]] == t and CHANNEL[d["name"]] == "official" for d in pub),
                               "s22": [d["name"] for d in pub if RELEASE_TYPE[d["name"]] == t and CHANNEL[d["name"]] == "official" and "s22" in d["evidence"]],
                               "s42": [d["name"] for d in pub if RELEASE_TYPE[d["name"]] == t and CHANNEL[d["name"]] == "official" and "s42" in d["evidence"]]}
                           for t in ("device", "host", "source")}
S["mandatory_both"] = [d["name"] for d in pub if {"s22", "s42"} <= set(d["evidence"])]
S["mandatory_both_t7"] = [d["name"] for d in pub if all(c in d["evidence"] and not d["evidence"][c]["dependent"]
                                                         for c in ("s22", "s42"))]
S["device_sign"] = [d["name"] for d in pub if d["hygiene"]["device_sign_jobs"]]
S["perm_release_write_only_publish"] = [d["name"] for d in pub if d["hygiene"]["perm_release_write_only_publish"]]
S["untrusted_wfrun_publish"] = {d["name"]: d["hygiene"]["untrusted_wfrun_publish"] for d in an
                                if d["hygiene"]["untrusted_wfrun_publish"]}

# контроль: строго засчитанный и найденный полным поиском
S["controls"] = {"c12": sum(d["controls"]["all"]["c12"] for d in pub), "c34": sum(d["controls"]["all"]["c34"] > 0 for d in pub),
                 "liberal_verify": [d["name"] for d in pub if d["hygiene"]["liberal_checks"]["verify"]],
                 "liberal_compare": [d["name"] for d in pub if d["hygiene"]["liberal_checks"]["compare"]],
                 "liberal_source": [d["name"] for d in pub if d["hygiene"]["liberal_checks"]["source"]],
                 "strict_verify": [d["name"] for d in pub if d["hygiene"]["strict_checks"]["verify"]],
                 "strict_compare": [d["name"] for d in pub if d["hygiene"]["strict_checks"]["compare"]],
                 "strict_source": [d["name"] for d in pub if d["hygiene"]["strict_checks"]["source"]]}
S["edge_classes"] = {e: dict(Counter(d["edges"][e]["class"] for d in pub)) for e in ("e12", "e23", "e34", "e45")}

# метки стадий, оценка по описанию и решения
P = {d["name"]: d["profile"]["all"] for d in pub}
S["labels"] = {n: [round(p["labels"][v], 2) for v in ("v1", "v2", "v3", "v4", "v5")] for n, p in P.items()}
S["stage_nonzero"] = {v: sum(p["labels"][v] > 0 for p in P.values()) for v in ("v1", "v2", "v3", "v4", "v5")}
S["R_plus"] = {d["name"]: (d["profile"]["all"]["R_plus"], d["profile"]["t7"]["R_plus"]) for d in pub}
S["R_plus_positive"] = [n for n, v in S["R_plus"].items() if v[0] > 0]
S["R_plus_max"] = {n: p["R_plus_max"] for n, p in P.items()}
S["R_plus_box"] = {n: p["R_plus_box"] for n, p in P.items()}
S["decisions"] = {v: dict(Counter(p["decisions"][v] for p in P.values())) for v in ("N", "B", "B_0.496")}
S["decisions_stand"] = S["decisions"]["N"]
S["min_add"] = {n: {v: p["min_add"][v]["size"] for v in ("N", "B", "B_0.496")} for n, p in P.items()}
S["min_add_range"] = {v: [min(x[v] for x in S["min_add"].values()), max(x[v] for x in S["min_add"].values())]
                      for v in ("N", "B", "B_0.496")}
S["R_plus_demo_w"] = {n: p["R_plus_demo_w"] for n, p in P.items()}

# наименьшие дополнения конвейера без свидетельств
empty = {"c12": 0, "c34": 0}
S["min_admission"] = {v: min_addition(set(), empty, v) for v in ("N", "B", "B_0.496")}
core = {v: sorted(set.intersection(*[set(s) for s in m["sets"]])) for v, m in S["min_admission"].items()}
S["min_admission_core"] = core
# наилучший достижимый выпуск: все свидетельства, порождаемые по описанию, и строгий контроль
best_c = {"c12": 1, "c34": 2}
conf = PIPELINE | OUTSIDE
S["best_possible"] = {"labels": [round(scii.labels(conf)[v], 2) for v in ("v1", "v2", "v3", "v4", "v5")],
                      "R": round(scii.index(conf, weights(best_c)), 4),
                      "bounds_N": [round(x, 4) for x in scii.bounds_neigh(conf, weights(best_c))],
                      "bounds_B": [round(x, 4) for x in scii.bounds_box(conf, weights(best_c))]}

# каждое наименьшее дополнение содержит блокирующую сверку s31 (основной вариант, s32 недостижимо)
S["min_add_s31_always"] = all("s31" in s for p in P.values() for v in ("N", "B") for s in p["min_add"][v]["sets"])
S["min_add_sets"] = {n: {v: p["min_add"][v]["sets"] for v in ("N", "B")} for n, p in P.items()}

# вариант: контроль записи s32 установлен вне описания (s32 входит в O)
A = {n: p["alt"] for n, p in P.items()}
S["alt"] = {
    "R_plus": {n: a["R_plus"] for n, a in A.items()},
    "R_plus_positive": sorted(n for n, a in A.items() if a["R_plus"] > 0),
    "R_plus_range": [min(a["R_plus"] for a in A.values()), max(a["R_plus"] for a in A.values())],
    "R_plus_N": {n: a["R_plus_N"] for n, a in A.items()},
    "decisions": {v: dict(Counter(a["decisions"][v] for a in A.values())) for v in ("N", "B", "B_0.496")},
    "min_add": {n: {v: a["min_add"][v]["size"] for v in ("N", "B", "B_0.496")} for n, a in A.items()},
    "without_s31": sorted(n for n, a in A.items() if any("s31" not in s for s in a["min_add"]["N"]["sets"] + a["min_add"]["B"]["sets"])),
    "without_s31_N": sorted(n for n, a in A.items() if any("s31" not in s for s in a["min_add"]["N"]["sets"])),
    "without_s31_B": sorted(n for n, a in A.items() if any("s31" not in s for s in a["min_add"]["B"]["sets"])),
    "min_admission": {v: min_addition(set(), empty, v, OUTSIDE_ALT) for v in ("N", "B", "B_0.496")},
}
S["alt"]["min_add_range"] = {v: [min(x[v] for x in S["alt"]["min_add"].values()), max(x[v] for x in S["alt"]["min_add"].values())]
                             for v in ("N", "B", "B_0.496")}
_qa = A["mavlink/qgroundcontrol"]
S["alt"]["qgc"] = {"R": _qa["R_plus"], "N": _qa["R_plus_N"], "decisions": _qa["decisions"]}

# гигиена конвейеров по всему корпусу
H = Counter()
for d in an:
    h = d["hygiene"]
    H["tp_refs"] += h["all_third_party_refs"]
    H["tp_unpinned"] += h["all_third_party_unpinned"]
    H["tp_unpinned_nonplatform"] += h["all_third_party_unpinned_nonplatform"]
    H["jobs_total"] += h["jobs_total"]
    H["jobs_explicit"] += h["jobs_explicit_permissions"]
    H["projects_cache_poison"] += bool(h["cache_poisoning_path"])
    H["projects_pwn"] += bool(h["pwn_request_jobs"])
for d in pub:
    i = d["inputs"]
    for k in ("third_party_refs", "third_party_unpinned", "third_party_unpinned_nonplatform", "downloads",
              "downloads_unverified", "jobs_with_unpinned_code", "scope_jobs"):
        H["lin_" + k] += i[k]
    H["lin_projects_unpinned_code"] += bool(i["jobs_with_unpinned_code"])
    H["lin_projects_cache"] += bool(d["hygiene"]["lineage_cache_jobs"])
S["hygiene"] = dict(H)
S["projects_all_pinned"] = [d["name"] for d in an if d["hygiene"]["all_third_party_refs"] and not d["hygiene"]["all_third_party_unpinned"]]
S["dependent_examples"] = {d["name"]: {c: e["dependent"][:2] for c, e in d["evidence"].items() if e["dependent"]}
                           for d in pub if any(e["dependent"] for e in d["evidence"].values())}

# критерий zizmor для кэша: любое использование кэша в задачах линии делает подпись и аттестацию зависимыми
zz = {}
for d in pub:
    cache_jobs = set(d["hygiene"]["lineage_cache_jobs"])
    for c in ("s21", "s22", "s42"):
        if c in d["evidence"] and not d["evidence"][c]["dependent"] and cache_jobs & set(d["evidence"][c]["jobs"]):
            zz.setdefault(d["name"], []).append(c)
S["zizmor_cache_extra_dependent"] = zz
S["mandatory_both_t7_zizmor"] = [n for n in S["mandatory_both_t7"] if not set(zz.get(n, [])) & {"s22", "s42"}]

# проверка на конвейерах автора
S["validation"] = {n: {"evidence": sorted(v["evidence"]),
                       "dependent": sorted(c for c, e in v["evidence"].items() if e["dependent"]),
                       "outside_lineage": sorted(c for c, e in v["evidence"].items() if e.get("outside_lineage")),
                       "classes": [v["edges"][e]["class"] for e in ("e12", "e23", "e34", "e45")],
                       "strict": v["hygiene"]["strict_checks"],
                       "R_all": v["profile"]["all"]["R_plus"], "R_t7": v["profile"]["t7"]["R_plus"],
                       "Rmax": v["profile"]["all"]["R_plus_max"], "labels": v["profile"]["all"]["labels"],
                       "inputs": v["inputs"], "lineage": v["lineage"], "category": v["category"]}
                   for n, v in V.items()}

# контрольные выборки: К1 (правила первой версии зафиксированы до неё), К2 (правила зафиксированы до неё
# после доработки по замечаниям рецензента)
HOLD = {}


def holdout_block(fname):
    HO = json.load(open(ROOT / fname, encoding="utf-8"))
    ho = [d for d in HO if not d.get("excluded")]
    ho_pub = [d for d in ho if d["category"] == "publish"]
    HOLD[fname] = ho_pub
    return {
        "projects_total": len(HO), "excluded": [d["name"] for d in HO if d.get("excluded")], "analyzed": len(ho),
        "workflow_files": sum(d["workflow_files"] for d in ho), "jobs": sum(d["jobs"] for d in ho),
        "steps": sum(d["steps"] for d in ho),
        "categories": dict(Counter(d["category"] for d in ho)),
        "publishers": [d["name"] for d in ho_pub],
        "evidence_counts": {c: sum(c in d["evidence"] for d in ho_pub) for c in EV},
        "mandatory_any": [d["name"] for d in ho_pub if {"s22", "s42"} & set(d["evidence"])],
        "mandatory_both": [d["name"] for d in ho_pub if {"s22", "s42"} <= set(d["evidence"])],
        "R_plus": {d["name"]: (d["profile"]["all"]["R_plus"], d["profile"]["t7"]["R_plus"]) for d in ho_pub},
        "decisions": dict(Counter(d["profile"]["all"]["decisions"]["N"] for d in ho_pub)),
        "edge_classes": {e: dict(Counter(d["edges"][e]["class"] for d in ho_pub)) for e in ("e12", "e23", "e34", "e45")},
        "tp_unpinned": [sum(d["hygiene"]["all_third_party_unpinned"] for d in ho), sum(d["hygiene"]["all_third_party_refs"] for d in ho)],
        "tp_unpinned_nonplatform": sum(d["hygiene"]["all_third_party_unpinned_nonplatform"] for d in ho),
        "seconds_total": round(sum(d["seconds"] for d in ho), 2),
    }


S["holdout"] = holdout_block("results/holdout.json")
S["holdout2"] = holdout_block("results/holdout2.json")

# ручная проверка срабатываний: свидетельства, пометки зависимости, засчитанный контроль, пропуски каналов
MR = json.load(open(ROOT / "review/manual_review.json", encoding="utf-8"))


def _prec(part):
    det = [(c, n, v[0]) for c, m in part["evidence"].items() for n, v in m.items()]
    tp = sum(x[2] == "tp" for x in det)
    dep = [(n, c, v[0]) for n, m in part.get("dependency", {}).items() for c, v in m.items()]
    dtp = sum(x[2] == "tp" for x in dep)
    return {"detections": len(det), "tp": tp, "fp": len(det) - tp, "misses": len(part.get("misses", [])),
            "miss_list": [[m[0], m[1]] for m in part.get("misses", [])],
            "precision": round(tp / len(det), 3) if det else None, "ci95": wilson(tp, len(det)),
            "fp_list": [[c, n] for c, n, v in det if v == "fp"],
            "dependency_marks": len(dep), "dependency_tp": dtp,
            "controls_credited": len(part.get("controls", {})),
            "channel_misses": [[m[0], m[1], m[3]] for m in part.get("channel_misses", [])]}


S["manual_review"] = {k: _prec(MR[k]) for k in ("corpus", "holdout", "holdout2")}
for key, parts in (("total", ("corpus", "holdout", "holdout2")), ("holdout_all", ("holdout", "holdout2"))):
    tp = sum(S["manual_review"][k]["tp"] for k in parts)
    n = sum(S["manual_review"][k]["detections"] for k in parts)
    S["manual_review"][key] = {"tp": tp, "detections": n, "precision": round(tp / n, 3), "ci95": wilson(tp, n)}
# распознавание канала публикации: распознанные публикующие конвейеры и пропущенные (ручной поиск)
S["channel_recall"] = {}
for k, res in (("corpus", pub), ("holdout", HOLD["results/holdout.json"]), ("holdout2", HOLD["results/holdout2.json"])):
    miss = len(MR[k].get("channel_misses", []))
    S["channel_recall"][k] = {"recognized": len(res), "missed": miss, "ci95": wilson(len(res), len(res) + miss)}
# согласованность ручной проверки с результатами анализатора
for part, res in (("corpus", pub), ("holdout", HOLD["results/holdout.json"]), ("holdout2", HOLD["results/holdout2.json"])):
    auto = {(c, d["name"]) for d in res for c in d["evidence"] if c in EV}
    manual = {(c, n) for c, m in MR[part]["evidence"].items() for n in m}
    assert auto == manual, (part, sorted(auto ^ manual))
    auto_dep = {(d["name"], c) for d in res for c, e in d["evidence"].items() if e["dependent"]}
    manual_dep = {(n, c) for n, m in MR[part].get("dependency", {}).items() for c in m}
    assert auto_dep == manual_dep, (part, sorted(auto_dep ^ manual_dep))

# полнота: сценарии, вызываемые задачами линий
SC = {t: json.load(open(ROOT / f"results/scripts_{t}.json", encoding="utf-8")) for t in ("corpus", "holdout", "holdout2")}
S["scripts"] = {}
for t, sc in SC.items():
    verd = MR["scripts"].get(t, {})
    hits = [(n, c) for n, v in sc.items() for c in v["new_types"]]
    assert set(hits) == {(n, c) for n, m in verd.items() for c in m}, (t, hits)
    S["scripts"][t] = {"pipelines": len(sc), "with_scripts": sum(bool(v["scripts"]) for v in sc.values()),
                       "files": sum(len(v["scripts"]) for v in sc.values()),
                       "hits_new": len(hits), "confirmed": [[n, c] for n, m in verd.items() for c, v in m.items() if v[0] == "tp"]}
# QGroundControl с найденной в сценарии сверкой: только свидетельство s31 или ещё и строгий контроль C34 = 1
q = next(d for d in pub if d["name"] == "mavlink/qgroundcontrol")
qev = (set(q["evidence"]) | {"s31"}) & PIPELINE | OUTSIDE
S["qgc_with_script"] = {}
for c34 in (0, 1):
    w = weights({"c12": 0, "c34": c34})
    S["qgc_with_script"][f"c34={c34}"] = {"R": round(scii.index(qev, w), 4),
                                          "N": [round(x, 4) for x in scii.bounds_neigh(qev, w)],
                                          "B": [round(x, 4) for x in scii.bounds_box(qev, w)],
                                          "decisions": {"N": scii.decision(qev, w, THETA_STAND),
                                                        "B": scii.decision(qev, w, THETA_STAND_BOX, box=True)}}

# сравнение с результатами OpenSSF Scorecard (еженедельный прогон OpenSSF, corpus/scorecard.tsv)
SCR = {}
for _l in open(ROOT / "corpus/scorecard.tsv", encoding="utf-8"):
    if _l.startswith("#") or not _l.strip():
        continue
    _x = _l.rstrip("\n").split("\t")
    if _x[1] != "NA":
        SCR[_x[0]] = {"date": _x[1], "version": _x[2], "commit": _x[3], "overall": float(_x[4]), "SR": int(_x[5]),
                      "SR_reason": _x[6], "PD": int(_x[7]), "TP": int(_x[8]), "SAST": int(_x[9]), "DW": int(_x[10]),
                      "PK": int(_x[11])}
EVN = {d["name"]: set(d["evidence"]) for d in pub}


def _cmp(sc_pos, ours_pos):
    names = sorted(SCR)
    return {"both": [n for n in names if sc_pos(n) and ours_pos(n)], "scorecard_only": [n for n in names if sc_pos(n) and not ours_pos(n)],
            "ours_only": [n for n in names if ours_pos(n) and not sc_pos(n)],
            "neither": sum(not sc_pos(n) and not ours_pos(n) for n in names)}


S["scorecard"] = {
    "available": len(SCR), "missing": sorted(set(EVN) - set(SCR)),
    "dates": [min(v["date"] for v in SCR.values()), max(v["date"] for v in SCR.values())],
    "versions": sorted({v["version"] for v in SCR.values()}),
    "signed_vs_s42_s22": _cmp(lambda n: SCR[n]["SR"] > 0, lambda n: bool(EVN[n] & {"s42", "s22"})),
    "sast_vs_s13": _cmp(lambda n: SCR[n]["SAST"] > 0, lambda n: "s13" in EVN[n]),
    "pinned_vs_allpinned": _cmp(lambda n: SCR[n]["PD"] >= 8, lambda n: n in S["projects_all_pinned"]),
    "dangerous_vs_pwn": _cmp(lambda n: SCR[n]["DW"] == 0,
                             lambda n: bool(next(d for d in pub if d["name"] == n)["hygiene"]["pwn_request_jobs"])),
    "overall": {n: v["overall"] for n, v in SCR.items()},
    "SR_reason": {n: v["SR_reason"] for n, v in SCR.items()},
}

S["theta_stand"] = THETA_STAND
S["theta_stand_box"] = THETA_STAND_BOX

json.dump(S, open(ROOT / "results/summary.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
if __name__ == "__main__":
    for k, v in S.items():
        if k in ("evidence_counts", "validation", "dependent_examples", "labels", "min_add", "R_plus_demo_w",
                 "R_plus_box", "R_plus_max", "min_admission"):
            continue
        print(k, "=", json.dumps(v, ensure_ascii=False)[:400])
    print("evidence_counts", {c: (v["produced"], v["dependent"], v["by_type"]) for c, v in S["evidence_counts"].items()})
    print("min_admission", json.dumps(S["min_admission"], ensure_ascii=False)[:800])
    for n in S["labels"]:
        print(f"{n[:30]:30s} {RELEASE_TYPE[n]:6s} {S['labels'][n]} R={S['R_plus'][n]} max={S['R_plus_max'][n]} "
              f"box={S['R_plus_box'][n]} add={S['min_add'][n]} demo={S['R_plus_demo_w'][n]}")
    print(json.dumps(S["validation"], ensure_ascii=False)[:2500])
