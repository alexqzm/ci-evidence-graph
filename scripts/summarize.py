"""Сводка результатов для статьи: все числа текста и таблиц берутся отсюда (results/summary.json)."""
from __future__ import annotations

import itertools
import json
import statistics as st
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from cigraph import scii  # noqa: E402
from cigraph.analyze import CODES, edge_class  # noqa: E402
from cigraph.cli import OUTSIDE, PIPELINE, THETA_STAND  # noqa: E402

R = json.load(open(ROOT / "results/corpus.json", encoding="utf-8"))
V = {n: json.load(open(ROOT / f"validation/{n}.json", encoding="utf-8")) for n in ("scii-gate", "rbpo-pipeline")}
an = [d for d in R if not d.get("excluded")]
pub = [d for d in an if d["category"] == "publish"]
EV = ["s13", "s21", "s22", "s23", "s24", "s31", "s32", "s41", "s42", "s43", "s51"]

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
S["publish_binary"] = [d["name"] for d in pub if d["build_jobs"]]
S["publish_source_only"] = [d["name"] for d in pub if not d["build_jobs"]]
S["snapshot_dates"] = [min(d["date"] for d in an), max(d["date"] for d in an)]

# свидетельства по проектам с публикацией
cnt = {c: {"produced": 0, "dependent": 0, "projects": []} for c in EV}
for d in pub:
    for c, e in d["evidence"].items():
        if c in cnt:
            cnt[c]["produced"] += 1
            cnt[c]["projects"].append(d["name"])
            if e["dependent"]:
                cnt[c]["dependent"] += 1
S["evidence_counts"] = cnt
S["build_stage_none"] = [d["name"] for d in pub if not set(d["evidence"]) & {"s21", "s22", "s23", "s24"}]
S["mandatory_both"] = [d["name"] for d in pub if {"s22", "s42"} <= set(d["evidence"])]
S["mandatory_both_t7"] = [d["name"] for d in pub if all(c in d["evidence"] and not d["evidence"][c]["dependent"] for c in ("s22", "s42"))]
S["edge_classes"] = {e: dict(Counter(d["edges"][e]["class"] for d in pub)) for e in ("e12", "e23", "e34", "e45")}
S["R_plus"] = {d["name"]: (d["profile"]["all"]["R_plus"], d["profile"]["t7"]["R_plus"]) for d in pub}
S["R_plus_positive"] = [n for n, v in S["R_plus"].items() if v[0] > 0]
S["decisions_stand"] = dict(Counter(d["profile"]["all"]["decision_stand"] for d in pub))
S["matrix"] = [{"name": d["name"], "group": d["group"],
                "ev": {c: ("з" if d["evidence"][c]["dependent"] else "+") if c in d["evidence"] else "–" for c in EV},
                "out": {c: bool(d["evidence"].get(c, {}).get("outside_lineage")) for c in ("s13", "s43")},
                "k": [d["edges"][e]["class"] for e in ("e12", "e34", "e45")],
                "R": d["profile"]["all"]["R_plus"], "R7": d["profile"]["t7"]["R_plus"],
                "lineage": len(d["lineage"]), "builds": len(d["build_jobs"])} for d in pub]

# гигиена конвейеров по всему корпусу
H = Counter()
for d in an:
    h, i = d["hygiene"], d["inputs"]
    H["tp_refs"] += h["all_third_party_refs"]
    H["tp_unpinned"] += h["all_third_party_unpinned"]
    H["jobs_total"] += h["jobs_total"]
    H["jobs_explicit"] += h["jobs_explicit_permissions"]
    H["injection_points"] += h["injection_points"]
    H["projects_injection"] += bool(h["injection_points"])
    H["projects_pwn"] += bool(h["pwn_request_jobs"])
    H["projects_wfrun_art"] += bool(h["workflow_run_artifacts"])
    H["projects_cache_poison"] += bool(h["cache_poisoning_path"])
    H["projects_self_hosted_pr"] += bool(h["self_hosted_pr"])
    H["projects_write_all"] += bool(h["write_all"])
for d in pub:
    i = d["inputs"]
    for k in ("third_party_refs", "third_party_unpinned", "third_party_unpinned_nonplatform", "containers",
              "containers_unpinned", "downloads", "downloads_unverified", "pipe_shell", "clones", "clones_unpinned",
              "pkg_unpinned", "jobs_with_unpinned_code", "scope_jobs"):
        H["lin_" + k] += i[k]
    H["lin_projects_unpinned_code"] += bool(i["jobs_with_unpinned_code"])
    H["lin_projects_idtoken_unpinned"] += bool(d["hygiene"]["idtoken_unpinned"])
    H["lin_projects_cache"] += bool(d["hygiene"]["lineage_cache_jobs"])
S["hygiene"] = dict(H)
S["projects_all_pinned"] = [d["name"] for d in an if d["hygiene"]["all_third_party_refs"] and not d["hygiene"]["all_third_party_unpinned"]]

# Т7: сколько свидетельств подписи и аттестации зависимы и почему
S["dependent_examples"] = {d["name"]: {c: e["dependent"][:2] for c, e in d["evidence"].items() if e["dependent"]} for d in pub
                           if any(e["dependent"] for e in d["evidence"].values())}


# минимальные наборы свидетельств конвейера для допуска по политике стенда
def induced_edges(ev: set, verify_src: bool) -> dict:
    k12 = 1 if verify_src else 0
    k34 = 2 if "s23" in ev else (1 if "s31" in ev else 0)
    k45 = 1 if "s51" in ev else 0
    return {"e12": CODES[edge_class(1, k12)], "e23": 1.0, "e34": CODES[edge_class(1, k34)], "e45": CODES[edge_class(1, k45)]}


OPTIONS = ["s13", "s21", "s22", "s23", "s24", "s31", "s32", "s41", "s42", "s43", "s51", "V"]
best = None
sols = []
for r in range(len(OPTIONS) + 1):
    for T in itertools.combinations(OPTIONS, r):
        ev = set(T) - {"V"}
        w = induced_edges(ev, "V" in T)
        conf = ev | OUTSIDE
        if scii.decision(conf, w, THETA_STAND) == "допуск":
            sols.append(T)
    if sols:
        best = r
        break
S["min_admission_size"] = best
S["min_admission_sets"] = [list(t) for t in sols]
core = set.intersection(*[set(t) for t in sols]) if sols else set()
S["min_admission_core"] = sorted(core)
# с весами демонстрационного профиля (как если бы веса не извлекались)
sols_demo = []
for r in range(len(OPTIONS) + 1):
    for T in itertools.combinations([o for o in OPTIONS if o != "V"], r):
        conf = set(T) | OUTSIDE
        if scii.decision(conf, scii.DEMO_W, THETA_STAND) == "допуск":
            sols_demo.append(T)
    if sols_demo:
        S["min_admission_size_demo_w"] = r
        break
S["min_admission_sets_demo_w"] = [list(t) for t in sols_demo]
# все свидетельства конвейера: какое значение индекса достижимо
allev = set(OPTIONS) - {"V"}
w_all = induced_edges(allev, True)
S["all_pipeline_evidence"] = {"w": w_all, "R": round(scii.index(allev | OUTSIDE, w_all), 4),
                              "bounds": [round(x, 4) for x in scii.bounds_neigh(allev | OUTSIDE, w_all)]}

# проверка на конвейерах автора
S["validation"] = {n: {"evidence": {c: (e["jobs"], e["dependent"], e.get("outside_lineage", False)) for c, e in v["evidence"].items()},
                       "edges": {e: v["edges"][e]["class"] for e in v["edges"]},
                       "edges_t7": {e: v["edges_t7"][e]["class"] for e in v["edges_t7"]},
                       "R_all": v["profile"]["all"]["R_plus"], "R_t7": v["profile"]["t7"]["R_plus"],
                       "inputs": v["inputs"], "jobs": v["jobs"], "lineage": v["lineage"], "seconds": v["seconds"]}
                   for n, v in V.items()}
S["validation"]["rbpo-pipeline_generic"] = (lambda v: {
    "evidence": sorted(v["evidence"]), "edges": {e: v["edges"][e]["class"] for e in v["edges"]},
    "R_all": v["profile"]["all"]["R_plus"], "R_t7": v["profile"]["t7"]["R_plus"]})(
    json.load(open(ROOT / "validation/rbpo-pipeline_generic.json", encoding="utf-8")))

# контрольная выборка (правила не настраивались на ней)
HO = json.load(open(ROOT / "results/holdout.json", encoding="utf-8"))
ho = [d for d in HO if not d.get("excluded")]
ho_pub = [d for d in ho if d["category"] == "publish"]
S["holdout"] = {
    "projects_total": len(HO), "excluded": [d["name"] for d in HO if d.get("excluded")], "analyzed": len(ho),
    "workflow_files": sum(d["workflow_files"] for d in ho), "jobs": sum(d["jobs"] for d in ho),
    "steps": sum(d["steps"] for d in ho),
    "categories": dict(Counter(d["category"] for d in ho)),
    "evidence_counts": {c: sum(c in d["evidence"] for d in ho_pub) for c in EV},
    "mandatory_both": [d["name"] for d in ho_pub if {"s22", "s42"} <= set(d["evidence"])],
    "R_plus": {d["name"]: (d["profile"]["all"]["R_plus"], d["profile"]["t7"]["R_plus"]) for d in ho_pub},
    "decisions_stand": dict(Counter(d["profile"]["all"]["decision_stand"] for d in ho_pub)),
    "edge_classes": {e: dict(Counter(d["edges"][e]["class"] for d in ho_pub)) for e in ("e12", "e23", "e34", "e45")},
    "tp_unpinned": [sum(d["hygiene"]["all_third_party_unpinned"] for d in ho), sum(d["hygiene"]["all_third_party_refs"] for d in ho)],
}

# ручная проверка срабатываний
MR = json.load(open(ROOT / "review/manual_review.json", encoding="utf-8"))
def _prec(part):
    det = [(c, n, v[0]) for c, m in part.items() if c != "misses" for n, v in m.items()]
    tp = sum(x[2] == "tp" for x in det)
    return {"detections": len(det), "tp": tp, "fp": len(det) - tp, "misses": len(part.get("misses", [])),
            "precision": round(tp / len(det), 3) if det else None,
            "fp_list": [[c, n] for c, n, v in det if v == "fp"]}
S["manual_review"] = {"corpus": _prec(MR["corpus"]), "holdout": _prec(MR["holdout"])}
# согласованность ручной проверки с результатами анализатора
for part, res in (("corpus", pub), ("holdout", ho_pub)):
    auto = {(c, d["name"]) for d in res for c in d["evidence"] if c in EV}
    manual = {(c, n) for c, m in MR[part].items() if c != "misses" for n in m}
    assert auto == manual, (part, auto ^ manual)

S["ci_path_record_R"] = round(scii.index({"s22", "s52", "s53"}, scii.DEMO_W), 4)
S["theta_stand"] = THETA_STAND

json.dump(S, open(ROOT / "results/summary.json", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
if __name__ == "__main__":
    for k, v in S.items():
        if k in ("matrix", "evidence_counts", "validation", "dependent_examples", "min_admission_sets", "min_admission_sets_demo_w"):
            continue
        print(k, "=", v)
    print("evidence_counts", {c: (v["produced"], v["dependent"]) for c, v in S["evidence_counts"].items()})
    print("min sets", S["min_admission_sets"][:12], len(S["min_admission_sets"]))
    print("min sets demo", S["min_admission_sets_demo_w"][:12], len(S["min_admission_sets_demo_w"]))
    for m in S["matrix"]:
        print(f"{m['name'][:28]:28s}", " ".join(m["ev"][c] for c in EV), m["k"], m["R"], m["R7"], m["lineage"], m["builds"])
    print(json.dumps(S["dependent_examples"], ensure_ascii=False)[:1500])
    print(json.dumps(S["validation"], ensure_ascii=False)[:2500])
