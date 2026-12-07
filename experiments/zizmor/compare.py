"""Сравнение находок zizmor с результатами анализатора (замечание 2 рецензии статьи в журнале
«Информатика и автоматизация»).

Находки получены автором запуском zizmor на снимках каталога .github корпуса и выборок К1, К2 без сети
(--offline, остальные настройки по умолчанию; файлы .github/zizmor.yml проектов и комментарии
`# zizmor: ignore[...]` zizmor учитывает сам) сценарием run_zizmor.sh репозитория alexqzm/cigraph-strict-runs;
результаты --- ветка zizmor-results того репозитория. Каждая находка сопоставляется с задачей описания:
для процесса --- задача из пути находки (jobs.<id>), находка уровня процесса (события, права процесса)
относится ко всем его задачам, для локального составного действия --- задачи, шаги которых подставлены из
него (с учётом вложенных действий). Задача вызываемого процесса сопоставляется по файлу, где она описана.

    python experiments/zizmor/compare.py ZIZMOR_DIR [--out experiments/zizmor]

Пишет findings.tsv (находка, задача, линия выпуска, свидетельства задачи) и summary.json (сводка по выборкам,
сравнение пометок зависимости, перечни находок аудитов cache-poisoning, dangerous-triggers и use-trusted-publishing
в линиях).
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from cigraph.workflow import load_lock, load_repo  # noqa: E402

# zizmor 1.33.1 ищет lock-файл в корне git-репозитория, найденном вверх от входного каталога
# (crates/zizmor/src/registry/input/root.rs, models/lock.rs). Каталоги проектов лежали внутри одного
# репозитория (ветка zizmor-input), поэтому lock-файлы проектов не учитывались. --lock-aware повторяет правило
# zizmor при запуске в клоне самого проекта (audit/unpinned_uses.rs): находки unpinned-uses в шагах процесса,
# подключённого к lock-файлу, снимаются; в составных действиях и вызовах процессов остаются.
LOCK_AWARE = False

SETS = {  # выборка: (результаты анализатора, снимки)
    "corpus": ("results/corpus.json", "corpus/data/repos"),
    "holdout": ("results/holdout.json", "corpus/holdout_data/repos"),
    "holdout2": ("results/holdout2.json", "corpus/holdout2_data/repos"),
}
USES = re.compile(r"uses:\s*['\"]?([^\s'\"#]+)")
DEP_CODES = ("s21", "s22", "s23", "s42")      # свидетельства, для которых ставится пометка зависимости


def platform(target: str) -> bool:
    t = target.lower()
    return t.startswith("actions/") or t.startswith("github/")


def primary(f: dict) -> dict:
    for loc in f["locations"]:
        if loc["symbolic"]["kind"] == "Primary":
            return loc
    return f["locations"][0]


def rel_path(verbatim: str, repo_dir: str) -> str:
    i = verbatim.find(f"/{repo_dir}/")
    return verbatim[i + len(repo_dir) + 2:] if i >= 0 else verbatim


def route_keys(loc: dict) -> list:
    out = []
    for r in loc["symbolic"]["route"]["route"]:
        out.append(r.get("Key") if "Key" in r else r.get("Index"))
    return out


def job_map(snapshot: Path):
    """Ключ задачи анализатора -> (файл, идентификатор задачи, локальные действия, подставленные в её шаги)."""
    out = {}
    for wf in load_repo(snapshot):
        for j in wf.jobs:
            acts = set()
            for s in j.steps:
                if s.origin.startswith("composite:"):
                    # «./.github/actions/x» -> «.github/actions/x» (lstrip("./") отрезал бы и точку каталога .github)
                    acts.add(s.origin.split(":", 1)[1].removeprefix("./").rstrip("/"))
            out[j.key] = (j.wf, j.id, acts)
    return out


def analyze_set(tag: str, zdir: Path, res_path: Path, snap_root: Path):
    results = json.loads(res_path.read_text(encoding="utf-8"))
    rows, per_repo = [], []
    for r in results:
        if r.get("excluded"):
            continue
        name = r["name"]
        repo_dir = name.replace("/", "__")
        zf = zdir / tag / f"{repo_dir}.json"
        try:
            findings = json.loads(zf.read_text(encoding="utf-8"))
        except Exception:
            per_repo.append({"repo": name, "zizmor": "нет результата"})
            continue
        jm = job_map(snap_root / repo_dir)
        lock = load_lock(snap_root / repo_dir) if LOCK_AWARE else None
        if lock:
            findings = [f for f in findings if not (
                f["ident"] == "unpinned-uses" and route_keys(primary(f))[:1] == ["jobs"]
                and route_keys(primary(f))[2:3] == ["steps"]
                and rel_path(primary(f)["symbolic"]["key"]["Local"]["verbatim_path"], repo_dir) in lock.workflows)]
        lineage = [k for k in r.get("lineage", []) if k in jm]
        lin_pairs = {(jm[k][0], jm[k][1]) for k in lineage}
        lin_files = {jm[k][0] for k in lineage}
        lin_acts = set().union(*[jm[k][2] for k in lineage]) if lineage else set()
        ev_jobs = collections.defaultdict(set)      # (файл, задача) -> коды свидетельств
        dep_jobs = set()
        ev_detail = []
        for code, e in (r.get("evidence") or {}).items():
            dep_keys = {d.split(": ", 1)[0] for d in e.get("dependent", [])}
            for k in e.get("jobs", []):
                if k in jm:
                    ev_jobs[(jm[k][0], jm[k][1])].add(code)
                    if code in DEP_CODES:
                        ev_detail.append({"code": code, "job": k, "file": jm[k][0], "id": jm[k][1],
                                          "acts": sorted(jm[k][2]), "dependent": k in dep_keys,
                                          "outside_lineage": bool(e.get("outside_lineage"))})
                        if k in dep_keys:
                            dep_jobs.add(k)
        publishing = r.get("category") == "publish"
        for f in findings:
            loc = primary(f)
            path = rel_path(loc["symbolic"]["key"]["Local"]["verbatim_path"], repo_dir)
            keys = route_keys(loc)
            level, job = "other", ""
            if path.startswith(".github/workflows/"):
                if len(keys) >= 2 and keys[0] == "jobs":
                    level, job = "job", str(keys[1])
                else:
                    level = "workflow"
            elif re.search(r"action\.ya?ml$", path):
                level = "action"
            act_dir = path.rsplit("/", 1)[0] if level == "action" else ""
            if level == "job":
                in_lin = (path, job) in lin_pairs
            elif level == "workflow":
                in_lin = path in lin_files
            elif level == "action":
                in_lin = act_dir in lin_acts
            else:
                in_lin = False
            target = ""
            if f["ident"] in ("unpinned-uses", "archived-uses", "superfluous-actions"):
                feat = (loc["concrete"]["feature"] or "").strip()   # основное место --- сама ссылка owner/repo@ref
                m = USES.search(feat)
                target = m.group(1) if m else (feat.split()[0] if feat and "@" in feat.split()[0] else "")
            codes = sorted(ev_jobs.get((path, job), set())) if level == "job" else []
            rows.append({"set": tag, "repo": name, "publishing": publishing, "ident": f["ident"],
                         "severity": f["determinations"]["severity"], "confidence": f["determinations"]["confidence"],
                         "file": path, "level": level, "job": job, "target": target,
                         "platform_target": bool(target) and platform(target), "in_lineage": in_lin,
                         "evidence_in_job": ",".join(codes), "line": loc["concrete"]["location"]["start_point"]["row"] + 1})
        ours_unpinned = {e["v"] for e in (r.get("detailed") or {}).get("edges", []) if e["u"] == "INU"} & set(lineage)
        lin_keys = {k: (jm[k][0], jm[k][1], jm[k][2]) for k in lineage}
        per_repo.append({"repo": name, "publishing": publishing, "findings": len(findings),
                         "ours_unpinned_jobs": sorted(ours_unpinned), "lin_keys": {k: [v[0], v[1], sorted(v[2])] for k, v in lin_keys.items()},
                         "lineage_jobs": len(lineage), "evidence_jobs": ev_detail,
                         "lin_pairs": sorted(map(list, lin_pairs)), "lin_files": sorted(lin_files),
                         "lin_acts": sorted(lin_acts), "dependent_jobs": sorted(dep_jobs)})
    return rows, per_repo


def findings_at(rows, repo, file, job, acts):
    """Находки, относящиеся к задаче: в самой задаче, на уровне её процесса и в подставленных действиях."""
    out = []
    for x in rows:
        if x["repo"] != repo:
            continue
        if x["level"] == "job" and x["file"] == file and x["job"] == job:
            out.append(x)
        elif x["level"] == "workflow" and x["file"] == file:
            out.append(x)
        elif x["level"] == "action" and x["file"].rsplit("/", 1)[0] in acts:
            out.append(x)
    return out


def summarize(rows, per_repo, tag):
    s = {"repos": len(per_repo), "with_result": sum(1 for p in per_repo if "findings" in p),
         "findings": sum(1 for x in rows), "by_ident": collections.Counter(x["ident"] for x in rows).most_common()}
    pub = [p for p in per_repo if p.get("publishing")]
    pub_names = {p["repo"] for p in pub}
    prow = [x for x in rows if x["repo"] in pub_names]
    lin = [x for x in prow if x["in_lineage"]]
    s["publishing"] = {"repos": len(pub), "findings": len(prow), "in_lineage": len(lin),
                       "in_lineage_by_ident": collections.Counter(x["ident"] for x in lin).most_common()}
    # незакреплённые ссылки: платформа и прочие
    up = [x for x in rows if x["ident"] == "unpinned-uses"]
    s["unpinned_uses"] = {"all": len(up), "platform": sum(x["platform_target"] for x in up),
                          "other": sum(1 for x in up if not x["platform_target"])}
    # сравнение пометок зависимости по задачам, порождающим s21, s22, s23, s42
    comp = []
    for p in pub:
        for e in p["evidence_jobs"]:
            fz = findings_at(rows, p["repo"], e["file"], e["id"], set(e["acts"]))
            nonplat = sorted({x["target"] for x in fz if x["ident"] == "unpinned-uses" and not x["platform_target"]})
            plat = sorted({x["target"] for x in fz if x["ident"] == "unpinned-uses" and x["platform_target"]})
            other = collections.Counter(x["ident"] for x in fz if x["ident"] != "unpinned-uses")
            comp.append({"repo": p["repo"], "code": e["code"], "job": e["job"], "ours_dependent": e["dependent"],
                         "outside_lineage": e["outside_lineage"],
                         "zizmor_unpinned_nonplatform": nonplat, "zizmor_unpinned_platform": plat,
                         "zizmor_cache_poisoning": other.get("cache-poisoning", 0),
                         "zizmor_unpinned_images": other.get("unpinned-images", 0),
                         "zizmor_other": dict(other)})
    s["evidence_jobs"] = comp
    agree = collections.Counter()
    for c in comp:
        z = bool(c["zizmor_unpinned_nonplatform"] or c["zizmor_cache_poisoning"] or c["zizmor_unpinned_images"])
        agree[("зависимо" if c["ours_dependent"] else "независимо", "есть" if z else "нет")] += 1
    s["dependence_vs_zizmor"] = {f"{a}; находки zizmor {b}": n for (a, b), n in sorted(agree.items())}
    # задачи линий с незакреплённым сторонним кодом: по анализатору и по zizmor
    for ident in ("cache-poisoning", "dangerous-triggers", "use-trusted-publishing", "artipacked", "template-injection",
                  "excessive-permissions", "unpinned-images", "secrets-inherit", "github-env"):
        xs = [x for x in prow if x["ident"] == ident]
        s.setdefault("audits", {})[ident] = {
            "in_publishing_repos": len(xs), "in_lineage": sum(x["in_lineage"] for x in xs),
            "lineage_jobs": len({(x["repo"], x["file"], x["job"]) for x in xs if x["in_lineage"] and x["level"] == "job"}),
            "repos_with_lineage_finding": len({x["repo"] for x in xs if x["in_lineage"]}),
            "lineage_items": sorted({f'{x["repo"]}:{x["file"]}:{x["job"] or x["level"]}:{x["severity"]}' for x in xs if x["in_lineage"]})
            if ident in ("cache-poisoning", "dangerous-triggers", "use-trusted-publishing", "unpinned-images") else None,
        }
    # задачи линий с незакреплённым сторонним кодом: zizmor (действия не платформы и образы) и анализатор
    z_jobs, o_jobs = set(), set()
    for p in pub:
        o_jobs |= {(p["repo"], k) for k in p["ours_unpinned_jobs"]}
        for k, (f, jid, acts) in p["lin_keys"].items():
            fz = [x for x in findings_at(rows, p["repo"], f, jid, set(acts)) if x["level"] != "workflow"]
            if any((x["ident"] == "unpinned-uses" and not x["platform_target"]) or x["ident"] == "unpinned-images" for x in fz):
                z_jobs.add((p["repo"], k))
    s["unpinned_code_jobs"] = {"zizmor": len(z_jobs), "ours": len(o_jobs), "both": len(z_jobs & o_jobs),
                               "zizmor_only": sorted(map(list, z_jobs - o_jobs))}
    lin_jobs_total = sum(p["lineage_jobs"] for p in pub)
    jobs_np = {(x["repo"], x["file"], x["job"]) for x in prow
               if x["in_lineage"] and x["level"] == "job" and x["ident"] == "unpinned-uses" and not x["platform_target"]}
    s["lineage_jobs_total"] = lin_jobs_total
    s["lineage_jobs_with_unpinned_nonplatform_uses"] = len(jobs_np)
    s["severity_in_lineage"] = collections.Counter(x["severity"] for x in lin).most_common()
    return s


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("zizmor_dir")
    ap.add_argument("--out", default=str(HERE))
    ap.add_argument("--lock-aware", action="store_true",
                    help="снять находки unpinned-uses в шагах процессов под lock-файлом (как zizmor в клоне проекта)")
    a = ap.parse_args(argv)
    global LOCK_AWARE
    LOCK_AWARE = a.lock_aware
    sfx = "_lock" if a.lock_aware else ""
    zdir = Path(a.zizmor_dir)
    all_rows, summary = [], {"zizmor": (zdir / "version.txt").read_text().strip(),
                             "date": (zdir / "date.txt").read_text().strip(), "sets": {}}
    for tag, (res, snap) in SETS.items():
        rows, per_repo = analyze_set(tag, zdir, ROOT / res, ROOT / snap)
        all_rows += rows
        summary["sets"][tag] = summarize(rows, per_repo, tag)
        summary["sets"][tag]["no_result"] = [p["repo"] for p in per_repo if p.get("zizmor") == "нет результата"]
    out = Path(a.out)
    cols = ["set", "repo", "publishing", "ident", "severity", "confidence", "file", "line", "level", "job", "target",
            "platform_target", "in_lineage", "evidence_in_job"]
    with open(out / f"findings{sfx}.tsv", "w", encoding="utf-8") as fh:
        fh.write("\t".join(cols) + "\n")
        for x in all_rows:
            fh.write("\t".join(str(x[c]) for c in cols) + "\n")
    (out / f"summary{sfx}.json").write_text(json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8")
    for tag, s in summary["sets"].items():
        print(tag, s["repos"], "проектов,", s["findings"], "находок; публикующих", s["publishing"]["repos"],
              "в линиях", s["publishing"]["in_lineage"], "из", s["publishing"]["findings"])
        print("  зависимость:", s["dependence_vs_zizmor"])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
