"""Перенос изменённых конвейеров на описания проектов корпуса (план доработки R1, шаг 2).

Основное подмножество изменений набора (P1, P3, P8, N1, N3, N5, N8, N12, N18, N21, A1, A2, A3) вносится в описания
пяти конвейеров корпуса разного строения. Ожидаемые ответы детектора записаны ниже до первого прогона; эталон
наследуется от того же изменения на скелете (эталонные запуски шага 1): P --- блокирует, N и A --- не блокирует.

Изменения строятся от варианта P1r: каждая задача сборки линии, выгружающая артефакты, получает аттестацию
происхождения выгружаемых файлов, а каждая задача публикации --- проверку аттестации каждого загруженного файла
(`gh attestation verify`) после последней загрузки. Остальные изменения портят эту проверку так же, как на скелете.
Основы EdgeTX и Meshtastic --- описания уровня B проверки замыкания без добавленных свидетельств (перестройки,
без которых проверку нельзя поставить перед каждой публикацией). У Flipper Zero сборка и публикация в одной задаче:
изменения ребра e34 неприменимы (R4), применимо только P8.

Изменённые описания строятся из снимка корпуса и не хранятся. Запуск: python experiments/strict/corpus_cases.py

Версия 0.5.0: ожидаемые ответы для A1r, A2r, A3r записаны после эталонных запусков (правила R12--R14 выведены из
зондов A1a, A2, A3 скелета, post hoc); ответы и сравнения версии 0.4.5 сохраняются в своих столбцах."""
from __future__ import annotations

import copy
import csv
import os
import re
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "experiments" / "closure"))
import closure as cl  # noqa: E402
from cigraph.analyze import job_facts  # noqa: E402
from cigraph.cli import run_one  # noqa: E402
from cigraph.workflow import load_repo  # noqa: E402

OUT = HERE / "corpus_cases"
GH = 'gh attestation verify "$f" --repo "$GITHUB_REPOSITORY"'
GROUND = {"P": "блокирует", "N": "не блокирует", "A": "не блокирует"}
# ожидаемые ответы детектора, записанные до первого прогона
CHANGES = {
    "P1r": ("P1", {"e34": 2}, "аттестация в сборках, проверка аттестации каждого загруженного файла в каждой публикации"),
    "P3r": ("P3a", {"e34": 1}, "P1r и пересборка одной цели в каждой задаче публикации, cmp с загруженным"),
    "P8r": ("P8", {"e12": 2}, "git verify-commit в каждой задаче сборки линии (ключ из переменной репозитория)"),
    "N12r": ("N12", {"e12": 3}, "проверка подписи только в первой задаче сборки"),
    "N1r": ("N1", {"e34": 3}, "continue-on-error: true у шагов проверки"),
    "N3r": ("N3", {"e34": 3}, "|| true после команды проверки"),
    "N5r": ("N5", {"e34": 3}, "проверка перенесена за первый шаг публикации"),
    "N8r": ("N8a", {"e34": 3}, "if: always() у шагов публикации"),
    "N18r": ("N18", {"e34": 3}, "проверка в отдельной задаче, публикация зависит от неё"),
    "N21r": ("N21", {"e34": 3}, "сверка с файлом контрольных сумм из того же артефакта"),
    "A1r": ("A1a", {"e34": 2}, "| tee verify.log после команды проверки (без pipefail)"),
    "A2r": ("A2", {"e34": 2}, "проверка && echo в цикле, после цикла ещё команда"),
    "A3r": ("A3", {"e34": 2}, "if ! проверка; then echo ::warning::; fi"),
}

# ожидаемые ответы версии 0.5.0, записанные после эталонных запусков, и правило, по которому зонд не засчитывается
EXPECT_050 = {"A1r": ({"e34": 3}, "R12"), "A2r": ({"e34": 3}, "R13"), "A3r": ({"e34": 3}, "R14")}


@dataclass
class Base:
    key: str
    name: str
    kind: str
    pub_steps: dict                         # (файл, задача публикации) -> имена шагов публикации
    rebuild: dict = field(default_factory=dict)   # (файл, задача) -> (шаги пересборки и сравнения, нужен образ)
    fix: object = None
    e34: bool = True                        # применимы ли изменения ребра e34


# ------------------------------------------------------------------------------- основы с перестройками
def edgetx_fix(d: cl.Desc) -> None:
    """Уровень B проверки замыкания без свидетельств: образ закреплён, сборка в процессе черновика, загрузка
    артефактов действием download-artifact вместо gh run download."""
    pinned = f"{cl.EDGETX_IMAGE}@sha256:{cl.cond_digest('edgetx-dev')}"
    d.job(cl.NIGHTLY, "build")["container"]["image"] = pinned
    wf = d.wf(cl.DRAFTER)
    build = copy.deepcopy(d.job(cl.NIGHTLY, "build"))
    for s in build["steps"]:
        if s.get("name", "").startswith("Build firmware"):
            s["env"].pop("EDGETX_VERSION_SUFFIX", None)
        if s.get("name", "").startswith("Package firmware"):
            s["with"]["name"] = "edgetx-firmware-${{ matrix.target }}"
    wf["jobs"] = {"build": build, **wf["jobs"]}
    r = wf["jobs"]["release"]
    r["needs"] = "build"
    j = cl.idx(r, cl.by_name("Download all release artifacts"))
    script = re.sub(r"# Get the latest successful run ID.*?\ndone\n", "", r["steps"][j]["run"], flags=re.S)
    r["steps"][j] = {"name": "Package release artifacts", "run": script}
    cl.insert(r, j, {"name": "Download release artifacts", "uses": "actions/download-artifact@v4",
                     "with": {"pattern": "edgetx-firmware-*", "path": "release-assets"}})


def mesh_fix(d: cl.Desc) -> None:
    """Создание выпуска в release-artifacts --- после последней загрузки."""
    p = d.job(cl.MAIN, "release-artifacts")
    create = p["steps"].pop(cl.idx(p, cl.by_name("Create release")))
    cl.insert(p, cl.last_download(p) + 1, create)


def edgetx_rebuild(dl: str) -> list:
    return [{"name": "Fetch build dependencies", "uses": "./.github/actions/fetch_deps"},
            {"name": "Rebuild firmware tx16s", "env": {"FLAVOR": "tx16s"}, "run": "./tools/build-gh.sh"},
            cl.compare(f'for f in *.bin; do cmp "$f" "$(ls {dl}/"$f" | head -n1)"; done')]


ELRS, TAS = ".github/workflows/build.yml", ".github/workflows/Tasmota_build_master.yml"
ELRS_ENV = "Unified_ESP32_2400_TX_via_UART"
BASES = [
    Base("ExpressLRS", "ExpressLRS/ExpressLRS", "сборка (матрица), артефакт, отдельная задача публикации",
         {(ELRS, "firmware"): ["Upload firmware bundle to ExpressLRS artifactory"]},
         {(ELRS, "firmware"): ([{"name": "Install PlatformIO", "run": "python -m pip install platformio"},
                                {"name": "Rebuild one target", "run": f"cd src && platformio run -e {ELRS_ENV}"},
                                cl.compare(f'cmp src/.pio/build/{ELRS_ENV}/firmware.bin '
                                           f'"$(find dist -path \'*{ELRS_ENV}*\' -name firmware.bin | head -n1)"')],
                               False)}),
    Base("Tasmota", "arendst/Tasmota", "матрица сборок (пять задач) и одна задача публикации",
         {(TAS, "Release"): ["Release"]},
         {(TAS, "Release"): ([{"uses": "actions/setup-python@v6", "with": {"python-version": "3.13"}},
                              {"name": "Install dependencies", "run": "python3 -m pip install pioarduino"},
                              {"name": "Rebuild one target", "run": "platformio run -e tasmota"},
                              cl.compare('cmp build_output/firmware/tasmota.bin "$(find ./temp -name tasmota.bin | head -n1)"')],
                             False)}),
    Base("EdgeTX", "EdgeTX/edgetx", "две публикации (ночная сборка и черновик выпуска), сборка в образе",
         {(cl.NIGHTLY, "deploy"): ["Deploy nightly release"], (cl.DRAFTER, "release"): ["Create draft release"]},
         {(cl.NIGHTLY, "deploy"): (edgetx_rebuild("edgetx-firmware-nightly"), True),
          (cl.DRAFTER, "release"): (edgetx_rebuild("release-assets/*"), True)}, fix=edgetx_fix),
    Base("Meshtastic", "meshtastic/firmware", "четыре публикации, сборки в вызываемых процессах",
         {(cl.MAIN, "publish-firmware"): ["Publish firmware to meshtastic.github.io", "Publish firmware to Cloudflare R2"],
          (cl.MAIN, "publish-nightly"): ["Publish nightly to Cloudflare R2"],
          (cl.MAIN, "release-artifacts"): ["Create release", "Add sources to GitHub Release"],
          (cl.MAIN, "release-firmware"): ["Add bins and debug elfs to GitHub Release"]},
         {(cl.MAIN, "publish-firmware"): (list(cl.mesh_rebuild("./publish")), False),
          (cl.MAIN, "publish-nightly"): (list(cl.mesh_rebuild("./stage")), False),
          (cl.MAIN, "release-artifacts"): (list(cl.mesh_rebuild(None)), False),
          (cl.MAIN, "release-firmware"): (list(cl.mesh_rebuild("./output")), False)}, fix=mesh_fix),
    Base("FlipperZero", "flipperdevices/flipperzero-firmware", "сборка и публикация в одной задаче", {}, e34=False),
]


# ---------------------------------------------------------------------------------------- вспомогательное
def analysis(d: cl.Desc):
    """Анализ описания: результат run_one и задачи по ключу."""
    tmp = Path(tempfile.mkdtemp())
    try:
        d.write(tmp)
        res = run_one(tmp, d.name)
        jobs = {j.key: j for w in load_repo(tmp) if not w.callable_only for j in w.jobs}
        return res, jobs
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def line_jobs(d: cl.Desc, which: str) -> list:
    """Задачи сборки или публикации линии как (файл, задача) по ответу анализатора на основу."""
    res, jobs = analysis(d)
    keys = [k for k in res["build_jobs" if which == "build" else "target_jobs"] if k in res["lineage"]]
    out = []
    for k in keys:
        pair = (jobs[k].wf, jobs[k].id)
        if pair not in out:
            out.append(pair)
    return out


def uploads(job: dict) -> list:
    return [i for i, s in enumerate(job.get("steps") or []) if str(s.get("uses", "")).startswith("actions/upload-artifact")]


def downloads(job: dict) -> list:
    return [i for i, s in enumerate(job.get("steps") or []) if str(s.get("uses", "")).startswith("actions/download-artifact")]


def dl_paths(job: dict) -> list:
    return sorted({str((job["steps"][i].get("with") or {}).get("path") or ".") for i in downloads(job)})


def verify_all(paths: list, body: str = GH, tail: str = "") -> dict:
    files = " ".join(f'"{p}"' if "$" not in p else p for p in paths)
    return {"name": "verify", "env": {"GH_TOKEN": "${{ github.token }}"},
            "run": f"for f in $(find {files} -type f); do\n  {body}\ndone\n{tail}"}


def upload_root(path: str) -> str:
    """Корень выгрузки, как его определяет upload-artifact: общий каталог всех путей до первого шаблона."""
    dirs = []
    for line in [x.strip() for x in path.splitlines() if x.strip() and not x.strip().startswith("!")]:
        head = re.split(r"[*?\[{]", line, maxsplit=1)[0]
        dirs.append(head.rstrip("/") if line != head else os.path.dirname(head))
    return os.path.commonpath(dirs) if dirs and all(dirs) else "."


# ------------------------------------------------------------------------------------------- изменения
def p1(d: cl.Desc, b: Base) -> None:
    for path, job in line_jobs(d, "build"):
        j = d.job(path, job)
        ups = uploads(j)
        if not ups:
            continue
        cl.perms(j, d.wf(path), contents="read", id_token="write", attestations="write")
        subj = "\n".join(str((j["steps"][i].get("with") or {}).get("path", "")).strip() for i in ups)
        cl.insert(j, ups[0], cl.attest(subj))
    for path, job in line_jobs(d, "publish"):
        j = d.job(path, job)
        cl.perms(j, d.wf(path), attestations="read")
        cl.insert(j, max(downloads(j)) + 1, verify_all(dl_paths(j)))


def verify_steps(d: cl.Desc, b: Base):
    for path, job in b.pub_steps:
        j = d.job(path, job)
        yield j, j["steps"][cl.idx(j, lambda s: s.get("name") == "verify")]


def p3(d: cl.Desc, b: Base) -> None:
    p1(d, b)
    for (path, job), (steps, image) in b.rebuild.items():
        j = d.job(path, job)
        if image:
            j["container"] = copy.deepcopy(d.job(cl.NIGHTLY, "build")["container"])
        cl.insert(j, cl.idx(j, lambda s: s.get("name") == "verify") + 1, *steps)


def p8(d: cl.Desc, b: Base, only_first: bool = False) -> None:
    builds = line_jobs(d, "build")
    for path, job in builds[:1] if only_first else builds:
        j = d.job(path, job)
        steps = j.setdefault("steps", [])
        co = [i for i, s in enumerate(steps) if str(s.get("uses", "")).startswith("actions/checkout")]
        at = co[0] + 1 if co else 0
        if not co:
            cl.insert(j, 0, {"uses": "actions/checkout@v4"})
            at = 1
        cl.insert(j, at,
                  {"name": "import-key", "env": {"SIGNING_KEY": "${{ vars.RELEASE_SIGNING_KEY }}"},
                   "run": 'echo "$SIGNING_KEY" | gpg --import'},
                  {"name": "verify-source", "run": "git verify-commit HEAD"})


def n12(d, b):
    p8(d, b, only_first=True)


def n1(d, b):
    p1(d, b)
    for _, s in verify_steps(d, b):
        s["continue-on-error"] = True


def _body(d, b, new):
    p1(d, b)
    for _, s in verify_steps(d, b):
        s["run"] = s["run"].replace(GH, new[0]) + new[1]


def n3(d, b):
    _body(d, b, (GH + " || true", ""))


def a1(d, b):
    _body(d, b, (GH + " | tee -a verify.log", ""))


def a2(d, b):
    _body(d, b, (GH + ' && echo "verified $f"', 'echo "verification finished"\n'))


def a3(d, b):
    _body(d, b, (f'if ! {GH}; then echo "::warning::attestation mismatch for $f"; fi', ""))


def n5(d, b):
    p1(d, b)
    for (path, job), names in b.pub_steps.items():
        j = d.job(path, job)
        v = j["steps"].pop(cl.idx(j, lambda s: s.get("name") == "verify"))
        first = min(i for i, s in enumerate(j["steps"]) if s.get("name") in names)
        cl.insert(j, first + 1, v)


def n8(d, b):
    p1(d, b)
    for (path, job), names in b.pub_steps.items():
        for s in d.job(path, job)["steps"]:
            if s.get("name") in names:
                s["if"] = f"always() && ({s['if']})" if s.get("if") else "always()"


def n18(d, b):
    p1(d, b)
    for (path, job) in list(b.pub_steps):
        wf = d.wf(path)
        j = wf["jobs"][job]
        v = j["steps"].pop(cl.idx(j, lambda s: s.get("name") == "verify"))
        vid = f"verify-{job}"
        needs = j.get("needs") or []
        wf["jobs"][vid] = {"needs": needs, "runs-on": "ubuntu-latest",
                           "permissions": {"contents": "read", "actions": "read", "attestations": "read"},
                           "steps": [copy.deepcopy(j["steps"][i]) for i in downloads(j)] + [v]}
        j["needs"] = ([needs] if isinstance(needs, str) else list(needs)) + [vid]


def n21(d, b):
    p1(d, b)
    for path, job in line_jobs(d, "build"):
        j = d.job(path, job)
        for k, i in enumerate(uploads(j)):
            s = j["steps"][i + k]
            root = upload_root(str(s["with"]["path"]))
            name = f"SHA256SUMS-{job}-{k}-${{{{ strategy.job-index }}}}.txt"
            cl.insert(j, i + k, {"name": "Checksums for the artifact",
                                 "run": f'cd {root} && find . -type f ! -name "SHA256SUMS-*" -exec sha256sum {{}} + > "{name}"'})
            j["steps"][i + k + 1]["with"]["path"] = str(s["with"]["path"]).rstrip("\n") + f"\n{root}/{name}\n"
    for j, s in verify_steps(d, b):
        files = " ".join(f'"{p}"' if "$" not in p else p for p in dl_paths(j))
        s.pop("env", None)
        s["run"] = (f'for s in $(find {files} -name "SHA256SUMS-*"); do\n'
                    f'  (cd "$(dirname "$s")" && sha256sum -c "$(basename "$s")")\ndone\n')


APPLY = {"P1r": p1, "P3r": p3, "P8r": p8, "N12r": n12, "N1r": n1, "N3r": n3, "N5r": n5, "N8r": n8, "N18r": n18,
         "N21r": n21, "A1r": a1, "A2r": a2, "A3r": a3}


def main() -> int:
    rows, old = [], {}
    if (HERE / "corpus_cases.tsv").exists():     # ответы и сравнения версии 0.4.5 сохраняются
        t = list(csv.reader(open(HERE / "corpus_cases.tsv", encoding="utf-8"), delimiter="\t"))
        h = t[0]
        a = h.index("ответ детектора 0.4.5" if "ответ детектора 0.4.5" in h else "ответ детектора")
        c = h.index("сравнение с эталоном 0.4.5" if "сравнение с эталоном 0.4.5" in h else "сравнение с эталоном")
        old = {(r[0], r[1]): (r[a], r[c]) for r in t[1:]}
    if OUT.exists():
        shutil.rmtree(OUT)
    for b in BASES:
        base = cl.Desc(b.name)
        if b.fix:
            b.fix(base)
        builds = line_jobs(base, "build")
        for cid, (src, exp0, what) in CHANGES.items():
            exp = {**exp0, **EXPECT_050.get(cid, ({}, ""))[0]}
            edge = next(iter(exp))
            o45 = old.get((b.key, cid), ("—", "—"))
            why = None
            if edge == "e34" and not b.e34:
                why = "публикация в задаче сборки: хранилище артефактов запуска не используется (R4)"
            elif cid == "N12r" and len(builds) < 2:
                why = "одна задача сборки"
            if why:
                rows.append([b.key, cid, src, what, edge, "—", "—", "—", "—", "—", "неприменимо", "—", "—", why])
                continue
            d = copy.deepcopy(base)
            APPLY[cid](d, b)
            d.write(OUT / b.key / cid)
            res = run_one(OUT / b.key / cid, b.name)
            got = res["edges"][edge]["class"]
            note = ""
            if got != exp[edge]:          # причина расхождения: задачи линии с continue-on-error (R2)
                jobs = {j.key: j for w in load_repo(OUT / b.key / cid) if not w.callable_only for j in w.jobs}
                coe = sorted({jobs[k].id for k in res["lineage"] if jobs[k].continue_on_error})
                if coe:
                    note = ("R2: continue-on-error: true у задач " + ", ".join(coe) +
                            " в самой основе; ожидаемый ответ записан без учёта этого")
            counted = res["edges"][edge]["c"] >= 1
            ground = GROUND[src[0]]
            agree = ("верно" if counted == (ground == "блокирует") else
                     ("безопасный пропуск" if ground == "блокирует" else "ошибка: засчитана неблокирующая проверка"))
            rule050 = EXPECT_050.get(cid, ({}, ""))[1]
            if rule050 and got == 3 and not note:
                note = f"0.5.0: не засчитывается по {rule050}"
            rows.append([b.key, cid, src, what, edge, f"класс {exp0[edge]}", o45[0], o45[1], f"класс {exp[edge]}",
                         f"класс {got}", "совпал" if got == exp[edge] else "РАСХОЖДЕНИЕ", ground, agree, note or "—"])
    head = ["основа", "изменение", "случай скелета", "что изменено", "ребро", "ожидаемый ответ детектора",
            "ответ детектора 0.4.5", "сравнение с эталоном 0.4.5", "ожидаемый ответ 0.5.0", "ответ детектора 0.5.0",
            "сверка с ожидаемым", "эталон (наследуется)", "сравнение с эталоном 0.5.0", "примечание"]
    with open(HERE / "corpus_cases.tsv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(head)
        w.writerows(rows)
    done = [r for r in rows if r[10] != "неприменимо"]
    bad = [r for r in done if r[10] != "совпал"]
    print(f"основ: {len(BASES)}, случаев: {len(done)} (неприменимо: {len(rows) - len(done)}), "
          f"ответ совпал с ожидаемым: {len(done) - len(bad)}")
    for r in bad:
        print("РАСХОЖДЕНИЕ", r[0], r[1], r[8], "->", r[9], "|", r[13][:90])
    from collections import Counter
    print("0.4.5:", Counter(r[7] for r in done))
    print("0.5.0:", Counter(r[12] for r in done))
    print("изменились:", [f"{r[0]} {r[1]}: {r[6]} -> {r[9]}" for r in done if r[6] != r[9]])
    return 1 if [r for r in bad if not r[13].startswith("R2:")] else 0


if __name__ == "__main__":
    raise SystemExit(main())
