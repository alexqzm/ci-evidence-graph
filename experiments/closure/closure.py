"""Проверка замыкания (план доработки R1, шаг 4).

Наименьшее дополнение конвейера из табл. 3 (вариант U = N, θ = 0,496) вносится в описание проекта как реальные
изменения, затем анализатор запускается на изменённом описании. Сравниваются найденные свидетельства, признаки
контроля C12 и C34, метки стадий, оценка R̄ с границами и решение стенда с предсказанием модели: добавленные s23
и s31 модель считает блокирующими проверками перед каждой публикацией (C34 = 2 и 1).

Уровень A: только добавляемые свидетельства, в тех местах, где их естественно добавить сопровождающему.
Уровень B: A и наименьшие перестройки описания, без которых добавленные проверки не засчитываются (закрепление
образа среды сборки, сборка в том же запуске, загрузка действием вместо сценария, порядок шагов). Для каждой
перестройки указано, какое правило строгого детектора она удовлетворяет.

Изменённые описания строятся из снимка корпуса (corpus/data/repos) и не хранятся в репозитории: они содержат
файлы проектов. Хеши образов и действий, закреплённых на уровне B, условные.

Запуск из корня репозитория: python experiments/closure/closure.py [--keep]"""
from __future__ import annotations

import argparse
import copy
import csv
import hashlib
import json
import re
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from cigraph import scii  # noqa: E402
from cigraph.analyze import job_facts  # noqa: E402
from cigraph.cli import OUTSIDE, PIPELINE, THETA_STAND, THETA_STAND_BOX, run_one, weights  # noqa: E402
from cigraph.workflow import load_repo  # noqa: E402

REPOS = ROOT / "corpus" / "data" / "repos"


def cond_digest(label: str) -> str:
    """Условный дайджест для закрепления (вычисляется из метки, чтобы не выглядеть настоящим)."""
    return hashlib.sha256(label.encode()).hexdigest()


# ------------------------------------------------------------------------------------- описание проекта
class _Dumper(yaml.SafeDumper):
    pass


def _str(d, s):
    return d.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None)


_Dumper.add_representer(str, _str)


class Desc:
    """Копия каталога .github проекта; описания процессов правятся как словари YAML."""

    def __init__(self, name: str):
        self.name = name
        src = REPOS / name.replace("/", "__") / ".github"
        if not src.exists():
            raise SystemExit(f"нет снимка {name}: восстановите корпус (corpus/data/repos)")
        self.text = {p.relative_to(src.parent).as_posix(): p.read_text(encoding="utf-8", errors="replace")
                     for p in sorted(src.rglob("*")) if p.is_file()}
        self.y = {}
        self.changes = []        # (уровень, свидетельство или перестройка, описание)

    def wf(self, path: str) -> dict:
        if path not in self.y:
            self.y[path] = yaml.safe_load(self.text[path])
        return self.y[path]

    def job(self, path: str, job: str) -> dict:
        return self.wf(path)["jobs"][job]

    def note(self, level: str, what: str, text: str) -> None:
        self.changes.append((level, what, text))

    def write(self, out: Path) -> None:
        for p, t in self.text.items():
            f = out / p
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(yaml.dump(self.y[p], Dumper=_Dumper, sort_keys=False, allow_unicode=True, width=100000)
                         if p in self.y else t, encoding="utf-8")


def idx(job: dict, pred) -> int:
    for i, s in enumerate(job["steps"]):
        if pred(s):
            return i
    raise KeyError("шаг не найден")


def by_name(name: str):
    return lambda s: (s.get("name") or "").startswith(name)


def last_download(job: dict) -> int:
    return max(i for i, s in enumerate(job["steps"]) if str(s.get("uses", "")).startswith("actions/download-artifact"))


def insert(job: dict, i: int, *steps) -> None:
    job["steps"][i:i] = [copy.deepcopy(s) for s in steps]


def perms(job: dict, wf: dict, **kv) -> None:
    """Права задачи: если у задачи их нет, за основу берутся права процесса (иначе явные права задачи
    отменили бы права процесса, например contents: write для публикации)."""
    p = job.get("permissions", wf.get("permissions"))
    if p in ("read-all", "write-all"):
        p = {k: p.split("-")[0] for k in ("contents", "actions")}
    p = dict(p) if isinstance(p, dict) else {}
    for k, v in kv.items():
        k = k.replace("_", "-")
        if not (p.get(k) == "write" and v == "read"):
            p[k] = v
    job["permissions"] = p


# ------------------------------------------------------------------------------- добавляемые шаги
INTOTO_INSTALL = {"name": "Install in-toto", "run": "python3 -m pip install in-toto"}


def intoto_wrap(step: dict, products: str) -> None:
    """s21: шаг сборки выполняется под in-toto-run, подписанные сведения о шаге сохраняются."""
    step["run"] = (f'in-toto-run --step-name build --signing-key "$INTOTO_KEY" --products {products} -- '
                   + step["run"].strip())
    step.setdefault("env", {})["INTOTO_KEY"] = "${{ secrets.INTOTO_KEY }}"


def intoto_record(products: str) -> tuple:
    """s21 для сборки действием: in-toto-record до и после шага сборки."""
    env = {"INTOTO_KEY": "${{ secrets.INTOTO_KEY }}"}
    return ({"name": "Record build start (in-toto)", "env": env,
             "run": 'in-toto-record start --step-name build --signing-key "$INTOTO_KEY" --materials .'},
            {"name": "Record build stop (in-toto)", "env": env,
             "run": f'in-toto-record stop --step-name build --signing-key "$INTOTO_KEY" --products {products}'})


def attest(subject: str) -> dict:
    return {"name": "Attest build provenance", "uses": "actions/attest-build-provenance@v2",
            "with": {"subject-path": subject}}


SBOM = {"name": "Generate SBOM", "uses": "anchore/sbom-action@v0", "with": {"path": ".", "upload-artifact": False}}
TESTS = ({"name": "Run unit tests", "run": "ctest --test-dir build --output-junit junit.xml"},
         {"name": "Publish test report", "if": "always()", "uses": "mikepenz/action-junit-report@v5",
          "with": {"report_paths": "build/junit.xml"}})


def verify(files: str) -> dict:
    """s31: сверка каждого загруженного файла с аттестацией происхождения (эталон вне хранилища артефактов)."""
    return {"name": "verify", "env": {"GH_TOKEN": "${{ github.token }}"},
            "run": f'for f in {files}; do\n  gh attestation verify "$f" --repo "$GITHUB_REPOSITORY"\ndone\n'}


def compare(pairs: str) -> dict:
    """s23: строгое сравнение пересобранного файла с загруженным."""
    return {"name": "compare", "run": pairs}


def sign(files: str) -> tuple:
    return ({"name": "Install Cosign", "uses": "sigstore/cosign-installer@v3"},
            {"name": "Sign release files",
             "run": f'for f in {files}; do\n  cosign sign-blob --yes "$f" --bundle "$f.sigstore.json"\ndone\n'})


# ------------------------------------------------------------------------------------------ EdgeTX
NIGHTLY, DRAFTER = ".github/workflows/nightly.yml", ".github/workflows/release-drafter.yml"
EDGETX_IMAGE = "ghcr.io/edgetx/edgetx-dev"


def edgetx_rebuild(job: dict, at: int, dl_dir: str) -> int:
    """Пересборка одной цели в задаче публикации тем же сценарием и сравнение с загруженным файлом."""
    steps = [{"name": "Fetch build dependencies", "uses": "./.github/actions/fetch_deps"},
             {"name": "Rebuild firmware tx16s", "env": {"FLAVOR": "tx16s", "EDGETX_VERSION_SUFFIX": "nightly"},
              "run": "./tools/build-gh.sh"},
             compare(f'for f in *.bin; do cmp "$f" "$(ls {dl_dir}/"$f" | head -n1)"; done')]
    insert(job, at, *steps)
    return at + len(steps)


def edgetx_A(d: Desc) -> None:
    b = d.job(NIGHTLY, "build")
    perms(b, d.wf(NIGHTLY), contents="read", id_token="write", attestations="write")
    i = idx(b, by_name("Build firmware"))
    intoto_wrap(b["steps"][i], "*.bin *.uf2")
    insert(b, i, INTOTO_INSTALL)
    insert(b, i + 2, attest("*.bin\n*.uf2"), SBOM, *TESTS)
    d.note("A", "s21", "сборка в nightly.yml:build под in-toto-run")
    d.note("A", "s22", "actions/attest-build-provenance после сборки")
    d.note("A", "s41", "anchore/sbom-action в задаче сборки")
    d.note("A", "s43", "тесты и mikepenz/action-junit-report в задаче сборки")
    # публикация ночной сборки
    p = d.job(NIGHTLY, "deploy")
    perms(p, d.wf(NIGHTLY), attestations="read", id_token="write")
    p["container"] = copy.deepcopy(b["container"])
    p["steps"][idx(p, by_name("Check out the repo"))].setdefault("with", {})["submodules"] = "recursive"
    j = last_download(p) + 1
    insert(p, j, verify("edgetx-firmware-nightly/*.bin edgetx-firmware-nightly/*.uf2"))
    edgetx_rebuild(p, j + 1, "edgetx-firmware-nightly")
    insert(p, idx(p, by_name("Deploy nightly release")), *sign('"${{ env.release_filename }}"'))
    d.note("A", "s31", "nightly.yml:deploy: gh attestation verify после загрузки")
    d.note("A", "s23", "nightly.yml:deploy: пересборка одной цели в образе среды сборки и cmp с загруженным")
    d.note("A", "s42", "cosign sign-blob перед публикацией")
    # черновик выпуска: артефакты загружает сценарий (gh run download) из других запусков
    r = d.job(DRAFTER, "release")
    perms(r, d.wf(DRAFTER), attestations="read", id_token="write")
    r["container"] = copy.deepcopy(b["container"])
    j = idx(r, by_name("Download all release artifacts")) + 1
    insert(r, j, verify("release-assets/*.zip"))
    edgetx_rebuild(r, j + 1, "release-assets")
    insert(r, idx(r, by_name("Create draft release")), *sign("release-assets/*.zip"))
    d.note("A", "s31, s23, s42", "release-drafter.yml:release: те же проверки и подпись перед черновиком выпуска")


def edgetx_B(d: Desc) -> None:
    edgetx_A(d)
    pinned = f"{EDGETX_IMAGE}@sha256:{cond_digest('edgetx-dev')}"
    for path, job in ((NIGHTLY, "build"), (NIGHTLY, "deploy"), (DRAFTER, "release")):
        d.job(path, job)["container"]["image"] = pinned
    d.note("B", "закрепление", "образ среды сборки закреплён по дайджесту в трёх задачах (R11: иначе общий "
                               "незакреплённый вход делает сборки зависимыми, C34 не больше 1)")
    # сборка в том же запуске, что и черновик выпуска, загрузка действием вместо gh run download
    wf = d.wf(DRAFTER)
    build = copy.deepcopy(d.job(NIGHTLY, "build"))
    build["container"]["image"] = pinned
    for s in build["steps"]:
        if s.get("name", "").startswith("Build firmware"):
            s["env"].pop("EDGETX_VERSION_SUFFIX", None)
        if s.get("name", "").startswith("Package firmware"):
            s["with"]["name"] = "edgetx-firmware-${{ matrix.target }}"
    wf["jobs"] = {"build": build, **wf["jobs"]}
    r = wf["jobs"]["release"]
    r["needs"] = "build"
    j = idx(r, by_name("Download all release artifacts"))
    script = r["steps"][j]["run"]
    script = re.sub(r"# Get the latest successful run ID.*?\ndone\n", "", script, flags=re.S)
    r["steps"][j] = {"name": "Package release artifacts", "run": script}
    # проверки уровня A стояли после сценария (там уже архивы): переносятся сразу за загрузку
    checks = [s for s in r["steps"] if s.get("name") in ("verify", "Fetch build dependencies", "compare")
              or (s.get("name") or "").startswith("Rebuild firmware")]
    r["steps"] = [s for s in r["steps"] if s not in checks]
    checks[0] = verify("release-assets/*/*.bin release-assets/*/*.uf2")
    checks[-1] = compare('for f in *.bin; do cmp "$f" "$(ls release-assets/*/"$f" | head -n1)"; done')
    insert(r, j, {"name": "Download release artifacts", "uses": "actions/download-artifact@v4",
                  "with": {"pattern": "edgetx-firmware-*", "path": "release-assets"}}, *checks)
    d.note("B", "сборка в запуске", "в release-drafter.yml добавлена задача сборки, выпуск зависит от неё "
                                    "(R10: сравнение засчитывается только с результатом сборки того же запуска)")
    d.note("B", "загрузка действием", "gh run download в сценарии заменён действием download-artifact "
                                      "(R4: загрузка артефакта сценарием не распознаётся)")


# --------------------------------------------------------------------------------------- Meshtastic
MAIN, BUILD = ".github/workflows/main_matrix.yml", ".github/workflows/build_firmware.yml"
MESH_PUBS = {  # задача публикации -> загруженные файлы, каталог загрузки прошивок (None: пакет исходников Debian)
    "publish-firmware": ("./publish/*.bin ./publish/*.uf2", "./publish"),
    "publish-nightly": ("./stage/*.bin ./stage/*.uf2 ./stage/*.msi", "./stage"),
    "release-artifacts": ("./output/debian-src/* ./output/msi/*.msi", None),
    "release-firmware": ("./output/*.bin ./output/*.uf2", "./output"),
}


def mesh_rebuild(dl_dir) -> tuple:
    """Пересборка одной цели (первой загруженной прошивки) средствами PlatformIO и сравнение; в задаче,
    публикующей пакет исходников Debian, --- повторная упаковка тем же сценарием и сравнение .dsc."""
    if dl_dir is None:
        return ({"name": "Get release version string", "working-directory": ".",
                 "run": 'echo "deb=$(./bin/buildinfo.py deb)" >> "$GITHUB_OUTPUT"', "id": "rebuild-version"},
                {"name": "Repackage debian source", "run": "debian/ci_pack_sdeb.sh",
                 "env": {"SERIES": "UNRELEASED", "PKG_VERSION": "${{ steps.rebuild-version.outputs.deb }}"}},
                compare('for f in ../*.dsc; do cmp "$f" "./output/debian-src/$(basename "$f")"; done'))
    return ({"name": "Install PlatformIO", "run": "python3 -m pip install platformio"},
            {"name": "Rebuild one target",
             "run": f'f=$(ls {dl_dir}/firmware-*.bin | head -n1)\n'
                    'env=$(basename "$f" | sed -E \'s/^firmware-(.+)-[0-9]+\\.[0-9]+\\.[0-9]+.*\\.bin$/\\1/\')\n'
                    'echo "REBUILT_ENV=$env" >> "$GITHUB_ENV"\necho "REBUILT_FROM=$f" >> "$GITHUB_ENV"\n'
                    'pio run -e "$env"\n'},
            compare('cmp ".pio/build/$REBUILT_ENV/firmware.bin" "$REBUILT_FROM"'))


def mesh_A(d: Desc) -> None:
    b = d.job(BUILD, "pio-build")
    perms(b, d.wf(BUILD), contents="read", id_token="write", attestations="write")
    i = idx(b, by_name("Build "))
    start, stop = intoto_record("release/*")
    insert(b, i + 1, stop, attest("release/*.bin\nrelease/*.uf2\nrelease/*.hex\nrelease/*.zip"), SBOM)
    insert(b, i, INTOTO_INSTALL, start)
    d.note("A", "s21", "build_firmware.yml:pio-build: in-toto-record до и после сборки действием")
    d.note("A", "s22", "actions/attest-build-provenance после сборки")
    d.note("A", "s41", "anchore/sbom-action в задаче сборки")
    for name, (files, dl_dir) in MESH_PUBS.items():
        p = d.job(MAIN, name)
        perms(p, d.wf(MAIN), attestations="read")
        j = last_download(p) + 1
        insert(p, j, verify(files), *mesh_rebuild(dl_dir))
    d.note("A", "s31, s23", "в каждой из четырёх задач публикации после последней загрузки: gh attestation verify, "
                            "пересборка одной цели средствами PlatformIO (в release-artifacts --- повторная упаковка "
                            "исходников Debian) и cmp с загруженным файлом")


def mesh_B(d: Desc) -> None:
    mesh_A(d)
    p = d.job(MAIN, "release-artifacts")
    k = idx(p, by_name("Create release"))
    create = p["steps"].pop(k)
    insert(p, idx(p, lambda s: s.get("name") == "compare") + 1, create)
    d.note("B", "порядок шагов", "release-artifacts: создание выпуска перенесено после загрузки и проверок "
                                 "(R5: проверка предшествует первой публикации задачи)")


# -------------------------------------------------------------------------------------- QGroundControl
PUBLISH = ".github/workflows/publish.yml"
QGC_BUILDS = {".github/workflows/linux.yml": "build", ".github/workflows/android.yml": "build",
              ".github/workflows/macos.yml": "build", ".github/workflows/windows.yml": "build"}


def qgc_A(d: Desc) -> None:
    for path, job in QGC_BUILDS.items():
        b = d.job(path, job)
        i = idx(b, lambda s: s.get("name") == "Build")
        start, stop = intoto_record("build/*")
        insert(b, i + 1, stop)
        insert(b, i, INTOTO_INSTALL, start)
    d.note("A", "s21", "в четырёх задачах сборки: in-toto-record до и после шага Build")
    for name in ("daily-release", "github-release", "s3-builds", "s3-latest"):
        p = d.job(PUBLISH, name)
        perms(p, d.wf(PUBLISH), attestations="read")
        insert(p, last_download(p) + 1, verify('"${RUNNER_TEMP}"/publish-set/*'))
    d.note("A", "s31", "в четырёх задачах публикации: gh attestation verify загруженного набора")
    v = d.job(PUBLISH, "verify")
    insert(v, idx(v, by_name("Hand the verified packages")),
           {"name": "Rebuild Linux AppImage", "uses": "./.github/actions/cmake-build"},
           compare('cmp build/QGroundControl-x86_64.AppImage "${RUNNER_TEMP}/publish-set/QGroundControl-x86_64.AppImage"'))
    d.note("A", "s23", "publish.yml:verify: пересборка AppImage и cmp с пакетом из сборки (сборка идёт в других "
                       "процессах, публикация --- по workflow_run)")


PIPELINES = [
    ("EdgeTX/edgetx", {"s21", "s22", "s23", "s31", "s41", "s42", "s43"}, {"A": edgetx_A, "B": edgetx_B}),
    ("meshtastic/firmware", {"s21", "s22", "s23", "s31", "s41"}, {"A": mesh_A, "B": mesh_B}),
    ("mavlink/qgroundcontrol", {"s21", "s23", "s31"}, {"A": qgc_A}),
]


# ------------------------------------------------------------------------------------------ расчёт
def profile(ev: set, ctrl: dict) -> dict:
    conf = (set(ev) & PIPELINE) | OUTSIDE
    w = weights(ctrl)
    lo, hi = scii.bounds_neigh(conf, w)
    lab = scii.labels(conf)
    return {"evidence": sorted(set(ev) & PIPELINE), "c12": ctrl["c12"], "c34": ctrl["c34"],
            "labels": [round(lab[v], 2) for v in ("v1", "v2", "v3", "v4")],
            "R": round(scii.index(conf, w), 2), "bounds": [round(lo, 2), round(hi, 2)],
            "N": scii.decision(conf, w, THETA_STAND), "B": scii.decision(conf, w, THETA_STAND_BOX, box=True)}


def predict(ev0: set, ctrl0: dict, add: set) -> dict:
    c = dict(ctrl0)
    if "s23" in add:
        c["c34"] = 2
    elif "s31" in add:
        c["c34"] = max(c["c34"], 1)
    return profile(set(ev0) | add, c)


def observe(path: Path, name: str) -> tuple:
    res = run_one(path, name)
    p = res["profile"]["all"]
    obs = profile(set(p["evidence"]), p["controls"])
    wfs = load_repo(path)
    jobs = {j.key: j for w in wfs if not w.callable_only for j in w.jobs}
    why = []
    for k in [k for k in res["target_jobs"] if k in res["lineage"]]:
        f = job_facts(jobs[k])
        names = [s.name or (s.uses.raw if s.uses else (s.run or "")[:40]) for s in jobs[k].steps]
        fp = f.first_publish_step
        if not f.downloads_art:
            why.append(f"{k.split('/')[-1]}: нет загрузки артефакта запуска (R4)")
        elif not (f.first_download_step < min(f.verify_bound_step, f.compare_strict_step) < fp):
            why.append(f"{k.split('/')[-1]}: первая публикация «{names[fp] if fp < len(names) else '?'}» "
                       f"(шаг {fp}) раньше проверки (R5)")
    ev = res["evidence"]
    dep = sorted({x for c in ("s23",) if c in ev for x in ev[c]["dependent"]})
    return obs, why, dep


def min_add_size(ev: set, ctrl: dict, variant: str, count_control: bool) -> int:
    """Размер наименьшего дополнения (как cigraph.cli.min_addition); при count_control = False добавленные
    s23 и s31 контроль не дают --- правило «все рёбра критические»."""
    import itertools
    from cigraph.cli import ADDABLE
    items = [x for x in ADDABLE if x not in ev] + (["src-verify"] if not ctrl["c12"] else [])
    theta, box = {"N": (THETA_STAND, False), "B": (THETA_STAND_BOX, True)}[variant]
    for size in range(len(items) + 1):
        for add in itertools.combinations(items, size):
            c = dict(ctrl)
            if count_control and "s23" in add:
                c["c34"] = 2
            elif count_control and "s31" in add:
                c["c34"] = max(c["c34"], 1)
            if "src-verify" in add:
                c["c12"] = 1
            if scii.decision(((ev | set(add)) & PIPELINE) | OUTSIDE, weights(c), theta, box=box) == "допуск":
                return size
    return -1


def obstacles() -> list:
    """По всем публикующим конвейерам корпуса: публикации, перед которыми блокирующую проверку нельзя засчитать
    без перестройки (R4: задача не загружает артефакт запуска; R5: публикация раньше загрузки), незакреплённые
    входы сборок линии (R11: пересборка с ними зависима) и влияние засчитывания контроля на Δmin."""
    rows = []
    snap = [l.split("\t") for l in open(ROOT / "corpus" / "data" / "snapshot.tsv", encoding="utf-8") if l.strip()]
    for r in snap:
        name, d = r[0], REPOS / r[0].replace("/", "__")
        if not (d / ".github").exists():
            continue
        res = run_one(d, name)
        if res["category"] != "publish":
            continue
        jobs = {j.key: j for w in load_repo(d) if not w.callable_only for j in w.jobs}
        pubs = [k for k in res["target_jobs"] if k in res["lineage"]]
        no_dl, late = [], []
        for k in pubs:
            f = job_facts(jobs[k])
            if not f.downloads_art:
                no_dl.append(k.split("/")[-1])
            elif not f.first_download_step < f.first_publish_step:
                late.append(k.split("/")[-1])
        unp = set()
        for b in res["build_jobs"]:
            if b in res["lineage"]:
                f = job_facts(jobs[b])
                unp |= ({x.raw for x in f.third_party if not x.pinned and not x.platform} |
                        {i for i, ok in f.containers if not ok} | {u for u, ok in f.downloads if not ok})
        p = res["profile"]["all"]
        ev, ctrl = set(p["evidence"]), p["controls"]
        rows.append([name, len(pubs), ", ".join(no_dl) or "—", ", ".join(late) or "—", len(unp),
                     min_add_size(ev, ctrl, "N", True), min_add_size(ev, ctrl, "N", False),
                     min_add_size(ev, ctrl, "B", True), min_add_size(ev, ctrl, "B", False)])
    return rows


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--keep", action="store_true", help="сохранить изменённые описания в experiments/closure/cases/")
    a = ap.parse_args(argv)
    rows, out = [], {}
    tmp = Path(tempfile.mkdtemp())
    for name, add, levels in PIPELINES:
        base = REPOS / name.replace("/", "__")
        p0 = run_one(base, name)["profile"]["all"]
        ev0, c0 = set(p0["evidence"]), p0["controls"]
        pred = predict(ev0, c0, add)
        out[name] = {"add": sorted(add), "base": profile(ev0, c0), "predicted": pred, "levels": {}}
        for lv, fn in levels.items():
            d = Desc(name)
            fn(d)
            dest = (HERE / "cases" / name.replace("/", "__") / lv) if a.keep else (tmp / name.replace("/", "__") / lv)
            if dest.exists():
                shutil.rmtree(dest)
            d.write(dest)
            obs, why, dep = observe(dest, name)
            missing = sorted(set(pred["evidence"]) - set(obs["evidence"]))
            same = all(obs[k] == pred[k] for k in ("evidence", "c12", "c34", "labels", "R", "bounds", "N"))
            out[name]["levels"][lv] = {"observed": obs, "changes": d.changes, "not_counted": why,
                                       "missing_evidence": missing, "s23_dependent": dep, "matches_prediction": same}
            rows.append([name, lv, ", ".join(sorted(add)), sum(1 for c in d.changes if c[0] == "B"),
                         ", ".join(obs["evidence"]), ", ".join(missing) or "—", obs["c34"], pred["c34"],
                         "; ".join(map(str, obs["labels"])), f"{obs['R']} ({obs['bounds'][0]}–{obs['bounds'][1]})",
                         f"{pred['R']} ({pred['bounds'][0]}–{pred['bounds'][1]})", obs["N"], pred["N"],
                         "да" if same else "нет", "; ".join(why + dep) or "—"])
    shutil.rmtree(tmp, ignore_errors=True)
    head = ["конвейер", "уровень", "дополнение (табл. 3)", "перестроек", "найденные свидетельства", "не найдены",
            "C34", "C34 модели", "метки v1–v4", "R̄ (границы)", "R̄ модели", "решение", "решение модели",
            "совпало с моделью", "почему контроль не засчитан"]
    with open(HERE / "closure.tsv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(head)
        w.writerows(rows)
    (HERE / "closure.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    for r in rows:
        print(f"{r[0]:24} {r[1]}: C34 {r[6]} (модель {r[7]}), R̄ {r[9]} (модель {r[10]}), {r[11]} (модель {r[12]}); "
              f"не найдены: {r[5]}")
    ob = obstacles()
    with open(HERE / "obstacles.tsv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(["конвейер", "публикаций", "без загрузки артефакта запуска (R4)", "публикация раньше загрузки (R5)",
                    "незакреплённых входов сборок (R11)", "Δmin U=N", "Δmin U=N без контроля", "Δmin U=B",
                    "Δmin U=B без контроля"])
        w.writerows(ob)
    blocked = [r for r in ob if r[2] != "—" or r[3] != "—"]
    for v, a, b in (("N", 5, 6), ("B", 7, 8)):
        dep = [r for r in ob if r[a] != r[b]]
        print(f"U = {v}: засчитанный контроль меняет Δmin у {len(dep)} из {len(ob)}, из них с препятствием R4/R5 "
              f"{sum(1 for r in dep if r in blocked)}")
    print(f"препятствие R4/R5 хотя бы у одной публикации: {len(blocked)} из {len(ob)}; без препятствий, но с "
          f"незакреплёнными входами сборок: {sum(1 for r in ob if r not in blocked and r[4])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
