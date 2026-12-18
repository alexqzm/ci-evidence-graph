"""Тесты анализатора: формулы индекса, разбор описаний, правила вывода свидетельств и рёбер."""
from pathlib import Path
import textwrap

import pytest

from cigraph import rules, scii
from cigraph.analyze import analyze_repo, edge_class, job_facts
from cigraph.workflow import load_repo, parse_ref

FULL = set(scii.ALPHA)


# ----------------------------------------------------------------- индекс (гл. 2 и 4 диссертации)
@pytest.mark.parametrize("missing,refuted,R,lo,hi,dec", [
    ({"s14", "s24", "s54"}, set(), 0.801, 0.776, 0.838, "допуск"),
    ({"s14", "s24", "s54", "s12", "s13"}, set(), 0.594, 0.517, 0.708, "отказ"),
    ({"s14", "s24", "s54", "s42"}, {"s42"}, 0.180, 0.0, 0.45, "отказ"),
    ({"s14", "s24", "s54", "s42"}, set(), 0.553, 0.466, 0.683, "запрос свидетельств"),
])
def test_demo_scenarios(missing, refuted, R, lo, hi, dec):
    conf = FULL - missing
    assert round(scii.index(conf, scii.DEMO_W, refuted), 3) == R
    a, b = scii.bounds_neigh(conf, scii.DEMO_W, refuted)
    assert (round(a, 3), round(b, 3)) == (lo, hi)
    assert scii.decision(conf, scii.DEMO_W, 0.75, refuted) == dec


def test_box_bounds_and_stand_reference():
    sc1 = FULL - {"s14", "s24", "s54"}
    assert [round(x, 3) for x in scii.bounds_box(sc1, scii.DEMO_W)] == [0.729, 0.874]
    b1 = FULL - {"s11", "s12", "s54"}
    assert round(scii.index(b1, scii.DEMO_W), 3) == 0.577
    assert round(scii.bounds_neigh(b1, scii.DEMO_W)[0], 4) == 0.4968
    # путь CI стенда (п. 4.4.4): подтверждены s22, s52, s53
    assert round(scii.index({"s22", "s52", "s53"}, scii.DEMO_W), 3) == 0.100


def test_edge_class_scale():
    assert [edge_class(1, 0), edge_class(1, 1), edge_class(1, 2), edge_class(0, 2)] == [3, 2, 1, 0]


def test_monotone_in_weights():
    conf = FULL - {"s24"}
    lo = dict(scii.DEMO_W, e34=1.0)
    assert scii.index(conf, lo) <= scii.index(conf, scii.DEMO_W)


# ----------------------------------------------------------------- разбор описаний
def test_parse_ref():
    assert parse_ref("actions/checkout@" + "a" * 40).pinned
    assert not parse_ref("actions/checkout@v4").pinned
    assert parse_ref("actions/checkout@v4").platform
    assert parse_ref("docker://alpine@sha256:" + "b" * 64).pinned
    assert parse_ref("./.github/actions/x").kind == "local"
    assert parse_ref("org/repo/.github/workflows/r.yml@v1").kind == "reusable"
    r = parse_ref("$/.github/actions/x")                 # тот же репозиторий, исполняемый коммит
    assert r.kind == "local" and r.pinned and r.name == "./.github/actions/x"


def test_self_repository_composite_is_inlined(tmp_path):
    action = """
    runs:
      using: composite
      steps:
        - run: cosign sign-blob --yes fw.bin --bundle fw.sig
          shell: bash
    """
    text = RELEASE.replace("- run: cosign sign-blob --yes fw.bin --bundle fw.sig", "- uses: $/.github/actions/sign")
    root = make_repo(tmp_path, {".github/workflows/release.yml": text, ".github/actions/sign/action.yml": action})
    r = analyze_repo("t", load_repo(root))
    assert "s42" in r.evidence                                   # подпись найдена в подставленном составном действии
    assert not any("$/" in d for d in r.evidence["s42"]["dependent"])   # своё действие не считается сторонним


def make_repo(tmp_path: Path, files: dict) -> Path:
    for name, text in files.items():
        p = tmp_path / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(textwrap.dedent(text), encoding="utf-8")
    return tmp_path


RELEASE = """
on:
  push:
    tags: ['v*']
permissions: {contents: read}
jobs:
  build:
    runs-on: ubuntu-latest
    permissions: {contents: read, id-token: write, attestations: write}
    steps:
      - uses: actions/checkout@v4
      - run: make firmware
      - uses: actions/attest-build-provenance@v2
        with: {subject-path: out/fw.bin}
      - uses: actions/upload-artifact@v4
        with: {name: fw, path: out}
  release:
    needs: build
    runs-on: ubuntu-latest
    permissions: {contents: write}
    steps:
      - uses: actions/download-artifact@v4
        with: {name: fw}
      - run: cosign sign-blob --yes fw.bin --bundle fw.sig
      - uses: softprops/action-gh-release@v2
        with: {files: fw.bin}
"""


def test_release_lineage_and_evidence(tmp_path):
    root = make_repo(tmp_path, {".github/workflows/release.yml": RELEASE})
    r = analyze_repo("t", load_repo(root))
    assert r.category == "publish"
    assert {k.split(":")[-1] for k in r.lineage} == {"build", "release"}
    assert {"s22", "s42"} <= set(r.evidence) and "s32" not in r.evidence   # права GITHUB_TOKEN не дают s32
    assert r.hygiene["perm_release_write_only_publish"]
    assert all(r.edges[e]["class"] == 3 for e in ("e12", "e23", "e34", "e45"))
    assert not r.evidence["s22"]["dependent"]          # платформенные действия не делают свидетельство зависимым


def test_dependent_signature_and_digest_check(tmp_path):
    text = RELEASE.replace("cosign sign-blob --yes fw.bin --bundle fw.sig",
                           "gh attestation verify fw.bin -R o/r && cosign sign-blob --yes fw.bin")
    text = text.replace("- uses: softprops/action-gh-release@v2", "- uses: thirdparty/sign-action@v1\n      - uses: softprops/action-gh-release@v2")
    root = make_repo(tmp_path, {".github/workflows/release.yml": text})
    r = analyze_repo("t", load_repo(root))
    assert "s31" in r.evidence and r.edges["e34"]["class"] == 2
    assert r.evidence["s42"]["dependent"]               # незакреплённое стороннее действие в задаче подписи


LOCK = """
# This file is machine-generated by `gh actions-lock`.
version: 'v0.0.3'
workflows:
    '.github/workflows/release.yml':
        - 'actions/checkout@v4'
        - 'thirdparty/kit@v1'
        - 'softprops/action-gh-release@v2'
    '.github/workflows/other.yml': []
dependencies:
    'actions/checkout@v4':
        ref: 'v4'
        commit: 'sha1-{c}'
    'thirdparty/kit@v1':
        ref: 'v1'
        commit: 'sha1-{c}'
    'softprops/action-gh-release@v2':
        ref: 'v2'
        commit: 'sha1-{c}'
""".replace("{c}", "c" * 40)


def test_lockfile_pins_tag_references(tmp_path):
    # подкаталог действия (thirdparty/kit/sign) записан в lock-файле как репозиторий (thirdparty/kit@v1)
    text = RELEASE.replace("- uses: softprops/action-gh-release@v2",
                           "- uses: thirdparty/kit/sign@v1\n      - uses: softprops/action-gh-release@v2")
    root = make_repo(tmp_path, {".github/workflows/release.yml": text, ".github/workflows/actions.lock": LOCK})
    wfs = load_repo(root)
    refs = {s.uses.raw: s.uses for j in wfs[0].jobs for s in j.steps if s.uses}
    assert refs["thirdparty/kit/sign@v1"].pinned and refs["thirdparty/kit/sign@v1"].locked
    assert refs["softprops/action-gh-release@v2"].locked and wfs[0].lock
    assert not refs["actions/upload-artifact@v4"].pinned          # нет в lock-файле: остаётся тегом
    r = analyze_repo("t", wfs)
    assert not r.evidence["s42"]["dependent"]                     # подпись не зависит: сторонний код записан с коммитом
    assert r.inputs["third_party_locked"] == 3 and r.hygiene["lock_workflows"] == 1


def test_lockfile_ignored_for_workflow_not_onboarded(tmp_path):
    lock = LOCK.replace("'.github/workflows/release.yml'", "'.github/workflows/nightly.yml'")
    text = RELEASE.replace("- uses: softprops/action-gh-release@v2",
                           "- uses: thirdparty/kit/sign@v1\n      - uses: softprops/action-gh-release@v2")
    root = make_repo(tmp_path, {".github/workflows/release.yml": text, ".github/workflows/actions.lock": lock})
    r = analyze_repo("t", load_repo(root))
    assert r.evidence["s42"]["dependent"]                         # процесс не подключён к lock-файлу
    assert r.inputs["third_party_locked"] == 0


def test_lockfile_without_commit_or_unreadable(tmp_path):
    lock = LOCK.replace("commit: 'sha1-" + "c" * 40 + "'", "commit: ''")
    text = RELEASE.replace("- uses: softprops/action-gh-release@v2",
                           "- uses: thirdparty/kit/sign@v1\n      - uses: softprops/action-gh-release@v2")
    root = make_repo(tmp_path, {".github/workflows/release.yml": text, ".github/workflows/actions.lock": lock})
    assert analyze_repo("t", load_repo(root)).evidence["s42"]["dependent"]   # запись без коммита не закрепляет
    (root / ".github/workflows/actions.lock").write_text("workflows: [", encoding="utf-8")
    wfs = load_repo(root)
    assert any(e.startswith("actions.lock") for e in wfs[0].errors)
    assert analyze_repo("t", wfs).evidence["s42"]["dependent"]


def test_rebuild_comparison_and_shared_input(tmp_path):
    text = """
    on: {workflow_dispatch: {}}
    permissions: {contents: read}
    jobs:
      build:
        runs-on: ubuntu-latest
        steps:
          - uses: vendor/toolchain@v3
          - run: make
          - uses: actions/upload-artifact@v4
            with: {name: a}
      rebuild:
        runs-on: ubuntu-latest
        steps:
          - uses: vendor/toolchain@v3
          - run: make
          - uses: actions/upload-artifact@v4
            with: {name: b}
      compare:
        needs: [build, rebuild]
        runs-on: ubuntu-latest
        steps:
          - uses: actions/download-artifact@v4
          - run: cmp a/fw.bin b/fw.bin
          - uses: softprops/action-gh-release@v2
    """
    root = make_repo(tmp_path, {".github/workflows/w.yml": text})
    r = analyze_repo("t", load_repo(root))
    assert "s23" in r.evidence
    assert r.evidence["s23"]["dependent"]               # общий незакреплённый вход двух сборок
    # обе копии прошли через хранилище артефактов и могут быть заменены одинаково: контроля нет (решение 4)
    assert r.edges["e34"]["class"] == 3 and r.edges_t7["e34"]["class"] == 3


def test_command_position_and_attest_variants(tmp_path):
    assert rules.command_evidence('echo "clang-tidy=$(x)"') == set()
    assert rules.command_evidence("sudo apt-get install -y cppcheck") == set()
    assert rules.command_evidence("python3 -m pytest -q") == {"s43"}
    text = """
    on: {release: {types: [published]}}
    jobs:
      b:
        runs-on: ubuntu-latest
        steps:
          - run: west build -b nrf52840dk app && imgtool sign --key k.pem in.bin out.bin
          - uses: actions/attest@v4
            with: {subject-path: out.bin}
          - uses: actions/attest@v4
            with: {subject-path: out.bin, sbom-path: sbom.json}
          - run: gh release upload v1 out.bin
    """
    root = make_repo(tmp_path, {".github/workflows/w.yml": text})
    r = analyze_repo("t", load_repo(root))
    assert {"s22", "s41"} <= set(r.evidence) and "s51" not in r.evidence   # s51 - вне описания
    assert r.hygiene["device_sign_jobs"] and r.edges["e45"]["class"] == 3


def test_docs_and_containers_are_not_releases(tmp_path):
    text = """
    on: {push: {branches: [main]}}
    jobs:
      docs:
        runs-on: ubuntu-latest
        steps:
          - run: make html && aws s3 sync build/html s3://bucket/docs
      image:
        runs-on: ubuntu-latest
        steps:
          - uses: docker/build-push-action@v6
            with: {push: true}
    """
    root = make_repo(tmp_path, {".github/workflows/w.yml": text})
    assert analyze_repo("t", load_repo(root)).category != "publish"


def test_reusable_and_composite_inlining(tmp_path):
    files = {
        ".github/workflows/caller.yml": """
        on: {push: {tags: ['v*']}}
        jobs:
          call:
            uses: ./.github/workflows/rel.yml
        """,
        ".github/workflows/rel.yml": """
        on: {workflow_call: {}}
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - uses: ./.github/actions/pack
              - uses: softprops/action-gh-release@v2
        """,
        ".github/actions/pack/action.yml": """
        runs:
          using: composite
          steps:
            - run: make && minisign -S -s key -m fw.bin
              shell: bash
        """,
    }
    root = make_repo(tmp_path, files)
    r = analyze_repo("t", load_repo(root))
    assert r.category == "publish" and "s42" in r.evidence
    assert r.target_jobs and r.target_jobs[0].startswith(".github/workflows/caller.yml:call/")


def test_cache_poisoning_path(tmp_path):
    files = {
        ".github/workflows/pr.yml": """
        on: pull_request_target
        jobs:
          t:
            runs-on: ubuntu-latest
            steps:
              - uses: actions/checkout@v4
                with: {ref: "${{ github.event.pull_request.head.sha }}"}
              - uses: actions/cache@v4
                with: {path: ~/.cache, key: k}
        """,
        ".github/workflows/rel.yml": RELEASE.replace("      - run: make firmware",
                                                     "      - uses: actions/cache@v4\n        with: {path: ~/.cache, key: k}\n      - run: make firmware"),
    }
    root = make_repo(tmp_path, files)
    r = analyze_repo("t", load_repo(root))
    assert r.hygiene["cache_poisoning_path"] and r.hygiene["pwn_request_jobs"]
    assert any("кэш" in d for d in r.evidence["s22"]["dependent"])


# ----------------------------------------------------------------- проверка на конвейерах автора
VAL = Path(__file__).resolve().parents[1] / "validation"


@pytest.mark.skipif(not (VAL / "scii-gate").exists(), reason="нет снимка репозитория")
def test_stand_ci_workflow():
    r = analyze_repo("scii-gate", load_repo(VAL / "scii-gate"))
    assert {"s22", "s24"} <= set(r.evidence)
    assert r.edges["e12"]["class"] == 3                  # закрепление по коммиту - неизменность, а не подлинность
    assert r.inputs["third_party_unpinned"] == 0 and r.inputs["downloads_unverified"] == 0


@pytest.mark.skipif(not (VAL / "rbpo-pipeline").exists(), reason="нет снимка репозитория")
def test_rbpo_pipeline():
    from cigraph import rules
    # без расширения каталога сверки собственными командами набора не видны
    r0 = analyze_repo("rbpo-pipeline", load_repo(VAL / "rbpo-pipeline"))
    assert {"s13", "s22", "s41"} <= set(r0.evidence) and not {"s23", "s31"} & set(r0.evidence)
    assert r0.edges["e34"]["class"] == 3
    rules.set_org_extension(True)
    try:
        r = analyze_repo("rbpo-pipeline", load_repo(VAL / "rbpo-pipeline"))
    finally:
        rules.set_org_extension(False)
    assert {"s13", "s22", "s23", "s31", "s41"} <= set(r.evidence)
    assert "s42" not in r.evidence
    # сверка и сравнение есть, но не предшествуют выходам конвейера (публикации нет): контроль не засчитан
    assert r.hygiene["strict_checks"]["verify"] and r.edges["e34"]["class"] == 3


def test_narrow_events_by_job_condition():
    from cigraph.workflow import narrow_events
    ev = {"push", "pull_request"}
    assert narrow_events(ev, "github.event_name == 'pull_request'") == {"pull_request"}
    assert narrow_events(ev, "${{ github.event_name != 'pull_request' }}") == {"push"}
    assert narrow_events(ev, "github.event_name == 'push' || inputs.force") == ev


STRICT = """
on: {push: {tags: ['v*']}}
permissions: {contents: read}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
      - uses: actions/upload-artifact@v4
        with: {name: fw}
  release:
    needs: [build]
    runs-on: ubuntu-latest
    permissions: {contents: write}
    steps:
      - uses: actions/download-artifact@v4
        with: {name: fw}
      - CHECK
      - uses: softprops/action-gh-release@v2
"""


@pytest.mark.parametrize("check,cls", [
    ("run: gh attestation verify fw.bin -R o/r", 2),                                  # безусловная сверка: C = 1
    ("{if: \"github.event_name == 'push'\", run: gh attestation verify fw.bin -R o/r}", 3),   # условный шаг
    ("{continue-on-error: true, run: gh attestation verify fw.bin -R o/r}", 3),
    ("run: gh attestation verify fw.bin -R o/r || true", 3),                          # подавлен код возврата
    ("{if: always(), run: gh attestation verify fw.bin -R o/r}", 2),
])
def test_strict_control(tmp_path, check, cls):
    root = make_repo(tmp_path, {".github/workflows/r.yml": STRICT.replace("CHECK", check)})
    r = analyze_repo("t", load_repo(root))
    assert "s31" in r.evidence                           # полный поиск засчитывает свидетельство всегда
    assert r.edges["e34"]["class"] == cls


def test_check_after_publication_is_not_control(tmp_path):
    text = STRICT.replace("      - CHECK\n", "").replace("      - uses: softprops/action-gh-release@v2",
                          "      - uses: softprops/action-gh-release@v2\n      - run: gh attestation verify fw.bin -R o/r")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert "s31" in r.evidence and r.edges["e34"]["class"] == 3


def test_untrusted_workflow_run_is_not_release(tmp_path):
    files = {".github/workflows/ci.yml": """
on: {pull_request: {}, push: {branches: [main]}}
jobs:
  b:
    runs-on: ubuntu-latest
    steps: [{run: make}, {uses: actions/upload-artifact@v4, with: {name: fw}}]
""", ".github/workflows/pr.yml": """
on: {workflow_run: {workflows: [ci.yml], types: [completed]}}
jobs:
  pub:
    if: github.event.workflow_run.event == 'pull_request'
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with: {run-id: "${{ github.event.workflow_run.id }}"}
      - run: gh release create pr-1 fw.bin --repo o/test-builds
"""}
    r = analyze_repo("t", load_repo(make_repo(tmp_path, files)))
    assert r.category != "publish" and r.hygiene["untrusted_wfrun_publish"]


def test_key_only_signature_is_marked(tmp_path):
    text = RELEASE.replace("cosign sign-blob --yes fw.bin --bundle fw.sig", "./tools/release.sh ${{ secrets.GPG_KEY }}")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/release.yml": text})))
    assert "s42" in r.evidence and r.evidence["s42"]["key_only"]


# ----------------------------------------------------------------- решение 1: условия публикации (план R1, N8, N9)
PUB_COND = STRICT.replace("      - CHECK\n", "      - run: gh attestation verify fw.bin -R o/r\n")


@pytest.mark.parametrize("cond,cls", [
    ("", 2),                                                          # без условия: неявное success()
    ("if: success()", 2),
    ("if: \"${{ success() && startsWith(github.ref, 'refs/tags/') }}\"", 2),
    ("if: \"startsWith(github.ref, 'refs/tags/')\"", 2),              # без функций состояния
    ("if: always()", 3),                                              # N8
    ("if: ${{ always() }}", 3),
    ("if: failure()", 3),
    ("if: \"!cancelled()\"", 3),
    ("if: \"success() || github.event_name == 'workflow_dispatch'\"", 3),
    ("if: \"always() && steps.v.outcome == 'success'\"", 3),          # блокирует, но не засчитывается (консервативно)
])
def test_publication_step_condition(tmp_path, cond, cls):
    pub = "      - uses: softprops/action-gh-release@v2"
    text = PUB_COND.replace(pub, f"      - {cond}\n        uses: softprops/action-gh-release@v2" if cond else pub)
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == cls


def test_publication_by_command_after_failure(tmp_path):
    pub = "      - uses: softprops/action-gh-release@v2"
    text = PUB_COND.replace(pub, "      - if: always()\n        run: gh release create v1 fw.bin")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.category == "publish" and r.edges["e34"]["class"] == 3


SEPARATE = """
on: {push: {tags: ['v*']}}
permissions: {contents: read}
jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - run: make
      - uses: actions/upload-artifact@v4
        with: {name: fw}
  verify:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with: {name: fw}
      - run: gh attestation verify fw.bin -R o/r
  MID
  release:
    needs: [build, NEED]
    JOBCOND
    runs-on: ubuntu-latest
    permissions: {contents: write}
    steps:
      - uses: actions/download-artifact@v4
        with: {name: fw}
      - uses: softprops/action-gh-release@v2
"""


@pytest.mark.parametrize("jobcond,cls", [
    ("", 3),                                                          # P4: между задачами артефакт можно заменить
    ("if: success()", 3),
    ("if: \"needs.verify.result == 'success'\"", 3),
    ("if: always()", 3),                                              # N9
    ("if: \"!cancelled()\"", 3),
])
def test_check_in_separate_job_is_not_control(tmp_path, jobcond, cls):
    text = SEPARATE.replace("  MID\n", "").replace("NEED", "verify").replace("    JOBCOND\n", f"    {jobcond}\n" if jobcond else "")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == cls


def test_intermediate_job_with_always_is_not_control(tmp_path):
    """B1: между проверкой и публикацией задача с always(); консервативно не засчитывается."""
    mid = ("  pack:\n    needs: verify\n    if: always()\n    runs-on: ubuntu-latest\n"
           "    steps:\n      - run: echo pack\n")
    text = SEPARATE.replace("  MID\n", mid).replace("NEED", "pack").replace("    JOBCOND\n", "")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == 3


def test_composite_publication_called_with_always(tmp_path):
    """Условие и continue-on-error шага, вызывающего локальное составное действие, переходят на его шаги."""
    files = {
        ".github/workflows/r.yml": PUB_COND.replace(
            "      - uses: softprops/action-gh-release@v2", "      - if: always()\n        uses: ./.github/actions/pub"),
        ".github/actions/pub/action.yml": """
        runs:
          using: composite
          steps:
            - run: gh release create v1 fw.bin
              shell: bash
        """,
    }
    r = analyze_repo("t", load_repo(make_repo(tmp_path, files)))
    assert r.category == "publish" and r.edges["e34"]["class"] == 3
    files[".github/workflows/r.yml"] = PUB_COND.replace(
        "      - run: gh attestation verify fw.bin -R o/r", "      - continue-on-error: true\n        uses: ./.github/actions/chk").replace(
        "      - uses: softprops/action-gh-release@v2", "      - uses: softprops/action-gh-release@v2")
    files[".github/actions/chk/action.yml"] = """
        runs:
          using: composite
          steps:
            - run: gh attestation verify fw.bin -R o/r
              shell: bash
        """
    r = analyze_repo("t", load_repo(make_repo(tmp_path, files)))
    assert r.edges["e34"]["class"] == 3


@pytest.mark.parametrize("cond,ok", [
    ("", True), ("success()", True), ("${{ success() }}", True), ("(success()) && github.ref == 'x'", True),
    ("github.event_name == 'push'", True), ("always()", False), ("${{ !cancelled() }}", False),
    ("failure() || success()", False), ("success() || inputs.force", False), ("!failure()", False),
    ("always() && success()", True), ("(success() && a) && b", True), ("contains(x, 'always()')", True),
])
def test_implies_success(cond, ok):
    assert rules.implies_success(cond) is ok


def test_reusable_call_condition_reaches_called_jobs(tmp_path):
    """Условие задачи, вызывающей локальный повторно используемый процесс, переходит на его задачи;
    проверка в самой задаче публикации засчитывается независимо от условия вызова."""
    files = {
        ".github/workflows/r.yml": """
        on: {push: {tags: ['v*']}}
        jobs:
          build:
            runs-on: ubuntu-latest
            steps:
              - run: make
              - uses: actions/upload-artifact@v4
                with: {name: fw}
          call:
            needs: build
            if: always()
            uses: ./.github/workflows/pub.yml
        """,
        ".github/workflows/pub.yml": """
        on: {workflow_call: {}}
        jobs:
          pub:
            runs-on: ubuntu-latest
            permissions: {contents: write}
            steps:
              - uses: actions/download-artifact@v4
                with: {name: fw}
              - run: gh attestation verify fw.bin -R o/r
              - uses: softprops/action-gh-release@v2
        """}
    root = make_repo(tmp_path, files)
    sub = [j for w in load_repo(root) for j in w.jobs if j.key.endswith("call/pub")]
    assert sub and "always()" in sub[0].if_
    r = analyze_repo("t", load_repo(root))
    assert r.category == "publish" and r.edges["e34"]["class"] == 2


# ----------------------------------------------------------------- решение 4: эталон проверки вне хранилища артефактов
ONE_BUILD = textwrap.dedent("""
on: {push: {tags: ['v*']}}
permissions: {contents: write}
jobs:
  build:
    runs-on: ubuntu-latest
    outputs: {digest: "${{ steps.h.outputs.digest }}"}
    steps:
      - uses: actions/checkout@v4
      - run: make firmware.bin
      - id: h
        run: echo "digest=$(sha256sum firmware.bin | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@v4
        with: {name: firmware, path: firmware.bin}
  publish:
    needs: build
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
        with: {name: firmware}
      CHECK
      - run: gh release create "$GITHUB_REF_NAME" firmware.bin --draft
""")

DIGEST_ENV = ('- env: {DIGEST: "${{ needs.build.outputs.digest }}"}\n'
              '        run: echo "$DIGEST  firmware.bin" | sha256sum -c -')


@pytest.mark.parametrize("check,cls", [
    (DIGEST_ENV, 2),                                                                     # P1
    ('- run: echo "${{ needs.build.outputs.digest }}  firmware.bin" | sha256sum -c -', 2),
    ("- run: sha256sum -c firmware.bin.sha256", 3),                                      # A5: эталон из хранилища
    ("- run: gh attestation verify firmware.bin -R o/r", 2),                             # P2
    ("- run: cosign verify-blob --key cosign.pub --bundle fw.bundle firmware.bin", 2),
])
def test_reference_outside_artifact_storage(tmp_path, check, cls):
    text = ONE_BUILD.replace("      CHECK", "      " + check)
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert "s31" in r.evidence and r.edges["e34"]["class"] == cls


def test_check_before_download_is_not_control(tmp_path):
    text = ONE_BUILD.replace("      CHECK\n", "").replace(
        "      - uses: actions/download-artifact@v4", "      - run: gh attestation verify firmware.bin -R o/r\n"
                                                      "      - uses: actions/download-artifact@v4")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == 3


DOWNLOAD = "- uses: actions/download-artifact@v4\n        with: {name: firmware}"


def test_check_before_last_download_is_not_control(tmp_path):
    # алгоритм 2, шаг 3: d --- последняя загрузка до публикации; повторная загрузка после сверки заменяет сверенный файл
    text = ONE_BUILD.replace("      CHECK", "      " + DIGEST_ENV + "\n      " + DOWNLOAD)
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == 3


def test_check_repeated_after_last_download_is_control(tmp_path):
    text = ONE_BUILD.replace("      CHECK", "      " + DIGEST_ENV + "\n      " + DOWNLOAD + "\n      " + DIGEST_ENV)
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == 2


def test_every_check_between_download_and_publication_counts(tmp_path):
    # алгоритм 2, шаг 4: учитывается каждая проверка между d и k, а не только первая проверка задачи
    text = ONE_BUILD.replace("      CHECK", "      " + DIGEST_ENV).replace(
        "      - uses: actions/download-artifact@v4", "      - run: gh attestation verify firmware.bin -R o/r\n"
                                                      "      - uses: actions/download-artifact@v4")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == 2


TWO_BUILDS = textwrap.dedent("""
on: {push: {tags: ['v*']}}
permissions: {contents: write}
jobs:
  build-a:
    runs-on: ubuntu-latest
    outputs: {digest: "${{ steps.h.outputs.digest }}"}
    steps:
      - uses: actions/checkout@v4
      INPUT
      - run: make firmware.bin
      - id: h
        run: echo "digest=$(sha256sum firmware.bin | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@v4
        with: {name: fw-a, path: firmware.bin}
  build-b:
    runs-on: ubuntu-latest
    outputs: {digest: "${{ steps.h.outputs.digest }}"}
    steps:
      - uses: actions/checkout@v4
      INPUT
      - run: make firmware.bin
      - id: h
        run: echo "digest=$(sha256sum firmware.bin | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@v4
        with: {name: fw-b, path: firmware.bin}
  publish:
    needs: [build-a, build-b]
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      CHECK
      - run: gh release create "$GITHUB_REF_NAME" fw-a/firmware.bin --draft
""")
BOUND = ('- run: |\n'
         '          echo "${{ needs.build-a.outputs.digest }}  fw-a/firmware.bin" | sha256sum -c -\n'
         '          echo "${{ needs.build-b.outputs.digest }}  fw-b/firmware.bin" | sha256sum -c -')
CMP = "- run: cmp fw-a/firmware.bin fw-b/firmware.bin"


@pytest.mark.parametrize("inp,check,cls,cls_t7,dep", [
    ("", CMP, 3, 3, False),                                                # бывший P3: обе копии из хранилища
    ("", BOUND + "\n      " + CMP, 1, 1, False),                         # P3b: обе сверены с дайджестами
    ("- uses: vendor/toolchain@v3", BOUND + "\n      " + CMP, 2, 2, True),   # B7: зависимые сборки
    ("", "- run: sha256sum -c fw-a/SHA256SUMS && sha256sum -c fw-b/SHA256SUMS", 3, 3, False),
    # сверки с дайджестами до повторной загрузки не привязывают сравниваемые копии (алгоритм 2, шаги 3 и 4)
    ("", BOUND + "\n      - uses: actions/download-artifact@v4\n      " + CMP, 3, 3, False),
])
def test_two_build_comparison(tmp_path, inp, check, cls, cls_t7, dep):
    text = TWO_BUILDS.replace("      INPUT\n", ("      " + inp + "\n") if inp else "").replace("      CHECK", "      " + check)
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert "s23" in r.evidence and bool(r.evidence["s23"]["dependent"]) is dep   # действия платформы не общий вход
    assert r.edges["e34"]["class"] == cls and r.edges_t7["e34"]["class"] == cls_t7


@pytest.mark.parametrize("inp,cmd,cls,cls_t7", [
    ("", "cmp firmware.bin dl/firmware.bin", 1, 1),                               # P3a: пересборка в задаче публикации
    ("", "diff -q firmware.bin dl/firmware.bin", 1, 1),
    ("- uses: vendor/toolchain@v3", "cmp firmware.bin dl/firmware.bin", 2, 3),     # зависимые сборки: не больше C = 1
])
def test_rebuild_in_publication_job(tmp_path, inp, cmd, cls, cls_t7):
    extra = ("      " + inp + "\n") if inp else ""
    text = ONE_BUILD.replace("      - uses: actions/checkout@v4\n", "      - uses: actions/checkout@v4\n" + extra, 1)
    text = text.replace("      - uses: actions/download-artifact@v4\n        with: {name: firmware}\n      CHECK",
                        "      - uses: actions/checkout@v4\n" + extra + "      - run: make firmware.bin\n"
                        "      - uses: actions/download-artifact@v4\n        with: {name: firmware, path: dl}\n"
                        "      - run: " + cmd)
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert "s23" in r.evidence
    assert r.edges["e34"]["class"] == cls and r.edges_t7["e34"]["class"] == cls_t7


def test_two_uploads_of_one_build_is_not_control(tmp_path):
    """B6: две выгрузки результата одной сборки --- независимого эталона нет."""
    text = ONE_BUILD.replace("      - uses: actions/upload-artifact@v4\n        with: {name: firmware, path: firmware.bin}",
                             "      - uses: actions/upload-artifact@v4\n        with: {name: fw-1, path: firmware.bin}\n"
                             "      - uses: actions/upload-artifact@v4\n        with: {name: fw-2, path: firmware.bin}")
    text = text.replace("      - uses: actions/download-artifact@v4\n        with: {name: firmware}\n      CHECK",
                        "      - uses: actions/download-artifact@v4\n      - run: cmp fw-1/firmware.bin fw-2/firmware.bin")
    r = analyze_repo("t", load_repo(make_repo(tmp_path, {".github/workflows/r.yml": text})))
    assert "s23" not in r.evidence and r.edges["e34"]["class"] == 3


# --------------------------------------------------------------------------- R12--R16 (версия 0.5.0)
SUMS = "sha256sum -c SHA256SUMS"


@pytest.mark.parametrize("run,errexit,pipefail,ok", [
    (f"{SUMS} | tee verify.log", True, False, False),                       # R12: конвейер без pipefail (A1a)
    (f"{SUMS} | tee verify.log", True, True, True),                         # shell: bash = bash -eo pipefail (A1b)
    (f"set -o pipefail\n{SUMS} | tee verify.log", True, False, True),
    (f'echo "$SUM  fw.bin" | {SUMS.split(" -c")[0]} -c -', True, False, True),  # проверка --- последняя команда конвейера
    (f"{SUMS} && echo ok\necho done", True, False, False),                  # R13: && не последней командой (A2)
    (f"echo start\n{SUMS} && echo ok", True, False, True),                  # && в последней команде сценария
    (f"cd dist && {SUMS}", True, False, True),                              # проверка --- последний элемент списка
    (f"{SUMS} || exit 1\necho done", True, False, True),
    (f"{SUMS} || exit\necho done", True, False, True),
    (f'{SUMS} || {{ echo "::error::mismatch"; exit 1; }}\necho done', True, False, True),
    (f"{SUMS} || echo mismatch", True, False, False),                       # R3
    (f'if ! {SUMS}; then echo "::warning::mismatch"; fi', True, False, False),  # R14: условие без выхода (A3)
    (f"if ! {SUMS}; then echo mismatch; exit 1; fi\necho done", True, False, True),
    (f"if ! {SUMS}\nthen\n  exit 1\nfi", True, False, True),
    (f"if {SUMS}; then echo ok; else echo bad; exit 1; fi", True, False, True),
    (f"if {SUMS}; then echo ok; fi\necho done", True, False, False),
    (f"if {SUMS}; then echo ok; elif true; then echo x; else exit 1; fi", True, False, False),  # ветвь elif без exit
    (f"if {SUMS}; then echo ok; else\n  rc=$?\n  if [ $rc -eq 1 ]; then exit 1; else exit 2; fi\nfi\necho done",
     True, False, True),                                                    # вложенный if: exit на каждом пути
    (f"if {SUMS}; then echo ok; else\n  if [ -n \"$STRICT\" ]; then exit 1; fi\nfi\necho done",
     True, False, False),                                                   # вложенный if без else
    (f"while ! {SUMS}; do sleep 1; done", True, False, False),
    (f"! {SUMS}", True, False, False),
    (f"{SUMS}\necho done", False, False, False),                            # R15: без errexit не последняя (A9)
    (f"echo start\n{SUMS}", False, False, True),
    (f"set -e\n{SUMS}\necho done", False, False, True),
    (f"for f in *.tar.gz; do gh attestation verify \"$f\" -R o/r; done", True, False, True),
    (f"echo '{SUMS} | tee x' > note.txt\n{SUMS}", True, False, True),       # кавычки не разбираются как синтаксис
    (f"{SUMS}  # проверка | tee", True, False, True),                        # комментарий не разбирается
])
def test_strict_line_shell_forms(run, errexit, pipefail, ok):
    from cigraph.analyze import _strict_line
    assert _strict_line(rules.VERIFY_RUN, run, errexit, pipefail) is ok


@pytest.mark.parametrize("shell,runs_on,expected", [
    ("", "ubuntu-latest", (True, False)), ("bash", "ubuntu-latest", (True, True)), ("sh", "ubuntu-latest", (True, False)),
    ("bash {0}", "ubuntu-latest", (False, False)), ("bash -e {0}", "ubuntu-latest", (True, False)),
    ("bash --noprofile --norc -eo pipefail {0}", "ubuntu-latest", (True, True)),
    ("pwsh", "ubuntu-latest", (False, False)), ("", "windows-latest", (False, False)), ("python", "ubuntu-latest", (False, False)),
])
def test_shell_props(shell, runs_on, expected):
    assert rules.shell_props(shell, runs_on) == expected


@pytest.mark.parametrize("check,cls", [
    ("run: gh attestation verify fw.bin -R o/r | tee v.log", 3),                       # R12 (A1a)
    ("{shell: bash, run: gh attestation verify fw.bin -R o/r | tee v.log}", 2),        # A1b
    ("{shell: 'bash {0}', run: \"gh attestation verify fw.bin -R o/r\\necho done\"}", 3),  # R15 (A9)
    ("{shell: pwsh, run: \"gh attestation verify fw.bin -R o/r\\nWrite-Host done\"}", 3),
    ("{shell: pwsh, run: \"Write-Host start\\ngh attestation verify fw.bin -R o/r\"}", 2),
])
def test_strict_control_shell(tmp_path, check, cls):
    root = make_repo(tmp_path, {".github/workflows/r.yml": STRICT.replace("CHECK", check)})
    r = analyze_repo("t", load_repo(root))
    assert r.edges["e34"]["class"] == cls


def test_windows_default_shell(tmp_path):
    text = STRICT.replace("      - CHECK\n", "      - run: |\n          gh attestation verify fw.bin -R o/r\n          echo done\n")
    text = text.replace("    permissions: {contents: write}\n", "    permissions: {contents: write}\n", 1)
    win = text.replace("  release:\n    needs: [build]\n    runs-on: ubuntu-latest", "  release:\n    needs: [build]\n    runs-on: windows-latest")
    assert analyze_repo("t", load_repo(make_repo(tmp_path / "l", {".github/workflows/r.yml": text}))).edges["e34"]["class"] == 2
    assert analyze_repo("t", load_repo(make_repo(tmp_path / "w", {".github/workflows/r.yml": win}))).edges["e34"]["class"] == 3


SIGN_HERE = "      - run: cosign sign-blob --yes --key env://COSIGN_KEY fw.bin --output-signature fw.sig\n"
VERIFY_HERE = "      - run: cosign verify-blob --key cosign.pub --signature fw.sig fw.bin\n"


def test_signature_made_in_same_job_is_not_control(tmp_path):
    # R16 (случай Bazzite): подпись создана той же задачей публикации до проверки
    text = STRICT.replace("      - CHECK\n", SIGN_HERE + VERIFY_HERE)
    r = analyze_repo("t", load_repo(make_repo(tmp_path / "a", {".github/workflows/r.yml": text})))
    assert r.edges["e34"]["class"] == 3
    one = STRICT.replace("      - CHECK\n", "      - run: |\n" + SIGN_HERE.replace("      - run: ", "          ")
                         + VERIFY_HERE.replace("      - run: ", "          "))
    r = analyze_repo("t", load_repo(make_repo(tmp_path / "b", {".github/workflows/r.yml": one})))
    assert r.edges["e34"]["class"] == 3
    # подпись создана задачей сборки, проверяется в задаче публикации: засчитывается
    other = STRICT.replace("      - run: make\n", "      - run: make\n" + SIGN_HERE).replace("      - CHECK\n", VERIFY_HERE)
    r = analyze_repo("t", load_repo(make_repo(tmp_path / "c", {".github/workflows/r.yml": other})))
    assert r.edges["e34"]["class"] == 2
    # подпись после проверки не мешает: проверяется подпись, созданная раньше и в другом месте
    after = STRICT.replace("      - CHECK\n", VERIFY_HERE + SIGN_HERE)
    r = analyze_repo("t", load_repo(make_repo(tmp_path / "d", {".github/workflows/r.yml": after})))
    assert r.edges["e34"]["class"] == 2
