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
    assert {"s22", "s42", "s32"} <= set(r.evidence)
    assert r.edges["e12"]["class"] == 3 and r.edges["e34"]["class"] == 3
    assert not r.evidence["s22"]["dependent"]          # платформенные действия не делают свидетельство зависимым


def test_dependent_signature_and_digest_check(tmp_path):
    text = RELEASE.replace("cosign sign-blob --yes fw.bin --bundle fw.sig",
                           "gh attestation verify fw.bin -R o/r && cosign sign-blob --yes fw.bin")
    text = text.replace("- uses: softprops/action-gh-release@v2", "- uses: thirdparty/sign-action@v1\n      - uses: softprops/action-gh-release@v2")
    root = make_repo(tmp_path, {".github/workflows/release.yml": text})
    r = analyze_repo("t", load_repo(root))
    assert "s31" in r.evidence and r.edges["e34"]["class"] == 2
    assert r.evidence["s42"]["dependent"]               # незакреплённое стороннее действие в задаче подписи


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
    assert r.edges["e34"]["class"] == 1                  # без учёта Т7 пересборка даёт К = 2
    assert r.edges_t7["e34"]["class"] == 3               # зависимая пересборка не даёт К = 2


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
    assert {"s22", "s41", "s51"} <= set(r.evidence)
    assert r.edges["e45"]["class"] == 2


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
    assert r.edges["e12"]["class"] == 2                  # исходный код ArduPilot закреплён по коммиту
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
    assert r.edges["e34"]["class"] == 1


def test_narrow_events_by_job_condition():
    from cigraph.workflow import narrow_events
    ev = {"push", "pull_request"}
    assert narrow_events(ev, "github.event_name == 'pull_request'") == {"pull_request"}
    assert narrow_events(ev, "${{ github.event_name != 'pull_request' }}") == {"push"}
    assert narrow_events(ev, "github.event_name == 'push' || inputs.force") == ev
