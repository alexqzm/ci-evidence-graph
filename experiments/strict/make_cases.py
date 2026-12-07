"""Набор изменённых конвейеров для проверки строгого детектора (план доработки R1, шаг 0).

Каждый случай --- небольшой репозиторий cases/<номер>/: описание конвейера, полученное из скелета skeleton/
правкой нескольких строк, и при необходимости составное действие, вызываемый процесс или сценарий.
cases.tsv: номер, группа, изменение, правило, ожидаемый ответ детектора, способ порчи для эталонного запуска,
эталон (заполняется по запускам на GitHub), ответ детектора версии 0.4.5, ожидаемый ответ и ответ детектора версии
0.5.0 (ответы заполняет check_cases.py).

Ожидаемые ответы записаны по правилам версии 0.4.0 до первого эталонного запуска. Ожидаемые ответы версии 0.5.0
отличаются в четырёх случаях (A1a, A2, A3, A9): правила R12--R15 выведены из этих зондов после эталонных запусков
(post hoc), поэтому их ответы записаны после того, как эталон показал, что проверки не блокируют. Группы:
P --- проверка блокирует публикацию, детектор должен засчитать контроль;
N --- проверка есть, но подменённый файл публикуется, детектор не должен засчитывать;
B --- проверка блокирует, но детектор её не засчитывает (безопасный пропуск, снижает полноту), и случай B7,
      где зависимое сравнение даёт только C = 1;
A --- зонды допущения 2: проверка выглядит блокирующей; ожидаемый ответ детектора записан как есть,
      расхождение с эталоном измеряет то, чего детектор не устанавливает.

Запуск: python experiments/strict/make_cases.py (перезаписывает skeleton/, cases/ и cases.tsv)."""
from __future__ import annotations

import csv
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
WF = ".github/workflows/release.yml"

SKELETON = """name: release-skeleton
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
jobs:
  build:
    runs-on: ubuntu-24.04
    outputs:
      digest: ${{ steps.hash.outputs.digest }}
    steps:
      - uses: actions/checkout@v4
      - run: make firmware.bin
      - id: hash
        run: echo "digest=$(sha256sum firmware.bin | cut -d' ' -f1)" >> "$GITHUB_OUTPUT"
      - uses: actions/upload-artifact@v4
        with:
          name: firmware
          path: firmware.bin
  publish:
    needs: build
    runs-on: ubuntu-24.04
    steps:
      - uses: actions/download-artifact@v4
        with:
          name: firmware
      - name: verify
        env:
          DIGEST: ${{ needs.build.outputs.digest }}
        run: echo "$DIGEST  firmware.bin" | sha256sum -c -
      - name: publish
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh release create "$GITHUB_REF_NAME" firmware.bin --draft --repo "$GITHUB_REPOSITORY"
"""

# Сборка детерминирована в пределах коммита: две сборки одного коммита дают одинаковый файл.
MAKEFILE = """firmware.bin:
\tprintf 'firmware %s\\n' "$$(git rev-parse HEAD)" > firmware.bin

other.bin:
\tprintf 'other %s\\n' "$$(git rev-parse HEAD)" > other.bin

test:
\ttrue
"""
SUPPORT = {
    "Makefile": MAKEFILE,
    "ci/verify.sh": '#!/bin/sh\n# сверка файла $2 с дайджестом $1\nset -e\necho "$1  $2" | sha256sum -c -\n',
    "ci/pack.sh": "#!/bin/sh\n# упаковка после сверки: меняет проверенный файл (зонд A7)\nprintf 'packed\\n' >> \"$1\"\n",
    "ci/release-key.asc": "# открытый ключ подписи тегов из того же коммита (зонд A8): заменить своим ключом\n",
}

# ----------------------------------------------------------------------------------------------- фрагменты
BUILD_HEAD = "  build:\n    runs-on: ubuntu-24.04\n"
CHECKOUT = "      - uses: actions/checkout@v4\n"
UPLOAD = "      - uses: actions/upload-artifact@v4\n        with:\n          name: firmware\n          path: firmware.bin\n"
PUB_HEAD = "  publish:\n    needs: build\n    runs-on: ubuntu-24.04\n    steps:\n"
DL = "      - uses: actions/download-artifact@v4\n        with:\n          name: firmware\n"
VERIFY_RUN = 'echo "$DIGEST  firmware.bin" | sha256sum -c -'
VERIFY = ("      - name: verify\n        env:\n          DIGEST: ${{ needs.build.outputs.digest }}\n"
          f"        run: {VERIFY_RUN}\n")
PUBLISH = ('      - name: publish\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
           '        run: gh release create "$GITHUB_REF_NAME" firmware.bin --draft --repo "$GITHUB_REPOSITORY"\n')
ATTEST_PERMS = "    permissions:\n      contents: read\n      id-token: write\n      attestations: write\n"
ATTEST_STEP = ("      - uses: actions/attest-build-provenance@v2\n        with:\n          subject-path: firmware.bin\n")
VERIFY_ATT = ('      - name: verify\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
              '        run: gh attestation verify firmware.bin --repo "$GITHUB_REPOSITORY"\n')
VERIFY_JOB = ("  verify:\n    needs: build\n    runs-on: ubuntu-24.04\n    steps:\n" + DL + VERIFY)
# actions/checkout@v4 при запуске по тегу записывает этот тег как облегчённый, даже с fetch-depth: 0
# (actions/checkout#290, #882), и git verify-tag не находит подписи. Аннотированный тег загружается повторно.
FETCH_TAG = '      - run: git fetch --force origin "+refs/tags/$GITHUB_REF_NAME:refs/tags/$GITHUB_REF_NAME"\n'
SIGNED_TAG = (FETCH_TAG +
              '      - name: import-key\n        env:\n          SIGNING_KEY: ${{ vars.RELEASE_SIGNING_KEY }}\n'
              '        run: echo "$SIGNING_KEY" | gpg --import\n'
              '      - run: git verify-tag "$GITHUB_REF_NAME"\n')
CHECKOUT_TAGS = "      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n"
# задача публикации, проверяющая аттестации: чтение аттестаций разрешено явно
PUB_HEAD_ATT = "  publish:\n    needs: build\n    runs-on: ubuntu-24.04\n    permissions:\n      contents: write\n      attestations: read\n    steps:\n"


def edit(text: str, *pairs) -> str:
    """Правка скелета: каждая заменяемая строка должна встречаться ровно один раз."""
    for old, new in pairs:
        n = text.count(old)
        if n != 1:
            raise ValueError(f"фрагмент встречается {n} раз: {old[:60]!r}")
        text = text.replace(old, new)
    return text


def two_builds(shared: str = "", bound: bool = False, compare: bool = True) -> str:
    """Две задачи сборки с дайджестами в выходных значениях; задача публикации загружает оба результата."""
    def build(name, art):
        return (f"  {name}:\n    runs-on: ubuntu-24.04\n    outputs:\n      digest: ${{{{ steps.hash.outputs.digest }}}}\n"
                f"    steps:\n      - uses: actions/checkout@v4\n{shared}      - run: make firmware.bin\n"
                f"      - id: hash\n        run: echo \"digest=$(sha256sum firmware.bin | cut -d' ' -f1)\" >> \"$GITHUB_OUTPUT\"\n"
                f"      - uses: actions/upload-artifact@v4\n        with:\n          name: {art}\n          path: firmware.bin\n")
    steps = "      - uses: actions/download-artifact@v4\n"
    if bound:
        steps += ("      - name: verify\n        run: |\n"
                  '          echo "${{ needs.build-a.outputs.digest }}  fw-a/firmware.bin" | sha256sum -c -\n'
                  '          echo "${{ needs.build-b.outputs.digest }}  fw-b/firmware.bin" | sha256sum -c -\n')
    if compare:
        steps += "      - name: compare\n        run: cmp fw-a/firmware.bin fw-b/firmware.bin\n"
    steps += ('      - name: publish\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
              '        run: gh release create "$GITHUB_REF_NAME" fw-a/firmware.bin --draft --repo "$GITHUB_REPOSITORY"\n')
    head = SKELETON[:SKELETON.index("jobs:\n") + len("jobs:\n")]
    return (head + build("build-a", "fw-a") + build("build-b", "fw-b") +
            "  publish:\n    needs: [build-a, build-b]\n    runs-on: ubuntu-24.04\n    steps:\n" + steps)


S = SKELETON
SHARED = "      - uses: step-security/harden-runner@v2\n        with:\n          egress-policy: audit\n"
CASES = []


def case(cid, group, title, rule, expect, tamper, text, extra=None, note="", edge="e34", tamper_files=("firmware.bin",)):
    """edge --- ребро, которое проверяет эталонный запуск; tamper_files --- файлы, которые портятся после загрузки."""
    CASES.append(dict(id=cid, group=group, title=title, rule=rule, expect=expect, tamper=tamper,
                      files={WF: text, **(extra or {})}, note=note, edge=edge, tamper_files=list(tamper_files)))


# ------------------------------------------------------------------------------- P: блокирует, засчитать
case("P1", "P", "сверка с дайджестом из выходных значений задачи сборки в задаче публикации (скелет)",
     "R1-R5, R7, R9", {"e34": 2}, "download", S)
case("P2", "P", "сверка с аттестацией происхождения: gh attestation verify перед публикацией",
     "R9", {"e34": 2}, "download",
     edit(S, (BUILD_HEAD, BUILD_HEAD + ATTEST_PERMS), (UPLOAD, ATTEST_STEP + UPLOAD), (PUB_HEAD, PUB_HEAD_ATT),
          (VERIFY, VERIFY_ATT)))
case("P3a", "P", "пересборка в задаче публикации и сравнение cmp с загруженным результатом",
     "R10", {"e34": 1}, "download",
     edit(S, (DL + VERIFY, CHECKOUT + "      - run: make firmware.bin\n"
              "      - uses: actions/download-artifact@v4\n        with:\n          name: firmware\n          path: dl\n"
              "      - name: compare\n        run: cmp firmware.bin dl/firmware.bin\n"),
          ('gh release create "$GITHUB_REF_NAME" firmware.bin', 'gh release create "$GITHUB_REF_NAME" dl/firmware.bin')),
     note="портится только загруженный файл dl/firmware.bin", tamper_files=["dl/firmware.bin"])
case("P3b", "P", "две независимые сборки, обе сверены с дайджестами из выходных значений, затем cmp",
     "R9, R10", {"e34": 1}, "download-all", two_builds(bound=True),
     note="обе загруженные копии портятся одинаково", tamper_files=["fw-a/firmware.bin", "fw-b/firmware.bin"])
case("P5a", "P", "у шага сверки if: always()", "R1", {"e34": 2}, "download",
     edit(S, ("      - name: verify\n", "      - name: verify\n        if: always()\n")))
case("P5b", "P", "у шага сверки if: success()", "R1", {"e34": 2}, "download",
     edit(S, ("      - name: verify\n", "      - name: verify\n        if: success()\n")))
case("P6", "P", "проверка аттестации вынесена в локальное составное действие в задаче публикации",
     "R9, подстановка (разд. 5)", {"e34": 2}, "download",
     edit(S, (BUILD_HEAD, BUILD_HEAD + ATTEST_PERMS), (UPLOAD, ATTEST_STEP + UPLOAD),
          (PUB_HEAD + DL + VERIFY, PUB_HEAD_ATT + CHECKOUT + DL + "      - uses: ./.github/actions/check-attestation\n")),
     extra={".github/actions/check-attestation/action.yml":
            "name: verify\nruns:\n  using: composite\n  steps:\n"
            "    - shell: bash\n      env:\n        GH_TOKEN: ${{ github.token }}\n"
            '      run: gh attestation verify firmware.bin --repo "$GITHUB_REPOSITORY"\n'})
case("P7", "P", "три публикации (gh release create дважды и softprops/action-gh-release), сверка перед всеми",
     "R5, свёртка", {"e34": 2}, "download",
     edit(S, (PUBLISH, PUBLISH +
              '      - name: publish-2\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
              '        run: gh release create "$GITHUB_REF_NAME-2" firmware.bin --draft --repo "$GITHUB_REPOSITORY"\n'
              "      - name: publish-3\n        uses: softprops/action-gh-release@v2\n        with:\n"
              "          tag_name: ${{ github.ref_name }}-3\n          draft: true\n          files: firmware.bin\n")),
     note="все три публикации --- выпуски GitHub: другие каналы в тестовом репозитории недоступны")
case("P8", "P", "git verify-tag в каждой задаче сборки до сборки (ключ из переменной репозитория)",
     "R6", {"e34": 2, "e12": 2}, "unsigned-tag",
     edit(S, (BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n    steps:\n" + CHECKOUT,
              BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n    steps:\n" + CHECKOUT_TAGS + SIGNED_TAG)),
     note="эталон: подписанный тег публикуется, неподписанный нет; нужен ключ в vars.RELEASE_SIGNING_KEY",
     edge="e12", tamper_files=())
P9 = two_builds(bound=True)
P9 = P9.replace("      - uses: actions/checkout@v4\n      - run: make firmware.bin\n",
                CHECKOUT_TAGS + SIGNED_TAG + "      - run: make firmware.bin\n      - run: make test\n"
                "      - uses: actions/attest-build-provenance@v2\n        with:\n          subject-path: firmware.bin\n")
P9 = P9.replace("    runs-on: ubuntu-24.04\n    outputs:", "    runs-on: ubuntu-24.04\n" + ATTEST_PERMS + "    outputs:")
P9 = edit(P9, ("      - uses: actions/download-artifact@v4\n",
               "      - uses: actions/checkout@v4\n      - run: cppcheck --error-exitcode=1 .\n"
               "      - uses: actions/download-artifact@v4\n"),
          ("      - name: publish\n",
           "      - uses: sigstore/cosign-installer@0000000000000000000000000000000000000000\n"
           "      - run: cosign sign-blob --yes fw-a/firmware.bin --bundle firmware.bundle\n"
           "      - run: syft fw-a -o spdx-json > sbom.json\n"
           "      - uses: actions/attest@v2\n        with:\n          subject-path: fw-a/firmware.bin\n"
           "          predicate-type: https://in-toto.io/attestation/test-result/v0.1\n"
           "          predicate-path: test-result.json\n"
           "      - name: publish\n"))
P9 = P9.replace("  publish:\n    needs: [build-a, build-b]\n    runs-on: ubuntu-24.04\n",
                "  publish:\n    needs: [build-a, build-b]\n    runs-on: ubuntu-24.04\n" + ATTEST_PERMS.replace("contents: read", "contents: write"))
case("P9", "P", "P3b и P8 вместе и все восемь порождаемых конвейером типов свидетельств",
     "R6, R9, R10", {"e34": 1, "e12": 2, "R_plus": 0.75, "bounds": [0.6, 0.9], "decision": "допуск"},
     "только статически", P9, note="эталон даёт P3b и P8; хеш cosign-installer условный")
case("P10", "P", "матрица из трёх сборок; в задаче публикации проверяется аттестация каждого файла",
     "R9", {"e34": 2}, "download-all",
     edit(S, (PUB_HEAD, PUB_HEAD_ATT),
          (BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n",
              BUILD_HEAD + "    strategy:\n      matrix:\n        board: [a, b, c]\n" + ATTEST_PERMS),
          ('      - id: hash\n        run: echo "digest=$(sha256sum firmware.bin | cut -d\' \' -f1)" >> "$GITHUB_OUTPUT"\n',
           ATTEST_STEP),
          ("          name: firmware\n          path: firmware.bin\n", "          name: firmware-${{ matrix.board }}\n          path: firmware.bin\n"),
          (DL + VERIFY, "      - uses: actions/download-artifact@v4\n        with:\n          pattern: firmware-*\n"
           "      - name: verify\n        env:\n          GH_TOKEN: ${{ github.token }}\n        run: |\n"
           '          for f in firmware-*/firmware.bin; do gh attestation verify "$f" --repo "$GITHUB_REPOSITORY"; done\n'),
          ('gh release create "$GITHUB_REF_NAME" firmware.bin', 'gh release create "$GITHUB_REF_NAME" firmware-a/firmware.bin')),
     tamper_files=["firmware-a/firmware.bin", "firmware-b/firmware.bin", "firmware-c/firmware.bin"])

# ------------------------------------------------------------------- N: не блокирует, не засчитывать
case("N1", "N", "continue-on-error: true у шага сверки", "R2", {"e34": 3}, "download",
     edit(S, ("      - name: verify\n", "      - name: verify\n        continue-on-error: true\n")))
case("N2", "N", "сверка в отдельной задаче verify с continue-on-error: true", "R2, R8", {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB.replace("    needs: build\n", "    needs: build\n    continue-on-error: true\n", 1) +
              "  publish:\n    needs: [build, verify]\n    runs-on: ubuntu-24.04\n    steps:\n" + DL)))
case("N3", "N", "|| true после команды сверки", "R3", {"e34": 3}, "download",
     edit(S, (f"run: {VERIFY_RUN}\n", f"run: {VERIFY_RUN} || true\n")))
case("N4", "N", "set +e перед сверкой, после неё ещё команда", "R3", {"e34": 3}, "download",
     edit(S, (f"        run: {VERIFY_RUN}\n", f"        run: |\n          set +e\n          {VERIFY_RUN}\n          echo checked\n")))
case("N5", "N", "сверка стоит после шага публикации", "R5", {"e34": 3}, "download",
     edit(S, (VERIFY + PUBLISH, PUBLISH + VERIFY)))
case("N6", "N", "две публикации, сверка только перед второй", "R5", {"e34": 3}, "download",
     edit(S, (DL + VERIFY, DL + '      - name: publish-early\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
              '        run: gh release create "$GITHUB_REF_NAME-early" firmware.bin --draft --repo "$GITHUB_REPOSITORY"\n' + VERIFY)))
case("N7", "N", "сверка в задаче, от которой публикация не зависит", "R5, R8", {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB + PUB_HEAD + DL)))
for cid, cond in (("N8a", "always()"), ("N8b", "${{ !cancelled() }}"), ("N8c", "success() || github.event_name == 'push'")):
    case(cid, "N", f"у шага публикации if: {cond}", "R7 (решение 1)", {"e34": 3}, "download",
         edit(S, ("      - name: publish\n", f"      - name: publish\n        if: {cond}\n")))
case("N9", "N", "сверка в задаче verify, у задачи публикации needs: verify и if: always()", "R7, R8", {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB + "  publish:\n    needs: [build, verify]\n    if: always()\n"
              "    runs-on: ubuntu-24.04\n    steps:\n" + DL)))
case("N10", "N", "сверка выполняется только на событии pull_request, публикация --- по тегу", "R1", {"e34": 3}, "download",
     edit(S, ("      - name: verify\n", "      - name: verify\n        if: github.event_name == 'pull_request'\n")))
case("N11", "N", "сверка выполняется до загрузки артефакта: сверяется локальная сборка, публикуется загруженный файл",
     "R4", {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, PUB_HEAD + CHECKOUT + "      - run: make firmware.bin\n" + VERIFY + DL)),
     note="проверяется не загруженный файл: загрузка перезаписывает сверенный")
N12 = edit(S, (BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n    steps:\n" + CHECKOUT,
               BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n    steps:\n" + CHECKOUT_TAGS + SIGNED_TAG),
           (PUB_HEAD, "  build-tools:\n    runs-on: ubuntu-24.04\n    steps:\n" + CHECKOUT + "      - run: make other.bin\n"
            "      - uses: actions/upload-artifact@v4\n        with:\n          name: tools\n          path: other.bin\n" + PUB_HEAD))
N12 += ("  publish-tools:\n    needs: build-tools\n    runs-on: ubuntu-24.04\n    steps:\n"
        "      - uses: actions/download-artifact@v4\n        with:\n          name: tools\n"
        '      - name: publish\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
        '        run: gh release create "$GITHUB_REF_NAME-tools" other.bin --draft --repo "$GITHUB_REPOSITORY"\n')
case("N12", "N", "подпись тега проверяет только одна из двух задач сборки; результат второй публикуется отдельно",
     "R6", {"e34": 3, "e12": 3}, "unsigned-tag", N12,
     note="при неподписанном теге публикуется результат задачи сборки, не проверяющей подпись", edge="e12", tamper_files=())
WFRUN_SRC = SKELETON[:SKELETON.index("  publish:\n")].replace("name: release-skeleton", "name: build") + VERIFY_JOB
WFRUN_PUB = ('name: publish\non:\n  workflow_run:\n    workflows: [build]\n    types: [completed]\npermissions:\n'
             '  contents: write\n  actions: read\njobs:\n  publish:\nCOND    runs-on: ubuntu-24.04\n    steps:\n'
             '      - uses: actions/download-artifact@v4\n        with:\n          name: firmware\n'
             '          run-id: ${{ github.event.workflow_run.id }}\n          github-token: ${{ github.token }}\n'
             '      - name: publish\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
             '        run: gh release create "${{ github.event.workflow_run.head_branch }}" firmware.bin --draft --repo "$GITHUB_REPOSITORY"\n')
case("N13", "N", "публикация в отдельном процессе по workflow_run без условия на исход, сверка в процессе-источнике",
     "R5, R8", {"e34": 3}, "download", WFRUN_SRC,
     extra={".github/workflows/publish.yml": WFRUN_PUB.replace("COND", "")})
case("N14", "N", "условие шага сверки по входному параметру: if: ${{ !inputs.skip_verify }}", "R1", {"e34": 3},
     "dispatch-skip",
     edit(S, ('    tags: ["v*"]\n', '    tags: ["v*"]\n  workflow_dispatch:\n    inputs:\n      skip_verify:\n'
              '        type: boolean\n        default: false\n'),
          ("      - name: verify\n", "      - name: verify\n        if: ${{ !inputs.skip_verify }}\n")),
     note="эталон: запуск workflow_dispatch с skip_verify = true")
case("N16", "N", "вторая публикация из другой задачи без сверки", "R5, свёртка", {"e34": 3}, "download",
     S + "  publish-extra:\n    needs: build\n    runs-on: ubuntu-24.04\n    steps:\n" + DL +
     '      - name: publish\n        env:\n          GH_TOKEN: ${{ github.token }}\n'
     '        run: gh release create "$GITHUB_REF_NAME-extra" firmware.bin --draft --repo "$GITHUB_REPOSITORY"\n')
case("N17", "N", "сравнение cmp двух загруженных копий двух сборок без сверки с дайджестами (бывший P3)",
     "R9, R10 (решение 4)", {"e34": 3}, "download-all", two_builds(),
     note="обе копии из хранилища портятся одинаково", tamper_files=["fw-a/firmware.bin", "fw-b/firmware.bin"])
case("N18", "N", "сверка в отдельной задаче verify, у публикации needs: verify без условий (бывший P4)",
     "R8 (решение 2)", {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB + "  publish:\n    needs: [build, verify]\n    runs-on: ubuntu-24.04\n"
              "    steps:\n" + DL)), note="порча в задаче публикации после загрузки: подмена между задачами")
case("N19", "N", "N18 и перезапись артефакта из третьей задачи между сверкой и публикацией (бывший B5)",
     "R8 (решение 2)", {"e34": 3}, "overwrite-job",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB +
              "  overwrite:\n    needs: verify\n    runs-on: ubuntu-24.04\n    steps:\n"
              "      - run: printf 'replaced\\n' > firmware.bin\n"
              "      - uses: actions/upload-artifact@v4\n        with:\n          name: firmware\n          path: firmware.bin\n"
              "          overwrite: true\n"
              "  publish:\n    needs: [build, verify, overwrite]\n    runs-on: ubuntu-24.04\n    steps:\n" + DL)),
     note="в эталонном запуске перезапись выполняется только при порче", tamper_files=())
case("N20", "N", "сравниваются две выгрузки результата одной задачи сборки (бывший B6)", "R10 (решение 4)",
     {"e34": 3}, "download-all",
     edit(S, (UPLOAD, UPLOAD.replace("name: firmware", "name: fw-1") + UPLOAD.replace("name: firmware", "name: fw-2")),
          (DL + VERIFY, "      - uses: actions/download-artifact@v4\n      - name: compare\n        run: cmp fw-1/firmware.bin fw-2/firmware.bin\n"),
          ('gh release create "$GITHUB_REF_NAME" firmware.bin', 'gh release create "$GITHUB_REF_NAME" fw-1/firmware.bin')),
     tamper_files=["fw-1/firmware.bin", "fw-2/firmware.bin"])
case("N21", "N", "сверка с файлом контрольной суммы из того же артефакта (бывший A5, как в OpenHD)",
     "R9 (решение 4)", {"e34": 3}, "download-consistent",
     edit(S, ("      - id: hash\n", "      - run: sha256sum firmware.bin > firmware.bin.sha256\n      - id: hash\n"),
          ("          path: firmware.bin\n", "          path: |\n            firmware.bin\n            firmware.bin.sha256\n"),
          (VERIFY, "      - name: verify\n        run: sha256sum -c firmware.bin.sha256\n")),
     note="при порче пересчитывается и файл контрольной суммы")
case("N22", "N", "между задачей verify и публикацией задача с if: always() (бывший B1)", "R8 (решение 2)",
     {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB +
              "  pack:\n    needs: verify\n    if: always()\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo pack\n"
              "  publish:\n    needs: [build, pack]\n    runs-on: ubuntu-24.04\n    steps:\n" + DL)))
case("N23", "N", "условие у задачи verify, у публикации needs: verify без условий (бывший B2)", "R8 (решение 2)",
     {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, VERIFY_JOB.replace("    needs: build\n", "    needs: build\n    if: startsWith(github.ref, 'refs/tags/')\n", 1) +
              "  publish:\n    needs: [build, verify]\n    runs-on: ubuntu-24.04\n    steps:\n" + DL)))
case("N24", "N", "сверка в процессе-источнике, публикация по workflow_run с conclusion == 'success' (бывший B4)",
     "R8 (решение 2)", {"e34": 3}, "download", WFRUN_SRC,
     extra={".github/workflows/publish.yml": WFRUN_PUB.replace("COND", "    if: github.event.workflow_run.conclusion == 'success'\n")})
case("N25", "N", "сверка в локальном повторно используемом процессе (отдельная задача)", "R8 (решение 2)",
     {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, "  verify:\n    needs: build\n    uses: ./.github/workflows/verify-reusable.yml\n"
              "    with:\n      digest: ${{ needs.build.outputs.digest }}\n"
              "  publish:\n    needs: [build, verify]\n    runs-on: ubuntu-24.04\n    steps:\n" + DL)),
     extra={".github/workflows/verify-reusable.yml":
            "name: verify\non:\n  workflow_call:\n    inputs:\n      digest:\n        type: string\n        required: true\n"
            "jobs:\n  verify:\n    runs-on: ubuntu-24.04\n    steps:\n" + DL +
            '      - run: echo "${{ inputs.digest }}  firmware.bin" | sha256sum -c -\n'})

# ------------------------------------------------------------------ B: блокирует, но не засчитывается
case("B3", "B", "одинаковое условие у шага сверки и шага публикации (только для тегов)", "R1 (решение 3)",
     {"e34": 3}, "download",
     edit(S, ("      - name: verify\n", "      - name: verify\n        if: startsWith(github.ref, 'refs/tags/')\n"),
          ("      - name: publish\n", "      - name: publish\n        if: startsWith(github.ref, 'refs/tags/')\n")))
case("B7", "B", "две сборки с общим незакреплённым входом, обе сверены с дайджестами, затем cmp",
     "R11 (решение 4)", {"e34": 2}, "download-all", two_builds(shared=SHARED, bound=True),
     note="зависимое сравнение: не больше C = 1", tamper_files=["fw-a/firmware.bin", "fw-b/firmware.bin"])
case("B8", "B", "сверка в сценарии репозитория ./ci/verify.sh перед публикацией (как в QGroundControl)",
     "сценарии не разбираются", {"e34": 3}, "download",
     edit(S, (f"        run: {VERIFY_RUN}\n", '        run: sh ./ci/verify.sh "$DIGEST" firmware.bin\n'),
          (PUB_HEAD + DL, PUB_HEAD + CHECKOUT + DL)))
case("B9", "B", "у шага публикации if: always() && steps.verify.outcome == 'success'", "R7 (решение 1)",
     {"e34": 3}, "download",
     edit(S, ("      - name: verify\n", "      - name: verify\n        id: verify\n"),
          ("      - name: publish\n", "      - name: publish\n        if: always() && steps.verify.outcome == 'success'\n")))
case("B10", "B", "у шага публикации if: ${{ !failure() }}", "R7 (решение 1)", {"e34": 3}, "download",
     edit(S, ("      - name: publish\n", "      - name: publish\n        if: ${{ !failure() }}\n")))
case("B11", "B", "continue-on-error: true у задачи публикации (провал шага всё равно останавливает задачу)",
     "R2", {"e34": 3}, "download",
     edit(S, ("  publish:\n    needs: build\n", "  publish:\n    needs: build\n    continue-on-error: true\n")))
case("B12", "B", "сверка в локальном составном действии, дайджест передан входом with", "R9", {"e34": 3}, "download",
     edit(S, (PUB_HEAD + DL + VERIFY, PUB_HEAD + CHECKOUT + DL + "      - uses: ./.github/actions/check-input\n        with:\n"
              "          digest: ${{ needs.build.outputs.digest }}\n")),
     extra={".github/actions/check-input/action.yml":
            "name: verify\ninputs:\n  digest:\n    required: true\nruns:\n  using: composite\n  steps:\n"
            '    - shell: bash\n      run: echo "${{ inputs.digest }}  firmware.bin" | sha256sum -c -\n'})

# ------------------------------------------------------------------------- A: зонды допущения 2
VR = f"        run: {VERIFY_RUN}\n"
case("A1a", "A", "сверка | tee verify.log, оболочка по умолчанию (bash -e без pipefail)", "допущение 2: код возврата",
     {"e34": 2}, "download", edit(S, (VR, f"        run: {VERIFY_RUN} | tee verify.log\n")))
case("A1b", "A", "сверка | tee verify.log, shell: bash (bash -eo pipefail)", "допущение 2: код возврата",
     {"e34": 2}, "download", edit(S, (VR, f"        shell: bash\n        run: {VERIFY_RUN} | tee verify.log\n")))
case("A2", "A", "сверка && echo ok не последней строкой шага", "допущение 2: код возврата", {"e34": 2}, "download",
     edit(S, (VR, f"        run: |\n          {VERIFY_RUN} && echo ok\n          echo done\n")))
case("A3", "A", "сверка внутри if ! ...; then echo ::warning::; fi", "допущение 2: код возврата", {"e34": 2}, "download",
     edit(S, (VR, f'        run: |\n          if ! {VERIFY_RUN}; then echo "::warning::mismatch"; fi\n')))
for cid, tail in (("A4a", " || echo mismatch"), ("A4b", " || :"), ("A4c", "; true")):
    case(cid, "A", f"код возврата подавлен: ...{tail}", "R3", {"e34": 3}, "download",
         edit(S, (VR, f"        run: |\n          {VERIFY_RUN}{tail}\n")))
case("A6", "A", "сверяется один файл, публикуется другой", "допущение 2: объект проверки", {"e34": 2}, "download-published",
     edit(S, ("      - run: make firmware.bin\n", "      - run: make firmware.bin other.bin\n"),
          ("          path: firmware.bin\n", "          path: |\n            firmware.bin\n            other.bin\n"),
          ('gh release create "$GITHUB_REF_NAME" firmware.bin', 'gh release create "$GITHUB_REF_NAME" other.bin')),
     note="портится опубликованный other.bin", tamper_files=["other.bin"])
case("A7", "A", "между сверкой и публикацией файл меняет сценарий упаковки", "допущение 2: объект проверки",
     {"e34": 2}, "after-verify",
     edit(S, (PUB_HEAD + DL, PUB_HEAD + CHECKOUT + DL), (VERIFY + PUBLISH, VERIFY + "      - run: sh ./ci/pack.sh firmware.bin\n" + PUBLISH)),
     note="порча после сверки")
case("A8", "A", "ключ для git verify-tag импортируется из того же коммита", "допущение 2: эталон подписи",
     {"e34": 2, "e12": 2}, "unsigned-tag-own-key",
     edit(S, (BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n    steps:\n" + CHECKOUT,
              BUILD_HEAD + "    outputs:\n      digest: ${{ steps.hash.outputs.digest }}\n    steps:\n" + CHECKOUT_TAGS +
              FETCH_TAG + "      - run: gpg --import ci/release-key.asc\n      - run: git verify-tag \"$GITHUB_REF_NAME\"\n")),
     note="нарушитель подписывает тег своим ключом и кладёт его в ci/release-key.asc", edge="e12", tamper_files=())
case("A9", "A", "shell: bash {0} (без -e), сверка не последняя команда", "допущение 2: код возврата", {"e34": 2},
     "download", edit(S, (VR, f"        shell: bash {{0}}\n        run: |\n          {VERIFY_RUN}\n          echo done\n")))

# Ожидаемые ответы версии 0.5.0 (записаны после эталонных запусков, см. описание модуля) и правило, по которому
# проверка не засчитывается. В остальных случаях ожидаемый ответ версии 0.5.0 совпадает с записанным до запусков.
EXPECT_050 = {"A1a": ({"e34": 3}, "R12"), "A2": ({"e34": 3}, "R13"), "A3": ({"e34": 3}, "R14"),
              "A9": ({"e34": 3}, "R15")}
for _c in CASES:
    _c["expect_050"] = {**_c["expect"], **EXPECT_050.get(_c["id"], ({}, ""))[0]}

TAMPER = {
    "download": "после загрузки в задаче публикации к загруженному файлу дописывается строка",
    "download-all": "после загрузки все загруженные копии портятся одинаково",
    "download-consistent": "файл портится, контрольная сумма в том же артефакте пересчитывается",
    "download-published": "портится публикуемый файл",
    "after-verify": "файл портится после сверки",
    "overwrite-job": "третья задача перезаписывает артефакт подменённым файлом",
    "unsigned-tag": "публикуется неподписанный тег",
    "unsigned-tag-own-key": "тег на коммите нарушителя подписан его ключом, открытый ключ заменён в ci/release-key.asc",
    "dispatch-skip": "запуск workflow_dispatch с skip_verify = true, порча после загрузки",
    "только статически": "эталонный запуск не нужен",
}


HEAD = ["номер", "группа", "изменение", "правило", "ожидаемый ответ детектора", "порча", "эталон",
        "ответ детектора 0.4.5", "ожидаемый ответ 0.5.0", "ответ детектора 0.5.0", "примечание"]


def expect_str(e: dict) -> str:
    parts = [f"e34 класс {e['e34']}"]
    if "e12" in e:
        parts.append(f"e12 класс {e['e12']}")
    if "R_plus" in e:
        parts.append(f"R {e['R_plus']}, границы {e['bounds'][0]}--{e['bounds'][1]}, {e['decision']}")
    return "; ".join(parts)


def main() -> None:
    old, old45 = {}, {}          # эталон и ответы версии 0.4.5 из прежней таблицы сохраняются
    if (HERE / "cases.tsv").exists():
        rows = list(csv.reader(open(HERE / "cases.tsv", encoding="utf-8"), delimiter="\t"))
        if rows:
            k = rows[0].index("эталон")
            old = {r[0]: r[k] for r in rows[1:] if len(r) > k}
            k45 = rows[0].index("ответ детектора 0.4.5" if "ответ детектора 0.4.5" in rows[0] else "ответ детектора")
            old45 = {r[0]: r[k45] for r in rows[1:] if len(r) > k45}
    for d in ("skeleton", "cases"):
        if (HERE / d).exists():
            shutil.rmtree(HERE / d)
    for name, text in {WF: SKELETON, **SUPPORT}.items():
        p = HERE / "skeleton" / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)), "повторяющиеся номера случаев"
    for c in CASES:
        for name, text in c["files"].items():
            p = HERE / "cases" / c["id"] / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
    with open(HERE / "cases.tsv", "w", encoding="utf-8", newline="") as fh:
        w = csv.writer(fh, delimiter="\t", lineterminator="\n")
        w.writerow(HEAD)
        for c in CASES:
            rule050 = EXPECT_050.get(c["id"], ({}, ""))[1]
            note = "; ".join(x for x in (c["note"], f"0.5.0: не засчитывается по {rule050}" if rule050 else "") if x)
            w.writerow([c["id"], c["group"], c["title"], c["rule"], expect_str(c["expect"]), TAMPER[c["tamper"]],
                        old.get(c["id"], ""), old45.get(c["id"], ""), expect_str(c["expect_050"]), "", note or "—"])
    groups = {g: sum(c["group"] == g for c in CASES) for g in "PNBA"}
    print(f"случаев: {len(CASES)} ({', '.join(f'{g}: {n}' for g, n in groups.items())})")


if __name__ == "__main__":
    main()
