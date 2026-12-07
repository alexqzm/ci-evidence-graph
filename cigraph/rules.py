"""Каталоги распознавания для анализатора конвейеров GitHub Actions.

Каждое правило описывает наблюдаемый признак описания конвейера: ссылку на действие
(owner/repo) или команду в шаге run. Признаки используются двумя способами:
- полный поиск свидетельств (для оценки по описанию нужна полнота): засчитывается любой
  признак в задачах линии, в том числе в условных шагах и ключи подписи в секретах;
- строгое засчитывание контроля (для консервативности профиля нужно не завышать контроль):
  проверка засчитывается, только если её шаг выполняется безусловно, без continue-on-error
  и подавления кода возврата, а задача с ней предшествует каждой публикации.
Всё, что выполняется внутри собственных сценариев проекта, анализатору описания не видно.
"""
from __future__ import annotations

import re

# --------------------------------------------------------------------------- ссылки
SHA40 = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}")
HEX64 = re.compile(r"\b[0-9a-f]{64}\b")
HEX40 = re.compile(r"\b[0-9a-f]{40}\b")

# действия самой платформы: тоже сторонний код, но выделяются в статистике
PLATFORM_OWNERS = {"actions", "github"}

# --------------------------------------------------------------------------- свидетельства
# Действия (префикс owner/repo[/path] в нижнем регистре) -> тип свидетельства каталога.
ACTION_EVIDENCE = {
    # s22: аттестация происхождения
    "actions/attest-build-provenance": "s22",
    "slsa-framework/slsa-github-generator": "s22",
    # s21: подписанные сведения о шаге сборки (in-toto, witness)
    "testifysec/witness-run-action": "s21",
    "in-toto/github-action": "s21",
    # s41: перечень состава ПО
    "anchore/sbom-action": "s41",
    "actions/attest-sbom": "s41",
    "advanced-security/sbom-generator-action": "s41",
    "cyclonedx/gh-python-generate-sbom": "s41",
    "cyclonedx/gh-node-module-generatebom": "s41",
    "cyclonedx/gh-dotnet-generate-sbom": "s41",
    "cyclonedx/gh-gomod-generate-sbom": "s41",
    "espressif/esp-idf-sbom-action": "s41",
    "freertos/ci-cd-github-actions/sbom-generator": "s41",
    # s13: статический анализ
    "github/codeql-action/analyze": "s13",
    "sonarsource/sonarcloud-github-action": "s13",
    "sonarsource/sonarqube-scan-action": "s13",
    "returntocorp/semgrep-action": "s13",
    "semgrep/semgrep-action": "s13",
    "synopsys-sig/synopsys-action": "s13",
    "vapier/coverity-scan-action": "s13",
    # s42: подпись пакета
    "sigstore/gh-action-sigstore-python": "s42",
    "dlemstra/code-sign-action": "s42",
    "azure/trusted-signing-action": "s42",
    "signpath/github-action-submit-signing-request": "s42",
    "r0adkll/sign-android-release": "s42",
    "apple-actions/import-codesign-certs": "s42",
    # s43: отчёты о тестировании
    "mikepenz/action-junit-report": "s43",
    "enricomi/publish-unit-test-result-action": "s43",
    "dorny/test-reporter": "s43",
}

# Команды в шагах run -> тип свидетельства.
RUN_EVIDENCE = [
    ("s21", re.compile(r"\b(in-toto-run|in-toto-record|witness\s+run)\b")),
    ("s22", re.compile(r"\bcosign\s+attest\b[^\n]*slsaprovenance|\bgh\s+attestation\s+create\b")),
    ("s41", re.compile(r"\b(syft|cdxgen|cyclonedx-py|cyclonedx-bom|cyclonedx-npm|cyclonedx-gomod|sbom-tool\s+generate|"
                       r"west\s+spdx|esp-idf-sbom|ncs-sbom|spdx-sbom-generator|bom\s+generate|tern\s+report|reuse\s+spdx)\b|"
                       r"\btrivy\b[^\n]*--format\s+(cyclonedx|spdx)")),
    ("s42", re.compile(r"\bcosign\s+sign(-blob)?\b|\bgpg2?\b[^\n]*(--detach-sign|--clearsign|--clear-sign|\s-b\b|\s--sign\b|\s-s\b|\s-sb\b|\s--armor\s+--sign)|"
                       r"\bminisign\b[^\n]*\s-S\b|\bsignify\b[^\n]*\s-S\b|\bopenssl\s+(dgst|pkeyutl|smime|cms)\b[^\n]*-sign\b|"
                       r"\bsigntool(\.exe)?\s+sign\b|\bosslsigncode\s+sign\b|\bcodesign\b[^\n]*(--sign|\s-s\b)|\bapksigner\s+sign\b|"
                       r"\bjarsigner\b|\brpmsign\b|\bdebsign\b|\bdpkg-sig\b|\bsign_?files?\.(sh|py)\b")),
]

# Подпись образа ключом загрузчика или агента обновления устройства. Это не свидетельство s51:
# проверку подписи выполняет устройство, и её в описании конвейера не видно (s51 - вне описания).
DEVICE_SIGN = re.compile(r"\bimgtool(\.py)?\s+sign\b|\bespsecure(\.py)?\s+sign_data\b|\bwest\s+sign\b|"
                         r"\bmake_secure_(fw|bl)\.py\b|\brauc\s+bundle\b|\bmender-artifact\b[^\n]*\s-k\b|"
                         r"\bnrfutil\b[^\n]*--key-file\b|\bpicotool\s+seal\b[^\n]*--sign|\bswupdate-sign\b")

# Строгое засчитывание контроля: условие шага, которое не может его пропустить, и подавление кода возврата
TRIVIAL_IF = re.compile(r"^\s*(\$\{\{)?\s*(success|always)\(\)\s*(\}\})?\s*$")
SUPPRESS_LINE = re.compile(r"\|\|\s*(true|:|echo\b|exit\s+0|printf\b)|;\s*true\s*$")
SET_PLUS_E = re.compile(r"^\s*set\s+\+e\b", re.M)

# Оболочка шага (R12, R15). GitHub: без shell: на Linux и macOS --- bash -e {0} (errexit без pipefail),
# на Windows --- pwsh; shell: bash --- bash --noprofile --norc -eo pipefail {0}; shell: sh --- sh -e {0};
# pwsh и powershell не прерывают сценарий на ненулевом коде внешней команды (учитывается код последней).
SET_ERREXIT_ON = re.compile(r"^\s*set\s+(?:[^\n#]*\s)?(-[a-zA-Z]*e[a-zA-Z]*\b|-o\s+errexit\b)")
SET_PIPEFAIL_ON = re.compile(r"^\s*set\s+(?:[^\n#]*\s)?-[a-zA-Z]*o\s+pipefail\b")
SET_PIPEFAIL_OFF = re.compile(r"^\s*set\s+(?:[^\n#]*\s)?\+o\s+pipefail\b")


def shell_props(shell: str, runs_on: str = "", matrix_text: str = "") -> tuple[bool, bool]:
    """(errexit, pipefail) оболочки шага run."""
    s = (shell or "").strip()
    if not s:
        windows = "windows" in (runs_on or "").lower() or ("${{" in (runs_on or "") and "windows" in (matrix_text or "").lower())
        return (False, False) if windows else (True, False)
    low = s.lower()
    if low == "bash":
        return True, True
    if low == "sh":
        return True, False
    if low in ("pwsh", "powershell", "cmd", "python"):
        return False, False
    # своя команда: bash {0}, bash -e {0}, bash -eo pipefail {0}, sh -e {0} ...
    errexit = bool(re.search(r"(^|\s)-[a-zA-Z]*e[a-zA-Z]*(\s|$)|errexit", s))
    return errexit, "pipefail" in s


# R16: эталон проверки подписи или аттестации создан в самой задаче публикации (подпись или аттестация
# загруженных файлов перед их проверкой, как в случае Bazzite внешней выборки).
SIGN_CREATE_RUN = re.compile(
    r"\bcosign\s+(sign(-blob)?|attest(-blob)?)\b|\bgh\s+attestation\s+create\b|\b(in-toto-run|in-toto-record|witness\s+run)\b|"
    r"\bgpg2?\b[^\n]*(--detach-sign|--clearsign|--clear-sign|\s-b\b|\s--sign\b|\s-s\b|\s-sb\b)|"
    r"\bminisign\b[^\n]*\s-S\b|\bsignify\b[^\n]*\s-S\b|\bopenssl\s+(dgst|pkeyutl|smime|cms)\b[^\n]*-sign\b|"
    r"\bssh-keygen\b[^\n]*-Y\s+sign\b")
EXIT_FAIL = re.compile(r"\bexit\s+[1-9]\d*\b|\breturn\s+[1-9]\d*\b")

# Условия шагов и задач. Без функций проверки состояния GitHub добавляет к условию success(): шаг (задача)
# выполняется только после успеха предыдущих шагов (задач, от которых она зависит). С always(), failure(),
# cancelled() шаг может выполниться и после проваленной проверки.
STATUS_FN = re.compile(r"\b(success|always|cancelled|failure)\s*\(\s*\)")
_STRING = re.compile(r"'(?:[^']|'')*'")


def _split_top(expr: str, op: str) -> list:
    """Разбиение выражения по оператору op («&&» или «||») вне скобок; строки заранее заменены."""
    parts, depth, start, i = [], 0, 0, 0
    while i < len(expr):
        ch = expr[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        elif depth == 0 and expr.startswith(op, i):
            parts.append(expr[start:i].strip())
            i += len(op)
            start = i
            continue
        i += 1
    parts.append(expr[start:].strip())
    return parts


def _strip_parens(e: str) -> str:
    """Снимает внешние скобки, охватывающие всё выражение."""
    e = e.strip()
    while e.startswith("(") and e.endswith(")"):
        depth = 0
        for i, ch in enumerate(e):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(e) - 1:
                return e
        e = e[1:-1].strip()
    return e


def implies_success(cond) -> bool:
    """Шаг (задача) с условием cond выполняется только после успеха предыдущих: условия нет, в нём нет функций
    проверки состояния (неявное success()) или success() входит в выражение конъюнктом верхнего уровня.
    Остальные условия с функциями состояния (always(), failure(), cancelled(), !failure(), «success() || ...»)
    считаются допускающими выполнение после проваленной проверки: так консервативнее для строгого детектора."""
    e = str(cond if cond is not None else "").strip()
    m = re.fullmatch(r"\$\{\{(.*)\}\}", e, re.S)
    if m:
        e = m.group(1).strip()
    e = _STRING.sub("''", e)                      # строковые литералы не содержат вызовов функций
    if not e or not STATUS_FN.search(e):
        return True

    def conjuncts(x: str) -> list:
        x = _strip_parens(x)
        if len(_split_top(x, "||")) > 1:
            return [x]
        parts = _split_top(x, "&&")
        return [x] if len(parts) == 1 else [c for part in parts for c in conjuncts(part)]

    return any(re.fullmatch(r"success\s*\(\s*\)", _strip_parens(c)) for c in conjuncts(e))

# Инструменты, которые засчитываются только в позиции команды (а не в тексте сообщений и установке пакетов)
CMD_EVIDENCE = [
    ("s13", re.compile(r"^(\S*/)?(cppcheck|clang-tidy|run-clang-tidy|scan-build|flawfinder|semgrep(\s+scan|\s+ci)?|cov-build|"
                       r"codechecker|pvs-studio-analyzer|infer|sonar-scanner|bandit|gosec|codeql)(\.sh|\.py)?\b")),
    ("s43", re.compile(r"^(ctest|pytest|py\.test|tox|nox|twister|cargo\s+(test|nextest)|go\s+test|npm\s+(run\s+)?test|"
                       r"yarn\s+test|make\b[^\n|;&]*\s(check|test|tests|unittest|unit_tests|run_tests)([-_]\S*)?|ninja\s+(-\S+\s+)*test|"
                       r"(pio|platformio)\s+test|dotnet\s+test|(\./)?gradlew?\s+(-\S+\s+)*\w*[Tt]est\w*|mvn\s+(-\S+\s+)*(test|verify)|"
                       r"(bazel|meson|swift)\s+test|"
                       r"[\w./-]*(autotest|run[-_]tests?|run_unittests|unit_tests?)(\.sh|\.py)?|[\w./-]*/(test|tests)([-_][\w-]+)?\.(sh|py)|"
                       r"(\S*/)?west\s+twister|idf\.py\b[^\n]*\btest)\b")),
]
PY_MODULE = re.compile(r"^python[\d.]*\s+-m\s+(pytest|unittest|tox|nox|bandit|semgrep)\b")
SEGMENT_SPLIT = re.compile(r"&&|\|\||;|\||\$\(|`|\n|\(")
PREFIXES = re.compile(r"^((sudo|time|nice|xvfb-run|env|exec|eval|command)\s+|-\S+\s+|timeout\s+\S+\s+|\w+=\S*\s+|"
                      r"(uv|poetry|pipenv|pdm|hatch|pipx)\s+run\s+|npx\s+|bash\s+-c\s+[\"']?|sh\s+-c\s+[\"']?)+")


def command_evidence(run: str) -> set:
    found = set()
    for seg in SEGMENT_SPLIT.split(run):
        seg = PREFIXES.sub("", seg.strip().lstrip("\"'"))
        if not seg or seg.startswith("#"):
            continue
        m = PY_MODULE.match(seg)
        if m:
            found.add("s13" if m.group(1) in ("bandit", "semgrep") else "s43")
            continue
        for code, rx in CMD_EVIDENCE:
            if rx.match(seg):
                found.add(code)
    return found


# Ключ подписи, переданный задаче через секреты: подпись выполняется собственными скриптами проекта
SIGN_SECRET = re.compile(r"secrets\.([A-Z0-9_]*(GPG|PGP|SIGN|P12|PFX|KEYSTORE|CODESIGN|RAUC|MCUBOOT|IMGTOOL|SECURE_?BOOT)[A-Z0-9_]*)")
BOOT_SECRET = re.compile(r"RAUC|MCUBOOT|IMGTOOL|SECURE_?BOOT|BOOTLOADER")


# Проверка подлинности исходного кода -> s11 (подписи коммитов) и s14 (подписанный тег).
RUN_SOURCE_VERIFY = [
    ("s11", re.compile(r"\bgit\s+verify-commit\b|\bgit\s+log\b[^\n]*(--show-signature|%G\?)")),
    ("s14", re.compile(r"\bgit\s+verify-tag\b|\bgit\s+tag\s+-v\b")),
]

# --------------------------------------------------------------------------- сборка, публикация
BUILD_RUN = re.compile(
    r"(^|[\s;&|(])(make|cmake|ninja|\./waf|waf|scons|meson|bazel|cargo\s+build|go\s+build|"
    r"gradle|\./gradlew|mvn|msbuild|dotnet\s+(build|publish)|xcodebuild|qmake|idf\.py|west\s+build|"
    r"pio\s+run|platformio\s+run|python3?\s+-m\s+build|python3?\s+setup\.py\s+(build|bdist|sdist)|"
    r"docker\s+build|docker\s+buildx\s+build|nix\s+build|\./fbt|fbt|bitbake|arduino-cli\s+compile|mbed\s+compile)\b|"
    r"\b[\w./-]*build[\w-]*\.(sh|py)\b|\bbuild_(binaries|firmware|all|release)\w*")
BUILD_ACTIONS = ("docker/build-push-action", "espressif/esp-idf-ci-action", "platformio/",
                 "zephyrproject-rtos/action-zephyr-setup", "dawidd6/action-ansible-playbook")

PUBLISH_ACTIONS = re.compile(
    r"^(softprops/action-gh-release|ncipollo/release-action|actions/create-release|actions/upload-release-asset|"
    r"svenstaro/upload-release-action|marvinpinto/action-automatic-releases|pypa/gh-action-pypi-publish|"
    r"xresloader/upload-to-github-release|meeddamian/github-release|andelf/nightly-release|"
    r"jakejarvis/s3-sync-action|shallwefootball/s3-upload-action|"
    r"google-github-actions/upload-cloud-storage|bacongobbler/azure-blob-storage-upload|"
    r"cloudsmith-io/action|ryand56/r2-upload-action|burnett01/rsync-deployments|appleboy/scp-action|"
    r"wlixcc/sftp-deploy-action|samkirkland/ftp-deploy-action|goreleaser/goreleaser-action)")
PUBLISH_DOCS_ACTIONS = re.compile(
    r"^(peaceiris/actions-gh-pages|jamesives/github-pages-deploy-action|actions/deploy-pages|actions/upload-pages-artifact)")
PUBLISH_RUN = re.compile(
    r"\bgh\s+release\s+(create|upload|edit)\b|\bghr\b|\bhub\s+release\b|\baws\s+s3\s+(cp|sync|mv)\b|"
    r"\bgsutil\s+(-m\s+)?(cp|rsync)\b|\baz\s+storage\s+blob\s+upload|\brclone\s+(copy|sync)\b|"
    r"\btwine\s+upload\b|\bnpm\s+publish\b|\bcargo\s+publish\b|\bdotnet\s+nuget\s+push\b|"
    r"\bdocker\s+push\b|\bdocker\s+buildx\s+build\b[^\n]*--push\b|\boras\s+push\b|\bcloudsmith\s+push\b|"
    r"\bcurl\b[^\n]*(--upload-file|\s-T\s)|\bscp\b[^\n]*@|\brsync\b[^\n]*@[\w.-]+:")
NOT_SOFTWARE_HINT = re.compile(r"(\b|_|-)(elasticsearch|results?|version|stats|telemetry|logs?|footprint|coverage|"
                               r"metrics|benchmarks?|reports?)(\b|_|-)", re.I)
DOCS_HINT = re.compile(r"(\b|_)(docs?|documentation|website|site|pages|wiki|sphinx|doxygen|mkdocs|guides?|footprint|"
                       r"reports?|coverage|benchmarks?|metrics|dashboard|codecov|badges?)(\b|_)", re.I)

# Каналы публикации: выпуск ПО устройства отличается от образов среды разработки и документации
CHANNELS = [
    ("release", re.compile(r"^[^/]+/(action-gh-release|gh-release|release-action|create-release|upload-release-asset|"
                           r"upload-release-action|action-automatic-releases|upload-to-github-release|github-release|"
                           r"nightly-release|goreleaser-action)\b"),
     re.compile(r"\bgh\s+release\s+(create|upload|edit)\b|\bghr\b|\bhub\s+release\b")),
    ("storage", re.compile(r"^(jakejarvis/s3-sync-action|shallwefootball/s3-upload-action|google-github-actions/upload-cloud-storage|"
                           r"bacongobbler/azure-blob-storage-upload|ryand56/r2-upload-action|burnett01/rsync-deployments|"
                           r"appleboy/scp-action|wlixcc/sftp-deploy-action|samkirkland/ftp-deploy-action|cloudsmith-io/action)"),
     re.compile(r"\baws\s+s3\s+(cp|sync|mv)\b|\bgsutil\s+(-m\s+)?(cp|rsync)\b|\baz\s+storage\s+blob\s+upload|"
                r"\brclone\s+(copy|sync)\b|\bcloudsmith\s+push\b|\bcurl\b[^\n]*(--upload-file|\s-T\s|\s-F\s+[\"']?[\w\[\]-]+=@)|"
                r"\bscp\b[^\n]*@|\brsync\b[^\n]*@[\w.-]+:|"
                r"\b[\w./-]*(upload|publish|deploy)[\w-]*\.(py|sh)\b")),
    ("package", re.compile(r"^(pypa/gh-action-pypi-publish)"),
     re.compile(r"\btwine\s+upload\b|\bnpm\s+publish\b|\bcargo\s+publish\b|\bdotnet\s+nuget\s+push\b")),
    ("container", re.compile(r"^(docker/build-push-action)"),
     re.compile(r"\bdocker\s+push\b|\bdocker\s+buildx\s+build\b[^\n]*--push\b|\boras\s+push\b")),
]

# --------------------------------------------------------------------------- проверка переданного
# Потребитель сверяет полученное с дайджестом или аттестацией. Для строгого детектора эталон не должен проходить
# через хранилище артефактов запуска (его может заменить любая задача запуска): проверка аттестации или подписи
# засчитывается сама по себе, сверка контрольной суммы --- только с дайджестом из выходных значений задачи сборки.
VERIFY_SIG_RUN = re.compile(
    r"\bgh\s+attestation\s+verify\b|\bcosign\s+verify(-blob|-attestation)?\b|\bslsa-verifier\s+verify|"
    r"\bgpg2?\b[^\n]*--verify\b|\bminisign\b[^\n]*-V\b|\bopenssl\s+dgst\b[^\n]*-verify\b")
VERIFY_DIGEST_RUN = re.compile(
    r"\bsha(1|224|256|384|512)sum\b[^\n]*(-c\b|--check\b)|\bshasum\b[^\n]*(-c\b|--check\b)|\bb2sum\b[^\n]*-c\b|"
    r"\b(verify[-_]artifact|verify[-_]digest)\b")
VERIFY_RUN = re.compile(VERIFY_SIG_RUN.pattern + "|" + VERIFY_DIGEST_RUN.pattern)   # полный поиск (s31)
# дайджест из выходных значений другой задачи: needs.<задача>.outputs.<имя с digest, sha, hash, checksum, sum>
DIGEST_OUTPUT_REF = re.compile(r"needs\.([\w-]+)\.outputs\.[\w-]*(digest|sha|hash|checksum|sum)[\w-]*", re.I)
VERIFY_ACTIONS = ("slsa-framework/slsa-verifier", "sigstore/cosign-installer")  # установщик сам не проверяет
# Сравнение результатов: полный поиск засчитывает и sha256sum -c (сверку с контрольными суммами другой сборки),
# строгий детектор --- только команды сравнения файлов (код возврата 1 при расхождении).
_COMPARE_CMD = r"\b(cmp|diffoscope|reprotest|diff\s+-[a-zA-Z]*[qr][a-zA-Z]*|diff\s+--brief|compare[-_]builds?)\b"
COMPARE_STRICT_RUN = re.compile(_COMPARE_CMD)
COMPARE_RUN = re.compile(_COMPARE_CMD + r"|\bsha256sum\b[^\n]*(-c\b|--check\b)")

# Расширение каталога для собственных средств организации. Здесь - команды набора rbpo-pipeline
# автора (сверка с хранилищем и аттестацией, сравнение с повторной сборкой). По умолчанию выключено;
# включается ключом --org-ext только при проверке на конвейерах автора.
ORG_EXTENSION = {"verify": r"\b(store-verify|attest-verify)\b", "compare": r"\brepro\b"}
_VERIFY_GENERIC, _COMPARE_GENERIC = VERIFY_RUN, COMPARE_RUN
VERIFY_OTHER_RUN = VERIFY_DIGEST_RUN   # проверки, кроме проверки подписи или аттестации (для R16)


def set_org_extension(on: bool) -> None:
    global VERIFY_RUN, COMPARE_RUN, VERIFY_OTHER_RUN
    if on:
        VERIFY_RUN = re.compile(_VERIFY_GENERIC.pattern + "|" + ORG_EXTENSION["verify"])
        COMPARE_RUN = re.compile(_COMPARE_GENERIC.pattern + "|" + ORG_EXTENSION["compare"])
        VERIFY_OTHER_RUN = re.compile(VERIFY_DIGEST_RUN.pattern + "|" + ORG_EXTENSION["verify"])
    else:
        VERIFY_RUN, COMPARE_RUN, VERIFY_OTHER_RUN = _VERIFY_GENERIC, _COMPARE_GENERIC, VERIFY_DIGEST_RUN

# --------------------------------------------------------------------------- внешние входы
DOWNLOAD = re.compile(r"\b(curl|wget)\b[^\n|;&]*https?://[^\s'\"|;&)]+")
PIPE_SHELL = re.compile(r"\b(curl|wget)\b[^\n]*\|\s*(sudo\s+)?(ba|z)?sh\b")
CHECKSUM = re.compile(r"\bsha(1|224|256|384|512)sum\b[^\n]*(-c\b|--check\b)|\bshasum\b[^\n]*(-c\b|--check\b)|"
                      r"\bb2sum\b[^\n]*-c\b|\bgpg2?\b[^\n]*--verify\b|\bcosign\s+verify-blob\b|\bminisign\b[^\n]*-V\b|"
                      r"hashlib\.sha256\(|\bsha256sum\b[^\n]*\|\s*grep\s+-q")
GIT_CLONE = re.compile(r"\bgit\s+clone\b[^\n]*?\s(https?://|git@|git://)[^\s'\"]+")
GIT_PINNED = re.compile(r"\bgit\b[^\n]*(checkout|reset\s+--hard|fetch[^\n]*origin)\s+[0-9a-f]{40}\b|"
                        r"rev-parse\s+HEAD[^\n]*[0-9a-f]{40}|[0-9a-f]{40}[^\n]*rev-parse\s+HEAD|"
                        r"rev-parse\s+HEAD\)\"?\s*=\s*\"?\$")
PIP_INSTALL = re.compile(r"\bpip3?\s+install\b(?![^\n]*--require-hashes)(?![^\n]*\s-e\s+\.)(?![^\n]*\s\.(\s|$|\[))")
PIP_HASHED = re.compile(r"--require-hashes|--hash=sha256")
NPM_INSTALL = re.compile(r"\bnpm\s+(install|i)\b(?![^\n]*--ignore-scripts)")
OTHER_PKG = re.compile(r"\bgo\s+install\b[^\n]*@latest|\bcargo\s+install\b(?![^\n]*--locked)|\bgem\s+install\b")
SYSTEM_PKG = re.compile(r"\b(apt-get|apt|yum|dnf|apk|pacman|zypper|brew|choco|winget)\s+(-\S+\s+)*(install|add)\b")

# --------------------------------------------------------------------------- триггеры и контексты
UNTRUSTED_EVENTS = {"pull_request_target", "workflow_run", "issue_comment", "pull_request_review_comment",
                    "discussion_comment", "issues"}
# workflow_run: условие задачи (или её предшественников), ограничивающее событие запуска-источника
WFRUN_UNTRUSTED = re.compile(r"workflow_run\.event\s*==\s*['\"](pull_request|pull_request_target)['\"]")
WFRUN_TRUSTED = re.compile(r"workflow_run\.event\s*==\s*['\"](push|release|schedule|workflow_dispatch)['\"]")
PR_HEAD_REF = re.compile(r"github\.event\.pull_request\.head\.(sha|ref)|github\.head_ref|"
                         r"refs/pull/|github\.event\.workflow_run\.head_(sha|branch)")
INJECTION = re.compile(r"\$\{\{\s*github\.(event\.(issue\.(title|body)|pull_request\.(title|body|head\.ref|head\.label)|"
                       r"comment\.body|review\.body|review_comment\.body|discussion\.(title|body)|"
                       r"head_commit\.(message|author\.(name|email))|commits\[?\S*\]?\.message|pages\S*\.page_name|"
                       r"workflow_run\.head_branch)|head_ref)\s*\}\}")
GITHUB_HOSTED = re.compile(r"^(ubuntu|windows|macos)-[\w.-]+$|^ubuntu-latest$|^windows-latest$|^macos-latest$")

CACHE_ACTIONS = ("actions/cache", "actions/cache/restore", "actions/cache/save")
SETUP_WITH_CACHE = ("actions/setup-python", "actions/setup-node", "actions/setup-go", "actions/setup-java",
                    "actions/setup-dotnet", "ruby/setup-ruby", "swatinem/rust-cache", "hendrikmuhs/ccache-action",
                    "mozilla-actions/sccache-action")
