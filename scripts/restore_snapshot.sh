#!/usr/bin/env bash
# Восстановление снимка корпуса по хешам коммитов: каталог .github каждого проекта
# на коммите, записанном в snapshot.tsv (столбцы: репозиторий, группа, коммит, дата, ветка, число файлов).
# Запуск: scripts/restore_snapshot.sh corpus/data/snapshot.tsv corpus/data
# Переменная GIT_BASE задаёт адрес хостинга (по умолчанию https://github.com).
set -u
SNAP="$1"; OUT="$2"; BASE="${GIT_BASE:-https://github.com}"
mkdir -p "$OUT/repos"
[ "$(realpath "$SNAP")" = "$(realpath -m "$OUT/snapshot.tsv")" ] || cp "$SNAP" "$OUT/snapshot.tsv"
fail=0
while IFS=$'\t' read -r repo cat sha date br nwf; do
  case "$repo" in ''|'#'*) continue ;; esac
  if [ "$sha" = "ERROR" ] || [ -z "$sha" ]; then echo "пропуск $repo: нет коммита в снимке"; continue; fi
  d="$OUT/repos/${repo//\//__}"
  rm -rf "$d"; mkdir -p "$d"
  git -C "$d" init -q
  git -C "$d" remote add origin "$BASE/$repo"
  git -C "$d" sparse-checkout init --no-cone >/dev/null 2>&1
  git -C "$d" sparse-checkout set --no-cone '/.github/' >/dev/null 2>&1
  if { git -C "$d" fetch -q --depth 1 --filter=blob:none origin "$sha" 2>/dev/null \
       || git -C "$d" fetch -q --depth 1 origin "$sha"; } && git -C "$d" checkout -q FETCH_HEAD; then
    got=$(git -C "$d" rev-parse HEAD)
    [ "$got" = "$sha" ] || { echo "ОШИБКА $repo: получен $got вместо $sha"; fail=1; }
  else
    echo "ОШИБКА $repo: коммит $sha не получен"; fail=1
  fi
done < "$SNAP"
exit $fail
