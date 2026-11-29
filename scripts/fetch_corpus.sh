#!/usr/bin/env bash
# Снимок описаний конвейеров: только каталог .github на HEAD ветки по умолчанию.
set -u
LIST="$1"; OUT="$2"; mkdir -p "$OUT/repos"
: > "$OUT/snapshot.tsv"
grep -v '^#' "$LIST" | while IFS=$'\t' read -r repo cat; do
  [ -z "$repo" ] && continue
  d="$OUT/repos/${repo//\//__}"
  err="$(realpath -m "$d.err")"
  rm -rf "$d"
  if timeout 300 git clone -q --depth 1 --filter=blob:none --no-checkout "https://github.com/$repo" "$d" 2>"$err"; then
    ( cd "$d" && git sparse-checkout init --no-cone >/dev/null 2>&1 && git sparse-checkout set '/.github/' >/dev/null 2>&1 && timeout 300 git checkout -q 2>>"$err" )
    [ -d "$d/.github" ] || timeout 300 git -C "$d" checkout HEAD -- .github 2>>"$err"
    sha=$(git -C "$d" rev-parse HEAD 2>/dev/null); date=$(git -C "$d" log -1 --format=%cI 2>/dev/null)
    br=$(git -C "$d" rev-parse --abbrev-ref HEAD 2>/dev/null)
    nwf=$(ls "$d/.github/workflows" 2>/dev/null | grep -cE '\.ya?ml$')
    printf "%s\t%s\t%s\t%s\t%s\t%s\n" "$repo" "$cat" "$sha" "$date" "$br" "$nwf" >> "$OUT/snapshot.tsv"
  else
    printf "%s\t%s\tERROR\t\t\t0\n" "$repo" "$cat" >> "$OUT/snapshot.tsv"
  fi
done
echo DONE
