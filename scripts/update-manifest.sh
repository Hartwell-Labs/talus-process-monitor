#!/usr/bin/env bash
# Regenerate talus.update — the incremental file manifest read by
# `talus-monitor update --files`. Run from anywhere inside the repository.
set -euo pipefail
cd "$(dirname "$0")/.."

commit="$(git rev-parse HEAD 2>/dev/null || echo 0000000)"
mapfile -t files < <(
  git ls-files -- \
    data docs scripts examples demos install.sh \
    README.md README.pl.md LICENSE NOTICE CHANGELOG.md audit.toml slo.yaml \
    | LC_ALL=C sort
)

tmp="talus.update.tmp"
{
  echo '{'
  echo '  "version": 1,'
  printf '  "commit": "%s",\n' "$commit"
  echo '  "files": ['
  first=1
  for f in "${files[@]}"; do
    [ -f "$f" ] || continue
    [ "$f" = "talus.update" ] && continue
    [ "$f" = "scripts/update-manifest.sh" ] && continue
    hash="$(sha256sum "$f" | cut -d' ' -f1)"
    size="$(stat -c%s "$f")"
    if [ "$first" -eq 1 ]; then
      first=0
    else
      printf ',\n'
    fi
    printf '    {"path": "%s", "sha256": "%s", "size": %s}' "$f" "$hash" "$size"
  done
  printf '\n  ]\n}\n'
} > "$tmp"
mv "$tmp" talus.update
count="$(( $(grep -c '"path"' talus.update) ))"
echo "talus.update: commit $commit, $count files"
