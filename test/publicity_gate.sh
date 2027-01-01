#!/usr/bin/env bash
# Publicity and white-label gate for ap2p-server.
# Zero network. Fails on vendor names, personal paths/handles, :git/url pins,
# secrets, or missing Apache-2.0 LICENSE/NOTICE/"AS IS" disclaimer.
set -uo pipefail
cd "$(dirname "$0")/.."

status=0

for req in LICENSE NOTICE README.md; do
  if [ ! -f "$req" ]; then
    echo "PUBLICITY: missing required file $req"
    status=1
  fi
done

if ! grep -q 'AS IS' README.md 2>/dev/null; then
  echo "PUBLICITY: README.md missing \"AS IS\" warranty disclaimer"
  status=1
fi

scan_paths=""
for p in src dev resources test deploy vendor test-vendor spec README.md deps.edn shadow-cljs.edn package.json; do
  [ -e "$p" ] && scan_paths="$scan_paths $p"
done

check () {
  local name="$1" pattern="$2"
  local hits rc
  hits=$(grep -rniIE --exclude=publicity_gate.sh --exclude-dir=node_modules --exclude-dir=target "$pattern" $scan_paths)
  rc=$?
  if [ "$rc" -gt 1 ]; then
    echo "PUBLICITY: grep error ($rc) while checking $name"
    status=1
  elif [ "$rc" -eq 0 ] && [ -n "$hits" ]; then
    if [ "$name" = "secret-literals" ]; then
      hits=$(printf '%s\n' "$hits" | grep -vE 'REPLACE_WITH_|^test/fixtures/contract/' || true)
    fi
    if [ -n "$hits" ]; then
      echo "PUBLICITY: $name"
      echo "$hits"
      status=1
    fi
  fi
}

check "personal-paths" '/''Users/|/''home/'
check "git-url-deps" ':git/url'
check "secret-literals" '["'\'':]?(api[_-]?key|secret|password|token)["'\'']?[[:space:]]*[:=][[:space:]]*"[A-Za-z0-9+/_=-]{24,}"'

if [ -n "${IDPAT_FILE:-}" ] && [ -f "$IDPAT_FILE" ]; then
  while IFS= read -r pat; do
    pat="${pat#"${pat%%[![:space:]]*}"}"
    pat="${pat%"${pat##*[![:space:]]}"}"
    [ -z "$pat" ] && continue
    [[ "$pat" == \#* ]] && continue
    check "external-pattern" "$pat"
  done < "$IDPAT_FILE"
fi

if [ "$status" -eq 0 ]; then
  echo "PUBLICITY: clean"
fi
exit "$status"
