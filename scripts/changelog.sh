#!/usr/bin/env bash
# Changelog fragments: each pull request adds its own file under changes/, so
# parallel pull requests never edit the same lines of CHANGELOG.md.
#
#   scripts/changelog.sh check            validate the fragments (CI runs this
#                                         through go test)
#   scripts/changelog.sh collect X.Y.Z    move every fragment into CHANGELOG.md
#                                         under "## proxy-vX.Y.Z"
#
# The format is in changes/README.md. CHANGELOG_ROOT overrides the repository
# root, for tests.
set -euo pipefail
export LC_ALL=C # one fragment order everywhere

ROOT=${CHANGELOG_ROOT:-$(cd "$(dirname "$0")/.." && pwd)}
CHANGELOG=$ROOT/CHANGELOG.md

die() {
  echo "changelog: $*" >&2
  exit 1
}

# Sets FRAGMENTS to every file in changes/ except the README.
load_fragments() {
  local f
  FRAGMENTS=()
  for f in "$ROOT"/changes/*; do
    [ -e "$f" ] || continue
    [ "${f##*/}" = README.md ] || FRAGMENTS+=("$f")
  done
}

check() {
  local f name first bad=0
  for f in ${FRAGMENTS[@]+"${FRAGMENTS[@]}"}; do
    name=changes/${f##*/}
    if [[ ! ${f##*/} =~ ^[a-z0-9][a-z0-9._-]*\.md$ ]]; then
      echo "$name: the name must be lowercase letters, digits, '.', '_' or '-', ending in .md" >&2
      bad=1
      continue
    fi
    first=
    IFS= read -r first <"$f" || true
    if [[ ! $first =~ ^###\ (Added|Changed|Fixed|Removed|Security):\ [^[:space:]] ]]; then
      echo "$name: the first line must be '### Added: ...' (or Changed, Fixed, Removed, Security)" >&2
      bad=1
    fi
    if grep -q '^## ' "$f"; then
      echo "$name: must not contain a '## ' heading; those are versions" >&2
      bad=1
    fi
  done
  [ "$bad" = 0 ] || die "invalid fragments; see changes/README.md"
}

collect() {
  local version=$1 f tmp line inserted=0
  [[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[a-zA-Z0-9._-]+)?$ ]] ||
    die "version must be X.Y.Z, without a 'v': $version"
  if [ ${#FRAGMENTS[@]} = 0 ]; then
    echo "changelog: no fragments to collect"
    return
  fi
  ! grep -qxF "## proxy-v$version" "$CHANGELOG" || die "CHANGELOG.md already has proxy-v$version"
  grep -q '^## ' "$CHANGELOG" || die "CHANGELOG.md has no '## ' heading to insert above"

  tmp=$(mktemp "$CHANGELOG.XXXXXX")
  # shellcheck disable=SC2064 # expand now: tmp is local
  trap "rm -f '$tmp'" EXIT
  while IFS= read -r line || [ -n "$line" ]; do
    if [ $inserted = 0 ] && [[ $line == "## "* ]]; then
      inserted=1
      printf '## proxy-v%s\n\n' "$version"
      for f in "${FRAGMENTS[@]}"; do
        # $(...) drops trailing newlines, so entries are always one blank apart.
        printf '%s\n\n' "$(cat "$f")"
      done
      # Entries from before fragments were never split by version, and most
      # were already released.
      [ "$line" != "## Unreleased" ] || line="## Earlier changes"
    fi
    printf '%s\n' "$line"
  done <"$CHANGELOG" >"$tmp"
  cat "$tmp" >"$CHANGELOG" # keeps the file's mode
  rm -f "${FRAGMENTS[@]}"
  echo "changelog: collected ${#FRAGMENTS[@]} fragment(s) into proxy-v$version"
}

load_fragments
case "${1:-} $#" in
"check 1") check ;;
"collect 2")
  check
  collect "$2"
  ;;
*) die "usage: changelog.sh check | collect X.Y.Z" ;;
esac
