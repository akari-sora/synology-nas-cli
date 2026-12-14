#!/bin/sh
# Install an opt-in git pre-push hook that refuses a push when an added line or a commit message (subject and
# body) matches one of your private regular expressions. The patterns live OUTSIDE the repository, one extended
# regular expression (grep -E) per line, in $NAS_GUARD_PATTERNS or ~/.config/oss-guard/patterns.txt; blank lines
# and lines starting with # are skipped. Without a patterns file the hook prints a note and lets the push through.
# On a match it prints file:line (added lines) or the commit (messages) and the pattern's line number in the
# patterns file, never the matching text.
#
#   tools/install-pre-push-guard.sh [--force]   # --force replaces a pre-push hook that this script did not write
set -eu

force=0
case "${1:-}" in
  --force) force=1 ;;
  "") ;;
  *) echo "usage: $0 [--force]" >&2; exit 2 ;;
esac

hooks=$(git rev-parse --git-path hooks) || { echo "install-pre-push-guard: not inside a git repository" >&2; exit 1; }
mkdir -p "$hooks"
hook="$hooks/pre-push"
marker="# oss-guard pre-push hook"
if [ -e "$hook" ] && ! grep -q "^$marker" "$hook" 2>/dev/null && [ "$force" = 0 ]; then
  echo "install-pre-push-guard: $hook exists and was not written by this script; --force replaces it" >&2
  exit 1
fi

tmp="$hook.tmp.$$"
cat >"$tmp" <<'HOOK'
#!/bin/sh
# oss-guard pre-push hook (written by tools/install-pre-push-guard.sh)
# Refuses the push when an added line or a commit message of a pushed commit matches a pattern from
# $NAS_GUARD_PATTERNS or ~/.config/oss-guard/patterns.txt. Prints where and the pattern number, never the text.
remote="$1"
patterns="${NAS_GUARD_PATTERNS:-$HOME/.config/oss-guard/patterns.txt}"
if [ ! -f "$patterns" ]; then
  echo "oss-guard: no patterns file ($patterns); push not checked" >&2
  exit 0
fi
zero=0000000000000000000000000000000000000000
work=$(mktemp -d "${TMPDIR:-/tmp}/oss-guard.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT

# the patterns, numbered by their line in the file; an invalid one refuses the push
n=0
: >"$work/pats"
while IFS= read -r pat || [ -n "$pat" ]; do
  n=$((n + 1))
  case "$pat" in ""|"#"*) continue ;; esac
  printf '' | grep -E -e "$pat" >/dev/null 2>&1
  if [ $? -eq 2 ]; then
    echo "oss-guard: pattern $n in $patterns is not a valid extended regular expression; push refused" >&2
    exit 1
  fi
  printf '%s\n' "$n" >>"$work/pats"
done <"$patterns"

pattern() {  # the pattern on line $1 of the patterns file
  sed -n "$1p" "$patterns"
}

refuse() {
  echo "oss-guard: $1; push refused" >&2
  exit 1
}

found=0
: >"$work/commits"
while read -r lref lsha rref rsha; do
  [ "$lsha" = "$zero" ] && continue  # a deleted ref: nothing new is pushed
  if [ "$rsha" = "$zero" ] || ! git cat-file -e "$rsha^{commit}" 2>/dev/null; then
    # a new ref, or the remote's tip is not here (a force push over commits not fetched): what no remote ref has
    git rev-list "$lsha" --not --remotes="$remote" >>"$work/commits" 2>/dev/null || refuse "cannot list the commits of $lref"
  else
    git rev-list "$rsha..$lsha" >>"$work/commits" 2>/dev/null || refuse "cannot list the commits of $lref"
  fi
done

sort -u "$work/commits" -o "$work/commits"
while read -r c; do
  [ -n "$c" ] || continue
  short=$(git rev-parse --short "$c")
  git log -1 --format=%B "$c" >"$work/msg" 2>/dev/null || refuse "cannot read the message of $short"
  git diff-tree --root --no-commit-id -p -U0 --no-color --no-ext-diff -r "$c" >"$work/diff" 2>/dev/null \
    || refuse "cannot read the changes of $short"
  # added lines: their text in adds, file:line in locs (same order)
  awk -v adds="$work/adds" -v locs="$work/locs" '
    BEGIN { printf "" > adds; printf "" > locs }
    /^\+\+\+ / { f = substr($0, 5); sub(/^b\//, "", f); next }
    /^--- / { next }
    /^@@ / { split($3, a, ","); ln = substr(a[1], 2) + 0; next }
    /^\+/ { print substr($0, 2) > adds; print f ":" ln > locs; ln++; next }
  ' "$work/diff"
  while read -r num; do
    pat=$(pattern "$num")
    if grep -E -q -e "$pat" "$work/msg" 2>/dev/null; then
      echo "oss-guard: commit $short message matches pattern $num" >&2
      found=1
    fi
    for hit in $(grep -n -E -e "$pat" "$work/adds" 2>/dev/null | cut -d: -f1); do
      echo "oss-guard: commit $short $(sed -n "${hit}p" "$work/locs") matches pattern $num" >&2
      found=1
    done
  done <"$work/pats"
done <"$work/commits"

if [ "$found" = 1 ]; then
  echo "oss-guard: push refused; rewrite those commits (the patterns file: $patterns)" >&2
  exit 1
fi
exit 0
HOOK
chmod 755 "$tmp"
mv "$tmp" "$hook"
echo "installed $hook"
echo "patterns: \$NAS_GUARD_PATTERNS or ~/.config/oss-guard/patterns.txt (one grep -E regex per line, # comments)"
