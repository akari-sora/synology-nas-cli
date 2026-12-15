#!/bin/sh
# Install an opt-in git pre-push hook that refuses a push when an added line (merge resolutions too), an added file
# path, a commit message (subject and body), a commit's author or committer name or email, an annotated tag message
# or a tag's tagger name or email matches one of your private regular expressions (case-insensitive). The patterns live OUTSIDE the repository, one extended regular expression
# (grep -iE) per line, in $NAS_GUARD_PATTERNS or ~/.config/oss-guard/patterns.txt (CRLF line ends are fine); blank
# lines and lines starting with # are skipped. Without a patterns file the hook prints a note and lets the push
# through. On a match it prints file:line (added lines), the added path's number, or the commit / tag and the field
# (message, author name, author email, committer name, committer email, tagger name, tagger email) with the
# pattern's line number in the patterns file, never the matching text.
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
# Refuses the push when, in what is pushed, an added line (merge resolutions too), an added file path, a commit
# message, a commit's author / committer name or email, an annotated tag message or its tagger's name or email
# matches a pattern (case-insensitive) from $NAS_GUARD_PATTERNS or ~/.config/oss-guard/patterns.txt. Prints where
# (and which field) and the pattern number, never the text.
remote="$1"
patterns="${NAS_GUARD_PATTERNS:-$HOME/.config/oss-guard/patterns.txt}"
if [ ! -f "$patterns" ]; then
  echo "oss-guard: no patterns file ($patterns); push not checked" >&2
  exit 0
fi
zero=0000000000000000000000000000000000000000
work=$(mktemp -d "${TMPDIR:-/tmp}/oss-guard.XXXXXX") || exit 1
trap 'rm -rf "$work"' EXIT

# the patterns (CR stripped: a file saved with CRLF line ends), numbered by their line; an invalid one refuses the push
tr -d '\r' <"$patterns" >"$work/patterns"
n=0
: >"$work/pats"
while IFS= read -r pat || [ -n "$pat" ]; do
  n=$((n + 1))
  case "$pat" in ""|"#"*) continue ;; esac
  printf '' | grep -i -E -e "$pat" >/dev/null 2>&1
  if [ $? -eq 2 ]; then
    echo "oss-guard: pattern $n in $patterns is not a valid extended regular expression; push refused" >&2
    exit 1
  fi
  printf '%s\n' "$n" >>"$work/pats"
done <"$work/patterns"

pattern() {  # the pattern on line $1 of the patterns file
  sed -n "$1p" "$work/patterns"
}

refuse() {
  echo "oss-guard: $1; push refused" >&2
  exit 1
}

found=0
scan() {  # scan FILE WHAT: report each pattern that matches FILE (a message), naming WHAT
  while read -r num; do
    if grep -i -E -q -e "$(pattern "$num")" "$1" 2>/dev/null; then
      echo "oss-guard: $2 matches pattern $num" >&2
      found=1
    fi
  done <"$work/pats"
}

scan_text() {  # scan_text TEXT WHAT: one value (a name, an email) through scan
  printf '%s\n' "$1" >"$work/field"
  scan "$work/field" "$2"
}

scan_ident() {  # scan_ident OBJECT ROLE WHAT: the ROLE line (author, committer, tagger) of a raw commit or tag
  # object, "ROLE Name <email> time zone", as recorded (no .mailmap): its name and its email, each on its own
  ident=$(sed -n "/^\$/q; s/^$2 //p" "$1" | head -n 1)
  [ -n "$ident" ] || return 0
  scan_text "${ident%% <*}" "$3 $2 name"
  email=${ident#*<}
  scan_text "${email%%>*}" "$3 $2 email"
}

scan_lines() {  # scan_lines TEXTS LOCS PREFIX: each matching line of TEXTS, named by the same line of LOCS
  while read -r num; do
    for hit in $(grep -n -i -E -e "$(pattern "$num")" "$1" 2>/dev/null | cut -d: -f1); do
      echo "oss-guard: $3$(sed -n "${hit}p" "$2") matches pattern $num" >&2
      found=1
    done
  done <"$work/pats"
}

# added lines of a diff (`git diff-tree -p -U0`, or `--cc` for a merge): their text in $2, file:line in $3. File
# headers are only the lines between a `diff ` line and the first `@@`, so an added line whose text starts with
# `++ ` (shown as `+++ `) is still an added line.
added() {
  awk -v adds="$2" -v locs="$3" '
    BEGIN { printf "" > adds; printf "" > locs; hdr = 0 }
    /^diff / { hdr = 1; next }
    hdr && /^\+\+\+ / { f = substr($0, 5); sub(/^"?b\//, "", f); sub(/"$/, "", f); next }
    hdr && !/^@@/ { next }
    /^@@/ {
      hdr = 0; np = match($0, /^@+/) ? RLENGTH - 1 : 1
      for (i = 2; i <= NF && $i !~ /^@+$/; i++) if ($i ~ /^\+/) { split(substr($i, 2), a, ","); ln = a[1] + 0 }
      next
    }
    /^\\/ { next }  # "\ No newline at end of file"
    {
      pre = substr($0, 1, np)
      if (index(pre, "-")) next
      if (index(pre, "+")) { print substr($0, np + 1) > adds; print f ":" ln > locs }
      ln++
    }
  ' "$1"
}

: >"$work/commits"
while read -r lref lsha rref rsha; do
  [ "$lsha" = "$zero" ] && continue  # a deleted ref: nothing new is pushed
  if [ "$(git cat-file -t "$lsha" 2>/dev/null)" = tag ]; then  # an annotated tag: its message too
    git cat-file tag "$lsha" >"$work/tag" 2>/dev/null || refuse "cannot read the tag $lref"
    sed '1,/^$/d' "$work/tag" >"$work/tagmsg"
    scan "$work/tagmsg" "tag ${lref#refs/tags/} message"
    scan_ident "$work/tag" tagger "tag ${lref#refs/tags/}"
  fi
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
  scan "$work/msg" "commit $short message"
  git cat-file commit "$c" >"$work/commit" 2>/dev/null || refuse "cannot read the commit $short"
  scan_ident "$work/commit" author "commit $short"
  scan_ident "$work/commit" committer "commit $short"
  if git rev-parse -q --verify "$c^2" >/dev/null 2>&1; then
    # a merge: what its resolution changed against every parent (the merged commits are scanned on their own)
    git -c core.quotePath=false diff-tree --no-commit-id -r --cc -U0 --no-color --no-ext-diff "$c" >"$work/diff" \
      2>/dev/null || refuse "cannot read the changes of $short"
    git -c core.quotePath=false diff-tree --no-commit-id -r --cc --name-only "$c" >"$work/paths" 2>/dev/null \
      || refuse "cannot read the paths of $short"
  else
    git -c core.quotePath=false diff-tree --root --no-commit-id -p -U0 --no-color --no-ext-diff -r "$c" \
      >"$work/diff" 2>/dev/null || refuse "cannot read the changes of $short"
    git -c core.quotePath=false diff-tree --root --no-commit-id -r --name-only --diff-filter=ACR "$c" \
      >"$work/paths" 2>/dev/null || refuse "cannot read the paths of $short"
  fi
  added "$work/diff" "$work/adds" "$work/locs"
  scan_lines "$work/adds" "$work/locs" "commit $short "
  awk '{ print "added path #" NR }' "$work/paths" >"$work/pathlocs"
  scan_lines "$work/paths" "$work/pathlocs" "commit $short "
done <"$work/commits"

if [ "$found" = 1 ]; then
  echo "oss-guard: push refused; rewrite those commits or tags (the patterns file: $patterns)" >&2
  exit 1
fi
exit 0
HOOK
chmod 755 "$tmp"
mv "$tmp" "$hook"
echo "installed $hook"
echo "patterns: \$NAS_GUARD_PATTERNS or ~/.config/oss-guard/patterns.txt (one grep -E regex per line, # comments)"
