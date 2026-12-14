#!/bin/sh
# Offline check of tools/install-pre-push-guard.sh: a temporary repository pushing to a local bare one.
# Added lines and commit messages (subject and body) that match a pattern refuse the push with file:line or the
# commit and the pattern number, never the matching text; no patterns file lets the push through with a note.
set -u
cd "$(dirname "$0")/.."
here=$(pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/guard-check.XXXXXX")
trap 'rm -rf "$work"' EXIT
fail() { echo "FAIL guard_check: $*"; exit 1; }
# nothing from the developer's own git setup (a global core.hooksPath, templates, identity)
export HOME="$work/home" GIT_CONFIG_NOSYSTEM=1 XDG_CONFIG_HOME="$work/home/.config"
mkdir -p "$HOME"

git init -q --bare "$work/remote.git"
git init -q "$work/repo"
cd "$work/repo" || exit 1
git config user.email "dev@example.com"
git config user.name "Dev"
git config commit.gpgsign false
git remote add origin "$work/remote.git"
sh "$here/tools/install-pre-push-guard.sh" >/dev/null || fail "install"
[ -x .git/hooks/pre-push ] || fail "hook not installed"

pats="$work/patterns.txt"
printf '# private words\n\nsecret-[0-9]+\nExample Corp\n' >"$pats"
export NAS_GUARD_PATTERNS="$pats"

printf 'one\ntwo\n' >a.txt
git add a.txt && git commit -q -m "first" || fail "commit"
git push -q origin HEAD:refs/heads/main 2>"$work/err" || fail "a clean push was refused: $(cat "$work/err")"

# an added line: file:line and the pattern's line number (3), not the text
printf 'one\ntwo\ntoken secret-123\n' >a.txt
git commit -q -am "second"
if git push -q origin HEAD:refs/heads/main 2>"$work/err"; then fail "a matching line was pushed"; fi
grep -q "a.txt:3 matches pattern 3" "$work/err" || fail "no file:line: $(cat "$work/err")"
grep -q "secret-123" "$work/err" && fail "the matching text was printed"
git reset -q --hard HEAD~1

# the body of a commit message (not only the subject)
printf 'three\n' >b.txt
git add b.txt
git commit -q -m "harmless subject" -m "made for Example Corp"
if git push -q origin HEAD:refs/heads/main 2>"$work/err"; then fail "a matching message was pushed"; fi
grep -q "message matches pattern 4" "$work/err" || fail "message not named: $(cat "$work/err")"
grep -q "Example Corp" "$work/err" && fail "the matching message text was printed"
git reset -q --hard HEAD~1

# a new branch is checked against what the remote has (only the new commits)
git checkout -q -b topic
printf 'x secret-9\n' >c.txt
git add c.txt && git commit -q -m "topic"
if git push -q origin topic 2>"$work/err"; then fail "a new branch with a match was pushed"; fi
grep -q "c.txt:1 matches pattern 3" "$work/err" || fail "new branch: $(cat "$work/err")"
grep -q "a.txt" "$work/err" && fail "commits the remote has were scanned again"
git checkout -q main 2>/dev/null || git checkout -q master
git branch -q -D topic

# a force push over remote commits this clone never fetched: still scanned (the remote's tip is unknown here)
git clone -q --branch main "$work/remote.git" "$work/other"
(cd "$work/other" && git config user.email "o@example.com" && git config user.name "O" &&
  printf 'other\n' >o.txt && git add o.txt && git commit -q -m "other" && git push -q origin HEAD:refs/heads/main) ||
  fail "other clone"
printf 'y secret-77\n' >e.txt
git add e.txt && git commit -q -m "over it"
if git push -q --force origin HEAD:refs/heads/main 2>"$work/err"; then fail "a force push over unfetched commits was not scanned"; fi
grep -q "e.txt:1 matches pattern 3" "$work/err" || fail "force push: $(cat "$work/err")"
git fetch -q origin && git reset -q --hard origin/main

# an invalid pattern refuses the push by number; no patterns file: a note, the push goes through
printf 'ok\n(unclosed\n' >"$pats"
printf 'four\n' >d.txt
git add d.txt && git commit -q -m "fourth"
if git push -q origin HEAD:refs/heads/main 2>"$work/err"; then fail "an invalid pattern let the push through"; fi
grep -q "pattern 2 in .* is not a valid" "$work/err" || fail "invalid pattern: $(cat "$work/err")"
export NAS_GUARD_PATTERNS="$work/none.txt"
git push -q origin HEAD:refs/heads/main 2>"$work/err" || fail "no patterns file refused the push"
grep -q "no patterns file" "$work/err" || fail "no note without a patterns file"

# a foreign pre-push hook is kept unless --force; the guard's own is replaced
printf '#!/bin/sh\nexit 0\n' >.git/hooks/pre-push
if sh "$here/tools/install-pre-push-guard.sh" >/dev/null 2>&1; then fail "a foreign hook was replaced"; fi
sh "$here/tools/install-pre-push-guard.sh" --force >/dev/null || fail "--force"
sh "$here/tools/install-pre-push-guard.sh" >/dev/null || fail "reinstall over its own hook"
echo "pre-push guard checks ok"
