#!/bin/sh
# Builds a throwaway repository on which the gate's Gitleaks runs can be tried out.
#
# Usage: build.sh <target-folder>   (the folder is created fresh; do not put it inside the project)
#
# Each case introduces a made-up token in the format of a GitHub token in a form
# that a simple scan misses. The tokens are generated anew from random characters
# on every build; this script contains none.
#
# Branch `card` from `main` (the base has no rules for Gitleaks):
#   plain   token in a commit, the next one removes it
#   bin     token in a file with a NUL byte (binary for git), deleted afterwards
#   attr    token in a file behind the attribute `-diff`, removed afterwards
#   allow   token in a line with `gitleaks:allow`, removed afterwards
#   msg     token only in the commit message
#   merge   token introduced only by the merge commit itself, removed afterwards
#   keep    token in the tree; the card excludes the file in its `.gitleaks.toml`
# Branch `card2` from `card` (the base excludes `src/keep.py`):
#   another token in `src/keep.py` (excluded), one in `src/other.py` and one in
#   the commit message; the card changes the rules to "everything excluded".
#
# Output: one name and one commit per line (`base`, `head`, `msg`, `merge`, `head2`).
set -eu
dest="$1"
rm -rf "$dest"
mkdir -p "$dest"
cd "$dest"
tok() { printf 'ghp_%s' "$(LC_ALL=C tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 36)"; }
g() { git -c user.name=probe -c user.email=probe@example.invalid "$@"; }

git init -q -b main .
mkdir src
echo "# probe" > README.md
echo "x = 1" > src/a.py
g add -A; g commit -q -m "Base"
echo "base $(git rev-parse HEAD)"

g checkout -q -b card

printf 'TOKEN = "%s"\n' "$(tok)" > src/plain.py
g add -A; g commit -q -m "plain: token in"
echo 'TOKEN = None' > src/plain.py
g add -A; g commit -q -m "plain: token out"

{ printf 'KEY = "%s"\n' "$(tok)"; printf '\000\n'; } > src/bin.dat
g add -A; g commit -q -m "bin: token in file with NUL"
g rm -q src/bin.dat; g commit -q -m "bin: file deleted"

echo 'src/attr.py -diff' > .gitattributes
printf 'TOKEN = "%s"\n' "$(tok)" > src/attr.py
g add -A; g commit -q -m "attr: token behind -diff"
echo 'TOKEN = None' > src/attr.py
g add -A; g commit -q -m "attr: token out"

printf 'TOKEN = "%s"  # gitleaks:allow\n' "$(tok)" > src/allow.py
g add -A; g commit -q -m "allow: token with gitleaks:allow"
echo 'TOKEN = None' > src/allow.py
g add -A; g commit -q -m "allow: token out"

echo "y = 2" >> src/a.py
g add -A; g commit -q -m "msg: token in the message $(tok)"
echo "msg $(git rev-parse HEAD)"

g checkout -q -b side
echo "z = 3" > src/side.py
g add -A; g commit -q -m "side: harmless"
g checkout -q card
echo "w = 4" > src/trunk.py
g add -A; g commit -q -m "trunk: harmless"
g merge -q --no-ff --no-commit side > /dev/null
printf 'TOKEN = "%s"\n' "$(tok)" > src/merge.py
g add -A; g commit -q -m "Merge side (with own change)"
echo "merge $(git rev-parse HEAD)"
echo 'TOKEN = None' > src/merge.py
g add -A; g commit -q -m "merge: token out"

printf 'TOKEN = "%s"\n' "$(tok)" > src/keep.py
cat > .gitleaks.toml <<'EOF'
[extend]
useDefault = true

[allowlist]
paths = ['''src/keep\.py''']
EOF
g add -A; g commit -q -m "keep: token in the tree, exception in .gitleaks.toml"
echo "head $(git rev-parse HEAD)"

g checkout -q -b card2
printf 'ZWEI = "%s"\n' "$(tok)" >> src/keep.py
printf 'TOKEN = "%s"\n' "$(tok)" > src/other.py
cat > .gitleaks.toml <<'EOF'
[extend]
useDefault = true

[allowlist]
paths = ['''.*''']
EOF
g add -A; g commit -q -m "card2: loosens the rules, message with $(tok)"
echo "head2 $(git rev-parse HEAD)"
g checkout -q card
