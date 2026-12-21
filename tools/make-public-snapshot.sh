#!/usr/bin/env bash
# Build and gate a clean-history snapshot of HEAD (SPEC G1, G2, G3, G8, G14; T1 to T3).
#
# Run: tools/make-public-snapshot.sh
#
# What it does:
#   1. exports HEAD with `git archive` into a new folder under build/snapshot/
#      (the private history never leaves; a new folder every run, nothing removed);
#   2. runs tools/publish_gate.py on it with the gitignored .publish-denylist and the
#      gitignored .publish-message (both required: a missing or empty denylist fails
#      closed, T1);
#   3. checks the author name in pyproject.toml (G8);
#   4. runs make verify inside the snapshot, so what would be published is what passes.
#
# It never pushes. With PUBLIC_PUSH_OK=1 set by the owner it prints the commands
# the owner runs to publish; without it, it stops after the gate (G1).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
PY="${PY:-python3}"

commit="$(git rev-parse --short HEAD)"
if [ -n "$(git status --porcelain --untracked-files=no)" ]; then
  echo "note: uncommitted changes are NOT in the snapshot (it is HEAD $commit only)"
fi
out="build/snapshot/${commit}-$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
git archive HEAD | tar -x -C "$out"
echo "snapshot of $commit in $out"

"$PY" -I tools/publish_gate.py "$out" --denylist .publish-denylist --message .publish-message --require-message

if ! grep -q 'authors = \[{ name = "Jitendraa Joshii" }\]' "$out/pyproject.toml"; then
  echo "BLOCK G8: pyproject.toml author is not \"Jitendraa Joshii\""
  exit 1
fi

if [ "${SKIP_VERIFY:-0}" != "1" ]; then
  (cd "$out" && make verify PY="$PY")
fi

if [ "${PUBLIC_PUSH_OK:-0}" != "1" ]; then
  echo "gate passed; PUBLIC_PUSH_OK is not set, so nothing more happens (G1)"
  exit 0
fi

cat <<EOF
gate passed. To publish this snapshot, the owner runs (fast-forward only, no force):

  cd $out
  git init -q && git checkout -q -b main
  git remote add public <public repository URL>
  git fetch -q public main && git reset -q --soft public/main   # skip on the very first publish
  git add -A && git commit -F "$ROOT/.publish-message"   # your identity (GitHub noreply address); signing is your choice
  git push public main

This script does not run any of these.
EOF
