#!/usr/bin/env bash
#
# sandbox-template-build.sh — builds the template for work sandboxes (Docker Sandboxes, sbx).
#
# From the current default image of sbx (from 0.54 a hardened Debian without Node)
# it creates a template with
#   - Node.js and npm, each the newest version that is at least COOLDOWN_DAYS old,
#   - the cooldown configuration for npm, uv and pip from tools/sandbox-home/,
#   - no credentials file and no project leftovers.
#
# Usage:  sandbox-template-build.sh [tag]        (default tag: today's date)
#         NODE_MAJOR=22 sandbox-template-build.sh  (different Node line)
# Then:   sbx create --clone --pull never -t baseline-claude:<tag> --name <job> claude <project-path>
#
# The cycle script expects a specific tag (WORK_TEMPLATE in baseline/cycle.py).
# Either build with that tag or set BASELINE_WORK_TEMPLATE=baseline-claude:<tag>;
# see Cycle.md, section "Building the templates".
#
set -euo pipefail

REPO="baseline-claude"
TAG="${1:-$(date +%F)}"
NODE_MAJOR="${NODE_MAJOR:-24}"     # LTS line of Node.js
NPM_MAJOR="${NPM_MAJOR:-11}"       # min-release-age exists only from npm 11.10
COOLDOWN_DAYS="${COOLDOWN_DAYS:-7}"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SRC="$HERE/sandbox-home"
BUILD="template-build-$$"

die() { echo "ERROR: $*" >&2; exit 1; }

command -v sbx >/dev/null || die "sbx is not installed."
sbx ls >/dev/null 2>&1 || die "sbx is not logged in or the daemon is not running (sbx login)."
for f in npmrc uv.toml pip.conf; do [[ -f "$SRC/$f" ]] || die "$SRC/$f is missing."; done
if sbx template ls 2>/dev/null | awk '{print $1":"$2}' | grep -qx "docker.io/library/$REPO:$TAG"; then
  die "The template $REPO:$TAG already exists. Give another tag or delete it first."
fi

cleanup() { sbx rm --force "$BUILD" >/dev/null 2>&1 || true; }
trap cleanup EXIT

echo "==> Create build sandbox $BUILD from the default image (no project folder)"
sbx create --name "$BUILD" claude >/dev/null

echo "==> Copy configuration"
sbx exec "$BUILD" sh -c 'mkdir -p "$HOME/.config/uv" "$HOME/.config/pip"'
sbx cp "$SRC/npmrc"    "$BUILD:/home/agent/.npmrc"
sbx cp "$SRC/uv.toml"  "$BUILD:/home/agent/.config/uv/uv.toml"
sbx cp "$SRC/pip.conf" "$BUILD:/home/agent/.config/pip/pip.conf"

echo "==> Set up tools, check, clean up"
# Runs in the sandbox as user agent (sudo without password).
# shellcheck disable=SC2016
PROVISION='
set -eu
node_major="$1"; npm_major="$2"; days="$3"
fail() { echo "ERROR in the sandbox: $*" >&2; exit 1; }
for t in curl jq tar gzip sha256sum sudo uv; do command -v "$t" >/dev/null 2>&1 || fail "$t missing from the image"; done

cutoff_day="$(date -u -d "$days days ago" +%F)"
cutoff_ts="$(date -u -d "$days days ago" +%FT%TZ)"
case "$(uname -m)" in aarch64) arch=arm64 ;; x86_64) arch=x64 ;; *) fail "unknown architecture $(uname -m)" ;; esac

# Node.js: newest version of the line that is at least $days days old. Checksum against SHASUMS256.txt.
if ! command -v node >/dev/null 2>&1; then
  nv="$(curl -fsSL https://nodejs.org/dist/index.json \
        | jq -r --arg p "v$node_major." --arg d "$cutoff_day" "[.[] | select(.version|startswith(\$p)) | select(.date <= \$d)][0].version // empty")"
  [ -n "$nv" ] || fail "no Node version $node_major.x found that is $days days old"
  tmp="$(mktemp -d)"; f="node-$nv-linux-$arch.tar.gz"
  curl -fsSL -o "$tmp/$f" "https://nodejs.org/dist/$nv/$f"
  curl -fsSL -o "$tmp/SHASUMS256.txt" "https://nodejs.org/dist/$nv/SHASUMS256.txt"
  (cd "$tmp" && grep " $f\$" SHASUMS256.txt | sha256sum -c - >/dev/null 2>&1) || fail "checksum of $f does not match"
  sudo mkdir -p "/opt/node-$nv"
  sudo tar -xzf "$tmp/$f" -C "/opt/node-$nv" --strip-components=1 --no-same-owner
  for b in node npm npx; do sudo ln -sf "/opt/node-$nv/bin/$b" "/usr/local/bin/$b"; done
  rm -rf "$tmp"
fi

# npm: the bundled npm usually does not know min-release-age, so the same rule is
# applied here by hand: newest version of the line that is at least $days days old.
want="$(curl -fsSL https://registry.npmjs.org/npm \
        | jq -r --arg m "^$npm_major\\.[0-9]+\\.[0-9]+\$" --arg t "$cutoff_ts" \
          "[.time | to_entries[] | select(.key|test(\$m)) | select(.value <= \$t)] | sort_by(.key|split(\".\")|map(tonumber)) | last | .key // empty")"
[ -n "$want" ] || fail "no npm version $npm_major.x found that is $days days old"
out="$(npm install -g "npm@$want" --no-audit --no-fund 2>&1)" || { echo "$out" >&2; fail "npm could not be upgraded to $want"; }
hash -r
have="$(npm --version 2>/dev/null)"
[ "$have" = "$want" ] || fail "npm is $have instead of $want (PATH: $(command -v npm))"
[ "$(npm config get min-release-age 2>/dev/null)" = "$days" ] || fail "min-release-age is not in effect"
[ "$(npm config get ignore-scripts 2>/dev/null)" = "true" ] || fail "ignore-scripts is not in effect"
[ -f "$HOME/.config/uv/uv.toml" ] && [ -f "$HOME/.config/pip/pip.conf" ] || fail "uv or pip configuration missing"

# Does the cooldown work? boto3 is released almost daily, so the versions with and
# without configuration must differ. Notice only, no abort.
with_cfg="$(echo boto3 | uv pip compile - --no-header --no-deps -q 2>/dev/null | grep -i "^boto3" || true)"
without_cfg="$(echo boto3 | uv pip compile - --no-header --no-deps -q --no-config 2>/dev/null | grep -i "^boto3" || true)"
if [ -n "$with_cfg" ] && [ "$with_cfg" != "$without_cfg" ]; then
  echo "    Cooldown works: $with_cfg instead of $without_cfg"
else
  echo "    NOTE: cooldown probe inconclusive (with: ${with_cfg:-no answer}, without: ${without_cfg:-no answer})"
fi

# sbx writes the credentials file only if it is missing. A frozen file
# leaves every sandbox from the template logged out.
rm -f "$HOME/.claude/.credentials.json"
rm -rf "$HOME/venv" "$HOME/.npm/_logs" "$HOME/.npm/_cacache" "$HOME/.cache/uv"
echo "    node $(node --version), npm $have, uv $(uv --version | cut -d" " -f2), python $(python3 --version | cut -d" " -f2)"
'
sbx exec "$BUILD" sh -c "$PROVISION" sh "$NODE_MAJOR" "$NPM_MAJOR" "$COOLDOWN_DAYS"

echo "==> Save template $REPO:$TAG"
sbx stop "$BUILD" >/dev/null
sbx template save "$BUILD" "$REPO:$TAG"

echo
echo "Done. New sandbox from the template:"
echo "  sbx create --clone --pull never -t $REPO:$TAG --name <job> claude <project-path>"
