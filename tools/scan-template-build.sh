#!/usr/bin/env bash
#
# scan-template-build.sh — builds the scan template for the gate (Docker Sandboxes, sbx).
#
# From the default image of the agent "shell" (hardened Debian, no Claude Code)
# it creates a template with Gitleaks, OSV-Scanner and Syft. For each tool the
# newest release that is at least COOLDOWN_DAYS old is taken; the checksum is
# verified against the checksum file of the same release. Semgrep is still missing.
#
# Usage:  scan-template-build.sh [tag]            (default tag: today's date)
#         GITLEAKS_VERSION=v8.x.y scan-template-build.sh   (pin the version;
#         likewise OSV_SCANNER_VERSION, SYFT_VERSION)
#         BUILD_SANDBOX=<name> ...                (reuse an existing build sandbox)
#         CLEANUP=1 ...                           (delete the build sandbox at the end)
# Then:   sbx create --clone --pull never -t baseline-scan:<tag> --name <name> shell <project-path>
#
# Note: the build script of the work template is next to this one (sandbox-template-build.sh).
#
set -euo pipefail

REPO="baseline-scan"
TAG="${1:-$(date +%F)}"
COOLDOWN_DAYS="${COOLDOWN_DAYS:-7}"
BUILD="${BUILD_SANDBOX:-scan-template-build-$$}"
CLEANUP="${CLEANUP:-0}"

die() { echo "ERROR: $*" >&2; exit 1; }

command -v sbx >/dev/null || die "sbx is not installed."
sbx ls >/dev/null 2>&1 || die "sbx is not logged in or the daemon is not running (sbx login)."
if sbx template ls 2>/dev/null | awk '{print $1":"$2}' | grep -qx "docker.io/library/$REPO:$TAG"; then
  die "The template $REPO:$TAG already exists. Give another tag or delete it first."
fi

cleanup() {
  if [[ "$CLEANUP" == "1" ]]; then
    sbx rm --force "$BUILD" >/dev/null 2>&1 || true
  else
    echo "Build sandbox $BUILD is kept. Delete: sbx rm --force $BUILD"
  fi
}
trap cleanup EXIT

if sbx ls 2>/dev/null | awk 'NR>1 {print $1}' | grep -qx "$BUILD"; then
  echo "==> Reuse build sandbox $BUILD"
else
  echo "==> Create build sandbox $BUILD from the default image (agent shell, no project folder)"
  sbx create --name "$BUILD" shell >/dev/null
fi

echo "==> Set up and check scanners"
# Runs in the sandbox as user agent (sudo without password).
# shellcheck disable=SC2016
PROVISION='
set -eu
days="$1"; want_gitleaks="$2"; want_osv="$3"; want_syft="$4"
fail() { echo "ERROR in the sandbox: $*" >&2; exit 1; }
for t in curl jq tar gzip sha256sum sudo git; do command -v "$t" >/dev/null 2>&1 || fail "$t missing from the image"; done
command -v claude >/dev/null 2>&1 && fail "claude is in the image; the scan template must not contain a model"

cutoff="$(date -u -d "$days days ago" +%FT%TZ)"
case "$(uname -m)" in
  aarch64) a_gitleaks=arm64; a_std=arm64 ;;
  x86_64)  a_gitleaks=x64;   a_std=amd64 ;;
  *) fail "unknown architecture $(uname -m)" ;;
esac
tmp="$(mktemp -d)"
sudo mkdir -p /usr/local/share/baseline-scan
: > "$tmp/versions.txt"

# install <name> <owner/repo> <wanted version or empty> <regex asset> <regex checksum file> <tar|bin>
install() {
  name="$1"; repo="$2"; want="$3"; asset_re="$4"; sums_re="$5"; kind="$6"
  rel="$tmp/$name.releases.json"
  curl -fsSL "https://api.github.com/repos/$repo/releases?per_page=40" -o "$rel" || fail "$name: release list not retrievable"
  if [ -n "$want" ]; then
    tag="$want"
  else
    tag="$(jq -r --arg t "$cutoff" "[.[] | select(.draft|not) | select(.prerelease|not) | select(.published_at <= \$t)][0].tag_name // empty" "$rel")"
  fi
  [ -n "$tag" ] || fail "$name: no release found that is $days days old"
  published="$(jq -r --arg v "$tag" ".[] | select(.tag_name == \$v) | .published_at" "$rel")"
  [ -n "$published" ] || fail "$name: release $tag not in the list"
  [ "$published" \< "$cutoff" ] || [ "$published" = "$cutoff" ] || fail "$name: release $tag is younger than $days days ($published)"
  url="$(jq -r --arg v "$tag" --arg re "$asset_re" ".[] | select(.tag_name == \$v) | .assets[] | select(.name|test(\$re)) | .browser_download_url" "$rel" | head -n1)"
  sums="$(jq -r --arg v "$tag" --arg re "$sums_re" ".[] | select(.tag_name == \$v) | .assets[] | select(.name|test(\$re)) | .browser_download_url" "$rel" | head -n1)"
  [ -n "$url" ] && [ -n "$sums" ] || fail "$name: asset or checksum file not found in release $tag"
  file="$(basename "$url")"
  curl -fsSL -o "$tmp/$file" "$url"
  curl -fsSL -o "$tmp/$name.sums" "$sums"
  expected="$(awk -v f="$file" "\$2 == f || \$2 == \"*\" f || \$2 == \"./\" f {print \$1}" "$tmp/$name.sums" | head -n1)"
  actual="$(sha256sum "$tmp/$file" | cut -d" " -f1)"
  [ -n "$expected" ] && [ "$expected" = "$actual" ] || fail "$name: checksum of $file does not match"
  if [ "$kind" = tar ]; then
    mkdir -p "$tmp/$name.x"
    tar -xzf "$tmp/$file" -C "$tmp/$name.x" --no-same-owner
    sudo install -m 0755 "$tmp/$name.x/$name" "/usr/local/bin/$name"
  else
    sudo install -m 0755 "$tmp/$file" "/usr/local/bin/$name"
  fi
  echo "$name $tag published=$published sha256=$actual asset=$file" >> "$tmp/versions.txt"
}

install gitleaks    gitleaks/gitleaks  "$want_gitleaks" "^gitleaks_.*_linux_${a_gitleaks}\\.tar\\.gz\$" "checksums\\.txt\$"  tar
install osv-scanner google/osv-scanner "$want_osv"      "^osv-scanner_linux_${a_std}\$"                 "SHA256SUMS"         bin
install syft        anchore/syft       "$want_syft"     "^syft_.*_linux_${a_std}\\.tar\\.gz\$"          "checksums\\.txt\$"  tar

gitleaks version >/dev/null 2>&1    || fail "gitleaks does not start"
osv-scanner --version >/dev/null 2>&1 || fail "osv-scanner does not start"
syft version >/dev/null 2>&1        || fail "syft does not start"

sudo install -m 0644 "$tmp/versions.txt" /usr/local/share/baseline-scan/versions.txt
rm -rf "$tmp" "$HOME/.cache"
cat /usr/local/share/baseline-scan/versions.txt | sed "s/^/    /"
'
sbx exec "$BUILD" sh -c "$PROVISION" sh "$COOLDOWN_DAYS" \
  "${GITLEAKS_VERSION:-}" "${OSV_SCANNER_VERSION:-}" "${SYFT_VERSION:-}"

echo "==> Save template $REPO:$TAG"
sbx stop "$BUILD" >/dev/null
sbx template save "$BUILD" "$REPO:$TAG"

echo
echo "Done. Scan sandbox from the template:"
echo "  sbx create --clone --pull never -t $REPO:$TAG --name <name> shell <project-path>"
