#!/usr/bin/env bash
# Local dry run of the release: the same checks and build as the Create Release workflow,
# then an npm publish --dry-run of the built tarball. Creates no tag, no release and
# publishes nothing.
#
#   node/scripts/release/dry_run.sh [--out <dir>] [--skip-tests]
#
# Needs git, node, npm, unzip and sha256sum; gh (logged in) to also check draft releases.
# Builds from HEAD: commit what should be in the release first.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

out_dir=""
skip_tests=false
while [[ $# -gt 0 ]]; do
  case "$1" in
    --out) out_dir="${2:?--out needs a folder}"; shift 2 ;;
    --skip-tests) skip_tests=true; shift ;;
    *) die "usage: dry_run.sh [--out <dir>] [--skip-tests]" ;;
  esac
done
[[ -n "$out_dir" ]] || out_dir="$(mktemp -d)"

repo_root="$(git rev-parse --show-toplevel)"
outputs="$(mktemp)"
trap 'rm -f "$outputs"' EXIT
value() { sed -n "s/^$1=//p" "$outputs" | tail -1; }

log "1/4 Version"
GITHUB_OUTPUT="$outputs" DRY_RUN=true "$RELEASE_SCRIPTS_DIR/preflight.sh"
version="$(value version)"
prerelease="$(value prerelease)"
version_ok="$(value version_ok)"

if [[ "$skip_tests" == "true" ]]; then
  warn "2/4 Tests skipped (--skip-tests)"
else
  log "2/4 Tests"
  (cd "$repo_root/node" && npm test >&2)
fi

log "3/4 Build"
GITHUB_OUTPUT="$outputs" "$RELEASE_SCRIPTS_DIR/build.sh" "$out_dir"
mcpb="$(value mcpb)"
tgz="$(value tgz)"
build_version="$(value version)"
[[ "$build_version" == "$version" ]] ||
  die "the working tree declares $version but HEAD builds $build_version: commit the version bump first"

log "4/4 npm (dry run)"
GITHUB_OUTPUT="$outputs" npm_preflight "$version" "$prerelease"
dist_tag="$(value dist_tag)"
if [[ "$(value already_published)" == "true" ]]; then
  warn "$PACKAGE_NAME@$version is already on npm: Publish NPM would skip it"
fi
(cd "$out_dir" && npm publish --dry-run --ignore-scripts --access public --tag "$dist_tag" "./$tgz" >&2)

prerelease_flag=""
[[ "$prerelease" == "true" ]] && prerelease_flag=" --prerelease"
cat >&2 <<EOF

──────────────── Dry run summary ────────────────
Version     $version (prerelease: $prerelease)
Version ok  $version_ok
Files       $out_dir/$mcpb
            $out_dir/$tgz
            $out_dir/SHA256SUMS

Create Release would run:
  gh release create v$version $mcpb $tgz SHA256SUMS --draft$prerelease_flag \\
    --target $(git -C "$repo_root" rev-parse HEAD) --title v$version --generate-notes
Publish NPM would run, once the draft is published:
  npm publish ./$tgz --access public --tag $dist_tag --provenance
─────────────────────────────────────────────────
EOF

[[ "$version_ok" == "true" ]] || die "dry run failed: v$version is not newer than the latest release"
log "Dry run passed"
