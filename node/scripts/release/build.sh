#!/usr/bin/env bash
# Builds the release files from the committed tree (HEAD), never from the working tree:
#   conviso-mcp-<version>.mcpb, convisoappsec-mcp-<version>.tgz and SHA256SUMS.
#
#   node/scripts/release/build.sh <output_dir>
#
# Outputs (GITHUB_OUTPUT in Actions): version, mcpb, tgz.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -eq 1 ]] || die "usage: build.sh <output_dir>"
mkdir -p "$1"
out_dir="$(cd "$1" && pwd)"
[[ -z "$(ls -A "$out_dir")" ]] || die "$out_dir must be empty"

repo_root="$(git rev-parse --show-toplevel)"
if [[ -n "$(git -C "$repo_root" status --porcelain -- node .cursor-plugin mcp.json)" ]]; then
  warn "node/, .cursor-plugin/ or mcp.json has uncommitted changes; they are NOT in the build (HEAD only)"
fi

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT

log "Exporting $(git -C "$repo_root" rev-parse --short HEAD) to a clean staging folder"
git -C "$repo_root" archive --format=tar HEAD node .cursor-plugin mcp.json | tar -x -C "$stage"

version="$(node "$VERSION_MJS" check-files "$stage")"
log "Version $version"

cd "$stage/node"
log "Installing production dependencies"
npm ci --omit=dev --ignore-scripts --no-audit --no-fund >&2

mcpb="conviso-mcp-$version.mcpb"
tgz="convisoappsec-mcp-$version.tgz"

# The mcpb CLI is fetched by npx without a lockfile: never let its dependencies run
# install scripts.
log "Validating the manifest and packing $mcpb"
NPM_CONFIG_IGNORE_SCRIPTS=true npx --yes "$MCPB_CLI" validate manifest.json >&2
NPM_CONFIG_IGNORE_SCRIPTS=true npx --yes "$MCPB_CLI" pack . "$out_dir/$mcpb" >&2

log "Packing $tgz"
npm pack --ignore-scripts --pack-destination "$out_dir" >&2
[[ -f "$out_dir/$tgz" ]] || die "npm pack did not produce $tgz"

log "Checking the contents"
check_mcpb_contents "$out_dir/$mcpb"
check_tgz_contents "$out_dir/$tgz"

(cd "$out_dir" && sha256sum "$mcpb" "$tgz" >SHA256SUMS)
log "Built in $out_dir:"
(cd "$out_dir" && ls -l "$mcpb" "$tgz" SHA256SUMS >&2 && cat SHA256SUMS >&2)

set_output version "$version"
set_output mcpb "$mcpb"
set_output tgz "$tgz"
