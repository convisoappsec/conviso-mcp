#!/usr/bin/env bash
# Checks the version before a release: every file declares the same version, and that
# version is greater than every existing tag and release (drafts included).
#
#   DRY_RUN=true|false PRERELEASE_INPUT=true|false node/scripts/release/preflight.sh
#
# Not a dry run: fails at the first problem. Dry run: reports the problem, sets
# version_ok=false and exits 0, so the build still runs and shows everything else.
# Outputs: version, prerelease, version_ok.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

dry_run="${DRY_RUN:-true}"
repo_root="$(git rev-parse --show-toplevel)"

version="$(node "$VERSION_MJS" check-files "$repo_root")"
set_output version "$version"
log "Version declared in every file: $version"

prerelease=false
if [[ "${PRERELEASE_INPUT:-false}" == "true" ]] || is_prerelease_version "$version"; then
  prerelease=true
fi
set_output prerelease "$prerelease"

# Outside the if, so that a failure to list tags or releases stops here with its own error
# instead of being reported as an old version.
existing="$(collect_existing_versions "$repo_root")"
if printf '%s\n' "$existing" | node "$VERSION_MJS" check-newer "$version"; then
  set_output version_ok true
  log "v$version is newer than every existing tag and release"
else
  set_output version_ok false
  message="v$version is not newer than the latest release. Bump the version in node/package.json, node/package-lock.json, node/manifest.json, .cursor-plugin/plugin.json and mcp.json first."
  [[ "$dry_run" == "true" ]] || die "$message"
  error "$message (dry run: continuing to show the rest)"
fi
