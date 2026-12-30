# Shared helpers for the release scripts. Source it; do not run it.
# shellcheck shell=bash disable=SC2034  # variables used by the scripts that source it

PACKAGE_NAME="@convisoappsec/mcp"
MCPB_CLI="@anthropic-ai/mcpb@2.1.2"

RELEASE_SCRIPTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VERSION_MJS="$RELEASE_SCRIPTS_DIR/version.mjs"

log() { printf '==> %s\n' "$*" >&2; }
warn() {
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then printf '::warning::%s\n' "$*" >&2; else printf 'warning: %s\n' "$*" >&2; fi
}
error() {
  if [[ -n "${GITHUB_ACTIONS:-}" ]]; then printf '::error::%s\n' "$*" >&2; else printf 'error: %s\n' "$*" >&2; fi
}
die() { error "$*"; exit 1; }

# Writes key=value to the step outputs in Actions, and to stderr locally.
set_output() {
  if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
    printf '%s=%s\n' "$1" "$2" >>"$GITHUB_OUTPUT"
  else
    printf '    %s=%s\n' "$1" "$2" >&2
  fi
}

is_prerelease_version() { [[ "$1" == *-* ]]; }

# Prints every version already taken, one per line: git tags v* on origin and every GitHub
# release, drafts included (a draft has no tag until it is published).
collect_existing_versions() {
  local repo_root="$1" tags releases
  tags="$(git -C "$repo_root" ls-remote --tags --refs origin 'v*')" ||
    die "could not list the tags on origin"
  printf '%s\n' "$tags" | sed -n 's#.*refs/tags/##p'
  if releases="$(gh release list --limit 1000 --json tagName --jq '.[].tagName' 2>/dev/null)"; then
    printf '%s\n' "$releases"
  elif [[ -n "${GITHUB_ACTIONS:-}" ]]; then
    die "could not list the GitHub releases"
  else
    warn "gh could not list the releases (not logged in?); draft releases were not checked"
  fi
}

# Fails unless every entry of the npm tarball is one the package ships.
check_tgz_contents() {
  local tgz="$1" listing unexpected
  listing="$(tar -tzf "$tgz")" || die "could not read $tgz"
  unexpected="$(printf '%s\n' "$listing" |
    grep -Ev '^package/(package\.json|README\.md|LICENSE|src/conviso_mcp/[A-Za-z0-9_./-]+)$' || true)"
  [[ -z "$unexpected" ]] || die "unexpected files in $(basename "$tgz"):"$'\n'"$unexpected"
  for required in package/package.json package/src/conviso_mcp/server.js; do
    grep -qxF "$required" <<<"$listing" || die "$(basename "$tgz") is missing $required"
  done
}

# Fails unless the bundle holds the runtime files and nothing from the repository that is
# not loaded at runtime (tests, scripts, local env files, logs, dev dependencies).
check_mcpb_contents() {
  local mcpb="$1" listing unexpected
  listing="$(unzip -Z1 "$mcpb")" || die "could not read $mcpb"
  unexpected="$(printf '%s\n' "$listing" |
    grep -Ev '^(manifest\.json|package\.json|package-lock\.json|README\.md|LICENSE|\.mcpbignore|assets/.*|src/.*|node_modules/.*)$' || true)"
  [[ -z "$unexpected" ]] || die "unexpected top-level files in $(basename "$mcpb"):"$'\n'"$unexpected"
  unexpected="$(printf '%s\n' "$listing" | grep -E '^node_modules/graphql/|\.mcpb$|\.log$' || true)"
  [[ -z "$unexpected" ]] || die "dev-only or local files in $(basename "$mcpb"):"$'\n'"$unexpected"
  for required in manifest.json package.json src/conviso_mcp/server.js \
    node_modules/@modelcontextprotocol/sdk/package.json; do
    grep -qxF "$required" <<<"$listing" || die "$(basename "$mcpb") is missing $required"
  done
}

# Prints the result of npm view, or nothing when npm answers E404 (no such package or
# version). Any other failure (network, timeout, registry error) stops the script.
npm_view_or_absent() {
  local stdout stderr status
  stderr="$(mktemp)"
  status=0
  stdout="$(npm view "$@" 2>"$stderr")" || status=$?
  if [[ $status -eq 0 ]]; then
    rm -f "$stderr"
    printf '%s' "$stdout"
  elif grep -q 'E404' "$stderr"; then
    rm -f "$stderr"
  else
    cat "$stderr" >&2
    rm -f "$stderr"
    die "npm view $* failed (exit $status); not treating it as absent"
  fi
}

# Decides the npm dist-tag and whether the version is already on npm. Sets the outputs
# dist_tag and already_published. Fails when publishing as latest would move latest back.
npm_preflight() {
  local version="$1" prerelease="$2" published latest dist_tag
  published="$(npm_view_or_absent "$PACKAGE_NAME@$version" version)"
  if [[ "$prerelease" == "true" ]] || is_prerelease_version "$version"; then
    dist_tag="next"
  else
    dist_tag="latest"
  fi
  if [[ -n "$published" ]]; then
    set_output already_published true
  else
    set_output already_published false
    if [[ "$dist_tag" == "latest" ]]; then
      latest="$(npm_view_or_absent "$PACKAGE_NAME" dist-tags.latest)"
      if [[ -n "$latest" ]]; then
        printf '%s\n' "$latest" | node "$VERSION_MJS" check-newer "$version" ||
          die "npm latest is $latest; $version would move it back. Publish it as a prerelease instead."
      fi
    fi
  fi
  set_output dist_tag "$dist_tag"
}
