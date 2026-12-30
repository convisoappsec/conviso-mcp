#!/usr/bin/env bash
# Downloads the npm tarball of a GitHub release and checks it before it goes to npm:
# release state, checksum, build provenance (it must come from the Create Release
# workflow on main), package name, version and contents, and the npm state.
#
#   DRY_RUN=true|false node/scripts/release/verify_release.sh <tag> <output_dir>
#
# Outside GitHub Actions, SKIP_PROVENANCE=1 skips the checksum and provenance checks, to
# rehearse against releases made by hand before this workflow existed. Ignored in Actions.
# Outputs: version, tgz, dist_tag, already_published.
set -euo pipefail
# shellcheck source=lib.sh
source "$(dirname "${BASH_SOURCE[0]}")/lib.sh"

[[ $# -eq 2 ]] || die "usage: verify_release.sh <tag> <output_dir>"
tag="$1"
dry_run="${DRY_RUN:-true}"
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]] ||
  die "\"$tag\" is not a release tag (expected vX.Y.Z or vX.Y.Z-pre.N)"
version="${tag#v}"
tgz="convisoappsec-mcp-$version.tgz"

repo="${GH_REPO:-$(gh repo view --json nameWithOwner --jq .nameWithOwner)}"

log "Reading release $tag of $repo"
state="$(gh release view "$tag" --repo "$repo" --json isDraft,isPrerelease \
  --jq '"\(.isDraft) \(.isPrerelease)"')" ||
  die "release $tag not found (a draft is only visible with write access: publish the draft first)"
read -r is_draft is_prerelease <<<"$state"
if [[ "$is_draft" == "true" ]]; then
  [[ "$dry_run" == "true" ]] || die "release $tag is still a draft: publish it on GitHub before npm"
  warn "release $tag is still a draft (dry run: continuing)"
fi

mkdir -p "$2"
out_dir="$(cd "$2" && pwd)"
rm -f "$out_dir/$tgz" "$out_dir/SHA256SUMS"
gh release download "$tag" --repo "$repo" --dir "$out_dir" --pattern "$tgz" --pattern SHA256SUMS ||
  die "could not download the files of release $tag"

skip_provenance=false
if [[ "${SKIP_PROVENANCE:-}" == "1" && -z "${GITHUB_ACTIONS:-}" ]]; then
  skip_provenance=true
  warn "SKIP_PROVENANCE=1: the checksum and build provenance of $tgz are NOT checked"
fi

[[ -f "$out_dir/$tgz" ]] || die "release $tag has no $tgz attached"
if [[ "$skip_provenance" == "true" ]]; then
  :
elif [[ ! -f "$out_dir/SHA256SUMS" ]]; then
  die "release $tag has no SHA256SUMS attached: it was not made by the Create Release workflow"
else
  log "Checking the checksum"
  awk -v file="$tgz" 'NF == 2 && $2 == file && length($1) == 64 && $1 ~ /^[0-9a-f]+$/' "$out_dir/SHA256SUMS" >"$out_dir/SHA256SUMS.tgz"
  [[ -s "$out_dir/SHA256SUMS.tgz" ]] || die "SHA256SUMS has no line for $tgz"
  (cd "$out_dir" && sha256sum --check --strict SHA256SUMS.tgz >&2) || die "checksum mismatch for $tgz"
  rm -f "$out_dir/SHA256SUMS.tgz"

  log "Checking that $tgz was built by the Create Release workflow on main"
  gh attestation verify "$out_dir/$tgz" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yml" \
    --source-ref refs/heads/main >&2 ||
    die "$tgz has no valid build provenance from $repo/.github/workflows/release.yml on main"
fi

log "Checking the package"
manifest="$(tar -xzOf "$out_dir/$tgz" package/package.json)"
name_in_tgz="$(node -e 'const p=JSON.parse(process.argv[1]);process.stdout.write(`${p.name} ${p.version}`)' "$manifest")"
[[ "$name_in_tgz" == "$PACKAGE_NAME $version" ]] ||
  die "$tgz declares \"$name_in_tgz\", expected \"$PACKAGE_NAME $version\""
check_tgz_contents "$out_dir/$tgz"

log "Checking npm"
npm_preflight "$version" "$is_prerelease"

set_output version "$version"
set_output tgz "$out_dir/$tgz"
