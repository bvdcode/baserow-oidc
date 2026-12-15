#!/usr/bin/env bash
set -euo pipefail

plugin=plugins/baserow_oidc
version=$(git show "HEAD:$plugin/baserow_plugin_info.json" | jq -er .version)
if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "Invalid plugin version: $version" >&2
  exit 1
fi

name="baserow-oidc-$version"
mkdir -p dist
git archive --format=tar.gz --prefix="$name/" --output="dist/$name.tar.gz" HEAD -- \
  README.md \
  "$plugin/baserow_plugin_info.json" \
  "$plugin/backend/pyproject.toml" \
  "$plugin/backend/src/baserow_oidc" \
  "$plugin/web-frontend/package.json" \
  "$plugin/web-frontend/integrate.mjs" \
  "$plugin/web-frontend/modules"
echo "dist/$name.tar.gz"
