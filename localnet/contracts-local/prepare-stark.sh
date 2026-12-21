#!/usr/bin/env bash
# Export only the pinned sources. Never patch the submodule checkout.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
base=3fff0bc2aa2bf791a91fca0a3c4f0a695eee0a24
dest=${1:?destination directory required}
[[ $(git -C "$here/../contracts" rev-parse HEAD) == "$base" && ! -e "$dest/src" ]]
git -C "$here/../contracts" archive "$base" src | tar xf - -C "$dest"
(cd "$dest" && GIT_CEILING_DIRECTORIES="$(cd .. && pwd -P)" git apply --unidiff-zero --no-index "$here/stark.patch")
