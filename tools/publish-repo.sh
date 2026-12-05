#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Build packaging/deepseek-harness and publish it as a pacman repository on this
# project's GitHub Pages (branch gh-pages):
#
#   https://victorcarmo2003.github.io/deepseek-harness/install.sh
#   https://victorcarmo2003.github.io/deepseek-harness/x86_64/deepseek-harness.db ...
#
#   tools/publish-repo.sh           build the package and publish it with the page
#   tools/publish-repo.sh --site    only install.sh and the page
#
# The PKGBUILD builds from the tag v<pkgver>: push it first. Keeps only the newest
# build. Needs makepkg, repo-add and the package's makedepends installed.
set -eu

here=$(cd "$(dirname "$0")/.." && pwd)
work=${WORK:-$here/.repo-build}
site=$work/site
arch=x86_64
db=deepseek-harness
pkg=deepseek-harness
build=1
[ "${1:-}" = --site ] && build=0

mkdir -p "$work"
git -C "$here" worktree remove --force "$site" 2>/dev/null || true
rm -rf "$site"
git -C "$here" fetch -q origin gh-pages 2>/dev/null || true
if git -C "$here" rev-parse -q --verify origin/gh-pages >/dev/null; then
    git -C "$here" worktree add -f "$site" origin/gh-pages -B gh-pages >/dev/null
else
    git -C "$here" worktree add -f --detach "$site" >/dev/null
    git -C "$site" checkout -q --orphan gh-pages
    git -C "$site" rm -rqf .
fi
mkdir -p "$site/$arch"

if [ $build = 1 ]; then
    ver=$(sed -n 's/^pkgver=//p' "$here/packaging/$pkg/PKGBUILD")
    git -C "$here" ls-remote --exit-code --tags origin "v$ver" >/dev/null ||
        { echo "tag v$ver is not on origin: git tag v$ver && git push origin v$ver" >&2; exit 1; }
    echo "== $pkg $ver"
    rm -rf "${work:?}/$pkg" "$work/out"
    mkdir -p "$work/$pkg"
    cp "$here/packaging/$pkg/PKGBUILD" "$work/$pkg/"
    (cd "$work/$pkg" && PKGDEST="$work/out" makepkg -f --noconfirm --cleanbuild)
    for f in "$work/out/$pkg"-[0-9]*.pkg.tar.zst; do
        [ -f "$f" ] || continue
        rm -f "$site/$arch/$pkg"-[0-9]*.pkg.tar.zst
        cp "$f" "$site/$arch/"
        repo-add -q -R "$site/$arch/$db.db.tar.gz" "$site/$arch/$(basename "$f")"
    done
fi

# GitHub Pages serves no symlinks: real copies of the database files.
for x in db files; do
    if [ -L "$site/$arch/$db.$x" ]; then
        rm "$site/$arch/$db.$x"
        cp "$site/$arch/$db.$x.tar.gz" "$site/$arch/$db.$x"
    fi
done
cp "$here/install.sh" "$site/install.sh"
touch "$site/.nojekyll"
cat >"$site/index.html" <<'EOF'
<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>DeepSeek Harness on Linux</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:46em;margin:3em auto;padding:0 1em}pre{background:#f3f3f3;padding:.8em;overflow:auto}code{background:#f3f3f3;padding:0 .2em}</style>
<h1>DeepSeek Harness on Linux</h1>
<p>The DeepSeek Harness desktop app, which DeepSeek only ships for Windows, on Arch Linux and derivatives (CachyOS, EndeavourOS, Manjaro...), x86_64, in a Wayland session. It runs on <a href="https://github.com/victorcarmo2003/winbridge">WinBridge</a>, a Windows compatibility layer written from scratch (not Wine or Proton).</p>
<p>First add the repository:</p>
<pre>curl -fsSL https://victorcarmo2003.github.io/deepseek-harness/install.sh | sh</pre>
<p>Then install:</p>
<pre>sudo pacman -S deepseek-harness</pre>
<p><code>yay</code> and <code>paru</code> work the same, and it updates with the rest of the system (<code>sudo pacman -Syu</code>). Open <b>DeepSeek Harness</b> from the applications menu, or run <code>deepseek-harness</code>.</p>
<p>On the first start the app is downloaded from DeepSeek's own servers (about 300 MB), and a newer version is downloaded before each start. No DeepSeek file is hosted here and the app is never modified. Not affiliated with DeepSeek.</p>
<p>Other distributions, the script and the source: <a href="https://github.com/victorcarmo2003/deepseek-harness">github.com/victorcarmo2003/deepseek-harness</a></p>
EOF

git -C "$site" add -A
if git -C "$site" diff --cached --quiet; then
    echo "nothing changed"
else
    git -C "$site" commit -q -m "repo: ${ver:-site}"
    git -C "$site" push -q origin gh-pages
    echo "published: https://victorcarmo2003.github.io/deepseek-harness/"
fi
git -C "$here" worktree remove --force "$site"
