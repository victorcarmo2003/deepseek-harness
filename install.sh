#!/bin/sh
# SPDX-License-Identifier: LGPL-2.1-or-later
# Adds the deepseek-harness pacman repository (Arch Linux and derivatives: CachyOS,
# EndeavourOS, Manjaro...):
#
#   curl -fsSL https://victorcarmo2003.github.io/deepseek-harness/install.sh | sh
#
# then install with pacman (or yay/paru), and update with the rest of the system:
#
#   sudo pacman -S deepseek-harness
#
# What it does: appends [deepseek-harness] to /etc/pacman.conf and syncs it (asks for
# your password). `... | sh -s remove` takes the package and the repository out again,
# but not your DeepSeek Harness data.
set -eu

REPO=deepseek-harness
SERVER='https://victorcarmo2003.github.io/deepseek-harness/$arch'
say() { printf '\033[1;34m::\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m!!\033[0m %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" != 0 ] || die "run this as your own user, not root; it asks for sudo when it needs it"
command -v pacman >/dev/null 2>&1 || die "this installer is for Arch Linux and derivatives (pacman not found)"
[ "$(uname -m)" = x86_64 ] || die "only x86_64 is supported"
sudo=sudo
command -v sudo >/dev/null 2>&1 || { command -v doas >/dev/null 2>&1 && sudo=doas; } || die "sudo not found"

data=${XDG_DATA_HOME:-$HOME/.local/share}
mark="# added by deepseek-harness install.sh"

repo_present() { grep -q "^\[$REPO\]" /etc/pacman.conf; }

add_repo() {
    if repo_present; then
        say "pacman repository [$REPO] already configured"
    else
        say "adding the [$REPO] pacman repository to /etc/pacman.conf"
        # Unsigned for now: pacman checks the files come whole, not who built them.
        printf '\n%s\n[%s]\nSigLevel = Optional TrustAll\nServer = %s\n' "$mark" "$REPO" "$SERVER" |
            $sudo tee -a /etc/pacman.conf >/dev/null
    fi
    $sudo pacman -Sy
}

remove() {
    if repo_present; then
        if pacman -Qq deepseek-harness >/dev/null 2>&1; then $sudo pacman -Rns --noconfirm deepseek-harness; fi
        $sudo sed -i "/^$mark\$/,/^Server = /d" /etc/pacman.conf
        say "removed the package and the [$REPO] repository"
    fi
    say "Your DeepSeek Harness data (app, login, settings) stays in $data/deepseek-harness; delete it yourself if you want."
}

case ${1:-} in
    "")
        add_repo
        say "done. Install with:  sudo pacman -S deepseek-harness"
        ;;
    remove) remove ;;
    *) die "usage: install.sh [remove]" ;;
esac
