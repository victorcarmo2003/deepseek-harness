#!/bin/sh
# instalar-deepseek-harness.sh - instala o DeepSeek Harness (app de Windows) para rodar
# no WinBridge, no usuário e em qualquer distro (no Arch e derivados há o pacote:
# README). Entrada no menu de aplicativos, ícone e nome próprios.
#
#   tools/instalar-deepseek-harness.sh [instalador.exe] [--dev]
#   tools/instalar-deepseek-harness.sh --remover
#
# O que faz (tudo no usuário, sem root):
# 1. WinBridge: compila o repositório e copia o resultado para
#    ~/.local/lib/deepseek-harness/winbridge (uma cópia só deste app: não mexe em outro
#    WinBridge instalado, como o do Roblox Studio, e um rebuild do repositório não a
#    afeta). Com --dev, usa o build/ do repositório direto. Com o app aberto, a cópia
#    fica como está (os processos dele abrem filhos a partir desse binário).
# 2. ~/.local/bin/deepseek-harness: o launcher de packaging/deepseek-harness, o mesmo
#    do pacote. Ele baixa o app do site oficial da DeepSeek na primeira vez, atualiza
#    antes de abrir quando sai versão nova, põe o ícone do app no tema do usuário e
#    abre num scope systemd "DeepSeek Harness" (gerenciadores de tarefas agrupam os
#    processos com esse nome). `deepseek-harness --help` explica.
# 3. ~/.local/share/applications/deepseek-harness.desktop: "DeepSeek Harness" no menu,
#    com StartupWMClass="deepseek harness.exe", então barras e o Hyprland associam a
#    janela ao atalho e ao ícone.
# 4. App: com um instalador oficial (deepseek-harness-*-win-x64.exe) dado ou achado em
#    ~/Downloads, instala já a partir dele (sem baixar de novo); senão, o launcher baixa
#    na primeira abertura. Tudo em ~/.local/share/deepseek-harness, com o prefixo
#    (login, configurações), que reinstalar ou atualizar não apaga.
#
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

eu=$(readlink -f "$0")
repo=$(dirname "$(dirname "$eu")")
dev=0 remover=0 instalador=
for a in "$@"; do
    case $a in
        --dev) dev=1 ;;
        --remover) remover=1 ;;
        -h|--help) sed -n '2,30p' "$eu" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "uso: $0 [instalador.exe] [--dev] | --remover" >&2; exit 2 ;;
        *) instalador=$a ;;
    esac
done

dados=${XDG_DATA_HOME:-$HOME/.local/share}
raiz=$dados/deepseek-harness
apps=$dados/applications
icones=$dados/icons/hicolor
lancador=$HOME/.local/bin/deepseek-harness
desktop=$apps/deepseek-harness.desktop
wbdir=$HOME/.local/lib/deepseek-harness/winbridge

atualizar_caches() {
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$apps" || true
    command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 >/dev/null 2>&1 || true
}
falta() { echo "$0: falta $1. $2" >&2; exit 1; }
aberto() { pgrep -fx ".*$raiz/app/DeepSeek Harness.exe.*" >/dev/null 2>&1; }

if [ $remover = 1 ]; then
    rm -f "$lancador" "$desktop"
    rm -f "$icones"/*/apps/deepseek-harness.png "$icones"/*/apps/"deepseek harness.exe".png
    rm -rf "$HOME/.local/lib/deepseek-harness"
    atualizar_caches
    echo "Atalho, ícones, launcher e WinBridge do app removidos."
    echo "O app e o prefixo (login, configurações) continuam em $raiz; apague à mão se quiser."
    exit 0
fi

command -v 7z >/dev/null 2>&1 || falta "o 7z" "Arch/CachyOS: sudo pacman -S 7zip; Debian/Ubuntu: sudo apt install 7zip"
command -v curl >/dev/null 2>&1 || falta "o curl" "instale o pacote curl"
command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 ||
    falta "o mingw-w64" "Arch/CachyOS: sudo pacman -S mingw-w64-gcc; Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64"

# 1. WinBridge
echo "== WinBridge: compilando (a primeira vez demora alguns minutos)"
make -C "$repo" -j"$(nproc)" >/dev/null
if [ $dev = 1 ]; then
    wb=$repo/build/winbridge
elif aberto && [ -x "$wbdir/winbridge" ]; then
    echo "aviso: o DeepSeek Harness está aberto; o WinBridge do app fica como está (feche e rode de novo para atualizar)"
    wb=$wbdir/winbridge
else
    # o mesmo arranjo do make install: o binário acha as DLLs em <pasta>/lib/x86_64-windows
    rm -rf "$wbdir.novo"
    mkdir -p "$wbdir.novo/lib/x86_64-windows"
    install -m755 "$repo/build/winbridge" "$wbdir.novo/winbridge"
    install -m755 "$repo/build/lib/winbridge-gui.so" "$wbdir.novo/lib/winbridge-gui.so"
    install -m644 "$repo"/build/lib/x86_64-windows/*.dll "$repo"/build/lib/x86_64-windows/*.exe "$wbdir.novo/lib/x86_64-windows/"
    rm -rf "$wbdir"
    mv "$wbdir.novo" "$wbdir"
    wb=$wbdir/winbridge
fi

# 2. Launcher
mkdir -p "$(dirname "$lancador")"
sed "s|@WINBRIDGE@|$wb|" "$repo/packaging/deepseek-harness/deepseek-harness" >"$lancador.novo"
chmod 755 "$lancador.novo"
mv "$lancador.novo" "$lancador"

# 3. Menu de aplicativos (Exec com o caminho completo: ~/.local/bin nem sempre está no PATH do menu)
mkdir -p "$apps"
sed "s|^Exec=deepseek-harness|Exec=$lancador|" "$repo/packaging/deepseek-harness/deepseek-harness.desktop" >"$desktop"

# instalações antigas deste script guardavam a versão em "versao"
if [ -f "$raiz/versao" ]; then
    [ -f "$raiz/version" ] || mv "$raiz/versao" "$raiz/version"
    rm -f "$raiz/versao"
fi

# 4. App a partir de um instalador já baixado
if [ -z "$instalador" ]; then
    downloads=$(xdg-user-dir DOWNLOAD 2>/dev/null || true)
    [ -n "$downloads" ] && [ -d "$downloads" ] || downloads=$HOME/Downloads
    instalador=$(ls -t "$downloads"/deepseek-harness-*-win-x64.exe 2>/dev/null | head -n1 || true)
fi
if [ -n "$instalador" ]; then
    v=$(basename "$instalador" | sed -n 's/^deepseek-harness-\(.*\)-win-x64\.exe$/\1/p')
    if [ -n "$v" ] && [ "$v" = "$(cat "$raiz/version" 2>/dev/null)" ] && [ -f "$raiz/app/DeepSeek Harness.exe" ]; then
        echo "== App: versão $v já instalada"
    else
        echo "== App: instalando de $(basename "$instalador")"
        "$lancador" --install "$instalador"
    fi
else
    echo "== App: será baixado do site da DeepSeek na primeira abertura"
fi

atualizar_caches
echo
echo "Pronto: \"DeepSeek Harness\" no menu de aplicativos, ou $lancador no terminal."
case ":$PATH:" in *":$(dirname "$lancador"):"*) ;; *) echo "($(dirname "$lancador") não está no PATH: use o caminho completo ou o menu)";; esac
