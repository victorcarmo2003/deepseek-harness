#!/bin/sh
# instalar-deepseek-harness.sh - instala o DeepSeek Harness (app de Windows) para rodar
# no WinBridge, com entrada no menu de aplicativos, ícone e nome próprios.
#
#   tools/instalar-deepseek-harness.sh [instalador.exe] [--dev]
#   tools/instalar-deepseek-harness.sh --remover
#
# O que faz (tudo no usuário, sem root):
# 1. WinBridge: compila o repositório e copia o resultado para
#    ~/.local/lib/deepseek-harness/winbridge (uma cópia só deste app: não mexe em outro
#    WinBridge instalado, como o do Roblox Studio, e um rebuild do repositório não a
#    afeta). Com --dev, usa o build/ do repositório direto.
# 2. App: o instalador oficial da DeepSeek (deepseek-harness-*-win-x64.exe). Sem
#    argumento, procura o mais novo em ~/Downloads (ou na pasta de downloads do
#    xdg-user-dir); se não achar, baixa do site oficial
#    (https://download.deepseek.com/desktop/dsh-latest-windows-x64.exe). O instalador é
#    um NSIS: o app vem do app-64.7z de dentro dele, extraído com o 7z, sem rodar nada
#    de Windows. Fica em ~/.local/share/deepseek-harness/app.
# 3. Prefixo (o "C:\" do app, com login e configurações):
#    ~/.local/share/deepseek-harness/prefix. Reinstalar ou atualizar não apaga.
# 4. Ícone: o resources/icon.png do próprio app, no tema hicolor, com o nome
#    deepseek-harness e também com o app_id das janelas ("deepseek harness.exe"), que
#    barras e seletores de janela (waybar, rofi) usam para achar o ícone.
# 5. ~/.local/bin/deepseek-harness: abre o app num scope systemd
#    app-deepseek\x2dharness-*.scope com a descrição "DeepSeek Harness", então
#    gerenciadores de tarefas (Mission Center, KDE, systemd-cgls) agrupam o app e os
#    processos filhos sob esse nome. Log em ~/.cache/deepseek-harness.log.
# 6. ~/.local/share/applications/deepseek-harness.desktop: "DeepSeek Harness" no menu,
#    com StartupWMClass="deepseek harness.exe", então a barra de tarefas e o Hyprland
#    associam a janela ao atalho e ao ícone.
#
# Rodar de novo atualiza (WinBridge e, com um instalador novo, o app).
#
# SPDX-License-Identifier: LGPL-2.1-or-later
set -eu

eu=$(readlink -f "$0")
ferr=$(dirname "$eu")
repo=$(dirname "$ferr")
url_oficial=https://download.deepseek.com/desktop/dsh-latest-windows-x64.exe

dev=0 remover=0 instalador=
for a in "$@"; do
    case $a in
        --dev) dev=1 ;;
        --remover) remover=1 ;;
        -h|--help) sed -n '2,33p' "$eu" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "uso: $0 [instalador.exe] [--dev] | --remover" >&2; exit 2 ;;
        *) instalador=$a ;;
    esac
done

dados=${XDG_DATA_HOME:-$HOME/.local/share}
raiz=$dados/deepseek-harness
apps=$dados/applications
icones=$dados/icons/hicolor
bin=$HOME/.local/bin
lancador=$bin/deepseek-harness
desktop=$apps/deepseek-harness.desktop
wbdir=$HOME/.local/lib/deepseek-harness/winbridge
classe="deepseek harness.exe"          # app_id das janelas: o nome do exe em minúsculas

atualizar_caches() {
    command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q "$apps" || true
    command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q -t "$icones" 2>/dev/null || true
    command -v kbuildsycoca6 >/dev/null 2>&1 && kbuildsycoca6 >/dev/null 2>&1 || true
}

falta() { echo "$0: falta $1. $2" >&2; exit 1; }

if [ $remover = 1 ]; then
    rm -f "$lancador" "$desktop"
    rm -f "$icones"/*/apps/deepseek-harness.png "$icones"/*/apps/"$classe".png
    rm -rf "$HOME/.local/lib/deepseek-harness"
    atualizar_caches
    echo "Atalho, ícones, launcher e WinBridge do app removidos."
    echo "O app e o prefixo (login, configurações) continuam em $raiz; apague à mão se quiser."
    exit 0
fi

command -v 7z >/dev/null 2>&1 || falta "o 7z" "Arch/CachyOS: sudo pacman -S 7zip; Debian/Ubuntu: sudo apt install 7zip"

# 1. WinBridge
[ -f "$repo/Makefile" ] && [ -d "$repo/src/wbcore" ] || { echo "$0: rode de dentro do repositório" >&2; exit 1; }
command -v x86_64-w64-mingw32-gcc >/dev/null 2>&1 ||
    falta "o mingw-w64" "Arch/CachyOS: sudo pacman -S mingw-w64-gcc; Debian/Ubuntu: sudo apt install gcc-mingw-w64-x86-64"
echo "== WinBridge: compilando (a primeira vez demora alguns minutos)"
make -C "$repo" -j"$(nproc)" >/dev/null
aberto() { pgrep -fx ".*$raiz/app/DeepSeek Harness.exe.*" >/dev/null 2>&1; }
if [ $dev = 1 ]; then
    wb=$repo/build/winbridge
elif aberto && [ -x "$wbdir/winbridge" ]; then
    # trocar o binário com o app rodando quebraria os processos que ele ainda vai abrir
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
[ -x "$wb" ] || { echo "$0: $wb não existe" >&2; exit 1; }

# 2. App
if [ -z "$instalador" ]; then
    downloads=$(xdg-user-dir DOWNLOAD 2>/dev/null || true)
    [ -n "$downloads" ] && [ -d "$downloads" ] || downloads=$HOME/Downloads
    instalador=$(ls -t "$downloads"/deepseek-harness-*-win-x64.exe "$downloads"/dsh-*windows-x64.exe 2>/dev/null | head -n1 || true)
fi
if [ -z "$instalador" ]; then
    if [ -d "$raiz/app" ] && [ -f "$raiz/app/DeepSeek Harness.exe" ]; then
        echo "== App: nenhum instalador novo em $downloads; mantendo o instalado"
    else
        mkdir -p "$HOME/.cache"
        instalador=$HOME/.cache/dsh-latest-windows-x64.exe
        echo "== App: baixando o instalador oficial ($url_oficial)"
        curl -fL --progress-bar -o "$instalador.part" "$url_oficial"
        mv "$instalador.part" "$instalador"
    fi
fi
# a mesma versão já instalada: não extrai de novo (o nome do instalador traz a versão)
if [ -n "$instalador" ] && [ -f "$raiz/app/DeepSeek Harness.exe" ]; then
    v=$(basename "$instalador" | sed -n 's/^deepseek-harness-\(.*\)-win-x64\.exe$/\1/p')
    if [ -n "$v" ] && [ "$v" = "$(cat "$raiz/versao" 2>/dev/null)" ]; then
        echo "== App: versão $v já instalada"
        instalador=
    fi
fi
if [ -n "$instalador" ]; then
    [ -f "$instalador" ] || { echo "$0: $instalador não existe" >&2; exit 1; }
    echo "== App: extraindo $(basename "$instalador")"
    tmp=$(mktemp -d)
    trap 'rm -rf "$tmp"' EXIT
    7z x -y -o"$tmp" "$instalador" '$PLUGINSDIR/app-64.7z' >/dev/null
    [ -f "$tmp/\$PLUGINSDIR/app-64.7z" ] || { echo "$0: $instalador não parece o instalador do DeepSeek Harness" >&2; exit 1; }
    mkdir -p "$raiz"
    rm -rf "$raiz/app.novo"
    7z x -y -o"$raiz/app.novo" "$tmp/\$PLUGINSDIR/app-64.7z" >/dev/null
    [ -f "$raiz/app.novo/DeepSeek Harness.exe" ] || { echo "$0: o app-64.7z não tem DeepSeek Harness.exe" >&2; exit 1; }
    rm -rf "$tmp"
    trap - EXIT
    if aberto; then
        echo "$0: o DeepSeek Harness está aberto; feche e rode de novo para trocar a versão" >&2
        rm -rf "$raiz/app.novo"
        exit 1
    fi
    rm -rf "$raiz/app.velho"
    [ -d "$raiz/app" ] && mv "$raiz/app" "$raiz/app.velho"
    mv "$raiz/app.novo" "$raiz/app"
    rm -rf "$raiz/app.velho"
    # a versão do app só aparece no nome do instalador (app/version é a do Electron)
    v=$(basename "$instalador" | sed -n 's/^deepseek-harness-\(.*\)-win-x64\.exe$/\1/p')
    if [ -n "$v" ]; then echo "$v" > "$raiz/versao"; else rm -f "$raiz/versao"; fi
fi
exe=$raiz/app/DeepSeek\ Harness.exe
versao=$(cat "$raiz/versao" 2>/dev/null || true)
mkdir -p "$raiz/prefix"

# 3. Ícone
echo "== Ícone"
png=$raiz/app/resources/icon.png
if [ -f "$png" ]; then
    for t in 16 24 32 48 64 128 256 512; do
        d=$icones/${t}x$t/apps
        mkdir -p "$d"
        if command -v magick >/dev/null 2>&1; then
            magick "$png" -resize ${t}x$t "$d/deepseek-harness.png"
        elif python3 -c 'import PIL' 2>/dev/null; then
            python3 -I -c 'import sys; from PIL import Image; Image.open(sys.argv[1]).resize((int(sys.argv[3]),)*2, Image.LANCZOS).save(sys.argv[2])' \
                "$png" "$d/deepseek-harness.png" $t
        elif [ $t = 512 ]; then
            cp "$png" "$d/deepseek-harness.png"     # sem redimensionar: o tema escala
        else
            continue
        fi
        cp "$d/deepseek-harness.png" "$d/$classe.png"
    done
else
    echo "aviso: $png não existe; sem ícone próprio"
fi

# 4. Launcher
mkdir -p "$bin"
cat > "$lancador" <<EOF
#!/bin/sh
# DeepSeek Harness no WinBridge (gerado por tools/instalar-deepseek-harness.sh; rode-o de
# novo para refazer ou atualizar)
export WB_PREFIX="\${WB_PREFIX:-$raiz/prefix}"
wb="$wb"
exe="$exe"
log="\$HOME/.cache/deepseek-harness.log"
mkdir -p "\$HOME/.cache"
[ -f "\$exe" ] || { echo "deepseek-harness: \$exe não existe; rode tools/instalar-deepseek-harness.sh" >&2; exit 1; }
# o DXVK grava logs na pasta atual: sem log, e o app abre a partir da própria pasta
export WB_ENV_DXVK_LOG_LEVEL="\${WB_ENV_DXVK_LOG_LEVEL:-none}"
cd "\$(dirname "\$exe")" || exit 1
# --no-sandbox: o sandbox do Chromium (tokens restritos, job objects) não existe no WinBridge.
# --disable-gpu: o processo de GPU não consegue apresentar na janela de outro processo;
# a composição por software desenha tudo. WB_DSH_FLAGS troca essas opções.
flags="\${WB_DSH_FLAGS:---no-sandbox --disable-gpu}"
# num scope app-<id do .desktop>-*.scope, como os ambientes gráficos fazem: gerenciadores
# de tarefas mostram o app e os processos filhos como "DeepSeek Harness"
if [ -z "\${WB_SEM_SCOPE:-}" ] && command -v systemd-run >/dev/null && command -v systemd-escape >/dev/null &&
   systemctl --user show-environment >/dev/null 2>&1; then
    exec systemd-run --user --scope --slice=app.slice --quiet --collect \\
        --description="DeepSeek Harness" \\
        --unit="app-\$(systemd-escape deepseek-harness)-\$\$.scope" \\
        "\$wb" "\$exe" \$flags "\$@" >"\$log" 2>&1
fi
exec "\$wb" "\$exe" \$flags "\$@" >"\$log" 2>&1
EOF
chmod 755 "$lancador"

# 5. Menu de aplicativos
mkdir -p "$apps"
cat > "$desktop" <<EOF
[Desktop Entry]
Type=Application
Name=DeepSeek Harness
GenericName=Agente de IA
Comment=DeepSeek Harness (Windows) rodando no WinBridge
Exec=$lancador
Icon=deepseek-harness
Terminal=false
Categories=Development;Utility;
Keywords=deepseek;harness;ai;ia;agente;agent;
StartupNotify=true
StartupWMClass=$classe
EOF

atualizar_caches
echo
echo "Pronto${versao:+ (versão $versao)}: \"DeepSeek Harness\" no menu de aplicativos, ou $lancador no terminal."
case ":$PATH:" in *":$bin:"*) ;; *) echo "($bin não está no PATH: use o caminho completo ou o menu)";; esac
