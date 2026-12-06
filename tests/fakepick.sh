#!/bin/sh
# fakepick.sh - stands in for zenity in make test (WB_FILE_PICKER).
# Title "cancel" exits like a dismissed dialog; --directory picks the
# prefix's drive_c, --multiple picks / and /tmp, anything else /tmp.
dir=0 multi=0
for a; do
    case $a in
    --title=cancel) exit 1 ;;
    --directory) dir=1 ;;
    --multiple) multi=1 ;;
    esac
done
if [ $dir = 1 ]; then echo "$WB_PREFIX/drive_c"
elif [ $multi = 1 ]; then printf '/\n/tmp\n'
else echo /tmp
fi
