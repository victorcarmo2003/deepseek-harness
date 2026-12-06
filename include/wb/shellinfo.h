/* shellinfo.h - shell32 asks the host through NtWbUnixCall(WB_UNIX_SHELL)
 * (phase 9).
 *
 * WB_SHELL_OPEN_URL hands an http, https or mailto URL to the host's
 * browser or mail program (src/wbcore/shellopen.c): $WB_BROWSER if set,
 * otherwise xdg-open, then wslview, then explorer.exe under WSL. The host
 * starts it detached and does not wait. Other schemes are refused here;
 * shell32 runs the handlers registered under HKEY_CLASSES_ROOT itself.
 *
 * WB_SHELL_PICK shows the host's file chooser for shell32's
 * IFileOpenDialog / IFileSaveDialog (dlls/shell32/filedialog.c): the
 * program is $WB_FILE_PICKER, else kdialog under KDE, else zenity, else
 * kdialog. The call blocks the calling thread until the user answers.
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#ifndef WB_SHELLINFO_H
#define WB_SHELLINFO_H

#include <stdint.h>

#define WB_UNIX_SHELL 9

enum {
    WB_SHELL_OPEN_URL = 1,      /* wb_shell_url */
    WB_SHELL_PICK     = 2,      /* wb_shell_pick */
};

#define WB_SHELL_URL_MAX 8192

typedef struct {
    uint64_t url;               /* UTF-8, not NUL-terminated */
    uint32_t len;
    uint32_t error;             /* out: Win32 error, 0 on success */
} wb_shell_url;

#define WB_PICK_FOLDER  1         /* a directory, not a file */
#define WB_PICK_MULTI   2         /* several files */
#define WB_PICK_SAVE    4         /* a file name to save to; it need not exist */

typedef struct {
    uint64_t title;             /* UTF-8, not NUL-terminated; 0 for the default */
    uint32_t title_len;
    uint32_t flags;             /* WB_PICK_* */
    uint64_t start;             /* UTF-8 DOS path where the chooser opens: a folder, or */
    uint32_t start_len;         /*   for WB_PICK_SAVE a folder plus a file name; may be 0 */
    uint32_t out_cap;
    uint64_t out;               /* out: the chosen DOS paths, UTF-8, each NUL-terminated */
    uint32_t out_len;           /* out: bytes written to out */
    uint32_t error;             /* out: 0, ERROR_CANCELLED, or another Win32 error */
} wb_shell_pick;

#endif
