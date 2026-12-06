/* prefix.c - the Windows "machine" of a WinBridge process: drive_c and
 * drive letters.
 *
 *   <prefix>/drive_c/                 C:\
 *   <prefix>/dosdevices/c:  -> ../drive_c
 *   <prefix>/dosdevices/z:  -> /
 *   <prefix>/dosdevices/<x>: -> anything you link (e.g. d: -> /mnt/d)
 *
 * The prefix is $WB_PREFIX or ~/.local/share/winbridge/default and is
 * created on first use with the usual Windows folder layout.
 * C:\windows\system32\git.exe is a link to the host's git
 * (WB_NO_HOST_GIT=1: none).
 *
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define _GNU_SOURCE
#include "wbcore.h"

#include <errno.h>
#include <limits.h>
#include <pwd.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define PREFIX_VERSION 1

static char prefix[PATH_MAX];
static char user_name[64];

const char *wb_prefix_dir(void) { return prefix; }
const char *wb_user_name(void)  { return user_name; }

static int mkdirs(const char *path)
{
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof tmp, "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p != '/') continue;
        *p = 0;
        if (mkdir(tmp, 0755) && errno != EEXIST) return -1;
        *p = '/';
    }
    return mkdir(tmp, 0755) && errno != EEXIST ? -1 : 0;
}

static void ensure_dir(const char *rel)
{
    char p[PATH_MAX + 256];
    snprintf(p, sizeof p, "%s/drive_c/%s", prefix, rel);
    mkdirs(p);
}

static void ensure_link(const char *name, const char *target)
{
    char p[PATH_MAX + 64];
    snprintf(p, sizeof p, "%s/dosdevices/%s", prefix, name);
    struct stat st;
    if (lstat(p, &st) != 0 && symlink(target, p) != 0) { /* drive simply stays unmapped */ }
}

/* C:\windows\system32\<name>.exe -> the host's <name> from $PATH: a Linux
 * program that Windows programs start (process.c runs ELF images as they
 * are). Kept while it points somewhere; a real file there is left alone. */
static void ensure_host_program(const char *name)
{
    char lnk[PATH_MAX + 64];
    snprintf(lnk, sizeof lnk, "%s/drive_c/windows/system32/%s.exe", prefix, name);
    struct stat st;
    if (lstat(lnk, &st) == 0 && (!S_ISLNK(st.st_mode) || stat(lnk, &st) == 0)) return;
    const char *path = getenv("PATH");
    if (!path || !*path) path = "/usr/local/bin:/usr/bin:/bin";
    for (const char *p = path; *p;) {
        const char *e = strchr(p, ':');
        size_t n = e ? (size_t)(e - p) : strlen(p);
        char cand[PATH_MAX];
        if (n && n < sizeof cand - 64 && p[0] == '/') {
            snprintf(cand, sizeof cand, "%.*s/%s", (int)n, p, name);
            if (strncmp(cand, prefix, strlen(prefix)) && access(cand, X_OK) == 0 &&
                stat(cand, &st) == 0 && S_ISREG(st.st_mode)) {
                unlink(lnk);                             /* a dangling link from an older host */
                if (symlink(cand, lnk) != 0) { /* stays without it */ }
                return;
            }
        }
        if (!e) break;
        p = e + 1;
    }
}

/* C:\<name> -> the host's /<name>: Unix paths that apps written for both
 * systems use as they are ("/bin/bash", "/usr/bin/env") resolve on the
 * current drive, which is often C:. Only made where nothing is. */
static void ensure_host_dir(const char *name)
{
    char lnk[PATH_MAX + 64], target[64];
    snprintf(lnk, sizeof lnk, "%s/drive_c/%s", prefix, name);
    snprintf(target, sizeof target, "/%s", name);
    struct stat st;
    if (lstat(lnk, &st) == 0 || stat(target, &st) != 0 || !S_ISDIR(st.st_mode)) return;
    if (symlink(target, lnk) != 0) { /* stays without it */ }
}

int wb_prefix_init(void)
{
    const char *env = getenv("WB_PREFIX");
    if (env && *env) {
        snprintf(prefix, sizeof prefix, "%s", env);
    } else {
        const char *home = getenv("HOME");
        if (!home) { struct passwd *pw = getpwuid(getuid()); home = pw ? pw->pw_dir : "/tmp"; }
        snprintf(prefix, sizeof prefix, "%s/.local/share/winbridge/default", home);
    }
    if (prefix[0] != '/') {                          /* make it absolute */
        char cwd[PATH_MAX], tmp[PATH_MAX * 2];
        if (getcwd(cwd, sizeof cwd)) { snprintf(tmp, sizeof tmp, "%s/%s", cwd, prefix); snprintf(prefix, sizeof prefix, "%s", tmp); }
    }

    const char *u = getenv("USER");
    if (!u || !*u) { struct passwd *pw = getpwuid(getuid()); u = pw ? pw->pw_name : "user"; }
    if (!strcmp(u, "root")) u = "user";              /* "root" is not a typical Windows account name */
    snprintf(user_name, sizeof user_name, "%s", u);

    char p[PATH_MAX + 64];
    snprintf(p, sizeof p, "%s/dosdevices", prefix);
    if (mkdirs(p) < 0) return -1;
    ensure_link("c:", "../drive_c");
    ensure_link("z:", "/");

    static const char *const dirs[] = {
        "windows/system32", "windows/temp", "ProgramData", "Program Files", "Program Files (x86)",
        "users/Public",
    };
    for (size_t i = 0; i < sizeof dirs / sizeof *dirs; i++) ensure_dir(dirs[i]);
    static const char *const user_dirs[] = {
        "Desktop", "Documents", "Downloads", "AppData/Roaming", "AppData/Local/Temp",
    };
    for (size_t i = 0; i < sizeof user_dirs / sizeof *user_dirs; i++) {
        char rel[256];
        snprintf(rel, sizeof rel, "users/%s/%s", user_name, user_dirs[i]);
        ensure_dir(rel);
    }

    if (!getenv("WB_NO_HOST_GIT")) ensure_host_program("git");
    if (!getenv("WB_NO_HOST_DIRS")) { ensure_host_dir("bin"); ensure_host_dir("usr"); }

    snprintf(p, sizeof p, "%s/.version", prefix);
    FILE *f = fopen(p, "r");
    if (!f) {
        f = fopen(p, "w");
        if (f) { fprintf(f, "%d\n", PREFIX_VERSION); fclose(f); }
    } else {
        fclose(f);   /* future: migrate older prefixes here */
    }
    return 0;
}
