/* filedialog.c - IFileOpenDialog through shell32's DllGetClassObject: folder
 * pick, multiple files, cancel, and SHCreateItemFromParsingName. make test
 * points WB_FILE_PICKER at tests/fakepick.sh, so no window opens.
 * Output must match tests/expected/filedialog.out.
 * SPDX-License-Identifier: LGPL-2.1-or-later
 */
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include "testlib.h"

TESTLIB_CRT

static const CLSID t_CLSID_FileOpenDialog = { 0xDC1C5A9C, 0xE88A, 0x4DDE, { 0xA5, 0xA1, 0x60, 0xF8, 0x2A, 0x20, 0xAE, 0xF7 } };
static const IID t_IID_IFileOpenDialog = { 0xd57c7288, 0xd4ad, 0x4768, { 0xbe, 0x02, 0x9d, 0x96, 0x95, 0x32, 0xd9, 0x60 } };
static const IID t_IID_IShellItem = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };

static void out_w(const WCHAR *s)
{
    char buf[512];
    int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, buf, sizeof buf, NULL, NULL);
    if (n > 0) t_out(buf);
}

static void out_hr(const char *what, HRESULT hr)
{
    static const char hex[] = "0123456789ABCDEF";
    char buf[11] = "0x";
    for (int i = 0; i < 8; i++) buf[2 + i] = hex[((unsigned)hr >> (28 - 4 * i)) & 15];
    buf[10] = 0;
    t_out(what); t_out(" "); t_out(buf); t_out("\n");
}

static void print_item(IShellItem *it)
{
    WCHAR *s;
    if (SUCCEEDED(IShellItem_GetDisplayName(it, SIGDN_FILESYSPATH, &s))) {
        t_out("  path "); out_w(s); t_out("\n");
        CoTaskMemFree(s);
    }
}

static void run(DWORD opts, const WCHAR *title)
{
    IFileOpenDialog *d;
    HRESULT hr = CoCreateInstance(&t_CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &t_IID_IFileOpenDialog, (void **)&d);
    if (FAILED(hr)) { out_hr("create", hr); return; }
    DWORD cur = 0;
    IFileOpenDialog_GetOptions(d, &cur);
    IFileOpenDialog_SetOptions(d, cur | opts);
    IFileOpenDialog_SetTitle(d, title);
    hr = IFileOpenDialog_Show(d, NULL);
    out_hr("show", hr);
    if (SUCCEEDED(hr)) {
        IShellItemArray *arr;
        if (SUCCEEDED(IFileOpenDialog_GetResults(d, &arr))) {
            DWORD n = 0;
            IShellItemArray_GetCount(arr, &n);
            t_out("  count "); t_out_u(n); t_out("\n");
            for (DWORD i = 0; i < n; i++) {
                IShellItem *it;
                if (SUCCEEDED(IShellItemArray_GetItemAt(arr, i, &it))) { print_item(it); IShellItem_Release(it); }
            }
            IShellItemArray_Release(arr);
        }
    }
    IFileOpenDialog_Release(d);
}

void start(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    t_out("folder\n");
    run(FOS_PICKFOLDERS, L"Pick");
    t_out("multi\n");
    run(FOS_ALLOWMULTISELECT, L"Files");
    t_out("cancel\n");
    run(FOS_PICKFOLDERS, L"cancel");

    IShellItem *it;
    HRESULT hr = SHCreateItemFromParsingName(L"C:\\", NULL, &t_IID_IShellItem, (void **)&it);
    out_hr("parse C:\\", hr);
    if (SUCCEEDED(hr)) { print_item(it); IShellItem_Release(it); }
    out_hr("parse missing", SHCreateItemFromParsingName(L"C:\\no\\such\\dir", NULL, &t_IID_IShellItem, (void **)&it));
    CoUninitialize();
    t_out("filedialog: done\n");
    ExitProcess(0);
}
