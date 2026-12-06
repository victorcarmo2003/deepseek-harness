# DLLs mínimas (fase 7c-1)

DLLs PE pequenas que existem para o Qt do Roblox Studio (e apps parecidos) carregar e seguir pelo caminho sem a funcionalidade. Cada uma mora em `dlls/<nome>/` (fontes + `<nome>.def`) e é montada pela regra genérica `simple_dll` do Makefile (`SIMPLE_DLLS`). Base comum em `include/wb/minidll.h`: tipos COM, `heap_alloc`, imports de kernel32 e, no arquivo com `#define WB_MINIDLL_MAIN`, o mini-CRT (`memcpy`, `memset`, `wcslen`…) e o `DllMainCRTStartup` padrão.

Inventário: `tools/missing_imports.py -d <exe/dlls>` (lê os `.def` de `dlls/` e os serviços gerados em `build/gen/ntdll_services.def`). Qt5Core/Gui/Widgets + `qwindows` + `NativeDialog.exe` do Studio: 0 imports faltando.

| DLL | Comportamento |
|---|---|
| `imm32` | sem IME: nenhum contexto de entrada, apps ficam no `WM_CHAR` |
| `ole32` | `CoInitialize(Ex)` conta por thread (S_OK, depois S_FALSE, `RPC_E_CHANGED_MODE` se troca o modelo); `CoCreateInstance` = `REGDB_E_CLASSNOTREG`; task allocator e `IMalloc`; `CoCreateGuid` (v4, `SystemFunction036`); clipboard OLE ligado ao clipboard do user32 só com `CF_UNICODETEXT`; drag and drop aceito, `DoDragDrop` = `DRAGDROP_S_CANCEL` |
| `oleaut32` | BSTR, `VARIANT` (init/clear/copy), SAFEARRAY (criação, bounds, lock, elementos, cópia). **Ordinais iguais ao Windows** |
| `winmm` | `timeSetEvent`/`timeKillEvent` sobre timers do thread pool do kernel32 (64 timers, periódico/one-shot, callback ou evento); `timeGetTime`; sem som |
| `wtsapi32` | uma sessão de console, id 1 (`WTSQuerySessionInformationW`) |
| `version` | lê o recurso `RT_VERSION` direto do arquivo PE; `VerQueryValueW` percorre a árvore de blocos |
| `userenv` | perfil = `%USERPROFILE%` |
| `mpr`, `netapi32` | sem rede: `ERROR_NOT_CONNECTED`, `ERROR_BAD_NETPATH` |
| `ws2_32` | só `WSAStartup`/`WSACleanup`, `gethostname`, erro; sockets na fase de rede. **Ordinais iguais ao Windows** |
| `shell32` | `CommandLineToArgvW` com as regras do CRT; known folders e CSIDL a partir do ambiente do prefixo (com criação); PIDL próprio que só guarda o caminho; `ShellExecute*` (`exec.c`): programas por `CreateProcessW`, protocolos com `URL Protocol` e documentos pelo `shell\<verbo>\command` do HKCR, `http`/`https`/`mailto` no navegador do host (`src/wbcore/shellopen.c`: `$WB_BROWSER`, `xdg-open`, `wslview`, `explorer.exe` no WSL); tray aceita ícones, não mostra; `IFileOpenDialog`/`IFileSaveDialog` e `SHCreateItemFromParsingName` (`filedialog.c`) abrem o seletor de arquivos do host (zenity/kdialog, ou `$WB_FILE_PICKER`), o `SHBrowseForFolder` antigo continua recusado |
| `shcore` | DPI por monitor sobre o `NtUserWbDpi` do host (7c-4, [gui.md](../gui.md)) |
| `d3d11`, `dxgi` | placeholders que falham (`E_FAIL`), usados só quando o submódulo do DXVK não está presente ([direct3d.md](../direct3d.md)) |
| `setupapi` | conjunto de dispositivos sempre vazio (8b): `SetupDiGetClassDevs` dá um handle, a enumeração dá `ERROR_NO_MORE_ITEMS`; config manager só com o devnode raiz `HTREE\ROOT\0` (9a) |
| `powrprof` | `CallNtPowerInformation` (9a): MHz por CPU do registro, ligado na tomada, estado de execução |
| `shlwapi` | `Path*` mais usados e `AssocQueryString` = sem associação (9a) |
| `dbghelp` | símbolos só pelos exports (`SymFromAddr`), info de módulo dos headers PE, `StackWalk64` x64 do processo atual pelo unwinder; sem PDB nem linhas (9a) |
| `gdiplus` | startup, `Graphics` de um HDC, canetas, linhas e retângulos sobre o gdi32 (9a) |
| `comctl32` | `InitCommonControls(Ex)` e subclassing (`SetWindowSubclass` e família, ordinais 410–413); sem controles (9a) |
| `winhttp` | handles, opções, timeouts e `WinHttpCrackUrl`; enviar falha com `ERROR_WINHTTP_CANNOT_CONNECT` até haver pilha HTTP (9a) |
| `psapi` | só encaminhadores para os `K32*` do kernel32, como no Windows 7+ (`EnumProcessModules`, `GetModuleFileNameExW`, `GetModuleInformation`…); pedido pelo `StudioMCP.exe` do Roblox Studio |

Também na 7c-1, em DLLs existentes: kernel32 `misc.c` (FormatMessage, GetLogicalProcessorInformationEx, volumes, fusos, GetFileInformationByHandleEx…), `locks.c`, `threadpool.c`, `locale.c`; advapi32 `security.c` (SIDs, token de um usuário de integridade média, `SystemFunction036`); gdi32 `fonts.c` (enumeração de famílias pelo host via `NtGdiWbFontList`, glifos, pixel formats); user32 `extra.c` (layout US, caret, touch, notificações).

Pendências conhecidas: tabelas SFNT reais (fontes são reportadas como não-TrueType), fontes privadas do app visíveis ao fontconfig, APCs para `ReadFileEx`, locks de faixa de bytes no host, `ShellExecute` via `xdg-open`.
