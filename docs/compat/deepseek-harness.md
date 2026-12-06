# DeepSeek Harness no WinBridge

Fork do WinBridge (branch `main-dsh`) que só **acrescenta** o necessário para o
DeepSeek Harness. O que for genérico deve poder voltar para o WinBridge sem
conflito: DLLs novas em pastas novas, nada reescrito no que o Studio usa.

## O que é o app

`deepseek-harness-0.2.2-rc.5-win-x64.exe` (NSIS 3.04 do electron-builder, 300 MB,
`download.deepseek.com/desktop/dsh-latest-windows-x64.exe`). Dentro, `app-64.7z`
(1,1 GB descompactado):

| peça | o que é |
|---|---|
| `DeepSeek Harness.exe` | Electron **44.7.0** (Chromium), com `ffmpeg.dll`, `d3dcompiler_47`, `dxcompiler`/`dxil`, `vk_swiftshader`, `vulkan-1` próprios |
| `resources/runtime/.../node/bin/node.exe` | Node separado, para as tarefas do agente |
| `resources/runtime/.../python/` | CPython 3.12 embutido (numpy, pandas, tcl/tk), traz `vcruntime140` |
| `node-pty` (`conpty.node`, `conpty.dll`, `OpenConsole.exe`) | terminal do agente via ConPTY |
| `rg.exe`, `koffi.node`, `sharp` (libvips), `sherpa-onnx` (onnxruntime) | busca, FFI, imagens, voz |
| `libreoffice-kit-win32-x64/bin/dsoffice.exe` | LibreOffice embutido (documentos), MSVC |
| `elevate.exe` | 32 bits, só para elevar (UAC); fora do escopo |

## Lacunas (`deepseek-harness.missing`, gerado por `tools/missing_imports.py -l -d`)

O `missing_imports.py` lê só `dlls/*/*.def`, então os serviços `Nt*` gerados de
`spec/ntsvc.spec` aparecem como faltando (`NtWriteFile`, `NtQueryObject`…) mas
existem. Falta de verdade no ntdll: **`RtlGetLastNtStatus`**.

Por ordem de importância:

1. **CRT do MSVC sem cópia no app.** Ao contrário do Studio, quase nada aqui traz
   `ucrtbase.dll`, e vários pedem `msvcp140`/`vcruntime140` do sistema:
   python (188 de `ucrtbase`), sharp (261), dsoffice (266 + 295 de `msvcp140`),
   OpenConsole/conpty, frame-forwarding. É a maior peça: `ucrtbase` próprio
   (dá para apoiar no `msvcrt` que já existe) e `vcruntime140`/`msvcp140`
   (ou o redistribuível da Microsoft instalado no prefixo pelo launcher).
2. **Executável principal:** carrega com o que já existe, menos
   `RtlGetLastNtStatus`. O resto são 143 imports delay-load em 32 DLLs, só
   chamados quando a função é usada (`hid`, `winusb`, `bthprops.cpl`,
   `winspool.drv`, `dcomp`, `d3d12`, `ncrypt`, `wintrust`, `pdh`, `wevtapi`,
   `propsys`, `urlmon`, `mf`/`mfreadwrite`, `dhcpcsvc`, `tbs`, `cryptui`,
   `comdlg32` + funções a mais em DLLs que já existem). Boa parte vira stub que
   falha limpo.
3. **ConPTY** (`OpenConsole.exe`): precisa de `usp10`, `d2d1`, `propsys` e da
   pseudoconsole no kernel32 (`CreatePseudoConsole`). Sem isso o terminal do
   agente não abre.
4. **dsoffice.exe**: o mais pesado (866 faltas em 30 DLLs: `gdiplus` 102,
   `oleaut32`, `winspool.drv`, `oledlg`, `mfplay`…). Só para abrir documentos
   Office; pode ficar por último.

Fora dos imports, o risco do Chromium é em tempo de execução: sandbox (job
objects, tokens restritos) e Mojo (named pipes entre processos). O primeiro
teste é com `--no-sandbox` para separar uma coisa da outra.

## Estado (2026-12-05)

Instalação para usuários: `sh tools/instalar-deepseek-harness.sh` (README). À mão, o exe principal abre assim:

```sh
WB_PREFIX=~/.local/share/deepseek-harness/prefix build/winbridge \
  ~/.local/share/deepseek-harness/app/"DeepSeek Harness.exe" --no-sandbox --disable-gpu
```

`--disable-gpu` continua necessário: o swapchain no HWND de outro processo
(processo GPU) não é suportado. O que foi preciso:

| peça | correção |
|---|---|
| GPU (dxgi do DXVK) | `ucrtbase.dll` próprio (`dlls/ucrtbase`: msvcrt + funções só do UCRT) |
| GPU (deadlock) | `winevulkan.dll` = nosso `vulkan-1`: o DXVK tenta esse nome antes e não cai no `vulkan-1.dll` do app, que volta ao DXGI (o próprio DXVK) |
| node.exe (V8) | bit CFG `0x40000000` (`PAGE_TARGETS_INVALID`) aceito na proteção |
| main | `TaskDialogIndirect`/`TaskDialog` (comctl32) responde o botão padrão e escreve o texto em stderr (`[TaskDialog]`) |
| network service | `CancelIPChangeNotify` |
| ntdll | `RtlGetLastNtStatus`; `RtlNtStatusToDosError` desembrulha `FACILITY_NTWIN32` (`0x8007xxxx`, como a libuv guarda erros Win32: sem isso um pipe que fecha virava `read UNKNOWN` e derrubava o backend) |
| libuv (backend node) | pipes `\\?\pipe\`; `CreateFileW` respeita `bInheritHandle` (canal IPC do `fork`); `lpReserved2`/`cbReserved2` (tabela de fds do CRT) passam ao filho, com fds 0-2 trocados pelos handles de stdio do filho; `FilePipeInformation`/`FilePipeLocalInformation` no `NtQueryInformationFile` |
| login | `ShellExecute` tira as aspas em volta do arquivo/URL (o `shell.openExternal` do Chromium passa `"https://..."`): o navegador do host abre e o login volta ao app |
| resize | o `configure` do compositor gera `WM_WINDOWPOSCHANGED` (antes só `WM_SIZE`, que o Chromium ignora: o conteúdo ficava no tamanho antigo) |
| diagnóstico | `WB_TRACE_FILE=<caminho>`: o trace de cada processo vai para `<caminho>.<pid>`, fora do stderr (que o pai pode estar lendo como pipe) |
| CPU parada em 300–700 % | (1) `recv` de 0 bytes (a libuv faz um por leitura TCP, como sonda) terminava na hora e o loop do backend girava: agora espera dado ou fim, como no Windows; (2) o Chromium põe o `ROOT` de vários lugares numa coleção, que aqui é o mesmo store repetido, e a enumeração voltava ao começo para sempre (3 threads do ThreadPool a 100 %): cada store da coleção é enumerado uma vez |
| abrir de novo criava outra cópia | fechar a janela só esconde o app, que fica na bandeja; a segunda abertura deve achar a janela-mensagem da primeira (`FindWindowEx(HWND_MESSAGE)`) e mandar `WM_COPYDATA`. Agora isso funciona entre processos (`docs/gui.md`): a segunda sai e a primeira mostra a janela. A bandeja ainda não aparece, então não há como sair do app pelo ícone |
| escolher pasta (espaço de trabalho) | o `showOpenDialog` do Electron usa `IFileOpenDialog` (`CLSID_FileOpenDialog`), que não existia: o shell32 agora implementa `IFileOpenDialog`/`IFileSaveDialog` (`dlls/shell32/filedialog.c`) mostrando o seletor do host (`WB_SHELL_PICK` em `src/wbcore/shellopen.c`: `$WB_FILE_PICKER`, kdialog no KDE, senão zenity, senão kdialog); a janela dona fica desabilitada e a fila de mensagens continua andando enquanto o seletor está aberto |
| plugins ("Adicionar plug-in") | o app instala com o pnpm (rodando no próprio exe, `ELECTRON_RUN_AS_NODE`), que no Windows liga pastas com junctions: symlinks, junctions e hard links passam a existir (`docs/filesystem.md`); `FileDispositionInformationEx` recusa pasta cheia (o `fs.rmSync` recursivo, `std::filesystem::remove_all`, não apagava nada); o `FindFirstFile` dá a tag de reparse (sem ela o `remove_all` entrava nos links e apagava o alvo); `RtlCaptureStackBackTrace` não sai da pilha da thread (o Chromium captura backtraces ao sair e, num frame JIT sem unwind, lia lixo e morria com "stack overflow in Windows code"). Plugins por link do GitHub (`https://github.com/<dono>/<repo>`): o pnpm chama o `git`, e o prefixo tem `system32\git.exe` ligado ao git do Linux, que roda como programa do host (`docs/processes.md`) |
| ferramenta Bash do agente: "File not found: /bin/bash" | o `dsh-terminal-bash` abre `/bin/bash` pelo node-pty, com o `conpty.dll` que vem no app. Três faltas: o caminho era resolvido no drive atual (C:), não havia ConPTY, e o ambiente do Windows (`PS1`, `PROMPT_COMMAND`, `TERM`, pelos quais o DSH sabe que o shell está pronto) não chegava aos programas do Linux. Agora há `C:\bin` e `C:\usr` no prefixo, pseudo consoles num pty do Linux e o ambiente do app nos programas do host (`docs/processes.md`) |

Ainda aparecem, sem bloquear: `fs.watch` de diretório dá `EISDIR` (hot reload
de plugins), `dxil.dll` sem algumas funções do UCRT (só D3D12/WebGPU), `mf.dll`
e `dcomp.dll` ausentes, e um `net::ERR_TIMED_OUT` do verificador de
atualização. "Não foi possível criar o espaço de trabalho padrão": o app pergunta
a pasta Documentos ao `powershell.exe`, que não existe aqui; escolher a pasta à mão
funciona. O PowerShell também é usado para extrair ícones de programas e conferir a
assinatura de atualizações.

Testado: login (conta DeepSeek), instalar e ativar plugins do npm (`dshmarket`, `billion-context`) e de um repositório do GitHub (com o pnpm do app), e o terminal bash do node-pty do app (prompt do DSH, comandos, código de saída).
Não testado ainda: chat, terminal do agente (ConPTY).
