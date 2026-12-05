# DeepSeek Harness no Linux

Este repositório roda o **DeepSeek Harness**, o app de desktop da DeepSeek que só existe para Windows, no Linux, sem Wine nem Proton. Ele é um fork do [WinBridge](https://github.com/victorcarmo2003/winbridge), uma camada de compatibilidade Windows própria, e só acrescenta o que o Harness precisava. Detalhes técnicos em [docs/compat/deepseek-harness.md](docs/compat/deepseek-harness.md).

O que funciona: abrir o app, entrar com a conta DeepSeek (o login abre no seu navegador), a tela de sessões e redimensionar a janela. Ainda não testado: conversas longas, o terminal do agente e abrir documentos do Office.

Nenhum arquivo da DeepSeek vem neste repositório nem no pacote: o app é baixado do site oficial (ou do instalador que você baixou) e extraído na sua máquina. Projeto sem ligação com a DeepSeek.

## Instalar

Precisa de uma sessão **Wayland** (Hyprland, KDE Plasma, GNOME, Sway…), x86_64, e de uns 3 GB livres.

### Arch Linux e derivados (CachyOS, EndeavourOS, Manjaro…)

Primeiro adicione o repositório:

```sh
curl -fsSL https://victorcarmo2003.github.io/deepseek-harness/install.sh | sh
```

Depois instale:

```sh
sudo pacman -S deepseek-harness
```

`yay` e `paru` funcionam igual, e ele atualiza junto com o resto do sistema (`sudo pacman -Syu`). Abra **DeepSeek Harness** no menu de aplicativos, ou rode `deepseek-harness`.

Na primeira abertura o app é baixado dos servidores da própria DeepSeek (uns 300 MB; uma notificação avisa), e antes de cada abertura uma versão nova é baixada se houver. Nenhum arquivo da DeepSeek fica hospedado aqui e o app não é modificado.

<details>
<summary>O que o script faz, ou adicionar o repositório à mão</summary>

Ele acrescenta ao `/etc/pacman.conf` (pedindo a senha):

```ini
[deepseek-harness]
SigLevel = Optional TrustAll
Server = https://victorcarmo2003.github.io/deepseek-harness/$arch
```

e roda `sudo pacman -Sy`. Para tirar o pacote e o repositório: `curl -fsSL https://victorcarmo2003.github.io/deepseek-harness/install.sh | sh -s remove` (os seus dados ficam em `~/.local/share/deepseek-harness`).

</details>

### Outras distros (ou compilando você mesmo)

**1. Dependências**

Arch, CachyOS, Manjaro, EndeavourOS:

```sh
sudo pacman -S --needed git base-devel mingw-w64-gcc meson ninja glslang wayland-protocols \
  wayland libxkbcommon freetype2 fontconfig libglvnd vulkan-icd-loader openssl python 7zip curl xdg-utils
```

Debian 13, Ubuntu 24.04 ou mais novos:

```sh
sudo apt install git build-essential pkg-config gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 meson ninja-build \
  glslang-tools libwayland-dev wayland-protocols libxkbcommon-dev libfreetype-dev libfontconfig-dev \
  libegl-dev libvulkan-dev libssl-dev python3 7zip curl xdg-utils
```

(Opcional: `libpulse` / `libpulse0` para som, `libnotify` / `libnotify-bin` para os avisos de download.)

**2. Baixar este repositório e instalar**

```sh
git clone --recursive https://github.com/victorcarmo2003/deepseek-harness.git
cd deepseek-harness
sh tools/instalar-deepseek-harness.sh
```

A primeira vez compila o WinBridge (alguns minutos). Se você já baixou o instalador do Harness de [deepseek.com/en/download](https://www.deepseek.com/en/download/) (`deepseek-harness-…-win-x64.exe` na pasta Downloads, ou passe o caminho como argumento), ele instala a partir dele; senão, o app é baixado do site da DeepSeek na primeira abertura. O launcher é o mesmo do pacote, com atualização automática.

### Depois de instalar

- **"DeepSeek Harness" no menu de aplicativos**, com o ícone do app (o ícone aparece depois da primeira abertura, quando o app é baixado), e o comando `deepseek-harness`.
- A janela é identificada como `deepseek harness.exe`: a barra de tarefas e o Hyprland mostram o ícone certo, e o gerenciador de tarefas agrupa os processos como "DeepSeek Harness".
- Clique em **Sign in**: o login abre no navegador e, depois de entrar, o app segue sozinho. Ou use **Add API Key** com uma chave da API da DeepSeek.

## Atualizar, reinstalar, remover

- **Versão nova do app:** o launcher confere no site da DeepSeek antes de abrir e baixa a nova sozinho. `deepseek-harness --update` força agora; `deepseek-harness --install arquivo.exe` instala de um instalador que você baixou. O login e as configurações ficam.
- **Correções deste repositório:** pelo pacote, `sudo pacman -Syu`. Compilando: `git pull --recurse-submodules` e rode o instalador de novo.
- **Remover:** pelo pacote, `sudo pacman -Rns deepseek-harness`. Compilando: `sh tools/instalar-deepseek-harness.sh --remover`. Nos dois casos o app e os seus dados ficam em `~/.local/share/deepseek-harness`; apague essa pasta para remover tudo.

## Se algo der errado

- O log da última execução fica em `~/.cache/deepseek-harness.log`.
- Para abrir com outras opções do Chromium: `WB_DSH_FLAGS="--no-sandbox --disable-gpu --enable-logging=stderr" deepseek-harness`. As duas primeiras são necessárias hoje.
- Abra uma issue com o log e o que você fez.

---

# WinBridge (a base)

Camada de compatibilidade Windows nativa para Linux, escrita em C e Assembly. Não usa Wine nem Proton e roda inteira em user space.

## Estado: fase 10 concluída (VS Code); fase 9 concluída (Roblox Studio)

**VS Code (fase 10):** o `Code.exe --no-sandbox` (Electron 42, Chromium 148) abre o workbench, mostra a janela com o processo de GPU separado, abre editores, aceita teclado e mouse e destaca sintaxe. O que entrou:
- **Processos:** job objects ([docs/processes.md](docs/processes.md)), `DuplicateHandle` para dentro e para fora de outro processo por um socket de controle, seções que lembram se podem mapear para escrita, acesso concedido real em `NtQueryObject`, `NtSuspendProcess`/`NtResumeProcess` como stub (Crashpad).
- **Pipes:** leitura e escrita overlapped em named pipes por um reactor `epoll` (o Mojo e o libuv vivem disso), cancelamento, handles síncronos que dizem que são síncronos (`FileModeInformation`), `PeekNamedPipe` e leitura de zero bytes em pipe anônimo ([docs/ipc.md](docs/ipc.md)).
- **Janelas entre processos:** cada processo com display ganha um slot de HWND no wbserver, os pixels de um top-level ficam num memfd publicado, e o processo de GPU do Chromium pinta a janela do browser com `GetDC`/`BitBlt` como no Windows. `CreateDIBSection` usa a seção do chamador ([docs/gui.md](docs/gui.md)).
- **DirectWrite** sobre FreeType e fontconfig, ANGLE sobre D3D11 (DXVK), TLS estático de DLL carregada tarde em todas as threads, API sets por prefixo, cache dos hashes de certificado no `crypt32`, scancodes em `MapVirtualKey` (o Chromium monta `KeyboardEvent.code` com eles).
- **Depuração:** `WB_TRACE=fail|main`, `WB_TRACE_ONLY`, pilha Windows por `SIGPWR` ([docs/gate.md](docs/gate.md)).

Limites: o Chromium cai para composição por software (swap chain DXGI/Vulkan num HWND de outro processo não existe); o AgentHost (agentes do Copilot) ainda loga `read ENOTCONN` de um socket IPv6 que nunca conectou, e o `inno_updater` dá `spawn EFTYPE`.

### Fase 9 (Roblox Studio): 9a imports ✅, 9b herança de handles ✅, 9c editor, save, play-test e login ✅

**Studio de ponta a ponta (9c):** o Roblox Studio abre, faz login (QR ou navegador externo por `ShellExecute` com o protocolo `roblox-studio-auth:` registrado no host por `tools/register-url-protocol.sh`), edita um place pela barra de comando, salva um `.rbxl` local, reabre pela linha de comando e roda o play-test com cliente e servidor ligados por UDP em loopback e o personagem aparecendo. Correções que isso exigiu: `connect` não bloqueante de datagrama volta 0 na hora, como no Windows (só stream dá `WSAEWOULDBLOCK`); popup reaproveitado é reposicionado ao reaparecer (menus abriam no lugar errado); o wbserver grava o registro 2 s depois de qualquer mudança, para o refresh token rotacionado do `Cred*` não se perder num `kill`; `cmd start` e um `reg.exe` próprio. O File > Exit termina o processo: o áudio nunca mais espera o servidor Pulse (o do WSLg às vezes para de consumir) e o `ExitProcess` para as outras threads antes dos detach das DLLs, como o Windows. Pendências fechadas depois: mutex local abandonado quando a thread dona sai, captura Pulse sem bloquear e `winhttp` com HTTP/1.1, HTTPS (Schannel), redirects e modo assíncrono (`winhttp_basic`). O crash do lavapipe com defrag de memória do DXVK não se reproduziu mais (place salvo aberto 5 min sem `dxvk.enableMemoryDefrag = False`); o workaround fica documentado em [docs/direct3d.md](docs/direct3d.md). Detalhes em [docs/network.md](docs/network.md), [docs/gui.md](docs/gui.md) e [docs/registry.md](docs/registry.md).

**Herança de handles (9b):** handles marcados como herdáveis (`bInheritHandle`, `SetHandleInformation`, `DuplicateHandle`) chegam ao filho de `CreateProcess` nos mesmos valores, todos ou só os da `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`. Arquivos e pipes passam como fds; eventos, mutexes, semáforos, seções e instâncias de named pipe passam por referência do wbserver; handles de processo passam pelo PID. Com isso o handler de crash do Studio sobe com os handles que o pai entrega. Detalhes em [docs/processes.md](docs/processes.md).

**Imports do Studio (9a):** o `RobloxStudioBeta.exe` não pede mais nenhum import que falte: controle de threads, APCs, waitable timers, fibers, informação do sistema, `NtRead/WriteVirtualMemory` e o que faltava em `shlwapi`, `dbghelp`, `gdiplus`, `comctl32`, `winhttp`, `setupapi`, `shell32`, `powrprof` e `user32`.

**Áudio (8f):** o som sai pelo servidor do host (`libpulse-simple` por `dlopen`: PulseAudio, PipeWire via `pipewire-pulse`, o servidor do WSLg) com `NtWbUnixCall(WB_UNIX_AUDIO)`; sem servidor, ou com `WB_AUDIO=null`, um dispositivo nulo consome no ritmo do relógio. Em cima vêm `waveOut*`/`waveIn*` no `winmm`, WASAPI no `mmdevapi` (enumerador, endpoints com ids e propriedades do Windows, `IAudioClient3` compartilhado com mix format float, render e captura guiados por evento, relógio, volumes e sessão), `CoCreateInstance` real no `ole32` (registro `InprocServer32` mais uma tabela embutida), o conversor PCM do `msacm32` e o que o Studio importa de `msdmo`, `mfplat` e `evr`, sem pipeline de mídia. O `audio_basic` (62 checks) dá saída idêntica à do Windows 11 nativo, com som e no dispositivo nulo, e o Studio não pede mais nenhum import de áudio ou mídia que falte (210 para 173 no inventário). Detalhes em [docs/audio.md](docs/audio.md).

**COM e WinRT (8e):** `combase` (`HSTRING`, `RoInitialize`, `RoGetActivationFactory`, erros restritos) e `rpcrt4` (UUIDs) novos, e o `ole32` ganhou strings de GUID, tipo de apartamento, contexto de objeto, free-threaded marshaler, streams de interface entre threads e `PropVariantClear`. Não há catálogo de classes: uma classe WinRT não registrada pelo próprio processo responde `REGDB_E_CLASSNOTREG`, como num Windows sem aquele componente, e os frameworks seguem pelo caminho Win32. O `com_basic` (44 checks) dá saída idêntica à do Windows 11 nativo, e o Studio não pede mais nenhum import de `combase`, `ole32`, `oleaut32` ou `rpcrt4` que falte. Detalhes em [docs/com.md](docs/com.md).

**Cripto e TLS (8d):** `bcrypt`, `bcryptprimitives`, `crypt32`, `secur32` (Schannel) e a CryptoAPI legada e o `Cred*` do `advapi32`, todos PE próprios, com os algoritmos no `libcrypto`/`libssl` do host via `NtWbUnixCall`. Hashes e HMAC do CNG, RNG, stores de certificados (o `ROOT` vem do bundle de CAs do host), busca e decodificação de certificados, base64, import de PFX, DPAPI com uma chave mestra por prefixo e credenciais seladas no registro. O Schannel faz TLS 1.0–1.2 por memory BIOs: tokens, `SECBUFFER_MISSING`/`EXTRA` e `Encrypt`/`DecryptMessage` no lugar, validando cadeia e nome contra as raízes do host. O `tls_basic` (48 checks, incluindo um handshake cliente/servidor no mesmo processo) dá saída idêntica à do Windows 11 nativo. Detalhes em [docs/crypto.md](docs/crypto.md).

**Rede (8c):** `ws2_32`, `mswsock`, `iphlpapi`, `dnsapi` e o pedaço de `wininet` que diz se há conexão, todos PE próprios. Um socket é um arquivo em `\Device\Afd` cujas operações são ioctls privados tratados no host por sockets Linux e um reactor `epoll` por processo: bloqueante, não bloqueante (`select`, `WSAPoll`, `WSAEventSelect`, `WSAAsyncSelect`) e overlapped com portas de completion (`CreateIoCompletionPort`, `GetQueuedCompletionStatusEx`, `AcceptEx`, `ConnectEx`). Nomes resolvem pelo `getaddrinfo` do host; adaptadores, rotas e DNS vêm de `getifaddrs`, `/sys/class/net` e `/etc/resolv.conf`, com nomes, GUIDs e LUIDs no formato do Windows. O `net_basic` (80 checks) dá saída idêntica à do Windows 11 nativo, e o Studio não pede mais nenhum import de rede que falte. Detalhes em [docs/network.md](docs/network.md).

**Direct3D (8b):** `d3d11`, `dxgi`, `d3d10core`, `d3d9` e `d3d8` são o DXVK 3.2 compilado do fonte (submódulo `third_party/dxvk`), sem patches, sobre o `vulkan-1.dll` da 8a. O que ele pedia ao resto do sistema entrou nas DLLs próprias: `setupapi` (nenhum dispositivo), `D3DKMT*` e `QueryDisplayConfig` como não suportados, as funções wide do CRT que o libstdc++ estático usa, `ntdll!RtlDllShutdownInProgress`. Duas correções de comportamento: o spec Vulkan saiu do `vk.xml` 1.4.363 (o do Ubuntu não tinha uma extensão obrigatória) e uma thread nova só roda depois que o `CreateThread` do criador volta, como na prática acontece no Windows. O `d3d11_basic` (24 checks: device, clear e draw lidos pela CPU, swapchain flip numa janela com resize) dá saída idêntica à do Windows 11 nativo. Detalhes em [docs/direct3d.md](docs/direct3d.md).

**Vulkan (8a):** `vulkan-1.dll` próprio, com os 730 comandos gerados do registro da Khronos (`vk.xml`) e levados ao `libvulkan.so.1` pelo mesmo thunk do OpenGL. O programa vê o que um driver Windows mostraria: `VK_KHR_win32_surface`, nenhuma extensão de outra plataforma, versão até 1.3, sem camadas. A superfície de um HWND é um `wl_subsurface` do top-level (headless sem display), as capabilities dão a área cliente da janela, e um resize aparece no present como `VK_SUBOPTIMAL_KHR`. O `vk_basic` (48 checks: instância, dispositivo, clear lido pela CPU, swapchain numa janela com resize) dá saída idêntica à do Windows 11 nativo. Detalhes em [docs/vulkan.md](docs/vulkan.md).

### Fase 7: GUI e Qt real do Roblox Studio

**Qt do Studio (7c):** as DLLs Qt 5.15 e o CRT MSVC que vêm com o Roblox Studio rodam no WinBridge:
- CRT e Qt inicializam; `ucrtbase` sai da pasta do Studio.
- Funcionam `QString`, PCRE2, `QCoreApplication` e exceções C++ atravessando frames `__CxxFrameHandler4`.
- `QApplication` sobe com o plugin `qwindows` e mostra uma janela real; clique e teclado chegam aos widgets.

A saída dos testes (`qt_core`, `qt_hello`) é idêntica à do Windows nativo. Para isso vieram DLLs mínimas (`ole32`, `oleaut32`, `shell32`, `imm32`, `winmm`, `version`…) e o caminho de busca de DLLs (`SetDllDirectory`/`AddDllDirectory`/`LOAD_WITH_ALTERED_SEARCH_PATH`). DPI por monitor (7c-4): a awareness vem do manifesto (`PerMonitorV2` no Studio), as janelas recebem `WM_DPICHANGED` e o driver Wayland mostra o buffer com `wp_viewporter` na escala fracionária da saída. OpenGL (7c-5): `opengl32.dll` próprio sobre EGL, com as 2971 funções GL geradas de um spec, WGL com `WGL_ARB_create_context`/`pixel_format` e um thunk PE→host genérico (`NtWbUnixCall`) que o Vulkan vai reusar; `gl_basic` dá a mesma saída do Windows nativo. Subsurfaces GL (7c-6): com display, cada janela GL é um `wl_subsurface` sincronizado do top-level, apresentado direto pelo EGL; no resize, pai e filho GL mudam de tamanho no mesmo quadro do compositor (`gl_resize`: 20 resizes, zero quadros ruins). Os controles padrão e diálogos de template (7d) ficam para quando um alvo pedir: o Studio desenha tudo pelo Qt. Detalhes em [docs/gui.md](docs/gui.md) e [docs/compat/minidlls.md](docs/compat/minidlls.md).

**GUI (7b):** popups, filhos com recorte, moldura própria, clipboard, cursores, ícones, monitores, regiões e paths: o que o Qt pede ao Windows.

**GUI (7a):** `user32.dll` e `gdi32.dll` próprios (PE) sobre um gerenciador de janelas no host (o papel do `win32k`) e um driver Wayland carregado sob demanda (`winbridge-gui.so`: `xdg_toplevel`, `wl_shm`, teclado xkb, texto com fontconfig + FreeType). Funcionam classes, `CreateWindowEx` com a sequência de mensagens do Windows, filas por thread, `SendMessage` entre threads, timers, `MsgWaitForMultipleObjects`, `BeginPaint`/`WM_PAINT`, DCs de janela e de memória, `BitBlt` com ROPs, fontes, `DrawText`, mouse e teclado. Janelas ANSI e Unicode convivem. Controles, diálogos e menus vêm na 7b; OpenGL, Qt e DPI na 7c. Detalhes em [docs/gui.md](docs/gui.md).

### Fase 6: wbserver

**wbserver:** eventos, mutexes, semáforos e file mappings com nome são compartilhados entre os processos do mesmo prefixo, como no Windows. O registro também mora nele: todos os processos veem as mesmas chaves na hora, e só o servidor grava os hives. Os **named pipes** (`\\.\pipe\nome`, de bytes e de mensagens) ligam os processos por socketpair, com `ConnectNamedPipe`, `WaitNamedPipe`, `PeekNamedPipe` e `TransactNamedPipe`. O servidor é o próprio `winbridge --server`: sobe sozinho no primeiro uso e encerra quando ninguém mais o usa. Um mutex deixado por um processo morto volta como `WAIT_ABANDONED`. `CreateFileMapping`/`MapViewOfFile` funcionam com memória anônima ou arquivo, com e sem nome. Detalhes em [docs/ipc.md](docs/ipc.md).

### Fase 5: sistema de arquivos, registro, processos, cmd.exe

**Processos:** `CreateProcess` cria um processo Linux de verdade, com outro `winbridge` rodando o exe filho. Há pipes, código de saída de 32 bits, `CREATE_SUSPENDED`, `TerminateProcess`, `system`/`_popen`, e um **`cmd.exe` próprio** que roda scripts `.bat` (variáveis, `if`, `for`, `call`, `goto`, pipes, redirecionamento). Detalhes em [docs/processes.md](docs/processes.md).

### Fases 5a e 5b: sistema de arquivos, ambiente, hora, registro

Programas Windows enxergam uma máquina Windows: um `C:\` no prefixo (`~/.local/share/winbridge/default`), o `Z:\` com o Linux inteiro, nomes sem diferenciar maiúsculas, a API de arquivos completa (`CreateFile`, `FindFirstFile`, `MoveFile`…), variáveis de ambiente, hora pelo `KUSER_SHARED_DATA`, console, e `fopen`/`stat`/`time` no CRT. Detalhes em [docs/filesystem.md](docs/filesystem.md).

O **registro** fica em `system.reg`/`user.reg` no prefixo e é acessado pelo `advapi32.dll` próprio (`Reg*`, `GetUserName`). Os programas veem o Windows 10 build 19045. Detalhes em [docs/registry.md](docs/registry.md).

### Fase 4: exceções + CRT

Programas C e C++ comuns, compilados com o toolchain mingw-w64 normal, rodam: `printf`, `malloc`, `atexit`, `throw`/`catch`. Novidades da fase 4:
- **Exceções:** sinais do Linux viram exceções Windows (SEH), com unwinder da `.pdata`, `RtlUnwindEx`, `__C_specific_handler`, handlers vetorizados e `PAGE_GUARD`. Detalhes em [docs/exceptions.md](docs/exceptions.md).
- **`msvcrt.dll`** (PE, próprio): inicialização do CRT, `printf` com conversão exata de `double` e as regras do msvcrt, heap, strings, `ctype`, conversões, `stdio` em modo texto (`\r\n`), `setjmp`/`longjmp`, `atexit` e sinais.

### Fases anteriores

- **Host (`winbridge`)**: faz só o papel do kernel. Mapeia as imagens (`NtMapViewOfSection`), traduz caminhos (`Z:\` vira `/`, `system32` vira as DLLs do WinBridge) e implementa os serviços `Nt*`. Boot descrito em [docs/loader.md](docs/loader.md).
- **Gate** (`src/wbcore/gate.S`): faz a transição da ABI Windows x64 para a System V. Detalhes em [docs/gate.md](docs/gate.md).
- **wbcore**: handles, eventos, mutants, semáforos, threads com TEB em `GS`, memória virtual, arquivos (abrir e ler) e sections de imagem.
- **`ntdll.dll`** (PE):
  - loader de DLLs (`LdrLoadDll`, imports, forwarders, API sets, `PEB->Ldr` com o layout real, TLS estático e callbacks, `DllMain` em ordem de dependência)
  - heap (`RtlAllocateHeap`)
  - critical sections
  - UTF-8 e UTF-16
  - stubs `Nt*` gerados do spec
- **`kernel32.dll`** (PE): threads, sync, TLS slots, memória, heap, `LoadLibrary`/`GetProcAddress`, console, UTF-8. São 87 exports, alguns encaminhados para o `ntdll` como no Windows.

## Build e testes (Linux / WSL2)

```sh
sudo apt install build-essential gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64 python3
make test              # 12 testes (normal e relocado) + scripts .bat no cmd.exe, saída comparada byte a byte com tests/expected/
sh tools/stress-cmd.sh 8                          # o script .bat repetido
sh tools/stress.sh 15 build/tests/ipc_basic.exe   # dois processos + wbserver, repetido
build/winbridge build/lib/x86_64-windows/cmd.exe  # prompt interativo do cmd.exe
sh tools/pe-imports.sh programa.exe               # o que um exe precisa das DLLs do WinBridge
sh tools/stress.sh 30 build/tests/ldr_basic.exe   # repete para caçar race
```

Toolchains mingw-w64 com UCRT como CRT padrão (CachyOS/Arch) são detectados pelo Makefile, que passa `-mcrtdll=msvcrt-os` aos programas com CRT (`cmd.exe`, `reg.exe`, testes): ainda não há `ucrtbase` próprio.

Variáveis úteis: `WB_PREFIX=<dir>`, `WB_ENV_<NOME>=valor`, `WB_TRACE=1`, `WB_STUBS=1`, `WB_DEBUG=1`, `WB_FORCE_RELOC=1`, `WB_ALLOW_MISSING=1` e `WB_DLL_PATH=<dir>`.

## Roblox Studio instalado

```sh
sh tools/instalar-studio.sh            # WinBridge em ~/.local, Studio, ícone, "Roblox Studio" no menu
sh tools/instalar-studio.sh --dev      # o mesmo, mas rodando o build/ do repositório
sh tools/instalar-studio.sh --links    # também faz os links roblox-studio(-auth): abrirem este Studio
sh tools/instalar-studio.sh --remover  # tira launcher, atalho e ícone (o Studio baixado fica)
```

Pelo pacote do Arch/CachyOS (`packaging/aur/winbridge-git`, ainda não publicado no AUR), o WinBridge vai para `/usr/lib/winbridge` e cada usuário roda `winbridge-studio-setup [--links]`, o mesmo instalador, que aí não compila nada:

```sh
cd packaging/aur/winbridge-git && makepkg -si
winbridge-studio-setup --links
```

O launcher `~/.local/bin/roblox-studio` olha a versão publicada pela Roblox a cada abertura e baixa a nova antes de abrir (`tools/baixar-studio.py --atualizar`; sem rede, abre a instalada; `WB_SEM_ATUALIZAR=1` pula). O atualizador interno do Studio (`RobloxStudioInstaller.exe`) não existe aqui: quando o Studio pedir update, feche e abra de novo. O login do Studio passa pelo navegador, que só lembra dele se a sessão tiver um chaveiro (Secret Service, `org.freedesktop.secrets`); fora do Plasma e do GNOME (Hyprland, Sway…) ele costuma faltar e navegador, Discord e Claude esquecem o login a cada reinício. O instalador roda `tools/chaveiro.sh`, que cria a ativação D-Bus do KWallet ou do gnome-keyring instalado (ou diz o que instalar) e explica como destravar com a senha do login (`/usr/lib/pam_kwallet_init` no início do compositor). A janela usa `robloxstudiobeta.exe` como `app_id`, que o `.desktop` casa com `StartupWMClass` para mostrar o nome e o ícone tirados do próprio exe (`tools/pe-icone.py`).

## Layout

```
spec/ntsvc.spec            fonte única dos serviços NT (ids estáveis)
tools/gen_ntsvc.py         gera stubs ntdll, .def, tabela do host, wbntapi.h
include/wb/                tipos NT/Win32, estruturas PE e do loader, compartilhados
src/loader/image.c         mapeamento de imagem PE (lado "kernel")
src/wbcore/                gate, dispatcher, objetos, sync, threads, memória, arquivos, sections, caminhos, TEB/PEB, wbserver
dlls/ntdll/                ntdll.dll (PE): loader, heap, critical sections, rtl
dlls/kernel32/             kernel32.dll (PE)
dlls/msvcrt/               msvcrt.dll (PE): CRT do Windows clássico
dlls/advapi32/             advapi32.dll (PE): registro, nome do usuário
dlls/user32/               user32.dll (PE): janelas, mensagens, pintura, DrawText
dlls/gdi32/                gdi32.dll (PE): objetos GDI, DCs, desenho, texto
src/gui/                   winbridge-gui.so: driver Wayland + FreeType
programs/cmd/              cmd.exe (programa Windows, instalado em system32)
tests/scripts/             scripts .bat rodados pelo cmd.exe nos testes
tests/                     programas e DLLs Windows de teste (sem CRT)
tests/expected/            saídas de referência
docs/PLANO.md              escopo, arquitetura, roadmap, decisões
docs/compat/               raio-X dos apps-alvo (imports do Roblox Studio)
```

## Plano

Escopo, arquitetura, roadmap e decisões: [docs/PLANO.md](docs/PLANO.md). Primeiro alvo: Roblox Studio. Segundo: VS Code.

## Licença

LGPL-2.1-or-later. Ver [LICENSE](LICENSE).
