# Processos, pipes e o cmd.exe

## Um processo Windows = um processo Linux

```
pai (winbridge + app.exe)                                 filho (winbridge + child.exe)
─────────────────────────                                 ─────────────────────────────
CreateProcessW
 └ kernel32: acha o exe (SearchPath: pasta do programa, pasta atual, system32,
   windows, PATH), .bat/.cmd -> "cmd.exe /c", monta o ambiente
 └ NtWbCreateProcess (host)
     memfd  "wbstartup": linha de comando, diretório, ambiente
     pipe   de status (código de saída de 32 bits)
     pipe   de resume (só com CREATE_SUSPENDED)
     fork + exec /proc/self/exe <exe do filho>  ─────────►  wb_child_init lê o memfd
       fds 0/1/2 = handles std pedidos (dup2)               PEB com a linha/diretório/ambiente do pai
       WB_STARTUP_FD=100, WB_STATUS_FD=101, WB_RESUME_FD    espera o resume (se suspenso)
     thread reaper: lê o status + waitpid  ◄────────────────  ExitProcess -> escreve o código no pipe
     objeto processo fica sinalizado
WaitForSingleObject / GetExitCodeProcess
```

- O PID do Linux é o ID de processo do Windows.
- O código de saída chega inteiro (`0xC0000005` incluso), não truncado a 8 bits como no Linux.
- O filho (e o wbserver) executa o binário `winbridge` que está no disco (`wb_self_exe`). Se ele foi recompilado com o pai aberto, o `readlink` de `/proc/self/exe` termina em ` (deleted)`; o sufixo sai e o filho usa o binário novo. Antes o `execve` falhava e o filho morria em milissegundos com código 127 (os playtests de cliente/servidor do Roblox Studio não abriam).
- Um filho morto por sinal sem reportar recebe um código equivalente: `SIGSEGV` vira `0xC0000005`, `SIGKILL` sem `TerminateProcess` vira `0xC000013A`.
- No gerenciador de tarefas o processo aparece pelo exe: o `winbridge` muda o nome (`comm`, 15 bytes) para o nome do arquivo (`RobloxStudioBet`) antes de criar threads, e tira o próprio caminho de `/proc/<pid>/cmdline`, que passa a começar no exe (`/…/RobloxStudioBeta.exe args`). Para quem nomeia o processo por `/proc/<pid>/exe` (o Mission Center), o `winbridge` se executa de novo, logo no começo do `main`, por um link com o nome do exe em `$XDG_CACHE_HOME/winbridge/exe/<hash do caminho real>/RobloxStudioBeta.exe`: hard link quando o cache está no mesmo sistema de arquivos (refeito quando o binário muda de inode), senão cópia com o mesmo tamanho e mtime. `WB_DLL_PATH` aponta para as DLLs ao lado do binário real (o driver GUI sai de `WB_DLL_PATH/../winbridge-gui.so`) e `WB_HOST_EXE` é o binário real, que os filhos e o wbserver executam (`wb_self_exe`). `WB_NO_EXE_ALIAS=1` desliga. As janelas usam como `app_id` o nome do exe em minúsculas (`robloxstudiobeta.exe`), que o `StartupWMClass` de um `.desktop` casa para mostrar nome e ícone.
- `SetThreadDescription` dá nome à thread no host (`/proc/<pid>/task/<tid>/comm`, 15 bytes de UTF-8), visto no `top -H`, no `btop` e no `gdb`. A thread principal fica de fora: no Linux o nome dela é o nome do processo (o Roblox Studio chama a sua de `Main`).
- Em "Aplicativos" o Mission Center e o KDE agrupam pelo cgroup `app-<id do .desktop>-<n>.scope`: o launcher do `tools/instalar-studio.sh` abre o Studio com `systemd-run --user --scope` nesse nome (`WB_SEM_SCOPE=1` pula), e os processos filhos ficam no mesmo grupo.
- `TerminateProcess(filho, código)` envia `SIGKILL` e fixa o código pedido.
- `CREATE_SUSPENDED`: o filho espera um byte no pipe de resume antes de entrar no `ntdll`. `ResumeThread` na thread principal dele envia esse byte.

## Threads

Cada thread Windows é uma pthread com TEB próprio em GS (`src/wbcore/thread.c`). O `NtCreateThreadEx` espera a thread nova publicar o id e o TEB (o `CreateThread` devolve o id), e a thread nova espera o criador voltar antes de entrar no `RtlUserThreadStart`. No Windows o criador quase sempre volta primeiro, porque a thread nova ainda passa pelo loader e pelos `DLL_THREAD_ATTACH`; há código que depende disso (o DXVK lê membros que o construtor inicializa depois de criar a thread, [direct3d.md](direct3d.md)). `CREATE_SUSPENDED` segura a thread no mesmo ponto até o `ResumeThread`.

### Controle de threads, APCs, timers e fibers (fase 9a)

- **Suspender e ler contexto** (`src/wbcore/thread_ctl.c`): `SuspendThread` manda um sinal para a pthread alvo quando a contagem sai de 0. Em código PE ela estaciona no handler com o `CONTEXT` salvo; dentro de um serviço, estaciona quando o serviço volta. `GetThreadContext` lê esse contexto; `ResumeThread` acorda a thread por um futex na contagem. `SetThreadContext` em outra thread ainda não existe.
- **APCs**: cada thread tem uma fila no wbcore (`QueueUserAPC`, `NtQueueApcThread`). Uma espera alertável (`SleepEx`, `WaitFor*Ex`, `MsgWaitForMultipleObjectsEx` com `MWMO_ALERTABLE`) confere a fila **antes** dos objetos, como o Windows (conferido no Windows nativo: evento sinalizado + APC pendente = a APC roda e a espera volta `WAIT_IO_COMPLETION`). O ntdll esvazia a fila no `NtTestAlert`.
- **Waitable timers** (`src/wbcore/timer.c`): `NtCreateTimer`/`NtSetTimer`/`NtCancelTimer`, prazo absoluto ou relativo, período, notificação ou sincronização, rotina de conclusão entregue como APC à thread que armou o timer.
- **Fibers** (kernel32 `thread_ext.c`): troca em C com salvamento de `rbx`, `rbp`, `rdi`, `rsi`, `r12–r15` e `xmm6–15`; os campos de pilha do TEB (`0x08`, `0x10`, `0x1478`) e o `FiberData` (`gs:0x20`) trocam junto, para o unwinder e o `__chkstk` enxergarem a pilha da fiber.
- **Informação do sistema** (`src/wbcore/sysinfo.c`): `SystemProcessInformation` (só o processo atual, com as threads), tempos por CPU de `/proc/stat`, `SystemLogicalProcessorInformation` montado do sysfs (núcleos com SMT, caches, pacotes, um nó NUMA) e memória física de `/proc/meminfo` (classe privada `0x57420001`). Em cima disso: toolhelp (`CreateToolhelp32Snapshot` lista o processo atual e as threads dele), `GlobalMemoryStatusEx`, `GetLogicalProcessorInformation`, `K32GetProcessMemoryInfo`.
- **Memória de outro processo**: `NtReadVirtualMemory`/`NtWriteVirtualMemory` usam `process_vm_readv`/`writev` (no próprio processo também, para um endereço ruim dar `STATUS_ACCESS_VIOLATION` e não falha de página). `VirtualQueryEx` só responde para o processo atual.

Teste: `thread_ext` (122 linhas, saída gravada no Windows nativo).

### Saída do processo com threads vivas (fase 9c)

O `ExitProcess` (`RtlExitUserProcess`) pega o loader lock, chama `NtTerminateProcess(NULL)`, manda os `DLL_PROCESS_DETACH` e só então `NtTerminateProcess(-1)`. No Windows o primeiro passo mata as outras threads. Por isso uma rotina de detach que faz `join` num worker volta na hora; o `dd-win-prof.dll` do Studio faz isso.

Aqui as outras threads são suspensas para sempre pelo mesmo mecanismo do `SuspendThread` e contam como terminadas: o handle fica sinalizado, o exit code é o do processo e `ResumeThread` não as acorda mais. Elas não seguram lock do host: em código PE estacionam no handler, num serviço quando ele volta, e uma espera continua esperando. Se a thread de shutdown esbarra numa critical section cuja dona foi parada, o processo termina ali, como no Windows desde o Vista, em vez de travar. Um mutex local cuja dona sai (retorna, `ExitThread` ou é parada no shutdown) fica abandonado: o `sync.c` guarda a lista de mutantes locais, e o próximo `Wait` recebe `STATUS_ABANDONED_WAIT_0 + i` uma vez e vira dono (`exit_threads`).

Teste: `exit_threads` (saída escrita à mão, ainda não conferida no Windows nativo).

Timers do thread pool (`SetThreadpoolTimer`, e o `timeSetEvent` do winmm por cima deles) contam o tempo pelo relógio monotônico preciso (`QueryUnbiasedInterruptTimePrecise`). Um timer periódico reagenda a partir do vencimento anterior e, se ficou para trás, pula em vez de disparar em rajada. O `GetSystemTimeAsFileTime` lê o `KUSER_SHARED_DATA`, que anda em passos de 15,6 ms. Com ele, um timer de 1 ms disparava a cada 15,6 ms e um de 16 ms a cada 31 ms, e a física do playtest do Roblox Studio rodava a 8,7 passos/s. Teste: `tp_timer`.

## Pipes e handles

- `CreatePipe` vira `pipe2`. Ler um pipe cujo escritor fechou dá `ERROR_BROKEN_PIPE`, como no Windows. O `msvcrt` trata isso como fim de arquivo.
- `SIGPIPE` é ignorado: escrever num pipe sem leitor dá `STATUS_PIPE_BROKEN`.
- `DuplicateHandle` funciona dentro do mesmo processo, inclusive com `DUPLICATE_CLOSE_SOURCE` e com os pseudo-handles.
- **Entre processos (fase 10):** para dentro e para fora de um filho, por um socket de controle por filho (`WB_CTL_FD`, `SCM_RIGHTS`; [src/wbcore/inherit.c](../src/wbcore/inherit.c)). Uma thread do host no filho atende. Seções lembram se o handle pode mapear para escrita (`WB_HANDLE_NOWRITE`): o Chromium confere memória compartilhada só de leitura pedindo `FILE_MAP_WRITE` e esperando recusa.
- **Acesso concedido:** `NtQueryObject` devolve o acesso real do handle (arquivo pelo modo de abertura, seção conforme `NOWRITE`), não um valor fixo. O Chromium faz `CHECK` nisso.
- **Modo síncrono:** cada handle de arquivo sabe se foi aberto com `FILE_SYNCHRONOUS_IO_*` (o `CreateFileW`/`CreateNamedPipeW` sem `FILE_FLAG_OVERLAPPED`, e todo `CreatePipe`) e responde isso em `FileModeInformation`. O libuv escolhe por aí entre leitura overlapped e a thread de leitura bloqueante; com a resposta errada, a thread de UI do VS Code travava num `ReadFile`.
- **Pipe anônimo:** `PeekNamedPipe` conta os bytes (`FIONREAD`, sem copiar dados) e dá `ERROR_BROKEN_PIPE` quando o escritor sumiu; leitura de zero bytes espera dados, como no Windows. É assim que o libuv lê o stdout de um filho.

## Herança de handles (fase 9b)

Cada entrada da tabela de handles tem as flags `HANDLE_FLAG_INHERIT` e `HANDLE_FLAG_PROTECT_FROM_CLOSE` (`NtQueryObject`/`NtSetInformationObject` com `ObjectHandleFlagInformation`). A herança vem de `OBJ_INHERIT` (`SECURITY_ATTRIBUTES.bInheritHandle` nos `Create*`, `CreatePipe`, `CreateNamedPipe`, `CreateFile`), de `DuplicateHandle(..., bInheritHandle=TRUE)` ou de `SetHandleInformation`.

Com `bInheritHandles`, o filho recebe todos os handles herdáveis, ou só os herdáveis da `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` (`STARTUPINFOEX`), nos mesmos valores. O criador escreve um registro por handle no memfd de início, depois do ambiente ([inherit.c](../src/wbcore/inherit.c)); o filho os instala antes de criar qualquer outro handle.

| Objeto | Como passa |
|---|---|
| Arquivo, diretório, pipe anônimo, ponta de named pipe, seção sem nome | cópia do fd em número ≥ 103, sem close-on-exec só para o `exec` |
| Evento, mutex, semáforo, seção com nome, instância de named pipe | referência do wbserver por token (`WBS_GIVE`/`WBS_TAKE`, [ipc.md](ipc.md#herança-de-handles)) |
| Evento, mutex, semáforo sem nome | vira objeto anônimo do wbserver, depois como acima |
| Processo | o PID; o filho acompanha o fim por `pidfd` (o código de saída não é visível de lá) |

Um filho que herda um handle do próprio criador pode precisar ler a memória dele (o handler do Crashpad escreve o minidump do pai com `ReadProcessMemory`). Com o Yama em `ptrace_scope=1` só ancestrais leem a memória de um processo, então o criador nomeia esse filho com `prctl(PR_SET_PTRACER)`. Só o último filho nessa situação fica nomeado.

Uma thread que já dormia no estado local de um objeto promovido ao wbserver só acorda na próxima mudança local. Na prática objetos herdados são criados logo antes do `CreateProcess`. Threads, sockets, chaves de registro, portas de completion, timers e seções de imagem ainda não passam (o filho vê um handle inválido). `FileNameInformation` de um named pipe devolve `\nome`, como no Windows; o Crashpad usa isso para criar as instâncias seguintes.

Teste: `inherit` (evento, semáforo, pipe anônimo, instância de named pipe e handle do processo pai; segundo filho só com a lista).

## msvcrt

- `system(cmd)` roda `cmd.exe /c cmd` e espera o fim.
- `_popen`/`_pclose` ligam um pipe ao `cmd.exe /c`.
- `_spawnv`/`_spawnvp` aceitam `P_WAIT` (devolve o código de saída) e `P_NOWAIT` (devolve o handle do processo).

## cmd.exe

`programs/cmd/cmd.c` é um programa Windows comum, compilado com o mingw e o CRT normal, instalado em `C:\windows\system32\cmd.exe`.

| Recurso | Suportado |
|---|---|
| Invocação | `cmd /c`, `cmd /k`, interativo (prompt `C:\...>`) |
| Expansão | `%VAR%`, `%ERRORLEVEL%`, `%CD%`, `%0`…`%9`, `%*`, `%~1`, `%~dp0`, `%~nx0`; `!VAR!` com `setlocal enabledelayedexpansion` |
| Encadeamento | `&`, `&&`, `\|\|`, `\|` (pipes), blocos `( … )` em várias linhas |
| Redirecionamento | `>`, `>>`, `<`, `2>`, `2>>`, `2>&1` |
| Internos | `echo`, `set` (`/a`, `/p`), `cd`, `dir` (`/b`), `type`, `copy`, `move`, `del`, `md`, `rd` (`/s`), `ren`, `cls`, `exit` (`/b`), `rem`, `goto`, `call` (`:rótulo` e `.bat`), `shift`, `pause`, `setlocal`/`endlocal`, `ver`, `pushd`/`popd`, `path`, `if` (`exist`, `errorlevel`, `defined`, `==`, `EQU…GEQ`, `/i`, `not`, `else`), `for` (lista, curingas, `/l`) |
| Externos | busca na pasta atual e no `PATH` com `PATHEXT`; `.bat`/`.cmd` rodam no mesmo processo; comando inexistente = `9009` |

Ainda não suportados: `for /f`, o `^` além do próximo caractere, `start`, `assoc`/`ftype`, a reavaliação de `!VAR!` em cada iteração de `for`, e `dir` com datas.

## Job objects (fase 10)

O `src/wbcore/job.c` guarda no job referências aos objetos de processo. `AssignProcessToJobObject` põe um processo; se é o atual, os filhos que ele cria depois entram no mesmo job sozinhos (`wb_job_on_child` no `NtWbCreateProcess`). Os limites (`Basic`, `Extended`, restrições de UI) são guardados e devolvidos; o único que age é `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`: ao fechar o último handle, os membros vivos levam `SIGKILL`. `TerminateJobObject` mata todos com o código pedido; a contabilidade básica conta total, ativos e terminados (tempos ficam 0), e `JobObjectBasicProcessIdList` lista os pids vivos. Limites: o job vive só no processo que o criou (nome aceito mas não compartilhado pelo wbserver, `OpenJobObject` não acha), um filho num job não passa o job para os netos, e nada é postado na porta de completion associada. Teste: `job_basic`.

## Programas do Linux (git)

Uma imagem que é um arquivo ELF roda como ela mesma, sem `winbridge` (`create_host_process` em `src/wbcore/process.c`): o `NtWbCreateProcess` lê os 4 primeiros bytes do exe e, com `\x7fELF`, faz `fork` + `execve` do binário (o caminho real, depois dos links).

- Os handles std viram os fds 0/1/2, como num filho Windows.
- A linha de comando é dividida com as regras do MSVC (`CommandLineToArgvW`), e o `argv[0]` é o nome do binário.
- Argumentos que são caminhos do Windows (`C:\x`, `C:/x`, `\\?\C:\x`, e o valor de `--opt=C:\x`) viram caminhos Unix pela tradução de sempre; o resto passa como está. O diretório de trabalho também; se ele não existe, o `CreateProcess` falha com `ERROR_DIRECTORY`, como no Windows.
- O ambiente é o do host (`PATH`, `HOME`, certificados) mais as variáveis do bloco do Windows (`TERM`, `PS1`, `PROMPT_COMMAND`, `GIT_*`...), com valores que são caminhos do Windows traduzidos. As de sistema do Windows (`Path`, `TEMP`, `APPDATA`, `USERPROFILE`, `ComSpec`, `PROCESSOR_*`... e `HOME`, `SHELL`, `PWD`) ficam com o valor do host ou de fora (`win_own_var`).
- O código de saída é o status de saída do processo (8 bits): o reaper não recebe nada pelo pipe de status e usa o `waitpid`.
- A saída do programa não é traduzida: um `git rev-parse --show-toplevel` imprime um caminho Unix.

O prefixo tem `C:\windows\system32\git.exe`, um link para o `git` achado no `PATH` do host (`src/wbcore/prefix.c`, refeito se ficar quebrado; um arquivo de verdade ali fica como está; `WB_NO_HOST_GIT=1` não cria). Com ele, o pnpm instala dependências de repositórios git (`https://github.com/<dono>/<repo>`): o resolvedor roda `git ls-remote`, e sem git ele travava. Teste: `host_exec` (links para `printf`, `pwd` e `false` do host).

O prefixo também tem `C:\bin` e `C:\usr`, links para `/bin` e `/usr` do host (só criados onde não há nada; `WB_NO_HOST_DIRS=1` não cria): apps feitos para os dois sistemas usam caminhos Unix como estão (o DSH abre `/bin/bash`), e um caminho começado por `/` é resolvido no drive atual, que muitas vezes é o C:.

## Pseudo consoles (ConPTY)

`CreatePseudoConsole`, `ResizePseudoConsole` e `ClosePseudoConsole` (kernel32) e o `PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE` do `CreateProcess` usam um pty do Linux (`src/wbcore/conpty.c`). Os terminais de apps Electron (node-pty) dependem disso.

- O master fica no processo que criou o console, com duas threads: uma copia o pipe de entrada para o pty, a outra copia a saída do pty para o pipe de saída. Os pipes são duplicados, e quem chamou pode fechar os seus.
- O processo criado com o atributo recebe o slave como fds 0, 1 e 2 e como terminal de controle, numa sessão nova. Vale para programas do Linux e do Windows. Com isso funcionam `isatty`, `stty size`, eco, Enter (`\r` vira `\n`), Ctrl+C (0x03 manda SIGINT) e SIGWINCH no `ResizePseudoConsole`.
- O tamanho é o `COORD`, colunas e linhas. O terminal é UTF-8 e a tecla de apagar é DEL, como a que os terminais do Windows mandam.
- Enquanto o console existe, o slave fica aberto, e a saída não termina quando o programa sai, como no Windows. O `ClosePseudoConsole` fecha o master: o terminal desliga (SIGHUP para a sessão) e o pipe de saída termina.
- `conpty.dll` (`dlls/conpty`): o node-pty traz a do Windows Terminal, que abre o `OpenConsole.exe`. O loader carrega sempre a nossa, de qualquer caminho (`is_builtin_only` em `dlls/ntdll/ldr.c`).
  - As funções `Conpty*` são as mesmas do kernel32.
  - `ConptyReleasePseudoConsole` (`NtWbReleasePseudoConsole`) solta o slave: a saída termina quando o último programa no terminal sai, que é quando o console do Windows Terminal também sai. É assim que o node-pty fica sabendo que o processo acabou.
  - Mostrar, esconder ou reparentar a janela do console não faz nada.

Teste: `conpty` (um `sh` do host no console: tamanho, resize, entrada com eco, Ctrl+C, fim da saída, `conpty.dll` de qualquer caminho).

## Ainda falta

- Pseudo console para programas do Windows que usam a API de console (`ReadConsoleInput`, `SetConsoleMode`, buffer de tela): eles recebem o pty como arquivo, e só o texto passa.
- Herança de threads, sockets, chaves de registro, portas de completion e timers; `OpenProcess` por PID; jobs com nome entre processos e mensagens de job na porta de completion. Objetos com nome, registro e named pipes já são compartilhados pelo wbserver ([ipc.md](ipc.md)).
- `NtTerminateProcess(NULL)` ("todas as threads menos esta") e matar outra thread do mesmo processo.
