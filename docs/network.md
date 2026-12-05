# Rede (fase 8c)

Winsock, portas de completion e o IP helper, sem Wine: as DLLs são PE próprias e o trabalho de rede é feito no host, por sockets Linux.

## Camadas

| Onde | O que faz |
|---|---|
| `dlls/ws2_32/ws2_32.c` | sockets, `select`/`WSAPoll`, eventos, `WSAIoctl`, extensões (`AcceptEx`, `ConnectEx`, `DisconnectEx`, `WSARecvMsg`, `WSASendMsg`, `TransmitFile`) |
| `dlls/ws2_32/names.c` | ordem de bytes, `inet_pton`/`ntop` (RFC 5952), `getaddrinfo` e família (incluindo `GetAddrInfoExW` assíncrono), `getnameinfo`, `gethostbyname`, serviços e protocolos |
| `dlls/mswsock/` | `WSARecvEx`; `AcceptEx`, `GetAcceptExSockaddrs` e `TransmitFile` são forwarders para o `ws2_32` |
| `dlls/iphlpapi/` | `GetAdaptersAddresses`, `GetBestRoute2`, `GetUnicastIpAddressTable`, conversões LUID/índice/GUID/nome, `if_nametoindex`, ICMP (`IcmpSendEcho`), notificações (aceitas, nunca disparam) |
| `dlls/dnsapi/` | `DnsQuery_W`/`UTF8` para A e AAAA; outros tipos respondem `DNS_INFO_NO_RECORDS` |
| `dlls/wininet/` | só `InternetGetConnectedState*` e `InternetCheckConnectionW` |
| `dlls/kernel32/iocp.c` | `CreateIoCompletionPort`, `GetQueuedCompletionStatus(Ex)`, `PostQueuedCompletionStatus`, `CancelIo(Ex)`, `GetOverlappedResult(Ex)` |
| `src/wbcore/sock.c` | o "AFD": sockets e o reactor |
| `src/wbcore/iocp.c` | portas de completion e a entrega comum de uma I/O assíncrona |
| `src/wbcore/netinfo.c` | `NtWbNetInfo`: resolução, interfaces, rotas, DNS |
| `include/wb/afd.h` | ioctls e structs privados entre `ws2_32` e o host |

## Sockets

Um `SOCKET` é um handle de arquivo aberto em `\Device\Afd`. Toda operação é um `NtDeviceIoControlFile` com um código privado de `include/wb/afd.h` (o AFD do Windows não é documentado; o nosso é próprio e só o `ws2_32`/`mswsock` o usam). Endereços atravessam a interface no layout Windows (`AF_INET6 = 23`).

No host, todo socket Linux é não bloqueante. Uma operação é tentada na hora; se ela bloquearia:

- **socket não bloqueante, chamada sem overlapped:** falha com `STATUS_DEVICE_NOT_READY`, que o `ws2_32` traduz para `WSAEWOULDBLOCK`;
- **chamada bloqueante** (sem event e sem ApcContext): o host espera um event interno;
- **overlapped:** a operação fica na fila do socket e o reactor a termina. O `OVERLAPPED` serve de IOSB e de ApcContext; o event é `hEvent` sem o bit baixo. Com o bit baixo ligado o ApcContext vai NULL e nada entra no IOCP, como no Windows.

O reactor é uma thread por processo em volta de um `epoll` edge-triggered. Os sockets ficam numa tabela sob `sock_lock`, e o epoll carrega (slot, geração), então um evento de socket já fechado é descartado. As operações terminadas são entregues (IOSB, event, porta) depois de soltar `sock_lock`; a ordem de locks é `sock_lock`, depois dispatcher e janelas.

Erros Winsock sem NTSTATUS equivalente viajam como `0xE0570000 | WSAE*` e o `ws2_32` os desembrulha.

Detalhes que seguem o Windows:
- connect não bloqueante sempre devolve `WSAEWOULDBLOCK`, mesmo que conecte na hora;
- `ConnectEx` exige socket já com `bind`;
- `AcceptEx` grava os endereços como `[ULONG len][sockaddr]` depois dos dados recebidos, e `GetAcceptExSockaddrs` os lê de volta;
- um `recv`/`WSARecv` de 0 bytes num socket de stream (a libuv faz um por leitura TCP, como sonda) só termina quando há dado ou o fim da conexão, como no Windows; terminar na hora deixava o loop da libuv girando a 100 % de CPU;
- `WSAEventSelect`/`WSAAsyncSelect` seguem as regras de reabilitação: cada evento é registrado uma vez, `recv`/`accept`/um send que bloquearia o reabilitam, e o nível é conferido de novo com `poll()`, então dado sobrando dispara `FD_READ` outra vez;
- `select` vira `NtWbSockPoll` (o `WSAPoll` passa direto); connect que falhou aparece em `exceptfds`.

### `IOCTL_AFD_POLL` (Tokio, libuv)

Um único ioctl do AFD real é aceito também: `IOCTL_AFD_POLL` (`0x12024`, com o layout `AFD_POLL_INFO` do Windows), em qualquer handle de `\Device\Afd`. O mio, por baixo do Tokio, abre `\Device\Afd\Mio`, liga esse handle a uma porta de completion e controla todo socket por ele, depois de obter o handle base com `SIO_BASE_HANDLE`. O `uv_poll` do libuv faz o mesmo. Sem esse ioctl, todo programa em Rust com Tokio falhava no primeiro `bind` com `WSAENOTSOCK` (o `StudioMCP.exe` do Roblox Studio entrava em pânico).

O poll pendente fica numa lista global sob `sock_lock`, com o (slot, geração) de cada socket observado e do handle AFD de origem. Ao ser emitido, ele confere o nível na hora (`poll()` e `FIONREAD`). Se nada está pronto, ele pende, e o reactor o reavalia a cada evento de um socket observado. A conclusão grava na saída só os sockets prontos, e o IOSB, o event e a porta seguem as regras das outras operações: um poll pronto na hora também posta na porta. `ACCEPT` vale para um socket em escuta, `RECEIVE` para dados pendentes, `SEND` para espaço de escrita, `DISCONNECT` para o FIN do par, `ABORT` para `POLLERR`, `CONNECT_FAIL` para um connect que falhou, e `LOCAL_CLOSE` quando o socket é fechado com o poll pendente. `NtCancelIoFileEx` no handle AFD cancela o poll (`STATUS_CANCELLED`). Timeout 0 responde na hora (`count = 0` se nada está pronto). Outros timeouts finitos só valem numa chamada bloqueante; mio e libuv passam o maior valor possível. Teste: `afd_poll`.

Não modelado: `CancelIo` restrito à thread que chamou (cancela todas as operações do arquivo), `AF_UNIX`, raw sockets sem `CAP_NET_RAW` (o ICMP usa ping sockets), herança de sockets por processos filhos, `WSADuplicateSocket` (`WSAEINVAL`), rotinas de completion em `WSARecv`/`WSASend` (`WSAEOPNOTSUPP`).

### UDP e depuração (fase 9c)

`connect` num socket de datagrama só fixa o par e volta 0 na hora, mesmo não bloqueante; só um stream não bloqueante dá `WSAEWOULDBLOCK` (o RakNet do play-test do Studio desistia do canal com o erro). `WB_SOCK_TRACE=1` mostra cada bind, connect, send, recv e setsockopt UDP no host (`winbridge: udp fd N ...`); `WB_DEBUG` mostra ioctls AFD que falham; `WB_ENV_WB_WS_DEBUG=1` faz o `ws2_32` escrever cada erro com o endereço de retorno de quem chamou. O aviso do Studio sobre `ReadPktInfo` é só informativo.

## Portas de completion

Uma porta é uma fila FIFO de pacotes `{key, ApcContext, status, information}` sob o lock do dispatcher. Ela fica sinalizada enquanto a fila não está vazia, então também serve para `WaitForSingleObject`. Um arquivo é ligado à porta com `NtSetInformationFile(FileCompletionInformation)`; qualquer I/O desse arquivo com ApcContext não NULL posta um pacote ao terminar. As threads em `NtRemoveIoCompletion` dividem a condição global do dispatcher: correto, mas sem a ordem LIFO de acordar do Windows.

Serviços novos: `NtDeviceIoControlFile`, `NtCreateIoCompletion`, `NtSetIoCompletion`, `NtRemoveIoCompletion(Ex)`, `NtCancelIoFile(Ex)`, e os privados `NtWbSockPoll` e `NtWbNetInfo`.

## Informação de rede

`NtWbNetInfo` responde ao que `ws2_32`, `iphlpapi` e `dnsapi` perguntam:

- **resolução:** o `getaddrinfo` do glibc, então `/etc/hosts`, nsswitch e systemd-resolved valem. A saída já sai com flags `AI_`/`NI_` do Windows;
- **interfaces:** `getifaddrs` e `/sys/class/net` (tipo, MTU, MAC, velocidade, operstate). A saída é `ULONG count`, `ULONG pad` e o array a partir do offset 8;
- **rotas:** a interface com a rota padrão IPv4 sai de `/proc/net/route`; a melhor rota para um destino é a que o kernel escolhe para um socket UDP conectado nele (origem via `getsockname`);
- **DNS:** `/etc/resolv.conf`.

O `iphlpapi` dá a cada interface um nome amigável Windows (`Ethernet`, `Wi-Fi`, `Loopback Pseudo-Interface 1`), um GUID estável (FNV do nome Linux) e LUID `tipo<<48 | índice<<24`. "Conectado" para o `wininet` é ter uma interface UP, RUNNING e com a rota padrão.

## WinHTTP

`dlls/winhttp/winhttp.c` tem pilha própria sobre `ws2_32`: resolve com `GetAddrInfoW`, conecta com timeouts (`SO_RCVTIMEO`/`SO_SNDTIMEO`) e, em HTTPS, negocia TLS pelo Schannel do `secur32` (`SECURITY_FLAG_IGNORE_*` vira validação manual). HTTP/1.1 com `Connection: close`; corpo por `Content-Length`, chunked ou até fechar. Segue até 10 redirects (POST vira GET em 301/302/303), a não ser com `WINHTTP_OPTION_REDIRECT_POLICY` NEVER ou `DISABLE_FEATURE`. Com `WINHTTP_FLAG_ASYNC` cada operação roda numa thread e avisa pelo callback (`SENDREQUEST_COMPLETE`, `HEADERS_AVAILABLE`, `DATA_AVAILABLE`, `READ_COMPLETE`, `WRITE_COMPLETE`, `REQUEST_ERROR`). Proxy: sempre direto. Teste: `winhttp_basic` (servidor em loopback).

## Teste

`tests/net_basic.c`: 80 checagens (texto de endereço, resolução, TCP bloqueante, não bloqueante com `select`/`WSAPoll`, overlapped com IOCP, `AcceptEx`/`ConnectEx`, `WSAEventSelect`, UDP, adaptadores). Saída idêntica à do Windows 11 nativo, em modo normal e relocado.
