# Prefixo, drives e arquivos

## O prefixo

Cada "máquina Windows" do WinBridge é uma pasta. O padrão é `~/.local/share/winbridge/default`, e `WB_PREFIX` escolhe outra.

```
<prefixo>/
├── .version                    versão do layout (para migrações futuras)
├── dosdevices/
│   ├── c: -> ../drive_c        C:\
│   ├── z: -> /                 Z:\ = o sistema de arquivos inteiro do Linux
│   └── d: -> /mnt/d            (exemplo: crie o link que quiser)
└── drive_c/
    ├── windows/system32/       as DLLs do WinBridge aparecem aqui
    ├── windows/temp/
    ├── ProgramData/  Program Files/  Program Files (x86)/
    └── users/<usuário>/{Desktop,Documents,Downloads,AppData/{Roaming,Local/Temp}}
```

O prefixo é criado no primeiro uso. Para mapear outro disco, crie um link: `ln -s /mnt/d ~/.local/share/winbridge/default/dosdevices/d:`.

## Caminhos

| Onde | O que acontece |
|---|---|
| `ntdll` (`path.c`) | DOS → NT: `C:\a\..\b` vira `\??\C:\b`; trata relativos ao diretório atual, `X:rel`, `\raiz`, `\\?\` e `\\.\`, e os nomes de dispositivo `NUL`, `CON` |
| host (`path.c`) | NT → Linux: `\??\X:\...` vira `dosdevices/x:/...`, procurando cada componente **sem diferenciar maiúsculas**; um último componente que não existe mantém a grafia do programa (para criar). `\??\C:\windows\system32\*.dll` vira a DLL interna do WinBridge; `NUL` vira `/dev/null` |

## Serviços NT de arquivo (host, `file.c`)

`NtCreateFile` (todas as dispositions), `NtOpenFile`, `NtReadFile`/`NtWriteFile` (offset explícito, append, fim de pipe = `STATUS_PIPE_BROKEN`), `NtQueryInformationFile`/`NtSetInformationFile` (basic, standard, posição, fim de arquivo, nome, rename, disposition), `NtQueryAttributesFile`, `NtQueryFullAttributesFile`, `NtDeleteFile`, `NtFlushBuffersFile`, `NtQueryVolumeInformationFile` (dispositivo, volume, tamanho, atributos: "NTFS") e `NtQueryDirectoryFile` (6 classes, máscaras `* ? < > "`, ordem do NTFS sem diferenciar maiúsculas).

## Links e reparse points

Um symlink do Linux é o que o Windows chama de link simbólico **ou** junction.

- Aberto com `FILE_OPEN_REPARSE_POINT` (`FILE_FLAG_OPEN_REPARSE_POINT`), o handle é o próprio link (`O_PATH | O_NOFOLLOW`). Sem a opção, o host segue o link, como o Windows.
- `GetFileAttributes`/`NtQuery(Full)AttributesFile`, a listagem de diretório e `FileAttributeTagInformation` não seguem o link: dão `FILE_ATTRIBUTE_REPARSE_POINT`, o tipo do alvo (link para pasta é `DIRECTORY`) e a tag `IO_REPARSE_TAG_SYMLINK` (no `EaSize` das classes de diretório que o têm e no `dwReserved0` do `FindFirstFile`). Links quebrados também aparecem.
- `FSCTL_SET_REPARSE_POINT` (tag symlink ou mount point) troca a pasta ou o arquivo vazio do handle por um symlink. Um alvo absoluto (`\??\C:\...`) vira o caminho no host, mesmo que ainda não exista. Um alvo relativo (`SYMLINK_FLAG_RELATIVE`) fica relativo.
- `FSCTL_GET_REPARSE_POINT` devolve sempre a tag symlink, com o alvo como caminho DOS (`C:\...` dentro do prefixo, senão `Z:\...`). `FSCTL_DELETE_REPARSE_POINT` volta a pasta ou arquivo vazio.
- `CreateSymbolicLinkW` é isso tudo, sem privilégio (como no modo de desenvolvedor). `DeleteFile`/`RemoveDirectory` apagam o link, não o alvo.
- `CreateHardLinkW` é `FileLinkInformation` (`link()` no host).
- Uma raiz de drive (`dosdevices/c:` também é symlink) nunca é tratada como link.

É o que o pnpm do DeepSeek Harness usa: junctions em `node_modules` e no store. `tests/fs_basic.c` cobre symlink de pasta, de arquivo relativo, junction, `FindFirstFile`, `FSCTL_GET_REPARSE_POINT`, hard link e remoção sem tocar no alvo.

`FileDispositionInformation(Ex)` recusa uma pasta cheia com `STATUS_DIRECTORY_NOT_EMPTY` (o `std::filesystem::remove_all` depende disso para descer na árvore). Com `FILE_DISPOSITION_POSIX_SEMANTICS`, o nome some na hora.

## Hora e versão: `KUSER_SHARED_DATA`

Uma página somente leitura em `0x7FFE0000`, igual à do Windows. Uma thread do host atualiza `SystemTime`, `InterruptTime`, `TickCount` e o fuso a cada 15,6 ms. Ela também traz `NtMajorVersion = 10` e `NtBuildNumber = 19045`. O `kernel32` lê a hora daí, como o Windows faz.

## Ambiente

O processo começa com um ambiente de Windows (`SystemRoot`, `TEMP`, `USERPROFILE`, `Path`, `ComSpec`…), não com o do Linux. Uma variável `WB_ENV_NOME=valor` no Linux vira `NOME=valor`. O bloco fica ordenado por nome em maiúsculas, como no Windows.

## Ainda falta

- Modos de compartilhamento (`ShareAccess`): todas as aberturas convivem.
- Locks de faixa de bytes, I/O assíncrono (`OVERLAPPED`), notificações de mudança de diretório.
- Nomes curtos 8.3, streams alternativos; reparse points que não sejam links (tags de terceiros, `IO_REPARSE_TAG_APPEXECLINK`).
- Regras de horário de verão do fuso (só o deslocamento atual).
- Prefixo compartilhado entre processos ao mesmo tempo: fica com o wbserver (fase 6).
