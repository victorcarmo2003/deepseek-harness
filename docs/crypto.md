# Criptografia e TLS (fase 8d)

CNG, CryptoAPI, DPAPI, o gerenciador de credenciais e Schannel, sem Wine. As DLLs são PE próprias; os algoritmos rodam no host, no `libcrypto.so.3`/`libssl.so.3` do sistema, carregados por `dlopen` na primeira chamada.

## Camadas

| Onde | O que faz |
|---|---|
| `dlls/bcryptprimitives/` | `ProcessPrng` (o RNG que o CRT e o Chromium usam) |
| `dlls/bcrypt/` | CNG: provedores de hash (MD4, MD5, SHA1, SHA256/384/512, com HMAC e `REUSABLE`), RNG, pseudo-handles do Windows 10 (`BCRYPT_SHA256_ALG_HANDLE`…), `BCryptHash`, `BCryptDeriveKeyPBKDF2`, propriedades. Cifras simétricas e assimétricas respondem `STATUS_NOT_FOUND` |
| `dlls/crypt32/cert.c` | stores (memória, sistema, coleção, registro), contextos de certificado, propriedades, busca (`CertFindCertificateInStore` em 15 tipos), nomes (`CertNameToStr`, `CertGetNameString`) |
| `dlls/crypt32/der.c` | leitor DER/ASN.1: OIDs, tempos, strings, nomes X.500 |
| `dlls/crypt32/decode.c` | `CryptDecodeObject(Ex)` para as structs que os programas pedem: chave pública, nomes alternativos, key usage, basic constraints, EKU, inteiros, octet strings |
| `dlls/crypt32/str.c` | `CryptStringToBinary`/`CryptBinaryToString` (base64 com e sem cabeçalho, hex) |
| `dlls/crypt32/protect.c` | DPAPI: `CryptProtectData`, `CryptUnprotectData`, `CryptProtectMemory` |
| `dlls/crypt32/chain.c` | cadeias: nenhuma é construída (`CertGetCertificateChain` falha com `CRYPT_E_NOT_FOUND`); `CertCreateCertificateChainEngine` cria um motor vazio para o `rustls-platform-verifier` do Rust, cujo HTTPS então falha limpo em vez de faltar o import |
| `dlls/crypt32/pfx.c` | `PFXImportCertStore`, `PFXVerifyPassword`, `PFXIsPFXBlob` |
| `dlls/secur32/` | SSPI com o pacote Schannel |
| `dlls/advapi32/crypt.c` | CryptoAPI legada (`CryptAcquireContext`, hashes, `CryptGenRandom`) e `Cred*` |
| `src/wbcore/crypto.c` | o lado host: RNG, hashes, PKCS#12, TLS |
| `include/wb/cryptinfo.h` | funções e structs de `NtWbUnixCall(WB_UNIX_CRYPTO, …)` |

## O lado host

`NtWbUnixCall` com `lib = WB_UNIX_CRYPTO` (7). O OpenSSL não tem headers no ambiente de build: os protótipos de que o `crypto.c` precisa estão declarados à mão e resolvidos por `dlsym`. Sem OpenSSL no host, tudo menos o RNG devolve `STATUS_NOT_SUPPORTED`.

- **RNG:** `getrandom`. Também é o que `SystemFunction036` (`RtlGenRandom`) usa agora.
- **Hash:** um handle por contexto `EVP_MD_CTX` ou `HMAC_CTX`; `HASH_FINISH` reinicia o handle, que é o comportamento de um hash `REUSABLE` do CNG.
- **PKCS#12:** `d2i_PKCS12` + `PKCS12_parse`, devolvendo os certificados em DER e a chave privada em PKCS#8. Senha vazia é tentada como `""` e como `NULL`, como o Windows faz.
- **TLS:** um `SSL` com dois memory BIOs. O guest empurra bytes recebidos (`TLS_FEED`), avança o handshake (`TLS_HANDSHAKE`), retira o que há para mandar (`TLS_DRAIN`), cifra (`TLS_WRITE`) e decifra (`TLS_READ`). Nenhum socket no host: o programa continua dono da conexão, como com o Schannel de verdade.

## Schannel

O contrato que os programas esperam, e que o `tls_basic` confere contra o Windows:

- `InitializeSecurityContext`/`AcceptSecurityContext` recebem e devolvem tokens; `SEC_I_CONTINUE_NEEDED` até o fim, `SEC_E_OK` no último passo (com o token final, se houver).
- A entrada é cortada em registros TLS inteiros antes de ir ao host. Registro incompleto: `SEC_E_INCOMPLETE_MESSAGE` com um buffer `SECBUFFER_MISSING`. Bytes além do fim do handshake ou do registro decifrado: `SECBUFFER_EXTRA`.
- `EncryptMessage` preenche `STREAM_HEADER | DATA | STREAM_TRAILER` no lugar; `DecryptMessage` decifra no lugar e devolve os quatro buffers no layout do Schannel. `close_notify` do outro lado: `SEC_I_CONTEXT_EXPIRED`. `ApplyControlToken(SCHANNEL_SHUTDOWN)` seguido de um ISC/ASC gera o alerta de fechamento.
- `QueryContextAttributes`: `STREAM_SIZES` (calculado da cifra negociada), `CONNECTION_INFO`, `CIPHER_INFO`, `REMOTE_CERT_CONTEXT`, `LOCAL_CERT_CONTEXT`, `APPLICATION_PROTOCOL` (sempre nenhum), `SESSION_INFO`.
- Credenciais: `SCHANNEL_CRED` e `SCH_CREDENTIALS`. Protocolos TLS 1.0 a 1.2, como o Windows 10 19045 habilita por padrão; quem pede só TLS 1.3 recebe 1.2.
- Validação do cliente: cadeia contra as raízes do host e nome do alvo (SNI + `SSL_set1_host`), salvo `SCH_CRED_MANUAL_CRED_VALIDATION`/`ISC_REQ_MANUAL_CRED_VALIDATION` ou `SCH_CRED_NO_SERVERNAME_CHECK`. Erros saem como `SEC_E_UNTRUSTED_ROOT`, `SEC_E_CERT_EXPIRED`, `SEC_E_WRONG_PRINCIPAL`…
- Certificado de servidor ou cliente: um contexto do crypt32 com chave privada, isto é, vindo de `PFXImportCertStore`.

Fora por enquanto: Negotiate/NTLM/Kerberos, ALPN, renegociação, retomada de sessão entre contextos, SSL 2/3.

## Certificados e stores

Um store de sistema é um objeto só por nome. Uma coleção que recebe o mesmo store mais de uma vez (o Chromium junta o `ROOT` de cada local) enumera cada um uma vez. `ROOT` e `AuthRoot` são carregados do bundle de CAs do host (`/etc/ssl/certs/ca-certificates.crt` e caminhos alternativos de outras distros) na primeira abertura, uma vez por processo. `MY`, `CA` e os demais começam vazios. Nada é persistido: um `CertAddCertificateContextToStore` num store de sistema vale até o processo sair.

A chave de um PFX importado fica no próprio contexto, numa propriedade privada (`0xFFF0`, PKCS#8) ao lado de um `CERT_KEY_PROV_INFO` com container `WinBridge-PFX-<hex>`. É dali que o `secur32` a lê. `CERT_FIND_HAS_PRIVATE_KEY` encontra esse certificado.

## DPAPI e credenciais

O Windows amarra as chaves do DPAPI ao segredo de logon do usuário. Aqui o segredo é uma chave aleatória de 256 bits no registro do prefixo (`HKCU\Software\WinBridge\Crypto\MasterKey`, ou `HKLM` para `CRYPTPROTECT_LOCAL_MACHINE`), criada no primeiro uso. O prefixo já é a fronteira: dados protegidos não abrem fora dele. O blob é formato próprio ("WBDP", encrypt-then-MAC com HMAC-SHA256), então blobs do Windows não abrem aqui e vice-versa. Entropia errada ou blob alterado: `ERROR_INVALID_DATA`.

As credenciais (`CredWriteW`, `CredReadW`, `CredEnumerateW`, `CredDeleteW`, `CredFree`) ficam em `HKCU\Software\WinBridge\Credentials`, um valor `REG_BINARY` por `"<tipo>:<alvo>"`, selado com `CryptProtectData`. O nome do valor é case-insensitive, como o alvo. O advapi32 carrega o crypt32 com `LoadLibrary` porque o crypt32 já linka contra o advapi32.

## CryptoAPI legada

`CryptAcquireContext` abre um provedor sem chaves persistidas (`CRYPT_DELETEKEYSET` sempre dá certo). Funcionam RNG, hashes (`CALG_MD4`/`MD5`/`SHA1`/`SHA_256`/`384`/`512`) e as consultas de provedor. Geração, importação e exportação de chaves falham com `NTE_BAD_ALGID`/`NTE_NO_KEY`/`NTE_BAD_KEY`, o que não atrapalha quem só quer hash e números aleatórios.

## Teste

`tests/tls_basic.c` (48 checks): vetores de SHA256 e HMAC-SHA256 (RFC 4231), duplicação de hash, RNG, MD5 pela CryptoAPI, base64 e hex, DPAPI com entropia certa e errada, `CryptProtectMemory`, credenciais (escrita, leitura com outro caso, enumeração com filtro, remoção), store `ROOT` não vazio, PFX com senha certa e errada, hash e nome do certificado, e um handshake Schannel TLS 1.2 entre um cliente e um servidor no mesmo processo, com mensagens nos dois sentidos, dois registros num buffer só e um registro partido ao meio. O PFX (RSA-2048, `CN=localhost`, senha `wbtest`) está em `tests/tls_basic_pfx.h`. Saída idêntica à do Windows 11 nativo; no Windows o teste apaga o container de chave que o import cria.
