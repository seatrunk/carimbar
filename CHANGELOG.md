# Changelog

## 0.2.1

Correção no workflow de release (`.github/workflows/release.yml`) para publicar o pacote Python no PyPI em sincronia com crates.io e GitHub Release.

- **Release PyPI (`.github/workflows/release.yml`):** filtra `actions/download-artifact@v4` nos jobs `dist-check` e `pypi` para baixar apenas `wheel-*` e `sdist`, evitando que os tarballs de binários (`binarios-*`) entrem em `dist/` e quebrem `twine check` (na `0.2.0`, crates.io e GitHub Release publicaram normalmente, mas o PyPI ficou retido em `dist-check`).

## 0.2.0

Novas capacidades fiscais, de transporte, observabilidade, distribuição de binários e ergonomia de operação desde a 0.1.1 (#127, #128).

- **NF-e — builder tributário completo (`nfe/construtor.rs`):** adiciona suporte completo aos blocos `ICMS` (`00`, `20`, `40`, `41`, `50`, `60`, `90`, `SN101`, `SN102`, `SN201`, `SN500`, `SN900`), `PIS` (`Aliq`, `NT`, `Outr`), `COFINS` (`Aliq`, `NT`, `Outr`), `vTotTrib` por item e total, e `IBSCBSTot` no resumo da nota, preservando validação contra o esquema 4.00.
- **Transporte HTTP — proxy corporativo, compressão e deadline global (`transport/http.rs`):** adiciona suporte a proxy `HTTPS_PROXY`/`HTTP_PROXY` via túnel `CONNECT` e regras de `NO_PROXY`, descompressão segura (`gzip`/`deflate`) com teto de resposta e deadline global unificado por requisição.
- **Observabilidade estruturada (`crates/carimbar-cli/src/telemetria.rs`):** instrumentação com `tracing` e `tracing-subscriber` direcionada a `stderr` (preservando `stdout` limpo para JSON da CLI e protocolo stdio do MCP), configurável por `CARIMBAR_LOG`.
- **Journal e Emissor — descoberta de pendências e paginação ADN (`journal.rs`, `emissor.rs`):** adiciona `Journal::listar_pendentes` / `Emissor::listar_pendentes` (aproveitando o índice `operacoes_empresa_estado`) e `Journal::adn_documentos_paginados` / `Emissor::documentos_adn_paginados`.
- **Certificado A1 — validade em runtime e janela de expiração (`cert/certificado.rs`):** adiciona `CertificadoA1::verificar_validade`, `verificar_validade_em`, `segundos_ate_expiracao_em` e `expirando_em` para revalidação contínua e alertas antes do vencimento.
- **MCP — I/O não-bloqueante (`crates/carimbar-cli/src/mcp/mod.rs`):** envolve operações síncronas (`com_emissor` e `com_emissor_consulta`) em `tokio::task::block_in_place` quando o servidor executa em runtime Tokio multi-thread (`mcp::executar_bloqueante` / `mcp::runtime_multithread`).
- **Bindings Python (`crates/carimbar-py/src/lib.rs`):** `CofrePy` passa a usar `&self` com liberação do GIL (`py.detach(...)`), evitando `Already borrowed` sob acesso concorrente; `EmissorPy::new` e `inicializar` também liberam o GIL; `valido_ate` é exposto em ISO-8601 UTC.
- **Distribuição de binários (`.github/workflows/release.yml`, `docs/release.md`):** adiciona jobs `binarios` e `github-release` publicando `carimbar` e `carimbar-mcp` com `nfe-sha1` (OpenSSL vendored) para 4 plataformas (`linux-x86_64`, `macos-intel`, `macos-arm64`, `windows-x64`) acompanhados de `SHA256SUMS.txt`.

## 0.1.1

Correções críticas de conformidade fiscal, segurança e resiliência desde a 0.1.0 (#124, #125).

- **NFS-e, identificador da DPS e chave (`nfse/identificadores.rs`):** corrige a inversão de `TipoInscricao` para o contrato oficial do XSD (`TSIdDPS` / `TSIdNFSe`): `1` = CPF e `2` = CNPJ (antes `CNPJ` saía marcado como `1`). Restringe letras em `IdDps::parse` apenas para CNPJ (`2`) mesmo em homologação e corrige os offsets de `ChaveNfse::parse` em homologação (`0..9` e `23..50`).
- **Certificados A1 ICP-Brasil (`cert/certificado.rs`, `cert/legado.rs`):** aceita o OID de CNPJ (`2.16.76.1.3.3`) codificado como `OCTET STRING` (`0x04`) além de string ASN.1, compatibilizando e-CNPs emitidos por ACs ICP-Brasil. Exige MAC válido em PKCS#12 legado, impõe orçamento agregado de iterações KDF e restringe `IdentidadeTls::chave_pkcs8_der` a `pub(crate)`.
- **Endpoints, NF-e e tempo fiscal (`endpoints/nfe.rs`, `nfe/cliente.rs`, `nfe/evento.rs`, `nfse/tempo.rs`):** corrige `RS_HOM` e `SVRS_HOM` para apontar `consulta_cadastro` à URL de homologação (`CAD_SVRS_HOM`). Valida chave/recibo/CNPJ contra injeção XML/SOAP e de query parameters no ADN. Aplica zero-padding (`{:02}`) em `<ano>` da inutilização NF-e e corrige `Ord`/`PartialOrd` em `DataHoraFiscal` para ordenar pelo instante UTC real.
- **Segurança do cofre, bootstrap, diagnóstico e MCP (`bootstrap.rs`, `vault/`, `diagnostico.rs`, `emissor.rs`, `mcp/mod.rs`):** corrige TOCTOU destrutivo em `Bootstrap::inicializar`, ativa `PRAGMA secure_delete = ON` e limites superiores de Argon2id (`t_cost`/`p_cost`) no cofre, aplica permissões Unix `0600`/`0700` em `cofre.db`/`journal.db`/diretório de dados, escapa argumentos sugeridos pelo `diagnostico`, resolve o certificado de produção em `Emissor::diagnosticar()`, fecha bypass de `KillSwitch` na preparação de produção, remove fallback previsível de CSPRNG no MCP e limita/atomiza o mapa de preparações.
- **Resiliência e performance (`journal.rs`, `nfse/adn.rs`, `nfse/parametros.rs`, `transport/`, `dsig/`):** ativa WAL (`journal_mode = WAL`, `synchronous = NORMAL`) e adiciona índices em `journal.db`, impõe teto agregado de 32 MiB descomprimidos por lote ADN, limita `CacheParametros` a 1024 entradas com recuperação de mutex e `checked_add`, cacheia `raizes_padrao()` em `OnceLock`, limita trailers chunked no transporte HTTP e evita serialização XML descartada em `dsig`.
- **Homologação protegida (`scripts/homologacao.sh`, `.github/workflows/homologacao.yml`):** corrige a inicialização do cofre (`carimbar init`) e os argumentos da função `registrar()`, e adiciona `concurrency`, `timeout-minutes: 20` e `if: always()` no upload do resumo.

## 0.1.0

Correções de comportamento fiscal, de diagnóstico e de documentação desde a 0.0.4.

- **API pública (`Protocolo`, `Emissor` e resultados):** o campo `Protocolo.protnfe` passou a ser privado, com leitura por `Protocolo::protnfe()`, e `Protocolo::nfe_proc` passou a ser `pub(crate)` (#56). `Emissor::para_consulta` cria uma fachada para consulta avulsa sem registrar a empresa no journal. `ResultadoNfe::Denegada` passou a expor `protocolo: Option<String>`. Na consulta avulsa, o campo `chave` foi substituído por `chave_pedida` e `chave_recebida`, com `estado`, `protocolo`, `codigo` e `motivo`. Consumidores externos que montavam o `nfeProc`, liam o XML do protocolo diretamente ou liam `chave` na consulta precisam se ajustar.
- **NF-e, identidade da chave:** lote, recibo e consulta só gravam ou devolvem protocolo quando a chave é a da operação e o `cStat` interno pertence ao mesmo grupo do externo; protocolo ausente, sem `infProt`, sem chave, com chave de outra nota ou grupo incoerente resulta em `desconhecida`, sem vazar dados da outra nota. `cStat` 108, 109, 656 e 999 em lote viram `desconhecida` (#95).
- **NF-e, reserva de série e número:** a numeração é reservada atomicamente por empresa, ambiente, série e número antes do envio, com prazo de reivindicação em voo; uma operação denegada bloqueia a mesma série e número para novas operações, e a corrida entre reivindicação de envio e marcação de denegação preserva a denegada. `confirmar_nfe` valida UF e contingência antes de reivindicar e libera `falha_antes_envio` (#98).
- **NFS-e, emissão:** 4xx só vira rejeição fiscal quando o corpo traz ao menos um erro com código válido (não vazio depois de `trim`, aceitando `code` como alias de `codigo`); a regra vale para emissão, eventos e cancelamento, e `E0014` só renumera em HTTP 400 ou 409 — em 422 vira rejeição final sem reenvio (#93).
- **NFS-e, leitura e geração da DPS:** o grupo IBS/CBS é gerado e lido no leiaute de cada ambiente: em produção, `finNFSe` dentro de `IBSCBS` e `CST`/`cClassTrib` dentro de `valores/trib/gIBSCBS`; em homologação (produção restrita), `CST`/`cClassTrib` diretos em `valores/trib` (aceitando `gIBSCBS` opcional) e sem `finNFSe` dentro de `IBSCBS`. O leitor exige que `infDPS/@Id` seja igual ao calculado a partir de `cLocEmi`, inscrição, série e `nDPS` (#100).
- **Certificados:** a CLI agora classifica a ausência de certificado com o código estável `certificado` e mantém a saída 2 (#56).
- **Erros estáveis nos três frontends:** CLI, MCP e binding Python classificam todo erro público em um código estável em `snake_case` (`uso`, `validacao`, `perfil_incompleto`, `certificado`, `cofre`, `journal`, `arquivo`, `producao_bloqueada`, `conflito`, `fiscal`, `transporte` e `interno`). A CLI mantém os códigos de saída e, com `--json`, emite `{"erro":{"codigo":...,"mensagem":...}}`; o MCP informa `codigo` e `mensagem`; as exceções Python expõem `.codigo`. A causa interna é preservada, inclusive em erros de bootstrap e replay, e `parametros retencoes` só faz parse de JSON com `--json` (#102).
- **Diagnóstico:** `carimbar diagnostico` (CLI, MCP e Python) orienta a correção em cada uma das sete verificações, com `status` (`ok`, `falha` ou `nao_verificado`), `detalhe`, `acao` (comando exato ou orientação), `pergunta` quando falta dado do usuário e `dados_necessarios`. Verificações dependentes de perfil ou certificado ficam `nao_verificado` apontando a causa; perfil inválido aponta todos e somente os campos inválidos; certificado sem id sugere o próximo id livre; `init` repete `--cofre`/`--journal` e orienta a KEK correta em `CARIMBAR_KEK` (#103).
- **Documentação para agentes:** novo guia `INSTALL.md`, apontado pelo `README.md` e pelo `AGENTS.md`, com dados de configuração, pedido JSON, blocos de CLI/Python/MCP e ordem de execução para instalar, configurar a empresa e emitir em homologação. Testes de documentação comparam as tabelas de dados de configuração, códigos de erro e chaves de diagnóstico com o código e exercitam o fluxo do guia com o binário e o wheel em CI (#104).
- **CI e testes:** a instalação de `xmlsec1` e dependências nativas no CI usa `scripts/ci/apt-retry.sh`, com até três tentativas (#92). A trava de CI passa a validar o dialeto das regex de exclusão, usar o primeiro pai do merge como base, reconhecer variantes de `mutants::skip`, trocar exclusão por nome de função no lugar de número de linha, classificar o timeout 124 pela fase (build, baseline ou mutação), limitar a repetição ao tempo restante do job, decodificar saídas inválidas com `errors=replace`, centralizar o parser de `exclude_re`, rodar o baseline duas vezes na mesma árvore, exigir mutação dirigida em PR só de testes ou configuração e usar fixtures reais de `cargo` e `cargo-mutants`; a prova de `pN_*` reprova pânico de outra propriedade `P<k>` (#94). Testes de protocolo, `cert_a1` e `init` isolam diretórios temporários, o CI repete protocolo e `cert_a1` por 20 voltas, e a reserva concorrente de numeração usa `busy_timeout` maior e arquivo próprio (#97, #99).


## 0.0.4

Correções de comportamento fiscal e de resolução de certificado desde a 0.0.3.

- **NF-e:** o `cStat` do `protNFe` decide autorização, recibo e reconciliação. 100 e 150 autorizam com `nfeProc`; 110, 301 e 302 marcam denegada, com chave e protocolo preservados, em estado terminal no journal; os demais são rejeição. `consultar_recibo` só autoriza com a NF-e assinada e a reconciliação separa cancelada (101, 135, 155), não encontrada (217, que libera reenvio) e desconhecida. Nova variante `ResultadoNfe::Denegada` na API, na CLI, no MCP e no binding Python (#51).
- **NFS-e, emissão:** 4xx só vira rejeição fiscal quando o corpo traz ao menos um erro com código preenchido. Falha operacional (401, 403, 408, 429) vira erro de transporte com status e trecho do corpo, e a operação fica desconhecida e reconciliável em vez de terminal (#49).
- **NFS-e, entrada:** o XML da DPS é validado antes de registrar a operação, assinar ou enviar, com as mesmas regras de campo da construção da struct; CLI, MCP e Python recebem os mesmos erros (#53).
- **NFS-e, leitura da DPS:** passam a ser aceitas as alternativas do XSD — `NIF` e `cNaoNIF` em `toma`, `interm` e `dest`, `vTotTrib` e `pTotTrib` em `totTrib`, e o grupo `trib/gIBSCBS` do leiaute de produção. O leitor recusa IBS/CBS com `indDest = 1` sem `dest` e `dest` sem identificação, como `Dps::validar` (#53).
- **Certificados:** um único certificado governa o mTLS e a assinatura da mesma operação. A resolução é única, na ordem: escolha explícita, certificado vinculado na promoção de produção, único certificado da empresa. Com dois certificados da mesma empresa e sem escolha, o erro lista os IDs disponíveis antes de assinar ou de abrir conexão (#54).
- **Dependências:** `serde` 1.0.230, `serde_json` 1.0.157 e `pin-project-lite` 0.2.19. O lockfile fica sem versões yanked e sem advisories (#50).

## 0.0.3

- Primeira versão no PyPI (pacote `carimbar`: wheels abi3 para Python ≥ 3.9 e sdist).
- O crates.io publica `carimbar` e `carimbar-cli` por trusted publishing (OIDC, #44).
- Wheels linux-aarch64 e musllinux-x86_64 corrigidos (#45).

### Plataformas suportadas (wheels do PyPI)

Wheels **abi3** para Python ≥ 3.9, na matriz do job `wheels` de `.github/workflows/release.yml`:

- Linux x86_64 glibc: `manylinux_2_17` / manylinux2014.
- Linux aarch64 glibc `manylinux_2_28`.
- Linux x86_64 musl `musllinux_1_2`.
- macOS x86_64 (Intel).
- macOS arm64 (Apple Silicon).
- Windows x64.

Não há wheel musllinux aarch64 nem Windows arm64. Nessas plataformas não há wheel e a instalação cai no sdist.

O wheel linux-aarch64 é `manylinux_2_28` (glibc ≥ 2.28) e não instala no Amazon Linux 2 em Graviton (glibc 2.26) nem no Ubuntu 18.04 (glibc 2.27). Motivo: o `ring` 0.17 não compila com o gcc 4.8.5 da imagem manylinux2014.

Alternativas: instalar pela fonte (sdist, `pip install --no-binary carimbar carimbar` ou o fallback automático do pip; exige toolchain Rust ≥ 1.89, compilador C, make e Perl) ou usar Amazon Linux 2023.

## 0.0.2

- `carimbar` e `carimbar-cli` publicados no crates.io. O pacote Python ainda não existia no PyPI.
