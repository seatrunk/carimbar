# Changelog

## 0.0.4

Correções de comportamento fiscal e de resolução de certificado desde a 0.0.3.

- **API pública (`Protocolo`, `Emissor` e resultados):** o campo `Protocolo.protnfe` passou a ser privado, com leitura por `Protocolo::protnfe()`, e `Protocolo::nfe_proc` passou a ser `pub(crate)`. `Emissor::para_consulta` cria uma fachada para consulta avulsa sem registrar a empresa no journal. `ResultadoNfe::Denegada` passou a expor `protocolo: Option<String>`. Na consulta avulsa, o campo `chave` foi substituído por `chave_pedida` e `chave_recebida`, com `estado`, `protocolo`, `codigo` e `motivo`. Consumidores externos que montavam o `nfeProc`, liam o XML do protocolo diretamente ou liam `chave` na consulta precisam se ajustar.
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
