# Quem pode usar o carimbar hoje

Esta página resume o suporte realmente implementado no código nesta versão.
O MVP ainda não passou por homologação real com certificado e empresa
autorizados; por isso, **não use esta versão para emitir notas fiscais em
produção** (veja o aviso no [README](../README.md)).

## NFS-e Nacional

O carimbar fala com a NFS-e Nacional no leiaute **v1.01** e cobre emissão,
consulta, cancelamento, distribuição do ADN por NSU, parâmetros municipais e
geração de DANFSe.

### Quem é atendido

- **MEI (`opSimpNac = 2`)** e **ME/EPP (`opSimpNac = 3`)** optantes do Simples
  Nacional, tanto por **pedido JSON** (`carimbar emitir --pedido` e
  `Emissor.emitir_pedido`) quanto por **DPS em XML cru**
  (`carimbar emitir --dps` e `Emissor.emitir`).
  - Para ME/EPP, o perfil exige `reg_ap_trib_sn` (`1`, `2` ou `3`) e
    `p_tot_trib_sn`; no pedido JSON o percentual pode ser informado por
    `percentual_tributos_sn`. A DPS de ME/EPP usa `pTotTribSN`.
  - Para MEI, `reg_ap_trib_sn` e `p_tot_trib_sn` não são aceitos no perfil, e
    `percentual_tributos_sn` não é aceito no pedido; a DPS usa
    `indTotTrib = 0`.
- **Empresas fora do Simples Nacional (`opSimpNac = 1`)** apenas por **DPS em
  XML cru**. O modelo aceita `opSimpNac = 1` com aproximação de tributos por
  valor (`vTotTrib`) ou por percentual (`pTotTrib`). O perfil do cofre só
  aceita `op_simp_nac` `2` ou `3`, e o pedido JSON não monta DPS para não
  optante.

## NF-e modelo 55

- Suportada com a feature **`nfe-sha1`** (na CLI, `carimbar-cli` compilado com
  `--features nfe-sha1` ou com OpenSSL vendored; no Python, o wheel de release
  já habilita a feature).
- Leiaute **4.00 / PL_010** (o repositório vendoriza o pacote `PL_010b` v1.30 da
  NT 2025.002, com os grupos de IBS e CBS do leiaute).
- Cobre autorização, consulta, cancelamento, carta de correção (CC-e),
  inutilização, contingência SVC e geração de DANFE. A NF-e é emitida a partir
  do XML da nota; não há montagem de NF-e por pedido JSON.

## O que não é suportado nesta versão

- **NFS-e leiaute v1.02, endpoints `/v2/` e campos da NT 009**: `regApIBSCBSSN`,
  `cAtvSN`, `gTribSN` e `vReceitaBrutaSN`.
- **NF-e NT 2025.002 v1.60**, **NT 2026.005** (Simples Nacional na NF-e) e
  **NT 2026.010** (DANFE com IBS/CBS).
- **Montagem de DPS por pedido para empresa fora do Simples**
  (`opSimpNac = 1`) e **cálculo de IBS/CBS**.
- **Webservices de NFS-e de prefeituras com emissor próprio** (ABRASF ou
  outros). O carimbar usa a NFS-e Nacional; `carimbar diagnostico` (e
  `Emissor.diagnosticar()`) informa quando o município não tem convênio ou não
  tem tipo de convênio informado pelo ADN.
- **NFC-e (modelo 65), CT-e, MDF-e, NFCom, NF3e, NFAg, NFGas, NF-e ABI, DC-e,
  BP-e, GTV-e e NFS-e Via.**
- **Manifestação do destinatário, EPEC, análise fiscal de cancelamento de
  NFS-e e manifestação de NFS-e.** O cancelamento de NFS-e registra o evento
  de cancelamento, mas não faz análise fiscal do pedido.
- **API HTTP, painel web ou serviço hospedado.** O carimbar é biblioteca, CLI
  local, servidor MCP local por stdio e binding Python local.
- **PFX cifrado com RC2-128 ou RC4.** São suportados PFX moderno (PBES2 com
  AES), RC2-40 e 3DES. Para algoritmos não suportados, a importação falha e
  devolve na mensagem um comando `openssl pkcs12` para converter o arquivo em
  um PFX moderno.

> [!IMPORTANT]
> Mesmo quando o XSD permite omitir o grupo `toma`, a **dispensa de
> identificação do tomador depende do enquadramento e das regras do município
> na Sefin**. Omitir o tomador porque o schema aceita não garante que a Sefin
> aceite a DPS.
