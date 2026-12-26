# carimbar

> **Para agentes de IA:** siga o [INSTALL.md](INSTALL.md) para instalar, configurar os dados e emitir a primeira nota.

**Emissão direta de NF-e e NFS-e Nacional para devs e agentes de IA, sem provedor intermediário.**

[![Licença: Apache-2.0](https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-blue.svg)](LICENSE)
[![M8ven Score](https://m8ven.ai/badge/mcp/seatrunk-carimbar-14so9i)](https://m8ven.ai/mcp/seatrunk-carimbar-14so9i?s=readme)
![Rust](https://img.shields.io/badge/n%C3%BAcleo-Rust-b7410e)
![Python](https://img.shields.io/badge/binding-Python-3776ab)
![MCP](https://img.shields.io/badge/servidor-MCP-6f42c1)

> O nome vem do verbo: *carimbar* é o gesto que torna um documento oficial.

O núcleo é escrito em Rust e conversa direto com a SEFAZ e com o ADN (Ambiente de Dados Nacional). Você pode usá-lo como **CLI**, como **servidor MCP local** (para agentes de IA) ou como **biblioteca Python**.

> [!WARNING]
> **O MVP ainda não passou por homologação real** com certificado e empresa autorizados. Ele está implementado e coberto por testes locais, mas **não use esta versão para emitir notas fiscais em produção.**

## Sumário

- [Por que carimbar](#por-que-carimbar)
- [Funcionalidades](#funcionalidades)
- [Instalação](#instalação)
  - [Plataformas suportadas (wheels do PyPI)](#plataformas-suportadas-wheels-do-pypi)
- [Uso rápido](#uso-rápido)
  - [Python](#python)
  - [CLI](#cli)
  - [MCP](#mcp)
- [Segurança e produção](#segurança-e-produção)
- [Estado do projeto](#estado-do-projeto)
- [Roadmap](#roadmap)
- [Documentação](#documentação)
- [Contribuindo](#contribuindo)
- [Licenças](#licenças)

## Por que carimbar

Desde 01/11/2026, ME e EPP optantes pelo Simples Nacional são obrigadas a emitir NFS-e pelo Emissor Nacional (Resolução CGSN 191/2026). Isso empurra muita gente para integrações novas, e a maioria das opções disponíveis passa por um provedor intermediário.

O carimbar existe para quem quer emitir direto, com:

- **Sem intermediário:** a emissão vai direto para a SEFAZ e para o ADN.
- **Feito para automação:** CLI com códigos de saída estáveis, binding Python e servidor MCP para agentes.
- **Seguro por padrão:** produção bloqueada até promoção explícita, certificados criptografados em repouso e journal contra emissão duplicada.
- **Valores fiscais sem `float`:** `Dinheiro` entra e sai como texto.

## Funcionalidades

**NFS-e Nacional**
- DPS, emissão, consulta e cancelamento.
- Distribuição ADN por NSU.
- Parâmetros municipais.

**NF-e modelo 55**
- Leiaute 4.00 com campos de IBS e CBS (NT 2025.002-RTC, PL_010).
- Autorização, consulta, eventos, inutilização e contingência SVC.
- NFC-e fica para uma fase futura.

**Infraestrutura**
- Cofre multiempresa de certificados A1, com envelope encryption, rotação de chaves e auditoria encadeada.
- Fachada `Emissor` com journal local, idempotência, reconciliação e bloqueio explícito de produção.
- DANFSe e DANFE em PDF gerados a partir do XML autorizado.
- Transporte HTTP/1.1 sobre mTLS com SOAP 1.2 e JSON; raízes de confiança embutidas (`webpki-roots` + raízes ICP-Brasil em DER), sobrescritíveis por `--raizes`/`CARIMBAR_RAIZES`.

**Interfaces**
- CLI `carimbar`.
- Servidor MCP stdio em duas fases.
- Binding Python síncrono (PyO3/maturin).

## Instalação

`carimbar` e `carimbar-cli` estão no crates.io. O pacote Python `carimbar` sai no PyPI a partir da 0.0.3.

```bash
cargo add carimbar
cargo install carimbar-cli
pip install carimbar
```

Para compilar a partir do repositório:

```bash
git clone https://github.com/seatrunk/carimbar.git
cd carimbar

# CLI e MCP com o perfil SHA-1 exigido pela NF-e (os dois binários de carimbar-cli)
cargo build --release -p carimbar-cli --bins --features nfe-sha1

# Binding Python (wheel abi3, com OpenSSL vendored para NF-e/DANFE)
cd crates/carimbar-py
maturin build --release --out dist
pip install dist/*.whl
```

**Requisitos**

| Item | Versão |
|------|--------|
| Rust | 1.89+ (o toolchain do repositório fixa 1.99.1) |
| Python (wheel) | 3.9+ |
| maturin | `>=1.9,<2` |

O build Rust padrão não usa OpenSSL. A feature `nfe-sha1` é opt-in, e o wheel Python já a habilita com OpenSSL vendored.

### Plataformas suportadas (wheels do PyPI)

A partir da 0.0.3 o PyPI recebe wheels **abi3** para Python ≥ 3.9, na matriz do job `wheels` de `.github/workflows/release.yml`:

- Linux x86_64 glibc: `manylinux_2_17` / manylinux2014.
- Linux aarch64 glibc `manylinux_2_28`.
- Linux x86_64 musl `musllinux_1_2`.
- macOS x86_64 (Intel).
- macOS arm64 (Apple Silicon).
- Windows x64.

Não há wheel musllinux aarch64 nem Windows arm64. Nessas plataformas não há wheel e a instalação cai no sdist.

O wheel linux-aarch64 é `manylinux_2_28` (glibc ≥ 2.28) e não instala no Amazon Linux 2 em Graviton (glibc 2.26) nem no Ubuntu 18.04 (glibc 2.27). Motivo: o `ring` 0.17 não compila com o gcc 4.8.5 da imagem manylinux2014.

Alternativas: instalar pela fonte (sdist, `pip install --no-binary carimbar carimbar` ou o fallback automático do pip; exige toolchain Rust ≥ 1.89, compilador C, make e Perl) ou usar Amazon Linux 2023.

### Migração de crates (0.0.1 → 0.0.2)

Os crates `carimbar-types`, `carimbar-cert`, `carimbar-endpoints` e
`carimbar-danfe` 0.0.1 foram substituídos por `carimbar` com features: o que era
`carimbar_types::X` agora é `carimbar::types::X` (com `carimbar` ligado por
`default`), e assim por diante para `cert`, `endpoints`, `xml`, `dsig`,
`transport`, `vault`, `danfe`, `nfse` e `nfe`. Os binários `carimbar` e
`carimbar-mcp` agora saem de um único crate, `carimbar-cli`.

## Uso rápido

### Python

Início rápido até uma NFS-e autorizada em homologação (produção restrita), com
dados sintéticos. No caminho padrão, `carimbar.inicializar` cria o cofre e o
journal e guarda a KEK no chaveiro do sistema; não é obrigatório informar KEK
nem diretório de raízes (as raízes padrão são embutidas e podem ser
sobrescritas por `raizes=` ou `CARIMBAR_RAIZES`).

```bash
pip install carimbar
```

```python
import carimbar
from carimbar import Cofre, Emissor

caminho_cofre = "carimbar-cofre.db"
caminho_journal = "carimbar-journal.db"

# Inicializa cofre e journal (idempotente). Sem CARIMBAR_KEK, usa o chaveiro.
carimbar.inicializar(caminho_cofre, caminho_journal)

with open("a1.p12", "rb") as arquivo:
    pfx = arquivo.read()

cofre = Cofre(caminho_cofre)
cofre.importar(
    "00000001000136",  # CNPJ sintético
    "a1",              # id do certificado
    pfx,
    "senha-do-pfx-sintetico",
)

# Perfil fiscal de ME/EPP optante do Simples Nacional.
cofre.configurar_empresa(
    "00000001000136",
    {
        "razao_social": "Empresa Sintetica",
        "municipio": "3550308",
        "op_simp_nac": 3,
        "reg_ap_trib_sn": 1,
        "reg_esp_trib": 0,
        "p_tot_trib_sn": "5.00",
        "serie_padrao": 1,
        "servico_padrao": {
            "codigo": "010101",
            "descricao": "Consultoria",
        },
    },
)

emissor = Emissor(caminho_cofre, caminho_journal, "00000001000136")

relatorio = emissor.diagnosticar()
assert relatorio["ok"], relatorio

pedido = {
    "id_venda": "venda-0001",
    "valor": "10.00",
    "servico": {"codigo": "010101", "descricao": "Consultoria"},
    "tomador": {
        "documento": "52998224725",
        "nome": "Tomador Sintetico",
        "email": "tomador@exemplo.com.br",
    },
}

resultado = emissor.emitir_pedido(pedido)
print(resultado["estado"], resultado["chave"])

with open("danfse.pdf", "wb") as arquivo:
    arquivo.write(emissor.gerar_danfse(resultado["operacao"]))
```

O pedido também pode ser preparado antes com `emissor.preparar_pedido(pedido)`
e confirmado depois com `emissor.confirmar_emissao(operacao)`. Para enviar uma
DPS em XML cru, use `emissor.emitir(dps_xml)`. Em produção, a promoção e a
confirmação explícita continuam bloqueadas pelo kill switch e pelo aviso acima;
não use esta versão para produção real.

- Operações bloqueantes liberam o GIL.
- As exceções distinguem validação, rejeição fiscal, transporte, produção, conflito e cofre.
- Use dados sintéticos nos testes e **nunca versione PFX, senha, KEK ou XML de empresa real.**

### CLI

Início rápido até uma NFS-e autorizada em homologação (produção restrita), com
o CNPJ sintético `00000001000136`. No caminho padrão, `carimbar init` gera a
KEK e a guarda no chaveiro do sistema, e as raízes de confiança já vêm
embutidas (`webpki-roots` + ICP-Brasil); `CARIMBAR_KEK` e `CARIMBAR_RAIZES`
(neste caso, ou `--raizes`) são apenas sobrescritas opcionais.

```bash
# 1. Instale a CLI (ou baixe o binário da release)
cargo install carimbar-cli

# 2. Inicialize o cofre e o journal no diretório padrão da plataforma
carimbar init

# 3. Importe o certificado A1 sintético (a senha vem do ambiente)
export CARIMBAR_SENHA_PFX='senha-do-pfx-sintetico'
carimbar --empresa 00000001000136 \
  empresa importar --id a1 --pfx a1.p12

# 4. Configure o perfil fiscal de ME/EPP optante do Simples Nacional.
#    Para MEI: --op-simp-nac 2 e omita --reg-ap-trib-sn e --p-tot-trib-sn.
carimbar --empresa 00000001000136 \
  empresa configurar \
  --razao-social "Empresa Sintetica" \
  --municipio 3550308 \
  --op-simp-nac 3 \
  --reg-ap-trib-sn 1 \
  --p-tot-trib-sn 5.00 \
  --serie 1 \
  --servico-codigo 010101 \
  --servico-descricao "Consultoria"

# 5. Diagnostique cofre, perfil, certificado, convênio, Sefin e ADN
carimbar --empresa 00000001000136 diagnostico

# 6. Grave um pedido JSON válido (valores decimais são texto)
cat > pedido.json <<'JSON'
{
  "id_venda": "venda-0001",
  "valor": "10.00",
  "servico": {
    "codigo": "010101",
    "descricao": "Consultoria"
  },
  "tomador": {
    "documento": "52998224725",
    "nome": "Tomador Sintetico",
    "email": "tomador@exemplo.com.br"
  }
}
JSON

# 7. Emita a NFS-e. XML autorizado e DANFSe são opcionais.
carimbar --empresa 00000001000136 \
  emitir --pedido pedido.json \
  --xml-saida nfse.xml --pdf-saida danfse.pdf
```

`--pedido -` lê o JSON da entrada padrão. O pedido aceita os campos `id_venda`,
`valor`, `servico`, `tomador`, `intermediario`, `competencia`,
`local_prestacao`, `serie` e `percentual_tributos_sn`, sem campos
desconhecidos; `float` não é aceito em campo fiscal. Para enviar uma DPS em XML
cru, troque `--pedido pedido.json` por `--dps dps.xml`. O ambiente inicial é
homologação (produção restrita); produção real continua bloqueada pelo aviso
acima.

Com a feature `nfe-sha1`, a CLI também aceita `emitir-nfe`, `consultar-nfe`,
`danfe-nfe`, `cancelar-nfe`, `cce-nfe`, `inutilizar-nfe` e `reconciliar-nfe`.
Sem a feature, os comandos de NFS-e são `init`, `empresa`, `emitir`,
`consultar`, `cancelar`, `danfse`, `reconciliar-nfse`, `adn`, `parametros` e
`diagnostico`. A saída humana é o padrão; use `--json` para JSON.

**Códigos de saída**

<!-- codigos-saida:inicio -->
| Código | Significado |
|:------:|-------------|
| `0` | Sucesso |
| `1` | Erro operacional: arquivo, validação, journal, cofre ou argumento lido do ambiente |
| `2` | Erro de uso |
| `3` | Rejeição fiscal |
| `4` | Falha de transporte, resultado desconhecido ou operação pendente; também cobre todo erro HTTP de comando com operação, e sem operação o erro HTTP sai com `1` |
| `5` | Produção bloqueada |
| `6` | Conflito de idempotência |
<!-- codigos-saida:fim -->

O que fazer quando o resultado não volta, e como recuperar o XML ou o PDF sem
reemitir, está em [consultar, confirmar e reenviar](docs/rejeicoes.md#consultar-confirmar-e-reenviar).

### MCP

Exemplo de configuração para um cliente MCP:

```json
{
  "mcpServers": {
    "carimbar": {
      "command": "carimbar-mcp",
      "env": {
        "CARIMBAR_KEK": "...",
        "CARIMBAR_COFRE": "carimbar-cofre.db",
        "CARIMBAR_JOURNAL": "carimbar-journal.db",
        "CARIMBAR_RAIZES": "raizes-der",
        "CARIMBAR_PRODUCAO": "0"
      }
    }
  }
}
```

O servidor expõe ferramentas `preparar_*` e `confirmar_*` em **duas fases**:

1. `preparar_*` valida e persiste a operação **sem enviar**, e devolve um token de uso único com validade de 300 segundos (ajustável em `CARIMBAR_MCP_TTL_SEGUNDOS`).
2. `confirmar_*` consome o token e envia a operação.

Importação de certificado, promoção de produção e segredos ficam exclusivamente na CLI, fora do alcance do agente. O perfil fiscal é somente leitura no MCP (`perfil_empresa`); a configuração fica na CLI (`carimbar empresa configurar`) e no Python (`Cofre.configurar_empresa`).

## Segurança e produção

- Produção só é permitida com `CARIMBAR_PRODUCAO=1` (depois de `trim()`). Ausência, vazio, `0` e qualquer outro valor (`true`, `sim`, `2`, `off`, lixo) bloqueiam produção.
- Promover uma empresa exige chamada explícita com o CNPJ e o certificado. Não existe promoção automática nem valor padrão.
- O cofre cifra os segredos com uma DEK por empresa; a KEK fica fora do arquivo.
- O journal guarda XML, protocolo e estado da operação para evitar emissão duplicada.
- Testes de PR usam dados sintéticos e não acessam SEFAZ, Sefin ou ADN.
- Publicar e homologar são ações manuais, separadas da implementação.
- `scripts/check-no-certs.sh` bloqueia certificados e arquivos `.env` versionados.

## Estado do projeto

| Etapa | Situação |
|-------|----------|
| MVP implementado | Concluído, com testes locais |
| Homologação real | Pendente (manual e protegida) |
| Publicação no crates.io | `carimbar` e `carimbar-cli` publicados a partir da 0.0.2; cada versão sai do release da tag correspondente |
| Publicação no PyPI | primeira versão é a 0.0.3; a 0.0.2 não foi publicada |
| Uso em produção | Não recomendado |

Veja [release](docs/release.md) e [homologação](docs/homologacao.md) para os procedimentos.

## Roadmap

- **NFC-e:** fase futura.
- **Fase 2:** servidor self-hosted (HTTP + MCP remoto, fila, contingência e webhooks), construído sobre a mesma lib e licenciado sob AGPL-3.0.

O acompanhamento central está na [issue #4](https://github.com/seatrunk/carimbar/issues/4).

## Documentação

- [Plano de implementação do MVP](docs/plano-mvp.md)
- [Contratos fiscais, arquitetura e limites](docs/contratos-fiscais.md)
- [Quem pode usar hoje](docs/quem-pode-usar.md)
- [Rejeições, códigos de status e nota pendente](docs/rejeicoes.md)
- [Release e publicação](docs/release.md)
- [Homologação manual protegida](docs/homologacao.md)

## Contribuindo

Contribuições são bem-vindas. Leia o [CONTRIBUTING.md](CONTRIBUTING.md) antes de abrir um PR e lembre-se: nunca inclua certificados, senhas ou XMLs reais em issues, PRs ou testes.

### Travas de CI

Todo PR roda dois checks obrigatórios no workflow `Trava`:

- `prova-de-vermelho`: copia os testes alterados para a árvore base e exige que cada teste selecionado falhe lá por asserção, panic, timeout ou erro de compilação atribuível. Também exige ao menos um teste selecionado quando há mudança em código de produção.
- `mutantes`: valida `.cargo/mutants.toml`, proíbe `mutants::skip` e a dependência `mutants`, e roda `cargo mutants` no diff para `carimbar` e `carimbar-cli`, reprovando qualquer mutante `missed`.

Para isentar a `prova-de-vermelho` quando a mudança não tem como provar vermelho, como um PR que só altera dependência em `Cargo.toml` sem mudança de comportamento testável, use o rótulo `sem-vermelho` e inclua no corpo do PR uma linha `Sem vermelho: <motivo>`. O motivo é obrigatório e a isenção **não** dispensa o check `mutantes`. PRs que não alteram código de produção são isentos automaticamente e listam no resumo os testes `#[test]` removidos.

Exclusões de mutantes equivalentes ficam em `.cargo/mutants.toml`, usando apenas a chave `exclude_re`; cada regex deve ter uma linha `# motivo: <texto>` imediatamente acima e casar com exatamente um mutante da lista completa. Qualquer outra chave no arquivo reprova o check.

## Licenças

- A lib e o MCP usam a licença **Apache-2.0** (veja [LICENSE](LICENSE)).
- O futuro servidor self-hosted usará **AGPL-3.0**, num diretório próprio com LICENSE própria.
