# Instalação e primeiro uso para agentes

Guia em ordem para um agente instalar o carimbar, pedir os dados ao usuário,
configurar o cofre e emitir a primeira NFS-e em produção restrita
(homologação), sem ler o código.

## 1. Instalação

Escolha uma interface. A CLI e o binding Python usam o mesmo núcleo e o mesmo
cofre.

### CLI

Com Rust instalado, instale pelo crates.io:

```bash
cargo install carimbar-cli
```

Ou baixe o binário da release do GitHub e coloque `carimbar` no `PATH`.

### Python

Instale o pacote do PyPI (Python 3.9+):

```bash
pip install carimbar
```

## 2. Dados de configuração

Pergunte ao usuário apenas o que estiver faltando. Nunca peça a senha do
certificado no chat: ela entra somente pela variável de ambiente
`CARIMBAR_SENHA_PFX`.

<!-- dados-configuracao:inicio -->
| Identificador | Pergunta ao usuário | Formato | Quando é obrigatório |
|---|---|---|---|
| `cnpj` | Qual é o CNPJ da empresa? | 14 dígitos numéricos (pontuação é aceita na CLI); precisa ser o titular do certificado | Sempre |
| `certificado_arquivo` | Qual é o caminho do certificado A1 (.pfx ou .p12)? | caminho local de um arquivo PKCS#12 | Sempre |
| `certificado_senha` | A senha do certificado está disponível na variável de ambiente `CARIMBAR_SENHA_PFX`? | texto somente em `CARIMBAR_SENHA_PFX`; nunca no chat nem em argumento de linha de comando | Sempre, apenas pela variável de ambiente |
| `certificado_id` | Qual identificador local devo usar para este certificado no cofre? | texto curto sem espaços; sugestão do guia: `a1-principal`; defina antes de importar e confira o id na saída de `empresa importar` | Sempre; escolhido pelo agente antes de importar |
| `razao_social` | Qual é a razão social ou nome da empresa? | texto de 1 a 300 caracteres | Sempre |
| `municipio_ibge` | Qual é o código IBGE do município do estabelecimento? | 7 dígitos numéricos | Sempre |
| `op_simp_nac` | A empresa é MEI ou ME/EPP optante do Simples Nacional? | inteiro: `2` para MEI, `3` para ME/EPP | Sempre |
| `inscricao_municipal` | Qual é a inscrição municipal da empresa, se houver? | texto de até 15 caracteres | Opcional |
| `email` | Qual é o e-mail fiscal da empresa, se houver? | endereço de e-mail com até 80 caracteres | Opcional |
| `serie_dps` | Qual série da DPS a empresa usará? | inteiro de 1 a 49999 | Sempre |
| `reg_ap_trib_sn` | Qual é o regime de apuração da empresa no Simples Nacional? | inteiro: `1`, `2` ou `3` | Somente ME/EPP; omita no MEI |
| `p_tot_trib_sn` | Qual é o percentual de tributos do Simples Nacional? | texto decimal com ponto entre `0.00` e `99.99`, como `5.00` | Somente ME/EPP; proibido no MEI |
| `regime_especial` | A empresa tem algum regime especial de tributação? | inteiro `0` a `6` ou `9`; padrão atual `0` (nenhum) | Sempre; use `0` quando não houver |
<!-- dados-configuracao:fim -->

Na CLI, `municipio_ibge`, `serie_dps` e `regime_especial` viram
`--municipio`, `--serie` e `--reg-esp-trib`. No Python, viram `municipio`,
`serie_padrao` e `reg_esp_trib` no dicionário de `configurar_empresa`.

## 3. Dados da primeira nota

Estes são os campos do contrato de pedido JSON usado por `carimbar emitir
--pedido` (e pelo método Python `emitir_pedido`). Valores monetários são texto
decimal com ponto; nunca use `float`.

| Campo do pedido | Pergunta ao usuário | Formato | Quando é obrigatório |
|---|---|---|---|
| `servico` | Qual é o serviço prestado e qual o código de tributação municipal? | objeto `{"codigo": "010101", "descricao": "Consultoria"}`, com código de 6 dígitos | Sempre |
| `valor` | Qual é o valor do serviço? | texto decimal com ponto e duas casas, como `"10.00"` | Sempre |
| `tomador` | Quem é o tomador (CPF/CNPJ, nome e e-mail opcional)? | objeto `{"documento": "52998224725", "nome": "Tomador Sintetico", "email": "tomador@exemplo.com.br"}`, com documento só de dígitos | Sempre; `email` é opcional |
| `id_venda` | Qual identificador único da venda devo usar? | texto único escolhido para a venda, como `"venda-0001"`; repetir o mesmo `id_venda` é idempotente | Sempre |

O pedido também aceita `intermediario`, `competencia`, `local_prestacao`,
`serie` e `percentual_tributos_sn`; não envie campos desconhecidos.

## 4. Comandos em ordem

O ambiente inicial é homologação (produção restrita). A importação do
certificado e a configuração do perfil ficam fora do MCP: faça-as pela CLI ou
pelo Python.

### Pela CLI

O exemplo usa o CNPJ sintético `00000001000136`; troque pelos dados do usuário.
Mantenha o arquivo do certificado em `a1.p12` no diretório atual e a senha
somente em `CARIMBAR_SENHA_PFX`. Defina o `certificado_id` como
`a1-principal` antes de importar e confira esse id na saída de `empresa
importar`.

<!-- bloco:cli:init-importar -->
```bash
carimbar init
carimbar --empresa 00000001000136 empresa importar --id a1-principal --pfx a1.p12
```
<!-- bloco:cli:configurar-mei -->
```bash
carimbar --empresa 00000001000136 empresa configurar \
  --razao-social "Empresa Sintetica MEI" \
  --municipio 3550308 \
  --op-simp-nac 2 \
  --reg-esp-trib 0 \
  --serie 1
```
<!-- bloco:cli:configurar-me-epp -->
```bash
carimbar --empresa 00000001000136 empresa configurar \
  --razao-social "Empresa Sintetica ME EPP" \
  --municipio 3550308 \
  --op-simp-nac 3 \
  --reg-ap-trib-sn 1 \
  --reg-esp-trib 0 \
  --p-tot-trib-sn 5.00 \
  --serie 1
```
<!-- bloco:cli:diagnostico -->
```bash
carimbar --empresa 00000001000136 diagnostico --json
```
<!-- bloco:cli:pedido-emitir -->
```bash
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
carimbar --empresa 00000001000136 --json emitir --pedido pedido.json \
  --xml-saida nfse.xml --pdf-saida danfse.pdf
```

### Pelo Python

O exemplo usa os mesmos passos na ordem, com o wheel instalado. A senha também
entra somente por `CARIMBAR_SENHA_PFX`.

<!-- bloco:python:init-importar -->
```python
import os

import carimbar

carimbar.inicializar("carimbar-cofre.db", "carimbar-journal.db")
cofre = carimbar.Cofre("carimbar-cofre.db")
with open("a1.p12", "rb") as arquivo:
    pfx = arquivo.read()
meta = cofre.importar(
    "00000001000136",
    "a1-principal",
    pfx,
    os.environ["CARIMBAR_SENHA_PFX"],
)
assert meta["id"] == "a1-principal"
```
<!-- bloco:python:configurar-mei -->
```python
cofre.configurar_empresa(
    "00000001000136",
    {
        "razao_social": "Empresa Sintetica MEI",
        "municipio": "3550308",
        "op_simp_nac": 2,
        "reg_esp_trib": 0,
        "serie_padrao": 1,
    },
)
```
<!-- bloco:python:configurar-me-epp -->
```python
cofre.configurar_empresa(
    "00000001000136",
    {
        "razao_social": "Empresa Sintetica ME EPP",
        "municipio": "3550308",
        "op_simp_nac": 3,
        "reg_ap_trib_sn": 1,
        "reg_esp_trib": 0,
        "p_tot_trib_sn": "5.00",
        "serie_padrao": 1,
    },
)
```
<!-- bloco:python:diagnostico -->
```python
import json

emissor = carimbar.Emissor(
    "carimbar-cofre.db",
    "carimbar-journal.db",
    "00000001000136",
)
relatorio = emissor.diagnosticar()
print(json.dumps(relatorio, ensure_ascii=False))
```
<!-- bloco:python:pedido-emitir -->
```python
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
with open("danfse.pdf", "wb") as arquivo:
    arquivo.write(emissor.gerar_danfse(resultado["operacao"]))
print(json.dumps(resultado, ensure_ascii=False))
```

## 5. Leitura do diagnóstico

O `diagnostico --json` (e o relatório do Python) devolve `ok`, `empresa`,
`ambiente` e a lista `verificacoes`. Cada item tem `chave`, `status`,
`detalhe`, `acao`, `pergunta` e `dados_necessarios`.

- `status` é `ok`, `falha` ou `nao_verificado`. `nao_verificado` significa que
  a verificação depende de outra que falhou e não pôde ser concluída; corrija
  primeiro a dependência.
- `acao` é o comando exato que corrige o item, ou `null` quando o status é
  `ok`. Execute-o sem reinterpretar.
- `pergunta` é a pergunta pronta em português para obter um dado que só o
  usuário possui, ou `null` quando não há pergunta. Faça a pergunta ao usuário
  sem pedir segredos no chat.
- `dados_necessarios` lista os identificadores da tabela
  [`dados-configuracao`](#2-dados-de-configuração) que faltam ou estão
  inválidos. Use-os para pedir somente os dados necessários.

As chaves estáveis das verificações são:

<!-- chaves-diagnostico:inicio -->
| Chave | O que verifica |
|---|---|
| `cofre` | Abertura do cofre e acesso à KEK |
| `perfil` | Perfil fiscal da empresa no cofre |
| `certificado` | Presença, titular e validade do certificado A1 |
| `ambiente` | Ambiente efetivo e kill switch de produção |
| `convenio` | Convênio do município no ADN |
| `sefin` | Sonda mTLS da Sefin |
| `adn` | Sonda mTLS do ADN |
<!-- chaves-diagnostico:fim -->

## 6. Códigos de erro

A CLI usa códigos estáveis em `snake_case` no envelope JSON de erro.

<!-- codigos-erro:inicio -->
| Código | Significado | O que fazer |
|---|---|---|
| `uso` | Argumento inválido ou ausente, inclusive erro de interpretação da CLI | Corrija o comando conforme a ação ou o uso |
| `validacao` | DPS, pedido ou campo inválido | Corrija os dados do pedido ou do perfil |
| `perfil_incompleto` | Perfil fiscal ausente ou incompleto | Rode `empresa configurar` com os dados faltantes |
| `certificado` | Certificado ausente, vencido, de outro titular, ambíguo ou ilegível | Importe o A1 correto e escolha o id quando houver mais de um |
| `cofre` | Cofre, KEK ou chaveiro inacessível | Rode `carimbar init` ou defina a KEK correta |
| `journal` | Journal inacessível ou corrompido | Verifique o arquivo do journal e não o apague |
| `arquivo` | Erro de leitura ou gravação de arquivo | Corrija o caminho ou a permissão do arquivo |
| `producao_bloqueada` | Kill switch ativo ou promoção de produção bloqueada | Só use produção com `CARIMBAR_PRODUCAO=1` e OK explícito do usuário |
| `conflito` | Operação em andamento, número consumido ou idempotência divergente | Consulte a operação e o `id_venda` antes de repetir |
| `fiscal` | Rejeição do governo | Leia o detalhe e corrija os dados fiscais |
| `transporte` | Falha de rede, HTTP ou resposta perdida | Sem `operacao` no erro, verifique conectividade e certificado e tente de novo; com `operacao`, não prepare nem emita outra nota e siga a `acao` (`reconciliar` para consultar a operação pendente ou `confirmar` para reenviar o mesmo id) |
| `interno` | Demais falhas | Leia o detalhe e reporte o erro |
<!-- codigos-erro:fim -->

Quando a resposta da emissão se perde, o comando sai com `4` e o erro traz
`operacao`, `estado` e `acao`; `chave` só quando ela já existe. O que fazer em
cada estado, como consultar pelo id e como recuperar o XML ou o PDF sem
reemitir está em
[consultar, confirmar e reenviar](docs/rejeicoes.md#consultar-confirmar-e-reenviar).

## 7. Nunca

- Nunca peça a senha do certificado no chat nem a passe como argumento de linha de comando.
- Nunca ligue `CARIMBAR_PRODUCAO=1` nem promova para produção sem o OK explícito do usuário.
- Nunca versione o certificado.
- Nunca apague o cofre nem o journal.
