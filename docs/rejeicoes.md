# Rejeições e códigos de status

Este documento explica as rejeições e os códigos de status fiscais que o
carimbar já trata no código, como a biblioteca reage e o que fazer em cada
caso. Os códigos citados são os do governo; a validação local reproduz o
código oficial na mensagem para você encontrar a regra sem consultar uma
tabela externa.

## Consultar, confirmar e reenviar

<!-- recuperacao:inicio -->

Uma operação fica pendente quando a resposta da Sefin ou da SEFAZ se perde.
Consultar não muda a nota. Confirmar envia o que já está preparado, na mesma
operação. Reenviar sem consultar pode gerar duas notas para a mesma venda.

### Consultar

`carimbar reconciliar-nfse --operacao N`, a ferramenta `reconciliar_nfse` e o
método `Emissor.reconciliar_nfse(operacao)` só consultam o serviço e atualizam
o journal. Valem para a emissão e para o cancelamento de NFS-e. Não emitem, não
transmitem e não exigem `CARIMBAR_PRODUCAO` nem confirmação.

O MCP (`estado_operacao`) e o Python (`Emissor.estado_operacao(operacao)`) leem
o journal sem rede. A CLI não tem comando só de leitura de estado:
`reconciliar-nfse` consulta o serviço e grava o resultado.

A consulta pela chave não mexe no journal: `carimbar consultar --chave`,
`consultar_nfse` e `Emissor.consultar(chave)`.

Logo depois do envio, a consulta ainda não é liberada: ela espera 300 segundos
desde o envio ou desde a última consulta. Antes disso, `reconciliar-nfse` sai
com 4 e o código `conflito`, e a operação continua pendente. Repita mais tarde.

### Confirmar

Confirmar é repetir o envio do que já está preparado, sempre na mesma operação e
com o mesmo id:

- CLI: repita o comando com os mesmos dados. `carimbar emitir --pedido
  pedido.json` devolve a mesma operação quando o conteúdo é o mesmo e envia
  quando ela está `preparada` ou `falha_antes_envio`.
- MCP: `preparar_emissao` de novo e `confirmar_emissao` com o token novo. O
  token é de uso único e o mesmo conteúdo aponta para a mesma operação.
- Python: `Emissor.confirmar_emissao(operacao)`.

Com a operação `enviada` ou `desconhecida` nada reenvia. `emitir --pedido`,
`emitir_pedido` e a `confirmar_emissao` do MCP com token de `pedido` devolvem a
pendência sem rede, e a CLI sai com 4 e `acao` `reconciliar`. Só o token de
`dps_xml` consulta a DPS depois dos 300 s. `emitir --dps` e
`Emissor.confirmar_emissao(operacao)` também consultam depois dos 300 s e podem
devolver a nota já autorizada. Para recuperar, use `reconciliar_nfse`.

Em produção, além de `CARIMBAR_PRODUCAO=1`, a `confirmar_emissao` do MCP exige
`confirmar_producao=true`, e no Python `emitir`, `emitir_pedido` e
`confirmar_emissao` exigem `confirmar_producao=True`.

### Reenviar às cegas

Reenviar sem consultar é o que não se faz. Um envio repetido pode virar uma
segunda nota para a mesma venda, e desfazer isso exige cancelamento.

A tabela abaixo é a única fonte da `acao`. Os nomes são estáveis e iguais na
CLI, no MCP e no Python.

<!-- estado-acao:inicio -->
| `estado` | `acao` | O que fazer |
|---|---|---|
| `preparada` | `confirmar` | Nada foi enviado. Repita o comando com os mesmos dados, prepare de novo ou chame `confirmar_emissao`. |
| `falha_antes_envio` | `confirmar`; `reconciliar` no cancelamento de NFS-e com envio possível | A falha foi antes da transmissão. Repita o envio. No cancelamento que pode ter chegado, consulte primeiro. |
| `enviada` | `reconciliar` | O envio começou e a resposta não veio. Consulte e não reenvie. Em evento de NF-e, a reconciliação pode retransmitir o XML assinado salvo, como na seção NF-e modelo 55. |
| `desconhecida` | `reconciliar` | A resposta se perdeu (queda, tempo esgotado ou erro HTTP) ou veio inconclusiva. Consulte de novo. Em evento de NF-e, a reconciliação pode retransmitir o XML assinado salvo, como na seção NF-e modelo 55. |
| `nao_encontrada` | `reconciliar` na NFS-e; `confirmar` na NF-e | Na NF-e o `217` provou que a nota não existe, e confirmar envia de novo. Na NFS-e o estado só vem de journal antigo: a consulta da DPS ainda pode achar a nota. |
| `rejeitada` | `corrigir` | Corrija os dados e prepare uma operação nova. |
| `autorizada` | `nenhuma`; `recuperar` se a gravação do XML ou do PDF falhar | Nota emitida. Nada a enviar. Se o arquivo não foi gravado, gere o arquivo de novo. |
| `cancelada` | `nenhuma`; `recuperar` se a gravação do XML ou do PDF falhar | Cancelamento registrado. Se o arquivo não foi gravado, gere o arquivo de novo. |
| `denegada` | `nenhuma` | NF-e denegada. Não reenvie a mesma nota. |
<!-- estado-acao:fim -->

### Onde o id, o estado, a chave e a ação aparecem

Id, estado, chave e ação saem também nas respostas:

- CLI: na mensagem de stderr, como `(operação 7, chave 355030..., use carimbar
  reconciliar-nfse --operacao 7)`. Com `--json`, o erro vai para stderr no
  envelope `{"erro": {"codigo", "mensagem", "operacao", "estado", "chave",
  "acao"}}`.
- MCP: no resultado, sem `erro`, com os campos no nível de cima, para a queda
  depois do envio, o HTTP 5xx e a rejeição; dentro de `erro` para os demais
  erros HTTP, a falha antes do envio, o conflito e a recusa. Quem integra decide
  por `estado` e `acao` nos dois formatos.
- Python: nos atributos `codigo`, `operacao`, `estado`, `chave` e `acao` da
  exceção, em `ErroCarimbar` e nas classes derivadas.

`chave` na emissão de NFS-e só existe depois da autorização; no cancelamento ela
vem do evento. A inutilização de NF-e nunca tem chave, e o XML preparado
ilegível também deixa o campo vazio. `operacao` falta no erro que recusa o
próprio id, como operação de outra empresa.

### NF-e: a emissão só consulta

A reconciliação da emissão de NF-e (`carimbar reconciliar-nfe --operacao N`,
`reconciliar_nfe` e `Emissor.reconciliar_nfe(operacao)`) só consulta a situação
pela chave. Com `--saida`, grava o XML da nota autorizada.

Cancelamento, carta de correção e inutilização podem reenviar o XML assinado
salvo. A exigência de confirmação é ao reconciliar esses eventos em produção com
`carimbar reconciliar-nfe --confirmar-producao`: a opção só existe nesse
comando, e `cancelar-nfe`, `cce-nfe` e `inutilizar-nfe` recusam a opção com
saída 2. O MCP exige `confirmar_producao=true` e o Python exige
`confirmar_producao=True`. O evento que já está `autorizada` ou `rejeitada` no
journal devolve o resultado sem confirmação na CLI e no MCP. No Python a
confirmação vale para qualquer operação de NF-e em produção.

### Proteção depois de `E0014`

`E0014` é duplicidade de numeração. O salto automático de número só acontece
quando nada daquele número pôde chegar à Sefin:

- só na emissão por pedido, com `id_venda`, em HTTP 400 ou duplicidade HTTP 409
  com `E0014`;
- só na primeira tentativa comprovada daquele número: as outras tentativas da
  operação terminaram antes da transmissão e a rejeição veio da tentativa atual;
- até cinco saltos por operação. No sexto `E0014` a operação fica `rejeitada`.

Com envio anterior possível, a operação fica pendente e só se consulta a DPS.
XML cru (`--dps`, `Emissor.emitir`) nunca muda de número: em HTTP 400 ou 409 com
`E0014` sem direito ao salto, o carimbar consulta a DPS daquele número e, sem
prova, deixa a operação pendente. Só o HTTP 422 vira `rejeitada` na hora. Um 404
isolado não prova ausência de nota nem libera reenvio; resposta inconclusiva
mantém a operação pendente.

### Cancelamento

Repetir o mesmo pedido de cancelamento usa a mesma operação. Resultado incerto
se consulta com `reconciliar-nfse`. Confirmado o registro, a emissão local passa
a `cancelada` e o DANFSe sai marcado como cancelado.

### Certificado

O A1 pode ser do próprio estabelecimento ou de outro estabelecimento da mesma
raiz de CNPJ, com vínculo explícito à empresa: `carimbar empresa importar` e
`Cofre.importar(empresa, id, pfx, senha)` guardam o certificado sob o CNPJ da
empresa. O CNPJ da empresa continua no documento; o A1 de filial assina a nota
e autentica a conexão mTLS, sem virar o CNPJ do documento.

A conferência local compara a raiz do CNPJ do titular. Ela não garante o vínculo
cadastral do estabelecimento na autoridade.

### Recuperação de arquivo

Se a gravação do XML ou do PDF falhar depois de autorizada, o comando sai com 1
e devolve `operacao`, `chave` e `acao` `recuperar`. Nada foi reemitido.

- XML: `carimbar reconciliar-nfse --operacao N --saida nfse.xml`, ou
  `reconciliar-nfe` na NF-e.
- PDF: `carimbar danfse --operacao N --saida danfse.pdf`, ou `danfe-nfe` na
  NF-e.

Cancelamento, carta de correção e inutilização de NF-e só têm XML, sem PDF.
Comprovante indisponível não cria arquivo: a mensagem avisa que o arquivo não
foi gravado.

### Limites da simulação

`--replay` só existe em build de depuração, fora da ajuda do binário. Ele lê
respostas prontas de um arquivo. Não prova conformidade fiscal nem homologação.

### Journal da 0.1.0

Operação `falha_antes_envio` com XML enviado gravado, vinda de um journal da
0.1.0, conta como envio possível. No cancelamento a `acao` é `reconciliar`. Na
emissão a `acao` é `confirmar`, e `reconciliar-nfse` recusa o estado; repetir a
confirmação consulta a DPS depois dos 300 s, sem reenviar.

### Exemplos

Dados fictícios: CNPJ `00000001000136`, operação `7`.

Na CLI, o pedido é o mesmo do `INSTALL.md`. Se a resposta se perder, o comando
sai com 4 e não grava arquivo nenhum.

<!-- bloco:cli:emissao-sem-resposta -->
```bash
cat > pedido.json <<'JSON'
{
  "id_venda": "venda-0007",
  "valor": "10.00",
  "servico": {"codigo": "010101", "descricao": "Consultoria"},
  "tomador": {
    "documento": "52998224725",
    "nome": "Tomador Sintetico",
    "email": "tomador@exemplo.com.br"
  }
}
JSON
carimbar --empresa 00000001000136 --json emitir --pedido pedido.json \
  --xml-saida nfse.xml
```

```json
{"erro": {"codigo": "transporte", "mensagem": "resultado desconhecido na operação 7: HTTP 500: corpo da resposta", "operacao": 7, "estado": "desconhecida", "acao": "reconciliar"}}
```

Depois do prazo da consulta, o mesmo id traz a nota e os arquivos.

<!-- bloco:cli:recuperar-arquivo -->
```bash
carimbar --empresa 00000001000136 reconciliar-nfse --operacao 7 --saida nfse.xml
carimbar --empresa 00000001000136 danfse --operacao 7 --saida danfse.pdf
```

No MCP, a confirmação usa o token do `preparar_emissao` e a recuperação usa a
ferramenta de consulta.

```json
{
  "name": "confirmar_emissao",
  "arguments": {"token": "token-de-exemplo"}
}
```

Resposta perdida é a queda de conexão ou o tempo esgotado depois de começar a
enviar, e o HTTP 5xx. Nos dois casos a ferramenta responde um resultado, sem
`erro`, com `estado` `desconhecida` e `acao` `reconciliar`:

<!-- bloco:mcp:resposta-perdida-resultado -->
```json
{"estado": "desconhecida", "operacao": 7, "detalhe": "HTTP 500: corpo da resposta", "acao": "reconciliar"}
```

Com pedido, o resultado traz também `id_venda` e `numero_dps`. Nos demais erros
HTTP, como o 429, a ferramenta responde o envelope `erro`:

<!-- bloco:mcp:resposta-perdida-erro -->
```json
{"erro": {"codigo": "transporte", "mensagem": "NFS-e: HTTP 429: corpo da resposta", "operacao": 7, "estado": "desconhecida", "acao": "reconciliar"}}
```

Se a falha foi antes do envio, o `erro` traz `falha_antes_envio` e `confirmar`,
e nada chegou à Sefin.

```json
{
  "name": "reconciliar_nfse",
  "arguments": {"empresa": "00000001000136", "operacao": 7}
}
```

O resultado traz `estado` `autorizada`, `chave` e `acao` `nenhuma`.

No Python, a exceção traz o id e a ação, e a consulta devolve o XML.

<!-- bloco:python:emissao-sem-resposta -->
```python
from carimbar import Emissor, ErroTransporteCarimbar

emissor = Emissor("carimbar-cofre.db", "carimbar-journal.db", "00000001000136")
pedido = {
    "id_venda": "venda-0007",
    "valor": "10.00",
    "servico": {"codigo": "010101", "descricao": "Consultoria"},
    "tomador": {
        "documento": "52998224725",
        "nome": "Tomador Sintetico",
        "email": "tomador@exemplo.com.br",
    },
}

try:
    resultado = emissor.emitir_pedido(pedido)
except ErroTransporteCarimbar as erro:
    print(erro.codigo, erro.operacao, erro.estado, erro.acao)
```

A exceção também traz a chave quando ela já existe. A consulta usa o id
impresso, sem reenviar. Antes dos 300 s, `reconciliar_nfse` levanta
`ErroCarimbar` com `codigo` `conflito`, não `ErroConflito`. O id vale para o
journal em que a operação foi criada: a CLI usa o journal do ambiente ou o
padrão, e o exemplo Python usa o arquivo passado ao `Emissor`.

<!-- bloco:python:recuperar-arquivo -->
```python
from carimbar import Emissor

emissor = Emissor("carimbar-cofre.db", "carimbar-journal.db", "00000001000136")
resultado = emissor.reconciliar_nfse(7)
with open("nfse.xml", "w", encoding="utf-8") as arquivo:
    arquivo.write(resultado["xml_nfse"])
with open("danfse.pdf", "wb") as arquivo:
    arquivo.write(emissor.gerar_danfse(resultado["operacao"]))
print(resultado["estado"], resultado["chave"])
```

<!-- recuperacao:fim -->

## NFS-e Nacional

### Validação local antes do journal e da rede

As regras abaixo são conferidas por `Dps::validar` e por `Pedido::montar_dps`
**antes** de registrar a operação no journal, reservar número da DPS, assinar
ou chamar a Sefin. A mensagem de erro inclui o código oficial. Corrigir o
dado e repetir a operação é seguro: nenhuma operação foi criada.

| Código | Causa | Como o carimbar reage | O que fazer |
|--------|-------|-----------------------|-------------|
| `E0010` | Série da DPS fora do intervalo `1..=49999`. | Recusa localmente com `E0010` na mensagem. | Ajuste `--serie` / `serie_padrao` ou o campo `serie` do pedido/XML para um valor entre `1` e `49999`. |
| `E0148` | E-mail do prestador em formato inválido (quando informado). | Recusa localmente com `E0148` na mensagem. | Corrija o e-mail no perfil da empresa (`empresa configurar --email` ou `Cofre.configurar_empresa`) ou no XML; se não houver e-mail, omita o campo. |
| `E0247` | E-mail do tomador em formato inválido (quando informado). | Recusa localmente com `E0247` na mensagem. | Corrija `tomador.email` no pedido JSON ou `toma/email` no XML, ou omita o campo. |
| `E0300` | E-mail do intermediário em formato inválido (quando informado). | Recusa localmente com `E0300` na mensagem. | Corrija `intermediario.email` no pedido JSON ou `interm/email` no XML, ou omita o campo. |
| `E0710` | `pTotTribSN` informado para MEI (`opSimpNac = 2`). | Recusa localmente com `E0710`. No perfil, `p_tot_trib_sn` já é proibido para MEI; no pedido, `percentual_tributos_sn` também é recusado. | Remova `percentual_tributos_sn` do pedido / `pTotTribSN` do XML. MEI usa `indTotTrib = 0`. |
| `E0712` | ME/EPP (`opSimpNac = 3`) sem `pTotTribSN`, ou usando `indTotTrib`. | No pedido, converte `E0712` quando `percentual_tributos_sn` não foi informado e o perfil não tem `p_tot_trib_sn`. No XML, `Dps::validar` recusa ME/EPP com `indTotTrib` usando `E0712`. | Configure `p_tot_trib_sn` no perfil ou informe `percentual_tributos_sn` no pedido. No XML cru, use `pTotTribSN` em vez de `indTotTrib`. |
| `E0713` | Não optante (`opSimpNac = 1`) no pedido, ou combinação de `opSimpNac` com `totTrib` incompatível no XML. | O perfil do cofre só aceita `op_simp_nac` `2` ou `3`; o pedido só monta DPS para MEI ou ME/EPP e recusa `opSimpNac = 1` com `E0713`. Em XML, `Dps::validar` recusa `opSimpNac = 1` com `indTotTrib` ou `pTotTribSN` usando `E0713`. | Para optante, use perfil/pedido com `opSimpNac` `2` ou `3`. Para empresa fora do Simples, envie DPS em XML cru com `opSimpNac = 1` e `vTotTrib` ou `pTotTrib` (aproximação por valor ou percentual). |

### Rejeição da Sefin e retry automático de `E0014`

A classificação das respostas HTTP da Sefin segue a precedência abaixo, tanto
na emissão (XML cru ou pedido) quanto nos eventos, como o cancelamento:

1. **HTTP 409:** com corpo JSON de erro que traga ao menos um código fiscal
   válido, é duplicidade na emissão (`Duplicidade`) ou rejeição no evento
   (`Rejeitado`). Sem corpo decodificável ou sem código válido, vira erro HTTP
   (`ErroNfse::Http`) e a operação fica `desconhecida`. Na emissão por pedido
   com `E0014`, o 409 segue a renumeração automática descrita abaixo.
2. **HTTP 401, 403, 408 e 429:** sempre erro HTTP, seja qual for o corpo, e a
   operação fica `desconhecida`.
3. **Demais HTTP 4xx:** com ao menos um código fiscal válido, é rejeição
   (`Rejeitada` na emissão, `Rejeitado` no evento). Sem código válido, vira
   erro HTTP e a operação fica `desconhecida`. HTTP 5xx ou falha de transporte
   depois da escrita vira resultado desconhecido e exige reconciliação.

O código fiscal só é aceito quando o campo `codigo`, ou o alias `code` quando
`codigo` não traz um valor válido, é uma string JSON não vazia depois de
retirar os espaços das pontas; número, `null`, booleano, objeto, lista e string
só com espaços não contam. Se os dois campos tiverem valores válidos, vale
`codigo`. Numa coleção de erros, só contam as entradas com código válido, e as
entradas sem código válido são descartadas. A Sefin não publica um formato
fixo para o código, então qualquer string não vazia passa — por exemplo `"404"`
ou `"Not Found"` contam como código válido, mesmo fora do padrão fiscal `E...`
(limite aceito por não haver formato publicado). Esse filtro de código válido
vale só para respostas 4xx: respostas 2xx sem XML mantêm o contrato anterior,
inclusive quando o código está ausente ou inválido.


| Código | Causa | Como o carimbar reage | O que fazer |
|--------|-------|-----------------------|-------------|
| `E0014` | Número da DPS já utilizado / duplicidade de numeração na Sefin. | **Somente na emissão por pedido** (`id_venda` presente, via `emitir --pedido` ou `Emissor.emitir_pedido`). Em rejeição HTTP 400 ou duplicidade HTTP 409 cujos erros contenham `E0014`, o carimbar gera uma nova DPS com o próximo número (novo `nDPS` e nova assinatura) e reenvia, até **5 saltos por operação**. Se a 6ª tentativa também retornar `E0014`, a operação é marcada como `rejeitada` e devolvida como rejeição fiscal. O salto só vale no primeiro envio comprovado daquele número: se alguma tentativa anterior da operação pode ter chegado à Sefin, nada é renumerado e a operação fica pendente, para consulta da DPS. Na emissão de XML cru (`--dps` / `Emissor.emitir`) nunca há troca de número: em 400 ou 409 com `E0014`, a DPS daquele número é consultada e, sem prova, a operação fica pendente; só o 422 vira `rejeitada`. Um 409 sem `E0014` fica `desconhecida` e se consulta a DPS, sem reenvio cego. Em HTTP 422, `E0014` não renumera: a operação é marcada como `rejeitada` final com um único envio. | Deixe o retry automático esgotar. Se a operação continuar rejeitada após os 5 saltos, consulte o journal/numeração da série e a situação das DPS na Sefin antes de tentar de novo; não crie laços manuais de reenvio. |

Os demais erros fiscais devolvidos pela Sefin (sem `E0014`) marcam a operação
como `rejeitada` e preservam os erros na resposta; corrija o documento antes de
criar uma nova emissão. Em resultado desconhecido, use a reconciliação para
consultar a DPS pela chave/Id antes de reenviar.

## NF-e modelo 55

A NF-e separa o **envio inicial** (autorização e consulta de recibo) da
**reconciliação** (consulta de situação pela chave, com o XML enviado salvo) e
do **envio/reconciliação de eventos**. O código da SEFAZ (`cStat`) e o motivo
(`xMotivo`) são preservados nas respostas e no journal.

### Autorização inicial e consulta de recibo

| Código | Onde aparece | Como o carimbar reage | O que fazer |
|--------|--------------|-----------------------|-------------|
| `103` | `retEnviNFe/cStat` | Lote recebido; o carimbar guarda o recibo e consulta `retConsReciNFe` na sequência. | Aguarde o processamento ou use o recibo devolvido para consultar; não reenvie a nota. |
| `104` | `retEnviNFe/cStat` ou `retConsReciNFe/cStat` | Lote processado; interpreta `protNFe/infProt`. | Verifique o `cStat` do protocolo (abaixo). |
| `105` / `106` | `retConsReciNFe/cStat` | Processamento pendente; a operação fica como `desconhecida` e o resultado é `recibo` (na CLI, saída 4 com o recibo). | Consulte o recibo depois; não emita uma segunda NF-e. |
| `100` / `150` | `protNFe/infProt/cStat` | Autorizada; monta o `nfeProc` e grava a autorização no journal (exige o XML assinado enviado). | Use o XML autorizado/DANFE e não reenvie. |
| `110` / `301` / `302` | `protNFe/infProt/cStat` | Denegada; marca a operação como `denegada` com chave, protocolo, código e motivo. | Não reenvie a mesma NF-e; trate o motivo da denegação (cadastro/emissão bloqueada) e gere outro documento apenas quando regularizado. |
| `101` e demais códigos de protocolo | `protNFe/infProt/cStat` | Na autorização inicial, apenas `100`, `150`, `110`, `301` e `302` têm tratamento próprio; os demais, inclusive `101`, viram `rejeitada` com código e motivo, exceto o `204`. | Corrija o XML/dados conforme o motivo e prepare uma nova operação. |
| `204` | `retEnviNFe/cStat`, `retConsReciNFe/cStat` ou `protNFe/infProt/cStat` | Duplicidade de numeração: não vira `rejeitada`; a operação fica `desconhecida` com código e motivo preservados. | Consulte com `reconciliar-nfe` antes de qualquer novo envio. |
| Qualquer outro `cStat` de lote/recibo | `retEnviNFe/cStat` ou `retConsReciNFe/cStat` | Rejeitada (no envio) ou desconhecida (na consulta de recibo), com código e motivo preservados; o `204` fica sempre `desconhecida`. | Leia o motivo antes de reenviar; em desconhecido, reconcilie primeiro. |

### Reconciliação da NF-e (`consultar-nfe` / `reconciliar-nfe`)

A reconciliação usa `consSitNFe` e o XML já enviado. Ela só libera reenvio
quando a SEFAZ responde `217` (NF-e não encontrada). Qualquer outro código que
não esteja na tabela abaixo deixa a operação como `desconhecida` com o motivo e
**não** libera reenvio automático.

| `cStat` da consulta | Como o carimbar reage | O que fazer |
|---------------------|-----------------------|-------------|
| `100` / `150` | Autorizada; monta o `nfeProc` a partir do XML enviado e grava a autorização. Se a consulta disser `100`/`150` mas o `protNFe/infProt` não tiver `cStat` `100`/`150`, retorna erro de resposta. | Use a NF-e autorizada; não reenvie. |
| `101` / `135` / `151` / `155` | Cancelada; marca a operação como cancelada no journal. | Considere a NF-e cancelada e não reenvie. |
| `110` / `301` / `302` | Denegada; grava a denegação com chave e protocolo quando presentes. | Trate a denegação; não reenvie a mesma nota. |
| `217` | Não encontrada; é o único código que marca a operação como não encontrada e permite novo envio em confirmação posterior. | Corrija o que for necessário e só então reenvie; a reconciliação já descartou a existência da nota. |
| Qualquer outro | `desconhecida`, com código e motivo gravados; não libera reenvio. | Investigar o motivo e reconciliar de novo; não apague o journal nem reenvie às cegas. |

`consultar-nfe` pela chave mostra `cStat`, `xMotivo` e protocolo sem alterar o
estado de uma operação do journal.

### Eventos de NF-e (cancelamento e CC-e)

| Código | Onde aparece | Como o carimbar reage | O que fazer |
|--------|--------------|-----------------------|-------------|
| `128` | `retEnvEvento/cStat` (lote processado) | Se houver `retEvento/infEvento`, o resultado é decidido pelo `cStat` do evento. Se o lote vier `128` sem `retEvento/infEvento`, retorna erro de resposta. | Verifique a resposta; se faltar o evento, reconcile/consulte o lote antes de repetir. |
| `135` / `136` / `155` | `retEvento/infEvento/cStat` | Evento registrado. No cancelamento, marca também a NF-e como cancelada no journal. | Evento concluído; não reenvie. |
| `573` | `retEvento/infEvento/cStat` | No envio inicial, rejeitado (operação `rejeitada`). Na **reconciliação** de evento enviado/desconhecido, é tratado como evento já registrado (duplicidade de evento) só quando o retorno casa com o XML assinado salvo; sem essa prova, a operação fica `desconhecida`. Em cancelamento, atualiza o cancelamento local. O resultado da reconciliação traz o código e o motivo e pode vir sem comprovante: sem protocolo e sem XML, nenhum arquivo é gravado. | Se foi rejeição inicial, leia o motivo. Se veio da reconciliação, trate como registrado e não reenvie. |
| Demais códigos | `retEnvEvento` sem `infEvento` ou `retEvento/infEvento/cStat` | Rejeitado com código e motivo preservados (ex.: `252` de lote rejeitado); no envio inicial, a operação fica `rejeitada`. | Corrija o evento/justificativa e repita conforme o motivo. |

### Inutilização de numeração

| Código | Onde aparece | Como o carimbar reage | O que fazer |
|--------|--------------|-----------------------|-------------|
| `102` | `retInutNFe/infInut/cStat` | Inutilização homologada; grava o protocolo (de `infInut/nProt` ou `retInutNFe/nProt`) e devolve evento registrado. | Numeração inutilizada; não repita. |
| `563` | `retInutNFe/infInut/cStat` | No envio inicial, rejeitada com código e motivo. Na **reconciliação** de uma inutilização enviada/desconhecida, é tratada como já homologada (evento registrado) só quando o retorno casa com o XML assinado salvo; sem essa prova, a operação fica `desconhecida`. O resultado traz o código e o motivo e pode vir sem comprovante: sem protocolo e sem XML, nenhum arquivo é gravado. | Se foi rejeição inicial, verifique a faixa/motivo. Se veio da reconciliação, trate como homologada. |
| `256` | `retInutNFe/infInut/cStat` | Rejeitada; o código e o motivo são devolvidos estruturados, inclusive na reconciliação (não vira homologada automaticamente). | Leia o motivo e confira a faixa/série/ano; corrija e prepare nova inutilização se necessário. |
| Qualquer outro | `retInutNFe/infInut/cStat` | Rejeitada com código e motivo preservados. | Corrija os dados da faixa ou a justificativa e repita conforme o motivo. |
