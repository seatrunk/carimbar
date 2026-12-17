# Rejeições e códigos de status

Este documento explica as rejeições e os códigos de status fiscais que o
carimbar já trata no código, como a biblioteca reage e o que fazer em cada
caso. Os códigos citados são os do governo; a validação local reproduz o
código oficial na mensagem para você encontrar a regra sem consultar uma
tabela externa.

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
   Resposta 2xx sem o XML esperado também só vira rejeição quando traz ao
   menos um código fiscal válido; sem código válido, a resposta é inválida e
   a operação fica `desconhecida`.

O código fiscal só é aceito quando o campo `codigo` — ou o alias `code`, na
ausência de `codigo` — é uma string JSON não vazia depois de retirar os
espaços das pontas; número, `null`, booleano, objeto, lista e string só com
espaços não contam. Se o campo `codigo` aparecer no erro, só ele é validado e
o alias `code` é ignorado, mesmo que `codigo` seja inválido; se os dois campos
tiverem valores válidos, vale `codigo`. Numa coleção de erros, só contam as
entradas com código válido, e as entradas sem código válido são descartadas.
A Sefin não publica um formato fixo para o código, então qualquer string não
vazia passa — por exemplo `"404"` ou `"Not Found"` contam como código
válido, mesmo fora do padrão fiscal `E...` (limite aceito por não haver formato
publicado).

| Código | Causa | Como o carimbar reage | O que fazer |
|--------|-------|-----------------------|-------------|
| `E0014` | Número da DPS já utilizado / duplicidade de numeração na Sefin. | **Somente na emissão por pedido** (`id_venda` presente, via `emitir --pedido` ou `Emissor.emitir_pedido`). Em rejeição HTTP 400 ou duplicidade HTTP 409 cujos erros contenham `E0014`, o carimbar gera uma nova DPS com o próximo número (novo `nDPS` e nova assinatura) e reenvia, até **5 saltos automáticos**. Se a 6ª tentativa também retornar `E0014`, a operação é marcada como `rejeitada` e devolvida como rejeição fiscal. Na emissão de XML cru (`--dps` / `Emissor.emitir`), não há retry: a rejeição é devolvida ao chamador. Um 409 sem `E0014` (ou sem operação de pedido) é marcado como desconhecido e reconciliado pela consulta da DPS, sem reenvio cego. | Deixe o retry automático esgotar. Se a operação continuar rejeitada após os 5 saltos, consulte o journal/numeração da série e a situação das DPS na Sefin antes de tentar de novo; não crie laços manuais de reenvio. |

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
| `101` e demais códigos de protocolo | `protNFe/infProt/cStat` | Na autorização inicial, apenas `100`, `150`, `110`, `301` e `302` têm tratamento próprio; os demais, inclusive `101`, viram `rejeitada` com código e motivo. | Corrija o XML/dados conforme o motivo e prepare uma nova operação. |
| Qualquer outro `cStat` de lote/recibo | `retEnviNFe/cStat` ou `retConsReciNFe/cStat` | Rejeitada (no envio) ou desconhecida (na consulta de recibo), com código e motivo preservados. | Leia o motivo antes de reenviar; em desconhecido, reconcilie primeiro. |

### Reconciliação da NF-e (`consultar-nfe` / `reconciliar-nfe`)

A reconciliação usa `consSitNFe` e o XML já enviado. Ela só libera reenvio
quando a SEFAZ responde `217` (NF-e não encontrada). Qualquer outro código que
não esteja na tabela abaixo deixa a operação como `desconhecida` com o motivo e
**não** libera reenvio automático.

| `cStat` da consulta | Como o carimbar reage | O que fazer |
|---------------------|-----------------------|-------------|
| `100` / `150` | Autorizada; monta o `nfeProc` a partir do XML enviado e grava a autorização. Se a consulta disser `100`/`150` mas o `protNFe/infProt` não tiver `cStat` `100`/`150`, retorna erro de resposta. | Use a NF-e autorizada; não reenvie. |
| `101` / `135` / `155` | Cancelada; marca a operação como cancelada no journal. | Considere a NF-e cancelada e não reenvie. |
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
| `573` | `retEvento/infEvento/cStat` | No envio inicial, rejeitado (operação `rejeitada`). Na **reconciliação** de evento enviado/desconhecido, é tratado como evento já registrado (duplicidade de evento); em cancelamento, atualiza o cancelamento local. | Se foi rejeição inicial, leia o motivo. Se veio da reconciliação, trate como registrado e não reenvie. |
| Demais códigos | `retEnvEvento` sem `infEvento` ou `retEvento/infEvento/cStat` | Rejeitado com código e motivo preservados (ex.: `252` de lote rejeitado); no envio inicial, a operação fica `rejeitada`. | Corrija o evento/justificativa e repita conforme o motivo. |

### Inutilização de numeração

| Código | Onde aparece | Como o carimbar reage | O que fazer |
|--------|--------------|-----------------------|-------------|
| `102` | `retInutNFe/infInut/cStat` | Inutilização homologada; grava o protocolo (de `infInut/nProt` ou `retInutNFe/nProt`) e devolve evento registrado. | Numeração inutilizada; não repita. |
| `563` | `retInutNFe/infInut/cStat` | No envio inicial, rejeitada com código e motivo. Na **reconciliação** de uma inutilização enviada/desconhecida, é tratada como já homologada (evento registrado). | Se foi rejeição inicial, verifique a faixa/motivo. Se veio da reconciliação, trate como homologada. |
| `256` | `retInutNFe/infInut/cStat` | Rejeitada; o código e o motivo são devolvidos estruturados, inclusive na reconciliação (não vira homologada automaticamente). | Leia o motivo e confira a faixa/série/ano; corrija e prepare nova inutilização se necessário. |
| Qualquer outro | `retInutNFe/infInut/cStat` | Rejeitada com código e motivo preservados. | Corrija os dados da faixa ou a justificativa e repita conforme o motivo. |
