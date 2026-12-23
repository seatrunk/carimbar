//! Testes da consulta do evento de cancelamento da NFS-e.
//! Nenhum teste acessa Sefin ou ADN.

use carimbar::nfse::{
    ChaveNfse, ClienteSefin, DataHoraFiscal, EventoCancelamento, Executor, InscricaoFederal,
    MotivoCancelamento, comprimir_b64,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Metodo, Requisicao, Resposta};
use carimbar::types::TpAmb;
use std::cell::RefCell;
use std::collections::VecDeque;

const CNPJ: &str = "00000001000136";
const OUTRO_CNPJ: &str = "00000002000180";
const CPF: &str = "52998224725";
const NS: &str = "http://www.sped.fazenda.gov.br/nfse";

fn chave(ambiente: TpAmb) -> ChaveNfse {
    let valor = format!("{}{}{}", "355030", CNPJ, "0".repeat(30));
    ChaveNfse::parse(&valor, ambiente).expect("chave sintética")
}

fn autor_cnpj() -> InscricaoFederal {
    InscricaoFederal::parse(CNPJ).expect("CNPJ sintético")
}

fn autor_cpf() -> InscricaoFederal {
    InscricaoFederal::parse(CPF).expect("CPF sintético")
}

fn evento(ambiente: TpAmb) -> EventoCancelamento {
    EventoCancelamento {
        ambiente,
        chave: chave(ambiente),
        autor: autor_cnpj(),
        ver_aplic: "carimbar-evento".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-08T11:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Erro na emissao da nota sintetica".to_owned(),
    }
}

#[derive(Default)]
struct ExecutorFalso {
    respostas: RefCell<VecDeque<Result<Resposta, ErroEnvio>>>,
    pedidos: RefCell<Vec<Requisicao>>,
}

impl ExecutorFalso {
    fn com(respostas: Vec<Result<Resposta, ErroEnvio>>) -> Self {
        Self {
            respostas: RefCell::new(respostas.into()),
            pedidos: RefCell::new(Vec::new()),
        }
    }

    fn pedido(&self, indice: usize) -> Requisicao {
        self.pedidos.borrow()[indice].clone()
    }

    fn quantidade(&self) -> usize {
        self.pedidos.borrow().len()
    }
}

impl Executor for ExecutorFalso {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos.borrow_mut().push(requisicao.clone());
        self.respostas
            .borrow_mut()
            .pop_front()
            .expect("resposta simulada disponível")
    }
}

fn resposta(status: u16, corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: corpo.into(),
    }
}

fn corpo_json(valor: serde_json::Value) -> Vec<u8> {
    valor.to_string().into_bytes()
}

fn base64_ascii(texto: &str) -> String {
    const TABELA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let bytes = texto.as_bytes();
    let mut saida = String::new();
    for parte in bytes.chunks(3) {
        let b0 = u32::from(parte[0]);
        let b1 = u32::from(parte.get(1).copied().unwrap_or(0));
        let b2 = u32::from(parte.get(2).copied().unwrap_or(0));
        let numero = (b0 << 16) | (b1 << 8) | b2;
        saida.push(char::from(TABELA[((numero >> 18) & 63) as usize]));
        saida.push(char::from(TABELA[((numero >> 12) & 63) as usize]));
        if parte.len() > 1 {
            saida.push(char::from(TABELA[((numero >> 6) & 63) as usize]));
        } else {
            saida.push('=');
        }
        if parte.len() > 2 {
            saida.push(char::from(TABELA[(numero & 63) as usize]));
        } else {
            saida.push('=');
        }
    }
    saida
}

fn evento_xml(
    chave_texto: &str,
    autor_tag: &str,
    autor_valor: &str,
    sequencia: &str,
    tp_amb: &str,
    codigo: &str,
) -> String {
    let id = format!("EVT{chave_texto}{codigo}001");
    let id_pedido = format!("PRE{chave_texto}{codigo}");
    format!(
        "<evento xmlns=\"{NS}\" versao=\"1.01\"><infEvento Id=\"{id}\"><verAplic>teste</verAplic><ambGer>2</ambGer><nSeqEvento>{sequencia}</nSeqEvento><dhProc>2026-11-08T11:00:01-03:00</dhProc><nDFSe>7</nDFSe><pedRegEvento versao=\"1.01\"><infPedReg Id=\"{id_pedido}\"><tpAmb>{tp_amb}</tpAmb><verAplic>teste</verAplic><dhEvento>2026-11-08T11:00:00-03:00</dhEvento><{autor_tag}>{autor_valor}</{autor_tag}><chNFSe>{chave_texto}</chNFSe><e{codigo}><xDesc>Cancelamento de NFS-e</xDesc><cMotivo>1</cMotivo><xMotivo>Erro na emissao</xMotivo></e{codigo}></infPedReg></pedRegEvento></infEvento></evento>"
    )
}

fn evento_xml_valido(chave: &ChaveNfse) -> String {
    evento_xml(chave.as_str(), "CNPJAutor", CNPJ, "1", "2", "101101")
}

fn corpo_evento_lista(chave: &ChaveNfse, xml: &str) -> Vec<u8> {
    let comprimido = comprimir_b64(xml).expect("comprime");
    corpo_json(serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNacional_1.6.0",
        "dataHoraProcessamento": "2026-11-08T11:00:02-03:00",
        "eventos": [{
            "chaveAcesso": chave.as_str(),
            "tipoEvento": 101101,
            "numeroSequencial": 1,
            "numeroPedidoRegistroEvento": 1,
            "arquivoXml": base64_ascii(&comprimido)
        }]
    }))
}

fn corpo_evento_direto(xml: &str) -> Vec<u8> {
    corpo_json(serde_json::json!({
        "tipoAmbiente": 2,
        "eventoXmlGZipB64": comprimir_b64(xml).expect("comprime")
    }))
}

fn assert_get(executor: &ExecutorFalso) {
    for pedido in executor.pedidos.borrow().iter() {
        assert_eq!(pedido.metodo, Metodo::Get);
    }
}

#[test]
fn consulta_evento_valido_retorna_xml_e_usa_um_get() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let xml = evento_xml_valido(&chave);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_evento_lista(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    let carimbar::nfse::ResultadoConsultaEvento::Correspondente(registrado) = resultado else {
        panic!("esperava correspondência: {resultado:?}");
    };
    assert_eq!(registrado.xml_evento, xml);
    assert_eq!(executor.quantidade(), 1);
    assert_get(&executor);
    assert!(
        executor
            .pedido(0)
            .url
            .ends_with(&format!("/nfse/{}/eventos/101101/1", chave.as_str()))
    );

    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_evento_lista(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_cancelamento(&evento(ambiente), 1)
        .expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));
    assert_eq!(executor.quantidade(), 1);
    assert_get(&executor);
}

#[test]
fn consulta_evento_aceita_sequencia_formatada_prefixos_e_envelope_direto() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let base = evento_xml(chave.as_str(), "CNPJAutor", CNPJ, "001", "2", "101101");
    let prefixado = base
        .replace(
            "<evento ",
            "<n:evento xmlns:n=\"http://www.sped.fazenda.gov.br/nfse\" ",
        )
        .replace("</evento>", "</n:evento>")
        .replace("><", ">\n  <!-- comentario -->\n  <");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_evento_direto(&prefixado)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "arquivoXml": comprimir_b64(&base).expect("comprime")
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "eventos": [{
                "chaveAcesso": chave.as_str(),
                "tipoEvento": "e101101",
                "numeroSequencial": "001",
                "arquivoXml": base
            }]
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));
}

#[test]
fn consulta_evento_aceita_xml_direto_em_base64_e_fallback_da_lista() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let xml = evento_xml_valido(&chave);

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "eventos": [{
                "chaveAcesso": chave.as_str(),
                "eventoXmlGZipB64": comprimir_b64(&xml).expect("comprime")
            }]
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "eventos": [{
                "chaveAcesso": chave.as_str(),
                "arquivoXml": base64_ascii(&xml)
            }]
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));
}

#[test]
fn consulta_evento_com_autor_cpf_corresponde() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cpf();
    let xml = evento_xml(chave.as_str(), "CPFAutor", CPF, "1", "2", "101101");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_evento_lista(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Correspondente(_)
    ));
}

#[test]
fn consulta_evento_inconclusiva_em_404_corpo_invalido_e_transporte() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let casos: Vec<Result<Resposta, ErroEnvio>> = vec![
        Ok(resposta(404, "<html>404</html>")),
        Ok(resposta(
            404,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "versaoAplicativo": "SefinNacional_1.6.0",
                "dataHoraProcessamento": "2026-11-08T11:00:02-03:00"
            })),
        )),
        Ok(resposta(404, "")),
        Ok(resposta(401, "{}")),
        Ok(resposta(429, "limite")),
        Ok(resposta(200, "")),
        Ok(resposta(200, "{")),
        Ok(resposta(200, "{}")),
        Ok(resposta(200, "[]")),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"erro": "consulta negada"})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "eventos": []})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "eventos": "x"})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "eventos": [1]})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "eventos": [{"chaveAcesso": chave.as_str()}]
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "eventos": [{"arquivoXml": "@@@"}]
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "eventoXmlGZipB64": ""})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "eventoXmlGZipB64": "@@@"})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "arquivoXml": "//8="})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "arquivoXml": base64_ascii(&comprimir_b64("").expect("comprime"))
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "eventoXmlGZipB64": comprimir_b64("<evento").expect("comprime")
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "eventoXmlGZipB64": comprimir_b64("").expect("comprime")
            })),
        )),
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
            "https://exemplo.invalid".to_owned(),
        ))),
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
    ];
    for caso in casos {
        let executor = ExecutorFalso::com(vec![caso]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente
            .consultar_evento_cancelamento(&chave, &autor, 1)
            .expect("consulta");
        let carimbar::nfse::ResultadoConsultaEvento::Inconclusivo { detalhe } = resultado else {
            panic!("esperava inconclusivo: {resultado:?}");
        };
        assert!(!detalhe.is_empty());
        assert_eq!(executor.quantidade(), 1);
        assert_get(&executor);
    }
}

#[test]
fn consulta_evento_divergente_em_campos_do_xml() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let base = evento_xml_valido(&chave);
    let outra_chave = format!("{}1", &chave.as_str()[..49]);
    let id = format!("EVT{}101101001", chave.as_str());
    let grupo = "<e101101><xDesc>Cancelamento de NFS-e</xDesc><cMotivo>1</cMotivo><xMotivo>Erro na emissao</xMotivo></e101101>";
    let casos = [
        (
            base.replace(
                &format!("<chNFSe>{}</chNFSe>", chave.as_str()),
                &format!("<chNFSe>{outra_chave}</chNFSe>"),
            ),
            "chave",
        ),
        (
            base.replace("<tpAmb>2</tpAmb>", "<tpAmb>1</tpAmb>"),
            "ambiente",
        ),
        (
            base.replace(
                &format!("<CNPJAutor>{CNPJ}</CNPJAutor>"),
                &format!("<CNPJAutor>{OUTRO_CNPJ}</CNPJAutor>"),
            ),
            "autor",
        ),
        (
            base.replace("<nSeqEvento>1</nSeqEvento>", "<nSeqEvento>2</nSeqEvento>"),
            "numeroSequencial",
        ),
        (base.replace("e101101", "e105102"), "tipoEvento"),
        (
            base.replace(
                &format!("Id=\"{id}\""),
                &format!("Id=\"EVT{outra_chave}101101001\""),
            ),
            "infEvento/@Id",
        ),
        (base.replace(&format!(" Id=\"{id}\""), ""), "infEvento/@Id"),
        (
            base.replace(
                &format!("Id=\"{id}\""),
                &format!("Id=\"EVT{}105102001\"", chave.as_str()),
            ),
            "infEvento/@Id",
        ),
        (
            base.replace(
                &format!("Id=\"{id}\""),
                &format!("Id=\"XXX{}101101001\"", chave.as_str()),
            ),
            "infEvento/@Id",
        ),
        (
            base.replace(&format!("Id=\"{id}\""), &format!("Id=\"{id}0\"")),
            "infEvento/@Id",
        ),
        (
            base.replace("<dhProc>2026-11-08T11:00:01-03:00</dhProc>", ""),
            "dhProc",
        ),
        (base.replace("<nDFSe>7</nDFSe>", ""), "nDFSe"),
        (
            base.replace("<pedRegEvento versao=\"1.01\">", "")
                .replace("</pedRegEvento>", ""),
            "pedRegEvento",
        ),
        (
            base.replace(
                &format!("<infPedReg Id=\"PRE{}101101\">", chave.as_str()),
                "",
            )
            .replace("</infPedReg>", ""),
            "infPedReg",
        ),
        (base.replace(grupo, ""), "tipoEvento"),
        (
            base.replace("</infPedReg>", "<e101101/></infPedReg>"),
            "tipoEvento",
        ),
        (
            format!("<evento xmlns=\"{NS}\" versao=\"1.01\"></evento>"),
            "infEvento",
        ),
        (format!("<outro xmlns=\"{NS}\"/>"), "evento"),
    ];
    for (xml, campo_esperado) in casos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_evento_direto(&xml)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente
            .consultar_evento_cancelamento(&chave, &autor, 1)
            .expect("consulta");
        let carimbar::nfse::ResultadoConsultaEvento::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência em {campo_esperado}: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado);
    }
}

#[test]
fn consulta_evento_divergente_em_campos_do_json() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let xml = evento_xml_valido(&chave);
    let outra_chave = format!("{}1", &chave.as_str()[..49]);
    let item = |alteracao: serde_json::Value| {
        let mut valor = serde_json::json!({
            "tipoAmbiente": 2,
            "eventos": [{
                "chaveAcesso": chave.as_str(),
                "tipoEvento": 101101,
                "numeroSequencial": 1,
                "arquivoXml": comprimir_b64(&xml).expect("comprime")
            }]
        });
        if let Some(objeto) = valor.as_object_mut() {
            for (campo, novo) in alteracao.as_object().expect("objeto").clone() {
                objeto.insert(campo, novo);
            }
        }
        valor
    };
    let casos = [
        (
            item(serde_json::json!({
                "tipoAmbiente": 1
            })),
            "ambiente",
        ),
        (
            item(serde_json::json!({
                "eventos": [{
                    "chaveAcesso": outra_chave,
                    "tipoEvento": 101101,
                    "numeroSequencial": 1,
                    "arquivoXml": comprimir_b64(&xml).expect("comprime")
                }]
            })),
            "chave",
        ),
        (
            item(serde_json::json!({
                "eventos": [{
                    "chaveAcesso": chave.as_str(),
                    "tipoEvento": 105102,
                    "numeroSequencial": 1,
                    "arquivoXml": comprimir_b64(&xml).expect("comprime")
                }]
            })),
            "tipoEvento",
        ),
        (
            item(serde_json::json!({
                "eventos": [{
                    "chaveAcesso": chave.as_str(),
                    "tipoEvento": 101101,
                    "numeroSequencial": "abc",
                    "arquivoXml": comprimir_b64(&xml).expect("comprime")
                }]
            })),
            "numeroSequencial",
        ),
        (
            item(serde_json::json!({
                "eventos": [{
                    "chaveAcesso": chave.as_str(),
                    "tipoEvento": 101101,
                    "numeroSequencial": 2,
                    "arquivoXml": comprimir_b64(&xml).expect("comprime")
                }]
            })),
            "numeroSequencial",
        ),
        (
            item(serde_json::json!({
                "eventos": [
                    {
                        "chaveAcesso": chave.as_str(),
                        "tipoEvento": 101101,
                        "numeroSequencial": 1,
                        "arquivoXml": comprimir_b64(&xml).expect("comprime")
                    },
                    {
                        "chaveAcesso": chave.as_str(),
                        "tipoEvento": 101101,
                        "numeroSequencial": 1,
                        "arquivoXml": comprimir_b64(&xml).expect("comprime")
                    }
                ]
            })),
            "eventos",
        ),
    ];
    for (corpo, campo_esperado) in casos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_json(corpo)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente
            .consultar_evento_cancelamento(&chave, &autor, 1)
            .expect("consulta");
        let carimbar::nfse::ResultadoConsultaEvento::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência em {campo_esperado}: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado);
    }
}

#[test]
fn consulta_evento_rejeita_sequencia_local_e_ambiente_errado_sem_get() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let autor = autor_cnpj();
    let executor = ExecutorFalso::com(Vec::new());
    let cliente = ClienteSefin::new(ambiente, &executor);
    assert!(
        cliente
            .consultar_evento_cancelamento(&chave, &autor, 0)
            .is_err()
    );
    assert!(
        cliente
            .consultar_evento_cancelamento(&chave, &autor, 1000)
            .is_err()
    );
    assert!(
        cliente
            .reconciliar_cancelamento(&evento(TpAmb::Producao), 1)
            .is_err()
    );
    let alfanumerica = format!("{}{}{}", "355030", "00000001000A40", "0".repeat(30));
    let chave_alfanumerica =
        ChaveNfse::parse(&alfanumerica, TpAmb::Homologacao).expect("chave sintética");
    let produtivo = ClienteSefin::new(TpAmb::Producao, &executor);
    assert!(
        produtivo
            .consultar_evento_cancelamento(&chave_alfanumerica, &autor, 1)
            .is_err()
    );
    assert_eq!(executor.quantidade(), 0);
}

#[test]
fn reconciliacao_cancelamento_404_fica_inconclusiva_e_nao_usa_post() {
    let ambiente = TpAmb::Homologacao;
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, "{}"))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_cancelamento(&evento(ambiente), 1)
        .expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaEvento::Inconclusivo { .. }
    ));
    assert_eq!(executor.quantidade(), 1);
    assert_get(&executor);
}
