//! Testes do cliente SOAP NF-e com respostas simuladas.

use carimbar::endpoints::Uf;
use carimbar::nfe::{
    ClienteNfe, Contingencia, ErroNfe, EventoCancelamento, Executor, Inutilizacao,
    ResultadoAutorizacao, ResultadoEvento, ResultadoInutilizacao,
};
use carimbar::transport::{ErroEnvio, Requisicao, Resposta};
use carimbar::types::{Cnpj, TpAmb};
use carimbar::xml::Documento;
use std::collections::VecDeque;
use std::sync::Mutex;

const CHAVE: &str = "35261100000001000136550010000000001123456780";
const OUTRA_CHAVE: &str = "35261100000001000136550010000000002123456789";
const NFE: &str = r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe35261100000001000136550010000000001123456780"><ide><cUF>35</cUF></ide></infNFe></NFe>"#;

#[derive(Default)]
struct ExecutorFalso {
    respostas: Mutex<VecDeque<Resposta>>,
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorFalso {
    fn com(respostas: Vec<Resposta>) -> Self {
        Self {
            respostas: Mutex::new(respostas.into()),
            pedidos: Mutex::new(Vec::new()),
        }
    }
    fn pedidos(&self) -> Vec<Requisicao> {
        self.pedidos.lock().expect("pedidos").clone()
    }
}

impl Executor for ExecutorFalso {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos
            .lock()
            .expect("pedidos")
            .push(requisicao.clone());
        Ok(self
            .respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .expect("resposta simulada"))
    }
}

fn resposta(corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into(),
    }
}

fn envelope(conteudo: &str) -> Vec<u8> {
    format!(
        r#"<soap12:Envelope xmlns:soap12="http://www.w3.org/2003/05/soap-envelope"><soap12:Body>{conteudo}</soap12:Body></soap12:Envelope>"#
    )
    .into_bytes()
}

fn motivo_protocolo(cstat: &str) -> &'static str {
    match cstat {
        "100" => "Autorizado o uso da NF-e",
        "150" => "Autorizado o uso da NF-e fora de prazo",
        "110" => "Uso Denegado",
        "301" => "Uso Denegado: irregularidade fiscal do emitente",
        "302" => "Uso Denegado: irregularidade fiscal do destinatario",
        _ => "Rejeicao do protocolo",
    }
}

fn prot_nfe_com_chave(chave: Option<&str>, cstat: &str) -> String {
    let chnfe = match chave {
        Some(chave) => format!("<chNFe>{chave}</chNFe>"),
        None => String::new(),
    };
    format!(
        r#"<protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><verAplic>teste</verAplic>{chnfe}<dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><nProt>135260000000001</nProt><digVal>AAAA</digVal><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo></infProt></protNFe>"#,
        motivo = motivo_protocolo(cstat)
    )
}

fn prot_nfe(cstat: &str) -> String {
    prot_nfe_com_chave(Some(CHAVE), cstat)
}

fn ret_autorizacao_com_chave(
    cstat: &str,
    cstat_protocolo: Option<(Option<&str>, &str)>,
) -> Vec<u8> {
    let protocolo = cstat_protocolo
        .map(|(chave, cstat)| prot_nfe_com_chave(chave, cstat))
        .unwrap_or_default();
    envelope(&format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retEnviNFe>"#
    ))
}

fn ret_consulta_recibo_com_chave(
    cstat: &str,
    cstat_protocolo: Option<(Option<&str>, &str)>,
) -> Vec<u8> {
    let protocolo = cstat_protocolo
        .map(|(chave, cstat)| prot_nfe_com_chave(chave, cstat))
        .unwrap_or_default();
    envelope(&format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>1234</nRec><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsReciNFe>"#
    ))
}

fn ret_autorizacao(cstat: &str, cstat_protocolo: Option<&str>) -> Vec<u8> {
    let protocolo = cstat_protocolo.map(prot_nfe).unwrap_or_default();
    envelope(&format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retEnviNFe>"#
    ))
}

fn ret_consulta_recibo(cstat: &str, cstat_protocolo: Option<&str>) -> Vec<u8> {
    let protocolo = cstat_protocolo.map(prot_nfe).unwrap_or_default();
    envelope(&format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>1234</nRec><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsReciNFe>"#
    ))
}

fn prot_nfe_custom(chave: Option<&str>, numero: &str, cstat: Option<&str>, motivo: &str) -> String {
    let chnfe = chave
        .map(|chave| format!("<chNFe>{chave}</chNFe>"))
        .unwrap_or_default();
    let cstat = cstat
        .map(|cstat| format!("<cStat>{cstat}</cStat>"))
        .unwrap_or_default();
    format!(
        r#"<protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><verAplic>teste</verAplic>{chnfe}<dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><nProt>{numero}</nProt><digVal>AAAA</digVal>{cstat}<xMotivo>{motivo}</xMotivo></infProt></protNFe>"#
    )
}

fn ret_lote_custom(cstat: &str, protocolo: &str) -> Vec<u8> {
    envelope(&format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retEnviNFe>"#
    ))
}

fn ret_recibo_custom(cstat: &str, protocolo: &str) -> Vec<u8> {
    envelope(&format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>1234</nRec><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsReciNFe>"#
    ))
}

fn cliente_homologacao<'a>(executor: &'a dyn Executor) -> ClienteNfe<'a> {
    ClienteNfe::novo(
        TpAmb::Homologacao,
        Uf::SaoPaulo,
        Contingencia::Normal,
        executor,
    )
}

#[test]
fn autorizacao_sincrona_extrai_protocolo_e_xml() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("104", Some("100")))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.autorizar_xml(NFE).expect("autorização");
    let ResultadoAutorizacao::Autorizada(protocolo) = resultado else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(protocolo.chave, CHAVE);
    assert_eq!(protocolo.numero, "135260000000001");
    assert!(protocolo.xml.contains("<nfeProc"));
    assert!(protocolo.xml.contains("<protNFe"));
    let pedido = &executor.pedidos()[0];
    assert!(pedido.url.to_ascii_lowercase().contains("nfeautorizacao4"));
    assert!(
        pedido
            .tipo_conteudo
            .as_deref()
            .expect("content-type")
            .contains("nfeAutorizacaoLote")
    );
    let texto = String::from_utf8_lossy(&pedido.corpo);
    assert!(texto.contains("enviNFe"));
    assert!(texto.contains("indSinc>1"));
}

#[test]
fn autorizacao_assincrona_devolve_recibo() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("103", None))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.autorizar_xml(NFE).expect("autorização");
    assert!(matches!(resultado, ResultadoAutorizacao::Recibo(_)));
}

#[test]
fn rejeicao_fiscal_e_interpretada() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("204", None))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.autorizar_xml(NFE).expect("resposta");
    let ResultadoAutorizacao::Rejeitada { codigo, .. } = resultado else {
        panic!("esperava rejeição");
    };
    assert_eq!(codigo, "204");
}

#[test]
fn lote_104_com_protocolo_rejeitado_nao_autoriza() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("104", Some("539")))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.autorizar_xml(NFE).expect("resposta");
    let ResultadoAutorizacao::Rejeitada { codigo, motivo } = resultado else {
        panic!("lote 104 rejeitado não autoriza: {resultado:?}");
    };
    assert_eq!(codigo, "539");
    assert_eq!(motivo, motivo_protocolo("539"));
}

#[test]
fn lote_104_com_protocolo_denegado_devolve_denegada() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("104", Some("301")))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.autorizar_xml(NFE).expect("resposta");
    let ResultadoAutorizacao::Denegada(denegacao) = resultado else {
        panic!("esperava denegação: {resultado:?}");
    };
    assert_eq!(denegacao.codigo, "301");
    assert_eq!(denegacao.motivo, motivo_protocolo("301"));
    assert_eq!(denegacao.chave.as_deref(), Some(CHAVE));
    assert_eq!(denegacao.numero.as_deref(), Some("135260000000001"));
}

#[test]
fn lote_104_sem_protocolo_e_erro_de_resposta() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("104", None))]);
    let cliente = cliente_homologacao(&executor);
    let erro = cliente.autorizar_xml(NFE).expect_err("104 sem protNFe");
    assert!(matches!(erro, ErroNfe::Resposta(_)), "erro: {erro:?}");
}

#[test]
fn lote_104_com_protocolo_sem_cstat_e_erro_de_resposta() {
    let corpo = envelope(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo><protNFe versao="4.00"><infProt><chNFe>35261100000001000136550010000000001123456780</chNFe><xMotivo>sem cStat</xMotivo></infProt></protNFe></retEnviNFe>"#,
    );
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let erro = cliente.autorizar_xml(NFE).expect_err("infProt sem cStat");
    assert!(matches!(erro, ErroNfe::Resposta(_)), "erro: {erro:?}");
}

#[test]
fn lote_recibo_com_xml_assinado_monta_nfeproc() {
    let executor = ExecutorFalso::com(vec![resposta(ret_consulta_recibo("104", Some("100")))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar_recibo("1234", NFE).expect("recibo");
    let ResultadoAutorizacao::Autorizada(protocolo) = resultado else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(protocolo.chave, CHAVE);
    assert_eq!(protocolo.numero, "135260000000001");
    assert!(protocolo.xml.contains("<nfeProc"));
    assert!(protocolo.xml.contains("<NFe"));
    assert!(protocolo.xml.contains("<protNFe"));
    assert!(
        executor.pedidos()[0]
            .url
            .to_ascii_lowercase()
            .contains("nferetautorizacao4")
    );
}

#[test]
fn recibo_sem_xml_assinado_nao_autoriza() {
    let executor = ExecutorFalso::com(vec![resposta(ret_consulta_recibo("104", Some("100")))]);
    let cliente = cliente_homologacao(&executor);
    let erro = cliente.consultar_recibo("1234", "").expect_err("sem XML");
    assert!(matches!(erro, ErroNfe::Resposta(_)), "erro: {erro:?}");
}

#[test]
fn recibo_pendente_nao_autoriza() {
    let executor = ExecutorFalso::com(vec![resposta(ret_consulta_recibo("105", None))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar_recibo("1234", NFE).expect("recibo");
    assert!(matches!(resultado, ResultadoAutorizacao::Recibo(_)));
}

#[test]
fn consulta_por_chave_retorna_protocolo() {
    let corpo = envelope(&format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>100</cStat><xMotivo>Autorizado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"><infProt><chNFe>{CHAVE}</chNFe><nProt>135</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></retConsSitNFe>"#
    ));
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar(CHAVE).expect("consulta");
    assert_eq!(resultado.chave_pedida, CHAVE);
    assert_eq!(resultado.chave_recebida.as_deref(), Some(CHAVE));
    assert_eq!(resultado.codigo, "100");
    assert_eq!(resultado.estado.as_str(), "autorizada");
    assert!(resultado.tem_prot_nfe);
    assert_eq!(resultado.protocolo.expect("protocolo").numero, "135");
    assert!(
        executor.pedidos()[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeconsultaprotocolo4")
    );
}

#[test]
fn consulta_com_protocolo_sem_cstat_resulta_desconhecida() {
    let corpo = envelope(&format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>100</cStat><xMotivo>Autorizado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"><infProt><chNFe>{CHAVE}</chNFe><nProt>135</nProt><xMotivo>sem cStat</xMotivo></infProt></protNFe></retConsSitNFe>"#
    ));
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar(CHAVE).expect("consulta lida");
    assert_eq!(resultado.chave_pedida, CHAVE);
    assert_eq!(resultado.chave_recebida.as_deref(), Some(CHAVE));
    assert_eq!(resultado.codigo, "100");
    assert_eq!(resultado.motivo, "protocolo incoerente com a consulta");
    assert_eq!(resultado.estado.as_str(), "desconhecida");
    assert!(resultado.tem_prot_nfe);
    assert!(resultado.protocolo.is_none());
}

#[test]
fn consulta_com_protocolo_fora_do_grupo_resulta_desconhecida() {
    let corpo = envelope(&format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>100</cStat><xMotivo>Autorizado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"><infProt><chNFe>{CHAVE}</chNFe><nProt>135</nProt><cStat>302</cStat><xMotivo>Uso Denegado</xMotivo></infProt></protNFe></retConsSitNFe>"#
    ));
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar(CHAVE).expect("consulta lida");
    assert_eq!(resultado.chave_pedida, CHAVE);
    assert_eq!(resultado.chave_recebida.as_deref(), Some(CHAVE));
    assert_eq!(resultado.codigo, "100");
    assert_eq!(resultado.motivo, "protocolo incoerente com a consulta");
    assert_eq!(resultado.estado.as_str(), "desconhecida");
    assert!(resultado.tem_prot_nfe);
    assert!(resultado.protocolo.is_none());
}

#[test]
fn consulta_com_prot_nfe_sem_inf_prot_resulta_desconhecida() {
    let corpo = envelope(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>100</cStat><xMotivo>Autorizado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"/></retConsSitNFe>"#,
    );
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar(CHAVE).expect("consulta lida");
    assert_eq!(resultado.chave_pedida, CHAVE);
    assert_eq!(resultado.chave_recebida, None);
    assert_eq!(resultado.codigo, "100");
    assert_eq!(
        resultado.motivo,
        "protocolo com chave divergente da operação"
    );
    assert_eq!(resultado.estado.as_str(), "desconhecida");
    assert!(resultado.tem_prot_nfe);
    assert!(resultado.protocolo.is_none());
}

#[test]
fn consulta_com_protocolo_incoerente_nao_devolve_dados_de_outra_nota() {
    let numero_b = "999999999999999";
    let motivo_externo = format!("Situacao da NF-e {OUTRA_CHAVE} protocolo {numero_b}");
    let protocolo = prot_nfe_custom(
        Some(OUTRA_CHAVE),
        numero_b,
        Some("100"),
        "Autorizado o uso da NF-e",
    );
    let corpo = envelope(&format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>100</cStat><xMotivo>{motivo_externo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsSitNFe>"#
    ));
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar(CHAVE).expect("consulta");
    assert_eq!(resultado.chave_pedida, CHAVE);
    assert_eq!(resultado.chave_recebida.as_deref(), Some(OUTRA_CHAVE));
    assert_eq!(resultado.estado.as_str(), "desconhecida");
    assert_eq!(
        resultado.motivo,
        "protocolo com chave divergente da operação"
    );
    assert!(!resultado.motivo.contains(OUTRA_CHAVE));
    assert!(!resultado.motivo.contains(numero_b));
    assert!(resultado.tem_prot_nfe);
    assert!(resultado.protocolo.is_none());
}

#[test]
fn consulta_de_cancelamento_com_chave_propria_aceita_inf_prot_sem_cstat() {
    for cstat in ["101", "135", "151", "155"] {
        let protocolo = prot_nfe_custom(Some(CHAVE), "135", None, "Cancelamento");
        let corpo = envelope(&format!(
            r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Cancelamento</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsSitNFe>"#
        ));
        let executor = ExecutorFalso::com(vec![resposta(corpo)]);
        let cliente = cliente_homologacao(&executor);
        let resultado = cliente.consultar(CHAVE).expect("consulta");
        assert_eq!(resultado.codigo, cstat);
        assert_eq!(resultado.estado.as_str(), "cancelada", "{cstat}");
        assert_eq!(resultado.motivo, "Cancelamento");
        assert!(resultado.tem_prot_nfe);
        let protocolo = resultado.protocolo.expect("protocolo da chave");
        assert_eq!(protocolo.chave, CHAVE);
        assert_eq!(protocolo.numero, "135");
        assert!(!protocolo.protnfe().contains("<cStat>"));
    }
}

#[test]
fn consulta_com_chave_ou_ambiente_externo_divergente_resulta_desconhecida() {
    for cstat in ["100", "101", "217"] {
        for divergencia in ["chave", "ambiente"] {
            let chave_externa = if divergencia == "chave" {
                OUTRA_CHAVE
            } else {
                CHAVE
            };
            let ambiente = if divergencia == "ambiente" { "1" } else { "2" };
            let protocolo = if cstat == "100" {
                prot_nfe("100")
            } else {
                String::new()
            };
            let corpo = envelope(&format!(
                r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>{ambiente}</tpAmb><verAplic>teste</verAplic><chNFe>{chave_externa}</chNFe><cStat>{cstat}</cStat><xMotivo>Situacao</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsSitNFe>"#
            ));
            let executor = ExecutorFalso::com(vec![resposta(corpo)]);
            let cliente = cliente_homologacao(&executor);
            let resultado = cliente.consultar(CHAVE).expect("consulta");
            assert_eq!(resultado.codigo, cstat);
            assert_eq!(
                resultado.estado.as_str(),
                "desconhecida",
                "{cstat} {divergencia}"
            );
            assert!(resultado.protocolo.is_none(), "{cstat} {divergencia}");
            assert!(
                !resultado.motivo.contains(OUTRA_CHAVE),
                "{cstat} {divergencia}: {}",
                resultado.motivo
            );
        }
    }
}

fn proc_evento_consulta_cliente(
    chave: &str,
    tp_evento: &str,
    tp_amb_evento: Option<&str>,
    tp_amb_retorno: Option<&str>,
    cstat: &str,
) -> String {
    let campo = |nome: &str, valor: Option<&str>| {
        valor
            .map(|valor| format!("<{nome}>{valor}</{nome}>"))
            .unwrap_or_default()
    };
    let amb_evento = campo("tpAmb", tp_amb_evento);
    let amb_retorno = campo("tpAmb", tp_amb_retorno);
    format!(
        r#"<procEventoNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><evento versao="1.00"><infEvento Id="ID{tp_evento}{chave}01"><cOrgao>35</cOrgao>{amb_evento}<CNPJ>00000001000136</CNPJ><chNFe>{chave}</chNFe><tpEvento>{tp_evento}</tpEvento></infEvento></evento><retEvento versao="1.00"><infEvento>{amb_retorno}<cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo><chNFe>{chave}</chNFe><tpEvento>{tp_evento}</tpEvento><nProt>135</nProt></infEvento></retEvento></procEventoNFe>"#
    )
}

#[test]
fn consulta_135_e_155_com_proc_evento_exige_cancelamento_proprio() {
    for cstat in ["135", "155"] {
        for (rotulo, chave, tp_evento, amb_evento, amb_retorno, cancela) in [
            (
                "cancelamento_proprio",
                CHAVE,
                "110111",
                Some("2"),
                None,
                true,
            ),
            ("cce", CHAVE, "110110", Some("2"), None, false),
            ("outra_chave", OUTRA_CHAVE, "110111", Some("2"), None, false),
            (
                "outro_ambiente_evento",
                CHAVE,
                "110111",
                Some("1"),
                None,
                false,
            ),
            (
                "outro_ambiente_retorno",
                CHAVE,
                "110111",
                None,
                Some("1"),
                false,
            ),
        ] {
            let extras = proc_evento_consulta_cliente(
                chave,
                tp_evento,
                amb_evento,
                amb_retorno,
                "135",
            );
            let corpo = envelope(&format!(
                r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Situacao</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{extras}</retConsSitNFe>"#
            ));
            let executor = ExecutorFalso::com(vec![resposta(corpo)]);
            let cliente = cliente_homologacao(&executor);
            let resultado = cliente.consultar(CHAVE).expect("consulta");
            assert_eq!(resultado.codigo, cstat);
            if cancela {
                assert_eq!(
                    resultado.estado.as_str(),
                    "cancelada",
                    "{cstat} {rotulo}"
                );
            } else {
                assert_eq!(
                    resultado.estado.as_str(),
                    "desconhecida",
                    "{cstat} {rotulo}"
                );
                assert!(resultado.protocolo.is_none(), "{cstat} {rotulo}");
            }
        }
    }
}

#[test]
fn consulta_com_protocolo_denegado_coerente_devolve_protocolo() {
    let corpo = envelope(&format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>110</cStat><xMotivo>Uso Denegado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"><infProt><chNFe>{CHAVE}</chNFe><nProt>135</nProt><cStat>301</cStat><xMotivo>Uso Denegado: irregularidade fiscal do emitente</xMotivo></infProt></protNFe></retConsSitNFe>"#
    ));
    let executor = ExecutorFalso::com(vec![resposta(corpo)]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.consultar(CHAVE).expect("consulta lida");
    assert_eq!(resultado.chave_pedida, CHAVE);
    assert_eq!(resultado.chave_recebida.as_deref(), Some(CHAVE));
    assert_eq!(resultado.codigo, "110");
    assert_eq!(resultado.estado.as_str(), "denegada");
    assert!(resultado.tem_prot_nfe);
    let protocolo = resultado.protocolo.expect("protocolo coerente");
    assert_eq!(protocolo.chave.as_str(), CHAVE);
    assert_eq!(protocolo.numero.as_str(), "135");
    assert!(protocolo.protnfe().contains("<cStat>301</cStat>"));
}

#[test]
fn rejeicao_interna_com_chave_divergente_resulta_desconhecida() {
    for via_recibo in [false, true] {
        for (rotulo, chave) in [
            ("ausente", None),
            ("vazia", Some("")),
            ("outra", Some(OUTRA_CHAVE)),
        ] {
            let respostas = if via_recibo {
                vec![resposta(ret_consulta_recibo_com_chave(
                    "104",
                    Some((chave, "225")),
                ))]
            } else {
                vec![resposta(ret_autorizacao_com_chave(
                    "104",
                    Some((chave, "225")),
                ))]
            };
            let executor = ExecutorFalso::com(respostas);
            let cliente = cliente_homologacao(&executor);
            let resultado = if via_recibo {
                cliente.consultar_recibo("1234", NFE)
            } else {
                cliente.autorizar_xml(NFE)
            }
            .expect("resposta");
            assert!(
                matches!(
                    resultado,
                    ResultadoAutorizacao::Desconhecida {
                        ref codigo,
                        ref motivo,
                    } if codigo.as_str() == "104"
                        && motivo.as_str() == "protocolo com chave divergente da operação"
                ),
                "via_recibo={via_recibo} {rotulo}: {resultado:?}"
            );
        }
    }
}

#[test]
fn lote_e_recibo_com_protocolo_de_outra_nota_nao_classificam_rejeicao() {
    let numero_b = "999999999999999";
    for via_recibo in [false, true] {
        for (rotulo, chave) in [
            ("ausente", None),
            ("vazia", Some("")),
            ("outra", Some(OUTRA_CHAVE)),
        ] {
            let motivo_b = format!("Protocolo {numero_b} da NF-e {OUTRA_CHAVE}");
            let protocolo = prot_nfe_custom(chave, numero_b, Some("225"), &motivo_b);
            let respostas = if via_recibo {
                vec![resposta(ret_recibo_custom("225", &protocolo))]
            } else {
                vec![resposta(ret_lote_custom("225", &protocolo))]
            };
            let executor = ExecutorFalso::com(respostas);
            let cliente = cliente_homologacao(&executor);
            let resultado = if via_recibo {
                cliente.consultar_recibo("1234", NFE)
            } else {
                cliente.autorizar_xml(NFE)
            }
            .expect("resposta");
            let ResultadoAutorizacao::Desconhecida { codigo, motivo } = resultado else {
                panic!("via_recibo={via_recibo} {rotulo}: {resultado:?}");
            };
            assert_eq!(codigo, "225", "via_recibo={via_recibo} {rotulo}");
            assert_eq!(
                motivo, "protocolo com chave divergente da operação",
                "via_recibo={via_recibo} {rotulo}"
            );
            assert!(!motivo.contains(OUTRA_CHAVE));
            assert!(!motivo.contains(numero_b));
        }
    }
}

#[test]
fn lote_e_recibo_104_com_protocolo_de_outra_nota_nao_devolvem_dados_de_b() {
    let numero_b = "999999999999999";
    let motivo_b = format!("Protocolo {numero_b} da NF-e {OUTRA_CHAVE}");
    for via_recibo in [false, true] {
        let protocolo = prot_nfe_custom(Some(OUTRA_CHAVE), numero_b, Some("100"), &motivo_b);
        let respostas = if via_recibo {
            vec![resposta(ret_recibo_custom("104", &protocolo))]
        } else {
            vec![resposta(ret_lote_custom("104", &protocolo))]
        };
        let executor = ExecutorFalso::com(respostas);
        let cliente = cliente_homologacao(&executor);
        let resultado = if via_recibo {
            cliente.consultar_recibo("1234", NFE)
        } else {
            cliente.autorizar_xml(NFE)
        }
        .expect("resposta");
        let ResultadoAutorizacao::Desconhecida { codigo, motivo } = &resultado else {
            panic!("via_recibo={via_recibo}: {resultado:?}");
        };
        assert_eq!(codigo, "104", "via_recibo={via_recibo}");
        assert_eq!(
            motivo, "protocolo com chave divergente da operação",
            "via_recibo={via_recibo}"
        );
        let depuracao = format!("{resultado:?}");
        assert!(!depuracao.contains(OUTRA_CHAVE));
        assert!(!depuracao.contains(numero_b));
    }
}

#[test]
fn lote_cstat_108_109_656_999_desconhecida_e_225_rejeitada() {
    for cstat in ["108", "109", "656", "999"] {
        let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao(cstat, None))]);
        let cliente = cliente_homologacao(&executor);
        let resultado = cliente.autorizar_xml(NFE).expect("resposta");
        let ResultadoAutorizacao::Desconhecida { codigo, motivo } = resultado else {
            panic!("{cstat} deveria desconhecer: {resultado:?}");
        };
        assert_eq!(codigo, cstat);
        assert_eq!(motivo, "Lote processado");
    }
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("225", None))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.autorizar_xml(NFE).expect("resposta");
    let ResultadoAutorizacao::Rejeitada { codigo, motivo } = resultado else {
        panic!("225 deveria rejeitar: {resultado:?}");
    };
    assert_eq!(codigo, "225");
    assert_eq!(motivo, "Lote processado");
}

fn ret_inut(cstat: &str) -> Vec<u8> {
    envelope(&format!(
        r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><nProt>135</nProt></infInut></retInutNFe>"#,
        motivo = motivo_inutilizacao(cstat)
    ))
}

fn motivo_inutilizacao(cstat: &str) -> &'static str {
    match cstat {
        "102" => "Inutilizacao de numero homologado",
        "563" => "Rejeicao: Duplicidade de inutilizacao",
        "256" => "Rejeicao: Numero da NF-e ja existe na base de dados",
        _ => "Rejeicao da inutilizacao",
    }
}

fn motivo_lote(cstat: &str) -> &'static str {
    match cstat {
        "128" => "Lote de evento processado",
        _ => "Rejeicao do lote de evento",
    }
}

fn motivo_evento(cstat: &str) -> &'static str {
    match cstat {
        "135" => "Evento registrado e vinculado a NF-e",
        "136" => "Evento registrado, mas nao vinculado a NF-e",
        "155" => "Cancelamento homologado fora de prazo",
        "573" => "Rejeicao: Duplicidade de evento",
        _ => "Rejeicao do evento",
    }
}

fn ret_evento(cstat_lote: &str, cstat_evento: Option<&str>) -> Vec<u8> {
    let evento = match cstat_evento {
        Some(cstat) => format!(
            r#"<retEvento versao="1.00"><infEvento><tpAmb>2</tpAmb><verAplic>teste</verAplic><cOrgao>35</cOrgao><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><chNFe>{CHAVE}</chNFe><tpEvento>110111</tpEvento><nProt>135</nProt></infEvento></retEvento>"#,
            motivo = motivo_evento(cstat)
        ),
        None => String::new(),
    };
    envelope(&format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><tpAmb>2</tpAmb><verAplic>teste</verAplic><cOrgao>35</cOrgao><cStat>{cstat_lote}</cStat><xMotivo>{motivo}</xMotivo>{evento}</retEnvEvento>"#,
        motivo = motivo_lote(cstat_lote)
    ))
}

#[test]
fn inutilizacao_102_homologa() {
    let executor = ExecutorFalso::com(vec![resposta(ret_inut("102"))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.enviar_inutilizacao("<inutNFe/>").expect("inut");
    let ResultadoInutilizacao::Homologada {
        codigo, protocolo, ..
    } = resultado
    else {
        panic!("102 homologa: {resultado:?}");
    };
    assert_eq!(codigo, 102);
    assert_eq!(protocolo.as_deref(), Some("135"));
    assert!(
        executor.pedidos()[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeinutilizacao4")
    );
}

#[test]
fn inutilizacao_563_e_256_devolvem_codigo_estruturado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_inut("563")), resposta(ret_inut("256"))]);
    let cliente = cliente_homologacao(&executor);
    for esperado in [563u16, 256] {
        let resultado = cliente.enviar_inutilizacao("<inutNFe/>").expect("inut");
        let ResultadoInutilizacao::Rejeitada {
            codigo,
            motivo,
            xml,
        } = resultado
        else {
            panic!("{esperado} rejeita: {resultado:?}");
        };
        assert_eq!(codigo, esperado);
        assert_eq!(motivo, motivo_inutilizacao(&esperado.to_string()));
        assert!(xml.contains("retInutNFe"));
    }
}

#[test]
fn evento_registrado_ignora_o_cstat_do_lote() {
    let executor = ExecutorFalso::com(vec![
        resposta(ret_evento("128", Some("135"))),
        resposta(ret_evento("128", Some("136"))),
        resposta(ret_evento("128", Some("155"))),
    ]);
    let cliente = cliente_homologacao(&executor);
    for esperado in [135u16, 136, 155] {
        let resultado = cliente.enviar_evento("<envEvento/>").expect("evento");
        let ResultadoEvento::Registrado { codigo, xml } = resultado else {
            panic!("{esperado} registra: {resultado:?}");
        };
        assert_eq!(codigo, esperado);
        assert!(xml.contains("<cStat>128</cStat>"));
        assert!(xml.contains("infEvento"));
    }
    assert!(
        executor.pedidos()[0]
            .url
            .to_ascii_lowercase()
            .contains("recepcaoevento4")
    );
}

#[test]
fn evento_573_rejeita_mesmo_com_lote_128() {
    let executor = ExecutorFalso::com(vec![resposta(ret_evento("128", Some("573")))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.enviar_evento("<envEvento/>").expect("evento");
    let ResultadoEvento::Rejeitado {
        codigo,
        motivo,
        xml,
    } = resultado
    else {
        panic!("573 rejeita: {resultado:?}");
    };
    assert_eq!(codigo, 573);
    assert_eq!(motivo, motivo_evento("573"));
    assert!(xml.contains("retEnvEvento"));
}

#[test]
fn lote_rejeitado_sem_ret_evento_devolve_codigo_do_lote() {
    let executor = ExecutorFalso::com(vec![resposta(ret_evento("252", None))]);
    let cliente = cliente_homologacao(&executor);
    let resultado = cliente.enviar_evento("<envEvento/>").expect("evento");
    let ResultadoEvento::Rejeitado { codigo, motivo, .. } = resultado else {
        panic!("lote 252 rejeita: {resultado:?}");
    };
    assert_eq!(codigo, 252);
    assert_eq!(motivo, motivo_lote("252"));
}

#[test]
fn contingencia_svc_usa_endpoint_configurado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("103", None))]);
    let cliente = ClienteNfe::novo(
        TpAmb::Homologacao,
        Uf::SaoPaulo,
        Contingencia::SvcAn,
        &executor,
    );
    let _ = cliente.autorizar_xml(NFE).expect("autorização");
    let url = &executor.pedidos()[0].url;
    assert!(!url.is_empty());
}

#[test]
fn eventos_e_inutilizacao_modelam_campos() {
    let _ = EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
        chave: CHAVE.to_owned(),
        protocolo: "135".to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: 1,
    };
    let _ = Inutilizacao {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
        ano: 26,
        serie: 1,
        numero_inicial: 1,
        numero_final: 2,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    };
}

fn validar_envelope_soap(corpo: &[u8]) {
    let texto = std::str::from_utf8(corpo).expect("UTF-8");
    assert_eq!(
        texto.matches("<?xml").count(),
        1,
        "declaração XML duplicada no envelope: {texto}"
    );
    assert_eq!(texto.find("<?xml"), Some(0));
    Documento::parse(corpo).expect("envelope SOAP bem-formado");
}

fn validar_envelope_soap_sem_bom(corpo: &[u8]) {
    validar_envelope_soap(corpo);
    let texto = std::str::from_utf8(corpo).expect("UTF-8");
    assert!(!texto.contains('\u{feff}'), "BOM no envelope SOAP: {texto}");
}

const DECLARACAO_SEM_BOM: &str = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>";
const DECLARACAO_COM_BOM: &str = "\u{feff}<?xml version=\"1.0\" encoding=\"UTF-8\"?>";

#[test]
fn autorizar_xml_com_declaracao_xml_produz_soap_bem_formado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("103", None))]);
    let cliente = cliente_homologacao(&executor);
    let assinado = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{NFE}");
    cliente.autorizar_xml(&assinado).expect("autorização");
    validar_envelope_soap(&executor.pedidos()[0].corpo);
}

#[test]
fn autorizar_xml_com_bom_produz_soap_bem_formado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_autorizacao("103", None))]);
    let cliente = cliente_homologacao(&executor);
    let assinado = format!("{DECLARACAO_COM_BOM}\n{NFE}");
    cliente.autorizar_xml(&assinado).expect("autorização");
    validar_envelope_soap_sem_bom(&executor.pedidos()[0].corpo);
}

#[test]
fn enviar_evento_com_bom_produz_soap_bem_formado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_evento("128", Some("135")))]);
    let cliente = cliente_homologacao(&executor);
    let env_evento = format!("{DECLARACAO_COM_BOM}<envEvento/>");
    cliente.enviar_evento(&env_evento).expect("evento");
    validar_envelope_soap_sem_bom(&executor.pedidos()[0].corpo);
}

#[test]
fn enviar_evento_com_bom_apos_a_declaracao_produz_soap_bem_formado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_evento("128", Some("135")))]);
    let cliente = cliente_homologacao(&executor);
    let env_evento = format!("{DECLARACAO_SEM_BOM}\u{feff}<envEvento/>");
    cliente.enviar_evento(&env_evento).expect("evento");
    validar_envelope_soap_sem_bom(&executor.pedidos()[0].corpo);
}

#[test]
fn enviar_inutilizacao_com_bom_produz_soap_bem_formado() {
    let executor = ExecutorFalso::com(vec![resposta(ret_inut("102"))]);
    let cliente = cliente_homologacao(&executor);
    let inutilizacao = format!("{DECLARACAO_COM_BOM}<inutNFe/>");
    cliente
        .enviar_inutilizacao(&inutilizacao)
        .expect("inutilização");
    validar_envelope_soap_sem_bom(&executor.pedidos()[0].corpo);
}

#[cfg(feature = "nfe-sha1")]
fn certificado_sintetico() -> carimbar::cert::CertificadoA1 {
    use std::path::Path;
    use std::process::{Command, Stdio};

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nfe-cliente-a1");
    std::fs::create_dir_all(&dir).expect("diretório");
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx = dir.join("a1.p12");
    let senha = "senha-sintetica-123";
    let saida = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            cert.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA NFE CLIENTE",
            "-addext",
            "subjectAltName=otherName:2.16.76.1.3.3;UTF8:00000001000136",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl");
    assert!(
        saida.status.success(),
        "openssl req: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let saida = Command::new("openssl")
        .args([
            "pkcs12",
            "-export",
            "-in",
            cert.to_str().expect("utf-8"),
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-out",
            pfx.to_str().expect("utf-8"),
            "-passout",
            "env:CARIMBAR_SENHA_TESTE",
        ])
        .env("CARIMBAR_SENHA_TESTE", senha)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl");
    assert!(
        saida.status.success(),
        "openssl pkcs12: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let bytes = std::fs::read(pfx).expect("pfx");
    let cnpj = Cnpj::parse("00000001000136").expect("CNPJ");
    carimbar::cert::CertificadoA1::abrir(&bytes, senha, &cnpj).expect("A1")
}

#[test]
#[cfg(feature = "nfe-sha1")]
fn eventos_e_inutilizacao_reais_produzem_soap_bem_formado() {
    let cert = certificado_sintetico();
    let evento = EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
        chave: CHAVE.to_owned(),
        protocolo: "135".to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: 1,
    };
    let cancelamento = evento.env_evento(&cert).expect("envEvento cancelamento");
    assert!(cancelamento.starts_with("<?xml"));
    let executor = ExecutorFalso::com(vec![resposta(ret_evento("128", Some("135")))]);
    let cliente = cliente_homologacao(&executor);
    cliente.enviar_evento(&cancelamento).expect("evento");
    validar_envelope_soap(&executor.pedidos()[0].corpo);

    let evento_cce = carimbar::nfe::EventoCce {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
        chave: CHAVE.to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        correcao: "Correcao sintetica de teste".to_owned(),
        n_seq_evento: 1,
    };
    let cce = evento_cce.env_evento(&cert).expect("envEvento CC-e");
    assert!(cce.starts_with("<?xml"));
    let executor = ExecutorFalso::com(vec![resposta(ret_evento("128", Some("135")))]);
    let cliente = cliente_homologacao(&executor);
    cliente.enviar_evento(&cce).expect("evento");
    validar_envelope_soap(&executor.pedidos()[0].corpo);

    let dados_inutilizacao = Inutilizacao {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
        ano: 26,
        serie: 1,
        numero_inicial: 1,
        numero_final: 2,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    };
    let inutilizacao = dados_inutilizacao.assinar(&cert).expect("inutNFe");
    assert!(inutilizacao.starts_with("<?xml"));
    let executor = ExecutorFalso::com(vec![resposta(ret_inut("102"))]);
    let cliente = cliente_homologacao(&executor);
    cliente
        .enviar_inutilizacao(&inutilizacao)
        .expect("inutilização");
    validar_envelope_soap(&executor.pedidos()[0].corpo);
}
