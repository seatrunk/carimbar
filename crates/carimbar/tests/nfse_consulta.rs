//! Testes da consulta de NFS-e e DPS com correspondência comprovada.
//! Nenhum teste acessa Sefin ou ADN.

use carimbar::nfse::{
    ChaveNfse, ClienteSefin, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, EnderecoNacional,
    Executor, InscricaoFederal, LocalPrestacao, MotivoEmissaoTi, NumeroDps, Pessoa, Prestador,
    RegimeTributario, SerieDps, Servico, TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn,
    TributoMunicipal, Valores, comprimir_b64,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Metodo, Requisicao, Resposta};
use carimbar::types::{Dinheiro, TpAmb};
use std::cell::RefCell;
use std::collections::VecDeque;

const CNPJ: &str = "00000001000136";
const OUTRO_CNPJ: &str = "00000002000180";
const TERCEIRO_CNPJ: &str = "00000003000125";
const CPF: &str = "52998224725";
const OUTRO_CPF: &str = "11144477735";
const MUNICIPIO: &str = "3550308";
const NS: &str = "http://www.sped.fazenda.gov.br/nfse";

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new(MUNICIPIO).expect("município")
}

fn dps(ambiente: TpAmb) -> Dps {
    Dps {
        ambiente,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-consulta".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(1).expect("número"),
        d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
        tp_emit: TipoEmitente::Prestador,
        c_motivo_emis_ti: None,
        ch_nfse_rej: None,
        c_loc_emi: municipio(),
        substituicao: None,
        prestador: Prestador {
            inscricao: InscricaoFederal::parse(CNPJ).expect("CNPJ sintético"),
            inscricao_municipal: None,
            nome: Some("Empresa Sintetica".to_owned()),
            email: None,
            regime: RegimeTributario::mei(),
        },
        tomador: None,
        intermediario: None,
        servico: Servico {
            local_prestacao: LocalPrestacao::Municipio(municipio()),
            codigo_tributacao_nacional: "010101".to_owned(),
            codigo_tributacao_municipal: None,
            codigo_nbs: None,
            codigo_interno: None,
            descricao: "Servico sintetico de teste".to_owned(),
            informacoes_complementares: None,
        },
        valores: Valores {
            valor_recebido: None,
            valor_servico: "10.00".parse::<Dinheiro>().expect("valor"),
            desconto_incondicional: None,
            desconto_condicional: None,
            tributo_municipal: TributoMunicipal {
                trib_issqn: TribIssqn::Tributavel,
                tipo_retencao: TipoRetencaoIssqn::NaoRetido,
                aliquota: None,
            },
            total_tributos: TotalTributos::IndicadorZero,
        },
        ibs_cbs: None,
    }
}

fn dps_com_prestador(ambiente: TpAmb, inscricao: &str) -> Dps {
    let mut dps = dps(ambiente);
    dps.prestador.inscricao = InscricaoFederal::parse(inscricao).expect("inscrição sintética");
    dps
}

fn chave(ambiente: TpAmb) -> ChaveNfse {
    chave_de(ambiente, '1', CNPJ)
}

fn chave_cpf(ambiente: TpAmb) -> ChaveNfse {
    chave_de(ambiente, '2', &format!("000{CPF}"))
}

fn chave_de(ambiente: TpAmb, tipo: char, inscricao: &str) -> ChaveNfse {
    let valor = format!(
        "{}{}{}{}{}",
        MUNICIPIO,
        ambiente.codigo(),
        tipo,
        inscricao,
        "0".repeat(27)
    );
    assert_eq!(valor.len(), 50);
    ChaveNfse::parse(&valor, ambiente).expect("chave sintética")
}

fn chave_com_final(ambiente: TpAmb, final_digito: char) -> ChaveNfse {
    let mut valor = format!(
        "{}{}{}{}{}",
        MUNICIPIO,
        ambiente.codigo(),
        '1',
        CNPJ,
        "0".repeat(26)
    );
    valor.push(final_digito);
    assert_eq!(valor.len(), 50);
    ChaveNfse::parse(&valor, ambiente).expect("chave sintética")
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

fn corpo_dps(id_dps: &str, chave: &ChaveNfse) -> Vec<u8> {
    corpo_json(serde_json::json!({
        "tipoAmbiente": 2,
        "idDps": id_dps,
        "chaveAcesso": chave.as_str()
    }))
}

fn corpo_nfse(chave: &ChaveNfse, xml: &str) -> Vec<u8> {
    corpo_json(serde_json::json!({
        "tipoAmbiente": 2,
        "chaveAcesso": chave.as_str(),
        "nfseXmlGZipB64": comprimir_b64(xml).expect("comprime")
    }))
}

fn xml_dps_sem_declaracao(dps: &Dps) -> String {
    let xml = dps.para_xml().expect("XML da DPS");
    let resto = xml.split_once("?>").map(|(_, resto)| resto).unwrap_or(&xml);
    resto.trim().to_owned()
}

fn identificacao(inscricao: &InscricaoFederal) -> (&'static str, String) {
    match inscricao {
        InscricaoFederal::Cnpj(cnpj) => ("CNPJ", cnpj.as_str().to_owned()),
        InscricaoFederal::Cpf(cpf) => ("CPF", cpf.clone()),
    }
}

fn nfse_xml_com(chave: &ChaveNfse, emit: &str, dps_embutida: &str) -> String {
    format!(
        "<NFSe xmlns=\"{NS}\" versao=\"1.01\"><infNFSe Id=\"NFS{}\"><nNFSe>1</nNFSe><cStat>100</cStat><dhProc>2026-11-08T10:00:01-03:00</dhProc>{emit}{dps_embutida}</infNFSe><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"/></NFSe>",
        chave.as_str()
    )
}

fn nfse_xml(dps: &Dps, chave: &ChaveNfse, emissor: &InscricaoFederal) -> String {
    let (tag, valor) = identificacao(emissor);
    let emit = format!("<emit><{tag}>{valor}</{tag}></emit>");
    nfse_xml_com(chave, &emit, &xml_dps_sem_declaracao(dps))
}

fn pessoa(inscricao: &str) -> Pessoa {
    Pessoa {
        inscricao: InscricaoFederal::parse(inscricao).expect("inscrição sintética"),
        inscricao_municipal: None,
        nome: Some("Pessoa Sintetica".to_owned()),
        endereco: None,
        email: None,
    }
}

fn dps_com_emitente(ambiente: TpAmb, tipo: TipoEmitente) -> Dps {
    let mut dps = dps(ambiente);
    dps.tp_emit = tipo;
    dps.c_motivo_emis_ti = match tipo {
        TipoEmitente::Prestador => None,
        TipoEmitente::Tomador | TipoEmitente::Intermediario => {
            Some(MotivoEmissaoTi::LegislacaoMunicipal)
        }
    };
    dps.tomador = Some(pessoa(OUTRO_CNPJ));
    dps.intermediario = Some(pessoa(TERCEIRO_CNPJ));
    dps
}

fn nfse_xml_com_dps(dps_original: &Dps, chave: &ChaveNfse, dst: &str) -> String {
    let (tag, valor) = identificacao(&dps_original.prestador.inscricao);
    let emit = format!("<emit><{tag}>{valor}</{tag}></emit>");
    nfse_xml_com(chave, &emit, dst)
}

fn prefixar_tags(xml: &str, prefixo: &str) -> String {
    let mut saida = String::new();
    let mut resto = xml;
    while let Some(pos) = resto.find('<') {
        saida.push_str(&resto[..pos]);
        let tag_resto = &resto[pos..];
        let fim = tag_resto.find('>').expect("tag XML fechada") + 1;
        let tag = &tag_resto[..fim];
        if let Some(nome) = tag.strip_prefix("</") {
            saida.push_str("</");
            saida.push_str(prefixo);
            saida.push(':');
            saida.push_str(nome);
        } else {
            saida.push('<');
            saida.push_str(prefixo);
            saida.push(':');
            saida.push_str(&tag[1..]);
        }
        resto = &tag_resto[fim..];
    }
    saida.push_str(resto);
    saida
}

fn assert_metodos_get(executor: &ExecutorFalso) {
    for pedido in executor.pedidos.borrow().iter() {
        assert_eq!(pedido.metodo, Metodo::Get);
    }
}

#[test]
fn consulta_nfse_correspondente_devolve_chave_e_xml() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let xml = nfse_xml(&dps, &chave, &dps.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Correspondente(nfse) = resultado else {
        panic!("esperava correspondência: {resultado:?}");
    };
    assert_eq!(nfse.chave, chave);
    assert_eq!(nfse.xml_nfse, xml);
    assert_eq!(executor.quantidade(), 1);
    assert_metodos_get(&executor);
    assert!(
        executor
            .pedido(0)
            .url
            .ends_with(&format!("/nfse/{}", chave.as_str()))
    );
}

#[test]
fn consulta_nfse_aceita_prefixos_espacos_comentario_e_assinatura() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let original = xml_dps_sem_declaracao(&dps);
    let original = original.replace(
        "<DPS ",
        "<n:DPS xmlns:n=\"http://www.sped.fazenda.gov.br/nfse\" ",
    );
    let original = original.replace("</DPS>", "</n:DPS>");
    let original = original.replace("<infDPS", "<n:infDPS");
    let original = original.replace("</infDPS>", "</n:infDPS>");
    let original = original.replace("><", ">\n  <!-- separador -->\n  <");
    let original = original.replace(
        "</n:DPS>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignatureValue/></Signature></n:DPS>",
    );
    let xml = nfse_xml_com_dps(&dps, &chave, &original);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaNfse::Correspondente(_)
    ));

    let id = dps.id().expect("Id");
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(_)
    ));
}

#[test]
fn consulta_nfse_aceita_texto_dividido_por_comentario() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let original = xml_dps_sem_declaracao(&dps);
    let dividido = original.replace("<vServ>10.00</vServ>", "<vServ>10.<!-- meio -->00</vServ>");
    assert_ne!(dividido, original);
    let xml = nfse_xml_com_dps(&dps, &chave, &dividido);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaNfse::Correspondente(_)
    ));

    let id = dps.id().expect("Id");
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(_)
    ));
}

#[test]
fn consulta_dps_verificada_corresponde_ao_id_e_a_chave() {
    let ambiente = TpAmb::Homologacao;
    let id = dps(ambiente).id().expect("Id");
    let chave = chave(ambiente);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_dps(id.as_str(), &chave)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.consultar_dps_verificado(&id).expect("consulta DPS");
    let carimbar::nfse::ResultadoConsultaDps::Correspondente(localizada) = resultado else {
        panic!("esperava DPS localizada: {resultado:?}");
    };
    assert_eq!(localizada.id_dps, id.as_str());
    assert_eq!(localizada.chave, chave);
    assert_eq!(executor.quantidade(), 1);
    assert_metodos_get(&executor);
    assert!(
        executor
            .pedido(0)
            .url
            .ends_with(&format!("/dps/{}", id.as_str()))
    );
}

#[test]
fn reconciliar_emissao_correspondente_usa_dois_get_e_zero_post() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let id = dps.id().expect("Id");
    let chave = chave(ambiente);
    let xml = nfse_xml(&dps, &chave, &dps.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(nfse) = resultado else {
        panic!("esperava correspondência: {resultado:?}");
    };
    assert_eq!(nfse.id_dps, id.as_str());
    assert_eq!(nfse.chave, chave);
    assert_eq!(nfse.xml_nfse, xml);
    assert_eq!(executor.quantidade(), 2);
    assert_metodos_get(&executor);
    assert!(executor.pedido(0).url.contains("/dps/"));
    assert!(executor.pedido(1).url.contains("/nfse/"));
}

#[test]
fn reconciliar_emissao_de_emissor_cpf_corresponde() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps_com_prestador(ambiente, CPF);
    let id = dps.id().expect("Id");
    let chave = chave_cpf(ambiente);
    let xml = nfse_xml(&dps, &chave, &dps.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(_)
    ));
}

#[test]
fn reconciliar_emissao_recusa_ambiente_local_sem_get() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let executor = ExecutorFalso::com(Vec::new());
    let outro = ClienteSefin::new(TpAmb::Producao, &executor);
    assert!(outro.reconciliar_emissao(&dps).is_err());
    assert_eq!(executor.quantidade(), 0);
}

#[test]
fn reconciliar_emissao_diverge_no_id_dps_sem_buscar_nota() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let id = dps.id().expect("Id");
    let mut outro_dps = dps.clone();
    outro_dps.numero = NumeroDps::new(2).expect("número");
    let outro_id = outro_dps.id().expect("Id");
    let chave = chave(ambiente);
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_dps(outro_id.as_str(), &chave),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);

    let resultado = cliente.consultar_dps_verificado(&id).expect("consulta DPS");
    let carimbar::nfse::ResultadoConsultaDps::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "idDps");

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_dps(outro_id.as_str(), &chave),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "idDps");
    assert_eq!(executor.quantidade(), 1);
    assert_metodos_get(&executor);
}

#[test]
fn reconciliar_emissao_diverge_na_chave_retornada_sem_buscar_nota() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let id = dps.id().expect("Id");
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "idDps": id.as_str(),
            "chaveAcesso": "chave-invalida"
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "chaveAcesso");
    assert_eq!(executor.quantidade(), 1);
    assert_metodos_get(&executor);
}

#[test]
fn consulta_dps_diverge_no_ambiente_e_no_id_ausente_e_chave_ausente() {
    let ambiente = TpAmb::Homologacao;
    let id = dps(ambiente).id().expect("Id");
    let chave = chave(ambiente);
    let casos = [
        (
            corpo_json(serde_json::json!({
                "tipoAmbiente": 1,
                "idDps": id.as_str(),
                "chaveAcesso": chave.as_str()
            })),
            "ambiente",
        ),
        (
            corpo_json(serde_json::json!({
                "tipoAmbiente": "x",
                "idDps": id.as_str(),
                "chaveAcesso": chave.as_str()
            })),
            "ambiente",
        ),
        (
            corpo_json(serde_json::json!({
                "tipoAmbiente": null,
                "idDps": id.as_str(),
                "chaveAcesso": chave.as_str()
            })),
            "ambiente",
        ),
    ];
    for (corpo, campo_esperado) in casos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_dps_verificado(&id).expect("consulta");
        let carimbar::nfse::ResultadoConsultaDps::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado);
    }
    for corpo in [
        corpo_json(serde_json::json!({"tipoAmbiente": 2, "chaveAcesso": chave.as_str()})),
        corpo_json(serde_json::json!({"tipoAmbiente": 2, "idDps": id.as_str()})),
    ] {
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_dps_verificado(&id).expect("consulta");
        assert!(matches!(
            resultado,
            carimbar::nfse::ResultadoConsultaDps::Inconclusivo { .. }
        ));
    }
}

#[test]
fn consulta_nfse_diverge_na_chave_do_json_e_na_chave_do_xml() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave_a = chave(ambiente);
    let chave_b = chave_com_final(ambiente, '1');
    let xml = nfse_xml(&dps, &chave_b, &dps.prestador.inscricao);

    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave_a, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_nfse_verificada(&chave_a)
        .expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "chaveAcesso");

    let xml_chave_a = nfse_xml(&dps, &chave_a, &dps.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "chaveAcesso": chave_b.as_str(),
            "nfseXmlGZipB64": comprimir_b64(&xml_chave_a).expect("comprime")
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_nfse_verificada(&chave_a)
        .expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "chaveAcesso");

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_json(serde_json::json!({
            "tipoAmbiente": 2,
            "nfseXmlGZipB64": comprimir_b64(&nfse_xml(&dps, &chave_a, &dps.prestador.inscricao))
                .expect("comprime")
        })),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_nfse_verificada(&chave_a)
        .expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaNfse::Correspondente(_)
    ));
}

#[test]
fn consulta_nfse_diverge_no_ambiente_json_e_no_ambiente_xml() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let xml = nfse_xml(&dps, &chave, &dps.prestador.inscricao);

    let corpo_ambiente = corpo_json(serde_json::json!({
        "tipoAmbiente": 1,
        "chaveAcesso": chave.as_str(),
        "nfseXmlGZipB64": comprimir_b64(&xml).expect("comprime")
    }));
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_ambiente))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "ambiente");

    let xml_outro_ambiente = xml.replace("<tpAmb>2</tpAmb>", "<tpAmb>1</tpAmb>");
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_nfse(&chave, &xml_outro_ambiente),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "ambiente");

    let xml_sem_ambiente = xml.replace("<tpAmb>2</tpAmb>", "");
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_nfse(&chave, &xml_sem_ambiente),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "ambiente");
}

#[test]
fn consulta_nfse_diverge_no_emissor_e_estrutura_da_nfse() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&dps);
    let outro_emit = format!("<emit><CNPJ>{OUTRO_CNPJ}</CNPJ></emit>");
    let xml_emit = nfse_xml_com(&chave, &outro_emit, &dps_xml);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml_emit)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "emit/CNPJ");

    let casos = [
        (format!("<NFSe xmlns=\"{NS}\"/>"), "infNFSe"),
        (
            format!("<NFSe xmlns=\"{NS}\"><infNFSe/></NFSe>"),
            "chaveAcesso",
        ),
        (
            format!(
                "<NFSe xmlns=\"{NS}\"><infNFSe Id=\"NFS{}\"/></NFSe>",
                chave.as_str()
            ),
            "DPS",
        ),
        (
            format!(
                "<NFSe xmlns=\"{NS}\"><infNFSe Id=\"NFS{}\"><DPS/></infNFSe></NFSe>",
                chave.as_str()
            ),
            "DPS/infDPS",
        ),
        (nfse_xml_com(&chave, "", &dps_xml), "emit"),
        (
            nfse_xml_com(&chave, "<emit><CNPJ> </CNPJ></emit>", &dps_xml),
            "emit",
        ),
        (
            nfse_xml_com(
                &chave,
                &format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>"),
                &dps_xml.replace("<prest>", "<prest><CNPJ></CNPJ>"),
            ),
            "DPS/infDPS/prest",
        ),
    ];
    for (xml, campo_esperado) in casos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
        let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência para {campo_esperado}: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado);
    }
}

#[test]
fn consulta_nfse_sem_prestador_ou_com_emitente_vazio_diverge() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let dps = dps(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&dps);
    let sem_prest = dps_xml.replace(
        &format!(
            "<prest><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest>"
        ),
        "",
    );
    assert_ne!(sem_prest, dps_xml);
    let xml = nfse_xml_com(
        &chave,
        &format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>"),
        &sem_prest,
    );
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "DPS/infDPS/prest");
}

#[test]
fn reconciliar_emissao_diverge_em_emissor_alterado_com_dps_alterada() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let outro = dps_com_prestador(ambiente, OUTRO_CNPJ);
    let xml = nfse_xml(&outro, &chave, &outro.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao(&original)
        .expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "chaveAcesso");
}

#[test]
fn reconciliar_emissao_diverge_no_conteudo_e_em_atributos_da_dps() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let id_dps_xml = id.as_str().to_owned();
    let outro_id = format!("{}2", &id_dps_xml[..44]);
    let casos = [
        (
            dps_xml.replace("<vServ>10.00</vServ>", "<vServ>11.00</vServ>"),
            "DPS/infDPS/valores/vServPrest/vServ",
        ),
        (
            dps_xml.replace(
                &format!("Id=\"{id_dps_xml}\""),
                &format!("Id=\"{outro_id}\""),
            ),
            "DPS/infDPS/@Id",
        ),
        (
            dps_xml.replace(
                "<vServ>10.00</vServ>",
                "<vServ><valor>10.00</valor></vServ>",
            ),
            "DPS/infDPS/valores/vServPrest/vServ",
        ),
        (dps_xml.replace(" versao=\"1.01\"", ""), "DPS/@versao"),
        (
            dps_xml
                .replace(
                    "<DPS xmlns=\"http://www.sped.fazenda.gov.br/nfse\"",
                    "<n:DPS xmlns:n=\"urn:outro\" xmlns=\"http://www.sped.fazenda.gov.br/nfse\"",
                )
                .replace("</DPS>", "</n:DPS>"),
            "DPS",
        ),
        (
            dps_xml.replace("<tpEmit>1</tpEmit>", ""),
            "DPS/infDPS/tpEmit",
        ),
        (
            dps_xml.replace("</infDPS>", "<extra>1</extra></infDPS>"),
            "DPS/infDPS/extra",
        ),
    ];
    for (dps_alterada, campo_esperado) in casos {
        let xml = nfse_xml_com_dps(&original, &chave, &dps_alterada);
        let executor = ExecutorFalso::com(vec![
            Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
            Ok(resposta(200, corpo_nfse(&chave, &xml))),
        ]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente
            .reconciliar_emissao(&original)
            .expect("reconciliação");
        let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, detalhe } =
            resultado
        else {
            panic!("esperava divergência em {campo_esperado}: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado, "detalhe: {detalhe}");
    }
}

#[test]
fn consulta_nfse_inconclusiva_em_404_corpo_invalido_e_transporte() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let casos: Vec<Result<Resposta, ErroEnvio>> = vec![
        Ok(resposta(404, "<html><body>404</body></html>")),
        Ok(resposta(404, "{}")),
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
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "chaveAcesso": chave.as_str()})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "nfseXmlGZipB64": "@@@"
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "nfseXmlGZipB64": comprimir_b64("").expect("comprime")
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "nfseXmlGZipB64": comprimir_b64("<NFSe").expect("comprime")
            })),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "nfseXmlGZipB64": comprimir_b64("<Outra/>").expect("comprime")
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
        let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
        let carimbar::nfse::ResultadoConsultaNfse::Inconclusivo { detalhe } = resultado else {
            panic!("esperava inconclusivo: {resultado:?}");
        };
        assert!(!detalhe.is_empty());
        assert_eq!(executor.quantidade(), 1);
        assert_metodos_get(&executor);
    }
}

#[test]
fn consulta_dps_inconclusiva_em_404_corpo_invalido_e_transporte() {
    let ambiente = TpAmb::Homologacao;
    let id = dps(ambiente).id().expect("Id");
    let chave = chave(ambiente);
    let casos: Vec<Result<Resposta, ErroEnvio>> = vec![
        Ok(resposta(404, "<html>404</html>")),
        Ok(resposta(404, "{}")),
        Ok(resposta(404, "")),
        Ok(resposta(403, "negado")),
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
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "idDps": id.as_str()})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "chaveAcesso": chave.as_str()})),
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
        let resultado = cliente.consultar_dps_verificado(&id).expect("consulta");
        let carimbar::nfse::ResultadoConsultaDps::Inconclusivo { detalhe } = resultado else {
            panic!("esperava inconclusivo: {resultado:?}");
        };
        assert!(!detalhe.is_empty());
        assert_eq!(executor.quantidade(), 1);
        assert_metodos_get(&executor);
    }
}

#[test]
fn reconciliacao_emissao_404_nao_consulta_nota_nem_trata_como_ausencia() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let corpos = [
        "<html><body>404 Not Found</body></html>".to_owned(),
        "{}".to_owned(),
        String::new(),
    ];
    for corpo in corpos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(404, corpo))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
        assert!(matches!(
            resultado,
            carimbar::nfse::ResultadoReconciliacaoEmissao::Inconclusivo { .. }
        ));
        assert_eq!(executor.quantidade(), 1);
        assert_metodos_get(&executor);
        assert!(executor.pedido(0).url.contains("/dps/"));
    }
}

#[test]
fn reconciliacao_emissao_chave_sem_xml_fica_inconclusiva_com_dois_get() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let id = dps.id().expect("Id");
    let chave = chave(ambiente);
    let respostas_nfse = [
        Ok(resposta(404, "{}")),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({"tipoAmbiente": 2, "chaveAcesso": chave.as_str()})),
        )),
        Ok(resposta(
            200,
            corpo_json(serde_json::json!({
                "tipoAmbiente": 2,
                "chaveAcesso": chave.as_str(),
                "nfseXmlGZipB64": "@@@"
            })),
        )),
    ];
    for resposta_nfse in respostas_nfse {
        let executor = ExecutorFalso::com(vec![
            Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
            resposta_nfse,
        ]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.reconciliar_emissao(&dps).expect("reconciliação");
        assert!(matches!(
            resultado,
            carimbar::nfse::ResultadoReconciliacaoEmissao::Inconclusivo { .. }
        ));
        assert_eq!(executor.quantidade(), 2);
        assert_metodos_get(&executor);
    }
}

#[test]
fn consulta_nfse_diverge_com_emit_e_prest_de_outro_cnpj_para_a_chave() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let outro = dps_com_prestador(ambiente, OUTRO_CNPJ);
    let dps_xml = xml_dps_sem_declaracao(&outro);
    let emit = format!("<emit><CNPJ>{OUTRO_CNPJ}</CNPJ></emit>");
    let xml = nfse_xml_com(&chave, &emit, &dps_xml);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, detalhe } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "chaveAcesso");
    assert!(!detalhe.contains(OUTRO_CNPJ));
    assert_eq!(executor.quantidade(), 1);
    assert_metodos_get(&executor);
}

#[test]
fn consulta_nfse_aceita_chave_cpf_e_recusa_tipo_diferente() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps_com_prestador(ambiente, CPF);
    let chave = chave_cpf(ambiente);
    let xml = nfse_xml(&dps, &chave, &dps.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoConsultaNfse::Correspondente(_)
    ));

    let chave_tipo_errado = chave_de(ambiente, '1', &format!("000{CPF}"));
    let xml = nfse_xml(&dps, &chave_tipo_errado, &dps.prestador.inscricao);
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        200,
        corpo_nfse(&chave_tipo_errado, &xml),
    ))]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .consultar_nfse_verificada(&chave_tipo_errado)
        .expect("consulta");
    let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "chaveAcesso");
}

#[test]
fn consulta_nfse_aceita_tomador_e_intermediario_e_recusa_emitente_terceiro() {
    let ambiente = TpAmb::Homologacao;
    let chave = chave(ambiente);
    let casos = [
        (TipoEmitente::Tomador, OUTRO_CNPJ, TERCEIRO_CNPJ),
        (TipoEmitente::Intermediario, TERCEIRO_CNPJ, OUTRO_CNPJ),
    ];
    for (tipo, emitente, terceiro) in casos {
        let dps = dps_com_emitente(ambiente, tipo);
        let dps_xml = xml_dps_sem_declaracao(&dps);
        let emit = format!("<emit><CNPJ>{emitente}</CNPJ></emit>");
        let xml = nfse_xml_com(&chave, &emit, &dps_xml);
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
        assert!(matches!(
            resultado,
            carimbar::nfse::ResultadoConsultaNfse::Correspondente(_)
        ));

        let emit_terceiro = format!("<emit><CNPJ>{terceiro}</CNPJ></emit>");
        let xml = nfse_xml_com(&chave, &emit_terceiro, &dps_xml);
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
        let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência: {resultado:?}");
        };
        assert_eq!(campo, "emit/CNPJ");
    }
}

#[test]
fn consulta_nfse_diverge_com_tp_emit_ausente_ou_desconhecido() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&dps);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");
    let casos = [
        dps_xml.replace("<tpEmit>1</tpEmit>", ""),
        dps_xml.replace("<tpEmit>1</tpEmit>", "<tpEmit>9</tpEmit>"),
    ];
    for alterado in casos {
        assert_ne!(alterado, dps_xml);
        let xml = nfse_xml_com(&chave, &emit, &alterado);
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
        let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência: {resultado:?}");
        };
        assert_eq!(campo, "DPS/infDPS/tpEmit");
    }
}

#[test]
fn comparacao_dps_nao_expoe_cpf_nome_endereco_nem_descricao() {
    let ambiente = TpAmb::Homologacao;
    let nome = "Nome Sigiloso Tomador Alfa";
    let endereco = "Rua Sigilosa Tomador Gama";
    let descricao = "Descricao Sigilosa Servico Epsilon";
    let nome_outro = "Nome Sigiloso Tomador Beta";
    let endereco_outro = "Avenida Sigilosa Tomador Delta";
    let descricao_outro = "Descricao Sigilosa Servico Zeta";
    let mut original = dps(ambiente);
    original.tomador = Some(Pessoa {
        inscricao: InscricaoFederal::parse(CPF).expect("CPF sintético"),
        inscricao_municipal: None,
        nome: Some(nome.to_owned()),
        endereco: Some(EnderecoNacional {
            municipio: municipio(),
            cep: "01001000".to_owned(),
            logradouro: endereco.to_owned(),
            numero: "100".to_owned(),
            complemento: None,
            bairro: "Centro".to_owned(),
        }),
        email: None,
    });
    original.servico.descricao = descricao.to_owned();
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");
    let casos = [
        (
            format!("<CPF>{CPF}</CPF>"),
            format!("<CPF>{OUTRO_CPF}</CPF>"),
            CPF,
            OUTRO_CPF,
        ),
        (nome.to_owned(), nome_outro.to_owned(), nome, nome_outro),
        (
            endereco.to_owned(),
            endereco_outro.to_owned(),
            endereco,
            endereco_outro,
        ),
        (
            descricao.to_owned(),
            descricao_outro.to_owned(),
            descricao,
            descricao_outro,
        ),
    ];
    for (antigo, novo, valor_antigo, valor_novo) in casos {
        let alterado = dps_xml.replace(&antigo, &novo);
        assert_ne!(alterado, dps_xml);
        let xml = nfse_xml_com(&chave, &emit, &alterado);
        let executor = ExecutorFalso::com(vec![
            Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
            Ok(resposta(200, corpo_nfse(&chave, &xml))),
        ]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente
            .reconciliar_emissao(&original)
            .expect("reconciliação");
        let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, detalhe } =
            resultado
        else {
            panic!("esperava divergência: {resultado:?}");
        };
        assert_eq!(detalhe, "valor diferente", "campo: {campo}");
        assert!(!campo.contains(valor_antigo));
        assert!(!campo.contains(valor_novo));
        assert!(!detalhe.contains(valor_antigo));
        assert!(!detalhe.contains(valor_novo));
    }
}

#[test]
fn reconciliar_emissao_xml_com_prefixo_espacos_e_assinatura_corresponde() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let id = dps.id().expect("Id");
    let chave = chave(ambiente);
    let bruto = dps.para_xml().expect("XML da DPS");
    let corpo = bruto
        .split_once("?>")
        .map(|(_, resto)| resto.trim())
        .unwrap_or(&bruto)
        .to_owned();
    let prefixado = corpo
        .replace(
            "<DPS ",
            "<n:DPS xmlns:n=\"http://www.sped.fazenda.gov.br/nfse\" ",
        )
        .replace("</DPS>", "</n:DPS>")
        .replace("<infDPS", "<n:infDPS")
        .replace("</infDPS>", "</n:infDPS>");
    let espacado = prefixado
        .replace("><", ">\n  <")
        .replace("<vServ>10.00</vServ>", "<vServ>  10.00  </vServ>");
    let assinado = espacado.replace(
        "</n:DPS>",
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\"><SignatureValue/></Signature></n:DPS>",
    );
    let dps_original = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>{assinado}");
    let xml = nfse_xml_com_dps(&dps, &chave, &assinado);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao_xml(&dps_original)
        .expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(nfse) = resultado else {
        panic!("esperava correspondência: {resultado:?}");
    };
    assert_eq!(nfse.xml_nfse, xml);
    assert_eq!(executor.quantidade(), 2);
    assert_metodos_get(&executor);
}

#[test]
fn reconciliar_emissao_xml_diverge_no_conteudo_e_no_documento_recebido() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let id = dps.id().expect("Id");
    let chave = chave(ambiente);
    let xml_nfse = nfse_xml(&dps, &chave, &dps.prestador.inscricao);
    let bruto = dps.para_xml().expect("XML da DPS");
    let casos = [
        (
            bruto.replace("<vServ>10.00</vServ>", "<vServ>11.00</vServ>"),
            "DPS/infDPS/valores/vServPrest/vServ",
        ),
        (
            bruto.replace("versao=\"1.01\"", "versao=\"9.99\""),
            "DPS/@versao",
        ),
    ];
    for (dps_original, campo_esperado) in casos {
        assert_ne!(dps_original, bruto);
        let executor = ExecutorFalso::com(vec![
            Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
            Ok(resposta(200, corpo_nfse(&chave, &xml_nfse))),
        ]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente
            .reconciliar_emissao_xml(&dps_original)
            .expect("reconciliação");
        let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, .. } = resultado
        else {
            panic!("esperava divergência em {campo_esperado}: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado);
        assert_eq!(executor.quantidade(), 2);
        assert_metodos_get(&executor);
    }
}

#[test]
fn reconciliacao_compara_dps_embutida_no_escopo_do_documento() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let sem_xmlns = dps_xml.replace(&format!(" xmlns=\"{NS}\""), "");
    assert_ne!(sem_xmlns, dps_xml);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");
    let herdando_nfse = nfse_xml_com(&chave, &emit, &sem_xmlns);

    let herdando_inf = herdando_nfse
        .replace(
            &format!("<NFSe xmlns=\"{NS}\""),
            &format!("<n:NFSe xmlns:n=\"{NS}\""),
        )
        .replace("</NFSe>", "</n:NFSe>")
        .replace("<infNFSe Id=", &format!("<n:infNFSe xmlns=\"{NS}\" Id="))
        .replace("</infNFSe>", "</n:infNFSe>");
    assert_ne!(herdando_inf, herdando_nfse);

    let sem_default = herdando_nfse.replace(&format!(" xmlns=\"{NS}\""), "");
    assert_ne!(sem_default, herdando_nfse);
    let prefixado_base = prefixar_tags(&sem_default, "n");
    assert_ne!(prefixado_base, sem_default);
    let prefixo_raiz = prefixado_base.replace("<n:NFSe ", &format!("<n:NFSe xmlns:n=\"{NS}\" "));
    assert_ne!(prefixo_raiz, herdando_nfse);

    let outra_uri = herdando_nfse
        .replace(
            &format!("<NFSe xmlns=\"{NS}\""),
            &format!("<n:NFSe xmlns:n=\"{NS}\""),
        )
        .replace("</NFSe>", "</n:NFSe>")
        .replace("<infNFSe Id=", "<n:infNFSe xmlns=\"urn:outro\" Id=")
        .replace("</infNFSe>", "</n:infNFSe>");
    assert_ne!(outra_uri, herdando_nfse);

    let casos = [
        ("herdando de NFSe", herdando_nfse, None),
        ("herdando de infNFSe", herdando_inf, None),
        ("prefixo declarado na raiz", prefixo_raiz, None),
        ("outra URI herdada", outra_uri, Some("DPS")),
    ];
    let original_xml = original.para_xml().expect("XML da DPS");
    for (nome, xml, divergencia) in casos {
        for por_xml in [false, true] {
            let executor = ExecutorFalso::com(vec![
                Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
                Ok(resposta(200, corpo_nfse(&chave, &xml))),
            ]);
            let cliente = ClienteSefin::new(ambiente, &executor);
            let resultado = if por_xml {
                cliente
                    .reconciliar_emissao_xml(&original_xml)
                    .expect("reconciliação")
            } else {
                cliente
                    .reconciliar_emissao(&original)
                    .expect("reconciliação")
            };
            match divergencia {
                None => assert!(
                    matches!(
                        resultado,
                        carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(_)
                    ),
                    "{nome}: {resultado:?}"
                ),
                Some(campo_esperado) => {
                    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, .. } =
                        resultado
                    else {
                        panic!("{nome}: esperava divergência: {resultado:?}");
                    };
                    assert_eq!(campo, campo_esperado, "{nome}");
                }
            }
        }
    }
}

#[test]
fn reconciliar_emissao_xml_recusa_ambiente_e_xml_invalido_sem_get() {
    let ambiente = TpAmb::Homologacao;
    let executor = ExecutorFalso::com(Vec::new());
    let cliente = ClienteSefin::new(ambiente, &executor);
    assert!(cliente.reconciliar_emissao_xml("<DPS>").is_err());
    assert!(cliente.reconciliar_emissao_xml("").is_err());
    let xml = dps(ambiente).para_xml().expect("XML da DPS");
    let outro = ClienteSefin::new(TpAmb::Producao, &executor);
    assert!(outro.reconciliar_emissao_xml(&xml).is_err());
    assert_eq!(executor.quantidade(), 0);
}

#[test]
fn comparacao_dps_ignora_espacos_nas_bordas_e_detecta_diferenca_interna() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");

    let com_bordas = dps_xml.replace("<vServ>10.00</vServ>", "<vServ>  10.00  </vServ>");
    assert_ne!(com_bordas, dps_xml);
    let xml = nfse_xml_com(&chave, &emit, &com_bordas);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao(&original)
        .expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(_)
    ));

    let bruto = original.para_xml().expect("XML da DPS");
    let original_bordas = bruto.replace("<vServ>10.00</vServ>", "<vServ> 10.00 </vServ>");
    let xml = nfse_xml_com(&chave, &emit, &dps_xml);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao_xml(&original_bordas)
        .expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoReconciliacaoEmissao::Correspondente(_)
    ));

    let interno = dps_xml.replace("<vServ>10.00</vServ>", "<vServ>10. 00</vServ>");
    let xml = nfse_xml_com(&chave, &emit, &interno);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao(&original)
        .expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, .. } = resultado else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "DPS/infDPS/valores/vServPrest/vServ");
}

#[test]
fn comparacao_dps_nao_ignora_signature_fora_do_xmldsig() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let invasor = dps_xml.replace("</DPS>", "<Signature>fiscal</Signature></DPS>");
    assert_ne!(invasor, dps_xml);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");
    let xml = nfse_xml_com(&chave, &emit, &invasor);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao(&original)
        .expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, detalhe } = resultado
    else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "DPS/Signature");
    assert_eq!(detalhe, "inesperado");
}

#[test]
fn consulta_nfse_recusa_raiz_e_inf_nfse_fora_do_namespace() {
    let ambiente = TpAmb::Homologacao;
    let dps = dps(ambiente);
    let chave = chave(ambiente);
    let xml = nfse_xml(&dps, &chave, &dps.prestador.inscricao);
    let raiz_errada = xml.replace(
        &format!("<NFSe xmlns=\"{NS}\""),
        "<NFSe xmlns=\"urn:outro\"",
    );
    assert_ne!(raiz_errada, xml);
    let inf_errada = xml.replace(
        &format!("<infNFSe Id=\"NFS{}\"", chave.as_str()),
        &format!("<infNFSe xmlns=\"urn:outro\" Id=\"NFS{}\"", chave.as_str()),
    );
    assert_ne!(inf_errada, xml);
    for (xml, campo_esperado) in [(raiz_errada, "NFSe"), (inf_errada, "infNFSe")] {
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, corpo_nfse(&chave, &xml)))]);
        let cliente = ClienteSefin::new(ambiente, &executor);
        let resultado = cliente.consultar_nfse_verificada(&chave).expect("consulta");
        let carimbar::nfse::ResultadoConsultaNfse::Divergente { campo, .. } = resultado else {
            panic!("esperava divergência em {campo_esperado}: {resultado:?}");
        };
        assert_eq!(campo, campo_esperado);
    }
}

#[test]
fn comparacao_dps_detalhe_indica_ausente_sem_valores() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let sem_total = dps_xml.replace("<totTrib><indTotTrib>0</indTotTrib></totTrib>", "");
    assert_ne!(sem_total, dps_xml);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");
    let xml = nfse_xml_com(&chave, &emit, &sem_total);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao(&original)
        .expect("reconciliação");
    let carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { campo, detalhe } = resultado
    else {
        panic!("esperava divergência: {resultado:?}");
    };
    assert_eq!(campo, "DPS/infDPS/valores/trib/totTrib");
    assert_eq!(detalhe, "ausente");
}

#[test]
fn comparacao_dps_distingue_atributo_com_namespace_xml() {
    let ambiente = TpAmb::Homologacao;
    let original = dps(ambiente);
    let id = original.id().expect("Id");
    let chave = chave(ambiente);
    let dps_xml = xml_dps_sem_declaracao(&original);
    let original_xml = original
        .para_xml()
        .expect("XML da DPS")
        .replace("<DPS ", "<DPS xml:lang=\"pt\" lang=\"en\" ");
    let recuperado = dps_xml.replace("<DPS ", "<DPS lang=\"en\" ");
    assert_ne!(original_xml, recuperado);
    let emit = format!("<emit><CNPJ>{CNPJ}</CNPJ></emit>");
    let xml = nfse_xml_com(&chave, &emit, &recuperado);
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_dps(id.as_str(), &chave))),
        Ok(resposta(200, corpo_nfse(&chave, &xml))),
    ]);
    let cliente = ClienteSefin::new(ambiente, &executor);
    let resultado = cliente
        .reconciliar_emissao_xml(&original_xml)
        .expect("reconciliação");
    assert!(matches!(
        resultado,
        carimbar::nfse::ResultadoReconciliacaoEmissao::Divergente { .. }
    ));
}
