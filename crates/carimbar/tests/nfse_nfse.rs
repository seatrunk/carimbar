//! Testes de integração da DPS, eventos, cliente Sefin e fachada com respostas
//! simuladas. Nada acessa SEFAZ, Sefin ou ADN.

use carimbar::dsig::{ErroDsig, Signer};
use carimbar::nfse::{
    ChaveNfse, ClienteSefin, CodigoMunicipio, DataFiscal, DataHoraFiscal, Destinatario, Dps,
    EnderecoNacional, ErroFiscal, ErroNfse, EventoCancelamento, Executor, IbsCbs, InscricaoFederal,
    LocalPrestacao, MotivoCancelamento, NumeroDps, OpSimplesNacional, Pedido, PerfilFiscalPedido,
    Pessoa, Prestador, RegimeApuracaoSimples, RegimeEspecialTributacao, RegimeTributario, Rejeicao,
    ResultadoEmissao, ResultadoEvento, SerieDps, Servico, ServicoPadraoPedido, TipoEmitente,
    TipoRetencaoIssqn, TotalTributos, TotalTributosPercentual, TotalTributosValor, TribIssqn,
    TributoMunicipal, VERSAO_APLIC, Valores, comprimir_b64, descomprimir_b64,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, Decimal, Dinheiro, TpAmb};
use std::cell::RefCell;
use std::collections::VecDeque;

const CNPJ: &str = "00000001000136";
const MUNICIPIO: &str = "3550308";

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
}

struct AssinanteFalso;

impl Signer for AssinanteFalso {
    fn certificado_der(&self) -> &[u8] {
        &[0x30, 0x82, 0x01, 0x00]
    }

    fn assinar_rsa_sha256(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        Ok(vec![0x30, 0x31, 0x32, 0x33])
    }
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new(MUNICIPIO).expect("município")
}

fn dps(ambiente: TpAmb) -> Dps {
    Dps {
        ambiente,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(1).expect("número"),
        d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
        tp_emit: TipoEmitente::Prestador,
        c_motivo_emis_ti: None,
        ch_nfse_rej: None,
        c_loc_emi: municipio(),
        substituicao: None,
        prestador: Prestador {
            inscricao: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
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

fn chave(ambiente: TpAmb) -> ChaveNfse {
    let valor = format!("{}{}{}", "355030", CNPJ, "0".repeat(30));
    ChaveNfse::parse(&valor, ambiente).expect("chave sintética")
}

fn pessoa(email: &str) -> Pessoa {
    Pessoa {
        inscricao: InscricaoFederal::parse("52998224725").expect("CPF"),
        inscricao_municipal: None,
        nome: Some("Pessoa Sintetica".to_owned()),
        endereco: None,
        email: Some(email.to_owned()),
    }
}

fn endereco_nacional() -> EnderecoNacional {
    EnderecoNacional {
        municipio: municipio(),
        cep: "01001000".to_owned(),
        logradouro: "Rua A".to_owned(),
        numero: "100".to_owned(),
        complemento: Some("Sala 1".to_owned()),
        bairro: "Centro".to_owned(),
    }
}

fn assert_codigo(erro: ErroNfse, codigo: &str) {
    let mensagem = erro.to_string();
    assert!(
        mensagem.contains(codigo),
        "mensagem sem o código {codigo}: {mensagem}"
    );
}

fn evento(ambiente: TpAmb) -> EventoCancelamento {
    EventoCancelamento {
        ambiente,
        chave: chave(ambiente),
        autor: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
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

fn corpo_autorizacao() -> Vec<u8> {
    let xml = "<NFSe xmlns=\"http://www.sped.fazenda.gov.br/nfse\"/>";
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS355030810000000100013600001000000000000001",
        "chaveAcesso": chave(TpAmb::Homologacao).as_str(),
        "nfseXmlGZipB64": comprimir_b64(xml).expect("comprime"),
        "alertas": []
    })
    .to_string()
    .into_bytes()
}

fn corpo_rejeicao() -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS355030810000000100013600001000000000000001",
        "erros": [{"codigo": "E0001", "descricao": "DPS invalida", "complemento": "campo X"}]
    })
    .to_string()
    .into_bytes()
}

fn corpo_erros(erros: serde_json::Value) -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS-velho",
        "erros": erros
    })
    .to_string()
    .into_bytes()
}

fn corpo_com_erro(erro: serde_json::Value) -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "erro": erro
    })
    .to_string()
    .into_bytes()
}

#[test]
fn dps_minima_serializa_na_ordem_do_xsd_de_homologacao() {
    let xml = dps(TpAmb::Homologacao).para_xml().expect("XML");
    assert!(xml.starts_with("<?xml"));
    assert!(xml.contains("xmlns=\"http://www.sped.fazenda.gov.br/nfse\""));
    assert!(xml.contains("<infDPS Id=\"DPS355030810000000100013600001000000000000001\">"));
    assert!(xml.contains("<finNFSe>0</finNFSe>"));
    let pos = |trecho: &str| xml.find(trecho).expect(trecho);
    assert!(pos("<tpAmb>") < pos("<dhEmi>"));
    assert!(pos("<dhEmi>") < pos("<verAplic>"));
    assert!(pos("<prest>") < pos("<serv>"));
    assert!(pos("<serv>") < pos("<valores>"));
}

#[test]
fn dps_de_producao_omite_fin_nfse() {
    let xml = dps(TpAmb::Producao).para_xml().expect("XML");
    assert!(!xml.contains("<finNFSe>"));
    assert!(xml.contains("<tpAmb>1</tpAmb>"));
}

#[test]
fn serie_fora_do_intervalo_falha_com_e0010() {
    for valor in [0, 50_000] {
        let erro = SerieDps::new(valor).expect_err("série fora de 1..=49999");
        assert_codigo(erro, "E0010");
    }
    assert_eq!(SerieDps::new(1).expect("série mínima").get(), 1);
    assert_eq!(SerieDps::new(49_999).expect("série máxima").get(), 49_999);
}

#[test]
fn mei_com_total_de_tributos_do_simples_falha_com_e0710() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.valores.total_tributos =
        TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2));
    assert_codigo(invalida.validar().expect_err("MEI com pTotTribSN"), "E0710");
}

#[test]
fn me_epp_com_indicador_de_total_de_tributos_falha_com_e0712() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.prestador.regime.op_simples_nacional = OpSimplesNacional::MeEpp;
    assert_codigo(
        invalida.validar().expect_err("ME/EPP com indTotTrib"),
        "E0712",
    );
}

#[test]
fn nao_optante_com_total_do_simples_falha_com_e0713() {
    let mut com_indicador = dps(TpAmb::Homologacao);
    com_indicador.prestador.regime = RegimeTributario::nao_optante();
    com_indicador.valores.total_tributos = TotalTributos::IndicadorZero;
    assert_codigo(
        com_indicador
            .validar()
            .expect_err("não optante com indTotTrib"),
        "E0713",
    );

    let mut com_percentual = dps(TpAmb::Homologacao);
    com_percentual.prestador.regime = RegimeTributario::nao_optante();
    com_percentual.valores.total_tributos =
        TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2));
    assert_codigo(
        com_percentual
            .validar()
            .expect_err("não optante com pTotTribSN"),
        "E0713",
    );
}

#[test]
fn nao_optante_com_aproximacao_por_valor_e_por_percentual_e_aceito() {
    let mut por_valor = dps(TpAmb::Homologacao);
    por_valor.prestador.regime = RegimeTributario::nao_optante();
    por_valor.valores.total_tributos = TotalTributos::Valor(TotalTributosValor {
        federal: "1.00".parse::<Dinheiro>().expect("federal"),
        estadual: "0.50".parse::<Dinheiro>().expect("estadual"),
        municipal: "0.25".parse::<Dinheiro>().expect("municipal"),
    });
    let xml = por_valor.para_xml().expect("XML com vTotTrib");
    assert!(
        xml.contains("<vTotTrib><vTotTribFed>1.00</vTotTribFed><vTotTribEst>0.50</vTotTribEst>"),
        "sem vTotTrib: {xml}"
    );

    let mut por_percentual = dps(TpAmb::Homologacao);
    por_percentual.prestador.regime = RegimeTributario::nao_optante();
    por_percentual.valores.total_tributos = TotalTributos::Percentual(TotalTributosPercentual {
        federal: Decimal::new(150, 2),
        estadual: Decimal::new(50, 2),
        municipal: Decimal::new(25, 2),
    });
    let xml = por_percentual.para_xml().expect("XML com pTotTrib");
    assert!(
        xml.contains("<pTotTrib><pTotTribFed>1.50</pTotTribFed><pTotTribEst>0.50</pTotTribEst>"),
        "sem pTotTrib: {xml}"
    );
}

#[test]
fn me_epp_com_percentual_do_simples_e_aceito() {
    let mut valida = dps(TpAmb::Homologacao);
    valida.prestador.regime.op_simples_nacional = OpSimplesNacional::MeEpp;
    valida.valores.total_tributos = TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2));
    let xml = valida.para_xml().expect("XML de ME/EPP");
    assert!(xml.contains("<pTotTribSN>1.50</pTotTribSN>"), "XML: {xml}");
}

#[test]
fn email_invalido_do_prestador_falha_com_e0148() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.prestador.email = Some("empresa.sem-arroba".to_owned());
    assert_codigo(
        invalida.validar().expect_err("e-mail do prestador"),
        "E0148",
    );
}

#[test]
fn email_invalido_do_tomador_falha_com_e0247() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.tomador = Some(pessoa("tomador.invalido"));
    assert_codigo(invalida.validar().expect_err("e-mail do tomador"), "E0247");
}

#[test]
fn email_invalido_do_intermediario_falha_com_e0300() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.intermediario = Some(pessoa("intermediario@sem-dominio"));
    assert_codigo(
        invalida.validar().expect_err("e-mail do intermediário"),
        "E0300",
    );
}

#[test]
fn emails_validos_de_prestador_tomador_e_intermediario_passam() {
    let mut valida = dps(TpAmb::Homologacao);
    valida.prestador.email = Some("empresa@exemplo.com.br".to_owned());
    valida.tomador = Some(pessoa("tomador@exemplo.com.br"));
    valida.intermediario = Some(pessoa("intermediario@exemplo.com.br"));
    valida.validar().expect("e-mails válidos");
}

#[test]
fn pessoa_com_endereco_nacional_serializa_end_antes_de_email() {
    let mut valida = dps(TpAmb::Homologacao);
    let mut tomador = pessoa("tomador@exemplo.com.br");
    tomador.endereco = Some(endereco_nacional());
    valida.tomador = Some(tomador);
    let xml = valida.para_xml().expect("XML com endereço");
    let pos = |trecho: &str| xml.find(trecho).expect(trecho);
    assert!(
        pos(
            "<end><endNac><cMun>3550308</cMun><CEP>01001000</CEP></endNac><xLgr>Rua A</xLgr><nro>100</nro><xCpl>Sala 1</xCpl><xBairro>Centro</xBairro></end>"
        ) < pos("<email>tomador@exemplo.com.br</email>"),
        "end precisa vir antes de email: {xml}"
    );
}

#[test]
fn endereco_nacional_invalido_e_recusado() {
    let mut com_cep = dps(TpAmb::Homologacao);
    let mut tomador = pessoa("tomador@exemplo.com.br");
    tomador.endereco = Some(EnderecoNacional {
        cep: "0100100".to_owned(),
        ..endereco_nacional()
    });
    com_cep.tomador = Some(tomador);
    assert!(matches!(
        com_cep.validar().expect_err("CEP com 7 dígitos"),
        ErroNfse::Campo {
            campo: "end/endNac/CEP",
            ..
        }
    ));

    let mut sem_logradouro = dps(TpAmb::Homologacao);
    let mut tomador = pessoa("tomador@exemplo.com.br");
    tomador.endereco = Some(EnderecoNacional {
        logradouro: String::new(),
        ..endereco_nacional()
    });
    sem_logradouro.tomador = Some(tomador);
    assert!(matches!(
        sem_logradouro.validar().expect_err("logradouro vazio"),
        ErroNfse::Campo {
            campo: "end/xLgr",
            ..
        }
    ));
}

#[test]
fn dps_assinada_contem_signature() {
    let assinada = dps(TpAmb::Homologacao)
        .para_xml_assinado(&AssinanteFalso)
        .expect("assinada");
    assert!(assinada.contains("<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"));
    assert!(assinada.contains("<SignedInfo>"));
    assert!(assinada.contains("<SignatureValue>"));
    assert!(!assinada.contains("ds:"));
}

#[test]
fn emitir_assina_envia_e_interpreta_autorizacao() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(201, corpo_autorizacao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("emissao");

    let ResultadoEmissao::Autorizada(autorizada) = resultado else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(
        autorizada.id_dps,
        "DPS355030810000000100013600001000000000000001"
    );
    assert_eq!(
        autorizada.chave.as_str(),
        chave(TpAmb::Homologacao).as_str()
    );
    assert_eq!(
        autorizada.xml_nfse,
        "<NFSe xmlns=\"http://www.sped.fazenda.gov.br/nfse\"/>"
    );

    let pedido = executor.pedido(0);
    assert_eq!(pedido.metodo, carimbar::transport::Metodo::Post);
    assert!(pedido.url.ends_with("/nfse"));
    let corpo: serde_json::Value = serde_json::from_slice(&pedido.corpo).expect("JSON do pedido");
    let b64 = corpo["dpsXmlGZipB64"].as_str().expect("dpsXmlGZipB64");
    let xml = descomprimir_b64(b64).expect("descomprime DPS");
    assert!(xml.contains("<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"));
    assert!(!xml.contains("ds:"));
}

#[test]
fn emitir_interpreta_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resposta");
    let ResultadoEmissao::Rejeitada(rejeicao) = resultado else {
        panic!("esperava rejeição: {resultado:?}");
    };
    assert_eq!(
        rejeicao.erros,
        vec![ErroFiscal {
            codigo: "E0001".to_owned(),
            descricao: "DPS invalida".to_owned(),
            complemento: Some("campo X".to_owned()),
        }]
    );
}

#[test]
fn emitir_interpreta_duplicidade() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(409, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resposta");
    assert!(matches!(resultado, ResultadoEmissao::Duplicidade(_)));
}

fn espera_erro_http(resultado: Result<ResultadoEmissao, ErroNfse>, status: u16, trecho: &str) {
    match resultado {
        Ok(ResultadoEmissao::Rejeitada(_)) => {
            panic!("HTTP {status} nao pode virar rejeicao fiscal")
        }
        Err(ErroNfse::Http {
            status: obtido,
            corpo,
        }) => {
            assert_eq!(obtido, status);
            assert!(
                corpo.contains(trecho),
                "corpo de HTTP {status} sem {trecho:?}: {corpo:?}"
            );
        }
        outro => panic!("esperava erro HTTP {status}: {outro:?}"),
    }
}

#[test]
fn http_401_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(401, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        401,
        "DPS invalida",
    );
}

#[test]
fn http_429_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(429, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        429,
        "DPS invalida",
    );
}

#[test]
fn http_403_com_corpo_fiscal_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(403, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        403,
        "DPS invalida",
    );
}

#[test]
fn http_408_com_corpo_fiscal_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(408, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        408,
        "DPS invalida",
    );
}

#[test]
fn http_404_com_corpo_html_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        404,
        "<html><body><h1>404 Not Found</h1></body></html>",
    ))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        404,
        "404 Not Found",
    );
}

#[test]
fn http_400_com_corpo_vazio_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, ""))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    match cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso) {
        Ok(ResultadoEmissao::Rejeitada(_)) => {
            panic!("HTTP 400 sem corpo nao pode virar rejeicao fiscal")
        }
        Err(ErroNfse::Http { status, corpo }) => {
            assert_eq!(status, 400);
            assert!(corpo.is_empty(), "esperava corpo vazio: {corpo:?}");
        }
        outro => panic!("esperava erro HTTP 400: {outro:?}"),
    }
}

#[test]
fn http_404_com_erro_string_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, "{\"erro\":\"Not Found\"}"))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        404,
        "Not Found",
    );
}

#[test]
fn http_400_sem_codigo_nao_vira_rejeicao_fiscal() {
    let corpos = [
        serde_json::json!({"erros": [{"descricao": "DPS invalida"}]}),
        serde_json::json!({"erros": [{"codigo": "", "descricao": "DPS invalida"}]}),
    ];
    for corpo in corpos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo.to_string()))]);
        let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
        espera_erro_http(
            cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
            400,
            "DPS invalida",
        );
    }
}

#[test]
fn emitir_preserva_resultado_desconhecido_e_antenvio() {
    let executor = ExecutorFalso::com(vec![Err(ErroEnvio::ResultadoDesconhecido(
        ErroTransporte::Timeout("leitura"),
    ))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resultado desconhecido nao e erro local");
    assert!(matches!(resultado, ResultadoEmissao::Desconhecido { .. }));

    let executor = ExecutorFalso::com(vec![Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
        "https://exemplo.invalid".to_owned(),
    )))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let erro = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect_err("falha antes do envio");
    assert!(erro.seguro_para_reenviar());
}

#[test]
fn consulta_de_nfse_e_dps_usa_get_e_placeholders() {
    let corpo_nfse = serde_json::json!({
        "chaveAcesso": chave(TpAmb::Homologacao).as_str(),
        "nfseXmlGZipB64": comprimir_b64("<NFSe/>").expect("comprime")
    })
    .to_string()
    .into_bytes();
    let corpo_dps = serde_json::json!({
        "idDps": "DPS355030810000000100013600001000000000000001",
        "chaveAcesso": chave(TpAmb::Homologacao).as_str()
    })
    .to_string()
    .into_bytes();
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_nfse)),
        Ok(resposta(200, corpo_dps)),
    ]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);

    let nfse = cliente
        .consultar(&chave(TpAmb::Homologacao))
        .expect("consulta");
    assert_eq!(nfse.xml_nfse, "<NFSe/>");
    let pedido = executor.pedido(0);
    assert_eq!(pedido.metodo, carimbar::transport::Metodo::Get);
    assert!(
        pedido
            .url
            .ends_with(&format!("/nfse/{}", chave(TpAmb::Homologacao).as_str()))
    );

    let id = dps(TpAmb::Homologacao).id().expect("Id");
    let localizada = cliente.consultar_dps(&id).expect("consulta DPS");
    assert_eq!(localizada.id_dps, id.as_str());
    assert_eq!(
        localizada.chave.as_str(),
        chave(TpAmb::Homologacao).as_str()
    );
    assert!(
        executor
            .pedido(1)
            .url
            .ends_with(&format!("/dps/{}", id.as_str()))
    );
}

#[test]
fn consulta_inexistente_retorna_nao_encontrada() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, b"{}".to_vec()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    assert_eq!(
        cliente.consultar(&chave(TpAmb::Homologacao)),
        Err(ErroNfse::NaoEncontrada)
    );
}

#[test]
fn registrar_cancelamento_envia_pedido_assinado() {
    let corpo = serde_json::json!({
        "eventoXmlGZipB64": comprimir_b64("<evento/>").expect("comprime")
    })
    .to_string()
    .into_bytes();
    let executor = ExecutorFalso::com(vec![Ok(resposta(201, corpo))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .registrar_cancelamento(&evento(TpAmb::Homologacao), &AssinanteFalso)
        .expect("evento");
    let ResultadoEvento::Registrado(registrado) = resultado else {
        panic!("esperava registro: {resultado:?}");
    };
    assert_eq!(registrado.xml_evento, "<evento/>");

    let pedido = executor.pedido(0);
    assert!(pedido.url.ends_with(&format!(
        "/nfse/{}/eventos",
        chave(TpAmb::Homologacao).as_str()
    )));
    let corpo: serde_json::Value = serde_json::from_slice(&pedido.corpo).expect("JSON do pedido");
    let b64 = corpo["pedidoRegistroEventoXmlGZipB64"]
        .as_str()
        .expect("pedidoRegistroEventoXmlGZipB64");
    let xml = descomprimir_b64(b64).expect("descomprime evento");
    assert!(xml.contains("<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"));
    assert!(xml.contains("<SignedInfo>"));
    assert!(!xml.contains("ds:"));
    assert!(xml.contains("Cancelamento de NFS-e"));
}

#[test]
fn evento_rejeitado_e_interpretado() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .registrar_cancelamento(&evento(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resposta");
    assert!(matches!(resultado, ResultadoEvento::Rejeitado(_)));
}

#[derive(Clone, Copy)]
enum ClassificacaoEmissao {
    Duplicidade,
    Rejeitada,
    Http,
    Json,
}

#[derive(Clone, Copy)]
enum ClassificacaoEvento {
    Rejeitado,
    Http,
    Json,
}

fn erro_fiscal(codigo: &str, descricao: &str) -> ErroFiscal {
    ErroFiscal {
        codigo: codigo.to_owned(),
        descricao: descricao.to_owned(),
        complemento: None,
    }
}

fn erros_rejeicao_padrao() -> Vec<ErroFiscal> {
    vec![ErroFiscal {
        codigo: "E0001".to_owned(),
        descricao: "DPS invalida".to_owned(),
        complemento: Some("campo X".to_owned()),
    }]
}

fn corpos_com_codigo_invalido() -> Vec<(&'static str, Vec<u8>)> {
    vec![
        (
            "codigo numero",
            corpo_erros(serde_json::json!([{"codigo": 404, "descricao": "x"}])),
        ),
        (
            "codigo null",
            corpo_erros(serde_json::json!([{"codigo": null, "descricao": "x"}])),
        ),
        (
            "codigo booleano",
            corpo_erros(serde_json::json!([{"codigo": true, "descricao": "x"}])),
        ),
        (
            "codigo objeto",
            corpo_erros(serde_json::json!([{"codigo": {"valor": "E0001"}, "descricao": "x"}])),
        ),
        (
            "codigo lista",
            corpo_erros(serde_json::json!([{"codigo": ["E0001"], "descricao": "x"}])),
        ),
        (
            "codigo espacos",
            corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "x"}])),
        ),
        (
            "code numero",
            corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
        ),
        (
            "code null",
            corpo_erros(serde_json::json!([{"code": null, "message": "Not Found"}])),
        ),
    ]
}

#[test]
fn classificacao_4xx_e_r6_da_emissao_em_tabela() {
    let casos = [
        (
            "409 fiscal",
            409,
            corpo_rejeicao(),
            ClassificacaoEmissao::Duplicidade,
            erros_rejeicao_padrao(),
        ),
        (
            "409 corpo indecodificavel",
            409,
            b"<html>409</html>".to_vec(),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "409 corpo vazio",
            409,
            Vec::new(),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "409 sem codigo valido",
            409,
            corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "x"}])),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "401 com corpo fiscal",
            401,
            corpo_rejeicao(),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "403 com corpo fiscal",
            403,
            corpo_rejeicao(),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "408 com corpo fiscal",
            408,
            corpo_rejeicao(),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "429 com corpo fiscal",
            429,
            corpo_rejeicao(),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "400 code numero",
            400,
            corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "400 codigo so espacos",
            400,
            corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "DPS invalida"}])),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "400 sem codigo",
            400,
            corpo_erros(serde_json::json!([{"descricao": "DPS invalida"}])),
            ClassificacaoEmissao::Http,
            Vec::new(),
        ),
        (
            "400 codigo e code conflitantes",
            400,
            corpo_erros(serde_json::json!([{
                "codigo": "E0001",
                "code": "E9999",
                "descricao": "DPS invalida"
            }])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0001", "DPS invalida")],
        ),
        (
            "400 colecao mista",
            400,
            corpo_erros(serde_json::json!([
                {"codigo": 404, "descricao": "numero nao conta"},
                {"codigo": "E0002", "descricao": "codigo valido"}
            ])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0002", "codigo valido")],
        ),
        (
            "400 alias code valido",
            400,
            corpo_erros(serde_json::json!([{"code": "E0003", "descricao": "alias"}])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0003", "alias")],
        ),
        (
            "400 codigo com espacos nas pontas",
            400,
            corpo_erros(serde_json::json!([{"codigo": " E0004 ", "descricao": "recortado"}])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0004", "recortado")],
        ),
        (
            "400 erro objeto valido",
            400,
            corpo_com_erro(serde_json::json!({"codigo": "E0500", "descricao": "erro unico"})),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0500", "erro unico")],
        ),
        (
            "400 code valido com codigo espacos",
            400,
            corpo_com_erro(serde_json::json!({
                "codigo": " ",
                "code": "E0014",
                "descricao": "duplicada"
            })),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "400 code valido com codigo numero",
            400,
            corpo_com_erro(serde_json::json!({
                "codigo": 404,
                "code": "E0014",
                "descricao": "duplicada"
            })),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "400 code valido com codigo null",
            400,
            corpo_com_erro(serde_json::json!({
                "codigo": null,
                "code": "E0014",
                "descricao": "duplicada"
            })),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "400 e0014",
            400,
            corpo_erros(serde_json::json!([{"codigo": "E0014", "descricao": "duplicada"}])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "409 e0014",
            409,
            corpo_erros(serde_json::json!([{"codigo": "E0014", "descricao": "duplicada"}])),
            ClassificacaoEmissao::Duplicidade,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "422 fiscal",
            422,
            corpo_rejeicao(),
            ClassificacaoEmissao::Rejeitada,
            erros_rejeicao_padrao(),
        ),
        (
            "400 string 404 passa",
            400,
            corpo_erros(serde_json::json!([{"codigo": "404", "descricao": "Not Found"}])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("404", "Not Found")],
        ),
        (
            "400 string Not Found passa",
            400,
            corpo_erros(serde_json::json!([{"code": "Not Found", "descricao": "texto livre"}])),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("Not Found", "texto livre")],
        ),
        (
            "200 sem XML com erro fiscal",
            200,
            corpo_rejeicao(),
            ClassificacaoEmissao::Rejeitada,
            erros_rejeicao_padrao(),
        ),
        (
            "200 sem XML code numero",
            200,
            corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("404", "Not Found")],
        ),
        (
            "200 sem XML erro string",
            200,
            serde_json::json!({"erro": "Not Found"})
                .to_string()
                .into_bytes(),
            ClassificacaoEmissao::Rejeitada,
            vec![erro_fiscal("", "Not Found")],
        ),
        (
            "200 sem XML sem erros",
            200,
            b"{}".to_vec(),
            ClassificacaoEmissao::Json,
            Vec::new(),
        ),
    ];
    for (nome, status, corpo, esperado, erros_esperados) in casos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(status, corpo.clone()))]);
        let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
        let resultado = cliente.emitir_xml("<DPS/>");
        match (esperado, resultado) {
            (ClassificacaoEmissao::Duplicidade, Ok(ResultadoEmissao::Duplicidade(rejeicao)))
            | (ClassificacaoEmissao::Rejeitada, Ok(ResultadoEmissao::Rejeitada(rejeicao))) => {
                assert_eq!(rejeicao.erros, erros_esperados, "{nome}");
            }
            (
                ClassificacaoEmissao::Http,
                Err(ErroNfse::Http {
                    status: obtido,
                    corpo: lido,
                }),
            ) => {
                assert_eq!(obtido, status, "{nome}");
                assert_eq!(lido.as_bytes(), corpo.as_slice(), "{nome}");
            }
            (ClassificacaoEmissao::Json, Err(ErroNfse::Json(_))) => {}
            (_, outro) => panic!("{nome}: resultado inesperado: {outro:?}"),
        }
    }
    for (nome, corpo) in corpos_com_codigo_invalido() {
        let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo.clone()))]);
        let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
        match cliente.emitir_xml("<DPS/>") {
            Err(ErroNfse::Http {
                status: 400,
                corpo: lido,
            }) => assert_eq!(lido.as_bytes(), corpo.as_slice(), "{nome}"),
            outro => panic!("{nome}: esperava HTTP 400: {outro:?}"),
        }
    }
}

#[test]
fn classificacao_4xx_e_r6_do_evento_em_tabela() {
    let pedido = evento(TpAmb::Homologacao)
        .para_xml_assinado(&AssinanteFalso)
        .expect("evento assinado");
    let casos = [
        (
            "409 fiscal",
            409,
            corpo_rejeicao(),
            ClassificacaoEvento::Rejeitado,
            erros_rejeicao_padrao(),
        ),
        (
            "409 corpo indecodificavel",
            409,
            b"<html>409</html>".to_vec(),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "409 corpo vazio",
            409,
            Vec::new(),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "409 sem codigo valido",
            409,
            corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "x"}])),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "401 com corpo fiscal",
            401,
            corpo_rejeicao(),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "403 com corpo fiscal",
            403,
            corpo_rejeicao(),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "408 com corpo fiscal",
            408,
            corpo_rejeicao(),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "429 com corpo fiscal",
            429,
            corpo_rejeicao(),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "400 code numero",
            400,
            corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "400 codigo so espacos",
            400,
            corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "DPS invalida"}])),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "400 sem codigo",
            400,
            corpo_erros(serde_json::json!([{"descricao": "DPS invalida"}])),
            ClassificacaoEvento::Http,
            Vec::new(),
        ),
        (
            "400 codigo e code conflitantes",
            400,
            corpo_erros(serde_json::json!([{
                "codigo": "E0001",
                "code": "E9999",
                "descricao": "DPS invalida"
            }])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0001", "DPS invalida")],
        ),
        (
            "400 colecao mista",
            400,
            corpo_erros(serde_json::json!([
                {"codigo": 404, "descricao": "numero nao conta"},
                {"codigo": "E0002", "descricao": "codigo valido"}
            ])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0002", "codigo valido")],
        ),
        (
            "400 alias code valido",
            400,
            corpo_erros(serde_json::json!([{"code": "E0003", "descricao": "alias"}])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0003", "alias")],
        ),
        (
            "400 codigo com espacos nas pontas",
            400,
            corpo_erros(serde_json::json!([{"codigo": " E0004 ", "descricao": "recortado"}])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0004", "recortado")],
        ),
        (
            "400 erro objeto valido",
            400,
            corpo_com_erro(serde_json::json!({"codigo": "E0500", "descricao": "erro unico"})),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0500", "erro unico")],
        ),
        (
            "400 code valido com codigo espacos",
            400,
            corpo_com_erro(serde_json::json!({
                "codigo": " ",
                "code": "E0014",
                "descricao": "duplicada"
            })),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "400 code valido com codigo numero",
            400,
            corpo_com_erro(serde_json::json!({
                "codigo": 404,
                "code": "E0014",
                "descricao": "duplicada"
            })),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "400 code valido com codigo null",
            400,
            corpo_com_erro(serde_json::json!({
                "codigo": null,
                "code": "E0014",
                "descricao": "duplicada"
            })),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "400 e0014",
            400,
            corpo_erros(serde_json::json!([{"codigo": "E0014", "descricao": "duplicada"}])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("E0014", "duplicada")],
        ),
        (
            "422 fiscal",
            422,
            corpo_rejeicao(),
            ClassificacaoEvento::Rejeitado,
            erros_rejeicao_padrao(),
        ),
        (
            "400 string 404 passa",
            400,
            corpo_erros(serde_json::json!([{"codigo": "404", "descricao": "Not Found"}])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("404", "Not Found")],
        ),
        (
            "400 string Not Found passa",
            400,
            corpo_erros(serde_json::json!([{"code": "Not Found", "descricao": "texto livre"}])),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("Not Found", "texto livre")],
        ),
        (
            "200 sem XML com erro fiscal",
            200,
            corpo_rejeicao(),
            ClassificacaoEvento::Rejeitado,
            erros_rejeicao_padrao(),
        ),
        (
            "200 sem XML code numero",
            200,
            corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("404", "Not Found")],
        ),
        (
            "200 sem XML erro string",
            200,
            serde_json::json!({"erro": "Not Found"})
                .to_string()
                .into_bytes(),
            ClassificacaoEvento::Rejeitado,
            vec![erro_fiscal("", "Not Found")],
        ),
        (
            "200 sem XML sem erros",
            200,
            b"{}".to_vec(),
            ClassificacaoEvento::Json,
            Vec::new(),
        ),
    ];
    for (nome, status, corpo, esperado, erros_esperados) in casos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(status, corpo.clone()))]);
        let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
        let resultado = cliente.registrar_evento_xml(&pedido);
        match (esperado, resultado) {
            (ClassificacaoEvento::Rejeitado, Ok(ResultadoEvento::Rejeitado(rejeicao))) => {
                assert_eq!(rejeicao.erros, erros_esperados, "{nome}");
            }
            (
                ClassificacaoEvento::Http,
                Err(ErroNfse::Http {
                    status: obtido,
                    corpo: lido,
                }),
            ) => {
                assert_eq!(obtido, status, "{nome}");
                assert_eq!(lido.as_bytes(), corpo.as_slice(), "{nome}");
            }
            (ClassificacaoEvento::Json, Err(ErroNfse::Json(_))) => {}
            (_, outro) => panic!("{nome}: resultado inesperado: {outro:?}"),
        }
    }
    for (nome, corpo) in corpos_com_codigo_invalido() {
        let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo.clone()))]);
        let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
        match cliente.registrar_evento_xml(&pedido) {
            Err(ErroNfse::Http {
                status: 400,
                corpo: lido,
            }) => assert_eq!(lido.as_bytes(), corpo.as_slice(), "{nome}"),
            outro => panic!("{nome}: esperava HTTP 400: {outro:?}"),
        }
    }
}

#[test]
fn cliente_recusa_dps_de_outro_ambiente() {
    let executor = ExecutorFalso::default();
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let erro = cliente
        .emitir(&dps(TpAmb::Producao), &AssinanteFalso)
        .expect_err("ambiente diverge");
    assert!(matches!(
        erro,
        ErroNfse::Campo {
            campo: "dps.tpAmb",
            ..
        }
    ));
}

const INSTANTE_FIXO: u64 = 1_794_142_800;

fn instante_fixo() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(INSTANTE_FIXO)
}

fn perfil_pedido_me_epp() -> PerfilFiscalPedido {
    PerfilFiscalPedido {
        razao_social: "Empresa Sintetica ME EPP".to_owned(),
        inscricao_municipal: Some("12345".to_owned()),
        email: Some("fiscal@exemplo.com.br".to_owned()),
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesNacional::MeEpp,
        reg_ap_trib_sn: Some(RegimeApuracaoSimples::SimplesNacional),
        reg_esp_trib: RegimeEspecialTributacao::Nenhum,
        p_tot_trib_sn: Some(Decimal::new(1_250, 2)),
        serie_padrao: 1,
        servico_padrao: None,
    }
}

fn perfil_pedido_mei() -> PerfilFiscalPedido {
    PerfilFiscalPedido {
        razao_social: "Empresa Sintetica MEI".to_owned(),
        inscricao_municipal: None,
        email: None,
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesNacional::Mei,
        reg_ap_trib_sn: None,
        reg_esp_trib: RegimeEspecialTributacao::Nenhum,
        p_tot_trib_sn: None,
        serie_padrao: 1,
        servico_padrao: Some(ServicoPadraoPedido {
            codigo: "010101".to_owned(),
            descricao: "Servico padrao sintetico".to_owned(),
        }),
    }
}

fn pedido_json_completo() -> serde_json::Value {
    serde_json::json!({
        "id_venda": "venda-123",
        "servico": {
            "codigo": "010101",
            "descricao": "Consultoria sintetica",
            "codigo_municipal": "001"
        },
        "valor": "10.00",
        "tomador": {
            "documento": "52998224725",
            "nome": "Tomador Sintetico",
            "email": "tomador@exemplo.com.br",
            "endereco": {
                "cep": "01001000",
                "municipio": "3550308",
                "logradouro": "Rua A",
                "numero": "100",
                "complemento": "Sala 1",
                "bairro": "Centro"
            }
        },
        "intermediario": {
            "documento": "12345678000195",
            "nome": "Intermediario Sintetico",
            "email": "interm@exemplo.com.br"
        },
        "local_prestacao": "3550308",
        "serie": 1
    })
}

#[test]
fn pedido_me_epp_monta_dps_com_p_tot_trib_sn_e_campos_derivados() {
    let texto = pedido_json_completo().to_string();
    let pedido = Pedido::parse_json(&texto).expect("pedido valido");
    let perfil = perfil_pedido_me_epp();
    let empresa = empresa();
    let dps = pedido
        .montar_dps(
            &empresa,
            &perfil,
            TpAmb::Homologacao,
            NumeroDps::new(1).expect("numero"),
            instante_fixo(),
        )
        .expect("DPS");
    dps.validar().expect("regras fiscais");
    assert_eq!(dps.dh_emi.to_string(), "2026-11-08T09:59:00-03:00");
    assert_eq!(dps.d_compet.to_string(), "2026-11-08");
    assert_eq!(dps.serie.get(), 1);
    assert_eq!(dps.numero.get(), 1);
    assert_eq!(dps.ver_aplic, VERSAO_APLIC);
    assert_eq!(dps.tp_emit, TipoEmitente::Prestador);
    assert_eq!(
        dps.prestador.regime.op_simples_nacional,
        OpSimplesNacional::MeEpp
    );
    assert_eq!(
        dps.prestador.regime.regime_apuracao,
        Some(RegimeApuracaoSimples::SimplesNacional)
    );
    assert_eq!(
        dps.valores.total_tributos,
        TotalTributos::PercentualSimplesNacional(Decimal::new(1_250, 2))
    );
    assert_eq!(
        dps.valores.tributo_municipal.trib_issqn,
        TribIssqn::Tributavel
    );
    assert_eq!(
        dps.valores.tributo_municipal.tipo_retencao,
        TipoRetencaoIssqn::NaoRetido
    );
    let xml = dps.para_xml().expect("XML");
    assert!(xml.contains(&format!("<verAplic>{VERSAO_APLIC}</verAplic>")));
    assert!(xml.contains("<opSimpNac>3</opSimpNac><regApTribSN>1</regApTribSN>"));
    assert!(xml.contains("<pTotTribSN>12.50</pTotTribSN>"));
    assert!(!xml.contains("<indTotTrib>"));
    assert!(xml.contains("<tpEmit>1</tpEmit>"));
    assert!(xml.contains("<tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN>"));
    let pos = |trecho: &str| xml.find(trecho).expect(trecho);
    assert!(pos("<xNome>Tomador Sintetico</xNome>") < pos("<end><endNac>"));
    assert!(pos("</end>") < pos("<email>tomador@exemplo.com.br</email>"));
    assert!(pos("<toma>") < pos("<interm>"));
    assert!(pos("<interm>") < pos("<serv>"));
}

#[test]
fn pedido_me_epp_aceita_sobrescrita_de_percentual() {
    let mut valor = pedido_json_completo();
    valor["percentual_tributos_sn"] = serde_json::json!("8.50");
    let pedido = Pedido::parse_json(&valor.to_string()).expect("pedido valido");
    let dps = pedido
        .montar_dps(
            &empresa(),
            &perfil_pedido_me_epp(),
            TpAmb::Producao,
            NumeroDps::new(1).expect("numero"),
            instante_fixo(),
        )
        .expect("DPS");
    assert_eq!(
        dps.valores.total_tributos,
        TotalTributos::PercentualSimplesNacional(Decimal::new(850, 2))
    );
    let xml = dps.para_xml().expect("XML");
    assert!(xml.contains("<pTotTribSN>8.50</pTotTribSN>"));
    assert!(!xml.contains("<finNFSe>"));
}

#[test]
fn pedido_mei_omite_reg_ap_trib_e_p_tot_trib_sn_e_usa_servico_padrao() {
    let valor = serde_json::json!({
        "id_venda": "venda-mei",
        "valor": "25.50"
    });
    let pedido = Pedido::parse_json(&valor.to_string()).expect("pedido valido");
    let perfil = perfil_pedido_mei();
    let dps = pedido
        .montar_dps(
            &empresa(),
            &perfil,
            TpAmb::Homologacao,
            NumeroDps::new(2).expect("numero"),
            instante_fixo(),
        )
        .expect("DPS");
    dps.validar().expect("regras fiscais");
    assert_eq!(dps.servico.codigo_tributacao_nacional, "010101");
    assert_eq!(dps.servico.descricao, "Servico padrao sintetico");
    assert_eq!(
        dps.servico.local_prestacao,
        LocalPrestacao::Municipio(municipio())
    );
    assert_eq!(dps.valores.total_tributos, TotalTributos::IndicadorZero);
    assert_eq!(dps.tomador, None);
    assert!(dps.prestador.regime.regime_apuracao.is_none());
    let xml = dps.para_xml().expect("XML");
    assert!(xml.contains("<opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib>"));
    assert!(!xml.contains("<regApTribSN>"));
    assert!(!xml.contains("<pTotTribSN>"));
    assert!(xml.contains("<indTotTrib>0</indTotTrib>"));
    assert!(xml.contains("<cLocPrestacao>3550308</cLocPrestacao>"));
}

#[test]
fn pedido_recusa_campos_desconhecidos_no_raiz_e_aninhados() {
    let mut raiz = pedido_json_completo();
    raiz["extra"] = serde_json::json!("nao permitido");
    assert!(Pedido::parse_json(&raiz.to_string()).is_err());

    let mut aninhado = pedido_json_completo();
    aninhado["tomador"]["endereco"]["pais"] = serde_json::json!("BR");
    assert!(Pedido::parse_json(&aninhado.to_string()).is_err());

    let mut servico = pedido_json_completo();
    servico["servico"]["nbs"] = serde_json::json!("123456789");
    assert!(Pedido::parse_json(&servico.to_string()).is_err());
}

#[test]
fn pedido_recusa_id_venda_invalido() {
    let ids = [
        String::new(),
        "a".repeat(65),
        "venda com espaco".to_owned(),
        "venda/slash".to_owned(),
        "venda@dominio".to_owned(),
        "venda\ntexto".to_owned(),
    ];
    for id in ids {
        let mut valor = pedido_json_completo();
        valor["id_venda"] = serde_json::json!(id);
        let erro = Pedido::parse_json(&valor.to_string()).expect_err("id invalido");
        assert!(erro.to_string().contains("id_venda"), "{erro}");
    }
}

#[test]
fn pedido_recusa_valor_fora_do_contrato() {
    for valor in ["0", "-1", "12.345", "1e2", "1,5", ".5", "10.", " 10.00"] {
        let mut json = pedido_json_completo();
        json["valor"] = serde_json::json!(valor);
        assert!(
            Pedido::parse_json(&json.to_string()).is_err(),
            "valor aceito: {valor:?}"
        );
    }
    let mut numero = pedido_json_completo();
    numero["valor"] = serde_json::json!(10.0);
    assert!(Pedido::parse_json(&numero.to_string()).is_err());
}

#[test]
fn pedido_recusa_competencia_inexistente_e_serie_fora_do_intervalo() {
    let mut competencia = pedido_json_completo();
    competencia["competencia"] = serde_json::json!("2025-02-29");
    assert!(Pedido::parse_json(&competencia.to_string()).is_err());
    let mut serie = pedido_json_completo();
    serie["serie"] = serde_json::json!(50_000);
    assert!(Pedido::parse_json(&serie.to_string()).is_err());
    let mut local = pedido_json_completo();
    local["local_prestacao"] = serde_json::json!("355030");
    assert!(Pedido::parse_json(&local.to_string()).is_err());
}

fn ibs_cbs_com(c_ind_op: Option<&str>) -> IbsCbs {
    IbsCbs {
        ind_final: Some(false),
        c_ind_op: c_ind_op.map(str::to_owned),
        tp_oper: None,
        ind_dest: 1,
        destinatario: Some(Destinatario {
            inscricao: InscricaoFederal::parse("12345678000195").expect("CNPJ sintético"),
            nome: "Destinatario Sintetico".to_owned(),
        }),
        cst: "000".to_owned(),
        c_class_trib: "000001".to_owned(),
    }
}

#[derive(Default)]
struct AssinanteContado {
    chamadas: std::cell::Cell<usize>,
}

impl Signer for AssinanteContado {
    fn certificado_der(&self) -> &[u8] {
        &[0x30, 0x82, 0x01, 0x00]
    }

    fn assinar_rsa_sha256(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        self.chamadas.set(self.chamadas.get() + 1);
        Ok(vec![0x30, 0x31, 0x32, 0x33])
    }
}

#[test]
fn dps_de_producao_sem_cindop_falha_antes_de_assinar() {
    let mut producao = dps(TpAmb::Producao);
    producao.ibs_cbs = Some(ibs_cbs_com(None));
    let assinante = AssinanteContado::default();
    let erro = producao
        .assinar(&assinante)
        .expect_err("cIndOp é obrigatório na produção");
    assert!(erro.to_string().contains("cIndOp"), "{erro}");
    assert_eq!(assinante.chamadas.get(), 0);
    let erro = producao.para_xml().expect_err("XML sem cIndOp");
    assert!(erro.to_string().contains("cIndOp"), "{erro}");
}

#[test]
fn contem_codigo_normaliza_espacos_e_exige_e0014_exato() {
    let rejeicao = Rejeicao {
        id_dps: None,
        status: 400,
        erros: vec![
            ErroFiscal {
                codigo: " E0014 ".to_owned(),
                descricao: "duplicada".to_owned(),
                complemento: None,
            },
            ErroFiscal {
                codigo: "E00140".to_owned(),
                descricao: "parecido".to_owned(),
                complemento: None,
            },
        ],
    };
    assert!(rejeicao.contem_codigo("E0014"));
    assert!(rejeicao.contem_codigo(" E0014 "));
    assert!(!rejeicao.contem_codigo("e0014"));
    assert!(!rejeicao.contem_codigo("E001"));
    let so_parecido = Rejeicao {
        id_dps: None,
        status: 409,
        erros: vec![ErroFiscal {
            codigo: "E0014X".to_owned(),
            descricao: "parecido".to_owned(),
            complemento: None,
        }],
    };
    assert!(!so_parecido.contem_codigo("E0014"));
}

#[cfg(feature = "fachada")]
mod dps_xml_pela_fachada {
    use super::*;
    use carimbar::vault::{ChaveMestra, Cofre};
    use carimbar::{Emissor, ErroEmissor, Journal};

    fn emissor<'a>(executor: &'a ExecutorFalso) -> Emissor<'a> {
        let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([7_u8; 32])))
            .expect("cofre em memória");
        let journal = Journal::em_memoria().expect("journal em memória");
        Emissor::novo(cofre, journal, empresa(), executor).expect("emissor")
    }

    #[test]
    fn dps_com_id_divergente_e_recusada() {
        let executor = ExecutorFalso::default();
        let mut emissor = emissor(&executor);
        let xml = dps(TpAmb::Homologacao).para_xml().expect("XML");
        let id = "DPS355030810000000100013600001000000000000001";
        let divergente = xml.replace(id, "DPS355030810000000100013600001000000000000002");
        assert_ne!(xml, divergente);
        let erro = emissor
            .preparar_nfse_xml(&divergente)
            .expect_err("Id divergente deve ser recusado");
        match erro {
            ErroEmissor::Nfse(ErroNfse::Campo { campo, .. }) => {
                assert_eq!(campo, "infDPS/@Id");
            }
            outro => panic!("esperava erro de campo em infDPS/@Id: {outro:?}"),
        }
    }

    #[test]
    fn dps_restrita_le_ibscbs_diretos_com_gibscbs_opcional() {
        let executor = ExecutorFalso::default();
        let mut emissor = emissor(&executor);
        let xml = include_str!("fixtures/dps_ibscbs_restrita_gibscbs.xml");
        let preparada = emissor
            .preparar_nfse_xml(xml)
            .expect("DPS restrita com CST e cClassTrib diretos");
        assert!(preparada.nova);
    }

    #[test]
    fn dps_com_dest_cnaonif_e_aceita() {
        let executor = ExecutorFalso::default();
        let mut emissor = emissor(&executor);
        let xml = include_str!("fixtures/dps_ibscbs_restrita_gibscbs_cnaonif.xml");
        let preparada = emissor.preparar_nfse_xml(xml).expect("dest/cNaoNIF aceito");
        assert!(preparada.nova);
    }
}
