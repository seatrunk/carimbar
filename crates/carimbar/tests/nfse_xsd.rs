//! Validação dos XMLs gerados contra os pacotes oficiais vendorizados.
//!
//! Esses testes não acessam a rede. Eles usam os XSD de produção restrita e de
//! produção já presentes em `schemas/`, com CNPJ e chave sintéticos.
//!
//! Só compila com a feature `xsd` ligada.

#![cfg(feature = "xsd")]

use carimbar::dsig::{ErroDsig, Signer};
use carimbar::nfse::{
    ChaveNfse, CodigoMunicipio, DataFiscal, DataHoraFiscal, Destinatario, Dps, EnderecoNacional,
    EventoCancelamento, IbsCbs, InscricaoFederal, LocalPrestacao, MotivoCancelamento, NumeroDps,
    OpSimplesNacional, Pedido, PerfilFiscalPedido, Pessoa, Prestador, RegimeApuracaoSimples,
    RegimeEspecialTributacao, RegimeTributario, SerieDps, Servico, ServicoPadraoPedido,
    TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores,
};
#[cfg(feature = "xsd")]
use carimbar::nfse::{ClienteSefin, Executor};
#[cfg(feature = "xsd")]
use carimbar::transport::{ErroEnvio, Requisicao, Resposta};
use carimbar::types::{Cnpj, Decimal, Dinheiro, TpAmb};
use std::path::{Path, PathBuf};

struct AssinanteFalso;

impl Signer for AssinanteFalso {
    fn certificado_der(&self) -> &[u8] {
        &[0x30, 0x82, 0x01, 0x00]
    }

    fn assinar_rsa_sha256(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        Ok(vec![0x30, 0x31, 0x32, 0x33])
    }
}

fn esquema(pacote: &str, arquivo: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas")
        .join(pacote)
        .join(arquivo)
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new("3550308").expect("município")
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
            inscricao: InscricaoFederal::parse("00000001000136").expect("CNPJ"),
            inscricao_municipal: None,
            nome: None,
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

fn dps_com_ibs_cbs(ambiente: TpAmb, c_ind_op: Option<&str>) -> Dps {
    let mut valor = dps(ambiente);
    valor.ibs_cbs = Some(IbsCbs {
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
    });
    valor
}

fn chave(ambiente: TpAmb) -> ChaveNfse {
    let valor = format!("{}{}{}", "355030", "00000001000136", "0".repeat(30));
    ChaveNfse::parse(&valor, ambiente).expect("chave sintética")
}

fn tomador_com_endereco_nacional() -> Pessoa {
    Pessoa {
        inscricao: InscricaoFederal::parse("52998224725").expect("CPF"),
        inscricao_municipal: Some("12345".to_owned()),
        nome: Some("Tomador Sintetico".to_owned()),
        endereco: Some(EnderecoNacional {
            municipio: municipio(),
            cep: "01001000".to_owned(),
            logradouro: "Rua A".to_owned(),
            numero: "100".to_owned(),
            complemento: Some("Sala 1".to_owned()),
            bairro: "Centro".to_owned(),
        }),
        email: Some("tomador@exemplo.com.br".to_owned()),
    }
}

fn evento(ambiente: TpAmb) -> EventoCancelamento {
    EventoCancelamento {
        ambiente,
        chave: chave(ambiente),
        autor: InscricaoFederal::parse("00000001000136").expect("CNPJ"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-08T11:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Erro na emissao da nota sintetica".to_owned(),
    }
}

#[test]
fn dps_de_homologacao_passa_no_xsd_restrito_sem_e_com_assinatura() {
    let schema = esquema("nfse_v1.01_20261020", "DPS_v1.01.xsd");
    let documento = dps(TpAmb::Homologacao).para_xml().expect("XML");
    carimbar::xml::xsd::validar(documento.as_bytes(), &schema).expect("DPS sem assinatura");
    let assinada = dps(TpAmb::Homologacao)
        .para_xml_assinado(&AssinanteFalso)
        .expect("assinada");
    carimbar::xml::xsd::validar(assinada.as_bytes(), &schema).expect("DPS assinada");
}

#[test]
fn dps_com_endereco_nacional_passa_no_xsd_das_duas_versoes() {
    let mut producao = dps(TpAmb::Producao);
    producao.tomador = Some(tomador_com_endereco_nacional());
    let xml = producao.para_xml().expect("XML de produção");
    let pos = |trecho: &str| xml.find(trecho).expect(trecho);
    assert!(
        pos("<end><endNac>") < pos("<email>tomador@exemplo.com.br</email>"),
        "end precisa vir antes de email: {xml}"
    );
    carimbar::xml::xsd::validar(
        xml.as_bytes(),
        esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd"),
    )
    .expect("endereço nacional na produção");

    let mut homologacao = dps(TpAmb::Homologacao);
    homologacao.tomador = Some(tomador_com_endereco_nacional());
    let xml = homologacao.para_xml().expect("XML de produção restrita");
    carimbar::xml::xsd::validar(
        xml.as_bytes(),
        esquema("nfse_v1.01_20261020", "DPS_v1.01.xsd"),
    )
    .expect("endereço nacional na produção restrita");
}

#[test]
fn dps_de_producao_passa_no_xsd_de_producao() {
    let schema = esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd");
    let documento = dps(TpAmb::Producao).para_xml().expect("XML");
    carimbar::xml::xsd::validar(documento.as_bytes(), &schema).expect("DPS de produção");
}

#[test]
fn dps_restrita_com_fin_nfse_nao_passa_no_xsd_de_producao() {
    let schema = esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd");
    let homologacao = dps(TpAmb::Homologacao).para_xml().expect("XML");
    carimbar::xml::xsd::validar(homologacao.as_bytes(), &schema)
        .expect_err("finNFSe não existe na produção");
}

#[test]
fn dps_com_ibs_cbs_passa_no_xsd_do_proprio_ambiente() {
    let restrito = esquema("nfse_v1.01_20261020", "DPS_v1.01.xsd");
    let producao = esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd");

    for c_ind_op in [Some("100301"), None] {
        let xml = dps_com_ibs_cbs(TpAmb::Homologacao, c_ind_op)
            .para_xml()
            .expect("XML restrito");
        assert!(
            !xml.contains("<IBSCBS><finNFSe>"),
            "finNFSe fica em infDPS na produção restrita: {xml}"
        );
        carimbar::xml::xsd::validar(xml.as_bytes(), &restrito)
            .expect("DPS restrita com IBS/CBS");
    }

    let xml = dps_com_ibs_cbs(TpAmb::Producao, Some("100301"))
        .para_xml()
        .expect("XML de produção");
    assert!(
        xml.contains("<IBSCBS><finNFSe>0</finNFSe>"),
        "finNFSe fica em IBSCBS na produção: {xml}"
    );
    assert!(
        xml.contains(
            "<valores><trib><gIBSCBS><CST>000</CST><cClassTrib>000001</cClassTrib></gIBSCBS></trib></valores>"
        ),
        "CST e cClassTrib ficam em gIBSCBS na produção: {xml}"
    );
    carimbar::xml::xsd::validar(xml.as_bytes(), &producao)
        .expect("DPS de produção com IBS/CBS");

    let fixtures = [
        ("nfse_v1.01_20260209", "dps_ibscbs_producao.xml"),
        ("nfse_v1.01_20260209", "dps_ibscbs_producao_cnaonif.xml"),
        ("nfse_v1.01_20261020", "dps_ibscbs_restrita.xml"),
        ("nfse_v1.01_20261020", "dps_ibscbs_restrita_sem_cindop.xml"),
        ("nfse_v1.01_20261020", "dps_ibscbs_restrita_gibscbs.xml"),
        (
            "nfse_v1.01_20261020",
            "dps_ibscbs_restrita_gibscbs_cnaonif.xml",
        ),
    ];
    for (pacote, arquivo) in fixtures {
        let caminho = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(arquivo);
        let xml = std::fs::read(&caminho).expect("fixture");
        carimbar::xml::xsd::validar(&xml, esquema(pacote, "DPS_v1.01.xsd"))
            .unwrap_or_else(|erro| panic!("{arquivo}: {erro}"));
    }
}

#[test]
fn dps_com_involucro_de_cst_trocado_falha_no_proprio_xsd() {
    let restrito = esquema("nfse_v1.01_20261020", "DPS_v1.01.xsd");
    let producao = esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd");
    let cst = "<CST>000</CST><cClassTrib>000001</cClassTrib>";
    let com_grupo = format!("<gIBSCBS>{cst}</gIBSCBS>");

    let xml_restrito = dps_com_ibs_cbs(TpAmb::Homologacao, Some("100301"))
        .para_xml()
        .expect("XML restrito");
    carimbar::xml::xsd::validar(xml_restrito.as_bytes(), &restrito).expect("restrita válida");
    let direto = format!("<trib>{cst}</trib>");
    assert!(xml_restrito.contains(&direto));
    let trocado = xml_restrito.replace(&direto, &format!("<trib>{com_grupo}</trib>"));
    assert_ne!(xml_restrito, trocado);
    carimbar::xml::xsd::validar(trocado.as_bytes(), &restrito)
        .expect_err("invólucro de produção não passa no XSD restrito");

    let xml_producao = dps_com_ibs_cbs(TpAmb::Producao, Some("100301"))
        .para_xml()
        .expect("XML de produção");
    carimbar::xml::xsd::validar(xml_producao.as_bytes(), &producao).expect("produção válida");
    let agrupado = format!("<trib>{com_grupo}</trib>");
    assert!(xml_producao.contains(&agrupado));
    let trocado = xml_producao.replace(&agrupado, &format!("<trib>{cst}</trib>"));
    assert_ne!(xml_producao, trocado);
    carimbar::xml::xsd::validar(trocado.as_bytes(), &producao)
        .expect_err("invólucro restrito não passa no XSD de produção");
}

#[test]
fn evento_de_homologacao_passa_no_xsd_de_producao_sem_e_com_assinatura() {
    // O pacote de produção restrita vendorizado em 2026-10-20 traz um padrão
    // estrito de `TSIdPedRegEvt` que não aceita o Id documentado
    // (`PRE` + chave + tipo) para CNPJs cujo terceiro dígito não é 1 ou 2.
    // O pacote de produção corrigiu o padrão para `PRE[0-9]{56}`; por isso a
    // validação estrutural do pedido é feita contra ele.
    let schema = esquema("nfse_v1.01_20260209", "pedRegEvento_v1.01.xsd");
    let documento = evento(TpAmb::Homologacao).para_xml().expect("XML");
    carimbar::xml::xsd::validar(documento.as_bytes(), &schema).expect("pedido sem assinatura");
    let assinado = evento(TpAmb::Homologacao)
        .para_xml_assinado(&AssinanteFalso)
        .expect("assinado");
    carimbar::xml::xsd::validar(assinado.as_bytes(), &schema).expect("pedido assinado");
}

#[cfg(feature = "xsd")]
struct ExecutorPanico;

#[cfg(feature = "xsd")]
impl Executor for ExecutorPanico {
    fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        panic!("o envio não deveria ocorrer quando o XSD falha");
    }
}

#[cfg(feature = "xsd")]
#[test]
fn cliente_valida_o_xml_antes_de_enviar() {
    let executor = ExecutorPanico;
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let esquema_producao = esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd");
    let erro = cliente
        .emitir_validando(&dps(TpAmb::Homologacao), &AssinanteFalso, &esquema_producao)
        .expect_err("finNFSe não existe no XSD de produção");
    assert!(matches!(erro, carimbar::nfse::ErroNfse::Xsd(_)));
}

const INSTANTE_PEDIDO: u64 = 1_794_142_800;

fn relogio_pedido() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(INSTANTE_PEDIDO)
}

fn perfil_xsd(mei: bool) -> PerfilFiscalPedido {
    if mei {
        PerfilFiscalPedido {
            razao_social: "Empresa Sintetica MEI".to_owned(),
            inscricao_municipal: None,
            email: None,
            municipio: "3550308".to_owned(),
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
    } else {
        PerfilFiscalPedido {
            razao_social: "Empresa Sintetica ME EPP".to_owned(),
            inscricao_municipal: Some("12345".to_owned()),
            email: Some("fiscal@exemplo.com.br".to_owned()),
            municipio: "3550308".to_owned(),
            op_simp_nac: OpSimplesNacional::MeEpp,
            reg_ap_trib_sn: Some(RegimeApuracaoSimples::SimplesNacional),
            reg_esp_trib: RegimeEspecialTributacao::Nenhum,
            p_tot_trib_sn: Some(Decimal::new(1_250, 2)),
            serie_padrao: 1,
            servico_padrao: None,
        }
    }
}

fn validar_pedido_nos_dois_xsd(
    esquema_restrito: &Path,
    esquema_producao: &Path,
    mei: bool,
    pedido: serde_json::Value,
) -> (String, String) {
    let empresa = Cnpj::parse("00000001000136").expect("CNPJ");
    let pedido = Pedido::parse_json(&pedido.to_string()).expect("pedido valido");
    let perfil = perfil_xsd(mei);
    let mut xmls = Vec::new();
    for (ambiente, schema) in [
        (TpAmb::Homologacao, esquema_restrito),
        (TpAmb::Producao, esquema_producao),
    ] {
        let dps = pedido
            .montar_dps(
                &empresa,
                &perfil,
                ambiente,
                NumeroDps::new(1).expect("numero"),
                relogio_pedido(),
            )
            .expect("DPS");
        dps.validar().expect("regras fiscais");
        assert_eq!(dps.dh_emi.to_string(), "2026-11-08T09:59:00-03:00");
        let xml = dps.para_xml().expect("XML");
        carimbar::xml::xsd::validar(xml.as_bytes(), schema).expect("XSD v1.01");
        xmls.push(xml);
    }
    let restrito = xmls.remove(0);
    let producao = xmls.remove(0);
    (restrito, producao)
}

#[test]
fn pedidos_validos_passam_no_xsd_nas_duas_versoes() {
    let restrito = esquema("nfse_v1.01_20261020", "DPS_v1.01.xsd");
    let producao = esquema("nfse_v1.01_20260209", "DPS_v1.01.xsd");
    let com_endereco = serde_json::json!({
        "id_venda": "venda-xsd-1",
        "servico": {"codigo": "010101", "descricao": "Consultoria sintetica"},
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
        }
    });
    let (xml_restrito, xml_producao) =
        validar_pedido_nos_dois_xsd(&restrito, &producao, false, com_endereco);
    for xml in [&xml_restrito, &xml_producao] {
        assert!(xml.contains("<opSimpNac>3</opSimpNac><regApTribSN>1</regApTribSN>"));
        assert!(xml.contains("<pTotTribSN>12.50</pTotTribSN>"));
        assert!(!xml.contains("<indTotTrib>"));
        assert!(xml.contains("<interm>"));
        let pos = |trecho: &str| xml.find(trecho).expect(trecho);
        assert!(pos("</end>") < pos("<email>tomador@exemplo.com.br</email>"));
    }

    let sem_endereco = serde_json::json!({
        "id_venda": "venda-xsd-2",
        "servico": {"codigo": "010101", "descricao": "Consultoria sintetica"},
        "valor": "10.00",
        "tomador": {
            "documento": "52998224725",
            "nome": "Tomador Sintetico",
            "email": "tomador@exemplo.com.br"
        }
    });
    let (xml_restrito, xml_producao) =
        validar_pedido_nos_dois_xsd(&restrito, &producao, false, sem_endereco);
    assert!(!xml_restrito.contains("<end>"));
    assert!(!xml_producao.contains("<end>"));

    let sem_tomador = serde_json::json!({
        "id_venda": "venda-xsd-3",
        "servico": {"codigo": "010101", "descricao": "Consultoria sintetica"},
        "valor": "10.00",
        "intermediario": {
            "documento": "12345678000195",
            "nome": "Intermediario Sintetico"
        }
    });
    let (xml_restrito, xml_producao) =
        validar_pedido_nos_dois_xsd(&restrito, &producao, false, sem_tomador);
    assert!(!xml_restrito.contains("<toma>"));
    assert!(xml_restrito.contains("<interm>"));
    assert!(!xml_producao.contains("<toma>"));
    assert!(xml_producao.contains("<interm>"));

    let mei = serde_json::json!({
        "id_venda": "venda-xsd-mei",
        "valor": "25.50"
    });
    let (xml_restrito, xml_producao) = validar_pedido_nos_dois_xsd(&restrito, &producao, true, mei);
    for xml in [&xml_restrito, &xml_producao] {
        assert!(xml.contains("<opSimpNac>2</opSimpNac>"));
        assert!(!xml.contains("<regApTribSN>"));
        assert!(!xml.contains("<pTotTribSN>"));
        assert!(xml.contains("<indTotTrib>0</indTotTrib>"));
    }
}
