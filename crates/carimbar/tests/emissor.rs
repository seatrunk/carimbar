//! Testes de integração da fachada com PKI sintética e transporte simulado.
//! Nada acessa SEFAZ, Sefin ou ADN.

use carimbar::nfse::{
    ChaveNfse, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, ErroNfse, Executor, IbsCbs,
    InscricaoFederal, LocalPrestacao, NumeroDps, Prestador, RegimeTributario, SerieDps, Servico,
    TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, ConfirmacaoProducao, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, Journal, KillSwitch, KillSwitchAmbiente, KillSwitchFixo,
    ResultadoNfse,
};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

const SENHA: &str = "senha-sintetica-123";
const CNPJ: &str = "00000001000136";
const MUNICIPIO: &str = "3550308";
const KEK: [u8; 32] = [7; 32];

struct Pki {
    pfx: Vec<u8>,
}

fn diretorio(nome: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("emissor-{nome}"));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

fn openssl(args: &[&str]) {
    let saida = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .output()
        .expect("openssl disponível no PATH");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn pki(nome: &str) -> Pki {
    let dir = diretorio(nome);
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx = dir.join("a1.p12");
    openssl(&[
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
        &format!("/CN=EMPRESA SINTETICA {nome}"),
        "-addext",
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
    ]);
    openssl(&[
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
    ]);
    Pki {
        pfx: std::fs::read(pfx).expect("lê pfx"),
    }
}

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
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

fn chave_sintetica(ambiente: TpAmb) -> ChaveNfse {
    ChaveNfse::parse(&format!("{}{}{}", "355030", CNPJ, "0".repeat(30)), ambiente).expect("chave")
}

fn resposta(status: u16, corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: corpo.into(),
    }
}

#[derive(Default)]
struct ExecutorFalso {
    respostas: Mutex<VecDeque<Result<Resposta, ErroEnvio>>>,
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorFalso {
    fn com(respostas: Vec<Result<Resposta, ErroEnvio>>) -> Self {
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
        self.respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .expect("resposta simulada disponível")
    }
}

fn nfse_autorizada() -> String {
    r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS35503080000000010001360000000000000000000000000"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>00000001000136</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="DPS355030810000000100013600001000000000000001"><tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>"#.to_owned()
}

fn corpo_autorizacao_com(xml: &str, ambiente: TpAmb) -> Vec<u8> {
    let id = dps(ambiente).id().expect("Id");
    serde_json::json!({
        "idDps": id.as_str(),
        "chaveAcesso": chave_sintetica(ambiente).as_str(),
        "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(xml).expect("comprime"),
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "alertas": []
    })
    .to_string()
    .into_bytes()
}

fn corpo_autorizacao(ambiente: TpAmb) -> Vec<u8> {
    let id = dps(ambiente).id().expect("Id");
    serde_json::json!({
        "idDps": id.as_str(),
        "chaveAcesso": chave_sintetica(ambiente).as_str(),
        "nfseXmlGZipB64": carimbar::nfse::comprimir_b64("<NFSe/>").expect("comprime"),
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "alertas": []
    })
    .to_string()
    .into_bytes()
}

fn corpo_dps(ambiente: TpAmb) -> Vec<u8> {
    let id = dps(ambiente).id().expect("Id");
    serde_json::json!({
        "idDps": id.as_str(),
        "chaveAcesso": chave_sintetica(ambiente).as_str()
    })
    .to_string()
    .into_bytes()
}

fn corpo_nfse(ambiente: TpAmb) -> Vec<u8> {
    serde_json::json!({
        "chaveAcesso": chave_sintetica(ambiente).as_str(),
        "nfseXmlGZipB64": carimbar::nfse::comprimir_b64("<NFSe/>").expect("comprime")
    })
    .to_string()
    .into_bytes()
}

fn cofre_com_certificado(empresa: &Cnpj, pki: &Pki) -> Cofre {
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(empresa, "a1", &pki.pfx, SENHA)
        .expect("importa A1");
    cofre
}

#[test]
fn preparar_nfse_xml_recusa_dps_invalida() {
    let pki = pki("xml-invalido");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::default();
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let xml = dps(TpAmb::Homologacao)
        .para_xml()
        .expect("xml")
        .replace("carimbar-0.0.2", "");
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.ver_aplic = String::new();
    let esperado = invalida.validar().expect_err("DPS inválida");

    let erro = emissor
        .preparar_nfse_xml(&xml)
        .expect_err("DPS inválida recusada");
    assert_eq!(erro.to_string(), format!("NFS-e: {esperado}"));
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );
    assert!(executor.pedidos().is_empty());
}

const IBSCBS_PRODUCAO: &str = "<IBSCBS><indFinal>1</indFinal><cIndOp>100301</cIndOp><indDest>1</indDest><dest><NIF>DE123456789</NIF><xNome>Destinatario Exterior</xNome></dest><valores><trib><gIBSCBS><CST>000</CST><cClassTrib>000001</cClassTrib></gIBSCBS></trib></valores></IBSCBS>";

fn dps_xml(ambiente: TpAmb) -> String {
    dps(ambiente).para_xml().expect("xml da DPS")
}

fn com_ibscbs_de_producao(xml: String) -> String {
    trocado(
        xml,
        "</valores></infDPS>",
        format!("</valores>{IBSCBS_PRODUCAO}</infDPS>"),
    )
}

fn trocado(xml: String, trecho: &str, substituto: impl AsRef<str>) -> String {
    assert!(xml.contains(trecho), "trecho ausente no XML: {trecho}");
    xml.replace(trecho, substituto.as_ref())
}

fn emissor_sem_rede<'a>(nome: &str, executor: &'a ExecutorFalso) -> (Emissor<'a>, Cnpj) {
    let empresa = empresa();
    let pki = pki(nome);
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let emissor = Emissor::novo(cofre, journal, empresa, executor).expect("emissor");
    (emissor, empresa)
}

fn prepara_pela_fachada(nome: &str, xml: &str) {
    let executor = ExecutorFalso::default();
    let (mut emissor, empresa) = emissor_sem_rede(nome, &executor);
    let preparada = emissor.preparar_nfse_xml(xml).expect("DPS válida");
    assert!(preparada.nova);
    assert_eq!(preparada.estado(), EstadoOperacao::Preparada);
    let operacao = emissor.journal().operacao(preparada.id()).expect("op");
    assert_eq!(operacao.xml_preparado, xml);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    assert!(executor.pedidos().is_empty());
}

fn recusa_pela_fachada(nome: &str, xml: &str) -> &'static str {
    let executor = ExecutorFalso::default();
    let (mut emissor, empresa) = emissor_sem_rede(nome, &executor);
    let erro = emissor.preparar_nfse_xml(xml).expect_err("DPS inválida");
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );
    assert!(executor.pedidos().is_empty());
    match erro {
        ErroEmissor::Nfse(ErroNfse::Campo { campo, .. }) => campo,
        outro => panic!("esperava erro de campo: {outro}"),
    }
}

#[test]
fn preparar_nfse_xml_aceita_tomador_com_nif() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<serv>",
        "<toma><NIF>DE123456789</NIF><xNome>Tomador Exterior</xNome></toma><serv>",
    );
    prepara_pela_fachada("xml-toma-nif", &xml);
}

#[test]
fn preparar_nfse_xml_aceita_tomador_com_motivo_de_nao_informar_nif() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<serv>",
        "<toma><cNaoNIF>2</cNaoNIF><xNome>Tomador Sem NIF</xNome></toma><serv>",
    );
    prepara_pela_fachada("xml-toma-cnaonif", &xml);
}

#[test]
fn preparar_nfse_xml_aceita_total_de_tributos_em_valor() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<totTrib><indTotTrib>0</indTotTrib></totTrib>",
        "<totTrib><vTotTrib><vTotTribFed>1.00</vTotTribFed><vTotTribEst>0.00</vTotTribEst><vTotTribMun>0.50</vTotTribMun></vTotTrib></totTrib>",
    );
    prepara_pela_fachada("xml-tottrib-valor", &xml);
}

#[test]
fn preparar_nfse_xml_aceita_total_de_tributos_em_percentual() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<totTrib><indTotTrib>0</indTotTrib></totTrib>",
        "<totTrib><pTotTrib><pTotTribFed>1.00</pTotTribFed><pTotTribEst>0.00</pTotTribEst><pTotTribMun>0.50</pTotTribMun></pTotTrib></totTrib>",
    );
    prepara_pela_fachada("xml-tottrib-percentual", &xml);
}

#[test]
fn preparar_nfse_xml_aceita_ibscbs_do_leiaute_de_producao() {
    let xml = com_ibscbs_de_producao(dps_xml(TpAmb::Homologacao));
    prepara_pela_fachada("xml-ibscbs-producao", &xml);
}

#[test]
fn preparar_nfse_xml_recusa_codigo_de_tributacao_com_espacos() {
    let executor = ExecutorFalso::default();
    let (mut emissor, empresa) = emissor_sem_rede("xml-ctribnac-espacos", &executor);
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.servico.codigo_tributacao_nacional = " 010101 ".to_owned();
    let esperado = invalida.validar().expect_err("DPS inválida");
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<cTribNac>010101</cTribNac>",
        "<cTribNac> 010101 </cTribNac>",
    );
    let erro = emissor
        .preparar_nfse_xml(&xml)
        .expect_err("código com espaços");
    assert_eq!(erro.to_string(), format!("NFS-e: {esperado}"));
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn preparar_nfse_xml_recusa_indicador_de_consumo_pessoal_invalido() {
    let xml = trocado(
        com_ibscbs_de_producao(dps_xml(TpAmb::Homologacao)),
        "<indFinal>1</indFinal>",
        "<indFinal>7</indFinal>",
    );
    assert_eq!(recusa_pela_fachada("xml-indfinal", &xml), "IBSCBS/indFinal");
}

#[test]
fn preparar_nfse_xml_recusa_indicador_de_total_de_tributos_invalido() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<indTotTrib>0</indTotTrib>",
        "<indTotTrib>9</indTotTrib>",
    );
    assert_eq!(
        recusa_pela_fachada("xml-indtottrib", &xml),
        "valores/trib/totTrib/indTotTrib"
    );
}

const TOTAL_TRIBUTOS_VALOR: &str = "<totTrib><vTotTrib><vTotTribFed>1.00</vTotTribFed><vTotTribEst>0.50</vTotTribEst><vTotTribMun>0.25</vTotTribMun></vTotTrib></totTrib>";
const TOTAL_TRIBUTOS_PERCENTUAL: &str = "<totTrib><pTotTrib><pTotTribFed>1.50</pTotTribFed><pTotTribEst>0.50</pTotTribEst><pTotTribMun>0.25</pTotTribMun></pTotTrib></totTrib>";
const IND_TOT_TRIB: &str = "<totTrib><indTotTrib>0</indTotTrib></totTrib>";

fn dps_nao_optante(total_tributos: &str) -> String {
    trocado(
        trocado(
            dps_xml(TpAmb::Homologacao),
            "<opSimpNac>2</opSimpNac>",
            "<opSimpNac>1</opSimpNac>",
        ),
        IND_TOT_TRIB,
        total_tributos,
    )
}

fn recusa_com_codigo(nome: &str, xml: &str, codigo: &str) {
    let executor = ExecutorFalso::default();
    let (mut emissor, empresa) = emissor_sem_rede(nome, &executor);
    let erro = emissor.preparar_nfse_xml(xml).expect_err("DPS inválida");
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );
    assert!(executor.pedidos().is_empty());
    let mensagem = erro.to_string();
    assert!(
        mensagem.contains(codigo),
        "mensagem sem o código {codigo}: {mensagem}"
    );
}

#[test]
fn preparar_nfse_xml_recusa_serie_zero_com_e0010() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<serie>1</serie>",
        "<serie>0</serie>",
    );
    recusa_com_codigo("xml-serie-zero", &xml, "E0010");
}

#[test]
fn preparar_nfse_xml_recusa_serie_acima_do_limite_com_e0010() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<serie>1</serie>",
        "<serie>50000</serie>",
    );
    recusa_com_codigo("xml-serie-limite", &xml, "E0010");
}

#[test]
fn preparar_nfse_xml_recusa_mei_com_total_do_simples_com_e0710() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        IND_TOT_TRIB,
        "<totTrib><pTotTribSN>1.50</pTotTribSN></totTrib>",
    );
    recusa_com_codigo("xml-e0710", &xml, "E0710");
}

#[test]
fn preparar_nfse_xml_recusa_me_epp_com_indicador_com_e0712() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<opSimpNac>2</opSimpNac>",
        "<opSimpNac>3</opSimpNac>",
    );
    recusa_com_codigo("xml-e0712", &xml, "E0712");
}

#[test]
fn preparar_nfse_xml_recusa_nao_optante_com_total_do_simples_com_e0713() {
    let indicador = trocado(
        dps_xml(TpAmb::Homologacao),
        "<opSimpNac>2</opSimpNac>",
        "<opSimpNac>1</opSimpNac>",
    );
    recusa_com_codigo("xml-e0713-indicador", &indicador, "E0713");
    let percentual = trocado(
        indicador,
        "<indTotTrib>0</indTotTrib>",
        "<pTotTribSN>1.50</pTotTribSN>",
    );
    recusa_com_codigo("xml-e0713-percentual", &percentual, "E0713");
}

#[test]
fn preparar_nfse_xml_recusa_email_invalido_do_prestador_com_e0148() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<xNome>Empresa Sintetica</xNome>",
        "<xNome>Empresa Sintetica</xNome><email>empresa.invalida</email>",
    );
    recusa_com_codigo("xml-e0148", &xml, "E0148");
}

#[test]
fn preparar_nfse_xml_recusa_email_invalido_do_tomador_com_e0247() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<serv>",
        "<toma><CPF>52998224725</CPF><xNome>Tomador</xNome><email>tomador.invalido</email></toma><serv>",
    );
    recusa_com_codigo("xml-e0247", &xml, "E0247");
}

#[test]
fn preparar_nfse_xml_recusa_email_invalido_do_intermediario_com_e0300() {
    let xml = trocado(
        dps_xml(TpAmb::Homologacao),
        "<serv>",
        "<interm><CPF>52998224725</CPF><xNome>Intermediario</xNome><email>interm.invalido</email></interm><serv>",
    );
    recusa_com_codigo("xml-e0300", &xml, "E0300");
}

#[test]
fn preparar_nfse_xml_aceita_nao_optante_com_total_de_tributos_em_valor() {
    prepara_pela_fachada(
        "xml-tottrib-valor-nao-optante",
        &dps_nao_optante(TOTAL_TRIBUTOS_VALOR),
    );
}

#[test]
fn preparar_nfse_xml_aceita_nao_optante_com_total_de_tributos_em_percentual() {
    prepara_pela_fachada(
        "xml-tottrib-percentual-nao-optante",
        &dps_nao_optante(TOTAL_TRIBUTOS_PERCENTUAL),
    );
}

#[test]
#[cfg(feature = "xsd")]
fn dps_de_nao_optante_passa_no_xsd_com_total_de_tributos_em_valor_e_em_percentual() {
    let esquema = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/nfse_v1.01_20261020/DPS_v1.01.xsd");
    for (nome, total_tributos) in [
        ("valor", TOTAL_TRIBUTOS_VALOR),
        ("percentual", TOTAL_TRIBUTOS_PERCENTUAL),
    ] {
        let xml = dps_nao_optante(total_tributos);
        prepara_pela_fachada(&format!("xml-xsd-tottrib-{nome}"), &xml);
        carimbar::xml::xsd::validar(xml.as_bytes(), &esquema).expect("não optante passa no XSD");
    }
}

#[test]
fn preparar_nfse_xml_recusa_ibs_cbs_sem_destinatario() {
    let executor = ExecutorFalso::default();
    let (mut emissor, empresa) = emissor_sem_rede("xml-ibscbs-sem-dest", &executor);
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.ibs_cbs = Some(IbsCbs {
        ind_final: Some(true),
        c_ind_op: Some("100301".to_owned()),
        tp_oper: None,
        ind_dest: 1,
        destinatario: None,
        cst: "000".to_owned(),
        c_class_trib: "000001".to_owned(),
    });
    let esperado = invalida.validar().expect_err("DPS inválida");
    let xml = trocado(
        com_ibscbs_de_producao(dps_xml(TpAmb::Homologacao)),
        "<dest><NIF>DE123456789</NIF><xNome>Destinatario Exterior</xNome></dest>",
        "",
    );

    let erro = emissor
        .preparar_nfse_xml(&xml)
        .expect_err("IBSCBS sem destinatário");
    assert_eq!(erro.to_string(), format!("NFS-e: {esperado}"));
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn preparar_nfse_xml_recusa_dest_sem_identificacao() {
    let xml = trocado(
        com_ibscbs_de_producao(dps_xml(TpAmb::Homologacao)),
        "<dest><NIF>DE123456789</NIF><xNome>Destinatario Exterior</xNome></dest>",
        "<dest><xNome>Destinatario Exterior</xNome></dest>",
    );
    assert_eq!(
        recusa_pela_fachada("xml-dest-sem-identificacao", &xml),
        "IBSCBS/dest/CNPJ"
    );
}

#[test]
fn fluxo_completo_persiste_autorizacao_e_nao_reenvia() {
    let pki = pki("fluxo");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor
        .executar_nfse(&dps(TpAmb::Homologacao))
        .expect("emissão");
    let ResultadoNfse::Autorizada {
        operacao,
        chave,
        xml_nfse,
    } = resultado
    else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(chave.as_str(), chave_sintetica(TpAmb::Homologacao).as_str());
    assert_eq!(xml_nfse, "<NFSe/>");
    assert_eq!(
        emissor.journal().operacao(operacao).expect("op").estado,
        EstadoOperacao::Autorizada
    );
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    assert_eq!(executor.pedidos().len(), 1);

    let repetido = emissor.confirmar_nfse(operacao).expect("repetição");
    assert!(matches!(repetido, ResultadoNfse::Autorizada { .. }));
    assert_eq!(executor.pedidos().len(), 1, "não pode haver segundo envio");
}

#[test]
fn preparacao_repetida_devolve_a_mesma_operacao_e_conteudo_diferente_conflita() {
    let pki = pki("idempotencia");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::default();
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let primeira = emissor
        .preparar_nfse(&dps(TpAmb::Homologacao))
        .expect("prepara");
    let segunda = emissor
        .preparar_nfse(&dps(TpAmb::Homologacao))
        .expect("repete");
    assert!(!segunda.nova);
    assert_eq!(primeira.id(), segunda.id());

    let mut divergente = dps(TpAmb::Homologacao);
    divergente.valores.valor_servico = "99.00".parse::<Dinheiro>().expect("valor");
    let erro = emissor
        .preparar_nfse(&divergente)
        .expect_err("conflito de conteúdo");
    assert!(matches!(
        erro,
        carimbar::ErroEmissor::ConflitoIdempotencia { .. }
    ));
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
}

#[test]
fn reinicio_reabre_operacao_autorizada_sem_rede() {
    let pki = pki("reinicio");
    let dir = diretorio("reinicio-arquivos");
    let cofre_path = dir.join("cofre.db");
    let journal_path = dir.join("journal.db");
    let empresa = empresa();
    let _ = std::fs::remove_file(&cofre_path);
    let _ = std::fs::remove_file(&journal_path);

    let mut cofre = Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pki.pfx, SENHA)
        .expect("importa");
    let journal = Journal::abrir(&journal_path).expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let resultado = emissor
        .executar_nfse(&dps(TpAmb::Homologacao))
        .expect("emissão");
    let ResultadoNfse::Autorizada { operacao, .. } = resultado else {
        panic!("esperava autorização");
    };
    drop(emissor);

    let cofre =
        Cofre::abrir(&cofre_path, Box::new(ChaveMestra::de_bytes(KEK))).expect("reabre cofre");
    let journal = Journal::abrir(&journal_path).expect("reabre journal");
    let sem_rede = ExecutorFalso::default();
    let mut reaberto = Emissor::novo(cofre, journal, empresa, &sem_rede).expect("emissor");
    let retomado = reaberto.confirmar_nfse(operacao).expect("retoma");
    assert!(matches!(retomado, ResultadoNfse::Autorizada { .. }));
    assert!(sem_rede.pedidos().is_empty());
}

#[test]
fn resultado_desconhecido_reconcilia_antes_de_qualquer_reenvio() {
    let pki = pki("desconhecido");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Ok(resposta(200, corpo_dps(TpAmb::Homologacao))),
        Ok(resposta(200, corpo_nfse(TpAmb::Homologacao))),
    ]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor
        .executar_nfse(&dps(TpAmb::Homologacao))
        .expect("emissão");
    let ResultadoNfse::Desconhecido { operacao, .. } = resultado else {
        panic!("esperava desconhecido: {resultado:?}");
    };
    assert_eq!(
        emissor.journal().operacao(operacao).expect("op").estado,
        EstadoOperacao::Desconhecida
    );

    let reconciliado = emissor.reconciliar_nfse(operacao).expect("reconcilia");
    assert!(matches!(reconciliado, ResultadoNfse::Autorizada { .. }));
    assert_eq!(
        emissor.journal().operacao(operacao).expect("op").estado,
        EstadoOperacao::Autorizada
    );
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 3, "uma emissão e duas consultas");
    assert!(pedidos[0].url.ends_with("/nfse"));
    assert!(pedidos[1].url.contains("/dps/"));
    assert!(pedidos[2].url.contains("/nfse/"));

    assert!(matches!(
        emissor.confirmar_nfse(operacao).expect("repetição"),
        ResultadoNfse::Autorizada { .. }
    ));
    assert_eq!(executor.pedidos().len(), 3);
}

struct KillSwitchTeste(Arc<AtomicBool>);

impl KillSwitch for KillSwitchTeste {
    fn producao_permitida(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn producao_exige_promocao_e_respeita_o_kill_switch() {
    let pki = pki("producao");
    let empresa = empresa();
    let cnpj = empresa;
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let liberado = Arc::new(AtomicBool::new(true));
    let executor = ExecutorFalso::com(vec![Ok(resposta(201, corpo_autorizacao(TpAmb::Producao)))]);
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchTeste(liberado.clone())),
    )
    .expect("emissor");

    emissor
        .promover_producao(ConfirmacaoProducao::new(cnpj), "a1")
        .expect("promove");
    let preparada = emissor
        .preparar_nfse(&dps(TpAmb::Producao))
        .expect("prepara produção");
    liberado.store(false, Ordering::SeqCst);
    let erro = emissor
        .confirmar_nfse(preparada.id())
        .expect_err("kill switch");
    assert!(matches!(erro, carimbar::ErroEmissor::ProducaoBloqueada));
    assert!(executor.pedidos().is_empty());
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("op")
            .estado,
        EstadoOperacao::Preparada
    );
}

#[test]
fn kill_switch_ambiente_le_a_variavel_de_ambiente() {
    // O workspace proíbe `unsafe`, então não mutamos o ambiente no teste. A
    // cobertura dos valores fica na função pura; aqui confirmamos que a leitura
    // via trait respeita o contrato com o valor atual do processo.
    let atual = std::env::var("CARIMBAR_PRODUCAO").ok();
    let esperado = atual.as_deref().is_some_and(|valor| valor.trim() == "1");
    assert_eq!(KillSwitchAmbiente.producao_permitida(), esperado);
}

#[test]
fn confirmacao_de_producao_fica_vinculada_ao_cnpj() {
    let pki = pki("cnpj-divergente");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::default();
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor");
    let outro = Cnpj::parse("12345678000195").expect("CNPJ sintético");
    let erro = emissor
        .promover_producao(ConfirmacaoProducao::new(outro), "a1")
        .expect_err("CNPJ divergente");
    assert!(matches!(
        erro,
        carimbar::ErroEmissor::ConfirmacaoDivergente(_)
    ));
}

#[test]
fn gera_danfse_apenas_de_operacao_autorizada() {
    let pki = pki("danfse");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao_com(&nfse_autorizada(), TpAmb::Homologacao),
    ))]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let resultado = emissor
        .executar_nfse(&dps(TpAmb::Homologacao))
        .expect("emissão");
    let ResultadoNfse::Autorizada { operacao, .. } = resultado else {
        panic!("esperava autorização");
    };
    let pdf = emissor.gerar_danfse(operacao).expect("DANFSe");
    assert!(pdf.starts_with(b"%PDF"));
}
