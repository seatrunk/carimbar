//! Testes de integração da fachada com PKI sintética e transporte simulado.
//! Nada acessa SEFAZ, Sefin ou ADN.

use carimbar::cert::CertificadoA1;
use carimbar::diagnostico::{
    CHAVE_ADN, CHAVE_AMBIENTE, CHAVE_CERTIFICADO, CHAVE_COFRE, CHAVE_CONVENIO, CHAVE_PERFIL,
    CHAVE_SEFIN, StatusVerificacao, avaliar_certificado,
};
use carimbar::dsig::{ErroDsig, NS_DSIG};
use carimbar::nfse::{
    ChaveNfse, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, ErroFiscal, ErroNfse,
    EventoCancelamento, Executor, IbsCbs, InscricaoFederal, LocalPrestacao, MotivoCancelamento,
    NS_NFSE, NumeroDps, Prestador, RegimeTributario, SerieDps, Servico, TipoEmitente,
    TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores,
};
use carimbar::transport::{
    ErroEnvio, ErroTransporte, Requisicao, Resposta, ResultadoSonda, SondaMtls,
};
use carimbar::types::{Cnpj, ConfirmacaoProducao, Dinheiro, TpAmb};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional as OpSimplesVault, PerfilEmpresa,
    RegimeApuracaoSimples as RegimeApuracaoVault, RegimeEspecialTributacao as RegimeEspecialVault,
    ServicoPadrao,
};
use carimbar::xml::{Documento, No};
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, EstadoTentativa, Journal, KillSwitch, KillSwitchAmbiente,
    KillSwitchFixo, ResultadoNfse,
};
use std::collections::VecDeque;
use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

const SENHA: &str = "senha-sintetica-123";
const CNPJ: &str = "00000001000136";
const CNPJ_OUTRO: &str = "00000002000180";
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
    pki_de(nome, CNPJ)
}

fn pki_de(nome: &str, cnpj: &str) -> Pki {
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
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj}"),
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

fn pfx_expirado(nome: &str) -> Vec<u8> {
    let dir = diretorio(nome);
    let chave = dir.join("chave-exp.key");
    let csr = dir.join("cert-exp.csr");
    let cert = dir.join("cert-exp.pem");
    let pfx = dir.join("a1-exp.p12");
    let ca_chave = dir.join("ca-exp.key");
    let ca_cert = dir.join("ca-exp.pem");
    let config = dir.join("ca-exp.cnf");
    let index = dir.join("index-exp.txt");
    let serial = dir.join("serial-exp");
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        chave.to_str().expect("utf-8"),
    ]);
    openssl(&[
        "req",
        "-new",
        "-key",
        chave.to_str().expect("utf-8"),
        "-out",
        csr.to_str().expect("utf-8"),
        "-subj",
        &format!("/CN=EMPRESA SINTETICA {nome}"),
        "-addext",
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
    ]);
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
        ca_chave.to_str().expect("utf-8"),
        "-out",
        ca_cert.to_str().expect("utf-8"),
        "-subj",
        "/CN=CA SINTETICA EXPIRADA",
    ]);
    std::fs::write(&index, "").expect("index da CA");
    std::fs::write(&serial, "01\n").expect("serial da CA");
    std::fs::write(
        &config,
        format!(
            concat!(
                "[ca]\n",
                "default_ca = CA\n",
                "[CA]\n",
                "database = {}\n",
                "new_certs_dir = {}\n",
                "serial = {}\n",
                "private_key = {}\n",
                "certificate = {}\n",
                "default_md = sha256\n",
                "policy = policy_any\n",
                "x509_extensions = ext\n",
                "[policy_any]\n",
                "commonName = supplied\n",
                "[ext]\n",
                "basicConstraints = CA:FALSE\n",
                "keyUsage = critical,digitalSignature,keyEncipherment\n",
                "subjectAltName = otherName:2.16.76.1.3.3;UTF8:{}\n"
            ),
            index.to_str().expect("utf-8"),
            dir.to_str().expect("utf-8"),
            serial.to_str().expect("utf-8"),
            ca_chave.to_str().expect("utf-8"),
            ca_cert.to_str().expect("utf-8"),
            CNPJ
        ),
    )
    .expect("config da CA");
    openssl(&[
        "ca",
        "-batch",
        "-notext",
        "-config",
        config.to_str().expect("utf-8"),
        "-in",
        csr.to_str().expect("utf-8"),
        "-out",
        cert.to_str().expect("utf-8"),
        "-startdate",
        "20200101000000Z",
        "-enddate",
        "20200201000000Z",
        "-md",
        "sha256",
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
    std::fs::read(pfx).expect("lê pfx expirado")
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
    let valor = format!(
        "{}{}{}{}{}",
        MUNICIPIO,
        ambiente.codigo(),
        "2",
        CNPJ,
        "0".repeat(27)
    );
    ChaveNfse::parse(&valor, ambiente).expect("chave")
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

    fn empilhar(&self, respostas: Vec<Result<Resposta, ErroEnvio>>) {
        self.respostas.lock().expect("respostas").extend(respostas);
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
    r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS35503080000000010001360000000000000000000000000"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>00000001000136</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="DPS355030820000000100013600001000000000000001"><tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>"#.to_owned()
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
    corpo_dps_para(id.as_str(), ambiente)
}

fn corpo_dps_para(id_dps: &str, ambiente: TpAmb) -> Vec<u8> {
    serde_json::json!({
        "idDps": id_dps,
        "chaveAcesso": chave_sintetica(ambiente).as_str()
    })
    .to_string()
    .into_bytes()
}

fn nfse_com_dps(xml_dps: &str, chave: &ChaveNfse) -> String {
    let corpo = xml_dps
        .split_once("?>")
        .map(|(_, resto)| resto.trim())
        .unwrap_or(xml_dps.trim());
    format!(
        "<NFSe xmlns=\"http://www.sped.fazenda.gov.br/nfse\" versao=\"1.01\"><infNFSe Id=\"NFS{}\"><nNFSe>1</nNFSe><cStat>100</cStat><dhProc>2026-11-08T10:00:01-03:00</dhProc><emit><CNPJ>{}</CNPJ></emit>{}</infNFSe></NFSe>",
        chave.as_str(),
        CNPJ,
        corpo
    )
}

fn corpo_nfse_para(xml_dps: &str, ambiente: TpAmb) -> Vec<u8> {
    let xml = nfse_com_dps(xml_dps, &chave_sintetica(ambiente));
    serde_json::json!({
        "chaveAcesso": chave_sintetica(ambiente).as_str(),
        "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(&xml).expect("comprime")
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
    let original = dps(TpAmb::Homologacao);
    let xml = original.para_xml().expect("xml");
    let executor = ExecutorFalso::com(vec![
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Ok(resposta(200, corpo_dps(TpAmb::Homologacao))),
        Ok(resposta(200, corpo_nfse_para(&xml, TpAmb::Homologacao))),
    ]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_relogio(relogio_pedido());

    let resultado = emissor.executar_nfse(&original).expect("emissão");
    let ResultadoNfse::Desconhecido { operacao, .. } = resultado else {
        panic!("esperava desconhecido: {resultado:?}");
    };
    assert_eq!(
        emissor.journal().operacao(operacao).expect("op").estado,
        EstadoOperacao::Desconhecida
    );
    let antes_do_prazo = emissor.reconciliar_nfse(operacao);
    assert!(matches!(
        antes_do_prazo,
        Err(ErroEmissor::EmAndamento(id)) if id == operacao
    ));
    assert_eq!(executor.pedidos().len(), 1);

    emissor = emissor.com_relogio(relogio_pedido() + Duration::from_secs(300));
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

#[test]
fn confirmar_nfse_recusa_assinatura_com_id_divergente() {
    let pki = pki("assinatura-id-divergente");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let certificado = cofre.certificado(&empresa, "a1").expect("certificado");
    let original = dps(TpAmb::Homologacao);
    let xml = original
        .para_xml_assinado(&certificado)
        .expect("assina DPS");
    let mut outra = original.clone();
    outra.numero = NumeroDps::new(2).expect("número");
    let chave_outra = outra.id().expect("id");
    let mut journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfse,
            chave_outra.as_str(),
            &carimbar::hash_conteudo(&xml),
            &xml,
        )
        .expect("cria operação");
    let executor = ExecutorFalso::default();
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let erro = emissor
        .confirmar_nfse(operacao.id)
        .expect_err("assinatura de outra DPS deve ser recusada");
    assert!(matches!(
        erro,
        ErroEmissor::Divergencia {
            campo: "assinatura da DPS"
        }
    ));
    assert_eq!(
        emissor.journal().operacao(operacao.id).expect("op").estado,
        EstadoOperacao::Preparada
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn confirmar_nfse_recusa_assinatura_de_outro_certificado() {
    let pki_emissor = pki("emissor-assinatura");
    let pki_outro = pki("outro-assinatura");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki_emissor);
    let outro = CertificadoA1::abrir(&pki_outro.pfx, SENHA, &empresa).expect("A1 de outro");
    let xml = dps(TpAmb::Homologacao)
        .para_xml_assinado(&outro)
        .expect("assina DPS");
    let executor = ExecutorFalso::default();
    let journal = Journal::em_memoria().expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfse_xml(&xml).expect("prepara DPS");
    let erro = emissor
        .confirmar_nfse(preparada.id())
        .expect_err("certificado de outro A1 deve ser recusado");
    assert!(matches!(erro, ErroEmissor::CertificadoDeOutraEmpresa));
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("op")
            .estado,
        EstadoOperacao::Preparada
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn confirmar_nfse_recupera_estado_apos_corrida_na_reivindicacao() {
    for (nome, estado, detalhe) in [
        ("autorizada", "autorizada", None),
        ("rejeitada", "rejeitada", Some("539: rejeitada")),
    ] {
        let dir = diretorio(&format!("corrida-confirmar-nfse-{nome}"));
        let caminho = dir.join("journal.db");
        let _ = std::fs::remove_file(&caminho);
        let pki = pki(&format!("corrida-confirmar-nfse-{nome}"));
        let empresa = empresa();
        let cofre = cofre_com_certificado(&empresa, &pki);
        let journal = Journal::abrir(&caminho).expect("journal");
        let executor = ExecutorFalso::default();
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_nfse(&dps(TpAmb::Homologacao))
            .expect("prepara DPS");
        let id = preparada.id();
        let chave = chave_sintetica(TpAmb::Homologacao);
        let atualizacao = match detalhe {
            Some(erro) => format!("estado = '{estado}', erro = '{erro}'"),
            None => format!(
                "estado = '{estado}', chave_nfse = '{}', xml_retorno = '<NFSe/>', protocolo = '135', erro = NULL",
                chave.as_str()
            ),
        };
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(&format!(
            "CREATE TRIGGER corrida BEFORE UPDATE OF estado ON operacoes
             WHEN NEW.estado = 'enviada'
             BEGIN
               UPDATE operacoes SET {atualizacao} WHERE id = OLD.id;
               SELECT RAISE(IGNORE);
             END;"
        ))
        .expect("trigger de corrida");
        drop(conn);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        match detalhe {
            Some(erro) => match resultado {
                ResultadoNfse::Rejeitada {
                    operacao, detalhe, ..
                } => {
                    assert_eq!(operacao, id);
                    assert_eq!(detalhe, erro);
                }
                outro => panic!("esperava rejeição recuperada: {outro:?}"),
            },
            None => match resultado {
                ResultadoNfse::Autorizada { operacao, .. } => assert_eq!(operacao, id),
                outro => panic!("esperava autorização recuperada: {outro:?}"),
            },
        }
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado.as_str(),
            estado
        );
        assert!(executor.pedidos().is_empty());
    }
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

const INSTANTE_PEDIDO: u64 = 1_794_142_800;

fn relogio_pedido() -> std::time::SystemTime {
    std::time::UNIX_EPOCH + std::time::Duration::from_secs(INSTANTE_PEDIDO)
}

fn perfil_pedido_epp() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica ME EPP".to_owned(),
        inscricao_municipal: Some("12345".to_owned()),
        email: Some("fiscal@exemplo.com.br".to_owned()),
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesVault::MeEpp,
        reg_ap_trib_sn: Some(RegimeApuracaoVault::SimplesNacional),
        reg_esp_trib: RegimeEspecialVault::Nenhum,
        p_tot_trib_sn: Some(
            "12.50"
                .parse::<carimbar::types::Decimal>()
                .expect("decimal"),
        ),
        serie_padrao: 1,
        servico_padrao: None,
    }
}

fn cofre_com_perfil(empresa: &Cnpj, pki: &Pki) -> Cofre {
    let mut cofre = cofre_com_certificado(empresa, pki);
    cofre
        .configurar_empresa(empresa, &perfil_pedido_epp())
        .expect("configura perfil");
    cofre
}

fn emissor_pedido<'a>(nome: &str, executor: &'a ExecutorFalso) -> (Emissor<'a>, Cnpj) {
    let empresa = empresa();
    let pki = pki(nome);
    let cofre = cofre_com_perfil(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let emissor = Emissor::novo(cofre, journal, empresa, executor)
        .expect("emissor")
        .com_relogio(relogio_pedido());
    (emissor, empresa)
}

fn pedido_json(id_venda: &str) -> serde_json::Value {
    serde_json::json!({
        "id_venda": id_venda,
        "servico": {
            "codigo": "010101",
            "descricao": "Consultoria sintetica"
        },
        "valor": "10.00",
        "tomador": {
            "documento": "52998224725",
            "nome": "Tomador Sintetico",
            "email": "tomador@exemplo.com.br"
        }
    })
}

fn corpo_rejeicao() -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS-velho",
        "erros": [{
            "codigo": "E0001",
            "descricao": "DPS invalida",
            "complemento": "campo X"
        }]
    })
    .to_string()
    .into_bytes()
}

fn corpo_e0014(id_dps: &str) -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": id_dps,
        "erros": [{
            "codigo": "E0014",
            "descricao": "Numero da DPS ja utilizado",
            "complemento": "reserve outro numero"
        }]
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

fn evento() -> EventoCancelamento {
    EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        chave: chave_sintetica(TpAmb::Homologacao),
        autor: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-08T11:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Erro na emissao da nota sintetica".to_owned(),
    }
}

fn conferir_namespaces_da_assinatura_nfse(documento: &Documento, caminho: &[usize]) {
    assert_eq!(
        documento.namespace_do_elemento(caminho).as_deref(),
        Some(NS_DSIG)
    );
    let elemento = documento.elemento_em(caminho).expect("elemento");
    assert_eq!(
        elemento.nome().prefixo(),
        None,
        "elemento XMLDSig com prefixo: {}",
        elemento.nome().qualificado()
    );
    for (indice, filho) in elemento.filhos().iter().enumerate() {
        if matches!(filho, No::Elemento(_)) {
            let mut filho_caminho = caminho.to_vec();
            filho_caminho.push(indice);
            conferir_namespaces_da_assinatura_nfse(documento, &filho_caminho);
        }
    }
}

fn conferir_assinatura_padrao_nfse(xml: &str, local_raiz: &str, local_assinado: &str) -> Documento {
    assert!(!xml.contains("ds:"));
    let documento = Documento::parse(xml.as_bytes()).expect("XML válido");
    assert_eq!(documento.raiz().nome().local(), local_raiz);
    assert_eq!(
        documento.namespace_do_elemento(&[]).as_deref(),
        Some(NS_NFSE)
    );
    let filhos = documento.raiz().filhos();
    let ultimo = filhos.last().expect("filhos da raiz");
    let No::Elemento(assinatura) = ultimo else {
        panic!("último filho da raiz não é a Signature");
    };
    assert_eq!(assinatura.nome().local(), "Signature");
    assert_eq!(assinatura.nome().prefixo(), None);
    assert_eq!(assinatura.atributo("xmlns"), Some(NS_DSIG));
    conferir_namespaces_da_assinatura_nfse(&documento, &[filhos.len() - 1]);
    assert!(
        filhos.len() >= 2,
        "elemento assinado deve anteceder a Signature"
    );
    let No::Elemento(assinado) = &filhos[filhos.len() - 2] else {
        panic!("elemento assinado não antecede a Signature");
    };
    assert_eq!(assinado.nome().local(), local_assinado);
    assert_eq!(
        documento
            .namespace_do_elemento(&[filhos.len() - 2])
            .as_deref(),
        Some(NS_NFSE)
    );
    let id = assinado.atributo("Id").expect("Id do elemento assinado");
    let signed_info = documento
        .elemento_em(&[filhos.len() - 1, 0])
        .expect("SignedInfo");
    let signed_info_canonico = documento
        .canonicalizar_subarvore(&[filhos.len() - 1, 0])
        .expect("C14N do SignedInfo");
    assert!(
        signed_info_canonico
            .starts_with("<SignedInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"),
        "SignedInfo canônico sem namespace padrão: {signed_info_canonico}"
    );
    let locais: Vec<&str> = assinatura
        .filhos()
        .iter()
        .filter_map(|no| match no {
            No::Elemento(elemento) => Some(elemento.nome().local()),
            _ => None,
        })
        .collect();
    assert_eq!(locais, vec!["SignedInfo", "SignatureValue", "KeyInfo"]);
    let locais_info: Vec<&str> = signed_info
        .filhos()
        .iter()
        .filter_map(|no| match no {
            No::Elemento(elemento) => Some(elemento.nome().local()),
            _ => None,
        })
        .collect();
    assert_eq!(
        locais_info,
        vec!["CanonicalizationMethod", "SignatureMethod", "Reference"]
    );
    let referencia = signed_info.primeiro_filho("Reference").expect("Reference");
    let uri = format!("#{id}");
    assert_eq!(referencia.atributo("URI"), Some(uri.as_str()));
    documento
}

fn xmlsec1_verifica_nfse(xml: &str, cert_pem: &Path, id_attr: &str, dir: &Path) {
    let arquivo = dir.join("assinado.xml");
    std::fs::write(&arquivo, xml).expect("grava XML");
    let saida = Command::new("xmlsec1")
        .args([
            "--verify",
            "--id-attr:Id",
            id_attr,
            "--trusted-pem",
            cert_pem.to_str().expect("utf8"),
            arquivo.to_str().expect("utf8"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("xmlsec1 disponível no PATH");
    assert!(
        saida.status.success(),
        "xmlsec1: {}{}",
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn remover_signature_nova_nfse(xml: &str) -> String {
    let inicio = xml.find("<Signature xmlns=").expect("Signature nova");
    let fim = xml.find("</Signature>").expect("fim da Signature") + "</Signature>".len();
    let sem = format!("{}{}", &xml[..inicio], &xml[fim..]);
    assert_ne!(xml, sem);
    sem
}

fn id_do_primeiro_filho_com_id_nfse(xml: &str) -> String {
    let documento = Documento::parse(xml.as_bytes()).expect("XML sintético");
    for filho in documento.raiz().filhos() {
        let No::Elemento(elemento) = filho else {
            continue;
        };
        if let Some(id) = elemento.atributo("Id") {
            return id.to_owned();
        }
    }
    panic!("XML sem filho direto com Id");
}

fn assinar_xmlsec_legado_nfse(
    xml: &str,
    fechamento_raiz: &str,
    dir: &Path,
    id_attr: &str,
) -> String {
    let id = id_do_primeiro_filho_com_id_nfse(xml);
    let assinatura = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/><ds:SignatureMethod Algorithm=\"{}\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{}\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>",
        carimbar::dsig::ALG_RSA_SHA256,
        carimbar::dsig::ALG_SHA256,
    );
    let modelo = xml.replacen(
        fechamento_raiz,
        &format!("{assinatura}{fechamento_raiz}"),
        1,
    );
    assert_ne!(xml, modelo);
    let modelo_path = dir.join(format!("modelo-legado-{id}.xml"));
    let assinado_path = dir.join(format!("assinado-legado-{id}.xml"));
    std::fs::write(&modelo_path, modelo).expect("grava modelo legado");
    let saida = Command::new("xmlsec1")
        .args([
            "--sign",
            "--lax-key-search",
            "--id-attr:Id",
            id_attr,
            "--privkey-pem",
            &format!(
                "{},{}",
                dir.join("chave.pem").display(),
                dir.join("cert.pem").display()
            ),
            "--output",
            assinado_path.to_str().expect("utf8"),
            modelo_path.to_str().expect("utf8"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("xmlsec1 disponível no PATH");
    assert!(
        saida.status.success(),
        "xmlsec1 não assinou: {}{}",
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );
    let legado = std::fs::read_to_string(&assinado_path).expect("lê XML legado");
    assert!(legado.contains("<ds:Signature"));
    legado
}

fn sem_declaracao_xml(xml: &str) -> String {
    let texto = xml.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let corpo = match texto.strip_prefix("<?xml") {
        Some(resto) if resto.starts_with(char::is_whitespace) => match resto.find("?>") {
            Some(fim) => {
                resto[fim + 2..].trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            }
            None => texto,
        },
        _ => texto,
    };
    corpo.trim_end().to_owned()
}

fn legado_com_marcador(legado: String) -> String {
    let marcado = legado.replacen("<ds:Signature", "<!-- legado --><ds:Signature", 1);
    assert_ne!(legado, marcado);
    marcado
}

fn preparar_nao_encontrada_nfse(
    caminho: &Path,
    empresa: &Cnpj,
    chave: &str,
    xml_preparado: &str,
    xml_enviado: Option<&str>,
) -> i64 {
    let mut journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfse,
            chave,
            &carimbar::hash_conteudo(xml_preparado),
            xml_preparado,
        )
        .expect("cria operação");
    let id = operacao.id;
    let enviado = xml_enviado.unwrap_or(xml_preparado);
    assert!(
        journal
            .reivindicar_envio(id, enviado)
            .expect("reivindica envio")
    );
    journal
        .marcar_nao_encontrada(id, "DPS não encontrada")
        .expect("marca não encontrada");
    drop(journal);
    if xml_enviado.is_none() {
        let conn = rusqlite::Connection::open(caminho).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET xml_enviado = NULL WHERE id = ?1",
            [id],
        )
        .expect("limpa xml enviado");
    }
    id
}

fn exigir_em_andamento_antes_do_prazo(
    caminho: &Path,
    empresa: &Cnpj,
    pki: &Pki,
    executor: &ExecutorFalso,
    id: i64,
) {
    let journal = Journal::abrir(caminho).expect("journal");
    let mut emissor = Emissor::novo(
        cofre_com_certificado(empresa, pki),
        journal,
        *empresa,
        executor,
    )
    .expect("emissor")
    .com_relogio(SystemTime::now());
    let resultado = emissor.confirmar_nfse(id);
    assert!(
        matches!(resultado, Err(ErroEmissor::EmAndamento(alvo)) if alvo == id),
        "{resultado:?}"
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn dps_assinada_usa_namespace_padrao_sem_prefixo_e_verifica() {
    let nome = "dps-namespace-padrao";
    let dir = diretorio(nome);
    let pki = pki(nome);
    let empresa = empresa();
    let certificado = CertificadoA1::abrir(&pki.pfx, SENHA, &empresa).expect("A1");
    let xml = dps(TpAmb::Homologacao)
        .para_xml_assinado(&certificado)
        .expect("assina DPS");
    let documento = conferir_assinatura_padrao_nfse(&xml, "DPS", "infDPS");
    let verificacao = carimbar::dsig::verificar(&documento).expect("verifica DPS");
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    xmlsec1_verifica_nfse(
        &xml,
        &dir.join("cert.pem"),
        "http://www.sped.fazenda.gov.br/nfse:infDPS",
        &dir,
    );
}

#[test]
fn cancelamento_nfse_assinado_usa_namespace_padrao_sem_prefixo_e_verifica() {
    let nome = "cancelamento-namespace-padrao";
    let dir = diretorio(nome);
    let pki = pki(nome);
    let empresa = empresa();
    let certificado = CertificadoA1::abrir(&pki.pfx, SENHA, &empresa).expect("A1");
    let xml = evento()
        .para_xml_assinado(&certificado)
        .expect("assina cancelamento");
    let documento = conferir_assinatura_padrao_nfse(&xml, "pedRegEvento", "infPedReg");
    let verificacao = carimbar::dsig::verificar(&documento).expect("verifica evento");
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    xmlsec1_verifica_nfse(
        &xml,
        &dir.join("cert.pem"),
        "http://www.sped.fazenda.gov.br/nfse:infPedReg",
        &dir,
    );
}

#[test]
fn xml_externo_com_prefixo_nao_transmite_nfse() {
    let nome = "externo-nfse";
    let dir = diretorio(nome);
    let pki = pki(nome);
    let empresa = empresa();
    let certificado = CertificadoA1::abrir(&pki.pfx, SENHA, &empresa).expect("A1");
    let nova = dps(TpAmb::Homologacao)
        .para_xml_assinado(&certificado)
        .expect("assina DPS");
    let sem = remover_signature_nova_nfse(&nova);
    let legado = assinar_xmlsec_legado_nfse(&sem, "</DPS>", &dir, "infDPS");
    carimbar::dsig::verificar(&Documento::parse(legado.as_bytes()).expect("XML legado"))
        .expect("legado válido");
    let cofre = cofre_com_certificado(&empresa, &pki);
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    let mut emissor = Emissor::novo(
        cofre,
        Journal::em_memoria().expect("journal"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let preparada = emissor.preparar_nfse_xml(&legado).expect("prepara legado");
    let erro = emissor
        .confirmar_nfse(preparada.id())
        .expect_err("prefixo deve ser recusado antes da rede");
    assert!(matches!(
        erro,
        ErroEmissor::Assinatura(ErroDsig::FormatoNamespaceNaoPadrao)
    ));
    let operacao = emissor
        .journal()
        .operacao(preparada.id())
        .expect("operação");
    assert_eq!(operacao.estado, EstadoOperacao::Preparada);
    assert!(operacao.xml_enviado.is_none());
    assert_eq!(operacao.xml_preparado, legado);
    assert!(executor.pedidos().is_empty());
}

#[test]
fn xml_externo_com_prefixo_nao_transmite_nfse_em_falha_antes_envio() {
    let nome = "externo-nfse-falha-antes-envio";
    let dir = diretorio(nome);
    let pki = pki(nome);
    let empresa = empresa();
    let documento_dps = dps(TpAmb::Homologacao);
    let xml_sem_assinatura = documento_dps.para_xml().expect("xml");
    let chave = documento_dps.id().expect("id");
    let legado = assinar_xmlsec_legado_nfse(&xml_sem_assinatura, "</DPS>", &dir, "infDPS");
    carimbar::dsig::verificar(&Documento::parse(legado.as_bytes()).expect("XML legado"))
        .expect("legado válido");
    let mut journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfse,
            chave.as_str(),
            &carimbar::hash_conteudo(&legado),
            &legado,
        )
        .expect("cria operação");
    let id = operacao.id;
    assert!(
        journal
            .reivindicar_envio(id, &legado)
            .expect("reivindica envio")
    );
    journal
        .marcar_falha_antes_envio(id, "timeout")
        .expect("falha antes do envio");
    let executor = ExecutorFalso::default();
    let mut emissor = Emissor::novo(
        cofre_com_certificado(&empresa, &pki),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor");
    let erro = emissor
        .confirmar_nfse(id)
        .expect_err("prefixo deve ser recusado antes da rede");
    assert!(matches!(
        erro,
        ErroEmissor::Assinatura(ErroDsig::FormatoNamespaceNaoPadrao)
    ));
    let operacao = emissor.journal().operacao(id).expect("operação");
    assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
    assert_eq!(operacao.xml_preparado, legado);
    assert_eq!(operacao.xml_enviado.as_deref(), Some(legado.as_str()));
    assert!(executor.pedidos().is_empty());
}

#[test]
fn nao_encontrada_retransmite_xml_enviado_legado_nfse() {
    for (nome, externo) in [
        ("nao-encontrada-nfse-preparado", false),
        ("nao-encontrada-nfse-externo", true),
    ] {
        let dir = diretorio(nome);
        let pki = pki(nome);
        let empresa = empresa();
        let documento_dps = dps(TpAmb::Homologacao);
        let xml_sem_assinatura = documento_dps.para_xml().expect("xml");
        let chave = documento_dps.id().expect("id");
        let legado = sem_declaracao_xml(&assinar_xmlsec_legado_nfse(
            &xml_sem_assinatura,
            "</DPS>",
            &dir,
            "infDPS",
        ));
        let legado = legado_com_marcador(legado);
        let xml_preparado = if externo {
            legado.clone()
        } else {
            xml_sem_assinatura
        };
        let caminho = dir.join("journal-nao-encontrada.db");
        let _ = std::fs::remove_file(&caminho);
        let id = preparar_nao_encontrada_nfse(
            &caminho,
            &empresa,
            chave.as_str(),
            &xml_preparado,
            Some(&legado),
        );
        let executor = ExecutorFalso::com(vec![Ok(resposta(
            201,
            corpo_autorizacao(TpAmb::Homologacao),
        ))]);
        exigir_em_andamento_antes_do_prazo(&caminho, &empresa, &pki, &executor, id);
        let journal = Journal::abrir(&caminho).expect("journal");
        let mut emissor = Emissor::novo(
            cofre_com_certificado(&empresa, &pki),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor")
        .com_relogio(SystemTime::now() + Duration::from_secs(301));
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(
            matches!(resultado, ResultadoNfse::Autorizada { .. }),
            "{nome}: {resultado:?}"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 1, "{nome}");
        assert_eq!(xml_enviado(&pedidos[0]), legado, "{nome}");
        let operacao = emissor.journal().operacao(id).expect("operação");
        assert_eq!(
            operacao.xml_enviado.as_deref(),
            Some(legado.as_str()),
            "{nome}"
        );
    }
}

#[test]
fn nao_encontrada_com_xml_enviado_de_outro_certificado_reassina_nfse() {
    let nome = "nao-encontrada-nfse-outro-certificado";
    let dir = diretorio(nome);
    let pki_emissor = pki(nome);
    let empresa = empresa();
    let nome_outro = "nao-encontrada-nfse-certificado-outro";
    let dir_outro = diretorio(nome_outro);
    let pki_outro = pki(nome_outro);
    let certificado = CertificadoA1::abrir(&pki_emissor.pfx, SENHA, &empresa).expect("A1");
    let certificado_outro =
        CertificadoA1::abrir(&pki_outro.pfx, SENHA, &empresa).expect("A1 outro");
    let documento_dps = dps(TpAmb::Homologacao);
    let xml_sem_assinatura = documento_dps.para_xml().expect("xml");
    let chave = documento_dps.id().expect("id");
    let legado = sem_declaracao_xml(&assinar_xmlsec_legado_nfse(
        &xml_sem_assinatura,
        "</DPS>",
        &dir_outro,
        "infDPS",
    ));
    let verificacao =
        carimbar::dsig::verificar(&Documento::parse(legado.as_bytes()).expect("XML legado"))
            .expect("legado válido");
    assert_eq!(
        verificacao.certificado_der(),
        certificado_outro.certificado_der()
    );
    let caminho = dir.join("journal-nao-encontrada.db");
    let _ = std::fs::remove_file(&caminho);
    let id = preparar_nao_encontrada_nfse(
        &caminho,
        &empresa,
        chave.as_str(),
        &xml_sem_assinatura,
        Some(&legado),
    );
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    exigir_em_andamento_antes_do_prazo(&caminho, &empresa, &pki_emissor, &executor, id);
    let journal = Journal::abrir(&caminho).expect("journal");
    let mut emissor = Emissor::novo(
        cofre_com_certificado(&empresa, &pki_emissor),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor")
    .com_relogio(SystemTime::now() + Duration::from_secs(301));
    let resultado = emissor.confirmar_nfse(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    let enviado = xml_enviado(&pedidos[0]);
    assert_ne!(enviado, legado);
    let documento = conferir_assinatura_padrao_nfse(&enviado, "DPS", "infDPS");
    let verificacao = carimbar::dsig::verificar(&documento).expect("verifica");
    assert_eq!(verificacao.id(), chave.as_str());
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    assert_eq!(
        emissor
            .journal()
            .operacao(id)
            .expect("operação")
            .xml_enviado
            .as_deref(),
        Some(enviado.as_str())
    );
}

#[test]
fn nao_encontrada_com_xml_enviado_de_outro_id_reassina_nfse() {
    let nome = "nao-encontrada-nfse-outro-id";
    let dir = diretorio(nome);
    let pki = pki(nome);
    let empresa = empresa();
    let certificado = CertificadoA1::abrir(&pki.pfx, SENHA, &empresa).expect("A1");
    let documento_dps = dps(TpAmb::Homologacao);
    let xml_sem_assinatura = documento_dps.para_xml().expect("xml");
    let chave = documento_dps.id().expect("id");
    let mut outra = dps(TpAmb::Homologacao);
    outra.numero = NumeroDps::new(2).expect("número");
    let xml_outra = outra.para_xml().expect("xml outra");
    assert_ne!(xml_outra, xml_sem_assinatura);
    let legado = sem_declaracao_xml(&assinar_xmlsec_legado_nfse(
        &xml_outra, "</DPS>", &dir, "infDPS",
    ));
    let caminho = dir.join("journal-nao-encontrada.db");
    let _ = std::fs::remove_file(&caminho);
    let id = preparar_nao_encontrada_nfse(
        &caminho,
        &empresa,
        chave.as_str(),
        &xml_sem_assinatura,
        Some(&legado),
    );
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    exigir_em_andamento_antes_do_prazo(&caminho, &empresa, &pki, &executor, id);
    let journal = Journal::abrir(&caminho).expect("journal");
    let mut emissor = Emissor::novo(
        cofre_com_certificado(&empresa, &pki),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor")
    .com_relogio(SystemTime::now() + Duration::from_secs(301));
    let resultado = emissor.confirmar_nfse(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    let enviado = xml_enviado(&pedidos[0]);
    assert_ne!(enviado, legado);
    let documento = conferir_assinatura_padrao_nfse(&enviado, "DPS", "infDPS");
    let verificacao = carimbar::dsig::verificar(&documento).expect("verifica");
    assert_eq!(verificacao.id(), chave.as_str());
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
}

#[test]
fn nao_encontrada_sem_xml_enviado_assinado_reassina_nfse() {
    for (nome, ausente) in [
        ("nao-encontrada-nfse-ausente", true),
        ("nao-encontrada-nfse-sem-assinatura", false),
    ] {
        let dir = diretorio(nome);
        let pki = pki(nome);
        let empresa = empresa();
        let certificado = CertificadoA1::abrir(&pki.pfx, SENHA, &empresa).expect("A1");
        let documento_dps = dps(TpAmb::Homologacao);
        let xml_sem_assinatura = documento_dps.para_xml().expect("xml");
        let chave = documento_dps.id().expect("id");
        let caminho = dir.join("journal-nao-encontrada.db");
        let _ = std::fs::remove_file(&caminho);
        let xml_enviado_anterior = if ausente {
            None
        } else {
            Some(xml_sem_assinatura.as_str())
        };
        let id = preparar_nao_encontrada_nfse(
            &caminho,
            &empresa,
            chave.as_str(),
            &xml_sem_assinatura,
            xml_enviado_anterior,
        );
        let executor = ExecutorFalso::com(vec![Ok(resposta(
            201,
            corpo_autorizacao(TpAmb::Homologacao),
        ))]);
        exigir_em_andamento_antes_do_prazo(&caminho, &empresa, &pki, &executor, id);
        let journal = Journal::abrir(&caminho).expect("journal");
        let mut emissor = Emissor::novo(
            cofre_com_certificado(&empresa, &pki),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor")
        .com_relogio(SystemTime::now() + Duration::from_secs(301));
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(
            matches!(resultado, ResultadoNfse::Autorizada { .. }),
            "{nome}: {resultado:?}"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 1, "{nome}");
        let enviado = xml_enviado(&pedidos[0]);
        assert_ne!(enviado, xml_sem_assinatura, "{nome}");
        let documento = conferir_assinatura_padrao_nfse(&enviado, "DPS", "infDPS");
        let verificacao = carimbar::dsig::verificar(&documento).expect("verifica");
        assert_eq!(verificacao.id(), chave.as_str(), "{nome}");
        assert_eq!(
            verificacao.certificado_der(),
            certificado.certificado_der(),
            "{nome}"
        );
    }
}

#[test]
fn xml_externo_com_prefixo_nao_transmite_cancelamento_nfse() {
    let nome = "externo-cancelamento-nfse";
    let dir = diretorio(nome);
    let pki = pki(nome);
    let empresa = empresa();
    let caminho = dir.join("journal.db");
    let _ = std::fs::remove_file(&caminho);
    let cofre = cofre_com_certificado(&empresa, &pki);
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        serde_json::json!({
            "eventoXmlGZipB64": carimbar::nfse::comprimir_b64("<evento/>").expect("comprime")
        })
        .to_string()
        .into_bytes(),
    ))]);
    let journal = Journal::abrir(&caminho).expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_cancelamento(&evento())
        .expect("prepara cancelamento");
    let id = preparada.id();
    let operacao = emissor.journal().operacao(id).expect("operação");
    let legado = assinar_xmlsec_legado_nfse(
        &operacao.xml_preparado,
        "</pedRegEvento>",
        &dir,
        "infPedReg",
    );
    assert_ne!(operacao.xml_preparado, legado);
    carimbar::dsig::verificar(&Documento::parse(legado.as_bytes()).expect("XML legado"))
        .expect("legado válido");
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
    conn.execute(
        "UPDATE operacoes SET xml_preparado = ?1, hash_conteudo = ?2 WHERE id = ?3",
        rusqlite::params![&legado, carimbar::hash_conteudo(&legado), id],
    )
    .expect("atualiza XML preparado legado");
    drop(conn);
    let erro = emissor
        .confirmar_cancelamento(id)
        .expect_err("prefixo deve ser recusado antes da rede");
    assert!(matches!(
        erro,
        ErroEmissor::Assinatura(ErroDsig::FormatoNamespaceNaoPadrao)
    ));
    let operacao = emissor.journal().operacao(id).expect("operação");
    assert_eq!(operacao.estado, EstadoOperacao::Preparada);
    assert!(operacao.xml_enviado.is_none());
    assert_eq!(operacao.xml_preparado, legado);
    assert!(executor.pedidos().is_empty());
}

fn perfil_empresa_mei() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica MEI".to_owned(),
        inscricao_municipal: None,
        email: None,
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesVault::Mei,
        reg_ap_trib_sn: None,
        reg_esp_trib: RegimeEspecialVault::Nenhum,
        p_tot_trib_sn: None,
        serie_padrao: 1,
        servico_padrao: Some(ServicoPadrao {
            codigo: "010101".to_owned(),
            descricao: "Servico padrao sintetico".to_owned(),
        }),
    }
}

fn cofre_com_perfil_mei(empresa: &Cnpj, pki: &Pki) -> Cofre {
    let mut cofre = cofre_com_certificado(empresa, pki);
    cofre
        .configurar_empresa(empresa, &perfil_empresa_mei())
        .expect("configura perfil");
    cofre
}

enum EsperadoNfse {
    Rejeitada(Vec<ErroFiscal>),
    Http(u16),
    Json,
    Desconhecido,
    Autorizada,
}

type RespostasFalsas = Vec<Result<Resposta, ErroEnvio>>;
type CasoNfse = (&'static str, RespostasFalsas, EsperadoNfse, EstadoOperacao);

fn erro_simples(codigo: &str, descricao: &str) -> Vec<ErroFiscal> {
    vec![ErroFiscal {
        codigo: codigo.to_owned(),
        descricao: descricao.to_owned(),
        complemento: None,
    }]
}

fn erros_corpo_rejeicao() -> Vec<ErroFiscal> {
    vec![ErroFiscal {
        codigo: "E0001".to_owned(),
        descricao: "DPS invalida".to_owned(),
        complemento: Some("campo X".to_owned()),
    }]
}

fn conferir_resultado_nfse(
    nome: &str,
    resultado: Result<ResultadoNfse, ErroEmissor>,
    esperado: EsperadoNfse,
    emissor: &Emissor<'_>,
    operacao: i64,
    estado: EstadoOperacao,
) {
    match (esperado, resultado) {
        (EsperadoNfse::Rejeitada(esperados), Ok(ResultadoNfse::Rejeitada { erros, .. })) => {
            assert_eq!(erros, esperados, "{nome}")
        }
        (EsperadoNfse::Desconhecido, Ok(ResultadoNfse::Desconhecido { .. })) => {}
        (EsperadoNfse::Autorizada, Ok(ResultadoNfse::Autorizada { .. })) => {}
        (EsperadoNfse::Json, Err(ErroEmissor::Nfse(ErroNfse::Json(_)))) => {}
        (
            EsperadoNfse::Http(status),
            Err(ErroEmissor::Nfse(ErroNfse::Http { status: obtido, .. })),
        ) => assert_eq!(obtido, status, "{nome}"),
        (_, outro) => panic!("{nome}: resultado inesperado: {outro:?}"),
    }
    let atual = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(atual.estado, estado, "{nome}");
}

fn xml_enviado(requisicao: &Requisicao) -> String {
    let corpo: serde_json::Value =
        serde_json::from_slice(&requisicao.corpo).expect("JSON do pedido");
    let b64 = corpo["dpsXmlGZipB64"].as_str().expect("dpsXmlGZipB64");
    carimbar::nfse::descomprimir_b64(b64).expect("descomprime DPS")
}

fn numero_da_dps(xml: &str) -> u64 {
    let inicio = xml.find("<nDPS>").expect("nDPS") + "<nDPS>".len();
    let fim = xml[inicio..].find("</nDPS>").expect("fim nDPS") + inicio;
    xml[inicio..fim].parse().expect("número")
}

#[test]
fn e0014_em_400_e_409_salta_numero_registra_salto_e_autoriza() {
    for status in [400_u16, 409_u16] {
        let executor = ExecutorFalso::com(vec![
            Ok(resposta(status, corpo_e0014("DPS-velho"))),
            Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
        ]);
        let nome = format!("e0014-{status}");
        let (mut emissor, empresa) = emissor_pedido(&nome, &executor);
        let resultado = emissor
            .emitir_pedido(&pedido_json("venda-e0014").to_string())
            .expect("emissão");
        let ResultadoNfse::Autorizada { operacao, .. } = resultado else {
            panic!("esperava autorização: {resultado:?}");
        };
        let atual = emissor.journal().operacao(operacao).expect("operação");
        assert_eq!(atual.estado, EstadoOperacao::Autorizada);
        assert_eq!(atual.id_venda.as_deref(), Some("venda-e0014"));
        assert_eq!(numero_da_dps(&atual.xml_preparado), 2);
        let enviado = atual.xml_enviado.as_deref().expect("xml enviado");
        assert_eq!(numero_da_dps(enviado), 2);
        assert!(enviado.contains("<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"));
        assert!(!enviado.contains("ds:"));
        assert!(atual.chave_operacao.ends_with("000000000000002"));
        assert_eq!(atual.chave_operacao, dps_id_do_xml(&atual.xml_preparado));
        let saltos = emissor.journal().saltos_dps(operacao).expect("saltos");
        assert_eq!(saltos.len(), 1);
        assert_eq!(saltos[0].operacao, operacao);
        assert_eq!(saltos[0].tentativa, 1);
        assert_eq!(saltos[0].numero_anterior, 1);
        assert_eq!(saltos[0].numero_novo, 2);
        assert!(saltos[0].motivo.contains("E0014"));
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2);
        assert_eq!(numero_da_dps(&xml_enviado(&pedidos[0])), 1);
        assert_eq!(numero_da_dps(&xml_enviado(&pedidos[1])), 2);
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            1
        );
    }
}

#[test]
fn e0014_em_422_rejeita_sem_renumerar_nem_reenviar() {
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(422, corpo_e0014("DPS-velho"))),
        Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
    ]);
    let (mut emissor, empresa) = emissor_pedido("e0014-422", &executor);
    let resultado = emissor
        .emitir_pedido(&pedido_json("venda-e0014-422").to_string())
        .expect("emissão");
    let ResultadoNfse::Rejeitada {
        operacao,
        erros,
        detalhe,
    } = resultado
    else {
        panic!("esperava rejeição final em HTTP 422: {resultado:?}");
    };
    assert!(detalhe.contains("E0014"), "{detalhe}");
    assert!(erros.iter().any(|erro| erro.codigo == "E0014"));
    let atual = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(atual.estado, EstadoOperacao::Rejeitada);
    assert_eq!(numero_da_dps(&atual.xml_preparado), 1);
    let enviado = atual.xml_enviado.as_deref().expect("xml enviado");
    assert_eq!(numero_da_dps(enviado), 1);
    assert!(atual.chave_operacao.ends_with("000000000000001"));
    let saltos = emissor.journal().saltos_dps(operacao).expect("saltos");
    assert!(saltos.is_empty());
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    assert_eq!(numero_da_dps(&xml_enviado(&pedidos[0])), 1);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
}

fn dps_id_do_xml(xml: &str) -> String {
    let inicio = xml.find("Id=\"").expect("Id") + "Id=\"".len();
    let fim = xml[inicio..].find('"').expect("fim Id") + inicio;
    xml[inicio..fim].to_owned()
}

#[test]
fn seis_e0014_seguidos_rejeitam_com_cinco_saltos_sem_consultar() {
    for status in [400_u16, 409_u16] {
        let mut respostas = Vec::new();
        for _ in 0..6 {
            respostas.push(Ok(resposta(status, corpo_e0014("DPS-velho"))));
        }
        let executor = ExecutorFalso::com(respostas);
        let nome = format!("e0014-seis-{status}");
        let (mut emissor, empresa) = emissor_pedido(&nome, &executor);
        let resultado = emissor
            .emitir_pedido(&pedido_json("venda-seis").to_string())
            .expect("emissão");
        let ResultadoNfse::Rejeitada {
            operacao,
            erros,
            detalhe,
        } = resultado
        else {
            panic!("esperava rejeição em HTTP {status}: {resultado:?}");
        };
        assert!(detalhe.contains("E0014"), "{detalhe}");
        assert!(erros.iter().any(|erro| erro.codigo == "E0014"));
        let atual = emissor.journal().operacao(operacao).expect("operação");
        assert_eq!(atual.estado, EstadoOperacao::Rejeitada);
        assert_eq!(numero_da_dps(&atual.xml_preparado), 6);
        assert!(atual.chave_operacao.ends_with("000000000000006"));
        let saltos = emissor.journal().saltos_dps(operacao).expect("saltos");
        assert_eq!(saltos.len(), 5);
        let numeros: Vec<(u64, u64)> = saltos
            .iter()
            .map(|salto| (salto.numero_anterior, salto.numero_novo))
            .collect();
        assert_eq!(numeros, vec![(1, 2), (2, 3), (3, 4), (4, 5), (5, 6)]);
        for (indice, salto) in saltos.iter().enumerate() {
            assert_eq!(
                salto.tentativa,
                u32::try_from(indice + 1).expect("tentativa")
            );
            assert!(salto.motivo.contains("E0014"));
        }
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 6);
        for pedido in &pedidos {
            assert!(pedido.url.ends_with("/nfse"), "{}", pedido.url);
            assert!(!pedido.url.contains("/dps/"), "{}", pedido.url);
        }
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            1
        );
    }
}

#[test]
fn reentrada_apos_falha_antes_do_envio_soma_saltos_e_rejeita_no_teto() {
    let mut respostas = vec![
        Ok(resposta(400, corpo_e0014("DPS-velho"))),
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
            "https://exemplo.invalid".to_owned(),
        ))),
    ];
    for _ in 0..5 {
        respostas.push(Ok(resposta(400, corpo_e0014("DPS-velho"))));
    }
    let executor = ExecutorFalso::com(respostas);
    let (mut emissor, empresa) = emissor_pedido("e0014-reentrada", &executor);
    let json = pedido_json("venda-reentrada").to_string();
    let erro = emissor
        .emitir_pedido(&json)
        .expect_err("falha antes do envio");
    assert!(matches!(erro, ErroEmissor::Nfse(ErroNfse::AntesDoEnvio(_))));
    let preparada = emissor.preparar_pedido(&json).expect("reentrada");
    assert!(!preparada.nova);
    let operacao = preparada.id();
    assert_eq!(preparada.estado(), EstadoOperacao::FalhaAntesDoEnvio);
    assert_eq!(
        emissor
            .journal()
            .saltos_dps(operacao)
            .expect("saltos")
            .len(),
        1
    );
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );

    let resultado = emissor.emitir_pedido(&json).expect("segunda emissão");
    let ResultadoNfse::Rejeitada { detalhe, .. } = resultado else {
        panic!("esperava rejeição: {resultado:?}");
    };
    assert!(detalhe.contains("E0014"), "{detalhe}");
    let atual = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(atual.estado, EstadoOperacao::Rejeitada);
    assert_eq!(numero_da_dps(&atual.xml_preparado), 6);
    let saltos = emissor.journal().saltos_dps(operacao).expect("saltos");
    assert_eq!(saltos.len(), 5);
    let tentativas: Vec<u32> = saltos.iter().map(|salto| salto.tentativa).collect();
    assert_eq!(tentativas, vec![1, 2, 3, 4, 5]);
    let numeros: Vec<(u64, u64)> = saltos
        .iter()
        .map(|salto| (salto.numero_anterior, salto.numero_novo))
        .collect();
    assert_eq!(numeros, vec![(1, 2), (2, 3), (3, 4), (4, 5), (5, 6)]);
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 7);
    for pedido in &pedidos {
        assert!(pedido.url.ends_with("/nfse"), "{}", pedido.url);
    }
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
}

#[test]
fn xml_cru_com_409_e0014_reconcilia_sem_renumerar() {
    let pki = pki("xml-409-e0014");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let original = dps(TpAmb::Homologacao);
    let xml_original = original.para_xml().expect("xml");
    let id_original = original.id().expect("Id").as_str().to_owned();
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(409, corpo_e0014(&id_original))),
        Ok(resposta(200, corpo_dps(TpAmb::Homologacao))),
        Ok(resposta(
            200,
            corpo_nfse_para(&xml_original, TpAmb::Homologacao),
        )),
    ]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_nfse_xml(&original.para_xml().expect("xml"))
        .expect("prepara XML");
    let operacao = preparada.id();
    let resultado = emissor.confirmar_nfse(operacao).expect("confirma");
    assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
    let atual = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(atual.estado, EstadoOperacao::Autorizada);
    assert_eq!(atual.chave_operacao, id_original);
    assert_eq!(numero_da_dps(&atual.xml_preparado), 1);
    let tentativas = emissor
        .journal()
        .tentativas_envio(operacao)
        .expect("tentativas");
    assert!(!tentativas.is_empty());
    assert!(
        tentativas
            .iter()
            .any(|tentativa| tentativa.reconciliacao_em.is_some())
    );
    assert!(atual.id_venda.is_none());
    assert!(
        emissor
            .journal()
            .saltos_dps(operacao)
            .expect("saltos")
            .is_empty()
    );
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 3);
    assert!(pedidos[0].url.ends_with("/nfse"));
    assert!(pedidos[1].url.contains("/dps/"));
    assert!(pedidos[1].url.ends_with(&id_original));
    assert!(pedidos[2].url.contains("/nfse/"));
}

#[test]
fn queda_de_rede_apos_salto_reconcilia_com_id_novo_sem_saltar_de_novo() {
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(400, corpo_e0014("DPS-velho"))),
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
    ]);
    let (mut emissor, empresa) = emissor_pedido("salto-rede", &executor);
    let resultado = emissor
        .emitir_pedido(&pedido_json("venda-rede").to_string())
        .expect("emissão");
    let ResultadoNfse::Desconhecido { operacao, .. } = resultado else {
        panic!("esperava desconhecido: {resultado:?}");
    };
    let apos_salto = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(apos_salto.estado, EstadoOperacao::Desconhecida);
    assert_eq!(numero_da_dps(&apos_salto.xml_preparado), 2);
    let id_novo = dps_id_do_xml(&apos_salto.xml_preparado);
    assert!(id_novo.ends_with("000000000000002"));
    assert_eq!(apos_salto.chave_operacao, id_novo);
    let pedidos_ate_salto = executor.pedidos();
    let enviado_esperado = xml_enviado(&pedidos_ate_salto[1]);
    assert_eq!(
        apos_salto.xml_enviado.as_deref(),
        Some(enviado_esperado.as_str())
    );
    assert_eq!(
        emissor
            .journal()
            .saltos_dps(operacao)
            .expect("saltos")
            .len(),
        1
    );

    executor.empilhar(vec![
        Ok(resposta(200, corpo_dps_para(&id_novo, TpAmb::Homologacao))),
        Ok(resposta(
            200,
            corpo_nfse_para(&apos_salto.xml_preparado, TpAmb::Homologacao),
        )),
    ]);
    let sem_prazo = emissor.reconciliar_nfse(operacao);
    assert!(matches!(
        sem_prazo,
        Err(ErroEmissor::EmAndamento(id)) if id == operacao
    ));
    emissor = emissor.com_relogio(relogio_pedido() + Duration::from_secs(300));
    let reconciliado = emissor.reconciliar_nfse(operacao).expect("reconcilia");
    assert!(matches!(reconciliado, ResultadoNfse::Autorizada { .. }));
    let final_ = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(final_.estado, EstadoOperacao::Autorizada);
    assert_eq!(final_.chave_operacao, id_novo);
    assert_eq!(
        emissor
            .journal()
            .saltos_dps(operacao)
            .expect("saltos")
            .len(),
        1
    );
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 4);
    assert!(pedidos[2].url.ends_with(&format!("/dps/{id_novo}")));
    assert!(pedidos[3].url.contains("/nfse/"));
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
}

#[test]
fn id_venda_com_mesmo_conteudo_devolve_operacao_existente_sem_rede_com_relogio_avancado() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    let (mut emissor, empresa) = emissor_pedido("idem-mesmo", &executor);
    let json = pedido_json("venda-idem").to_string();
    let primeiro = emissor.emitir_pedido(&json).expect("emissão");
    let ResultadoNfse::Autorizada { operacao, .. } = primeiro else {
        panic!("esperava autorização: {primeiro:?}");
    };
    assert_eq!(executor.pedidos().len(), 1);
    let mut emissor =
        emissor.com_relogio(relogio_pedido() + std::time::Duration::from_secs(86_400));
    let repetido = emissor.emitir_pedido(&json).expect("repetição");
    let ResultadoNfse::Autorizada {
        operacao: mesma, ..
    } = repetido
    else {
        panic!("esperava autorização: {repetido:?}");
    };
    assert_eq!(mesma, operacao);
    assert_eq!(executor.pedidos().len(), 1);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    let preparada = emissor.preparar_pedido(&json).expect("preparação repetida");
    assert!(!preparada.nova);
    assert_eq!(preparada.id(), operacao);
    assert_eq!(preparada.id_venda(), Some("venda-idem"));
    let atual = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(numero_da_dps(&atual.xml_preparado), 1);
    assert!(atual.xml_preparado.contains("2026-11-08T09:59:00-03:00"));
    let outra = pedido_json("venda-outra").to_string();
    let preparada_outra = emissor.preparar_pedido(&outra).expect("outro pedido");
    let op_outra = emissor
        .journal()
        .operacao(preparada_outra.id())
        .expect("operação outra");
    assert_eq!(numero_da_dps(&op_outra.xml_preparado), 2);
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn id_venda_com_conteudo_diferente_conflita_sem_alterar_nem_reservar_numero() {
    let executor = ExecutorFalso::default();
    let (mut emissor, empresa) = emissor_pedido("idem-conflito", &executor);
    let json = pedido_json("venda-conflito");
    let preparada = emissor.preparar_pedido(&json.to_string()).expect("prepara");
    let antes = emissor
        .journal()
        .operacao(preparada.id())
        .expect("operação");
    let mut diferente = json.clone();
    diferente["valor"] = serde_json::json!("99.00");
    let erro = emissor
        .preparar_pedido(&diferente.to_string())
        .expect_err("conflito");
    assert!(matches!(
        erro,
        ErroEmissor::ConflitoIdempotencia { ref chave } if chave == "venda-conflito"
    ));
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("operação"),
        antes
    );
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    assert!(executor.pedidos().is_empty());
    let outra = emissor
        .preparar_pedido(&pedido_json("venda-outra").to_string())
        .expect("outro pedido");
    let op_outra = emissor
        .journal()
        .operacao(outra.id())
        .expect("operação outra");
    assert_eq!(numero_da_dps(&op_outra.xml_preparado), 2);
}

#[test]
fn apos_rejeicao_mesmo_id_venda_cria_nova_operacao_com_numero_novo() {
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(400, corpo_rejeicao())),
        Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
    ]);
    let (mut emissor, empresa) = emissor_pedido("idem-rejeicao", &executor);
    let json = pedido_json("venda-rejeitada").to_string();
    let primeiro = emissor.emitir_pedido(&json).expect("primeira emissão");
    let ResultadoNfse::Rejeitada { operacao, .. } = primeiro else {
        panic!("esperava rejeição: {primeiro:?}");
    };
    let rejeitada = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(rejeitada.estado, EstadoOperacao::Rejeitada);
    assert_eq!(numero_da_dps(&rejeitada.xml_preparado), 1);

    let segundo = emissor.emitir_pedido(&json).expect("segunda emissão");
    let ResultadoNfse::Autorizada { operacao: nova, .. } = segundo else {
        panic!("esperava autorização: {segundo:?}");
    };
    assert_ne!(nova, operacao);
    let autorizada = emissor.journal().operacao(nova).expect("nova operação");
    assert_eq!(autorizada.estado, EstadoOperacao::Autorizada);
    assert_eq!(numero_da_dps(&autorizada.xml_preparado), 2);
    let historico = emissor.journal().operacao(operacao).expect("histórico");
    assert_eq!(historico.estado, EstadoOperacao::Rejeitada);
    assert_eq!(numero_da_dps(&historico.xml_preparado), 1);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        2
    );
    assert_eq!(executor.pedidos().len(), 2);
}

#[test]
fn preparar_pedido_e_confirmar_nfse_confirma_sem_gerar_novo_numero() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        201,
        corpo_autorizacao(TpAmb::Homologacao),
    ))]);
    let (mut emissor, empresa) = emissor_pedido("prepara-confirma", &executor);
    let json = pedido_json("venda-prepara").to_string();
    let preparada = emissor.preparar_pedido(&json).expect("prepara");
    assert!(preparada.nova);
    assert_eq!(preparada.estado(), EstadoOperacao::Preparada);
    assert_eq!(preparada.id_venda(), Some("venda-prepara"));
    let operacao = emissor
        .journal()
        .operacao(preparada.id())
        .expect("operação");
    assert_eq!(operacao.id_venda.as_deref(), Some("venda-prepara"));
    assert_eq!(numero_da_dps(&operacao.xml_preparado), 1);
    let chave_preparada = operacao.chave_operacao.clone();
    assert!(executor.pedidos().is_empty());

    let outra = emissor
        .preparar_pedido(&pedido_json("venda-concorrente").to_string())
        .expect("outro pedido");
    let op_outra = emissor.journal().operacao(outra.id()).expect("outra");
    assert_eq!(numero_da_dps(&op_outra.xml_preparado), 2);

    let resultado = emissor.confirmar_nfse(preparada.id()).expect("confirma");
    let ResultadoNfse::Autorizada {
        operacao: confirmada,
        ..
    } = resultado
    else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(confirmada, preparada.id());
    let final_ = emissor.journal().operacao(confirmada).expect("final");
    assert_eq!(final_.estado, EstadoOperacao::Autorizada);
    assert_eq!(final_.chave_operacao, chave_preparada);
    assert_eq!(numero_da_dps(&final_.xml_preparado), 1);
    assert!(
        emissor
            .journal()
            .saltos_dps(confirmada)
            .expect("saltos")
            .is_empty()
    );
    assert_eq!(executor.pedidos().len(), 1);
    assert_eq!(numero_da_dps(&xml_enviado(&executor.pedidos()[0])), 1);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        2
    );
}

fn criar_operacao_de_pedido(journal: &mut Journal, empresa: &Cnpj, json: &str) -> i64 {
    let (pedido, canonico) = carimbar::nfse::ler_pedido(json).expect("lê pedido");
    let ambiente = TpAmb::Homologacao;
    let identidade = carimbar::nfse::identidade_pedido(&canonico, empresa, ambiente);
    let (operacao, nova) = journal
        .criar_pedido(
            empresa,
            ambiente,
            carimbar::TipoOperacao::EmitirNfse,
            "DPS-sintetica",
            &pedido.id_venda,
            &identidade,
            "hash-sintetico",
            "<DPS/>",
        )
        .expect("cria operação de pedido");
    assert!(nova);
    operacao.id
}

fn preparar_operacao_existente(
    caminho: &Path,
    empresa: &Cnpj,
    json: &str,
    estado: EstadoOperacao,
    chave: &str,
) -> i64 {
    let mut journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(empresa).expect("empresa");
    let id = criar_operacao_de_pedido(&mut journal, empresa, json);
    assert!(journal.reivindicar_envio(id, "<DPS/>").expect("envio"));
    let transicao = match estado {
        EstadoOperacao::Cancelada => journal.marcar_cancelada(id, "<evento/>"),
        EstadoOperacao::Desconhecida => journal.marcar_desconhecida(id, "resultado desconhecido"),
        EstadoOperacao::Autorizada => journal.marcar_autorizada(id, chave, "<NFSe/>", None),
        EstadoOperacao::Enviada => Ok(()),
        outro => panic!("estado não preparado: {outro:?}"),
    };
    transicao.expect("estado da operação");
    id
}

fn emissor_com_journal_persistente<'a>(
    caminho: &Path,
    empresa: Cnpj,
    executor: &'a ExecutorFalso,
) -> Emissor<'a> {
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let journal = Journal::abrir(caminho).expect("reabre journal");
    Emissor::novo(cofre, journal, empresa, executor).expect("emissor")
}

#[test]
fn emitir_pedido_sobre_operacao_existente_nao_toca_a_rede_nem_o_perfil() {
    let casos = [
        ("retry-cancelada", EstadoOperacao::Cancelada),
        ("retry-enviada", EstadoOperacao::Enviada),
        ("retry-desconhecida", EstadoOperacao::Desconhecida),
    ];
    for (nome, estado) in casos {
        let caminho = diretorio(nome).join("journal.db");
        let _ = std::fs::remove_file(&caminho);
        let empresa = empresa();
        let id_venda = format!("venda-{nome}");
        let json = pedido_json(&id_venda).to_string();
        let id = preparar_operacao_existente(&caminho, &empresa, &json, estado, "");
        let executor = ExecutorFalso::default();
        let mut emissor = emissor_com_journal_persistente(&caminho, empresa, &executor);
        let resultado = emissor.emitir_pedido(&json).expect("retry");
        if estado == EstadoOperacao::Cancelada {
            let ResultadoNfse::Cancelada {
                operacao,
                xml_evento,
            } = resultado
            else {
                panic!("esperava cancelamento: {resultado:?}");
            };
            assert_eq!(operacao, id);
            assert_eq!(xml_evento, "<evento/>");
        } else {
            let ResultadoNfse::Desconhecido { operacao, .. } = resultado else {
                panic!("esperava resultado desconhecido: {resultado:?}");
            };
            assert_eq!(operacao, id);
        }
        let persistida = emissor.journal().operacao(id).expect("operação");
        assert_eq!(persistida.estado, estado);
        assert!(executor.pedidos().is_empty());
    }
}

#[test]
fn pedido_existente_e_devolvido_sem_consultar_o_perfil() {
    let caminho = diretorio("pedido-sem-perfil").join("journal.db");
    let _ = std::fs::remove_file(&caminho);
    let empresa = empresa();
    let json = pedido_json("venda-sem-perfil").to_string();
    let chave = chave_sintetica(TpAmb::Homologacao);
    let estado = EstadoOperacao::Autorizada;
    let id = preparar_operacao_existente(&caminho, &empresa, &json, estado, chave.as_str());
    let executor = ExecutorFalso::default();
    let mut emissor = emissor_com_journal_persistente(&caminho, empresa, &executor);
    let preparada = emissor.preparar_pedido(&json).expect("preparação");
    assert!(!preparada.nova);
    assert_eq!(preparada.id(), id);
    let resultado = emissor.emitir_pedido(&json).expect("retry");
    let ResultadoNfse::Autorizada {
        operacao,
        chave: lida,
        ..
    } = resultado
    else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(operacao, id);
    assert_eq!(lida, chave);
    assert!(executor.pedidos().is_empty());
}

#[test]
fn falha_ao_renumerar_dps_apos_e0014_marca_operacao_rejeitada() {
    let caminho = diretorio("salto-falho").join("journal.db");
    let _ = std::fs::remove_file(&caminho);
    let empresa = empresa();
    drop(Journal::abrir(&caminho).expect("journal"));
    let sql = "INSERT INTO numeracao (empresa, ambiente, modelo, serie, ultimo)
               VALUES ('00000001000136', 'homologacao', 'DPS', 1, 999999999999998)";
    let conn = rusqlite::Connection::open(&caminho).expect("abre sqlite");
    let inseridos = conn.execute(sql, []).expect("numeração no limite");
    assert_eq!(inseridos, 1);
    drop(conn);
    let pki = pki("salto-falho");
    let cofre = cofre_com_perfil(&empresa, &pki);
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo_e0014("DPS-velho")))]);
    let journal = Journal::abrir(&caminho).expect("reabre journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_relogio(relogio_pedido());
    let json = pedido_json("venda-salto-falho").to_string();
    let preparada = emissor.preparar_pedido(&json).expect("prepara");
    let id = preparada.id();
    let antes = emissor.journal().operacao(id).expect("operação");
    assert_eq!(numero_da_dps(&antes.xml_preparado), 999_999_999_999_999);
    let falha = emissor.emitir_pedido(&json).expect_err("falha no salto");
    assert!(matches!(&falha, ErroEmissor::Journal(_)), "{falha:?}");
    let depois = emissor.journal().operacao(id).expect("operação");
    assert_eq!(depois.estado, EstadoOperacao::Rejeitada);
    assert_eq!(depois.chave_operacao, antes.chave_operacao);
    let persistido = depois.erro.as_deref().expect("erro persistido");
    assert!(persistido.contains("E0014"), "{persistido}");
    let renumeracao = "falha ao renumerar DPS";
    assert!(persistido.contains(renumeracao), "{persistido}");
    let saltos = emissor.journal().saltos_dps(id).expect("saltos");
    assert!(saltos.is_empty());
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn falha_ao_registrar_salto_inicial_apos_e0014_marca_operacao_rejeitada() {
    let dir = diretorio("salto-inicial-falho");
    let caminho = dir.join("journal.db");
    let _ = std::fs::remove_file(&caminho);
    let empresa = empresa();
    drop(Journal::abrir(&caminho).expect("journal"));
    {
        let conn = rusqlite::Connection::open(&caminho).expect("abre sqlite");
        conn.execute_batch(
            "CREATE TRIGGER falha_salto BEFORE INSERT ON saltos_dps
             BEGIN
               SELECT RAISE(ABORT, 'falha simulada');
             END;",
        )
        .expect("trigger de falha");
    }
    let pki = pki("salto-inicial-falho");
    let cofre = cofre_com_perfil(&empresa, &pki);
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo_e0014("DPS-velho")))]);
    let journal = Journal::abrir(&caminho).expect("reabre journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_relogio(relogio_pedido());
    let json = pedido_json("venda-salto-inicial-falho").to_string();
    let preparada = emissor.preparar_pedido(&json).expect("prepara");
    let id = preparada.id();
    let antes = emissor.journal().operacao(id).expect("operação");
    let falha = emissor
        .emitir_pedido(&json)
        .expect_err("falha ao registrar salto inicial");
    assert!(matches!(&falha, ErroEmissor::Journal(_)), "{falha:?}");
    let depois = emissor.journal().operacao(id).expect("operação");
    assert_eq!(depois.estado, EstadoOperacao::Rejeitada);
    assert_eq!(depois.chave_operacao, antes.chave_operacao);
    let persistido = depois.erro.as_deref().expect("erro persistido");
    assert!(persistido.contains("E0014"), "{persistido}");
    let tentativas = emissor.journal().tentativas_envio(id).expect("tentativas");
    assert_eq!(tentativas.len(), 1);
    assert_eq!(tentativas[0].estado, EstadoTentativa::PodeTerChegado);
    assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    assert_eq!(executor.pedidos().len(), 1);
}

struct SondaFalsa {
    resultados: Mutex<VecDeque<ResultadoSonda>>,
    urls: Mutex<Vec<String>>,
}

impl SondaFalsa {
    fn com(resultados: Vec<ResultadoSonda>) -> Self {
        Self {
            resultados: Mutex::new(resultados.into()),
            urls: Mutex::new(Vec::new()),
        }
    }

    fn responde_ok() -> Self {
        Self::com(vec![
            ResultadoSonda::ok(Some(200)),
            ResultadoSonda::ok(Some(404)),
        ])
    }

    fn urls(&self) -> Vec<String> {
        self.urls.lock().expect("urls").clone()
    }
}

impl SondaMtls for SondaFalsa {
    fn sondar(&self, url: &str) -> ResultadoSonda {
        self.urls.lock().expect("urls").push(url.to_owned());
        self.resultados
            .lock()
            .expect("resultados")
            .pop_front()
            .unwrap_or_else(|| ResultadoSonda::falha_de_rede("sonda sem resposta simulada"))
    }
}

fn convenio_json() -> Vec<u8> {
    serde_json::json!({
        "parametrosConvenio": {
            "tipoConvenioDeserializationSetter": 1,
            "aderenteAmbienteNacional": "1",
            "aderenteEmissorNacional": "1",
            "situacaoEmissaoPadraoContribuintesRFB": "1",
            "aderenteMAN": "1",
            "permiteAproveitametoDeCreditos": true
        }
    })
    .to_string()
    .into_bytes()
}

fn perfil_mei() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica".to_owned(),
        inscricao_municipal: None,
        email: None,
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesVault::Mei,
        reg_ap_trib_sn: None,
        reg_esp_trib: RegimeEspecialVault::de_codigo(0).expect("regime especial"),
        p_tot_trib_sn: None,
        serie_padrao: 1,
        servico_padrao: None,
    }
}

fn cofre_para_diagnostico(nome: &str, com_perfil: bool) -> Cofre {
    let empresa = empresa();
    let pki = pki(nome);
    let mut cofre = cofre_com_certificado(&empresa, &pki);
    if com_perfil {
        cofre
            .configurar_empresa(&empresa, &perfil_mei())
            .expect("configura perfil");
    }
    cofre
}

#[test]
fn diagnostico_aprova_ambiente_completo() {
    let empresa = empresa();
    let cofre = cofre_para_diagnostico("diag-ok", true);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let sonda = SondaFalsa::responde_ok();
    let emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_sonda(&sonda);

    let relatorio = emissor.diagnosticar();

    assert!(relatorio.ok, "{relatorio:?}");
    assert_eq!(relatorio.empresa, CNPJ);
    assert_eq!(relatorio.ambiente, "homologacao");
    assert_eq!(relatorio.verificacoes.len(), 7);
    for chave in [
        CHAVE_COFRE,
        CHAVE_PERFIL,
        CHAVE_CERTIFICADO,
        CHAVE_AMBIENTE,
        CHAVE_CONVENIO,
        CHAVE_SEFIN,
        CHAVE_ADN,
    ] {
        assert!(relatorio.passou(chave), "{chave}: {relatorio:?}");
    }
    let url_convenio = executor.pedidos()[0].url.clone();
    assert!(url_convenio.contains("/convenio"), "{url_convenio}");
    let urls = sonda.urls();
    assert_eq!(urls.len(), 2);
    assert!(
        urls[0].starts_with("https://sefin.producaorestrita.nfse.gov.br/"),
        "{}",
        urls[0]
    );
    assert!(
        urls[1].starts_with("https://adn.producaorestrita.nfse.gov.br/"),
        "{}",
        urls[1]
    );
    assert!(urls[1].ends_with("/contribuintes/DFe/0"), "{}", urls[1]);
    assert_eq!(
        relatorio
            .verificacao(CHAVE_SEFIN)
            .expect("sonda")
            .classificacao,
        Some("ok")
    );
}

#[test]
fn diagnostico_reporta_certificado_vencido_e_segue_verificando() {
    let empresa = empresa();
    let cofre = cofre_para_diagnostico("diag-vencido", true);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let sonda = SondaFalsa::responde_ok();
    let futuro = SystemTime::now() + Duration::from_secs(60 * 60 * 24 * 365 * 40);
    let emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_sonda(&sonda)
        .com_relogio(futuro);

    let relatorio = emissor.diagnosticar();

    assert!(!relatorio.ok);
    assert!(relatorio.falhou(CHAVE_CERTIFICADO));
    let certificado = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("certificado");
    assert!(
        certificado.detalhe.contains("vencido"),
        "{}",
        certificado.detalhe
    );
    assert!(relatorio.passou(CHAVE_COFRE));
    assert!(relatorio.passou(CHAVE_PERFIL));
    assert!(relatorio.passou(CHAVE_AMBIENTE));
    assert!(relatorio.passou(CHAVE_CONVENIO));
    assert!(relatorio.passou(CHAVE_SEFIN));
    assert!(relatorio.passou(CHAVE_ADN));
    assert_eq!(sonda.urls().len(), 2);
}

#[test]
fn diagnostico_reporta_certificado_vencido_real_e_segue_verificando() {
    let empresa = empresa();
    let pfx = pfx_expirado("diag-vencido-real");
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar_para_diagnostico(&empresa, "a1", &pfx, SENHA)
        .expect("importa PFX vencido para diagnóstico");
    cofre
        .configurar_empresa(&empresa, &perfil_mei())
        .expect("configura perfil");
    assert!(
        cofre.certificado(&empresa, "a1").is_err(),
        "emissão continua estrita"
    );
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let sonda = SondaFalsa::responde_ok();
    let emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_sonda(&sonda);

    let relatorio = emissor.diagnosticar();

    assert!(!relatorio.ok);
    assert!(relatorio.falhou(CHAVE_CERTIFICADO));
    let certificado = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("certificado");
    assert!(
        certificado.detalhe.contains("vencido"),
        "{}",
        certificado.detalhe
    );
    assert!(relatorio.passou(CHAVE_COFRE));
    assert!(relatorio.passou(CHAVE_PERFIL));
    assert!(relatorio.passou(CHAVE_AMBIENTE));
    assert!(relatorio.passou(CHAVE_CONVENIO));
    assert!(relatorio.passou(CHAVE_SEFIN));
    assert!(relatorio.passou(CHAVE_ADN));
    assert_eq!(sonda.urls().len(), 2);
}

#[test]
fn diagnostico_reporta_titular_divergente_no_cofre_e_segue_verificando() {
    let empresa = empresa();
    let pfx = pki_de("diag-titular-divergente-real", CNPJ_OUTRO).pfx;
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar_para_diagnostico(&empresa, "a1", &pfx, SENHA)
        .expect("importa PFX divergente para diagnóstico");
    cofre
        .configurar_empresa(&empresa, &perfil_mei())
        .expect("configura perfil");
    assert!(
        cofre.certificado(&empresa, "a1").is_err(),
        "emissão continua estrita"
    );
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let sonda = SondaFalsa::responde_ok();
    let emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_sonda(&sonda);

    let relatorio = emissor.diagnosticar();

    assert!(!relatorio.ok);
    assert!(relatorio.falhou(CHAVE_CERTIFICADO));
    let certificado = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("certificado");
    assert!(
        certificado.detalhe.contains("titular"),
        "{}",
        certificado.detalhe
    );
    assert!(
        certificado.detalhe.contains(CNPJ_OUTRO),
        "{}",
        certificado.detalhe
    );
    assert!(relatorio.passou(CHAVE_COFRE));
    assert!(relatorio.passou(CHAVE_PERFIL));
    assert!(relatorio.passou(CHAVE_AMBIENTE));
    assert!(relatorio.passou(CHAVE_CONVENIO));
    assert!(relatorio.passou(CHAVE_SEFIN));
    assert!(relatorio.passou(CHAVE_ADN));
    assert_eq!(sonda.urls().len(), 2);
}

#[test]
fn diagnostico_reporta_perfil_ausente_e_segue_verificando() {
    let empresa = empresa();
    let cofre = cofre_para_diagnostico("diag-sem-perfil", false);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::default();
    let sonda = SondaFalsa::responde_ok();
    let emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_sonda(&sonda);

    let relatorio = emissor.diagnosticar();

    assert!(!relatorio.ok);
    assert!(relatorio.passou(CHAVE_COFRE));
    assert!(relatorio.falhou(CHAVE_PERFIL));
    assert!(relatorio.falhou(CHAVE_CONVENIO));
    assert!(relatorio.passou(CHAVE_CERTIFICADO));
    assert!(relatorio.passou(CHAVE_AMBIENTE));
    assert!(relatorio.passou(CHAVE_SEFIN));
    assert!(relatorio.passou(CHAVE_ADN));
    assert!(executor.pedidos().is_empty());
}

#[test]
fn diagnostico_recusa_certificado_de_outro_cnpj() {
    let outro = Cnpj::parse(CNPJ_OUTRO).expect("CNPJ sintético");
    let pki = pki_de("diag-outro-titular", CNPJ_OUTRO);
    let certificado = CertificadoA1::abrir(&pki.pfx, SENHA, &outro).expect("A1 do outro CNPJ");

    let verificacao = avaliar_certificado(&certificado, "a1", &empresa(), SystemTime::now());

    assert_eq!(verificacao.status, StatusVerificacao::Falha);
    assert!(
        verificacao.detalhe.contains("titular"),
        "{}",
        verificacao.detalhe
    );
    assert!(
        verificacao.detalhe.contains(CNPJ_OUTRO),
        "{}",
        verificacao.detalhe
    );
    assert!(!verificacao.sucesso());
}

#[test]
fn diagnostico_reporta_classificacao_das_sondas() {
    let casos = [
        (
            ResultadoSonda::renegociacao("pedido repetido"),
            "renegociacao",
        ),
        (
            ResultadoSonda::certificado_recusado(Some(403), "certificado recusado"),
            "certificado_recusado",
        ),
        (
            ResultadoSonda::falha_de_rede("host inexistente"),
            "falha_de_rede",
        ),
    ];
    for (resultado, esperado) in casos {
        let empresa = empresa();
        let cofre = cofre_para_diagnostico("diag-sonda", true);
        let journal = Journal::em_memoria().expect("journal");
        let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
        let sonda = SondaFalsa::com(vec![resultado.clone(), resultado]);
        let emissor = Emissor::novo(cofre, journal, empresa, &executor)
            .expect("emissor")
            .com_sonda(&sonda);

        let relatorio = emissor.diagnosticar();

        assert!(!relatorio.ok);
        for chave in [CHAVE_SEFIN, CHAVE_ADN] {
            let verificacao = relatorio.verificacao(chave).expect("sonda");
            assert_eq!(verificacao.status, StatusVerificacao::Falha, "{chave}");
            assert_eq!(verificacao.classificacao, Some(esperado), "{chave}");
        }
        assert!(relatorio.passou(CHAVE_COFRE));
        assert!(relatorio.passou(CHAVE_CERTIFICADO));
        assert!(relatorio.passou(CHAVE_CONVENIO));
    }
}

#[test]
fn diagnostico_avisa_renegociacao_em_falha_de_tls() {
    let empresa = empresa();
    let cofre = cofre_para_diagnostico("diag-falha-tls", true);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let sonda = SondaFalsa::com(vec![
        ResultadoSonda::falha_tls("conexão encerrada"),
        ResultadoSonda::falha_tls("conexão encerrada"),
    ]);
    let emissor = Emissor::novo(cofre, journal, empresa, &executor)
        .expect("emissor")
        .com_sonda(&sonda);

    let relatorio = emissor.diagnosticar();

    let adn = relatorio.verificacao(CHAVE_ADN).expect("sonda do ADN");
    assert_eq!(adn.classificacao, Some("falha_tls"));
    assert!(
        adn.detalhe.contains("renegociação recusada"),
        "{}",
        adn.detalhe
    );
}

#[test]
fn diagnostico_reprova_producao_com_kill_switch_bloqueado() {
    let empresa = empresa();
    let cofre = cofre_para_diagnostico("diag-producao", true);
    let journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    journal
        .promover_empresa(&empresa, "a1")
        .expect("promoção para produção");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let sonda = SondaFalsa::responde_ok();
    let emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchFixo(false)),
    )
    .expect("emissor")
    .com_sonda(&sonda);

    let relatorio = emissor.diagnosticar();

    assert!(!relatorio.ok);
    assert_eq!(relatorio.ambiente, "producao");
    assert!(relatorio.falhou(CHAVE_AMBIENTE));
    let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
    assert!(
        ambiente.detalhe.contains("kill switch bloqueado"),
        "{}",
        ambiente.detalhe
    );
    assert!(relatorio.passou(CHAVE_CERTIFICADO));
    assert!(relatorio.passou(CHAVE_CONVENIO));
    assert!(relatorio.passou(CHAVE_SEFIN));
}

#[test]
fn diagnostico_sem_sonda_reporta_motivo_sem_esconder_as_outras() {
    let empresa = empresa();
    let cofre = cofre_para_diagnostico("diag-sem-sonda", true);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(200, convenio_json()))]);
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let relatorio = emissor.diagnosticar();

    assert!(!relatorio.ok);
    assert!(relatorio.falhou(CHAVE_SEFIN));
    assert!(relatorio.falhou(CHAVE_ADN));
    assert!(relatorio.passou(CHAVE_AMBIENTE));
    assert!(relatorio.passou(CHAVE_CONVENIO));
}

#[test]
fn http_404_com_erro_string_deixa_operacao_desconhecida() {
    let empresa = empresa();
    let pki = pki("http-404-desconhecida");
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, "{\"erro\":\"Not Found\"}"))]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let operacao = emissor
        .preparar_nfse(&dps(TpAmb::Homologacao))
        .expect("prepara")
        .id();

    let erro = emissor
        .confirmar_nfse(operacao)
        .expect_err("404 operacional");
    match erro {
        ErroEmissor::Nfse(ErroNfse::Http { status, corpo }) => {
            assert_eq!(status, 404);
            assert!(corpo.contains("Not Found"), "corpo: {corpo:?}");
        }
        outro => panic!("esperava erro HTTP 404: {outro:?}"),
    }
    let estado = emissor
        .journal()
        .operacao(operacao)
        .expect("operacao")
        .estado;
    assert_eq!(estado, EstadoOperacao::Desconhecida);

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        400,
        corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
    ))]);
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let operacao = emissor
        .preparar_nfse(&dps(TpAmb::Homologacao))
        .expect("prepara")
        .id();
    let erro = emissor
        .confirmar_nfse(operacao)
        .expect_err("400 com code numerico");
    match erro {
        ErroEmissor::Nfse(ErroNfse::Http { status, .. }) => assert_eq!(status, 400),
        outro => panic!("esperava erro HTTP 400: {outro:?}"),
    }
    assert_eq!(
        emissor
            .journal()
            .operacao(operacao)
            .expect("operacao")
            .estado,
        EstadoOperacao::Desconhecida
    );
}

#[test]
fn pedido_invalido_e_mei_com_percentual_falham_antes_do_journal_e_da_rede() {
    let empresa = empresa();
    let pki = pki("pedido-invalido");
    let cofre = cofre_com_perfil_mei(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::default();
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let invalidos = [
        r#"{"id_venda":"venda-1","valor":"10.00","desconhecido":true}"#.to_owned(),
        r#"{"id_venda":"com espaco","valor":"10.00"}"#.to_owned(),
        r#"{"id_venda":"venda-1","valor":"12.345"}"#.to_owned(),
        r#"{"id_venda":"venda-1","valor":"1e2"}"#.to_owned(),
        r#"{"id_venda":"venda-1","valor":"1,5"}"#.to_owned(),
        r#"{"id_venda":"venda-1","valor":"0"}"#.to_owned(),
        r#"{"id_venda":"venda-1","valor":"10.00","percentual_tributos_sn":"2.00"}"#.to_owned(),
    ];
    for (indice, texto) in invalidos.iter().enumerate() {
        let erro = emissor.emitir_pedido(texto).expect_err("pedido invalido");
        if indice == invalidos.len() - 1 {
            assert!(erro.to_string().contains("E0710"), "{erro}");
        }
    }
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );
    assert!(executor.pedidos().is_empty());
    let preparada = emissor
        .preparar_pedido(r#"{"id_venda":"venda-ok","valor":"10.00"}"#)
        .expect("pedido valido");
    let operacao = emissor
        .journal()
        .operacao(preparada.id())
        .expect("operacao");
    assert!(operacao.xml_preparado.contains("<nDPS>1</nDPS>"));

    let executor = ExecutorFalso::com(vec![Ok(resposta(
        422,
        corpo_erros(serde_json::json!([{
            "codigo": "   ",
            "descricao": "sem codigo valido"
        }])),
    ))]);
    let journal = Journal::em_memoria().expect("journal");
    let mut emissor = Emissor::novo(
        cofre_com_perfil_mei(&empresa, &pki),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor");
    let preparada = emissor
        .preparar_pedido(r#"{"id_venda":"venda-r5","valor":"10.00"}"#)
        .expect("pedido valido");
    let erro = emissor
        .confirmar_nfse(preparada.id())
        .expect_err("422 sem codigo valido");
    assert!(matches!(
        erro,
        ErroEmissor::Nfse(ErroNfse::Http { status: 422, .. })
    ));
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("operacao")
            .estado,
        EstadoOperacao::Desconhecida
    );
}

#[test]
fn r5_r6_emissao_xml_cru_classifica_e_estado_no_journal() {
    let empresa = empresa();
    let pki = pki("r5-r6-xml");
    let xml = dps(TpAmb::Homologacao).para_xml().expect("xml");
    let casos: Vec<CasoNfse> = vec![
        (
            "409 fiscal",
            vec![
                Ok(resposta(409, corpo_rejeicao())),
                Ok(resposta(404, b"{}".to_vec())),
            ],
            EsperadoNfse::Desconhecido,
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 corpo indecodificavel",
            vec![Ok(resposta(409, b"<html>409</html>".to_vec()))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 corpo vazio",
            vec![Ok(resposta(409, Vec::new()))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 sem codigo valido",
            vec![Ok(resposta(
                409,
                corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "x"}])),
            ))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "401 com corpo fiscal",
            vec![Ok(resposta(401, corpo_rejeicao()))],
            EsperadoNfse::Http(401),
            EstadoOperacao::Desconhecida,
        ),
        (
            "403 com corpo fiscal",
            vec![Ok(resposta(403, corpo_rejeicao()))],
            EsperadoNfse::Http(403),
            EstadoOperacao::Desconhecida,
        ),
        (
            "408 com corpo fiscal",
            vec![Ok(resposta(408, corpo_rejeicao()))],
            EsperadoNfse::Http(408),
            EstadoOperacao::Desconhecida,
        ),
        (
            "429 com corpo fiscal",
            vec![Ok(resposta(429, corpo_rejeicao()))],
            EsperadoNfse::Http(429),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 code numero",
            vec![Ok(resposta(
                400,
                corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ))],
            EsperadoNfse::Http(400),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 codigo so espacos",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "DPS invalida"}])),
            ))],
            EsperadoNfse::Http(400),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 code valido com codigo invalido",
            vec![
                Ok(resposta(
                    400,
                    corpo_com_erro(serde_json::json!({
                        "codigo": " ",
                        "code": "E0014",
                        "descricao": "duplicada"
                    })),
                )),
                Ok(resposta(404, b"{}".to_vec())),
            ],
            EsperadoNfse::Desconhecido,
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 codigo e code conflitantes",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{
                    "codigo": "E0001",
                    "code": "E9999",
                    "descricao": "DPS invalida"
                }])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0001", "DPS invalida")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 colecao mista",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([
                    {"codigo": 404, "descricao": "numero nao conta"},
                    {"codigo": "E0002", "descricao": "codigo valido"}
                ])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0002", "codigo valido")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 e0014",
            vec![
                Ok(resposta(
                    400,
                    corpo_erros(serde_json::json!([{"codigo": "E0014", "descricao": "duplicada"}])),
                )),
                Ok(resposta(404, b"{}".to_vec())),
            ],
            EsperadoNfse::Desconhecido,
            EstadoOperacao::Desconhecida,
        ),
        (
            "422 fiscal",
            vec![Ok(resposta(422, corpo_rejeicao()))],
            EsperadoNfse::Rejeitada(erros_corpo_rejeicao()),
            EstadoOperacao::Rejeitada,
        ),
        (
            "200 sem XML code numero",
            vec![Ok(resposta(
                200,
                corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("404", "Not Found")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "200 sem XML sem erros",
            vec![Ok(resposta(200, b"{}".to_vec()))],
            EsperadoNfse::Json,
            EstadoOperacao::Desconhecida,
        ),
    ];
    for (nome, respostas, esperado, estado) in casos {
        let executor = ExecutorFalso::com(respostas);
        let cofre = cofre_com_certificado(&empresa, &pki);
        let journal = Journal::em_memoria().expect("journal");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let operacao = emissor.preparar_nfse_xml(&xml).expect("prepara").id();
        let resultado = emissor.confirmar_nfse(operacao);
        conferir_resultado_nfse(nome, resultado, esperado, &emissor, operacao, estado);
        if matches!(nome, "400 e0014" | "400 code valido com codigo invalido") {
            assert!(
                emissor
                    .journal()
                    .saltos_dps(operacao)
                    .expect("saltos")
                    .is_empty(),
                "{nome}: XML cru não deve renumerar"
            );
        }
    }
}

#[test]
fn r5_r6_emissao_por_pedido_classifica_e_estado_no_journal() {
    let empresa = empresa();
    let pki = pki("r5-r6-pedido");
    let json = pedido_json("venda-r5-r6").to_string();
    let casos: Vec<CasoNfse> = vec![
        (
            "409 fiscal",
            vec![
                Ok(resposta(409, corpo_rejeicao())),
                Ok(resposta(404, b"{}".to_vec())),
            ],
            EsperadoNfse::Desconhecido,
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 corpo indecodificavel",
            vec![Ok(resposta(409, b"<html>409</html>".to_vec()))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 corpo vazio",
            vec![Ok(resposta(409, Vec::new()))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 sem codigo valido",
            vec![Ok(resposta(
                409,
                corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "x"}])),
            ))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "401 com corpo fiscal",
            vec![Ok(resposta(401, corpo_rejeicao()))],
            EsperadoNfse::Http(401),
            EstadoOperacao::Desconhecida,
        ),
        (
            "403 com corpo fiscal",
            vec![Ok(resposta(403, corpo_rejeicao()))],
            EsperadoNfse::Http(403),
            EstadoOperacao::Desconhecida,
        ),
        (
            "408 com corpo fiscal",
            vec![Ok(resposta(408, corpo_rejeicao()))],
            EsperadoNfse::Http(408),
            EstadoOperacao::Desconhecida,
        ),
        (
            "429 com corpo fiscal",
            vec![Ok(resposta(429, corpo_rejeicao()))],
            EsperadoNfse::Http(429),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 code numero",
            vec![Ok(resposta(
                400,
                corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ))],
            EsperadoNfse::Http(400),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 codigo so espacos",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "DPS invalida"}])),
            ))],
            EsperadoNfse::Http(400),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 code valido com codigo invalido e0014",
            vec![
                Ok(resposta(
                    400,
                    corpo_com_erro(serde_json::json!({
                        "codigo": " ",
                        "code": "E0014",
                        "descricao": "duplicada"
                    })),
                )),
                Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
            ],
            EsperadoNfse::Autorizada,
            EstadoOperacao::Autorizada,
        ),
        (
            "400 codigo e code conflitantes",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{
                    "codigo": "E0001",
                    "code": "E9999",
                    "descricao": "DPS invalida"
                }])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0001", "DPS invalida")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 colecao mista",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([
                    {"codigo": 404, "descricao": "numero nao conta"},
                    {"codigo": "E0002", "descricao": "codigo valido"}
                ])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0002", "codigo valido")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 e0014",
            vec![
                Ok(resposta(400, corpo_e0014("DPS-velho"))),
                Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
            ],
            EsperadoNfse::Autorizada,
            EstadoOperacao::Autorizada,
        ),
        (
            "409 e0014",
            vec![
                Ok(resposta(409, corpo_e0014("DPS-velho"))),
                Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
            ],
            EsperadoNfse::Autorizada,
            EstadoOperacao::Autorizada,
        ),
        (
            "400 codigo com espacos e0014",
            vec![
                Ok(resposta(
                    400,
                    corpo_erros(
                        serde_json::json!([{"codigo": " E0014 ", "descricao": "duplicada"}]),
                    ),
                )),
                Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
            ],
            EsperadoNfse::Autorizada,
            EstadoOperacao::Autorizada,
        ),
        (
            "409 codigo com espacos e0014",
            vec![
                Ok(resposta(
                    409,
                    corpo_erros(
                        serde_json::json!([{"codigo": " E0014 ", "descricao": "duplicada"}]),
                    ),
                )),
                Ok(resposta(201, corpo_autorizacao(TpAmb::Homologacao))),
            ],
            EsperadoNfse::Autorizada,
            EstadoOperacao::Autorizada,
        ),
        (
            "422 fiscal",
            vec![Ok(resposta(422, corpo_rejeicao()))],
            EsperadoNfse::Rejeitada(erros_corpo_rejeicao()),
            EstadoOperacao::Rejeitada,
        ),
        (
            "200 sem XML code numero",
            vec![Ok(resposta(
                200,
                corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("404", "Not Found")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "200 sem XML sem erros",
            vec![Ok(resposta(200, b"{}".to_vec()))],
            EsperadoNfse::Json,
            EstadoOperacao::Desconhecida,
        ),
    ];
    for (nome, respostas, esperado, estado) in casos {
        let executor = ExecutorFalso::com(respostas);
        let cofre = cofre_com_perfil(&empresa, &pki);
        let journal = Journal::em_memoria().expect("journal");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)
            .expect("emissor")
            .com_relogio(relogio_pedido());
        let operacao = emissor.preparar_pedido(&json).expect("prepara").id();
        let resultado = emissor.confirmar_nfse(operacao);
        conferir_resultado_nfse(nome, resultado, esperado, &emissor, operacao, estado);
        if nome.ends_with("e0014") {
            let atual = emissor.journal().operacao(operacao).expect("operação");
            assert_eq!(numero_da_dps(&atual.xml_preparado), 2, "{nome}");
            assert_eq!(
                emissor
                    .journal()
                    .saltos_dps(operacao)
                    .expect("saltos")
                    .len(),
                1,
                "{nome}"
            );
            assert_eq!(executor.pedidos().len(), 2, "{nome}");
        }
    }
}

#[test]
fn r5_r6_evento_classifica_e_estado_no_journal() {
    let empresa = empresa();
    let pki = pki("r5-r6-evento");
    let pedido = evento();
    let casos: Vec<CasoNfse> = vec![
        (
            "409 fiscal",
            vec![Ok(resposta(409, corpo_rejeicao()))],
            EsperadoNfse::Rejeitada(erros_corpo_rejeicao()),
            EstadoOperacao::Rejeitada,
        ),
        (
            "409 corpo indecodificavel",
            vec![Ok(resposta(409, b"<html>409</html>".to_vec()))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 corpo vazio",
            vec![Ok(resposta(409, Vec::new()))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "409 sem codigo valido",
            vec![Ok(resposta(
                409,
                corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "x"}])),
            ))],
            EsperadoNfse::Http(409),
            EstadoOperacao::Desconhecida,
        ),
        (
            "401 com corpo fiscal",
            vec![Ok(resposta(401, corpo_rejeicao()))],
            EsperadoNfse::Http(401),
            EstadoOperacao::Desconhecida,
        ),
        (
            "403 com corpo fiscal",
            vec![Ok(resposta(403, corpo_rejeicao()))],
            EsperadoNfse::Http(403),
            EstadoOperacao::Desconhecida,
        ),
        (
            "408 com corpo fiscal",
            vec![Ok(resposta(408, corpo_rejeicao()))],
            EsperadoNfse::Http(408),
            EstadoOperacao::Desconhecida,
        ),
        (
            "429 com corpo fiscal",
            vec![Ok(resposta(429, corpo_rejeicao()))],
            EsperadoNfse::Http(429),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 code numero",
            vec![Ok(resposta(
                400,
                corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ))],
            EsperadoNfse::Http(400),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 codigo so espacos",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"codigo": "   ", "descricao": "DPS invalida"}])),
            ))],
            EsperadoNfse::Http(400),
            EstadoOperacao::Desconhecida,
        ),
        (
            "400 code valido com codigo invalido",
            vec![Ok(resposta(
                400,
                corpo_com_erro(serde_json::json!({
                    "codigo": " ",
                    "code": "E0014",
                    "descricao": "duplicada"
                })),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0014", "duplicada")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 codigo e code conflitantes",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{
                    "codigo": "E0001",
                    "code": "E9999",
                    "descricao": "DPS invalida"
                }])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0001", "DPS invalida")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 colecao mista",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([
                    {"codigo": 404, "descricao": "numero nao conta"},
                    {"codigo": "E0002", "descricao": "codigo valido"}
                ])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0002", "codigo valido")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 alias code valido",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"code": "E0003", "descricao": "alias"}])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0003", "alias")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 codigo com espacos nas pontas",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"codigo": " E0004 ", "descricao": "recortado"}])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0004", "recortado")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 e0014",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"codigo": "E0014", "descricao": "duplicada"}])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("E0014", "duplicada")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "422 fiscal",
            vec![Ok(resposta(422, corpo_rejeicao()))],
            EsperadoNfse::Rejeitada(erros_corpo_rejeicao()),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 string 404 passa",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{"codigo": "404", "descricao": "Not Found"}])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("404", "Not Found")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "400 string Not Found passa",
            vec![Ok(resposta(
                400,
                corpo_erros(serde_json::json!([{
                    "code": "Not Found",
                    "descricao": "texto livre"
                }])),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("Not Found", "texto livre")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "200 sem XML code numero",
            vec![Ok(resposta(
                200,
                corpo_com_erro(serde_json::json!({"code": 404, "message": "Not Found"})),
            ))],
            EsperadoNfse::Rejeitada(erro_simples("404", "Not Found")),
            EstadoOperacao::Rejeitada,
        ),
        (
            "200 sem XML sem erros",
            vec![Ok(resposta(200, b"{}".to_vec()))],
            EsperadoNfse::Json,
            EstadoOperacao::Desconhecida,
        ),
    ];
    for (nome, respostas, esperado, estado) in casos {
        let executor = ExecutorFalso::com(respostas);
        let cofre = cofre_com_certificado(&empresa, &pki);
        let journal = Journal::em_memoria().expect("journal");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let operacao = emissor
            .preparar_cancelamento(&pedido)
            .expect("prepara")
            .id();
        let resultado = emissor.confirmar_cancelamento(operacao);
        conferir_resultado_nfse(nome, resultado, esperado, &emissor, operacao, estado);
    }
}

fn escrever_debug<T: Debug>(valor: &T) -> String {
    struct Envolto<'a, T: Debug>(&'a T);
    impl<T: Debug> std::fmt::Display for Envolto<'_, T> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            Debug::fmt(self.0, f)
        }
    }
    format!("{}", Envolto(valor))
}

#[derive(Debug, Clone, Copy)]
enum CorrupcaoAmbiente {
    TextoDesconhecido,
    LinhaApagada,
    TabelaIlegivel,
}

macro_rules! sql_corrupcao {
    ($corrupcao:expr) => {
        match $corrupcao {
            CorrupcaoAmbiente::TextoDesconhecido => {
                "PRAGMA ignore_check_constraints = ON; UPDATE empresas SET ambiente = 'ambiente-invalido'"
            }
            CorrupcaoAmbiente::LinhaApagada => "DELETE FROM empresas",
            CorrupcaoAmbiente::TabelaIlegivel => "DROP TABLE empresas",
        }
    };
}

impl CorrupcaoAmbiente {
    fn sql(self) -> &'static str {
        sql_corrupcao!(self)
    }
}

struct KillSwitchAdultera {
    caminho: PathBuf,
    corrupcao: CorrupcaoAmbiente,
    consultas: Arc<std::sync::atomic::AtomicUsize>,
}

impl KillSwitch for KillSwitchAdultera {
    fn producao_permitida(&self) -> bool {
        let consulta = self.consultas.fetch_add(1, Ordering::SeqCst);
        if consulta == 0 {
            let sql = self.corrupcao.sql();
            let conn = rusqlite::Connection::open(&self.caminho).expect("segunda conexão");
            conn.execute_batch(sql).expect("corrompe ambiente");
        }
        true
    }
}

struct KillSwitchRebaixa {
    caminho: PathBuf,
    liberado: bool,
    consultas: Arc<std::sync::atomic::AtomicUsize>,
}

impl KillSwitch for KillSwitchRebaixa {
    fn producao_permitida(&self) -> bool {
        let consulta = self.consultas.fetch_add(1, Ordering::SeqCst);
        if consulta == 0 {
            let conn = rusqlite::Connection::open(&self.caminho).expect("segunda conexão");
            conn.execute_batch(
                "UPDATE empresas SET ambiente = 'homologacao', certificado_id = NULL",
            )
            .expect("rebaixa empresa");
        }
        self.liberado
    }
}

#[derive(Default)]
struct ExecutorRegistra {
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorRegistra {
    fn pedidos(&self) -> Vec<Requisicao> {
        self.pedidos.lock().expect("pedidos").clone()
    }
}

impl Executor for ExecutorRegistra {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos
            .lock()
            .expect("pedidos")
            .push(requisicao.clone());
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
            "https://exemplo.invalid".to_owned(),
        )))
    }
}

fn snapshot_banco_journal(caminho: &Path, incluir_empresas: bool) -> String {
    let conn = rusqlite::Connection::open(caminho).expect("snapshot sqlite");
    let tabelas: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .expect("prepara tabelas");
        stmt.query_map([], |row| row.get::<_, String>(0))
            .expect("consulta tabelas")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê tabelas")
    };
    let mut conteudo = Vec::new();
    for tabela in tabelas {
        if !incluir_empresas && tabela == "empresas" {
            continue;
        }
        conteudo.push(format!("T:{tabela}"));
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{tabela}\""))
            .expect("prepara conteúdo");
        let colunas = stmt.column_count();
        let linhas = stmt
            .query_map([], |row| {
                let mut campos = Vec::new();
                for indice in 0..colunas {
                    let valor: rusqlite::types::Value = row.get(indice)?;
                    campos.push(format!("{valor:?}"));
                }
                Ok(campos.join("|"))
            })
            .expect("consulta conteúdo")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê conteúdo");
        conteudo.extend(linhas);
    }
    carimbar::hash_conteudo(&conteudo.join("\n"))
}

fn preparar_journal_producao(caminho: &Path, empresa: &Cnpj) {
    let _ = std::fs::remove_file(caminho);
    let journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(empresa).expect("empresa");
    journal
        .promover_empresa(empresa, "a1")
        .expect("promove produção");
}

fn emitir_nfse_producao_para_teste(
    caminho: &Path,
    empresa: &Cnpj,
    pki: &Pki,
    executor: &dyn Executor,
) -> i64 {
    let cofre = cofre_com_certificado(empresa, pki);
    let journal = Journal::abrir(caminho).expect("journal preparação");
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        *empresa,
        executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor preparação");
    emissor
        .preparar_nfse(&dps(TpAmb::Producao))
        .expect("prepara produção")
        .id()
}

#[test]
fn confirmar_nfse_nao_transmite_quando_ambiente_falha_apos_validacao() {
    let pki = pki("confirmar-nfse-falha-ambiente");
    let empresa = empresa();
    let corrupcoes = [
        CorrupcaoAmbiente::TextoDesconhecido,
        CorrupcaoAmbiente::LinhaApagada,
        CorrupcaoAmbiente::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let dir = diretorio("confirmar-nfse-falha-ambiente");
        let caminho = dir.join(format!("journal-{indice}.db"));
        preparar_journal_producao(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::default();
        let id = emitir_nfse_producao_para_teste(&caminho, &empresa, &pki, &executor_preparo);
        let antes = snapshot_banco_journal(&caminho, false);
        let consultas = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_com_certificado(&empresa, &pki),
            Journal::abrir(&caminho).expect("journal confirmação"),
            empresa,
            &executor,
            Box::new(KillSwitchAdultera {
                caminho: caminho.clone(),
                corrupcao,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor.confirmar_nfse(id).expect_err("ambiente ilegível");
        assert!(
            matches!(
                erro,
                ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
            ),
            "{corrupcao:?}: {erro:?}"
        );
        assert_eq!(consultas.load(Ordering::SeqCst), 1, "{corrupcao:?}");
        assert!(executor.pedidos().is_empty(), "{corrupcao:?}");
        assert_eq!(
            snapshot_banco_journal(&caminho, false),
            antes,
            "{corrupcao:?}"
        );
    }
}

#[test]
fn confirmar_cancelamento_nao_transmite_quando_ambiente_falha_apos_validacao() {
    let pki = pki("confirmar-cancelamento-falha-ambiente");
    let empresa = empresa();
    let corrupcoes = [
        CorrupcaoAmbiente::TextoDesconhecido,
        CorrupcaoAmbiente::LinhaApagada,
        CorrupcaoAmbiente::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let dir = diretorio("confirmar-cancelamento-falha-ambiente");
        let caminho = dir.join(format!("journal-{indice}.db"));
        preparar_journal_producao(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::default();
        let id = {
            let cofre = cofre_com_certificado(&empresa, &pki);
            let journal = Journal::abrir(&caminho).expect("journal preparação");
            let mut emissor = Emissor::com_kill_switch(
                cofre,
                journal,
                empresa,
                &executor_preparo,
                Box::new(KillSwitchFixo(true)),
            )
            .expect("emissor preparação");
            let mut evento = evento();
            evento.ambiente = TpAmb::Producao;
            evento.chave = chave_sintetica(TpAmb::Producao);
            emissor
                .preparar_cancelamento(&evento)
                .expect("prepara cancelamento")
                .id()
        };
        let antes = snapshot_banco_journal(&caminho, false);
        let consultas = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_com_certificado(&empresa, &pki),
            Journal::abrir(&caminho).expect("journal confirmação"),
            empresa,
            &executor,
            Box::new(KillSwitchAdultera {
                caminho: caminho.clone(),
                corrupcao,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor
            .confirmar_cancelamento(id)
            .expect_err("ambiente ilegível");
        assert!(
            matches!(
                erro,
                ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
            ),
            "{corrupcao:?}: {erro:?}"
        );
        assert_eq!(consultas.load(Ordering::SeqCst), 1, "{corrupcao:?}");
        assert!(executor.pedidos().is_empty(), "{corrupcao:?}");
        assert_eq!(
            snapshot_banco_journal(&caminho, false),
            antes,
            "{corrupcao:?}"
        );
    }
}

#[test]
fn rebaixamento_concorrente_bloqueia_producao_nfse() {
    let pki = pki("rebaixamento-concorrente-nfse");
    let empresa = empresa();
    for (indice, liberado) in [false, true].into_iter().enumerate() {
        let dir = diretorio("rebaixamento-concorrente-nfse");
        let caminho = dir.join(format!("journal-{indice}.db"));
        preparar_journal_producao(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::default();
        let id = emitir_nfse_producao_para_teste(&caminho, &empresa, &pki, &executor_preparo);
        let antes = snapshot_banco_journal(&caminho, false);
        let consultas = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_com_certificado(&empresa, &pki),
            Journal::abrir(&caminho).expect("journal confirmação"),
            empresa,
            &executor,
            Box::new(KillSwitchRebaixa {
                caminho: caminho.clone(),
                liberado,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor
            .confirmar_nfse(id)
            .expect_err("rebaixamento bloqueia");
        if liberado {
            assert!(
                matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id_erro) if id_erro == id),
                "{erro:?}"
            );
        } else {
            assert!(matches!(erro, ErroEmissor::ProducaoBloqueada), "{erro:?}");
        }
        assert_eq!(consultas.load(Ordering::SeqCst), 1);
        assert!(executor.pedidos().is_empty());
        assert_eq!(snapshot_banco_journal(&caminho, false), antes);
    }
}

#[test]
fn ambiente_ilegivel_bloqueia_acoes_e_diagnostico_sem_rede_nem_gravacao() {
    let pki = pki("ambiente-ilegivel-acoes");
    let empresa = empresa();
    let corrupcoes = [
        CorrupcaoAmbiente::TextoDesconhecido,
        CorrupcaoAmbiente::LinhaApagada,
        CorrupcaoAmbiente::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let dir = diretorio("ambiente-ilegivel-acoes");
        let caminho = dir.join(format!("journal-{indice}.db"));
        let _ = std::fs::remove_file(&caminho);
        let executor = ExecutorRegistra::default();
        let sonda = SondaFalsa::responde_ok();
        let cofre = cofre_com_perfil_mei(&empresa, &pki);
        let journal = Journal::abrir(&caminho).expect("journal");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)
            .expect("emissor")
            .com_sonda(&sonda);
        let mut dps_manual = dps(TpAmb::Homologacao);
        dps_manual.numero = NumeroDps::new(2).expect("número");
        let emitir = emissor
            .preparar_nfse(&dps_manual)
            .expect("operação de emissão")
            .id();
        let cancelar = emissor
            .preparar_cancelamento(&evento())
            .expect("operação de cancelamento")
            .id();
        let pedido = emissor
            .preparar_pedido(&pedido_json("venda-guarda").to_string())
            .expect("pedido")
            .id();
        let conn = rusqlite::Connection::open(&caminho).expect("segunda conexão");
        conn.execute_batch(sql_corrupcao!(corrupcao))
            .expect("corrompe ambiente");
        drop(conn);
        assert!(emissor.ambiente().eh_producao());
        let debug = escrever_debug(&emissor);
        assert!(debug.contains("Emissor"), "{debug}");
        assert!(debug.contains("ambiente: None"), "{debug}");
        assert!(!debug.contains("Homologacao"), "{debug}");
        let antes = snapshot_banco_journal(&caminho, true);
        let erros = [
            emissor
                .preparar_nfse(&dps(TpAmb::Homologacao))
                .expect_err("preparar_nfse"),
            emissor
                .preparar_nfse_xml(&dps_xml(TpAmb::Homologacao))
                .expect_err("preparar_nfse_xml"),
            emissor
                .preparar_pedido(&pedido_json("venda-bloqueada").to_string())
                .expect_err("preparar_pedido"),
            emissor
                .preparar_cancelamento(&evento())
                .expect_err("preparar_cancelamento"),
            emissor
                .consultar_nfse(&chave_sintetica(TpAmb::Homologacao))
                .expect_err("consultar_nfse"),
            emissor
                .consultar_convenio(MUNICIPIO, true)
                .expect_err("consultar_convenio"),
            emissor
                .consultar_aliquota(MUNICIPIO, "010101", "2026-11", true)
                .expect_err("consultar_aliquota"),
            emissor.sincronizar_adn(1).expect_err("sincronizar_adn"),
            emissor.documentos_adn().expect_err("documentos_adn"),
            emissor.confirmar_nfse(emitir).expect_err("confirmar_nfse"),
            emissor
                .reconciliar_nfse(emitir)
                .expect_err("reconciliar_nfse"),
            emissor.gerar_danfse(emitir).expect_err("gerar_danfse"),
            emissor
                .confirmar_cancelamento(cancelar)
                .expect_err("confirmar_cancelamento"),
            emissor
                .id_venda_da_operacao(pedido)
                .expect_err("id_venda_da_operacao"),
            emissor
                .operacao_conferida(pedido)
                .expect_err("operacao_conferida"),
        ];
        for erro in erros {
            assert!(
                matches!(
                    erro,
                    ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
                ),
                "{corrupcao:?}: {erro:?}"
            );
        }
        let relatorio = emissor.diagnosticar();
        assert!(!relatorio.ok);
        assert_eq!(relatorio.ambiente, "indeterminado");
        assert_eq!(relatorio.verificacoes.len(), 7);
        let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
        assert_eq!(ambiente.status, StatusVerificacao::Falha);
        assert!(
            ambiente.detalhe.contains("ambiente indeterminado"),
            "{}",
            ambiente.detalhe
        );
        assert!(relatorio.falhou(CHAVE_CONVENIO));
        assert!(relatorio.falhou(CHAVE_SEFIN));
        assert!(relatorio.falhou(CHAVE_ADN));
        assert!(executor.pedidos().is_empty());
        assert!(sonda.urls().is_empty());
        assert_eq!(snapshot_banco_journal(&caminho, true), antes);
    }
}

#[test]
fn consulta_sem_cadastro_usa_homologacao_sem_gravar() {
    let pki = pki("consulta-sem-cadastro");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let caminho = diretorio("consulta-sem-cadastro").join("journal.db");
    let _ = std::fs::remove_file(&caminho);
    let journal = Journal::abrir(&caminho).expect("journal");
    let executor = ExecutorRegistra::default();
    let emissor = Emissor::para_consulta(cofre, journal, empresa, &executor);
    assert_eq!(
        emissor.ambiente_persistido().expect("padrão de consulta"),
        TpAmb::Homologacao
    );
    assert!(!emissor.ambiente().eh_producao());
    assert!(matches!(
        emissor.journal().ambiente_empresa(&empresa),
        Err(ErroEmissor::EmpresaNaoEncontrada(_))
    ));
    let erro = emissor
        .consultar_convenio(MUNICIPIO, true)
        .expect_err("sem resposta");
    assert!(matches!(erro, ErroEmissor::Nfse(_)), "{erro:?}");
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn producao_promovida_com_trava_liberada_confirma_nfse() {
    let pki = pki("producao-nfse-liberada");
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa, &pki);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(201, corpo_autorizacao(TpAmb::Producao)))]);
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor");
    emissor
        .promover_producao(ConfirmacaoProducao::new(empresa), "a1")
        .expect("promove");
    assert!(emissor.ambiente().eh_producao());
    assert_eq!(
        emissor.ambiente_persistido().expect("ambiente persistido"),
        TpAmb::Producao
    );
    let resultado = emissor
        .executar_nfse(&dps(TpAmb::Producao))
        .expect("emissão produção");
    assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}
