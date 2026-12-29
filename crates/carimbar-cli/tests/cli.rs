//! Testes de processo da CLI com certificado sintético e transporte replay.

#![cfg(debug_assertions)]

use carimbar::Journal;
use carimbar::bootstrap::{self, AmbienteVars};
use carimbar::dsig::verificar;
use carimbar::nfse::comprimir_b64;
use carimbar::types::{Cnpj, TpAmb};
use carimbar::vault::{ChaveMestra, Chaveiro, ChaveiroMemoria, Cofre, SERVICO_CHAVEIRO};
use carimbar::xml::Documento;
use carimbar_cli::cli;
use serde_json::json;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

const CNPJ: &str = "00000001000136";
const CNPJ_OUTRO: &str = "00000002000180";
const SENHA: &str = "senha-sintetica-123";
const KEK: &str = "0707070707070707070707070707070707070707070707070707070707070707";
const ID_DPS: &str = "DPS355030820000000100013600001000000000000001";

fn chave() -> String {
    format!("{}{}{}", "355030", CNPJ, "0".repeat(30))
}

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_carimbar")
}

fn diretorio(nome: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-{nome}"));
    std::fs::create_dir_all(&dir).expect("diretório");
    for arquivo in [
        "cofre.db",
        "cofre.db-wal",
        "cofre.db-shm",
        "journal.db",
        "journal.db-wal",
        "journal.db-shm",
    ] {
        let _ = std::fs::remove_file(dir.join(arquivo));
    }
    dir
}

fn openssl(args: &[&str]) {
    let saida = Command::new("openssl")
        .args(args)
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl disponível");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn pfx(dir: &Path, nome: &str) -> PathBuf {
    pfx_de(dir, nome, CNPJ)
}

fn pfx_de(dir: &Path, nome: &str, cnpj: &str) -> PathBuf {
    let chave = dir.join(format!("{nome}-chave.pem"));
    let cert = dir.join(format!("{nome}-cert.pem"));
    let pfx = dir.join(format!("{nome}.p12"));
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
        "/CN=EMPRESA SINTETICA CLI",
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
    pfx
}

fn pfx_expirado(dir: &Path, nome: &str) -> PathBuf {
    let chave = dir.join(format!("{nome}-exp.key"));
    let csr = dir.join(format!("{nome}-exp.csr"));
    let cert = dir.join(format!("{nome}-exp.pem"));
    let pfx = dir.join(format!("{nome}-exp.p12"));
    let ca_chave = dir.join(format!("{nome}-exp-ca.key"));
    let ca_cert = dir.join(format!("{nome}-exp-ca.pem"));
    let config = dir.join(format!("{nome}-exp-ca.cnf"));
    let index = dir.join(format!("{nome}-exp-index.txt"));
    let serial = dir.join(format!("{nome}-exp-serial"));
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
        "/CN=EMPRESA SINTETICA EXPIRADA",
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
    pfx
}

fn comando(dir: &Path, args: &[&str]) -> Command {
    let mut comando = Command::new(bin());
    comando
        .current_dir(dir)
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", dir.join("cofre.db"))
        .env("CARIMBAR_JOURNAL", dir.join("journal.db"))
        .env("CARIMBAR_SENHA_PFX", SENHA)
        .env_remove("CARIMBAR_PRODUCAO")
        .env_remove("CARIMBAR_CERTIFICADO")
        .env_remove("CARIMBAR_RAIZES")
        .env_remove("CARIMBAR_REPLAY")
        .env_remove("CARIMBAR_RELOGIO")
        .env_remove("CARIMBAR_SONDA_SEFIN")
        .env_remove("CARIMBAR_SONDA_ADN")
        .args(args);
    comando
}

fn rodar(comando: &mut Command) -> Output {
    comando
        .stdin(Stdio::null())
        .output()
        .expect("executa carimbar")
}

fn dps_xml() -> String {
    format!(
        r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infDPS Id="{ID_DPS}"><tpAmb>2</tpAmb><dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.0.2</verAplic><serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi><prest><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest><serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico de teste</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun><totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores></infDPS></DPS>"#
    )
}

fn dps_xml_invalida() -> String {
    dps_xml().replace(
        "<xDescServ>Servico sintetico de teste</xDescServ>",
        "<xDescServ></xDescServ>",
    )
}

fn nfse_xml() -> String {
    format!(
        r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{}"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="{ID_DPS}"><tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>"#,
        chave()
    )
}

fn importar_certificado(dir: &Path, id: &str) {
    let pfx = pfx(dir, id);
    let saida = rodar(&mut comando(
        dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "importar",
            "--id",
            id,
            "--pfx",
            pfx.to_str().expect("utf-8"),
        ],
    ));
    assert!(
        saida.status.success(),
        "importar {id}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn inicializar(dir: &Path) {
    let saida = rodar(&mut comando(dir, &["init"]));
    assert!(
        saida.status.success(),
        "init: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn preparar_empresa(dir: &Path) {
    inicializar(dir);
    importar_certificado(dir, "a1");
}

fn replay_autorizado(dir: &Path) {
    let corpo = json!({
        "idDps": ID_DPS,
        "chaveAcesso": chave(),
        "nfseXmlGZipB64": comprimir_b64(&nfse_xml()).expect("gzip"),
        "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
        "alertas": []
    })
    .to_string();
    let replay = json!({
        "respostas": [
            {"url_contem": "/nfse", "status": 201, "corpo": corpo}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
}

#[test]
fn help_e_version_funcionam() {
    let dir = diretorio("help");
    let ajuda = rodar(&mut comando(&dir, &["--help"]));
    assert!(ajuda.status.success());
    assert!(String::from_utf8_lossy(&ajuda.stdout).contains("empresa"));
    let versao = rodar(&mut comando(&dir, &["--version"]));
    assert!(versao.status.success());
    assert!(String::from_utf8_lossy(&versao.stdout).contains("carimbar"));
}

#[test]
fn falta_de_empresa_tem_codigo_de_uso() {
    let dir = diretorio("sem-empresa");
    inicializar(&dir);
    let saida = rodar(&mut comando(&dir, &["empresa", "listar"]));
    let stderr = String::from_utf8_lossy(&saida.stderr);
    assert_eq!(saida.status.code(), Some(2), "stderr={stderr}");
    assert!(stderr.contains("--empresa é obrigatório"), "{stderr}");
    assert!(!stderr.contains("carimbar init"), "{stderr}");
}

#[test]
fn sem_empresa_e_sem_cofre_falha_no_init_sem_criar_arquivo() {
    let dir = diretorio("sem-empresa-sem-cofre");
    let saida = rodar(&mut comando(&dir, &["empresa", "listar"]));
    let stderr = String::from_utf8_lossy(&saida.stderr);
    assert_ne!(saida.status.code(), Some(0), "stderr={stderr}");
    assert!(stderr.contains("rode carimbar init"), "{stderr}");
    assert!(!stderr.contains("--empresa é obrigatório"), "{stderr}");
    assert!(!dir.join("cofre.db").exists());
    assert!(!dir.join("journal.db").exists());
}

#[test]
fn fluxo_de_emissao_simulado_produz_xml_e_pdf() {
    let dir = diretorio("emissao");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    let corpo = json!({
        "idDps": ID_DPS,
        "chaveAcesso": chave(),
        "nfseXmlGZipB64": comprimir_b64(&nfse_xml()).expect("gzip"),
        "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
        "alertas": []
    })
    .to_string();
    let replay = json!({
        "respostas": [
            {"url_contem": "/nfse", "status": 201, "corpo": corpo}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--xml-saida",
            "autorizada.xml",
            "--pdf-saida",
            "danfse.pdf",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "emitir: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["chave"], chave());
    let xml = std::fs::read(dir.join("autorizada.xml")).expect("xml");
    assert!(String::from_utf8_lossy(&xml).contains("<NFSe"));
    let pdf = std::fs::read(dir.join("danfse.pdf")).expect("pdf");
    assert!(pdf.starts_with(b"%PDF"));
}

#[test]
fn dois_certificados_sem_escolha_falha() {
    let dir = diretorio("ambiguo");
    preparar_empresa(&dir);
    importar_certificado(&dir, "b1");
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    std::fs::write(
        dir.join("replay.json"),
        json!({"respostas": []}).to_string(),
    )
    .expect("replay");

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let erro = String::from_utf8_lossy(&saida.stderr).to_string();
    assert_eq!(saida.status.code(), Some(1), "stderr={erro}");
    assert!(erro.contains("certificado ambíguo"), "{erro}");
    assert!(erro.contains("a1"), "{erro}");
    assert!(erro.contains("b1"), "{erro}");
    assert!(
        !erro.contains("replay"),
        "a falha precisa acontecer antes do transporte: {erro}"
    );
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        0,
        "nada pode ser preparado sem certificado escolhido"
    );
}

#[test]
fn certificado_explicito_governa_assinatura() {
    let dir = diretorio("explicito");
    preparar_empresa(&dir);
    importar_certificado(&dir, "b1");
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--certificado",
            "b1",
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "emitir: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada");
    let operacao = json["operacao"].as_i64().expect("operação");

    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    let operacao = journal.operacao(operacao).expect("operação persistida");
    let enviado = operacao.xml_enviado.expect("XML enviado persistido");
    let documento = Documento::parse(enviado.as_bytes()).expect("XML enviado");
    let verificacao = verificar(&documento).expect("assinatura do XML enviado");

    let cofre = Cofre::abrir(
        dir.join("cofre.db"),
        Box::new(ChaveMestra::de_bytes([7; 32])),
    )
    .expect("cofre");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let b1 = cofre.certificado(&empresa, "b1").expect("b1");
    let a1 = cofre.certificado(&empresa, "a1").expect("a1");
    assert_eq!(
        verificacao.certificado_der(),
        b1.certificado_der(),
        "a assinatura enviada precisa usar o certificado escolhido"
    );
    assert_ne!(
        verificacao.certificado_der(),
        a1.certificado_der(),
        "o certificado que a ordem do cofre indicaria não pode assinar"
    );
}

#[test]
fn kill_switch_bloqueia_promocao_de_producao() {
    let dir = diretorio("producao");
    preparar_empresa(&dir);
    let mut comando = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    comando.env("CARIMBAR_PRODUCAO", "0");
    let saida = rodar(&mut comando);
    assert_eq!(saida.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&saida.stderr).contains("produção bloqueada"));
}

#[test]
fn promover_sem_carimbar_producao_bloqueia() {
    let dir = diretorio("producao-ausente");
    preparar_empresa(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    ));
    assert_eq!(saida.status.code(), Some(5));
    assert!(String::from_utf8_lossy(&saida.stderr).contains("produção bloqueada"));
}

#[test]
fn rejeicao_fiscal_tem_codigo_tres() {
    let dir = diretorio("rejeicao");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    let corpo = json!({
        "idDps": ID_DPS,
        "erros": [{"codigo": "E1", "descricao": "DPS invalida"}]
    })
    .to_string();
    let replay = json!({
        "respostas": [
            {"url_contem": "/nfse", "status": 400, "corpo": corpo}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert_eq!(saida.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&saida.stderr).contains("rejeitada"));
}

#[test]
fn dps_invalida_falha_sem_rede() {
    let dir = diretorio("dps-invalida");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml_invalida()).expect("dps");
    std::fs::write(
        dir.join("replay.json"),
        json!({"respostas": []}).to_string(),
    )
    .expect("replay");
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert_eq!(saida.status.code(), Some(1));
    let erro = String::from_utf8_lossy(&saida.stderr);
    assert!(erro.contains("xDescServ"), "{erro}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        0
    );
}

#[cfg(feature = "nfe-sha1")]
fn assert_nfe_incoerente_recusada_pela_cli(dir: &Path, chave: &str) {
    let nfe = format!(
        r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><serie>1</serie><nNF>2</nNF><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ></emit></infNFe></NFe>"#
    );
    std::fs::write(dir.join("nfe-incoerente.xml"), &nfe).expect("nfe incoerente");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let antes = Journal::abrir(dir.join("journal.db"))
        .expect("journal")
        .total_operacoes(&empresa, TpAmb::Homologacao)
        .expect("total antes");
    let saida = rodar(&mut comando(
        dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe-incoerente.xml",
            "--saida",
            "incoerente.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    let stdout = String::from_utf8_lossy(&saida.stdout).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(1),
        "emitir-nfe incoerente: stderr={stderr} stdout={stdout}"
    );
    assert!(
        stderr.contains("ide/nNF"),
        "erro de validação esperado antes do veto: {stderr}"
    );
    assert!(!dir.join("incoerente.xml").exists());
    let depois = Journal::abrir(dir.join("journal.db"))
        .expect("journal")
        .total_operacoes(&empresa, TpAmb::Homologacao)
        .expect("total depois");
    assert_eq!(
        depois, antes,
        "XML incoerente com a chave não pode criar operação"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn fluxo_nfe_simulado_pela_cli() {
    let dir = diretorio("nfe");
    preparar_empresa(&dir);
    let chave = carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000001112345678")
        .expect("chave")
        .as_str()
        .to_owned();
    let nfe = format!(
        r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><serie>1</serie><nNF>1</nNF><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ></emit></infNFe></NFe>"#
    );
    std::fs::write(dir.join("nfe.xml"), &nfe).expect("nfe");
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo><protNFe versao="4.00"><infProt><chNFe>{chave}</chNFe><nProt>135</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></retEnviNFe>"#
    );
    let replay =
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]});
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--saida",
            "autorizada.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "emitir-nfe: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["chave"], chave);
    assert!(dir.join("autorizada.xml").exists());
    assert_nfe_incoerente_recusada_pela_cli(&dir, &chave);
}

#[cfg(not(feature = "nfe-sha1"))]
#[test]
fn help_sem_nfe_sha1_nao_expoe_comandos_nfe() {
    let dir = diretorio("help-sem-nfe");
    let ajuda = rodar(&mut comando(&dir, &["--help"]));
    assert!(ajuda.status.success());
    let texto = String::from_utf8_lossy(&ajuda.stdout);
    for comando_nfe in [
        "emitir-nfe",
        "danfe-nfe",
        "consultar-nfe",
        "cancelar-nfe",
        "cce-nfe",
        "inutilizar-nfe",
        "reconciliar-nfe",
    ] {
        assert!(
            !texto.contains(comando_nfe),
            "{comando_nfe} não deveria aparecer sem nfe-sha1: {texto}"
        );
    }
    assert!(!texto.to_ascii_lowercase().contains("nfe"), "{texto}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn comandos_de_eventos_nfe_pela_cli() {
    let dir = diretorio("nfe-eventos");
    preparar_empresa(&dir);
    let chave = carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000001112345678")
        .expect("chave")
        .as_str()
        .to_owned();
    let ret_evento = format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>135</cStat><xMotivo>Evento registrado</xMotivo><chNFe>{chave}</chNFe><tpEvento>110111</tpEvento><nProt>135260000000001</nProt></infEvento></retEvento></retEnvEvento>"#
    );
    let ret_evento_cce =
        ret_evento.replace("<tpEvento>110111</tpEvento>", "<tpEvento>110110</tpEvento>");
    let ret_inut = r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut><cStat>102</cStat><xMotivo>Inutilizacao homologada</xMotivo><nProt>135260000000002</nProt></infInut></retInutNFe>"#;
    let replay = json!({
        "respostas": [
            {"url_contem": "recepcaoevento", "status": 200, "corpo": ret_evento.clone()},
            {"url_contem": "nfeinutilizacao4", "status": 200, "corpo": ret_inut}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
    assert_nfe_incoerente_recusada_pela_cli(&dir, &chave);

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "cancelar-nfe",
            "--chave",
            &chave,
            "--protocolo",
            "135260000000001",
            "--justificativa",
            "Cancelamento sintetico de teste",
            "--seq-evento",
            "2",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "cancelar-nfe: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let cancelamento: serde_json::Value =
        serde_json::from_slice(&saida.stdout).expect("JSON cancelamento");
    assert_eq!(cancelamento["estado"], "cancelada");
    let operacao_cancelamento = cancelamento["operacao"].as_i64().expect("op cancelamento");

    let replay = json!({
        "respostas": [
            {"url_contem": "recepcaoevento", "status": 200, "corpo": ret_evento_cce},
            {"url_contem": "nfeinutilizacao4", "status": 200, "corpo": ret_inut}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay CC-e");

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "cce-nfe",
            "--chave",
            &chave,
            "--correcao",
            "Correcao sintetica de teste",
            "--seq-evento",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "cce-nfe: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let cce: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON CC-e");
    assert_eq!(cce["estado"], "autorizada");
    assert_eq!(cce["codigo"], 135);
    let operacao_cce = cce["operacao"].as_i64().expect("op CC-e");

    let replay = json!({
        "respostas": [
            {"url_contem": "recepcaoevento", "status": 200, "corpo": ret_evento},
            {"url_contem": "nfeinutilizacao4", "status": 200, "corpo": ret_inut}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string())
        .expect("replay CC-e tipo divergente");
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "cce-nfe",
            "--chave",
            &chave,
            "--correcao",
            "Correcao sintetica de teste",
            "--seq-evento",
            "4",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        !saida.status.success(),
        "CC-e com tipo divergente não pode autorizar: stdout={} stderr={}",
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "inutilizar-nfe",
            "--uf",
            "SP",
            "--ano",
            "26",
            "--serie",
            "1",
            "--numero-inicial",
            "10",
            "--numero-final",
            "12",
            "--justificativa",
            "Inutilizacao sintetica de teste",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "inutilizar-nfe: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let inut: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON inutilizacao");
    assert_eq!(inut["estado"], "autorizada");
    assert_eq!(inut["codigo"], 102);
    let operacao_inut = inut["operacao"].as_i64().expect("op inutilizacao");

    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (operacao, tipo) in [
        (operacao_cancelamento, carimbar::TipoOperacao::CancelarNfe),
        (operacao_cce, carimbar::TipoOperacao::CceNfe),
        (operacao_inut, carimbar::TipoOperacao::InutilizarNfe),
    ] {
        let persistida = journal.operacao(operacao).expect("operação");
        assert_eq!(persistida.tipo, tipo);
        assert_eq!(persistida.estado, carimbar::EstadoOperacao::Autorizada);
        assert_eq!(persistida.empresa, empresa);
    }
}

#[test]
fn init_cli_usa_diretorio_padrao_chaveiro_em_memoria_e_e_idempotente() {
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = diretorio(&format!("init-memoria-{}-{unico}", std::process::id()));
    let env = AmbienteVars {
        xdg_data_home: Some(dir.join("xdg")),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    };
    let chaveiro = ChaveiroMemoria::novo();
    cli::executar_com_ambiente(["carimbar", "init"], env.clone(), &chaveiro)
        .expect("primeiro init");
    let dados = bootstrap::diretorio_dados(&env).expect("diretório de dados");
    let cofre_path = dados.join("cofre.db");
    let journal_path = dados.join("journal.db");
    assert!(cofre_path.is_file());
    assert!(journal_path.is_file());

    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    Journal::abrir(&journal_path)
        .expect("journal do primeiro init")
        .garantir_empresa(&empresa)
        .expect("empresa gravada no journal");

    let conta = bootstrap::conta_chaveiro(&cofre_path).expect("conta");
    let kek_antes = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("obtém KEK")
        .expect("KEK gravada pelo init");
    cli::executar_com_ambiente(["carimbar", "init"], env.clone(), &chaveiro).expect("segundo init");
    let kek_depois = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("obtém KEK")
        .expect("KEK preservada");
    assert_eq!(&kek_antes[..], &kek_depois[..]);
    assert!(cofre_path.is_file());
    assert!(journal_path.is_file());
    assert!(
        Journal::abrir(&journal_path)
            .expect("journal do segundo init")
            .ambiente_empresa(&empresa)
            .is_ok(),
        "a empresa gravada antes do segundo init precisa continuar no journal"
    );

    cli::executar_com_ambiente(
        ["carimbar", "--empresa", CNPJ, "empresa", "listar"],
        env,
        &chaveiro,
    )
    .expect("lista após init");
}

#[test]
fn empresa_listar_sem_init_falha_com_rode_carimbar_init_sem_criar_cofre() {
    let dir = diretorio("sem-init-memoria");
    let env = AmbienteVars {
        xdg_data_home: Some(dir.join("xdg")),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    };
    let chaveiro = ChaveiroMemoria::novo();
    let cofre_path = bootstrap::diretorio_dados(&env)
        .expect("diretório de dados")
        .join("cofre.db");
    let erro = cli::executar_com_ambiente(
        ["carimbar", "--empresa", CNPJ, "empresa", "listar"],
        env,
        &chaveiro,
    )
    .expect_err("sem init deveria falhar");
    assert_ne!(erro.codigo(), 0);
    assert!(erro.to_string().contains("rode carimbar init"), "{erro}");
    assert!(!cofre_path.exists());
}

#[test]
fn processo_sem_init_falha_com_rode_carimbar_init_sem_criar_arquivo() {
    let dir = diretorio("proc-sem-init");
    let dados = dir.join("xdg");
    let saida = rodar(
        Command::new(bin())
            .current_dir(&dir)
            .env_remove("CARIMBAR_KEK")
            .env_remove("CARIMBAR_COFRE")
            .env_remove("CARIMBAR_JOURNAL")
            .env_remove("CARIMBAR_RAIZES")
            .env_remove("CARIMBAR_PRODUCAO")
            .env_remove("CARIMBAR_CERTIFICADO")
            .env("XDG_DATA_HOME", &dados)
            .env("HOME", dir.join("home"))
            .env("APPDATA", dir.join("appdata"))
            .args(["--empresa", CNPJ, "empresa", "listar"]),
    );
    assert_ne!(saida.status.code(), Some(0));
    let stderr = String::from_utf8_lossy(&saida.stderr);
    assert!(stderr.contains("rode carimbar init"), "{stderr}");
    let cofre = bootstrap::diretorio_dados(&AmbienteVars {
        xdg_data_home: Some(dados),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    })
    .expect("diretório")
    .join("cofre.db");
    assert!(!cofre.exists());
}

fn comando_init(dir: &Path, dados: &Path) -> Command {
    let mut comando = Command::new(bin());
    comando
        .current_dir(dir)
        .env_remove("CARIMBAR_COFRE")
        .env_remove("CARIMBAR_JOURNAL")
        .env_remove("CARIMBAR_RAIZES")
        .env_remove("CARIMBAR_PRODUCAO")
        .env_remove("CARIMBAR_CERTIFICADO")
        .env("CARIMBAR_KEK", KEK)
        .env("XDG_DATA_HOME", dados)
        .env("HOME", dir.join("home"))
        .env("APPDATA", dir.join("appdata"))
        .args(["init"]);
    comando
}

#[test]
fn processo_init_com_env_kek_cria_no_diretorio_padrao_e_e_idempotente() {
    let dir = diretorio("proc-init");
    let dados = dir.join("xdg");
    let primeira = rodar(&mut comando_init(&dir, &dados));
    assert!(
        primeira.status.success(),
        "init: {}",
        String::from_utf8_lossy(&primeira.stderr)
    );
    let cofre = bootstrap::diretorio_dados(&AmbienteVars {
        xdg_data_home: Some(dados.clone()),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    })
    .expect("diretório")
    .join("cofre.db");
    let journal = cofre.with_file_name("journal.db");
    assert!(cofre.is_file());
    assert!(journal.is_file());
    Cofre::abrir(&cofre, Box::new(ChaveMestra::de_bytes([7; 32])))
        .expect("cofre abre com a KEK explícita");
    let segunda = rodar(&mut comando_init(&dir, &dados));
    assert!(
        segunda.status.success(),
        "segundo init: {}",
        String::from_utf8_lossy(&segunda.stderr)
    );
    Cofre::abrir(&cofre, Box::new(ChaveMestra::de_bytes([7; 32])))
        .expect("KEK preservada após segundo init");
}

#[test]
fn empresa_configurar_e_perfil_me_epp_em_json() {
    let dir = diretorio("perfil-me-epp");
    inicializar(&dir);
    let configurar = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica ME EPP",
            "--inscricao-municipal",
            "12345",
            "--email",
            "fiscal@exemplo.com.br",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "3",
            "--reg-ap-trib-sn",
            "1",
            "--reg-esp-trib",
            "0",
            "--p-tot-trib-sn",
            "12.50",
            "--serie",
            "1",
            "--servico-codigo",
            "010101",
            "--servico-descricao",
            "Servico sintetico de teste",
        ],
    ));
    assert!(
        configurar.status.success(),
        "configurar: {}",
        String::from_utf8_lossy(&configurar.stderr)
    );

    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "--json", "empresa", "perfil"],
    ));
    assert!(
        perfil.status.success(),
        "perfil: {}",
        String::from_utf8_lossy(&perfil.stderr)
    );
    let valor: serde_json::Value = serde_json::from_slice(&perfil.stdout).expect("JSON do perfil");
    assert_eq!(valor["razao_social"], "Empresa Sintetica ME EPP");
    assert_eq!(valor["inscricao_municipal"], "12345");
    assert_eq!(valor["email"], "fiscal@exemplo.com.br");
    assert_eq!(valor["municipio"], "3550308");
    assert_eq!(valor["op_simp_nac"], 3);
    assert_eq!(valor["reg_ap_trib_sn"], 1);
    assert_eq!(valor["reg_esp_trib"], 0);
    assert_eq!(valor["p_tot_trib_sn"], "12.50");
    assert_eq!(valor["serie_padrao"], 1);
    assert_eq!(valor["servico_padrao"]["codigo"], "010101");
    assert_eq!(
        valor["servico_padrao"]["descricao"],
        "Servico sintetico de teste"
    );
}

#[test]
fn empresa_configurar_e_perfil_mei_em_json() {
    let dir = diretorio("perfil-mei");
    inicializar(&dir);
    let configurar = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica MEI",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "2",
            "--serie",
            "7",
        ],
    ));
    assert!(
        configurar.status.success(),
        "configurar: {}",
        String::from_utf8_lossy(&configurar.stderr)
    );

    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "--json", "empresa", "perfil"],
    ));
    assert!(
        perfil.status.success(),
        "perfil: {}",
        String::from_utf8_lossy(&perfil.stderr)
    );
    let valor: serde_json::Value = serde_json::from_slice(&perfil.stdout).expect("JSON do perfil");
    assert_eq!(valor["razao_social"], "Empresa Sintetica MEI");
    assert_eq!(valor["op_simp_nac"], 2);
    assert!(valor["reg_ap_trib_sn"].is_null());
    assert!(valor["p_tot_trib_sn"].is_null());
    assert_eq!(valor["serie_padrao"], 7);
}

#[test]
fn empresa_perfil_sem_configuracao_falha() {
    let dir = diretorio("perfil-ausente");
    inicializar(&dir);
    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "empresa", "perfil"],
    ));
    let stderr = String::from_utf8_lossy(&perfil.stderr);
    assert_eq!(perfil.status.code(), Some(1), "stderr={stderr}");
    assert!(stderr.contains("perfil fiscal não configurado"), "{stderr}");
}

#[test]
fn empresa_configurar_aceita_regime_especial_outros() {
    let dir = diretorio("perfil-regime-outros");
    inicializar(&dir);
    let configurar = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica Regime Outros",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "2",
            "--reg-esp-trib",
            "9",
            "--serie",
            "1",
        ],
    ));
    assert!(
        configurar.status.success(),
        "configurar: {}",
        String::from_utf8_lossy(&configurar.stderr)
    );

    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "--json", "empresa", "perfil"],
    ));
    assert!(
        perfil.status.success(),
        "perfil: {}",
        String::from_utf8_lossy(&perfil.stderr)
    );
    let valor: serde_json::Value = serde_json::from_slice(&perfil.stdout).expect("JSON do perfil");
    assert_eq!(valor["reg_esp_trib"], 9);
}

#[test]
fn empresa_configurar_recusa_argumentos_invalidos() {
    let dir = diretorio("perfil-invalido");
    inicializar(&dir);

    let percentual = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica Percentual",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "3",
            "--reg-ap-trib-sn",
            "1",
            "--p-tot-trib-sn",
            "12.345",
            "--serie",
            "1",
        ],
    ));
    let stderr = String::from_utf8_lossy(&percentual.stderr);
    assert_eq!(percentual.status.code(), Some(1), "stderr={stderr}");
    assert!(stderr.contains("p_tot_trib_sn"), "{stderr}");

    let op_simp_nac = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica Opcao",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "1",
            "--serie",
            "1",
        ],
    ));
    let stderr = String::from_utf8_lossy(&op_simp_nac.stderr);
    assert_eq!(op_simp_nac.status.code(), Some(1), "stderr={stderr}");
    assert!(stderr.contains("op_simp_nac"), "{stderr}");

    let mei_com_percentual = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica Mei Percentual",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "2",
            "--p-tot-trib-sn",
            "1.00",
            "--serie",
            "1",
        ],
    ));
    let stderr = String::from_utf8_lossy(&mei_com_percentual.stderr);
    assert_eq!(mei_com_percentual.status.code(), Some(1), "stderr={stderr}");
    assert!(stderr.contains("p_tot_trib_sn não é permitido"), "{stderr}");

    let servico_incompleto = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica Servico",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "2",
            "--serie",
            "1",
            "--servico-codigo",
            "010101",
        ],
    ));
    let stderr = String::from_utf8_lossy(&servico_incompleto.stderr);
    assert_eq!(servico_incompleto.status.code(), Some(2), "stderr={stderr}");
    assert!(
        stderr.contains("--servico-codigo e --servico-descricao"),
        "{stderr}"
    );

    let regime_recusado = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica Regime Recusado",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "2",
            "--reg-esp-trib",
            "8",
            "--serie",
            "1",
        ],
    ));
    let stderr = String::from_utf8_lossy(&regime_recusado.stderr);
    assert_eq!(regime_recusado.status.code(), Some(1), "stderr={stderr}");
    assert!(stderr.contains("reg_esp_trib"), "{stderr}");

    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "empresa", "perfil"],
    ));
    let stderr = String::from_utf8_lossy(&perfil.stderr);
    assert_eq!(perfil.status.code(), Some(1), "stderr={stderr}");
    assert!(stderr.contains("perfil fiscal não configurado"), "{stderr}");
}

const INSTANTE_FIXO: &str = "1794142800";

const XML_PEDIDO_EQUIVALENCIA: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8"?>"#,
    r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">"#,
    r#"<infDPS Id="DPS355030820000000100013600001000000000000001">"#,
    r#"<tpAmb>2</tpAmb>"#,
    r#"<dhEmi>2026-11-08T09:59:00-03:00</dhEmi>"#,
    r#"<verAplic>carimbar-"#,
    env!("CARGO_PKG_VERSION"),
    r#"</verAplic>"#,
    r#"<serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet>"#,
    r#"<tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi>"#,
    r#"<prest><CNPJ>00000001000136</CNPJ>"#,
    r#"<xNome>Empresa Sintetica MEI</xNome>"#,
    r#"<regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest>"#,
    r#"<toma><CPF>52998224725</CPF><xNome>Tomador Sintetico</xNome></toma>"#,
    r#"<serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest>"#,
    r#"<cServ><cTribNac>010101</cTribNac>"#,
    r#"<xDescServ>Servico sintetico de teste</xDescServ></cServ></serv>"#,
    r#"<valores><vServPrest><vServ>10.00</vServ></vServPrest>"#,
    r#"<trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun>"#,
    r#"<totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores>"#,
    r#"</infDPS></DPS>"#
);

fn pedido_equivalencia() -> serde_json::Value {
    json!({
        "id_venda": "venda-equivalencia",
        "servico": {
            "codigo": "010101",
            "descricao": "Servico sintetico de teste"
        },
        "valor": "10.00",
        "tomador": {
            "documento": "52998224725",
            "nome": "Tomador Sintetico"
        }
    })
}

fn pedido_com(id_venda: &str, valor: &str) -> serde_json::Value {
    let mut pedido = pedido_equivalencia();
    pedido["id_venda"] = json!(id_venda);
    pedido["valor"] = json!(valor);
    pedido
}

fn configurar_perfil_mei(dir: &Path) {
    let saida = rodar(&mut comando(
        dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica MEI",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "2",
            "--serie",
            "1",
        ],
    ));
    assert!(
        saida.status.success(),
        "configurar perfil: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn rodar_com_stdin(comando: &mut Command, entrada: &str) -> Output {
    let mut filho = comando
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("executa carimbar");
    filho
        .stdin
        .take()
        .expect("stdin")
        .write_all(entrada.as_bytes())
        .expect("escreve stdin");
    filho.wait_with_output().expect("saída do carimbar")
}

fn replay_rejeitado(dir: &Path) {
    let corpo = json!({
        "idDps": ID_DPS,
        "erros": [{"codigo": "E0001", "descricao": "DPS invalida"}]
    })
    .to_string();
    let replay = json!({
        "respostas": [
            {"url_contem": "/nfse", "status": 400, "corpo": corpo}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
}

fn replay_vazio(dir: &Path) {
    std::fs::write(
        dir.join("replay.json"),
        json!({"respostas": []}).to_string(),
    )
    .expect("replay");
}

#[test]
fn emitir_pedido_arquivo_devolve_campos_e_xml_esperado() {
    let dir = diretorio("emitir-pedido-arquivo");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    replay_autorizado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--pedido",
            "pedido.json",
            "--xml-saida",
            "autorizada.xml",
            "--pdf-saida",
            "danfse.pdf",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    assert!(
        saida.status.success(),
        "emitir --pedido: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["chave"], chave());
    assert_eq!(json["id_venda"], "venda-equivalencia");
    assert_eq!(json["numero_dps"], 1);
    let operacao = json["operacao"].as_i64().expect("operação");
    assert_eq!(json["xml_saida"], "autorizada.xml");
    assert_eq!(json["pdf_saida"], "danfse.pdf");
    assert!(dir.join("autorizada.xml").is_file());
    assert!(
        std::fs::read(dir.join("danfse.pdf"))
            .expect("pdf")
            .starts_with(b"%PDF")
    );
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    let persistida = journal.operacao(operacao).expect("operação");
    assert_eq!(persistida.id_venda.as_deref(), Some("venda-equivalencia"));
    assert_eq!(persistida.xml_preparado, XML_PEDIDO_EQUIVALENCIA);
}

#[test]
fn emitir_pedido_le_json_da_entrada_padrao() {
    let dir = diretorio("emitir-pedido-stdin");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    replay_autorizado(&dir);
    let pedido = pedido_equivalencia().to_string();
    let saida = rodar_com_stdin(
        &mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "emitir",
                "--pedido",
                "-",
                "--replay",
                "replay.json",
                "--relogio",
                INSTANTE_FIXO,
            ],
        ),
        &pedido,
    );
    assert!(
        saida.status.success(),
        "emitir --pedido -: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["id_venda"], "venda-equivalencia");
    assert_eq!(json["numero_dps"], 1);
    assert_eq!(json["operacao"], 1);
    assert_eq!(json["acao"], "nenhuma", "{json}");

    replay_vazio(&dir);
    let saida = rodar_com_stdin(
        &mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "emitir",
                "--pedido",
                "-",
                "--replay",
                "replay.json",
                "--relogio",
                INSTANTE_FIXO,
            ],
        ),
        &pedido,
    );
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "texto humano: {stderr}");
    let texto = String::from_utf8_lossy(&saida.stdout).into_owned();
    assert!(
        texto.contains(&format!(
            "NFS-e autorizada: {} (operação 1, DPS 1, venda venda-equivalencia)",
            chave()
        )),
        "{texto}"
    );
}

#[test]
fn emitir_pedido_exige_exatamente_um_de_dps_e_pedido() {
    let dir = diretorio("emitir-pedido-exclusivo");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    replay_vazio(&dir);

    let ambos = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--pedido",
            "pedido.json",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&ambos.stderr);
    assert_eq!(ambos.status.code(), Some(2), "stderr={stderr}");

    let nenhum = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "emitir", "--replay", "replay.json"],
    ));
    let stderr = String::from_utf8_lossy(&nenhum.stderr);
    assert_eq!(nenhum.status.code(), Some(2), "stderr={stderr}");
    assert!(
        stderr.contains("--dps") && stderr.contains("--pedido"),
        "{stderr}"
    );
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        0
    );
}

#[test]
fn emitir_pedido_idempotente_nao_toca_rede_e_conflito_nao_reserva_numero() {
    let dir = diretorio("emitir-pedido-idem");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    replay_autorizado(&dir);
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir",
        "--pedido",
        "pedido.json",
        "--replay",
        "replay.json",
        "--relogio",
        INSTANTE_FIXO,
    ];
    let primeira = rodar(&mut comando(&dir, &args));
    assert!(
        primeira.status.success(),
        "primeira: {}",
        String::from_utf8_lossy(&primeira.stderr)
    );
    let primeira: serde_json::Value =
        serde_json::from_slice(&primeira.stdout).expect("JSON da primeira");
    replay_vazio(&dir);
    let repetida = rodar(&mut comando(&dir, &args));
    assert!(
        repetida.status.success(),
        "repetida sem rede: stderr={} stdout={}",
        String::from_utf8_lossy(&repetida.stderr),
        String::from_utf8_lossy(&repetida.stdout)
    );
    let repetida: serde_json::Value =
        serde_json::from_slice(&repetida.stdout).expect("JSON da repetida");
    assert_eq!(repetida["operacao"], primeira["operacao"]);
    assert_eq!(repetida["estado"], "autorizada");
    assert_eq!(repetida["numero_dps"], 1);
    assert_eq!(repetida["id_venda"], "venda-equivalencia");

    std::fs::write(
        dir.join("pedido.json"),
        pedido_com("venda-equivalencia", "99.00").to_string(),
    )
    .expect("pedido divergente");
    let conflito = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&conflito.stderr);
    assert_eq!(conflito.status.code(), Some(6), "stderr={stderr}");
    assert!(stderr.contains("conflito"), "{stderr}");

    std::fs::write(
        dir.join("pedido.json"),
        pedido_com("venda-outra", "10.00").to_string(),
    )
    .expect("pedido novo");
    replay_autorizado(&dir);
    let nova = rodar(&mut comando(&dir, &args));
    assert!(
        nova.status.success(),
        "pedido novo: {}",
        String::from_utf8_lossy(&nova.stderr)
    );
    let nova: serde_json::Value = serde_json::from_slice(&nova.stdout).expect("JSON da nova");
    assert_eq!(nova["numero_dps"], 2);
    assert_eq!(nova["id_venda"], "venda-outra");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        2
    );
}

#[test]
fn emitir_pedido_apos_rejeicao_cria_nova_operacao_com_numero_novo() {
    let dir = diretorio("emitir-pedido-rejeicao");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    replay_rejeitado(&dir);
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir",
        "--pedido",
        "pedido.json",
        "--replay",
        "replay.json",
        "--relogio",
        INSTANTE_FIXO,
    ];
    let rejeitada = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&rejeitada.stderr);
    assert_eq!(rejeitada.status.code(), Some(3), "stderr={stderr}");
    assert!(stderr.contains("rejeitada"), "{stderr}");

    replay_autorizado(&dir);
    let autorizada = rodar(&mut comando(&dir, &args));
    assert!(
        autorizada.status.success(),
        "segunda emissão: {}",
        String::from_utf8_lossy(&autorizada.stderr)
    );
    let json: serde_json::Value =
        serde_json::from_slice(&autorizada.stdout).expect("JSON da segunda");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["numero_dps"], 2);
    assert_eq!(json["id_venda"], "venda-equivalencia");
    assert_eq!(json["operacao"], 2);
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        2
    );
    let historico = journal.operacao(1).expect("histórico");
    assert_eq!(historico.estado, carimbar::EstadoOperacao::Rejeitada);
    assert!(historico.xml_preparado.contains("<nDPS>1</nDPS>"));
    let nova = journal.operacao(2).expect("nova");
    assert_eq!(nova.estado, carimbar::EstadoOperacao::Autorizada);
    assert!(nova.xml_preparado.contains("<nDPS>2</nDPS>"));
}

fn caminho(caminho: &Path) -> &str {
    caminho.to_str().expect("caminho UTF-8")
}

fn porta_livre() -> u16 {
    let ouvinte = TcpListener::bind(("127.0.0.1", 0)).expect("porta livre");
    ouvinte.local_addr().expect("endereço").port()
}

fn esperar_porta(porta: u16) {
    for _ in 0..200 {
        if TcpStream::connect(("127.0.0.1", porta)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("porta {porta} não abriu");
}

struct ServidorTls {
    filho: Child,
    url: String,
    raizes: PathBuf,
}

impl Drop for ServidorTls {
    fn drop(&mut self) {
        let _ = self.filho.kill();
        let _ = self.filho.wait();
    }
}

struct MaterialTls {
    ca_cert: PathBuf,
    servidor_cert: PathBuf,
    servidor_chave: PathBuf,
    raizes: PathBuf,
}

fn material_tls(dir: &Path, nome: &str) -> MaterialTls {
    let ca_chave = dir.join(format!("{nome}-ca.key"));
    let ca_cert = dir.join(format!("{nome}-ca.pem"));
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        caminho(&ca_chave),
    ]);
    openssl(&[
        "req",
        "-x509",
        "-new",
        "-key",
        caminho(&ca_chave),
        "-out",
        caminho(&ca_cert),
        "-days",
        "2",
        "-sha256",
        "-subj",
        "/CN=CA SINTETICA DIAGNOSTICO",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);

    let servidor_chave = dir.join(format!("{nome}-srv.key"));
    let servidor_pedido = dir.join(format!("{nome}-srv.csr"));
    let servidor_cert = dir.join(format!("{nome}-srv.pem"));
    let extensoes = dir.join(format!("{nome}-srv.ext"));
    std::fs::write(
        &extensoes,
        concat!(
            "basicConstraints=critical,CA:FALSE\n",
            "keyUsage=critical,digitalSignature,keyEncipherment\n",
            "extendedKeyUsage=serverAuth\n",
            "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
        ),
    )
    .expect("extensões do servidor");
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        caminho(&servidor_chave),
    ]);
    openssl(&[
        "req",
        "-new",
        "-key",
        caminho(&servidor_chave),
        "-out",
        caminho(&servidor_pedido),
        "-subj",
        "/CN=localhost",
    ]);
    openssl(&[
        "x509",
        "-req",
        "-in",
        caminho(&servidor_pedido),
        "-CA",
        caminho(&ca_cert),
        "-CAkey",
        caminho(&ca_chave),
        "-CAcreateserial",
        "-days",
        "2",
        "-sha256",
        "-extfile",
        caminho(&extensoes),
        "-out",
        caminho(&servidor_cert),
    ]);

    let raizes = dir.join(format!("{nome}-raizes"));
    std::fs::create_dir_all(&raizes).expect("diretório de raízes");
    openssl(&[
        "x509",
        "-in",
        caminho(&ca_cert),
        "-outform",
        "der",
        "-out",
        caminho(&raizes.join("ca.der")),
    ]);
    MaterialTls {
        ca_cert,
        servidor_cert,
        servidor_chave,
        raizes,
    }
}

fn servidor_tls(dir: &Path, nome: &str, exigir_cliente: bool) -> ServidorTls {
    let material = material_tls(dir, nome);
    let porta = porta_livre();
    let mut comando = Command::new("openssl");
    comando
        .arg("s_server")
        .arg("-accept")
        .arg(porta.to_string())
        .arg("-cert")
        .arg(&material.servidor_cert)
        .arg("-key")
        .arg(&material.servidor_chave)
        .arg("-www")
        .arg("-quiet")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    if exigir_cliente {
        comando
            .arg("-tls1_2")
            .arg("-Verify")
            .arg("1")
            .arg("-verify_return_error")
            .arg("-CAfile")
            .arg(&material.ca_cert);
    }
    let filho = comando.spawn().expect("inicia openssl s_server");
    esperar_porta(porta);
    ServidorTls {
        filho,
        url: format!("https://127.0.0.1:{porta}"),
        raizes: material.raizes,
    }
}

struct ServidorRenegociacaoTls12 {
    filho: Child,
    entrada: Option<ChildStdin>,
    linhas: mpsc::Receiver<String>,
    url: String,
    raizes: PathBuf,
    parar: Arc<AtomicBool>,
    atraso_cliente: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ServidorRenegociacaoTls12 {
    fn iniciar(dir: &Path, nome: &str) -> Self {
        let material = material_tls(dir, nome);
        let porta_interna = porta_livre();
        let mut filho = Command::new("stdbuf")
            .arg("-oL")
            .arg("openssl")
            .arg("s_server")
            .arg("-accept")
            .arg(porta_interna.to_string())
            .arg("-cert")
            .arg(&material.servidor_cert)
            .arg("-key")
            .arg(&material.servidor_chave)
            .arg("-tls1_2")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("inicia openssl s_server");
        let stdout = filho.stdout.take().expect("stdout do s_server");
        let (remetente, linhas) = mpsc::channel();
        std::thread::spawn(move || {
            let leitor = BufReader::new(stdout);
            for linha in leitor.lines() {
                let Ok(linha) = linha else { break };
                if remetente.send(linha).is_err() {
                    break;
                }
            }
        });
        let ouvinte = TcpListener::bind(("127.0.0.1", 0)).expect("porta livre");
        ouvinte.set_nonblocking(true).expect("modo não bloqueante");
        let porta = ouvinte.local_addr().expect("endereço local").port();
        let parar = Arc::new(AtomicBool::new(false));
        let atraso_cliente = Arc::new(AtomicBool::new(false));
        let parar_thread = Arc::clone(&parar);
        let atraso_thread = Arc::clone(&atraso_cliente);
        let thread = std::thread::spawn(move || {
            while !parar_thread.load(Ordering::Relaxed) {
                match ouvinte.accept() {
                    Ok((cliente, _)) => {
                        let Ok(servidor) = TcpStream::connect(("127.0.0.1", porta_interna)) else {
                            let _ = cliente.shutdown(std::net::Shutdown::Both);
                            continue;
                        };
                        let _ = cliente.set_nodelay(true);
                        let _ = servidor.set_nodelay(true);
                        let (Ok(mut cliente_leitura), Ok(mut servidor_leitura)) =
                            (cliente.try_clone(), servidor.try_clone())
                        else {
                            continue;
                        };
                        let mut servidor_escrita = servidor;
                        let atraso = Arc::clone(&atraso_thread);
                        std::thread::spawn(move || {
                            let mut buffer = [0_u8; 16_384];
                            loop {
                                match cliente_leitura.read(&mut buffer) {
                                    Ok(0) | Err(_) => break,
                                    Ok(lidos) => {
                                        if atraso.load(Ordering::Relaxed) {
                                            std::thread::sleep(Duration::from_millis(250));
                                        }
                                        if servidor_escrita.write_all(&buffer[..lidos]).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = servidor_escrita.shutdown(std::net::Shutdown::Both);
                        });
                        let mut cliente_escrita = cliente;
                        std::thread::spawn(move || {
                            let mut buffer = [0_u8; 16_384];
                            loop {
                                match servidor_leitura.read(&mut buffer) {
                                    Ok(0) | Err(_) => break,
                                    Ok(lidos) => {
                                        if cliente_escrita.write_all(&buffer[..lidos]).is_err() {
                                            break;
                                        }
                                    }
                                }
                            }
                            let _ = cliente_escrita.shutdown(std::net::Shutdown::Both);
                        });
                    }
                    Err(erro) if erro.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        esperar_porta(porta_interna);
        let entrada = filho.stdin.take();
        Self {
            filho,
            entrada,
            linhas,
            url: format!("https://127.0.0.1:{porta}"),
            raizes: material.raizes,
            parar,
            atraso_cliente,
            thread: Some(thread),
        }
    }

    fn enviar(&mut self, texto: &str) {
        let entrada = self.entrada.as_mut().expect("stdin do s_server");
        entrada.write_all(texto.as_bytes()).expect("envia comando");
        entrada.flush().expect("flush do comando");
    }

    fn esperar_linha(&mut self, predicado: impl Fn(&str) -> bool) {
        let limite = Instant::now() + Duration::from_secs(15);
        loop {
            let restante = limite.saturating_duration_since(Instant::now());
            assert!(
                !restante.is_zero(),
                "tempo esgotado aguardando linha do s_server"
            );
            let linha = self
                .linhas
                .recv_timeout(restante)
                .expect("linha do s_server");
            if predicado(&linha) {
                return;
            }
        }
    }

    fn disparar_duas_renegociacoes(&mut self) {
        self.esperar_linha(|linha| linha.contains("Secure Renegotiation IS supported"));
        self.atraso_cliente.store(true, Ordering::SeqCst);
        self.enviar("R\n");
        self.esperar_linha(|linha| linha.trim_start().starts_with("SSL_do_handshake"));
        self.enviar("R\n");
        self.esperar_linha(|linha| linha.trim_start().starts_with("SSL_do_handshake"));
    }
}

impl Drop for ServidorRenegociacaoTls12 {
    fn drop(&mut self) {
        self.parar.store(true, Ordering::Relaxed);
        let _ = self.filho.kill();
        let _ = self.filho.wait();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

struct ServidorCru {
    porta: u16,
    parar: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl ServidorCru {
    fn iniciar() -> Self {
        let ouvinte = TcpListener::bind(("127.0.0.1", 0)).expect("porta livre");
        ouvinte.set_nonblocking(true).expect("modo não bloqueante");
        let porta = ouvinte.local_addr().expect("endereço").port();
        let parar = Arc::new(AtomicBool::new(false));
        let thread = {
            let parar = Arc::clone(&parar);
            std::thread::spawn(move || {
                while !parar.load(Ordering::Relaxed) {
                    match ouvinte.accept() {
                        Ok((fluxo, _)) => drop(fluxo),
                        Err(_) => std::thread::sleep(Duration::from_millis(5)),
                    }
                }
            })
        };
        Self {
            porta,
            parar,
            thread: Some(thread),
        }
    }
}

impl Drop for ServidorCru {
    fn drop(&mut self) {
        self.parar.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn replay_convenio(dir: &Path, status: u16, corpo: &str) {
    let replay = json!({
        "respostas": [
            {"url_contem": "convenio", "status": status, "corpo": corpo}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
}

fn corpo_convenio() -> String {
    json!({
        "parametrosConvenio": {
            "tipoConvenioDeserializationSetter": 1,
            "aderenteAmbienteNacional": "1",
            "aderenteEmissorNacional": "1",
            "situacaoEmissaoPadraoContribuintesRFB": "1",
            "aderenteMAN": "1"
        }
    })
    .to_string()
}

fn relatorio_de(saida: &Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&saida.stdout);
    let stderr = String::from_utf8_lossy(&saida.stderr);
    serde_json::from_str(&stdout).unwrap_or_else(|erro| {
        panic!("JSON do diagnóstico: {erro}; stdout={stdout} stderr={stderr}")
    })
}

fn verificacao<'a>(relatorio: &'a serde_json::Value, chave: &str) -> &'a serde_json::Value {
    relatorio["verificacoes"]
        .as_array()
        .expect("lista de verificações")
        .iter()
        .find(|item| item["chave"] == chave)
        .unwrap_or_else(|| panic!("verificação {chave} ausente: {relatorio}"))
}

#[test]
fn diagnostico_json_aprova_ambiente_completo() {
    let dir = diretorio("diagnostico-ok");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "ok", false);
    replay_convenio(&dir, 200, &corpo_convenio());

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert!(
        saida.status.success(),
        "diagnóstico reprovado: {relatorio} stderr={}",
        String::from_utf8_lossy(&saida.stderr)
    );
    assert_eq!(relatorio["ok"], true, "{relatorio}");
    assert_eq!(relatorio["ambiente"], "homologacao");
    for chave in [
        "cofre",
        "perfil",
        "certificado",
        "ambiente",
        "convenio",
        "sefin",
        "adn",
    ] {
        assert_eq!(verificacao(&relatorio, chave)["status"], "ok", "{chave}");
    }
    assert_eq!(verificacao(&relatorio, "sefin")["classificacao"], "ok");
    assert_eq!(verificacao(&relatorio, "adn")["classificacao"], "ok");
    for chave in [
        "cofre",
        "perfil",
        "certificado",
        "ambiente",
        "convenio",
        "sefin",
        "adn",
    ] {
        let item = verificacao(&relatorio, chave);
        assert!(item.get("acao").is_some(), "{chave}: {item}");
        assert!(item["acao"].is_null(), "{chave}: {item}");
        assert!(item.get("pergunta").is_some(), "{chave}: {item}");
        assert!(item["pergunta"].is_null(), "{chave}: {item}");
        assert_eq!(item["dados_necessarios"], json!([]), "{chave}: {item}");
    }
    let texto_json = relatorio.to_string();
    assert!(!texto_json.contains(SENHA), "{texto_json}");
    assert!(!texto_json.contains(KEK), "{texto_json}");
}

#[test]
fn diagnostico_reprova_ambiente_sem_cofre_e_ainda_verifica_o_ambiente() {
    let dir = diretorio("diagnostico-sem-cofre");

    let saida = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "diagnostico", "--json"],
    ));

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(relatorio["ok"], false);
    assert_eq!(verificacao(&relatorio, "cofre")["status"], "falha");
    let acao_cofre = verificacao(&relatorio, "cofre")["acao"]
        .as_str()
        .expect("ação do cofre");
    assert!(acao_cofre.contains("--cofre "), "{acao_cofre}");
    assert!(acao_cofre.contains("--journal "), "{acao_cofre}");
    assert!(acao_cofre.ends_with(" init"), "{acao_cofre}");
    assert!(
        verificacao(&relatorio, "cofre")["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("cofre"),
        "{relatorio}"
    );
    let perfil = verificacao(&relatorio, "perfil");
    assert_eq!(perfil["status"], "nao_verificado", "{perfil}");
    assert_eq!(perfil["dados_necessarios"], json!([]), "{perfil}");
    assert_eq!(perfil["acao"], acao_cofre, "{perfil}");
    assert!(perfil["pergunta"].is_null(), "{perfil}");
    let certificado = verificacao(&relatorio, "certificado");
    assert_eq!(certificado["status"], "nao_verificado", "{certificado}");
    assert_eq!(certificado["dados_necessarios"], json!([]));
    assert_eq!(certificado["acao"], acao_cofre);
    assert_eq!(verificacao(&relatorio, "ambiente")["status"], "ok");
    for chave in ["convenio", "sefin", "adn"] {
        let item = verificacao(&relatorio, chave);
        assert_eq!(item["status"], "nao_verificado", "{chave}: {item}");
        assert!(item["pergunta"].is_null(), "{chave}: {item}");
        assert_eq!(item["dados_necessarios"], json!([]), "{chave}: {item}");
        assert_eq!(item["acao"], acao_cofre, "{chave}: {item}");
    }
    assert_eq!(
        relatorio["verificacoes"].as_array().expect("lista").len(),
        7
    );
    for item in relatorio["verificacoes"].as_array().expect("lista") {
        assert!(item.get("acao").is_some(), "{item}");
        assert!(item.get("pergunta").is_some(), "{item}");
        assert!(item.get("dados_necessarios").is_some(), "{item}");
    }
    let texto_json = relatorio.to_string();
    assert!(!texto_json.contains(SENHA), "{texto_json}");
    assert!(!texto_json.contains(KEK), "{texto_json}");
    assert!(!dir.join("journal.db").exists());
}

#[test]
fn diagnostico_reprova_certificado_vencido_e_segue_verificando() {
    let dir = diretorio("diagnostico-vencido");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "vencido", false);
    replay_convenio(&dir, 200, &corpo_convenio());

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--relogio",
                "9000000000",
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(verificacao(&relatorio, "certificado")["status"], "falha");
    assert!(
        verificacao(&relatorio, "certificado")["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("vencido"),
        "{relatorio}"
    );
    assert_eq!(verificacao(&relatorio, "cofre")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "perfil")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "ambiente")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "sefin")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "adn")["status"], "ok");
}

#[test]
fn diagnostico_reprova_municipio_sem_convenio() {
    let dir = diretorio("diagnostico-sem-convenio");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "sem-convenio", false);
    replay_convenio(&dir, 404, "{\"mensagem\":\"municipio sem parametros\"}");

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "falha");
    assert_eq!(verificacao(&relatorio, "perfil")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "sefin")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "adn")["status"], "ok");
    let convenio = verificacao(&relatorio, "convenio");
    let acao = convenio["acao"].as_str().expect("ação do convênio");
    assert!(acao.contains("ADN"), "{acao}");
    assert!(acao.contains("prefeitura"), "{acao}");
    assert!(acao.contains("sem correção local"), "{acao}");
    assert!(acao.contains("carimbar --empresa 00000001000136 diagnostico --json"));
    assert!(convenio["pergunta"].is_null(), "{convenio}");
    assert_eq!(convenio["dados_necessarios"], json!([]), "{convenio}");
}

#[test]
fn diagnostico_reprova_falha_de_tls() {
    let dir = diretorio("diagnostico-falha-tls");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "cru", false);
    let cru = ServidorCru::iniciar();
    replay_convenio(&dir, 200, &corpo_convenio());

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env(
            "CARIMBAR_SONDA_SEFIN",
            format!("https://127.0.0.1:{}/nfse", cru.porta),
        )
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(
        verificacao(&relatorio, "sefin")["classificacao"],
        "falha_tls"
    );
    assert!(
        verificacao(&relatorio, "sefin")["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("renegociação recusada"),
        "{relatorio}"
    );
    assert_eq!(verificacao(&relatorio, "adn")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "ok");
    let sefin = verificacao(&relatorio, "sefin");
    let acao = sefin["acao"].as_str().expect("ação da Sefin");
    assert!(acao.contains("Sefin"), "{acao}");
    assert!(acao.contains("sem correção local"), "{acao}");
    assert!(acao.contains("carimbar --empresa 00000001000136 diagnostico --json"));
    assert!(sefin["pergunta"].is_null(), "{sefin}");
    assert_eq!(sefin["dados_necessarios"], json!([]));
}

#[test]
fn diagnostico_reprova_certificado_recusado() {
    let dir = diretorio("diagnostico-certificado-recusado");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "exige-cliente", true);
    replay_convenio(&dir, 200, &corpo_convenio());

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(
        verificacao(&relatorio, "sefin")["classificacao"],
        "certificado_recusado"
    );
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "certificado")["status"], "ok");
}

fn importar_certificado_para_diagnostico_cli(dir: &Path, id: &str, pfx: &Path) {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let bytes = std::fs::read(pfx).expect("lê PFX");
    let mut cofre = Cofre::abrir(
        dir.join("cofre.db"),
        Box::new(ChaveMestra::de_bytes([7; 32])),
    )
    .expect("abre cofre");
    cofre
        .importar_para_diagnostico(&empresa, id, &bytes, SENHA)
        .expect("importa PFX para diagnóstico");
}

#[test]
fn diagnostico_reprova_renegociacao_real_e_segue_verificando() {
    let dir = diretorio("diagnostico-renegociacao-real");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let mut servidor = ServidorRenegociacaoTls12::iniciar(&dir, "reneg");
    replay_convenio(&dir, 200, &corpo_convenio());
    let porta_adn = porta_livre();
    let url_sefin = format!("{}/nfse", servidor.url);
    let mut cmd = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--raizes",
            caminho(&servidor.raizes),
            "--replay",
            "replay.json",
            "diagnostico",
            "--json",
        ],
    );
    cmd.env("CARIMBAR_SONDA_SEFIN", url_sefin)
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("https://127.0.0.1:{porta_adn}/contribuintes/DFe/0"),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let filho = cmd.spawn().expect("executa carimbar");
    servidor.disparar_duas_renegociacoes();
    let saida = filho.wait_with_output().expect("saída do carimbar");

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(verificacao(&relatorio, "sefin")["status"], "falha");
    assert_eq!(
        verificacao(&relatorio, "sefin")["classificacao"],
        "renegociacao"
    );
    assert_eq!(verificacao(&relatorio, "adn")["status"], "falha");
    assert_eq!(
        verificacao(&relatorio, "adn")["classificacao"],
        "falha_de_rede"
    );
    assert_eq!(verificacao(&relatorio, "cofre")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "perfil")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "certificado")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "ambiente")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "ok");
    assert_eq!(
        relatorio["verificacoes"].as_array().expect("lista").len(),
        7
    );
}

#[test]
fn diagnostico_reprova_certificado_vencido_real_e_segue_verificando() {
    let dir = diretorio("diagnostico-vencido-real");
    inicializar(&dir);
    let pfx = pfx_expirado(&dir, "vencido-real");
    importar_certificado_para_diagnostico_cli(&dir, "a1-principal", &pfx);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "vencido-real", false);
    replay_convenio(&dir, 200, &corpo_convenio());

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(verificacao(&relatorio, "certificado")["status"], "falha");
    assert!(
        verificacao(&relatorio, "certificado")["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("vencido"),
        "{relatorio}"
    );
    let certificado = verificacao(&relatorio, "certificado");
    assert_eq!(
        certificado["dados_necessarios"],
        json!(["certificado_arquivo", "certificado_senha", "certificado_id"])
    );
    let acao = certificado["acao"].as_str().expect("ação do certificado");
    assert!(acao.contains("CARIMBAR_SENHA_PFX="), "{acao}");
    assert!(
        acao.contains("empresa importar --id a1-principal-2"),
        "{acao}"
    );
    let pergunta = certificado["pergunta"]
        .as_str()
        .expect("pergunta do certificado");
    assert!(pergunta.contains("CARIMBAR_SENHA_PFX"), "{pergunta}");
    assert!(pergunta.contains("a1-principal-2"), "{pergunta}");
    let cofre = Cofre::abrir(
        dir.join("cofre.db"),
        Box::new(ChaveMestra::de_bytes([7; 32])),
    )
    .expect("cofre");
    let ids = cofre
        .listar(&Cnpj::parse(CNPJ).expect("CNPJ"))
        .expect("lista")
        .into_iter()
        .map(|meta| meta.id)
        .collect::<Vec<_>>();
    assert_eq!(ids, vec!["a1-principal".to_owned()]);
    assert!(!ids.iter().any(|id| id == "a1-principal-2"), "{ids:?}");
    assert_eq!(verificacao(&relatorio, "cofre")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "perfil")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "ambiente")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "sefin")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "adn")["status"], "ok");
}

#[test]
fn diagnostico_reprova_titular_divergente_no_cofre_e_segue_verificando() {
    let dir = diretorio("diagnostico-titular-divergente");
    inicializar(&dir);
    let pfx = pfx_de(&dir, "outro-cnpj", CNPJ_OUTRO);
    importar_certificado_para_diagnostico_cli(&dir, "a1", &pfx);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "titular-divergente", false);
    replay_convenio(&dir, 200, &corpo_convenio());

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
                "--json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    let certificado = verificacao(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    let detalhe = certificado["detalhe"].as_str().unwrap_or_default();
    assert!(detalhe.contains("titular"), "{relatorio}");
    assert!(detalhe.contains(CNPJ_OUTRO), "{relatorio}");
    assert_eq!(verificacao(&relatorio, "cofre")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "perfil")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "ambiente")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "convenio")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "sefin")["status"], "ok");
    assert_eq!(verificacao(&relatorio, "adn")["status"], "ok");
}

#[test]
fn diagnostico_texto_inclui_classificacao_e_causa_do_journal() {
    let dir = diretorio("diagnostico-texto");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    let servidor = servidor_tls(&dir, "texto", false);
    replay_convenio(&dir, 200, &corpo_convenio());
    std::fs::remove_file(dir.join("journal.db")).expect("remove journal");

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--raizes",
                caminho(&servidor.raizes),
                "--replay",
                "replay.json",
                "diagnostico",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url))
        .env(
            "CARIMBAR_SONDA_ADN",
            format!("{}/contribuintes/DFe/0", servidor.url),
        ),
    );

    let texto = String::from_utf8_lossy(&saida.stdout);
    assert!(saida.status.success(), "stdout={texto}");
    assert!(texto.contains("sefin: ok (ok)"), "stdout={texto}");
    assert!(texto.contains("adn: ok (ok)"), "stdout={texto}");
    assert!(texto.contains("journal indisponível"), "stdout={texto}");
    assert!(!dir.join("journal.db").exists());
}

#[test]
fn diagnostico_reprova_perfil_ausente_com_campos_obrigatorios() {
    let dir = diretorio("diagnostico-perfil-ausente");
    inicializar(&dir);

    let saida = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "diagnostico", "--json"],
    ));

    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(verificacao(&relatorio, "cofre")["status"], "ok");
    let perfil = verificacao(&relatorio, "perfil");
    assert_eq!(perfil["status"], "falha", "{perfil}");
    assert_eq!(
        perfil["dados_necessarios"],
        json!(["razao_social", "municipio_ibge", "op_simp_nac", "serie_dps"])
    );
    let acao = perfil["acao"].as_str().expect("ação do perfil");
    assert!(
        acao.contains("carimbar --empresa 00000001000136 empresa configurar"),
        "{acao}"
    );
    assert!(acao.contains("--reg-ap-trib-sn <1|2|3>"), "{acao}");
    assert!(acao.contains("--p-tot-trib-sn \"<0.00-99.99>\""), "{acao}");
    let pergunta = perfil["pergunta"].as_str().expect("pergunta do perfil");
    assert!(pergunta.contains("razão social"), "{pergunta}");
    assert!(pergunta.contains("código IBGE"), "{pergunta}");
    let convenio = verificacao(&relatorio, "convenio");
    assert_eq!(convenio["status"], "nao_verificado", "{convenio}");
    assert_eq!(convenio["acao"], perfil["acao"], "{convenio}");
    assert_eq!(convenio["detalhe"], perfil["detalhe"], "{convenio}");
    let certificado = verificacao(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    assert_eq!(
        certificado["dados_necessarios"],
        json!(["certificado_arquivo", "certificado_senha", "certificado_id"])
    );
    let acao_cert = certificado["acao"].as_str().expect("ação do certificado");
    assert!(acao_cert.contains("CARIMBAR_SENHA_PFX="), "{acao_cert}");
    assert!(acao_cert.contains("--id a1-principal"), "{acao_cert}");
    assert!(!acao_cert.contains(SENHA), "{acao_cert}");
    for chave in ["sefin", "adn"] {
        let sonda = verificacao(&relatorio, chave);
        assert_eq!(sonda["status"], "nao_verificado", "{chave}: {sonda}");
        assert_eq!(sonda["acao"], certificado["acao"], "{chave}: {sonda}");
        assert_eq!(sonda["detalhe"], certificado["detalhe"], "{chave}: {sonda}");
    }
}

#[test]
fn diagnostico_sem_cofre_imprime_um_json_e_sai_com_um() {
    let dir = diretorio("diagnostico-saida");
    let cofre = dir.join("cofre");
    let journal = dir.join("journal");
    let mut cmd = Command::new(bin());
    cmd.current_dir(&dir)
        .env_remove("CARIMBAR_KEK")
        .env_remove("CARIMBAR_COFRE")
        .env_remove("CARIMBAR_JOURNAL")
        .env_remove("CARIMBAR_SENHA_PFX")
        .env_remove("CARIMBAR_PRODUCAO")
        .args([
            "--empresa",
            CNPJ,
            "--cofre",
            cofre.to_str().expect("cofre"),
            "--journal",
            journal.to_str().expect("journal"),
            "diagnostico",
            "--json",
        ]);
    let saida = rodar(&mut cmd);

    let stdout = String::from_utf8_lossy(&saida.stdout);
    assert!(!stdout.trim().is_empty(), "relatório vazio");
    let relatorio: serde_json::Value =
        serde_json::from_str(&stdout).expect("um único documento JSON do diagnóstico");
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    assert_eq!(relatorio["ok"], false);
    let verificacoes = relatorio["verificacoes"].as_array().expect("lista");
    assert_eq!(verificacoes.len(), 7);
    let chaves = verificacoes
        .iter()
        .map(|item| item["chave"].as_str().expect("chave"))
        .collect::<Vec<_>>();
    assert_eq!(
        chaves,
        vec![
            "cofre",
            "perfil",
            "certificado",
            "ambiente",
            "convenio",
            "sefin",
            "adn",
        ]
    );
    for item in verificacoes {
        assert!(item.get("acao").is_some(), "{item}");
        assert!(item.get("pergunta").is_some(), "{item}");
        assert!(item.get("dados_necessarios").is_some(), "{item}");
        assert!(item["dados_necessarios"].is_array(), "{item}");
    }
    let acao_cofre = verificacao(&relatorio, "cofre")["acao"]
        .as_str()
        .expect("ação do cofre");
    assert!(acao_cofre.contains("--cofre "), "{acao_cofre}");
    assert!(acao_cofre.contains("--journal "), "{acao_cofre}");
    assert!(
        acao_cofre.contains(cofre.to_str().expect("cofre")),
        "{acao_cofre}"
    );
    assert!(
        acao_cofre.contains(journal.to_str().expect("journal")),
        "{acao_cofre}"
    );
    assert!(acao_cofre.ends_with(" init"), "{acao_cofre}");
    let perfil = verificacao(&relatorio, "perfil");
    assert_eq!(perfil["status"], "nao_verificado", "{perfil}");
    assert_eq!(perfil["dados_necessarios"], json!([]), "{perfil}");
    assert_eq!(perfil["acao"], acao_cofre, "{perfil}");
    assert!(perfil["pergunta"].is_null(), "{perfil}");
    assert!(!cofre.exists());
    assert!(!journal.exists());

    let dir_sem_empresa = diretorio("diagnostico-saida-sem-empresa");
    let mut sem_empresa = Command::new(bin());
    sem_empresa
        .current_dir(&dir_sem_empresa)
        .env_remove("CARIMBAR_KEK")
        .env_remove("CARIMBAR_COFRE")
        .env_remove("CARIMBAR_JOURNAL")
        .env_remove("CARIMBAR_SENHA_PFX")
        .env_remove("CARIMBAR_PRODUCAO")
        .args([
            "--cofre",
            dir_sem_empresa.join("cofre").to_str().expect("cofre"),
            "--journal",
            dir_sem_empresa.join("journal").to_str().expect("journal"),
            "diagnostico",
            "--json",
        ]);
    let sem_empresa_saida = rodar(&mut sem_empresa);
    assert_eq!(
        sem_empresa_saida.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&sem_empresa_saida.stderr)
    );
    let stderr = String::from_utf8_lossy(&sem_empresa_saida.stderr);
    let envelope: serde_json::Value = serde_json::from_str(stderr.trim())
        .unwrap_or_else(|erro| panic!("envelope JSON de erro: {erro}; stderr={stderr}"));
    assert_eq!(envelope["erro"]["codigo"], "uso", "{envelope}");
    assert!(
        envelope["erro"]["mensagem"]
            .as_str()
            .unwrap_or_default()
            .contains("--empresa é obrigatório"),
        "{envelope}"
    );
}

#[test]
fn diagnostico_com_kek_errada_orienta_kek_e_repete_caminhos() {
    let dir = diretorio("diagnostico-kek-errada");
    inicializar(&dir);
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");
    let kek_errada = "08".repeat(32);
    let mut cmd = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--cofre",
            cofre.to_str().expect("cofre"),
            "--journal",
            journal.to_str().expect("journal"),
            "diagnostico",
            "--json",
        ],
    );
    cmd.env("CARIMBAR_KEK", &kek_errada);
    let saida = rodar(&mut cmd);
    let relatorio = relatorio_de(&saida);
    assert_eq!(saida.status.code(), Some(1), "{relatorio}");
    let cofre_item = verificacao(&relatorio, "cofre");
    assert_eq!(cofre_item["status"], "falha");
    let acao = cofre_item["acao"].as_str().expect("ação do cofre");
    assert!(acao.contains("CARIMBAR_KEK"), "{acao}");
    assert!(acao.contains("--cofre "), "{acao}");
    assert!(acao.contains(cofre.to_str().expect("cofre")), "{acao}");
    assert!(acao.contains("--journal "), "{acao}");
    assert!(acao.contains(journal.to_str().expect("journal")), "{acao}");
    assert!(acao.ends_with(" init"), "{acao}");
    let perfil = verificacao(&relatorio, "perfil");
    assert_eq!(perfil["status"], "nao_verificado", "{perfil}");
    assert_eq!(perfil["acao"], acao, "{perfil}");
    assert!(!relatorio.to_string().contains(&kek_errada));
}

#[test]
fn diagnostico_pela_biblioteca_da_cli_usa_relatorio_atualizado() {
    let dir = diretorio("diagnostico-biblioteca-cli");
    let env = AmbienteVars {
        xdg_data_home: Some(dir.join("xdg")),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    };
    let chaveiro = ChaveiroMemoria::novo();
    let erro = cli::executar_com_ambiente(
        ["carimbar", "--empresa", CNPJ, "diagnostico"],
        env,
        &chaveiro,
    )
    .expect_err("diagnóstico sem cofre deve falhar");
    assert_eq!(erro.codigo(), 1);
    assert_eq!(
        carimbar::diagnostico::StatusVerificacao::NaoVerificado.as_str(),
        "nao_verificado"
    );
    assert_eq!(carimbar::diagnostico::DADOS_NECESSARIOS_VALIDOS.len(), 13);
}

#[test]
fn diagnostico_sem_empresa_tem_codigo_de_uso() {
    let dir = diretorio("diagnostico-sem-empresa");
    inicializar(&dir);

    let saida = rodar(&mut comando(&dir, &["diagnostico", "--json"]));

    assert_eq!(
        saida.status.code(),
        Some(2),
        "stderr={}",
        String::from_utf8_lossy(&saida.stderr)
    );
    assert!(
        String::from_utf8_lossy(&saida.stderr).contains("--empresa é obrigatório"),
        "{}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

#[cfg(feature = "nfe-sha1")]
fn chave_nfe_cli() -> String {
    carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000001112345678")
        .expect("chave")
        .as_str()
        .to_owned()
}

#[cfg(feature = "nfe-sha1")]
fn nfe_xml_cli(chave: &str) -> String {
    format!(
        r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><serie>1</serie><nNF>1</nNF><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ></emit></infNFe></NFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn escrever_replay_cli(dir: &Path, respostas: serde_json::Value) {
    std::fs::write(dir.join("replay.json"), respostas.to_string()).expect("replay");
}

#[cfg(feature = "nfe-sha1")]
fn protocolo_nfe_xml(
    chave: Option<&str>,
    nprot: Option<&str>,
    codigo: &str,
    motivo: &str,
) -> String {
    let chave = chave
        .map(|chave| format!("<chNFe>{chave}</chNFe>"))
        .unwrap_or_default();
    let nprot = nprot
        .map(|nprot| format!("<nProt>{nprot}</nProt>"))
        .unwrap_or_default();
    format!(
        r#"<protNFe versao="4.00"><infProt>{chave}{nprot}<cStat>{codigo}</cStat><xMotivo>{motivo}</xMotivo></infProt></protNFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn replay_confirmacao_denegada_cli(dir: &Path, chave: &str, nprot: Option<&str>) {
    let protocolo = protocolo_nfe_xml(Some(chave), nprot, "110", "Uso Denegado");
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo>{protocolo}</retEnviNFe>"#
    );
    escrever_replay_cli(
        dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]}),
    );
}

#[cfg(feature = "nfe-sha1")]
fn replay_consulta_denegada_cli(
    dir: &Path,
    chave_recebida: Option<&str>,
    nprot: Option<&str>,
    codigo_externo: &str,
    motivo_externo: &str,
    codigo_interno: &str,
    motivo_interno: &str,
) {
    let protocolo = if chave_recebida.is_some() || nprot.is_some() {
        protocolo_nfe_xml(chave_recebida, nprot, codigo_interno, motivo_interno)
    } else {
        String::new()
    };
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>{codigo_externo}</cStat><xMotivo>{motivo_externo}</xMotivo>{protocolo}</retConsSitNFe>"#
    );
    escrever_replay_cli(
        dir,
        json!({"respostas": [{"url_contem": "nfeconsultaprotocolo4", "status": 200, "corpo": corpo}]}),
    );
}

#[cfg(feature = "nfe-sha1")]
fn conferir_denegada_cli(
    valor: &serde_json::Value,
    operacao: i64,
    chave: &str,
    protocolo: Option<&str>,
    codigo: &str,
    motivo: &str,
    rotulo: &str,
) {
    let objeto = valor
        .as_object()
        .unwrap_or_else(|| panic!("{rotulo}: {valor}"));
    assert_eq!(objeto.len(), 7, "{rotulo}: {valor}");
    assert_eq!(valor["estado"], "denegada", "{rotulo}: {valor}");
    assert_eq!(valor["acao"], "nenhuma", "{rotulo}: {valor}");
    assert_eq!(valor["operacao"], operacao, "{rotulo}: {valor}");
    assert_eq!(valor["chave"], chave, "{rotulo}: {valor}");
    match protocolo {
        Some(protocolo) => assert_eq!(valor["protocolo"], protocolo, "{rotulo}: {valor}"),
        None => assert!(valor["protocolo"].is_null(), "{rotulo}: {valor}"),
    }
    assert!(
        valor["protocolo"].is_string() || valor["protocolo"].is_null(),
        "{rotulo}"
    );
    assert_eq!(valor["codigo"], codigo, "{rotulo}: {valor}");
    assert_eq!(valor["motivo"], motivo, "{rotulo}: {valor}");
    assert!(valor["codigo"].is_string(), "{rotulo}");
    assert!(valor["motivo"].is_string(), "{rotulo}");
    assert!(!objeto.contains_key("erro"), "{rotulo}: {valor}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_denegada_confirmacao_cli_json_com_e_sem_nprot() {
    let chave = chave_nfe_cli();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio(&format!("nfe-denegada-confirmacao-{rotulo}"));
        preparar_empresa(&dir);
        std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
        replay_confirmacao_denegada_cli(&dir, &chave, nprot);
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "emitir-nfe",
                "--nfe",
                "nfe.xml",
                "--replay",
                "replay.json",
            ],
        ));
        let stdout = String::from_utf8_lossy(&saida.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(
            saida.status.code(),
            Some(3),
            "{rotulo}: stderr={stderr} stdout={stdout}"
        );
        let valor: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
        conferir_denegada_cli(&valor, 1, &chave, nprot, "110", "Uso Denegado", rotulo);
        assert!(!stderr.contains("panicked"), "{rotulo}: {stderr}");

        let ambiente = AmbienteVars {
            carimbar_kek: Some(KEK.to_owned().into()),
            ..AmbienteVars::default()
        };
        let erro = cli::executar_com_ambiente(
            [
                "carimbar".to_owned(),
                "--cofre".to_owned(),
                dir.join("cofre.db").display().to_string(),
                "--journal".to_owned(),
                dir.join("journal.db").display().to_string(),
                "--empresa".to_owned(),
                CNPJ.to_owned(),
                "--json".to_owned(),
                "emitir-nfe".to_owned(),
                "--nfe".to_owned(),
                dir.join("nfe.xml").display().to_string(),
                "--replay".to_owned(),
                dir.join("replay.json").display().to_string(),
            ],
            ambiente,
            &ChaveiroMemoria::novo(),
        )
        .expect_err("denegada em processo deveria sair com erro fiscal");
        assert_eq!(erro.codigo(), 3, "{rotulo}: {erro}");
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_denegada_leitura_terminal_cli_json_com_e_sem_nprot() {
    let chave = chave_nfe_cli();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio(&format!("nfe-denegada-terminal-{rotulo}"));
        preparar_empresa(&dir);
        std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
        replay_confirmacao_denegada_cli(&dir, &chave, nprot);
        let primeira = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "emitir-nfe",
                "--nfe",
                "nfe.xml",
                "--replay",
                "replay.json",
            ],
        ));
        assert_eq!(
            primeira.status.code(),
            Some(3),
            "{rotulo}: {}",
            String::from_utf8_lossy(&primeira.stderr)
        );
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                "1",
                "--replay",
                "replay.json",
            ],
        ));
        let stdout = String::from_utf8_lossy(&saida.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(
            saida.status.code(),
            Some(3),
            "{rotulo}: stderr={stderr} stdout={stdout}"
        );
        let valor: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
        conferir_denegada_cli(&valor, 1, &chave, nprot, "110", "Uso Denegado", rotulo);
        let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        assert_eq!(
            journal.operacao(1).expect("operação").estado,
            carimbar::EstadoOperacao::Denegada
        );
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_denegada_reconciliacao_cli_json_com_e_sem_nprot() {
    let chave = chave_nfe_cli();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio(&format!("nfe-denegada-reconciliacao-{rotulo}"));
        preparar_empresa(&dir);
        std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
        let desconhecida = r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>108</cStat><xMotivo>Servico Paralisado Momentaneamente</xMotivo></retEnviNFe>"#;
        escrever_replay_cli(
            &dir,
            json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": desconhecida}]}),
        );
        let pendente = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "emitir-nfe",
                "--nfe",
                "nfe.xml",
                "--replay",
                "replay.json",
            ],
        ));
        assert_eq!(
            pendente.status.code(),
            Some(4),
            "{rotulo}: {}",
            String::from_utf8_lossy(&pendente.stderr)
        );
        replay_consulta_denegada_cli(
            &dir,
            Some(&chave),
            nprot,
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
        );
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                "1",
                "--replay",
                "replay.json",
            ],
        ));
        let stdout = String::from_utf8_lossy(&saida.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(
            saida.status.code(),
            Some(3),
            "{rotulo}: stderr={stderr} stdout={stdout}"
        );
        let valor: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
        conferir_denegada_cli(
            &valor,
            1,
            &chave,
            nprot,
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
            rotulo,
        );
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_consulta_avulsa_cli_json_com_e_sem_nprot_nao_altera_journal() {
    let chave = chave_nfe_cli();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio(&format!("nfe-consulta-avulsa-{rotulo}"));
        preparar_empresa(&dir);
        let journal_path = dir.join("journal.db");
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        assert!(
            Journal::abrir(&journal_path)
                .expect("journal")
                .ambiente_empresa(&empresa)
                .is_err()
        );
        let antes = std::fs::read(&journal_path).expect("journal antes");
        replay_consulta_denegada_cli(
            &dir,
            Some(&chave),
            nprot,
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
        );
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "consultar-nfe",
                "--chave",
                &chave,
                "--replay",
                "replay.json",
            ],
        ));
        let stdout = String::from_utf8_lossy(&saida.stdout).into_owned();
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(
            saida.status.code(),
            Some(0),
            "{rotulo}: stderr={stderr} stdout={stdout}"
        );
        let valor: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
        assert_eq!(valor["estado"], "denegada", "{rotulo}: {valor}");
        assert_eq!(valor["chave_pedida"], chave, "{rotulo}: {valor}");
        assert_eq!(valor["chave_recebida"], chave, "{rotulo}: {valor}");
        match nprot {
            Some(protocolo) => assert_eq!(valor["protocolo"], protocolo, "{rotulo}: {valor}"),
            None => assert!(valor["protocolo"].is_null(), "{rotulo}: {valor}"),
        }
        assert_eq!(valor["codigo"], "302", "{rotulo}: {valor}");
        assert_eq!(
            valor["motivo"], "Uso Denegado: irregularidade fiscal do destinatario",
            "{rotulo}: {valor}"
        );
        assert!(valor.get("erro").is_none(), "{rotulo}: {valor}");
        let depois = std::fs::read(&journal_path).expect("journal depois");
        assert_eq!(antes, depois, "{rotulo}: journal alterado");
        assert!(
            Journal::abrir(&journal_path)
                .expect("journal")
                .ambiente_empresa(&empresa)
                .is_err(),
            "{rotulo}: empresa não deveria ter sido registrada"
        );
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_consulta_avulsa_cli_json_separa_chave_de_outra_nota() {
    let chave = chave_nfe_cli();
    let outra_chave =
        carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000002112345678")
            .expect("outra chave")
            .as_str()
            .to_owned();
    let numero_outra = "999999999999999";
    let dir = diretorio("nfe-consulta-outra-nota");
    preparar_empresa(&dir);
    let journal_path = dir.join("journal.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    assert!(
        Journal::abrir(&journal_path)
            .expect("journal")
            .ambiente_empresa(&empresa)
            .is_err()
    );
    let antes = std::fs::read(&journal_path).expect("journal antes");
    let motivo_externo = format!("Situacao da NF-e {outra_chave} protocolo {numero_outra}");
    replay_consulta_denegada_cli(
        &dir,
        Some(&outra_chave),
        Some(numero_outra),
        "100",
        &motivo_externo,
        "100",
        "Autorizado o uso da NF-e",
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "consultar-nfe",
            "--chave",
            &chave,
            "--replay",
            "replay.json",
        ],
    ));
    let stdout = String::from_utf8_lossy(&saida.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(0),
        "stderr={stderr} stdout={stdout}"
    );
    let valor: serde_json::Value = serde_json::from_str(&stdout).expect("JSON");
    assert_eq!(valor["estado"], "desconhecida", "{valor}");
    assert_eq!(valor["chave_pedida"], chave, "{valor}");
    assert_eq!(valor["chave_recebida"], outra_chave, "{valor}");
    assert!(valor["protocolo"].is_null(), "{valor}");
    assert_eq!(valor["codigo"], "100", "{valor}");
    assert_eq!(
        valor["motivo"], "protocolo com chave divergente da operação",
        "{valor}"
    );
    let motivo = valor["motivo"].as_str().expect("motivo");
    assert!(!motivo.contains(&outra_chave), "{valor}");
    assert!(!motivo.contains(numero_outra), "{valor}");
    assert_eq!(std::fs::read(&journal_path).expect("journal depois"), antes);
    assert!(
        Journal::abrir(&journal_path)
            .expect("journal")
            .ambiente_empresa(&empresa)
            .is_err(),
        "empresa não deveria ter sido registrada"
    );
}

fn envelope_de_erro(stderr: &[u8]) -> serde_json::Value {
    let texto = String::from_utf8_lossy(stderr).into_owned();
    serde_json::from_str(&texto)
        .unwrap_or_else(|erro| panic!("envelope JSON de erro inválido: {erro}; stderr={texto}"))
}

fn conferir_erro_cli(saida: &Output, codigo_esperado: Option<u8>, codigo_erro: &str) {
    let stderr = String::from_utf8_lossy(&saida.stderr);
    let stdout = String::from_utf8_lossy(&saida.stdout);
    assert_eq!(
        saida.status.code(),
        codigo_esperado.map(i32::from),
        "código de saída mudou: stderr={stderr} stdout={stdout}"
    );
    let valor = envelope_de_erro(&saida.stderr);
    assert_eq!(valor["erro"]["codigo"], codigo_erro, "{valor}");
    assert!(
        valor["erro"]["mensagem"]
            .as_str()
            .is_some_and(|mensagem| !mensagem.is_empty()),
        "{valor}"
    );
    assert_eq!(valor.as_object().expect("objeto").len(), 1, "{valor}");
    let campos = valor["erro"].as_object().expect("erro objeto");
    assert!(campos.len() >= 2, "{valor}");
    for chave in campos.keys() {
        assert!(
            matches!(
                chave.as_str(),
                "codigo" | "mensagem" | "operacao" | "estado" | "chave" | "acao"
            ),
            "{valor}"
        );
    }
}

#[test]
fn erro_json_parse_invalido_da_cli_usa_codigo_uso() {
    let dir = diretorio("erro-json-parse");
    let saida = rodar(&mut comando(&dir, &["--json", "comando-inexistente"]));
    conferir_erro_cli(&saida, Some(2), "uso");

    let sem_json = rodar(&mut comando(&dir, &["comando-inexistente"]));
    assert_eq!(sem_json.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&sem_json.stderr);
    assert!(!stderr.is_empty(), "{stderr}");
    assert!(
        serde_json::from_slice::<serde_json::Value>(&sem_json.stderr).is_err(),
        "{stderr}"
    );
}

#[test]
fn erro_json_cli_matriz_administrativa() {
    let dir = diretorio("erro-json-uso");
    inicializar(&dir);
    let uso = rodar(&mut comando(&dir, &["--json", "empresa", "listar"]));
    conferir_erro_cli(&uso, Some(2), "uso");

    let dir = diretorio("erro-json-perfil");
    preparar_empresa(&dir);
    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "--json", "empresa", "perfil"],
    ));
    conferir_erro_cli(&perfil, Some(1), "perfil_incompleto");

    let dir = diretorio("erro-json-cofre");
    preparar_empresa(&dir);
    let mut comando_kek = comando(&dir, &["--empresa", CNPJ, "--json", "empresa", "listar"]);
    comando_kek.env("CARIMBAR_KEK", "08".repeat(32));
    let cofre = rodar(&mut comando_kek);
    conferir_erro_cli(&cofre, Some(1), "cofre");

    let dir = diretorio("erro-json-certificado");
    preparar_empresa(&dir);
    importar_certificado(&dir, "b1");
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_vazio(&dir);
    let ambiguo = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    conferir_erro_cli(&ambiguo, Some(1), "certificado");

    let dir = diretorio("erro-json-pfx");
    inicializar(&dir);
    std::fs::write(dir.join("invalido.p12"), b"nao e um pfx").expect("pfx inválido");
    let invalido = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "empresa",
            "importar",
            "--id",
            "a1",
            "--pfx",
            "invalido.p12",
        ],
    ));
    conferir_erro_cli(&invalido, Some(1), "certificado");

    let ausente = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "empresa",
            "importar",
            "--id",
            "a1",
            "--pfx",
            "ausente.p12",
        ],
    ));
    conferir_erro_cli(&ausente, Some(2), "arquivo");

    let dir = diretorio("erro-json-arquivo");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let escrita = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--xml-saida",
            "ausente/sub/autorizada.xml",
            "--replay",
            "replay.json",
        ],
    ));
    conferir_erro_cli(&escrita, Some(1), "arquivo");

    let dir = diretorio("erro-json-journal");
    preparar_empresa(&dir);
    std::fs::write(dir.join("journal.db"), b"journal corrompido").expect("corrompe journal");
    let mut comando_journal = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    comando_journal.env("CARIMBAR_PRODUCAO", "1");
    let journal = rodar(&mut comando_journal);
    conferir_erro_cli(&journal, Some(1), "journal");

    let dir = diretorio("erro-json-producao");
    preparar_empresa(&dir);
    let mut comando_producao = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    comando_producao.env("CARIMBAR_PRODUCAO", "0");
    let producao = rodar(&mut comando_producao);
    conferir_erro_cli(&producao, Some(5), "producao_bloqueada");
}

#[test]
fn erro_json_cli_matriz_fiscal_transporte_e_conflito() {
    let dir = diretorio("erro-json-validacao");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml_invalida()).expect("dps");
    replay_vazio(&dir);
    let validacao = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    conferir_erro_cli(&validacao, Some(1), "validacao");

    let dir = diretorio("erro-json-fiscal");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_rejeitado(&dir);
    let fiscal = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    conferir_erro_cli(&fiscal, Some(3), "fiscal");

    let dir = diretorio("erro-json-transporte");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_vazio(&dir);
    let transporte = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    conferir_erro_cli(&transporte, Some(4), "transporte");

    let dir = diretorio("erro-json-conflito");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    replay_autorizado(&dir);
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir",
        "--pedido",
        "pedido.json",
        "--replay",
        "replay.json",
        "--relogio",
        INSTANTE_FIXO,
    ];
    let primeira = rodar(&mut comando(&dir, &args));
    assert!(
        primeira.status.success(),
        "primeira emissão: {}",
        String::from_utf8_lossy(&primeira.stderr)
    );
    std::fs::write(
        dir.join("pedido.json"),
        pedido_com("venda-equivalencia", "99.00").to_string(),
    )
    .expect("pedido divergente");
    let conflito = rodar(&mut comando(&dir, &args));
    conferir_erro_cli(&conflito, Some(6), "conflito");
}

#[test]
fn parametros_retencoes_respeita_json() {
    let dir = diretorio("retencoes-json");
    preparar_empresa(&dir);
    let corpo = r#"{"retencoes":[{"codigo":"01","valor":"1.50"}]}"#;
    let replay = json!({
        "respostas": [
            {"url_contem": "retencoes", "status": 200, "corpo": corpo}
        ]
    });
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");

    let texto = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "parametros",
            "retencoes",
            "--municipio",
            "3550308",
            "--competencia",
            "2026-11",
            "--forcar",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        texto.status.success(),
        "retenções texto: {}",
        String::from_utf8_lossy(&texto.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&texto.stdout).trim_end(),
        corpo,
        "saída humana deve preservar o corpo bruto"
    );

    let json = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "parametros",
            "retencoes",
            "--municipio",
            "3550308",
            "--competencia",
            "2026-11",
            "--forcar",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        json.status.success(),
        "retenções json: {}",
        String::from_utf8_lossy(&json.stderr)
    );
    let stdout = String::from_utf8_lossy(&json.stdout).into_owned();
    assert_ne!(
        stdout.trim_end(),
        corpo,
        "com --json a saída precisa seguir o formato JSON da CLI"
    );
    let valor: serde_json::Value = serde_json::from_str(&stdout).expect("JSON de retenções");
    assert_eq!(
        valor,
        serde_json::from_str::<serde_json::Value>(corpo).expect("corpo")
    );

    for status in [200_u16, 400, 404] {
        let corpo_bruto = format!("corpo nao json {status}");
        let replay = json!({
            "respostas": [
                {"url_contem": "retencoes", "status": status, "corpo": corpo_bruto}
            ]
        });
        std::fs::write(dir.join("replay-retencoes.json"), replay.to_string())
            .expect("replay bruto");
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "parametros",
                "retencoes",
                "--municipio",
                "3550308",
                "--competencia",
                "2026-11",
                "--forcar",
                "--replay",
                "replay-retencoes.json",
            ],
        ));
        assert!(
            saida.status.success(),
            "retenções sem json status {status}: {}",
            String::from_utf8_lossy(&saida.stderr)
        );
        assert_eq!(
            String::from_utf8_lossy(&saida.stdout).trim_end(),
            corpo_bruto,
            "corpo bruto status {status}"
        );
    }
}

#[test]
fn biblioteca_cli_expoe_caminhos_de_erro_json() {
    if std::env::args_os().next().is_none() {
        let _ = cli::executar();
    }
    let _ = cli::executar_com_ambiente(
        ["carimbar", "--json", "comando-inexistente"],
        AmbienteVars::default(),
        &ChaveiroMemoria::novo(),
    );
    let dir = diretorio("cli-biblioteca-erro-json");
    let saida = rodar(&mut comando(&dir, &["--json", "comando-inexistente"]));
    conferir_erro_cli(&saida, Some(2), "uso");
}

#[test]
fn erro_json_subcomando_ausente_usa_codigo_uso_com_exit_dois() {
    let dir = diretorio("erro-json-subcomando-ausente");
    let saida = rodar(&mut comando(&dir, &["--json", "empresa"]));
    conferir_erro_cli(&saida, Some(2), "uso");
    assert!(
        String::from_utf8_lossy(&saida.stdout).is_empty(),
        "stdout={}",
        String::from_utf8_lossy(&saida.stdout)
    );
    let ajuda = rodar(&mut comando(&dir, &["--json", "--help"]));
    assert!(ajuda.status.success());
    assert!(
        String::from_utf8_lossy(&ajuda.stdout).contains("empresa"),
        "stdout={}",
        String::from_utf8_lossy(&ajuda.stdout)
    );
}

#[test]
fn erro_json_matriz_fiscal_transporte_por_raizes_ausentes() {
    let dir = diretorio("erro-json-raizes-ausentes");
    preparar_empresa(&dir);
    let chave_nfse = format!("{}{}{}", "355030", CNPJ, "0".repeat(30));
    let operacoes: Vec<Vec<&str>> = vec![
        vec!["emitir", "--dps", "dps.xml"],
        vec!["emitir", "--pedido", "pedido.json"],
        vec!["consultar", "--chave", &chave_nfse],
        vec![
            "cancelar",
            "--chave",
            &chave_nfse,
            "--descricao",
            "Cancelamento sintetico de teste",
        ],
        vec!["danfse", "--operacao", "1", "--saida", "danfse.pdf"],
        vec!["adn", "sincronizar", "--limite-paginas", "1"],
        vec!["adn", "documentos"],
        vec![
            "parametros",
            "convenio",
            "--municipio",
            "3550308",
            "--forcar",
        ],
        vec![
            "parametros",
            "aliquota",
            "--municipio",
            "3550308",
            "--servico",
            "010101",
            "--competencia",
            "2026-11",
            "--forcar",
        ],
        vec![
            "parametros",
            "retencoes",
            "--municipio",
            "3550308",
            "--competencia",
            "2026-11",
            "--forcar",
        ],
        vec!["diagnostico", "--ambiente", "ambiente-invalido"],
    ];
    for args in operacoes {
        let mut cmd = comando(&dir, &["--empresa", CNPJ, "--json"]);
        if args[0] != "diagnostico" {
            cmd.arg("--raizes").arg("raizes-ausentes");
            cmd.args(&args);
            let saida = rodar(&mut cmd);
            conferir_erro_cli(&saida, Some(1), "transporte");
        } else {
            cmd.args(&args);
            let saida = rodar(&mut cmd);
            conferir_erro_cli(&saida, Some(2), "uso");
        }
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn erro_json_matriz_nfe_transporte_por_raizes_ausentes() {
    let dir = diretorio("erro-json-nfe-raizes-ausentes");
    preparar_empresa(&dir);
    let chave = "35261100000001000136550010000000011123456788";
    let operacoes: Vec<Vec<&str>> = vec![
        vec!["emitir-nfe", "--nfe", "nfe.xml"],
        vec!["danfe-nfe", "--operacao", "1", "--saida", "danfe.pdf"],
        vec!["consultar-nfe", "--chave", chave],
        vec![
            "cancelar-nfe",
            "--chave",
            &chave,
            "--protocolo",
            "135260000000001",
            "--justificativa",
            "Cancelamento sintetico de teste",
        ],
        vec![
            "cce-nfe",
            "--chave",
            &chave,
            "--correcao",
            "Correcao sintetica de teste",
        ],
        vec![
            "inutilizar-nfe",
            "--uf",
            "SP",
            "--ano",
            "26",
            "--serie",
            "1",
            "--numero-inicial",
            "10",
            "--numero-final",
            "12",
            "--justificativa",
            "Inutilizacao sintetica de teste",
        ],
        vec!["reconciliar-nfe", "--operacao", "1"],
    ];
    for args in operacoes {
        let mut cmd = comando(&dir, &["--empresa", CNPJ, "--json"]);
        cmd.arg("--raizes").arg("raizes-ausentes").args(&args);
        let saida = rodar(&mut cmd);
        conferir_erro_cli(&saida, Some(1), "transporte");
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn inutilizar_nfe_uf_invalida_usa_validacao_com_exit_dois() {
    let dir = diretorio("nfe-uf-invalida");
    preparar_empresa(&dir);
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "inutilizar-nfe",
            "--uf",
            "XX",
            "--ano",
            "26",
            "--serie",
            "1",
            "--numero-inicial",
            "10",
            "--numero-final",
            "12",
            "--justificativa",
            "Inutilizacao sintetica de teste",
            "--replay",
            "replay.json",
        ],
    ));
    conferir_erro_cli(&saida, Some(2), "validacao");
}

#[test]
fn erro_json_matriz_administrativa_por_operacao() {
    let dir = diretorio("matriz-admin-base");
    preparar_empresa(&dir);
    let perfil = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "--json", "empresa", "perfil"],
    ));
    conferir_erro_cli(&perfil, Some(1), "perfil_incompleto");

    let listar = {
        let mut cmd = comando(&dir, &["--empresa", CNPJ, "--json", "empresa", "listar"]);
        cmd.env("CARIMBAR_KEK", "08".repeat(32));
        rodar(&mut cmd)
    };
    conferir_erro_cli(&listar, Some(1), "cofre");

    let importar = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "empresa",
            "importar",
            "--id",
            "b1",
            "--pfx",
            "ausente.p12",
        ],
    ));
    conferir_erro_cli(&importar, Some(2), "arquivo");

    let configurar = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "empresa",
            "configurar",
            "--razao-social",
            "Empresa Sintetica",
            "--municipio",
            "3550308",
            "--op-simp-nac",
            "1",
            "--serie",
            "1",
        ],
    ));
    conferir_erro_cli(&configurar, Some(1), "validacao");

    let promover = {
        let mut cmd = comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "empresa",
                "promover",
                "--id",
                "a1",
                "--confirmar",
                CNPJ,
            ],
        );
        cmd.env("CARIMBAR_PRODUCAO", "0");
        rodar(&mut cmd)
    };
    conferir_erro_cli(&promover, Some(5), "producao_bloqueada");

    let rebaixar_dir = diretorio("matriz-admin-rebaixar");
    preparar_empresa(&rebaixar_dir);
    std::fs::write(rebaixar_dir.join("journal.db"), b"journal corrompido")
        .expect("corrompe journal");
    let rebaixar = rodar(&mut comando(
        &rebaixar_dir,
        &["--empresa", CNPJ, "--json", "empresa", "rebaixar"],
    ));
    conferir_erro_cli(&rebaixar, Some(1), "journal");

    let init_dir = diretorio("matriz-admin-init");
    std::fs::write(init_dir.join("bloqueio"), b"arquivo").expect("arquivo de bloqueio");
    let init = rodar(&mut comando(
        &init_dir,
        &["--json", "--cofre", "bloqueio/cofre.db", "init"],
    ));
    conferir_erro_cli(&init, Some(1), "arquivo");
}

const INSTANTE_RECONCILIACAO: &str = "1794143100";

fn escrever_replay_cli_nfse(dir: &Path, respostas: serde_json::Value) {
    std::fs::write(dir.join("replay.json"), respostas.to_string()).expect("replay");
}

fn replay_desconhecido(dir: &Path) {
    escrever_replay_cli_nfse(
        dir,
        json!({"respostas": [{"url_contem": "/nfse", "status": 500, "corpo": "indisponivel"}]}),
    );
}

fn chave_da_reconciliacao() -> String {
    format!("{}{}{}{}{}", "3550308", "2", "2", CNPJ, "0".repeat(27))
}

fn nfse_reconciliada(dps: &str) -> String {
    format!(
        r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{}"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores>{dps}</infNFSe></NFSe>"#,
        chave_da_reconciliacao(),
    )
}

fn replay_reconciliacao_da_emissao(dir: &Path, dps: &str) {
    let dps_localizada = json!({"idDps": ID_DPS, "chaveAcesso": chave_da_reconciliacao()});
    let nfse = json!({
        "chaveAcesso": chave_da_reconciliacao(),
        "nfseXmlGZipB64": comprimir_b64(&nfse_reconciliada(dps)).expect("gzip"),
    });
    escrever_replay_cli_nfse(
        dir,
        json!({"respostas": [
            {"url_contem": "/dps/", "status": 200, "corpo": dps_localizada.to_string()},
            {"url_contem": "/nfse/", "status": 200, "corpo": nfse.to_string()},
        ]}),
    );
}

fn emitir_desconhecida(dir: &Path) -> i64 {
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_desconhecido(dir);
    let saida = rodar(&mut comando(
        dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "emissão pendente: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    erro["erro"]["operacao"].as_i64().expect("operação")
}

#[test]
fn help_lista_reconciliacao_de_nfse_com_operacao_e_saida() {
    let dir = diretorio("help-reconciliar-nfse");
    let ajuda = rodar(&mut comando(&dir, &["--help"]));
    assert!(ajuda.status.success());
    let texto = String::from_utf8_lossy(&ajuda.stdout).into_owned();
    assert!(texto.contains("reconciliar-nfse"), "{texto}");
    let ajuda = rodar(&mut comando(&dir, &["reconciliar-nfse", "--help"]));
    assert!(ajuda.status.success());
    let texto = String::from_utf8_lossy(&ajuda.stdout).into_owned();
    assert!(texto.contains("--operacao"), "{texto}");
    assert!(texto.contains("--saida"), "{texto}");
}

#[test]
fn reconciliar_nfse_recupera_emissao_pendente_com_o_xml_da_operacao() {
    let dir = diretorio("reconciliar-nfse-recupera");
    preparar_empresa(&dir);
    let operacao = emitir_desconhecida(&dir);
    let numero = operacao.to_string();
    replay_reconciliacao_da_emissao(&dir, &dps_xml());
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--saida",
            "recuperada.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_RECONCILIACAO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "reconciliação: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], operacao);
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["chave"], chave_da_reconciliacao());
    assert_eq!(json["acao"], "nenhuma");
    assert_eq!(json["saida"], "recuperada.xml");
    let xml = std::fs::read_to_string(dir.join("recuperada.xml")).expect("XML recuperado");
    assert!(xml.contains("<NFSe"), "{xml}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .tentativas_envio(operacao)
            .expect("tentativas")
            .len(),
        1,
        "a consulta não abre tentativa nova"
    );
    assert_eq!(
        journal.operacao(operacao).expect("operação").estado,
        carimbar::EstadoOperacao::Autorizada
    );

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--relogio",
            INSTANTE_RECONCILIACAO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "reconciliação humana: {stderr}");
    let texto = String::from_utf8_lossy(&saida.stdout).into_owned();
    assert!(texto.contains("NFS-e autorizada"), "{texto}");
    assert!(texto.contains(&chave_da_reconciliacao()), "{texto}");
    assert!(!texto.contains("comprovante indisponível"), "{texto}");
}

#[test]
fn reconciliar_nfse_mantem_pendencia_sem_prova_e_nao_grava_arquivo() {
    let dir = diretorio("reconciliar-nfse-pendente");
    preparar_empresa(&dir);
    let operacao = emitir_desconhecida(&dir);
    escrever_replay_cli_nfse(
        &dir,
        json!({"respostas": [{"url_contem": "/dps/", "status": 404, "corpo": "{}"}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &operacao.to_string(),
            "--saida",
            "pendente.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_RECONCILIACAO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "{stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["operacao"], operacao);
    assert_eq!(erro["erro"]["estado"], "desconhecida");
    assert_eq!(erro["erro"]["acao"], "reconciliar");
    assert!(!dir.join("pendente.xml").exists());

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfse",
            "--operacao",
            &operacao.to_string(),
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_RECONCILIACAO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "texto humano: {stderr}");
    assert!(
        stderr.contains(&format!(
            "use carimbar reconciliar-nfse --operacao {operacao}"
        )),
        "{stderr}"
    );
}

#[test]
fn reconciliar_nfse_de_operacao_terminal_nao_consulta_a_rede() {
    let dir = diretorio("reconciliar-nfse-terminal");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    assert!(
        saida.status.success(),
        "emissão: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--saida",
            "copia.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "autorizada sem rede: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["acao"], "nenhuma");
    assert_eq!(json["saida"], "copia.xml");
    assert!(dir.join("copia.xml").is_file());

    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_cancelada(1, &nfse_xml())
            .expect("cancela a emissão");
    }
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "cancelada sem rede: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada");
    assert_eq!(json["chave"], chave());

    let dir = diretorio("reconciliar-nfse-rejeitada");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_rejeitado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert_eq!(
        saida.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&saida.stderr)
    );
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(3), "{stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "rejeitada");
    assert_eq!(erro["erro"]["acao"], "corrigir");

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(3), "texto humano: {stderr}");
    assert!(
        stderr.contains("corrija os dados e repita o comando"),
        "{stderr}"
    );
    assert!(stderr.contains("operação 1"), "{stderr}");
}

#[test]
fn reconciliar_nfse_nomeia_a_rejeicao_pelo_tipo_da_operacao() {
    let dir = diretorio("reconciliar-nfse-rejeicao-emissao");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_rejeitado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(3), "emitir: {stderr}");
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(3), "emissão rejeitada: {stderr}");
    assert!(stderr.contains("NFS-e rejeitada"), "{stderr}");
    assert!(!stderr.contains("cancelamento rejeitado"), "{stderr}");

    let dir = diretorio("reconciliar-nfse-rejeicao-cancelamento");
    preparar_empresa(&dir);
    let chave_nfse = chave();
    replay_rejeitado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "cancelar",
            "--chave",
            &chave_nfse,
            "--descricao",
            "Cancelamento sintetico de teste",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(3), "cancelar: {stderr}");
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(3),
        "cancelamento rejeitado: {stderr}"
    );
    assert!(stderr.contains("cancelamento rejeitado"), "{stderr}");
    assert!(!stderr.contains("NFS-e rejeitada"), "{stderr}");
}

#[test]
fn reconciliar_nfse_de_cancelamento_pendente_e_registrado() {
    let dir = diretorio("reconciliar-nfse-cancelamento");
    preparar_empresa(&dir);
    replay_desconhecido(&dir);
    let chave_nfse = chave();
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "cancelar",
            "--chave",
            &chave_nfse,
            "--descricao",
            "Cancelamento sintetico de teste",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "cancelamento: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    let cancelamento = erro["erro"]["operacao"].as_i64().expect("operação");
    let numero = cancelamento.to_string();

    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(4),
        "cancelamento pendente: {stderr}"
    );
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["operacao"], cancelamento);
    assert_eq!(erro["erro"]["estado"], "desconhecida");
    assert_eq!(erro["erro"]["acao"], "reconciliar");

    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_cancelada(cancelamento, &nfse_xml())
            .expect("registra o cancelamento");
    }
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "cancelamento registrado: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], cancelamento);
    assert_eq!(json["estado"], "cancelada");
    assert_eq!(json["acao"], "nenhuma");
}

#[test]
fn reconciliar_nfse_recusa_id_inexistente_alheio_e_de_outro_ambiente() {
    let dir = diretorio("reconciliar-nfse-isolamento");
    preparar_empresa(&dir);
    let operacao = emitir_desconhecida(&dir);
    let numero = operacao.to_string();
    let antes = Journal::abrir(dir.join("journal.db"))
        .expect("journal")
        .operacao(operacao)
        .expect("operação");
    replay_vazio(&dir);

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "999",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "id inexistente: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    let campos = erro["erro"].as_object().expect("objeto de erro");
    assert!(!campos.contains_key("estado"), "{stderr}");
    assert!(!campos.contains_key("chave"), "{stderr}");
    assert!(!campos.contains_key("acao"), "{stderr}");
    assert!(!stderr.contains("replay sem resposta"), "{stderr}");

    let pfx_outro = pfx_de(&dir, "outro", CNPJ_OUTRO);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ_OUTRO,
            "empresa",
            "importar",
            "--id",
            "a1",
            "--pfx",
            pfx_outro.to_str().expect("utf-8"),
        ],
    ));
    assert!(
        saida.status.success(),
        "importar do outro CNPJ: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ_OUTRO,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "id alheio: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    let campos = erro["erro"].as_object().expect("objeto de erro");
    assert!(!campos.contains_key("estado"), "{stderr}");
    assert!(!stderr.contains("replay sem resposta"), "{stderr}");
    let outro = Cnpj::parse(CNPJ_OUTRO).expect("CNPJ");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert!(
        journal.ambiente_empresa(&outro).is_err(),
        "consulta não pode cadastrar a empresa"
    );
    assert_eq!(
        journal.operacao(operacao).expect("operação"),
        antes,
        "linha do journal idêntica"
    );

    let mut promocao = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    promocao.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut promocao);
    assert!(
        saida.status.success(),
        "promover: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "outro ambiente: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    let campos = erro["erro"].as_object().expect("objeto de erro");
    assert!(!campos.contains_key("estado"), "{stderr}");
    assert!(!stderr.contains("replay sem resposta"), "{stderr}");
}

#[test]
fn falha_de_escrita_apos_autorizar_informa_chave_e_permite_recuperar() {
    let dir = diretorio("falha-de-escrita");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--xml-saida",
            "sem-diretorio/autorizada.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "escrita: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "arquivo", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "autorizada", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave(), "{stderr}");
    assert_eq!(erro["erro"]["acao"], "recuperar", "{stderr}");
    assert!(!dir.join("sem-diretorio/autorizada.xml").exists());

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--xml-saida",
            "sem-diretorio/autorizada.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "escrita humana: {stderr}");
    assert!(stderr.contains("reconciliar-nfse"), "{stderr}");
    assert!(stderr.contains("danfse"), "{stderr}");

    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--saida",
            "recuperada.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "recuperação: {stderr}");
    assert!(dir.join("recuperada.xml").is_file());
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.tentativas_envio(1).expect("tentativas").len(),
        1,
        "a recuperação não emite de novo"
    );
}

#[test]
fn codigos_de_saida_da_cli_com_reconciliacao_de_nfse() {
    let dir = diretorio("codigos-uso");
    preparar_empresa(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &["--empresa", CNPJ, "--json", "reconciliar-nfse"],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(2), "uso inválido: {stderr}");
    assert!(saida.stdout.is_empty(), "{stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "uso");

    let dir = diretorio("codigos-inexistente");
    preparar_empresa(&dir);
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "7",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "id inexistente: {stderr}");
    assert!(saida.stdout.is_empty(), "{stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "validacao");

    let dir = diretorio("codigos-fiscal");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_rejeitado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert_eq!(saida.status.code(), Some(3), "rejeição");
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(3), "rejeitada: {stderr}");
    assert!(saida.stdout.is_empty(), "{stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "fiscal");

    let dir = diretorio("codigos-transporte");
    preparar_empresa(&dir);
    let operacao = emitir_desconhecida(&dir);
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &operacao.to_string(),
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_RECONCILIACAO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "pendência: {stderr}");
    assert!(saida.stdout.is_empty(), "{stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "transporte");
    assert_eq!(erro["erro"]["acao"], "reconciliar");

    let dir = diretorio("codigos-sucesso");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    assert_eq!(
        saida.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada");
    assert_eq!(json["acao"], "nenhuma");
}

#[test]
fn consulta_com_429_faz_uma_requisicao_so() {
    let dir = diretorio("consulta-429");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    escrever_replay_cli_nfse(
        &dir,
        json!({"respostas": [{"url_contem": "/nfse", "status": 429, "corpo": "{}"}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "429: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "transporte", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "429 não pode repetir a chamada: {stderr}"
    );
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.tentativas_envio(1).expect("tentativas").len(),
        1,
        "uma tentativa só"
    );
}

fn journal_com_ambiente_ilegivel(dir: &Path) {
    let journal = dir.join("journal.db");
    std::fs::remove_file(&journal).expect("remove journal");
    let sql = format!(
        "PRAGMA user_version = 1; CREATE TABLE empresas (cnpj TEXT PRIMARY KEY, ambiente TEXT NOT NULL, criado_em INTEGER NOT NULL, atualizado_em INTEGER NOT NULL); INSERT INTO empresas (cnpj, ambiente, criado_em, atualizado_em) VALUES ('{CNPJ}', 'ilegivel', 0, 0);"
    );
    let saida = Command::new("sqlite3")
        .arg(&journal)
        .arg(&sql)
        .output()
        .expect("sqlite3 disponível");
    assert!(
        saida.status.success(),
        "sqlite3: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

#[test]
fn diagnostico_com_ambiente_ilegivel_nao_faz_requisicao_e_mostra_o_motivo() {
    let dir = diretorio("diagnostico-ambiente-ilegivel");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    escrever_replay_cli_nfse(&dir, json!({"respostas": []}));
    journal_com_ambiente_ilegivel(&dir);

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "diagnostico",
                "--replay",
                "replay.json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", "https://127.0.0.1:1/nfse")
        .env(
            "CARIMBAR_SONDA_ADN",
            "https://127.0.0.1:1/contribuintes/DFe/0",
        ),
    );
    let relatorio = relatorio_de(&saida);
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let ambiente = verificacao(&relatorio, "ambiente");
    assert_ne!(ambiente["status"], "ok", "{ambiente}");
    for chave in ["sefin", "adn", "convenio"] {
        let verificacao = verificacao(&relatorio, chave);
        assert_ne!(verificacao["status"], "ok", "{chave}: {verificacao}");
        assert!(
            verificacao["detalhe"]
                .as_str()
                .expect("detalhe")
                .contains("ambiente desconhecido: ilegivel"),
            "{chave}: {verificacao}"
        );
    }
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(
        !stderr.contains("replay sem resposta"),
        "ambiente ilegível não pode sondar: {stderr}"
    );

    let saida = rodar(
        comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "diagnostico",
                "--ambiente",
                "homologacao",
                "--replay",
                "replay.json",
            ],
        )
        .env("CARIMBAR_SONDA_SEFIN", "https://127.0.0.1:1/nfse")
        .env(
            "CARIMBAR_SONDA_ADN",
            "https://127.0.0.1:1/contribuintes/DFe/0",
        ),
    );
    let relatorio = relatorio_de(&saida);
    for chave in ["sefin", "adn"] {
        let verificacao = verificacao(&relatorio, chave);
        assert_ne!(verificacao["status"], "ok", "{chave}: {verificacao}");
        assert!(
            !verificacao["detalhe"]
                .as_str()
                .expect("detalhe")
                .contains("ambiente desconhecido"),
            "ambiente forçado precisa sondar: {chave}: {verificacao}"
        );
    }
}

#[cfg(feature = "nfe-sha1")]
const PROTOCOLO_NFE_CLI: &str = "135260000000001";

#[cfg(feature = "nfe-sha1")]
fn retorno_autorizacao_cli(chave: &str) -> String {
    format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo><protNFe versao="4.00"><infProt><chNFe>{chave}</chNFe><nProt>{PROTOCOLO_NFE_CLI}</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></retEnviNFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn retorno_evento_cli(chave: &str, tipo: &str, codigo: &str, motivo: &str) -> String {
    format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>{codigo}</cStat><xMotivo>{motivo}</xMotivo><chNFe>{chave}</chNFe><tpEvento>{tipo}</tpEvento><nSeqEvento>1</nSeqEvento><nProt>{PROTOCOLO_NFE_CLI}</nProt></infEvento></retEvento></retEnvEvento>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn evento_cancelamento_cli(chave: &str) -> String {
    format!(
        r#"<evento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><infEvento Id="ID110111{chave}01"><cOrgao>35</cOrgao><tpAmb>1</tpAmb><CNPJ>{CNPJ}</CNPJ><chNFe>{chave}</chNFe><dhEvento>2026-11-09T10:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>{PROTOCOLO_NFE_CLI}</nProt><xJust>Cancelamento sintetico de teste</xJust></detEvento></infEvento></evento>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn inutilizacao_cli(ambiente: &str) -> String {
    format!(
        r#"<inutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut Id="ID352610000000010001365500100000000100000000100000001"><tpAmb>{ambiente}</tpAmb><xServ>INUTILIZAR</xServ><cUF>35</cUF><ano>26</ano><CNPJ>{CNPJ}</CNPJ><mod>55</mod><serie>1</serie><nNFIni>10</nNFIni><nNFFin>12</nNFFin><xJust>Inutilizacao sintetica de teste</xJust></infInut></inutNFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn retorno_inutilizacao_cli(ambiente: &str, codigo: &str, motivo: &str) -> String {
    let protocolo = if codigo == "102" {
        "<nProt>135260000000002</nProt>"
    } else {
        ""
    };
    format!(
        r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut><tpAmb>{ambiente}</tpAmb><cUF>35</cUF><ano>26</ano><CNPJ>{CNPJ}</CNPJ><mod>55</mod><serie>1</serie><nNFIni>10</nNFIni><nNFFin>12</nNFFin><cStat>{codigo}</cStat><xMotivo>{motivo}</xMotivo>{protocolo}</infInut></retInutNFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn criar_operacao_de_evento(
    dir: &Path,
    ambiente: TpAmb,
    tipo: carimbar::TipoOperacao,
    chave_operacao: &str,
    xml: &str,
) -> i64 {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            ambiente,
            tipo,
            chave_operacao,
            &carimbar::hash_conteudo(xml),
            xml,
        )
        .expect("operação");
    assert!(
        journal
            .reivindicar_envio(operacao.id, xml)
            .expect("reivindica"),
        "operação precisa ficar enviada"
    );
    operacao.id
}

#[cfg(feature = "nfe-sha1")]
fn conferir_bloqueio_de_producao(
    dir: &Path,
    operacao: i64,
    chave: Option<&str>,
    producao: bool,
    confirmar: bool,
) {
    escrever_replay_cli(dir, json!({"respostas": []}));
    let antes = Journal::abrir(dir.join("journal.db"))
        .expect("journal")
        .operacao(operacao)
        .expect("operação");
    let numero = operacao.to_string();
    let mut args = vec![
        "--empresa",
        CNPJ,
        "--json",
        "reconciliar-nfe",
        "--operacao",
        numero.as_str(),
    ];
    if confirmar {
        args.push("--confirmar-producao");
    }
    args.extend(["--replay", "replay.json"]);
    let mut cmd = comando(dir, &args);
    if producao {
        cmd.env("CARIMBAR_PRODUCAO", "1");
    }
    let saida = rodar(&mut cmd);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(5),
        "producao={producao} confirmar={confirmar}: {stderr}"
    );
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["codigo"], "producao_bloqueada", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], operacao, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "enviada", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert_eq!(erro["erro"]["chave"].as_str(), chave, "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "bloqueio não transmite: {stderr}"
    );
    assert!(
        stderr.contains("--confirmar-producao") || stderr.contains("CARIMBAR_PRODUCAO=1"),
        "o erro precisa orientar a interface: {stderr}"
    );
    let depois = Journal::abrir(dir.join("journal.db"))
        .expect("journal")
        .operacao(operacao)
        .expect("operação");
    assert_eq!(depois, antes, "linha do journal idêntica");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn help_da_reconciliacao_de_nfe_lista_confirmar_producao() {
    let dir = diretorio("help-confirmar-producao");
    let ajuda = rodar(&mut comando(&dir, &["reconciliar-nfe", "--help"]));
    assert!(ajuda.status.success());
    let texto = String::from_utf8_lossy(&ajuda.stdout).into_owned();
    assert!(texto.contains("--confirmar-producao"), "{texto}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_cancelada_sai_com_zero_nos_tres_comandos() {
    let dir = diretorio("nfe-cancelada-zero");
    preparar_empresa(&dir);
    let chave = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": retorno_autorizacao_cli(&chave)}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "autorização: {}",
        String::from_utf8_lossy(&saida.stderr)
    );

    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 200, "corpo": retorno_evento_cli(&chave, "110111", "135", "Evento registrado")}]}),
    );
    let cancelamento = [
        "--empresa",
        CNPJ,
        "--json",
        "cancelar-nfe",
        "--chave",
        &chave,
        "--protocolo",
        PROTOCOLO_NFE_CLI,
        "--justificativa",
        "Cancelamento sintetico de teste",
        "--seq-evento",
        "1",
        "--replay",
        "replay.json",
    ];
    let saida = rodar(&mut comando(&dir, &cancelamento));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "cancelamento: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada", "{json}");
    assert_eq!(json["chave"], chave, "{json}");
    assert_eq!(json["comprovante_disponivel"], true, "{json}");

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(0),
        "emitir-nfe cancelada: {stderr}"
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada", "{json}");
    assert_eq!(json["chave"], chave, "{json}");
    assert_eq!(json["acao"], "nenhuma", "{json}");

    for repeticao in ["primeira", "segunda"] {
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                "1",
                "--saida",
                "cancelada.xml",
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(saida.status.code(), Some(0), "{repeticao}: {stderr}");
        let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
        assert_eq!(json["estado"], "cancelada", "{repeticao}: {json}");
        assert_eq!(json["chave"], chave, "{repeticao}: {json}");
        assert_eq!(json["saida"], "cancelada.xml", "{repeticao}: {json}");
        let xml = std::fs::read_to_string(dir.join("cancelada.xml")).expect("XML da operação");
        assert!(xml.contains("<NFe"), "{repeticao}: {xml}");
    }

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfe",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(saida.status.success());
    let texto = String::from_utf8_lossy(&saida.stdout).into_owned();
    assert!(texto.contains("NF-e cancelada"), "{texto}");
    assert!(texto.contains(&chave), "{texto}");

    let saida = rodar(&mut comando(&dir, &cancelamento));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "repetição: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada", "{json}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_reconciliacao_de_573_e_563_sem_comprovante_nao_cria_arquivo() {
    let dir = diretorio("nfe-573-563");
    preparar_empresa(&dir);
    let chave = chave_nfe_cli();
    let cancelamento = evento_cancelamento_cli(&chave);
    let cancelamento_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CancelarNfe,
        &chave,
        &cancelamento,
    );
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 200, "corpo": retorno_evento_cli(&chave, "110111", "573", "Duplicidade de evento")}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &cancelamento_id.to_string(),
            "--saida",
            "evento.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "573: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada", "{json}");
    assert_eq!(json["comprovante_disponivel"], false, "{json}");
    assert!(json["protocolo"].is_null(), "{json}");
    assert!(json["saida"].is_null(), "{json}");
    assert!(
        !dir.join("evento.xml").exists(),
        "sem comprovante, sem arquivo"
    );

    let inutilizacao = inutilizacao_cli("2");
    let inutilizacao_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::InutilizarNfe,
        "ID352610000000010001365500100000000100000000100000001",
        &inutilizacao,
    );
    let retorno = retorno_inutilizacao_cli("2", "563", "Duplicidade de inutilizacao");
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeinutilizacao4", "status": 200, "corpo": retorno}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &inutilizacao_id.to_string(),
            "--saida",
            "inutilizacao.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "563: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["codigo"], 563, "{json}");
    assert_eq!(json["comprovante_disponivel"], false, "{json}");
    assert_eq!(json["xml"], "", "{json}");
    assert!(json["saida"].is_null(), "{json}");
    assert!(
        !dir.join("inutilizacao.xml").exists(),
        "sem comprovante, sem arquivo"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_lote_204_sai_com_quatro_e_uma_requisicao() {
    let dir = diretorio("nfe-lote-204");
    preparar_empresa(&dir);
    let chave = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
    let corpo = r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>204</cStat><xMotivo>Lote 204</xMotivo></retEnviNFe>"#;
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "204: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave, "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "204 não pode consultar sozinho: {stderr}"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_consulta_com_656_faz_uma_requisicao() {
    let dir = diretorio("nfe-656");
    preparar_empresa(&dir);
    let chave = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
    let corpo = r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>656</cStat><xMotivo>Consumo indevido</xMotivo></retEnviNFe>"#;
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "656: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "656 não pode repetir a chamada: {stderr}"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_evento_em_producao_exige_trava_e_confirmacao() {
    let dir = diretorio("nfe-producao-matriz");
    preparar_empresa(&dir);
    let mut promocao = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    promocao.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut promocao);
    assert!(
        saida.status.success(),
        "promover: {}",
        String::from_utf8_lossy(&saida.stderr)
    );

    let chave = chave_nfe_cli();
    let cancelamento = evento_cancelamento_cli(&chave);
    let cancelamento_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Producao,
        carimbar::TipoOperacao::CancelarNfe,
        &chave,
        &cancelamento,
    );
    let inutilizacao = inutilizacao_cli("1");
    let inutilizacao_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Producao,
        carimbar::TipoOperacao::InutilizarNfe,
        "ID352610000000010001365500100000000100000000100000001",
        &inutilizacao,
    );
    let cce = cancelamento.replace("110111", "110110");
    let cce_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Producao,
        carimbar::TipoOperacao::CceNfe,
        &chave,
        &cce,
    );

    for (operacao, chave_do_evento) in [
        (cancelamento_id, Some(chave.as_str())),
        (cce_id, Some(chave.as_str())),
        (inutilizacao_id, None),
    ] {
        conferir_bloqueio_de_producao(&dir, operacao, chave_do_evento, false, false);
        conferir_bloqueio_de_producao(&dir, operacao, chave_do_evento, false, true);
        conferir_bloqueio_de_producao(&dir, operacao, chave_do_evento, true, false);
    }

    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 200, "corpo": retorno_evento_cli(&chave, "110111", "135", "Evento registrado")}]}),
    );
    let mut liberado = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &cancelamento_id.to_string(),
            "--confirmar-producao",
            "--replay",
            "replay.json",
        ],
    );
    liberado.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut liberado);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "cancelamento: {stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "cancelamento transmite uma vez: {stderr}"
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada", "{json}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.operacao(cancelamento_id).expect("operação").estado,
        carimbar::EstadoOperacao::Autorizada,
        "cancelamento autorizado no journal"
    );

    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 200, "corpo": retorno_evento_cli(&chave, "110110", "135", "Evento registrado")}]}),
    );
    let mut liberado = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &cce_id.to_string(),
            "--confirmar-producao",
            "--replay",
            "replay.json",
        ],
    );
    liberado.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut liberado);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "cce: {stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "CC-e transmite uma vez: {stderr}"
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada", "{json}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.operacao(cce_id).expect("operação").estado,
        carimbar::EstadoOperacao::Autorizada,
        "CC-e concluída no journal"
    );

    let retorno = retorno_inutilizacao_cli("1", "102", "Inutilizacao homologada");
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeinutilizacao4", "status": 200, "corpo": retorno}]}),
    );
    let mut liberado = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &inutilizacao_id.to_string(),
            "--confirmar-producao",
            "--replay",
            "replay.json",
        ],
    );
    liberado.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut liberado);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "inutilizacao: {stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "inutilização transmite uma vez: {stderr}"
    );
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["codigo"], 102, "{json}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.operacao(inutilizacao_id).expect("operação").estado,
        carimbar::EstadoOperacao::Autorizada,
        "inutilização concluída no journal"
    );
}

fn criar_operacao_persistida(
    dir: &Path,
    tipo: carimbar::TipoOperacao,
    chave_operacao: &str,
    xml: &str,
) -> i64 {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            tipo,
            chave_operacao,
            &carimbar::hash_conteudo(xml),
            xml,
        )
        .expect("operação");
    assert!(
        journal
            .reivindicar_envio(operacao.id, xml)
            .expect("reivindica"),
        "operação precisa ficar enviada"
    );
    operacao.id
}

fn texto_do_erro(erro: &cli::ErroCli) -> String {
    struct Envolto<'a>(&'a cli::ErroCli);
    impl std::fmt::Display for Envolto<'_> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            std::fmt::Display::fmt(self.0, f)
        }
    }
    format!("{}", Envolto(erro))
}

#[test]
fn biblioteca_da_cli_recusa_reconciliacao_de_nfse_sem_operacao() {
    let dir = diretorio("biblioteca-reconciliar-nfse");
    let ambiente = AmbienteVars {
        xdg_data_home: Some(dir.join("xdg")),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    };
    let chaveiro = ChaveiroMemoria::novo();
    let erro = cli::executar_com_ambiente(
        ["carimbar", "--empresa", CNPJ, "reconciliar-nfse"],
        ambiente,
        &chaveiro,
    )
    .expect_err("sem --operacao é uso inválido");
    assert_eq!(erro.codigo(), 2, "{erro}");
    assert_eq!(erro.codigo_erro(), "uso");
    let texto = texto_do_erro(&erro);
    assert!(texto.contains("--operacao"), "{texto}");
}

#[test]
fn contexto_de_operacao_por_estado_persistido() {
    let dir = diretorio("contexto-estado-persistido");
    preparar_empresa(&dir);
    replay_vazio(&dir);

    let falha =
        criar_operacao_persistida(&dir, carimbar::TipoOperacao::EmitirNfse, ID_DPS, &dps_xml());
    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_falha_antes_envio(falha, "falha sintetica antes do envio")
            .expect("falha antes do envio");
    }
    let numero = falha.to_string();
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(1),
        "falha antes do envio: {stderr}"
    );
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "falha_antes_envio", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "confirmar", "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "operação não transmitida não consulta: {stderr}"
    );

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "texto humano: {stderr}");
    assert!(
        stderr.contains("use carimbar emitir com os mesmos dados"),
        "{stderr}"
    );
    assert!(stderr.contains(&format!("operação {numero}")), "{stderr}");

    let sumida =
        criar_operacao_persistida(&dir, carimbar::TipoOperacao::EmitirNfse, ID_DPS, &dps_xml());
    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_nao_encontrada(sumida, "detalhe sintetico")
            .expect("não encontrada");
    }
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &sumida.to_string(),
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "não encontrada: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "nao_encontrada", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .situacao_envio_atual(sumida)
            .expect("situação da identidade"),
        carimbar::SituacaoEnvio::PodeTerChegado,
        "a consulta não abriu tentativa nova"
    );

    let cancelamento = criar_operacao_persistida(
        &dir,
        carimbar::TipoOperacao::CancelarNfse,
        &chave(),
        &dps_xml(),
    );
    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_nao_encontrada(cancelamento, "detalhe sintetico")
            .expect("não encontrada");
    }
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &cancelamento.to_string(),
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(
        !saida.status.success(),
        "cancelamento não encontrado: {stderr}"
    );
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["operacao"], cancelamento, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "nao_encontrada", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.operacao(cancelamento).expect("operação").estado,
        carimbar::EstadoOperacao::NaoEncontrada,
        "a consulta recusada não muda o journal"
    );
}

#[test]
fn cancelamento_de_nfse_que_falhou_antes_do_envio_pede_confirmacao() {
    let dir = diretorio("contexto-cancelamento-antes-do-envio");
    preparar_empresa(&dir);
    replay_vazio(&dir);
    let chave_nfse = chave();
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "cancelar",
            "--chave",
            &chave_nfse,
            "--descricao",
            "Cancelamento sintetico de teste",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "cancelamento: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "falha_antes_envio", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "confirmar", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave_nfse, "{stderr}");
    let cancelamento = erro["erro"]["operacao"].as_i64().expect("operação");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal
            .situacao_envio_atual(cancelamento)
            .expect("situação da identidade"),
        carimbar::SituacaoEnvio::FalhaAntesDaTransmissao
    );

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "cancelar",
            "--chave",
            &chave_nfse,
            "--descricao",
            "Cancelamento sintetico de teste",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "texto humano: {stderr}");
    assert!(
        stderr.contains("use carimbar cancelar com os mesmos dados"),
        "{stderr}"
    );
    assert!(
        stderr.contains(&format!("operação {cancelamento}")),
        "{stderr}"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_contexto_do_evento_informa_a_chave_da_nota() {
    let dir = diretorio("nfe-contexto-evento");
    preparar_empresa(&dir);
    let chave = chave_nfe_cli();
    let cancelamento = evento_cancelamento_cli(&chave);
    let cancelamento_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CancelarNfe,
        &chave,
        &cancelamento,
    );
    let cce = cancelamento.replace("110111", "110110");
    let cce_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CceNfe,
        &chave,
        &cce,
    );
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert!(
        journal
            .operacao(cancelamento_id)
            .expect("cancelamento")
            .chave_nfse
            .is_none(),
        "a chave do contexto precisa vir do evento"
    );
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 503, "corpo": "indisponivel"}]}),
    );

    for (operacao, tipo) in [
        (cancelamento_id, "cancelamento"),
        (cce_id, "carta de correcao"),
    ] {
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                &operacao.to_string(),
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert!(!saida.status.success(), "{tipo}: {stderr}");
        let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
        assert_eq!(erro["erro"]["operacao"], operacao, "{tipo}: {stderr}");
        assert_eq!(erro["erro"]["chave"], chave, "{tipo}: {stderr}");
        assert_eq!(erro["erro"]["acao"], "reconciliar", "{tipo}: {stderr}");
    }

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfe",
            "--operacao",
            &cancelamento_id.to_string(),
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(!saida.status.success(), "texto humano: {stderr}");
    assert!(stderr.contains(&chave), "{stderr}");
    assert!(
        stderr.contains(&format!("reconciliar-nfe --operacao {cancelamento_id}")),
        "{stderr}"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_reconciliacao_da_emissao_grava_a_nota_e_avisa_a_saida() {
    let dir = diretorio("nfe-reconciliar-emissao-saida");
    preparar_empresa(&dir);
    let chave = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave)).expect("nfe");
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": retorno_autorizacao_cli(&chave)}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(
        saida.status.success(),
        "autorização: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    escrever_replay_cli(&dir, json!({"respostas": []}));

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            "1",
            "--saida",
            "nota.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "reconciliação: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave, "{json}");
    assert_eq!(json["saida"], "nota.xml", "{json}");
    let xml = std::fs::read_to_string(dir.join("nota.xml")).expect("nota gravada");
    assert!(xml.starts_with('<'), "{xml}");
    assert!(xml.contains("nProt"), "{xml}");

    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "reconciliar-nfe",
            "--operacao",
            "1",
            "--replay",
            "replay.json",
        ],
    ));
    assert!(saida.status.success());
    let texto = String::from_utf8_lossy(&saida.stdout).into_owned();
    assert!(texto.contains("NF-e autorizada"), "{texto}");
    assert!(!texto.contains("comprovante indisponível"), "{texto}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_reconciliacao_de_emissao_em_producao_nao_exige_confirmacao() {
    let dir = diretorio("nfe-emissao-producao");
    preparar_empresa(&dir);
    let mut promocao = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    promocao.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut promocao);
    assert!(
        saida.status.success(),
        "promover: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    let chave = chave_nfe_cli();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let xml = nfe_xml_cli(&chave);
    let operacao = {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Producao,
                carimbar::TipoOperacao::EmitirNfe,
                &chave,
                &carimbar::hash_conteudo(&xml),
                &xml,
            )
            .expect("operação");
        assert!(
            journal
                .reivindicar_envio(operacao.id, &xml)
                .expect("reivindica")
        );
        operacao.id
    };
    escrever_replay_cli(&dir, json!({"respostas": []}));
    let mut consulta = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &operacao.to_string(),
            "--replay",
            "replay.json",
        ],
    );
    consulta.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut consulta);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(4),
        "consulta de emissão não pode exigir confirmação: {stderr}"
    );
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_ne!(erro["erro"]["codigo"], "producao_bloqueada", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], operacao, "{stderr}");
}

#[test]
fn emitir_pedido_com_operacao_enviada_devolve_a_pendencia_com_o_id() {
    let dir = diretorio("emitir-pedido-pendente");
    preparar_empresa(&dir);
    configurar_perfil_mei(&dir);
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    replay_desconhecido(&dir);
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir",
        "--pedido",
        "pedido.json",
        "--replay",
        "replay.json",
        "--relogio",
        INSTANTE_FIXO,
    ];
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "primeira: {stderr}");
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    let operacao = erro["erro"]["operacao"].as_i64().expect("operação");

    replay_vazio(&dir);
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "repetição: {stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "a pendência não toca a rede: {stderr}"
    );
    let erro: serde_json::Value = serde_json::from_str(&stderr).expect("JSON de erro");
    assert_eq!(erro["erro"]["operacao"], operacao, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert!(
        erro["erro"]["mensagem"]
            .as_str()
            .expect("mensagem")
            .contains("resultado desconhecido"),
        "{stderr}"
    );
}

/// Chave de acesso sintética de NF-e usada só como identificador no journal.
#[cfg(feature = "nfe-sha1")]
const CHAVE_NFE_SINTETICA: &str = "35261000000001000136550010000000010000000010";

fn erro_do_stderr(saida: &Output) -> serde_json::Value {
    serde_json::from_str(&String::from_utf8_lossy(&saida.stderr)).expect("JSON de erro")
}

/// Confere um erro do núcleo sem nenhum dado de contexto, e sem requisição.
fn conferir_sem_contexto(saida: &Output) -> String {
    conferir_sem_contexto_com_codigo(saida, None)
}

/// Confere o erro sem contexto e, quando pedido, a saída exata de validação.
fn conferir_sem_contexto_com_codigo(saida: &Output, codigo_esperado: Option<i32>) -> String {
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(!saida.status.success(), "{stderr}");
    if let Some(codigo) = codigo_esperado {
        assert_eq!(saida.status.code(), Some(codigo), "{stderr}");
    }
    let erro = erro_do_stderr(saida);
    let campos = erro["erro"].as_object().expect("objeto de erro");
    for campo in ["operacao", "estado", "chave", "acao"] {
        assert!(!campos.contains_key(campo), "{campo} em {stderr}");
    }
    if codigo_esperado.is_some() {
        assert_eq!(erro["erro"]["codigo"], "validacao", "{stderr}");
    }
    assert!(
        !stderr.contains(" (operação"),
        "contexto no texto: {stderr}"
    );
    assert!(
        !stderr.contains("replay sem resposta"),
        "id recusado não consulta: {stderr}"
    );
    stderr
}

fn rodar_sem_escrever_no_journal(dir: &Path, args: &[&str]) -> Output {
    let antes = std::fs::read(dir.join("journal.db")).expect("journal");
    let saida = rodar(&mut comando(dir, args));
    let depois = std::fs::read(dir.join("journal.db")).expect("journal");
    assert_eq!(antes, depois, "journal idêntico em {args:?}");
    saida
}

fn promover_producao(dir: &Path) {
    let mut promocao = comando(
        dir,
        &[
            "--empresa",
            CNPJ,
            "empresa",
            "promover",
            "--id",
            "a1",
            "--confirmar",
            CNPJ,
        ],
    );
    promocao.env("CARIMBAR_PRODUCAO", "1");
    let saida = rodar(&mut promocao);
    assert!(
        saida.status.success(),
        "promover: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn criar_operacao_preparada(
    dir: &Path,
    ambiente: TpAmb,
    tipo: carimbar::TipoOperacao,
    chave_operacao: &str,
    xml: &str,
) -> i64 {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    journal
        .criar(
            &empresa,
            ambiente,
            tipo,
            chave_operacao,
            &carimbar::hash_conteudo(xml),
            xml,
        )
        .expect("operação")
        .0
        .id
}

fn sqlite(dir: &Path, sql: &str) {
    let saida = Command::new("sqlite3")
        .arg(dir.join("journal.db"))
        .arg(sql)
        .output()
        .expect("sqlite3 disponível");
    assert!(
        saida.status.success(),
        "sqlite3: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

#[cfg(feature = "nfe-sha1")]
fn gatilho_quebra_empresas(dir: &Path) {
    sqlite(
        dir,
        "CREATE TRIGGER quebra_empresas AFTER UPDATE OF estado ON operacoes \
         WHEN NEW.estado IN ('autorizada', 'rejeitada', 'desconhecida', 'cancelada') \
         BEGIN UPDATE empresas SET cnpj = cnpj || '-ilegivel'; END",
    );
}

#[cfg(feature = "nfe-sha1")]
fn reabrir_empresas(dir: &Path) {
    sqlite(
        dir,
        &format!("DROP TRIGGER quebra_empresas; UPDATE empresas SET cnpj = '{CNPJ}';"),
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn comandos_por_id_recusam_id_de_outro_tipo_sem_contexto() {
    let dir = diretorio("id-de-outro-tipo-por-id");
    preparar_empresa(&dir);
    replay_vazio(&dir);
    let nfe = criar_operacao_persistida(
        &dir,
        carimbar::TipoOperacao::EmitirNfe,
        CHAVE_NFE_SINTETICA,
        "<NFe/>",
    )
    .to_string();
    conferir_sem_contexto_com_codigo(
        &rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfse",
                "--operacao",
                &nfe,
                "--replay",
                "replay.json",
            ],
        )),
        Some(1),
    );
    conferir_sem_contexto_com_codigo(
        &rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "danfse",
                "--operacao",
                &nfe,
                "--saida",
                "nota.pdf",
                "--replay",
                "replay.json",
            ],
        )),
        Some(1),
    );
    assert!(!dir.join("nota.pdf").exists());

    let nfse =
        criar_operacao_persistida(&dir, carimbar::TipoOperacao::EmitirNfse, ID_DPS, &dps_xml())
            .to_string();
    conferir_sem_contexto_com_codigo(
        &rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                &nfse,
                "--replay",
                "replay.json",
            ],
        )),
        Some(1),
    );
    conferir_sem_contexto_com_codigo(
        &rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "danfe-nfe",
                "--operacao",
                &nfse,
                "--saida",
                "nota.pdf",
                "--replay",
                "replay.json",
            ],
        )),
        Some(1),
    );
    assert!(!dir.join("nota.pdf").exists());

    promover_producao(&dir);
    let em_producao = criar_operacao_de_evento(
        &dir,
        TpAmb::Producao,
        carimbar::TipoOperacao::EmitirNfse,
        ID_DPS,
        &dps_xml(),
    )
    .to_string();
    conferir_sem_contexto_com_codigo(
        &rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                &em_producao,
                "--replay",
                "replay.json",
            ],
        )),
        Some(1),
    );
}

#[test]
fn comandos_por_id_de_nfse_recusam_empresa_e_ambiente_alheios_sem_escrever() {
    let dir = diretorio("isolamento-nfse-por-id");
    preparar_empresa(&dir);
    let operacao = emitir_desconhecida(&dir);
    let numero = operacao.to_string();
    let pfx_outro = pfx_de(&dir, "outro", CNPJ_OUTRO);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ_OUTRO,
            "empresa",
            "importar",
            "--id",
            "a1",
            "--pfx",
            pfx_outro.to_str().expect("utf-8"),
        ],
    ));
    assert!(
        saida.status.success(),
        "importar do outro CNPJ: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    replay_vazio(&dir);

    let alheios = [
        vec![
            "--empresa",
            CNPJ_OUTRO,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            numero.as_str(),
            "--replay",
            "replay.json",
        ],
        vec![
            "--empresa",
            CNPJ_OUTRO,
            "--json",
            "danfse",
            "--operacao",
            numero.as_str(),
            "--saida",
            "alheia.pdf",
            "--replay",
            "replay.json",
        ],
    ];
    for args in alheios {
        conferir_sem_contexto(&rodar_sem_escrever_no_journal(&dir, &args));
    }
    let outro = Cnpj::parse(CNPJ_OUTRO).expect("CNPJ");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert!(
        journal.ambiente_empresa(&outro).is_err(),
        "consulta não cadastra a empresa"
    );

    promover_producao(&dir);
    let ambientes = [
        vec![
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            numero.as_str(),
            "--replay",
            "replay.json",
        ],
        vec![
            "--empresa",
            CNPJ,
            "--json",
            "danfse",
            "--operacao",
            numero.as_str(),
            "--saida",
            "ambiente.pdf",
            "--replay",
            "replay.json",
        ],
    ];
    for args in ambientes {
        conferir_sem_contexto(&rodar_sem_escrever_no_journal(&dir, &args));
    }
    assert!(!dir.join("alheia.pdf").exists());
    assert!(!dir.join("ambiente.pdf").exists());
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn comandos_por_id_de_nfe_recusam_empresa_e_ambiente_alheios_sem_escrever() {
    let dir = diretorio("isolamento-nfe-por-id");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    let cancelamento = evento_cancelamento_cli(&chave_nfe);
    let operacao = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CancelarNfe,
        &chave_nfe,
        &cancelamento,
    );
    let numero = operacao.to_string();
    let pfx_outro = pfx_de(&dir, "outro", CNPJ_OUTRO);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ_OUTRO,
            "empresa",
            "importar",
            "--id",
            "a1",
            "--pfx",
            pfx_outro.to_str().expect("utf-8"),
        ],
    ));
    assert!(
        saida.status.success(),
        "importar do outro CNPJ: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    replay_vazio(&dir);

    let alheios = [
        vec![
            "--empresa",
            CNPJ_OUTRO,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            numero.as_str(),
            "--confirmar-producao",
            "--replay",
            "replay.json",
        ],
        vec![
            "--empresa",
            CNPJ_OUTRO,
            "--json",
            "danfe-nfe",
            "--operacao",
            numero.as_str(),
            "--saida",
            "alheio.pdf",
            "--replay",
            "replay.json",
        ],
    ];
    for args in alheios {
        conferir_sem_contexto(&rodar_sem_escrever_no_journal(&dir, &args));
    }

    promover_producao(&dir);
    let ambientes = [
        vec![
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            numero.as_str(),
            "--confirmar-producao",
            "--replay",
            "replay.json",
        ],
        vec![
            "--empresa",
            CNPJ,
            "--json",
            "danfe-nfe",
            "--operacao",
            numero.as_str(),
            "--saida",
            "ambiente.pdf",
            "--replay",
            "replay.json",
        ],
    ];
    for args in ambientes {
        conferir_sem_contexto(&rodar_sem_escrever_no_journal(&dir, &args));
    }
    assert!(!dir.join("alheio.pdf").exists());
    assert!(!dir.join("ambiente.pdf").exists());
}

#[test]
fn reconciliacao_de_nfse_de_operacao_preparada_nao_consulta_a_rede() {
    let dir = diretorio("reconciliar-nfse-preparada");
    preparar_empresa(&dir);
    replay_vazio(&dir);
    let operacao = criar_operacao_preparada(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::EmitirNfse,
        ID_DPS,
        &dps_xml(),
    );
    let numero = operacao.to_string();
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "preparada: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["operacao"], operacao, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "preparada", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "confirmar", "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "operação preparada não consulta: {stderr}"
    );
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.operacao(operacao).expect("operação").estado,
        carimbar::EstadoOperacao::Preparada,
        "a recusa não muda o journal"
    );
}

#[test]
fn danfse_de_operacao_pendente_pede_reconciliacao() {
    let dir = diretorio("danfse-pendente");
    preparar_empresa(&dir);
    replay_vazio(&dir);
    let operacao =
        criar_operacao_persistida(&dir, carimbar::TipoOperacao::EmitirNfse, ID_DPS, &dps_xml());
    let numero = operacao.to_string();
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "danfse",
            "--operacao",
            &numero,
            "--saida",
            "pendente.pdf",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "danfse pendente: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["operacao"], operacao, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "enviada", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert!(
        !stderr.contains("replay sem resposta"),
        "DANFSe não consulta sozinho: {stderr}"
    );
    assert!(!dir.join("pendente.pdf").exists());
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn reconciliacao_de_cce_devolve_a_chave_da_nota() {
    let dir = diretorio("cce-reconciliada-chave");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    let cce = evento_cancelamento_cli(&chave_nfe).replace("110111", "110110");
    let operacao = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CceNfe,
        &chave_nfe,
        &cce,
    );
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 200, "corpo": retorno_evento_cli(&chave_nfe, "110110", "135", "Evento registrado")}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &operacao.to_string(),
            "--saida",
            "cce.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "cce: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave_nfe, "{json}");
    assert_eq!(json["comprovante_disponivel"], true, "{json}");
    assert_eq!(json["saida"], "cce.xml", "{json}");
    assert!(
        std::fs::read_to_string(dir.join("cce.xml"))
            .expect("comprovante")
            .starts_with('<'),
        "comprovante gravado"
    );

    let dir = diretorio("cce-duplicidade-chave");
    preparar_empresa(&dir);
    let duplicada = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CceNfe,
        &chave_nfe,
        &cce,
    );
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "recepcaoevento", "status": 200, "corpo": retorno_evento_cli(&chave_nfe, "110110", "573", "Duplicidade de evento")}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &duplicada.to_string(),
            "--saida",
            "duplicidade.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "573: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave_nfe, "{json}");
    assert_eq!(json["codigo"], 573, "{json}");
    assert_eq!(json["xml"], "", "{json}");
    assert_eq!(json["comprovante_disponivel"], false, "{json}");
    assert!(json["saida"].is_null(), "{json}");
    assert!(!dir.join("duplicidade.xml").exists());
}

#[test]
fn reconciliacao_de_cancelamento_de_nfse_devolve_a_chave_da_nota() {
    let dir = diretorio("cancelamento-nfse-chave");
    preparar_empresa(&dir);
    replay_desconhecido(&dir);
    let chave_nfse = chave();
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "cancelar",
            "--chave",
            &chave_nfse,
            "--descricao",
            "Cancelamento sintetico de teste",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "cancelamento: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["chave"], chave_nfse, "{stderr}");
    let cancelamento = erro["erro"]["operacao"].as_i64().expect("operação");

    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &cancelamento.to_string(),
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "pendente: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["chave"], chave_nfse, "{stderr}");

    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_cancelada(cancelamento, &nfse_xml())
            .expect("registra o cancelamento");
    }
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            &cancelamento.to_string(),
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "cancelamento registrado: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["estado"], "cancelada", "{json}");
    assert_eq!(json["chave"], chave_nfse, "{json}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn emitir_nfe_sem_resposta_deixa_a_pendencia_e_a_reconciliacao_conclui() {
    let dir = diretorio("emitir-nfe-sem-resposta");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave_nfe)).expect("nfe");
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 500, "corpo": "indisponivel"}]}),
    );
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir-nfe",
        "--nfe",
        "nfe.xml",
        "--replay",
        "replay.json",
    ];
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "sem resposta: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["estado"], "desconhecida", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave_nfe, "{stderr}");
    let operacao = erro["erro"]["operacao"].as_i64().expect("operação");

    replay_consulta_autorizada_cli(&dir, &chave_nfe);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &operacao.to_string(),
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "reconciliação: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], operacao, "{json}");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave_nfe, "{json}");
}

#[cfg(feature = "nfe-sha1")]
fn replay_consulta_autorizada_cli(dir: &Path, chave: &str) {
    let protocolo = protocolo_nfe_xml(Some(chave), Some(PROTOCOLO_NFE_CLI), "100", "Autorizado");
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>100</cStat><xMotivo>Autorizado</xMotivo>{protocolo}</retConsSitNFe>"#
    );
    escrever_replay_cli(
        dir,
        json!({"respostas": [{"url_contem": "nfeconsultaprotocolo4", "status": 200, "corpo": corpo}]}),
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn reconciliacao_de_nfe_enviada_com_erro_http_sai_com_quatro() {
    let dir = diretorio("reconciliar-nfe-503");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    let operacao = criar_operacao_persistida(
        &dir,
        carimbar::TipoOperacao::EmitirNfe,
        &chave_nfe,
        &nfe_xml_cli(&chave_nfe),
    );
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeconsultaprotocolo4", "status": 503, "corpo": "indisponivel"}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &operacao.to_string(),
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "503: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["codigo"], "transporte", "{stderr}");
    assert_eq!(erro["erro"]["estado"], "enviada", "{stderr}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{stderr}");
}

#[test]
fn falha_de_escrita_na_saida_de_pdf_informa_recuperar() {
    let dir = diretorio("falha-de-escrita-pdf");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir",
        "--dps",
        "dps.xml",
        "--pdf-saida",
        "sem-diretorio/nota.pdf",
        "--replay",
        "replay.json",
        "--relogio",
        INSTANTE_FIXO,
    ];
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "escrita: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["codigo"], "arquivo", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "autorizada", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave(), "{stderr}");
    assert_eq!(erro["erro"]["acao"], "recuperar", "{stderr}");

    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--saida",
            "recuperada.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "recuperação: {stderr}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.tentativas_envio(1).expect("tentativas").len(),
        1,
        "a recuperação não emite de novo"
    );
}

#[test]
fn falha_de_escrita_no_danfse_informa_recuperar() {
    let dir = diretorio("falha-de-escrita-danfse");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    assert!(
        saida.status.success(),
        "emissão: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "danfse",
            "--operacao",
            "1",
            "--saida",
            "sem-diretorio/nota.pdf",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "escrita: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["codigo"], "arquivo", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "autorizada", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave(), "{stderr}");
    assert_eq!(erro["erro"]["acao"], "recuperar", "{stderr}");
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "danfse",
            "--operacao",
            "1",
            "--saida",
            "sem-diretorio/nota.pdf",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "texto humano: {stderr}");
    assert!(
        stderr.contains("reconciliar-nfse --operacao 1 --saida"),
        "{stderr}"
    );
    assert!(stderr.contains("danfse --operacao 1 --saida"), "{stderr}");
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.tentativas_envio(1).expect("tentativas").len(),
        1,
        "o DANFSe não emite de novo"
    );
}

/// NF-e com os campos que o DANFE exige, para exercitar a gravação do PDF.
#[cfg(feature = "nfe-sha1")]
fn nfe_xml_para_danfe_cli(chave: &str) -> String {
    format!(
        r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><natOp>Venda</natOp><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpAmb>2</tpAmb><tpEmis>1</tpEmis></ide><emit><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><enderEmit><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderEmit></emit><det nItem="1"><prod><cProd>1</cProd><xProd>Servico sintetico</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom><vUnCom>10.00</vUnCom><vProd>10.00</vProd></prod></det><total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc><vIPI>0.00</vIPI><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS><vNF>10.00</vNF></ICMSTot></total></infNFe></NFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn falha_de_escrita_nas_saidas_de_nfe_informa_recuperar() {
    let dir = diretorio("falha-de-escrita-nfe");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_para_danfe_cli(&chave_nfe)).expect("nfe");
    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": retorno_autorizacao_cli(&chave_nfe)}]}),
    );
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--saida",
            "sem-diretorio/nota.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "emitir-nfe: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["codigo"], "arquivo", "{stderr}");
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["estado"], "autorizada", "{stderr}");
    assert_eq!(erro["erro"]["chave"], chave_nfe, "{stderr}");
    assert_eq!(erro["erro"]["acao"], "recuperar", "{stderr}");

    escrever_replay_cli(&dir, json!({"respostas": []}));
    for (comando_nome, saida_pdf) in [("reconciliar-nfe", "nota.xml"), ("danfe-nfe", "nota.pdf")] {
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                comando_nome,
                "--operacao",
                "1",
                "--saida",
                &format!("sem-diretorio/{saida_pdf}"),
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(saida.status.code(), Some(1), "{comando_nome}: {stderr}");
        let erro = erro_do_stderr(&saida);
        assert_eq!(
            erro["erro"]["codigo"], "arquivo",
            "{comando_nome}: {stderr}"
        );
        assert_eq!(erro["erro"]["operacao"], 1, "{comando_nome}: {stderr}");
        assert_eq!(
            erro["erro"]["estado"], "autorizada",
            "{comando_nome}: {stderr}"
        );
        assert_eq!(erro["erro"]["chave"], chave_nfe, "{comando_nome}: {stderr}");
        assert_eq!(
            erro["erro"]["acao"], "recuperar",
            "{comando_nome}: {stderr}"
        );
        let texto = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                comando_nome,
                "--operacao",
                "1",
                "--saida",
                &format!("sem-diretorio/{saida_pdf}"),
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&texto.stderr).into_owned();
        assert_eq!(
            texto.status.code(),
            Some(1),
            "texto humano {comando_nome}: {stderr}"
        );
        assert!(
            stderr.contains("reconciliar-nfe --operacao 1 --saida"),
            "{comando_nome}: {stderr}"
        );
        assert!(
            stderr.contains("danfe-nfe --operacao 1 --saida"),
            "{comando_nome}: {stderr}"
        );
    }
    let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
    assert_eq!(
        journal.operacao(1).expect("operação").estado,
        carimbar::EstadoOperacao::Autorizada,
        "nenhuma saída emite de novo"
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn falha_de_escrita_de_evento_nfe_cita_so_o_comando_do_xml() {
    let dir = diretorio("falha-de-escrita-evento-nfe");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    let cancelamento = evento_cancelamento_cli(&chave_nfe);
    let cce = cancelamento.replace("110111", "110110");
    let inutilizacao = inutilizacao_cli("2");
    let chave_inutilizacao = "ID352610000000010001365500100000000100000000100000001";
    let cce_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CceNfe,
        &chave_nfe,
        &cce,
    );
    let cancelamento_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::CancelarNfe,
        &chave_nfe,
        &cancelamento,
    );
    let inutilizacao_id = criar_operacao_de_evento(
        &dir,
        TpAmb::Homologacao,
        carimbar::TipoOperacao::InutilizarNfe,
        chave_inutilizacao,
        &inutilizacao,
    );
    let retorno_cce = retorno_evento_cli(&chave_nfe, "110110", "135", "Evento registrado");
    let retorno_cancelamento = retorno_evento_cli(&chave_nfe, "110111", "135", "Evento registrado");
    let retorno_inutilizacao = retorno_inutilizacao_cli("2", "102", "Inutilizacao homologada");
    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_autorizada(cce_id, &chave_nfe, &retorno_cce, Some(PROTOCOLO_NFE_CLI))
            .expect("CC-e autorizada");
        journal
            .marcar_autorizada(
                cancelamento_id,
                &chave_nfe,
                &retorno_cancelamento,
                Some(PROTOCOLO_NFE_CLI),
            )
            .expect("cancelamento autorizado");
        journal
            .marcar_autorizada(
                inutilizacao_id,
                chave_inutilizacao,
                &retorno_inutilizacao,
                Some("135260000000002"),
            )
            .expect("inutilização autorizada");
    }
    replay_vazio(&dir);

    for (operacao, chave_do_evento, xml_retorno) in [
        (cce_id, Some(chave_nfe.as_str()), retorno_cce.as_str()),
        (
            cancelamento_id,
            Some(chave_nfe.as_str()),
            retorno_cancelamento.as_str(),
        ),
        (inutilizacao_id, None, retorno_inutilizacao.as_str()),
    ] {
        let numero = operacao.to_string();
        let antes = std::fs::read(dir.join("journal.db")).expect("journal");
        let saida = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                &numero,
                "--saida",
                "sem-diretorio/evento.xml",
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
        assert_eq!(saida.status.code(), Some(1), "escrita: {stderr}");
        let erro = erro_do_stderr(&saida);
        assert_eq!(erro["erro"]["codigo"], "arquivo", "{stderr}");
        assert_eq!(erro["erro"]["operacao"], operacao, "{stderr}");
        assert_eq!(erro["erro"]["estado"], "autorizada", "{stderr}");
        assert_eq!(erro["erro"]["acao"], "recuperar", "{stderr}");
        assert_eq!(erro["erro"]["chave"].as_str(), chave_do_evento, "{stderr}");

        let humano = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "reconciliar-nfe",
                "--operacao",
                &numero,
                "--saida",
                "sem-diretorio/evento.xml",
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&humano.stderr).into_owned();
        assert_eq!(humano.status.code(), Some(1), "texto humano: {stderr}");
        assert!(
            stderr.contains(&format!("reconciliar-nfe --operacao {operacao} --saida")),
            "{stderr}"
        );
        assert!(!stderr.contains("danfe-nfe"), "{stderr}");
        assert!(!stderr.contains("danfse"), "{stderr}");

        let arquivo = format!("evento-{operacao}.xml");
        let recuperada = rodar(&mut comando(
            &dir,
            &[
                "--empresa",
                CNPJ,
                "--json",
                "reconciliar-nfe",
                "--operacao",
                &numero,
                "--saida",
                &arquivo,
                "--replay",
                "replay.json",
            ],
        ));
        let stderr = String::from_utf8_lossy(&recuperada.stderr).into_owned();
        assert_eq!(recuperada.status.code(), Some(0), "recuperação: {stderr}");
        assert!(!stderr.contains("replay sem resposta"), "{stderr}");
        assert_eq!(
            std::fs::read_to_string(dir.join(&arquivo)).expect("XML de retorno"),
            xml_retorno,
            "grava o XML de retorno da operação {operacao}"
        );

        let depois = std::fs::read(dir.join("journal.db")).expect("journal");
        assert_eq!(antes, depois, "journal idêntico na operação {operacao}");
    }
}

#[test]
fn repeticao_de_emitir_depois_de_falha_antes_do_envio_conclui() {
    let dir = diretorio("repeticao-emitir");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_vazio(&dir);
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir",
        "--dps",
        "dps.xml",
        "--replay",
        "replay.json",
        "--relogio",
        INSTANTE_FIXO,
    ];
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "primeira: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["estado"], "falha_antes_envio", "{stderr}");
    let operacao = erro["erro"]["operacao"].as_i64().expect("operação");

    let mut texto = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    );
    let saida = rodar(&mut texto);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "texto humano: {stderr}");
    assert!(
        stderr.contains("use carimbar emitir com os mesmos dados"),
        "{stderr}"
    );
    assert!(stderr.contains(&format!("operação {operacao}")), "{stderr}");

    replay_autorizado(&dir);
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "repetição: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], operacao, "{json}");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave(), "{json}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn repeticao_de_emitir_nfe_depois_de_falha_antes_do_envio_conclui() {
    let dir = diretorio("repeticao-emitir-nfe");
    preparar_empresa(&dir);
    let chave_nfe = chave_nfe_cli();
    std::fs::write(dir.join("nfe.xml"), nfe_xml_cli(&chave_nfe)).expect("nfe");
    escrever_replay_cli(&dir, json!({"respostas": []}));
    let args = [
        "--empresa",
        CNPJ,
        "--json",
        "emitir-nfe",
        "--nfe",
        "nfe.xml",
        "--replay",
        "replay.json",
    ];
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "primeira: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["estado"], "falha_antes_envio", "{stderr}");
    let operacao = erro["erro"]["operacao"].as_i64().expect("operação");

    let mut texto = comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    );
    let saida = rodar(&mut texto);
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "texto humano: {stderr}");
    assert!(
        stderr.contains("use carimbar emitir-nfe com os mesmos dados"),
        "{stderr}"
    );

    escrever_replay_cli(
        &dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": retorno_autorizacao_cli(&chave_nfe)}]}),
    );
    let saida = rodar(&mut comando(&dir, &args));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "repetição: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], operacao, "{json}");
    assert_eq!(json["estado"], "autorizada", "{json}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn leitura_do_journal_depois_do_efeito_fiscal_preserva_o_id() {
    let nfe_dir = diretorio("journal-quebrado-nfe");
    preparar_empresa(&nfe_dir);
    let chave_nfe = chave_nfe_cli();
    std::fs::write(nfe_dir.join("nfe.xml"), nfe_xml_cli(&chave_nfe)).expect("nfe");
    escrever_replay_cli(
        &nfe_dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": retorno_autorizacao_cli(&chave_nfe)}]}),
    );
    gatilho_quebra_empresas(&nfe_dir);
    let saida = rodar(&mut comando(
        &nfe_dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "autorizada: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], 1, "{json}");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave_nfe, "{json}");

    let pendente_dir = diretorio("journal-quebrado-pendente");
    preparar_empresa(&pendente_dir);
    std::fs::write(pendente_dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_desconhecido(&pendente_dir);
    gatilho_quebra_empresas(&pendente_dir);
    let saida = rodar(&mut comando(
        &pendente_dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "pendente: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");

    let autorizada_dir = diretorio("journal-quebrado-autorizada");
    preparar_empresa(&autorizada_dir);
    std::fs::write(autorizada_dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&autorizada_dir);
    gatilho_quebra_empresas(&autorizada_dir);
    let saida = rodar(&mut comando(
        &autorizada_dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(0), "autorizada: {stderr}");
    let valor: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("json autorizada");
    assert_eq!(valor["operacao"], 1, "{valor}");
    assert_eq!(valor["estado"], "autorizada", "{valor}");

    let http_dir = diretorio("journal-quebrado-http");
    preparar_empresa(&http_dir);
    let chave_http = chave_nfe_cli();
    std::fs::write(http_dir.join("nfe.xml"), nfe_xml_cli(&chave_http)).expect("nfe");
    escrever_replay_cli(
        &http_dir,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 429, "corpo": "{}"}]}),
    );
    gatilho_quebra_empresas(&http_dir);
    let saida = rodar(&mut comando(
        &http_dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir-nfe",
            "--nfe",
            "nfe.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(4), "http sem journal: {stderr}");
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert_eq!(erro["erro"]["codigo"], "transporte", "{stderr}");

    reabrir_empresas(&autorizada_dir);
    replay_vazio(&autorizada_dir);
    let saida = rodar(&mut comando(
        &autorizada_dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--saida",
            "recuperada.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert!(saida.status.success(), "recuperação sem rede: {stderr}");
    let json: serde_json::Value = serde_json::from_slice(&saida.stdout).expect("JSON de saída");
    assert_eq!(json["operacao"], 1, "{json}");
    assert_eq!(json["estado"], "autorizada", "{json}");
    assert_eq!(json["chave"], chave(), "{json}");
    assert!(autorizada_dir.join("recuperada.xml").is_file());
}

#[test]
fn reconciliar_nfse_com_xml_de_retorno_ilegivel_falha_com_erro() {
    let dir = diretorio("xml-de-retorno-ilegivel");
    preparar_empresa(&dir);
    std::fs::write(dir.join("dps.xml"), dps_xml()).expect("dps");
    replay_autorizado(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--dps",
            "dps.xml",
            "--replay",
            "replay.json",
            "--relogio",
            INSTANTE_FIXO,
        ],
    ));
    assert!(
        saida.status.success(),
        "emissão: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
    sqlite(
        &dir,
        "UPDATE operacoes SET xml_retorno = CAST(x'80ff' AS TEXT);",
    );
    replay_vazio(&dir);
    let saida = rodar(&mut comando(
        &dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfse",
            "--operacao",
            "1",
            "--saida",
            "recuperada.xml",
            "--replay",
            "replay.json",
        ],
    ));
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(saida.status.code(), Some(1), "XML ilegível: {stderr}");
    assert!(
        !stderr.contains("comprovante indisponível"),
        "falha de leitura é erro: {stderr}"
    );
    let erro = erro_do_stderr(&saida);
    assert_eq!(erro["erro"]["operacao"], 1, "{stderr}");
    assert!(!dir.join("recuperada.xml").exists());
}

/// Reconcilia um evento terminal em produção, sem `--confirmar-producao`.
#[cfg(feature = "nfe-sha1")]
fn conferir_evento_terminal_sem_confirmacao(
    dir: &Path,
    operacao: i64,
    trava: bool,
    codigo: u8,
    estado: &str,
    acao: &str,
) {
    let numero = operacao.to_string();
    let mut cmd = comando(
        dir,
        &[
            "--empresa",
            CNPJ,
            "--json",
            "reconciliar-nfe",
            "--operacao",
            &numero,
            "--replay",
            "replay.json",
        ],
    );
    if trava {
        cmd.env("CARIMBAR_PRODUCAO", "1");
    }
    let antes = std::fs::read(dir.join("journal.db")).expect("journal");
    let saida = rodar(&mut cmd);
    let depois = std::fs::read(dir.join("journal.db")).expect("journal");
    assert_eq!(antes, depois, "journal idêntico (trava {trava})");
    let stderr = String::from_utf8_lossy(&saida.stderr).into_owned();
    assert_eq!(
        saida.status.code(),
        Some(i32::from(codigo)),
        "{estado} com trava={trava}: {stderr}"
    );
    assert!(
        !stderr.contains("replay sem resposta"),
        "{estado} terminal não transmite: {stderr}"
    );
    let json: serde_json::Value = if codigo == 0 {
        serde_json::from_slice(&saida.stdout).expect("JSON de saída")
    } else {
        erro_do_stderr(&saida)["erro"].clone()
    };
    assert_eq!(json["operacao"], operacao, "{estado}: {json}");
    assert_eq!(json["estado"], estado, "{estado}: {json}");
    assert_eq!(json["acao"], acao, "{estado}: {json}");
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_evento_terminal_em_producao_dispensa_confirmacao() {
    let dir = diretorio("nfe-evento-terminal-producao");
    preparar_empresa(&dir);
    promover_producao(&dir);
    let chave_nfe = chave_nfe_cli();
    let cancelamento = evento_cancelamento_cli(&chave_nfe);
    let cce = cancelamento.replace("110111", "110110");
    let autorizada = criar_operacao_de_evento(
        &dir,
        TpAmb::Producao,
        carimbar::TipoOperacao::CceNfe,
        &chave_nfe,
        &cce,
    );
    let rejeitada = criar_operacao_de_evento(
        &dir,
        TpAmb::Producao,
        carimbar::TipoOperacao::CancelarNfe,
        &chave_nfe,
        &cancelamento,
    );
    {
        let mut journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        journal
            .marcar_autorizada(
                autorizada,
                &chave_nfe,
                &retorno_evento_cli(&chave_nfe, "110110", "135", "Evento registrado"),
                Some(PROTOCOLO_NFE_CLI),
            )
            .expect("autorizada");
        journal
            .marcar_rejeitada(rejeitada, "598: evento rejeitado")
            .expect("rejeitada");
    }
    replay_vazio(&dir);
    for trava in [false, true] {
        conferir_evento_terminal_sem_confirmacao(
            &dir,
            autorizada,
            trava,
            0,
            "autorizada",
            "nenhuma",
        );
        conferir_evento_terminal_sem_confirmacao(
            &dir,
            rejeitada,
            trava,
            3,
            "rejeitada",
            "corrigir",
        );
    }
}
