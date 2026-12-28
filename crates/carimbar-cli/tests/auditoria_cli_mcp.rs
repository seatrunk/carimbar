//! Testes de regressão de segurança da CLI e do servidor MCP.

#![cfg(debug_assertions)]

use carimbar::Journal;
use carimbar::types::Cnpj;
#[cfg(any(feature = "mcp", unix))]
use carimbar::vault::{ChaveMestra, Cofre};
#[cfg(feature = "mcp")]
use serde_json::{Value, json};
#[cfg(feature = "mcp")]
use std::io::{BufRead, BufReader, Write};
#[cfg(any(feature = "mcp", unix))]
use std::path::Path;
use std::path::PathBuf;
#[cfg(any(feature = "mcp", unix))]
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(feature = "mcp")]
use std::sync::mpsc;
#[cfg(feature = "mcp")]
use std::time::{Duration, Instant};
use std::time::{SystemTime, UNIX_EPOCH};

#[cfg(feature = "mcp")]
const KEK: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const CNPJ: &str = "00000001000136";
#[cfg(any(feature = "mcp", unix))]
const SENHA: &str = "senha-sintetica-123";
#[cfg(unix)]
const ID_DPS: &str = "DPS355030810000000100013600001000000000000001";
const DPS_VALIDA: &str = r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infDPS Id="DPS355030810000000100013600001000000000000001"><tpAmb>2</tpAmb><dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.1.0</verAplic><serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi><prest><CNPJ>00000001000136</CNPJ><regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest><serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun><totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores></infDPS></DPS>"#;

static SEQ: AtomicU64 = AtomicU64::new(0);

fn dir_temp(nome: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "auditoria-cli-{nome}-{}-{ts}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

#[cfg(unix)]
fn nfse_xml(chave: &str) -> String {
    format!(
        r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{chave}"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="{ID_DPS}"><tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>"#
    )
}

#[cfg(any(feature = "mcp", unix))]
fn gerar_pfx(dir: &Path) -> Vec<u8> {
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx = dir.join("a1.p12");
    let status_req = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            cert.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA MCP",
            "-addext",
            &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("openssl req");
    assert!(status_req.success());
    let status_p12 = Command::new("openssl")
        .args([
            "pkcs12",
            "-export",
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-in",
            cert.to_str().expect("utf-8"),
            "-out",
            pfx.to_str().expect("utf-8"),
            "-passout",
            "env:SENHA_PFX",
        ])
        .env("SENHA_PFX", SENHA)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("openssl pkcs12");
    assert!(status_p12.success());
    std::fs::read(&pfx).expect("lê pfx")
}

#[cfg(feature = "mcp")]
fn ler_resposta(receptor: &mpsc::Receiver<String>, id: u64) -> Value {
    let prazo = Instant::now() + Duration::from_secs(30);
    loop {
        let restante = prazo.saturating_duration_since(Instant::now());
        assert!(!restante.is_zero(), "timeout aguardando resposta id {id}");
        let linha = receptor
            .recv_timeout(restante)
            .expect("resposta JSON-RPC do servidor MCP");
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve ser JSON");
        if valor.get("id").and_then(Value::as_u64) == Some(id) {
            return valor;
        }
    }
}

#[cfg(feature = "mcp")]
fn verificar_mcp_limita_ttl_gigante(nome_dir: &str) -> (PathBuf, PathBuf) {
    let dir = dir_temp(nome_dir);
    let cofre_path = dir.join("cofre.db");
    let journal_path = dir.join("journal.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx = gerar_pfx(&dir);
    let mut cofre =
        Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes([9_u8; 32]))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx, SENHA)
        .expect("importa A1");
    drop(cofre);
    let journal = Journal::abrir(&journal_path).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    drop(journal);

    let mut filho = Command::new(env!("CARGO_BIN_EXE_carimbar-mcp"))
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", &cofre_path)
        .env("CARIMBAR_JOURNAL", &journal_path)
        .env("CARIMBAR_MCP_TTL_SEGUNDOS", "18446744073709551615")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("inicia carimbar-mcp");

    let stdout = filho.stdout.take().expect("stdout");
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for linha in BufReader::new(stdout).lines().map_while(Result::ok) {
            if tx.send(linha).is_err() {
                break;
            }
        }
    });

    let mut stdin = filho.stdin.take().expect("stdin");
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": {"name": "teste-auditoria", "version": "0.1.0"}
            }
        })
    )
    .expect("initialize");
    stdin.flush().expect("flush");
    let init = ler_resposta(&rx, 1);
    assert!(init["result"]["protocolVersion"].is_string());

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .expect("initialized");
    writeln!(
        stdin,
        "{}",
        json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "preparar_emissao",
                "arguments": {
                    "empresa": CNPJ,
                    "dps_xml": DPS_VALIDA
                }
            }
        })
    )
    .expect("preparar_emissao");
    stdin.flush().expect("flush");

    let resposta = ler_resposta(&rx, 2);
    drop(stdin);
    let _ = filho.wait();

    assert_ne!(
        resposta["result"]["isError"],
        json!(true),
        "preparar_emissao falhou: {resposta}"
    );
    let payload: Value = resposta["result"]["structuredContent"]
        .as_object()
        .map(|_| resposta["result"]["structuredContent"].clone())
        .unwrap_or_else(|| {
            let texto = resposta["result"]["content"][0]["text"]
                .as_str()
                .expect("texto JSON");
            serde_json::from_str(texto).expect("parse payload")
        });
    assert_eq!(payload["expira_em_segundos"], json!(3600));
    (cofre_path, journal_path)
}

#[cfg(feature = "mcp")]
fn servidor_local(cofre: PathBuf, journal: PathBuf) -> carimbar_cli::mcp::ServidorCarimbar {
    use carimbar::KillSwitchFixo;
    use carimbar::diagnostico::UrlsSonda;
    use std::sync::Arc;

    let _ = carimbar_cli::mcp::Config::de_ambiente();
    carimbar_cli::mcp::ServidorCarimbar::novo(carimbar_cli::mcp::Config {
        cofre,
        journal,
        kek: Some([9_u8; 32]),
        raizes: None,
        certificado: None,
        replay: None,
        ttl_preparacao: Duration::from_secs(300),
        kill_switch: Arc::new(KillSwitchFixo(false)),
        relogio: None,
        urls_sonda: UrlsSonda::default(),
    })
}

#[cfg(feature = "mcp")]
#[test]
fn mcp_limita_ttl_gigante_a_3600_segundos_sem_panic() {
    let (cofre_path, journal_path) = verificar_mcp_limita_ttl_gigante("mcp-ttl-clamp");
    let servidor = servidor_local(cofre_path, journal_path);
    let codigos = carimbar_cli::mcp::cobertura_erros(&servidor);
    assert!(!codigos.is_empty());
}

#[cfg(all(feature = "mcp", feature = "nfe-sha1"))]
#[test]
fn mcp_nfe_limita_ttl_gigante_e_cobre_preparadores() {
    let (cofre_path, journal_path) = verificar_mcp_limita_ttl_gigante("mcp-nfe-ttl-clamp");
    let servidor = servidor_local(cofre_path, journal_path);
    let codigos = carimbar_cli::mcp::cobertura_erros_nfe(&servidor);
    assert!(!codigos.is_empty());
}

#[cfg(unix)]
#[test]
fn cli_danfse_grava_saida_atomicamente_sobre_arquivo_somente_leitura() {
    use carimbar::bootstrap::{self, AmbienteVars};
    use carimbar::types::TpAmb;
    use carimbar::vault::{Chaveiro, ChaveiroMemoria, SERVICO_CHAVEIRO};
    use carimbar::{TipoOperacao, hash_conteudo};
    use std::os::unix::fs::PermissionsExt;

    let dir = dir_temp("cli-danfse-atomico");
    let env = AmbienteVars {
        xdg_data_home: Some(dir.join("xdg")),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    };
    let chaveiro = ChaveiroMemoria::novo();
    carimbar_cli::cli::executar_com_ambiente(["carimbar", "init"], env.clone(), &chaveiro)
        .expect("init");
    let dados = bootstrap::diretorio_dados(&env).expect("diretório de dados");
    let cofre_path = dados.join("cofre.db");
    let journal_path = dados.join("journal.db");
    let saida_pdf = dir.join("danfse.pdf");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let conta = bootstrap::conta_chaveiro(&cofre_path).expect("conta");
    let kek_bytes = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê KEK")
        .expect("KEK criada pelo init");
    let pfx = gerar_pfx(&dir);
    let mut cofre =
        Cofre::abrir(&cofre_path, Box::new(ChaveMestra::de_bytes(*kek_bytes))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx, SENHA)
        .expect("importa A1");
    drop(cofre);

    let mut journal = Journal::abrir(&journal_path).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (op, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            ID_DPS,
            &hash_conteudo(DPS_VALIDA),
            DPS_VALIDA,
        )
        .expect("operação");
    let chave = format!("355030{CNPJ}{}", "0".repeat(30));
    journal
        .marcar_autorizada(op.id, &chave, &nfse_xml(&chave), None)
        .expect("autoriza");
    drop(journal);

    std::fs::write(&saida_pdf, b"arquivo-antigo").expect("escreve arquivo antigo");
    std::fs::set_permissions(&saida_pdf, std::fs::Permissions::from_mode(0o444))
        .expect("marca somente leitura");

    let op_str = op.id.to_string();
    let saida_str = saida_pdf.to_str().expect("utf-8").to_owned();
    carimbar_cli::cli::executar_com_ambiente(
        [
            "carimbar",
            "--empresa",
            CNPJ,
            "danfse",
            "--operacao",
            &op_str,
            "--saida",
            &saida_str,
        ],
        env,
        &chaveiro,
    )
    .expect("gravação atômica deve substituir arquivo somente leitura em diretório gravável");

    let pdf = std::fs::read(&saida_pdf).expect("lê PDF");
    assert!(
        pdf.starts_with(b"%PDF"),
        "esperado PDF válido gravado atomicamente"
    );
}
