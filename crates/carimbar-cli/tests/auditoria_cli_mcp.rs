//! Testes de regressão de segurança da CLI e do servidor MCP.

use carimbar::Journal;
use carimbar::types::Cnpj;
use carimbar::vault::{ChaveMestra, Cofre};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const KEK: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const CNPJ: &str = "00000001000136";
const SENHA: &str = "senha-sintetica-123";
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

#[test]
fn mcp_limita_ttl_gigante_a_3600_segundos_sem_panic() {
    let dir = dir_temp("mcp-ttl-clamp");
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
}
