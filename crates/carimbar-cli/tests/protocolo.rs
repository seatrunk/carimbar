//! Teste de protocolo MCP sobre stdio: initialize, tools/list e disciplina de stdout.

use carimbar::types::{Cnpj, Decimal};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional, PerfilEmpresa, RegimeApuracaoSimples,
    RegimeEspecialTributacao, ServicoPadrao,
};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

const KEK: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const CNPJ: &str = "00000001000136";
const SENHA: &str = "senha-sintetica-123";
const ID_DPS: &str = "DPS355030810000000100013600001000000000000001";

fn diretorio() -> PathBuf {
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!("carimbar-mcp-protocolo-{unico}"));
    std::fs::create_dir_all(&dir).expect("diretório");
    dir
}

fn ler_resposta(receptor: &mpsc::Receiver<String>, id: u64) -> Value {
    for _ in 0..20 {
        let linha = receptor
            .recv_timeout(Duration::from_secs(10))
            .expect("resposta do servidor MCP");
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve ser JSON");
        if valor.get("id").and_then(Value::as_u64) == Some(id) {
            return valor;
        }
    }
    panic!("resposta para id {id} não chegou");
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

fn pfx(dir: &Path, nome: &str) -> Vec<u8> {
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
        "/CN=EMPRESA SINTETICA MCP",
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
    std::fs::read(pfx).expect("pfx")
}

/// Cofre sintético com dois certificados da mesma empresa, sem promoção.
fn cofre_com_dois_certificados(dir: &Path) -> PathBuf {
    let caminho = dir.join("cofre.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut cofre =
        Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes([9; 32]))).expect("cria cofre");
    for id in ["a1", "b1"] {
        cofre
            .importar(&empresa, id, &pfx(dir, id), SENHA)
            .expect("importa certificado");
    }
    caminho
}

fn dps_xml() -> String {
    format!(
        r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infDPS Id="{ID_DPS}"><tpAmb>2</tpAmb><dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.0.2</verAplic><serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi><prest><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest><serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico de teste</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun><totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores></infDPS></DPS>"#
    )
}

fn iniciar(cofre: &Path, journal: &Path) -> (Child, mpsc::Receiver<String>, ChildStdin) {
    let mut filho = Command::new(env!("CARGO_BIN_EXE_carimbar-mcp"))
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", cofre)
        .env("CARIMBAR_JOURNAL", journal)
        .env("CARIMBAR_MCP_TTL_SEGUNDOS", "60")
        .env_remove("CARIMBAR_CERTIFICADO")
        .env_remove("CARIMBAR_RAIZES")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("inicia carimbar-mcp");
    let stdout = filho.stdout.take().expect("stdout");
    let (receptor, recebido) = mpsc::channel();
    std::thread::spawn(move || {
        let leitor = BufReader::new(stdout);
        for linha in leitor.lines() {
            let Ok(linha) = linha else { break };
            if receptor.send(linha).is_err() {
                break;
            }
        }
    });
    let entrada = filho.stdin.take().expect("stdin");
    (filho, recebido, entrada)
}

fn abrir_sessao(entrada: &mut ChildStdin, recebido: &mpsc::Receiver<String>) {
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": {"name": "teste-carimbar", "version": "0.1.0"}
        }
    });
    writeln!(entrada, "{initialize}").expect("initialize");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(recebido, 1);
    assert!(resposta["result"]["protocolVersion"].is_string());
    writeln!(
        entrada,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .expect("initialized");
    entrada.flush().expect("flush");
}

#[test]
fn initialize_e_tools_list_respondem_em_stdout_limpo() {
    let dir = diretorio();
    let mut filho = Command::new(env!("CARGO_BIN_EXE_carimbar-mcp"))
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", dir.join("cofre.db"))
        .env("CARIMBAR_JOURNAL", dir.join("journal.db"))
        .env("CARIMBAR_MCP_TTL_SEGUNDOS", "60")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("inicia carimbar-mcp");

    let stdout = filho.stdout.take().expect("stdout");
    let (receptor, recebido) = mpsc::channel();
    std::thread::spawn(move || {
        let leitor = BufReader::new(stdout);
        for linha in leitor.lines() {
            let Ok(linha) = linha else { break };
            if receptor.send(linha).is_err() {
                break;
            }
        }
    });

    let mut entrada = filho.stdin.take().expect("stdin");
    let initialize = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2026-07-28",
            "capabilities": {},
            "clientInfo": {"name": "teste-carimbar", "version": "0.1.0"}
        }
    });
    writeln!(entrada, "{initialize}").expect("initialize");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 1);
    assert!(resposta["result"]["protocolVersion"].is_string());
    assert!(resposta["result"]["capabilities"]["tools"].is_object());

    writeln!(
        entrada,
        "{}",
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
    )
    .expect("initialized");
    entrada.flush().expect("flush");

    let listar = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    writeln!(entrada, "{listar}").expect("tools/list");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 2);
    let ferramentas = resposta["result"]["tools"].as_array().expect("tools");
    let nomes = ferramentas
        .iter()
        .filter_map(|ferramenta| ferramenta["name"].as_str())
        .collect::<Vec<_>>();
    for esperado in [
        "preparar_emissao",
        "confirmar_emissao",
        "consultar_nfse",
        "preparar_cancelamento",
        "confirmar_cancelamento",
        "gerar_danfse",
        "sincronizar_adn",
        "consultar_convenio",
        "consultar_aliquota",
        "estado_operacao",
        "perfil_empresa",
    ] {
        assert!(nomes.contains(&esperado), "{esperado}: {nomes:?}");
    }
    assert!(!nomes.iter().any(|nome| nome.contains("importar")));
    assert!(!nomes.iter().any(|nome| nome.contains("promover")));
    assert!(!nomes.iter().any(|nome| nome.contains("configurar")));
    for ferramenta in ferramentas {
        assert!(ferramenta["inputSchema"].is_object(), "{ferramenta}");
    }

    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
    assert!(!dir.join("cofre.db").exists());
}

#[test]
fn mcp_sem_init_falha_com_rode_carimbar_init_sem_criar_cofre() {
    let dir = diretorio();
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");
    let (mut filho, recebido, mut entrada) = iniciar(&cofre, &journal);
    abrir_sessao(&mut entrada, &recebido);

    let chamada = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "preparar_emissao",
            "arguments": {"empresa": CNPJ, "dps_xml": dps_xml()}
        }
    });
    writeln!(entrada, "{chamada}").expect("tools/call");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 4);
    assert_eq!(
        resposta["result"]["isError"], true,
        "sem cofre a chamada precisa falhar: {resposta}"
    );
    let texto = resposta.to_string();
    assert!(texto.contains("rode carimbar init"), "{texto}");
    assert!(!cofre.exists(), "o MCP não pode criar cofre vazio");

    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}

#[test]
fn mcp_dois_certificados_sem_escolha_falha() {
    let dir = diretorio();
    let cofre = cofre_com_dois_certificados(&dir);
    let (mut filho, recebido, mut entrada) = iniciar(&cofre, &dir.join("journal.db"));
    abrir_sessao(&mut entrada, &recebido);

    let chamada = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "preparar_emissao",
            "arguments": {"empresa": CNPJ, "dps_xml": dps_xml()}
        }
    });
    writeln!(entrada, "{chamada}").expect("tools/call");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 3);

    assert_eq!(
        resposta["result"]["isError"], true,
        "a chamada precisa falhar: {resposta}"
    );
    let texto = resposta.to_string();
    assert!(texto.contains("certificado ambíguo"), "{texto}");
    assert!(texto.contains("a1"), "{texto}");
    assert!(texto.contains("b1"), "{texto}");

    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}

#[test]
fn mcp_perfil_empresa_e_somente_leitura_e_retorna_perfil_configurado() {
    let dir = diretorio();
    let cofre_path = dir.join("cofre.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let perfil = PerfilEmpresa {
        razao_social: "Empresa Sintetica MCP".to_owned(),
        inscricao_municipal: Some("12345".to_owned()),
        email: Some("fiscal@exemplo.com.br".to_owned()),
        municipio: "3550308".to_owned(),
        op_simp_nac: OpSimplesNacional::MeEpp,
        reg_ap_trib_sn: Some(RegimeApuracaoSimples::SimplesNacional),
        reg_esp_trib: RegimeEspecialTributacao::Nenhum,
        p_tot_trib_sn: Some("12.50".parse::<Decimal>().expect("decimal")),
        serie_padrao: 1,
        servico_padrao: Some(ServicoPadrao {
            codigo: "010101".to_owned(),
            descricao: "Servico sintetico de teste".to_owned(),
        }),
    };
    {
        let mut cofre =
            Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes([9; 32]))).expect("cofre");
        cofre
            .configurar_empresa(&empresa, &perfil)
            .expect("configura perfil");
    }
    let (mut filho, recebido, mut entrada) = iniciar(&cofre_path, &dir.join("journal.db"));
    abrir_sessao(&mut entrada, &recebido);

    let listar = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}});
    writeln!(entrada, "{listar}").expect("tools/list");
    entrada.flush().expect("flush");
    let resposta_lista = ler_resposta(&recebido, 2);
    let nomes = resposta_lista["result"]["tools"]
        .as_array()
        .expect("tools")
        .iter()
        .filter_map(|ferramenta| ferramenta["name"].as_str())
        .collect::<Vec<_>>();
    assert!(nomes.contains(&"perfil_empresa"), "{nomes:?}");
    assert!(!nomes.iter().any(|nome| nome.contains("configurar")));
    assert!(
        !nomes
            .iter()
            .any(|nome| nome.starts_with("configurar_") || nome.contains("perfil_configurar"))
    );

    let chamada = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "perfil_empresa",
            "arguments": {"empresa": CNPJ}
        }
    });
    writeln!(entrada, "{chamada}").expect("tools/call");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 3);
    assert_ne!(
        resposta["result"]["isError"],
        json!(true),
        "leitura do perfil não deveria falhar: {resposta}"
    );
    let texto = resposta["result"]["content"][0]["text"]
        .as_str()
        .expect("texto da resposta");
    let valor: Value = serde_json::from_str(texto).expect("JSON do perfil");
    assert_eq!(valor["empresa"], CNPJ);
    assert_eq!(valor["razao_social"], "Empresa Sintetica MCP");
    assert_eq!(valor["email"], "fiscal@exemplo.com.br");
    assert_eq!(valor["op_simp_nac"], 3);
    assert_eq!(valor["reg_ap_trib_sn"], 1);
    assert_eq!(valor["p_tot_trib_sn"], "12.50");
    assert_eq!(valor["servico_padrao"]["codigo"], "010101");

    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}
