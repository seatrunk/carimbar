//! Teste de protocolo MCP sobre stdio: initialize, tools/list e disciplina de stdout.

#![cfg(debug_assertions)]

use carimbar::Journal;
use carimbar::nfse::comprimir_b64;
use carimbar::types::{Cnpj, Decimal, TpAmb};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional, PerfilEmpresa, RegimeApuracaoSimples,
    RegimeEspecialTributacao, ServicoPadrao,
};
use serde_json::{Value, json};
use std::collections::HashSet;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, mpsc};
use std::time::Duration;

const KEK: &str = "0909090909090909090909090909090909090909090909090909090909090909";
const CNPJ: &str = "00000001000136";
const CNPJ_OUTRO: &str = "00000002000180";
const SENHA: &str = "senha-sintetica-123";
const ID_DPS: &str = "DPS355030810000000100013600001000000000000001";

static SEQUENCIA_DIRETORIO: AtomicU64 = AtomicU64::new(0);

fn diretorio() -> PathBuf {
    let sequencia = SEQUENCIA_DIRETORIO.fetch_add(1, Ordering::Relaxed);
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!(
        "carimbar-mcp-protocolo-{}-{unico}-{sequencia}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("diretório");
    dir
}

fn ler_resposta(receptor: &mpsc::Receiver<String>, id: u64) -> Value {
    let prazo = std::time::Instant::now() + Duration::from_secs(60);
    loop {
        let restante = prazo.saturating_duration_since(std::time::Instant::now());
        assert!(
            !restante.is_zero(),
            "tempo esgotado aguardando resposta para id {id}"
        );
        let linha = receptor
            .recv_timeout(restante)
            .expect("resposta do servidor MCP");
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve ser JSON");
        if valor.get("id").and_then(Value::as_u64) == Some(id) {
            return valor;
        }
    }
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
    pfx_de(dir, nome, CNPJ)
}

fn pfx_de(dir: &Path, nome: &str, cnpj: &str) -> Vec<u8> {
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
    std::fs::read(pfx).expect("pfx")
}

fn pfx_expirado(dir: &Path, nome: &str) -> Vec<u8> {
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
    std::fs::read(pfx).expect("pfx expirado")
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
    iniciar_com(cofre, journal, None, None)
}

fn iniciar_com(
    cofre: &Path,
    journal: &Path,
    relogio: Option<&str>,
    replay: Option<&Path>,
) -> (Child, mpsc::Receiver<String>, ChildStdin) {
    let mut comando = Command::new(env!("CARGO_BIN_EXE_carimbar-mcp"));
    comando
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", cofre)
        .env("CARIMBAR_JOURNAL", journal)
        .env("CARIMBAR_MCP_TTL_SEGUNDOS", "60")
        .env_remove("CARIMBAR_CERTIFICADO")
        .env_remove("CARIMBAR_RAIZES")
        .env_remove("CARIMBAR_RELOGIO")
        .env_remove("CARIMBAR_REPLAY")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(relogio) = relogio {
        comando.env("CARIMBAR_RELOGIO", relogio);
    }
    if let Some(replay) = replay {
        comando.env("CARIMBAR_REPLAY", replay);
    }
    let mut filho = comando.spawn().expect("inicia carimbar-mcp");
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
    #[cfg(not(feature = "nfe-sha1"))]
    assert!(
        !nomes
            .iter()
            .any(|nome| nome.to_ascii_lowercase().contains("nfe")),
        "{nomes:?}"
    );
    #[cfg(feature = "nfe-sha1")]
    for esperado in [
        "preparar_emissao_nfe",
        "confirmar_emissao_nfe",
        "gerar_danfe_nfe",
        "consultar_nfe",
        "preparar_cancelamento_nfe",
        "confirmar_cancelamento_nfe",
        "preparar_cce_nfe",
        "confirmar_cce_nfe",
        "preparar_inutilizacao_nfe",
        "confirmar_inutilizacao_nfe",
    ] {
        assert!(nomes.contains(&esperado), "{esperado}: {nomes:?}");
    }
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

fn chave_nfse() -> String {
    format!("{}{}{}", "355030", CNPJ, "0".repeat(30))
}

fn pedido_equivalencia() -> Value {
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

fn pedido_com(id_venda: &str, valor: &str) -> Value {
    let mut pedido = pedido_equivalencia();
    pedido["id_venda"] = json!(id_venda);
    pedido["valor"] = json!(valor);
    pedido
}

const XML_PEDIDO_EQUIVALENCIA: &str = concat!(
    r#"<?xml version="1.0" encoding="UTF-8"?>"#,
    r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">"#,
    r#"<infDPS Id="DPS355030810000000100013600001000000000000001">"#,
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

fn escrever_replay_autorizado(caminho: &Path) {
    let corpo = json!({
        "idDps": ID_DPS,
        "chaveAcesso": chave_nfse(),
        "nfseXmlGZipB64": comprimir_b64("<NFSe/>").expect("gzip"),
        "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
        "alertas": []
    })
    .to_string();
    let replay = json!({
        "respostas": [
            {"url_contem": "/nfse", "status": 201, "corpo": corpo}
        ]
    });
    std::fs::write(caminho, replay.to_string()).expect("replay");
}

fn preparar_cofre_pedido(dir: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let cofre_path = dir.join("cofre.db");
    let journal_path = dir.join("journal.db");
    let replay_path = dir.join("replay.json");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes([9; 32])))
            .expect("cria cofre");
        cofre
            .importar(&empresa, "a1", &pfx(dir, "a1"), SENHA)
            .expect("importa certificado");
        let perfil = PerfilEmpresa {
            razao_social: "Empresa Sintetica MEI".to_owned(),
            inscricao_municipal: None,
            email: None,
            municipio: "3550308".to_owned(),
            op_simp_nac: OpSimplesNacional::Mei,
            reg_ap_trib_sn: None,
            reg_esp_trib: RegimeEspecialTributacao::Nenhum,
            p_tot_trib_sn: None,
            serie_padrao: 1,
            servico_padrao: None,
        };
        cofre
            .configurar_empresa(&empresa, &perfil)
            .expect("configura perfil");
    }
    Journal::abrir(&journal_path)
        .expect("journal")
        .garantir_empresa(&empresa)
        .expect("empresa no journal");
    escrever_replay_autorizado(&replay_path);
    (cofre_path, journal_path, replay_path)
}

fn chamar_ferramenta(
    entrada: &mut ChildStdin,
    recebido: &mpsc::Receiver<String>,
    id: u64,
    nome: &str,
    arguments: Value,
) -> Value {
    let chamada = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": nome, "arguments": arguments}
    });
    writeln!(entrada, "{chamada}").expect("tools/call");
    entrada.flush().expect("flush");
    ler_resposta(recebido, id)
}

fn conteudo_json(resposta: &Value) -> Value {
    assert_ne!(
        resposta["result"]["isError"],
        json!(true),
        "chamada falhou: {resposta}"
    );
    let texto = resposta["result"]["content"][0]["text"]
        .as_str()
        .expect("texto da resposta");
    serde_json::from_str(texto).expect("JSON da ferramenta")
}

fn encerrar(mut filho: Child, entrada: ChildStdin, recebido: mpsc::Receiver<String>) {
    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}

#[test]
fn mcp_preparar_emissao_com_pedido_exige_exclusividade() {
    let dir = diretorio();
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");
    let (filho, recebido, mut entrada) = iniciar(&cofre, &journal);
    abrir_sessao(&mut entrada, &recebido);

    let ambos = chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({
            "empresa": CNPJ,
            "dps_xml": dps_xml(),
            "pedido": pedido_equivalencia()
        }),
    );
    assert_eq!(ambos["result"]["isError"], true, "{ambos}");
    assert!(
        ambos
            .to_string()
            .contains("exatamente um de dps_xml ou pedido"),
        "{ambos}"
    );

    let nenhum = chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "preparar_emissao",
        json!({"empresa": CNPJ}),
    );
    assert_eq!(nenhum["result"]["isError"], true, "{nenhum}");
    assert!(
        nenhum
            .to_string()
            .contains("exatamente um de dps_xml ou pedido"),
        "{nenhum}"
    );
    assert!(!cofre.exists(), "o MCP não pode criar cofre vazio");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_pedido_prepara_confirma_sem_novo_numero_e_e_idempotente() {
    let dir = diretorio();
    let (cofre, journal_path, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal_path, Some("1794142800"), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);

    let primeira = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let token1 = primeira["token"].as_str().expect("token").to_owned();
    assert_eq!(primeira["estado"], "preparada");
    assert_eq!(primeira["operacao"], 1);
    assert_eq!(primeira["nova"], true);
    assert_eq!(primeira["numero_dps"], 1);
    assert_eq!(primeira["chave"], ID_DPS);
    assert_eq!(primeira["id_venda"], "venda-equivalencia");
    let journal = Journal::abrir(&journal_path).expect("journal");
    let operacao = journal.operacao(1).expect("operação preparada");
    assert_eq!(operacao.xml_preparado, XML_PEDIDO_EQUIVALENCIA);

    let repetida = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let token2 = repetida["token"].as_str().expect("token").to_owned();
    assert_eq!(repetida["operacao"], 1);
    assert_eq!(repetida["estado"], "preparada");
    assert_eq!(repetida["nova"], false);
    assert_eq!(repetida["numero_dps"], 1);
    assert_eq!(repetida["chave"], ID_DPS);
    assert_eq!(repetida["id_venda"], "venda-equivalencia");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        1
    );

    let confirmada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "confirmar_emissao",
        json!({"token": token1}),
    ));
    assert_eq!(confirmada["estado"], "autorizada");
    assert_eq!(confirmada["operacao"], 1);
    assert_eq!(confirmada["numero_dps"], 1);
    assert_eq!(confirmada["id_venda"], "venda-equivalencia");
    assert_eq!(confirmada["chave"], chave_nfse());
    let journal = Journal::abrir(&journal_path).expect("journal");
    let operacao = journal.operacao(1).expect("operação confirmada");
    assert_eq!(operacao.estado.as_str(), "autorizada");
    assert_eq!(operacao.xml_preparado, XML_PEDIDO_EQUIVALENCIA);

    std::fs::write(&replay, json!({"respostas": []}).to_string()).expect("replay vazio");
    let confirmada_reuso = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        5,
        "confirmar_emissao",
        json!({"token": token2}),
    ));
    assert_eq!(confirmada_reuso["estado"], "autorizada");
    assert_eq!(confirmada_reuso["operacao"], 1);
    assert_eq!(confirmada_reuso["numero_dps"], 1);
    assert_eq!(confirmada_reuso["id_venda"], "venda-equivalencia");

    let reaberta = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        6,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let token3 = reaberta["token"].as_str().expect("token").to_owned();
    assert_eq!(reaberta["estado"], "autorizada");
    assert_eq!(reaberta["operacao"], 1);
    assert_eq!(reaberta["nova"], false);
    assert_eq!(reaberta["numero_dps"], 1);
    assert_eq!(reaberta["id_venda"], "venda-equivalencia");
    let confirmada_reaberta = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        7,
        "confirmar_emissao",
        json!({"token": token3}),
    ));
    assert_eq!(confirmada_reaberta["estado"], "autorizada");
    assert_eq!(confirmada_reaberta["operacao"], 1);
    assert_eq!(confirmada_reaberta["numero_dps"], 1);
    assert_eq!(confirmada_reaberta["id_venda"], "venda-equivalencia");

    let outra = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        8,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_com("venda-outra", "10.00")}),
    ));
    assert_eq!(outra["estado"], "preparada");
    assert_eq!(outra["operacao"], 2);
    assert_eq!(outra["numero_dps"], 2);
    assert_eq!(outra["nova"], true);
    assert_eq!(outra["id_venda"], "venda-outra");
    let journal = Journal::abrir(&journal_path).expect("journal");
    assert_eq!(
        journal
            .total_operacoes(&Cnpj::parse(CNPJ).expect("CNPJ"), TpAmb::Homologacao)
            .expect("total"),
        2
    );
    let segunda = journal.operacao(2).expect("segunda operação");
    assert!(segunda.xml_preparado.contains("<nDPS>2</nDPS>"));
    encerrar(filho, entrada, recebido);
}

fn rodar_cli_pedido(dir: &Path, relogio: &str) -> Value {
    std::fs::write(dir.join("pedido.json"), pedido_equivalencia().to_string()).expect("pedido");
    let saida = Command::new(env!("CARGO_BIN_EXE_carimbar"))
        .current_dir(dir)
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", dir.join("cofre.db"))
        .env("CARIMBAR_JOURNAL", dir.join("journal.db"))
        .env("CARIMBAR_SENHA_PFX", SENHA)
        .env_remove("CARIMBAR_PRODUCAO")
        .env_remove("CARIMBAR_CERTIFICADO")
        .env_remove("CARIMBAR_RAIZES")
        .args([
            "--empresa",
            CNPJ,
            "--json",
            "emitir",
            "--pedido",
            "pedido.json",
            "--replay",
            "replay.json",
            "--relogio",
            relogio,
        ])
        .stdin(Stdio::null())
        .output()
        .expect("executa carimbar");
    assert!(
        saida.status.success(),
        "emitir --pedido: stderr={} stdout={}",
        String::from_utf8_lossy(&saida.stderr),
        String::from_utf8_lossy(&saida.stdout)
    );
    serde_json::from_slice(&saida.stdout).expect("JSON da CLI")
}

#[test]
fn xml_do_pedido_e_identico_entre_cli_e_mcp() {
    let raiz = diretorio();
    let cli_dir = raiz.join("cli");
    let mcp_dir = raiz.join("mcp");
    std::fs::create_dir_all(&cli_dir).expect("dir cli");
    std::fs::create_dir_all(&mcp_dir).expect("dir mcp");

    let (_, journal_cli, _) = preparar_cofre_pedido(&cli_dir);
    let saida = rodar_cli_pedido(&cli_dir, "1794142800");
    let operacao_cli = saida["operacao"].as_i64().expect("operação cli");
    let xml_cli = Journal::abrir(journal_cli)
        .expect("journal cli")
        .operacao(operacao_cli)
        .expect("operação cli")
        .xml_preparado;

    let (cofre_mcp, journal_mcp, replay_mcp) = preparar_cofre_pedido(&mcp_dir);
    let (filho, recebido, mut entrada) = iniciar_com(
        &cofre_mcp,
        &journal_mcp,
        Some("1794142800"),
        Some(&replay_mcp),
    );
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let operacao_mcp = preparada["operacao"].as_i64().expect("operação mcp");
    let xml_mcp = Journal::abrir(journal_mcp)
        .expect("journal mcp")
        .operacao(operacao_mcp)
        .expect("operação mcp")
        .xml_preparado;
    encerrar(filho, entrada, recebido);

    assert_eq!(xml_cli, XML_PEDIDO_EQUIVALENCIA);
    assert_eq!(xml_mcp, XML_PEDIDO_EQUIVALENCIA);
    assert_eq!(xml_cli, xml_mcp);
}

fn caminho(caminho: &Path) -> &str {
    caminho.to_str().expect("caminho UTF-8")
}

fn porta_livre() -> u16 {
    static PORTAS: OnceLock<Mutex<HashSet<u16>>> = OnceLock::new();
    let portas = PORTAS.get_or_init(|| Mutex::new(HashSet::new()));
    let mut ocupadas = portas.lock().expect("portas de teste");
    loop {
        let ouvinte = std::net::TcpListener::bind(("127.0.0.1", 0)).expect("porta livre");
        let porta = ouvinte.local_addr().expect("endereço").port();
        if ocupadas.insert(porta) {
            return porta;
        }
    }
}

fn esperar_porta(porta: u16) {
    for _ in 0..600 {
        if std::net::TcpStream::connect(("127.0.0.1", porta)).is_ok() {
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

fn servidor_tls(dir: &Path) -> ServidorTls {
    let ca_chave = dir.join("diag-ca.key");
    let ca_cert = dir.join("diag-ca.pem");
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
        "/CN=CA SINTETICA DIAGNOSTICO MCP",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ]);
    let servidor_chave = dir.join("diag-srv.key");
    let servidor_pedido = dir.join("diag-srv.csr");
    let servidor_cert = dir.join("diag-srv.pem");
    let extensoes = dir.join("diag-srv.ext");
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
    let raizes = dir.join("diag-raizes");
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

    let porta = porta_livre();
    let filho = Command::new("openssl")
        .arg("s_server")
        .arg("-accept")
        .arg(porta.to_string())
        .arg("-cert")
        .arg(&servidor_cert)
        .arg("-key")
        .arg(&servidor_chave)
        .arg("-www")
        .arg("-quiet")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("inicia openssl s_server");
    esperar_porta(porta);
    ServidorTls {
        filho,
        url: format!("https://127.0.0.1:{porta}"),
        raizes,
    }
}

fn iniciar_com_ambiente(
    dir: &Path,
    extras: &[(&str, String)],
) -> (Child, mpsc::Receiver<String>, ChildStdin) {
    let mut comando = Command::new(env!("CARGO_BIN_EXE_carimbar-mcp"));
    comando
        .env("CARIMBAR_KEK", KEK)
        .env("CARIMBAR_COFRE", dir.join("cofre.db"))
        .env("CARIMBAR_JOURNAL", dir.join("journal.db"))
        .env("CARIMBAR_MCP_TTL_SEGUNDOS", "60")
        .env_remove("CARIMBAR_CERTIFICADO")
        .env_remove("CARIMBAR_RAIZES")
        .env_remove("CARIMBAR_RELOGIO")
        .env_remove("CARIMBAR_REPLAY")
        .env_remove("CARIMBAR_SONDA_SEFIN")
        .env_remove("CARIMBAR_SONDA_ADN")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (chave, valor) in extras {
        comando.env(chave, valor);
    }
    let mut filho = comando.spawn().expect("inicia carimbar-mcp");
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

fn cofre_com_perfil(dir: &Path) {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut cofre = Cofre::criar(
        dir.join("cofre.db"),
        Box::new(ChaveMestra::de_bytes([9; 32])),
    )
    .expect("cria cofre");
    cofre
        .importar(&empresa, "a1", &pfx(dir, "a1"), SENHA)
        .expect("importa certificado");
    cofre
        .configurar_empresa(&empresa, &perfil_mei())
        .expect("configura perfil");
}

fn perfil_mei() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica MCP".to_owned(),
        inscricao_municipal: None,
        email: None,
        municipio: "3550308".to_owned(),
        op_simp_nac: OpSimplesNacional::Mei,
        reg_ap_trib_sn: None,
        reg_esp_trib: RegimeEspecialTributacao::Nenhum,
        p_tot_trib_sn: None,
        serie_padrao: 1,
        servico_padrao: None,
    }
}

fn replay_convenio(dir: &Path) {
    let corpo = json!({
        "parametrosConvenio": {
            "tipoConvenioDeserializationSetter": 1,
            "aderenteAmbienteNacional": "1",
            "aderenteEmissorNacional": "1",
            "situacaoEmissaoPadraoContribuintesRFB": "1",
            "aderenteMAN": "1"
        }
    })
    .to_string();
    let replay = json!({"respostas":[{"url_contem":"convenio","status":200,"corpo":corpo}]});
    std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
}

fn chamar_diagnostico(
    entrada: &mut ChildStdin,
    recebido: &mpsc::Receiver<String>,
    id: u64,
) -> Value {
    let chamada = json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "tools/call",
        "params": {"name": "diagnosticar", "arguments": {"empresa": CNPJ}}
    });
    writeln!(entrada, "{chamada}").expect("tools/call");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(recebido, id);
    if resposta["result"]["isError"] == json!(true) {
        return resposta;
    }
    let texto = resposta["result"]["content"][0]["text"]
        .as_str()
        .expect("texto do relatório");
    serde_json::from_str(texto).expect("JSON do relatório de diagnóstico")
}

#[test]
fn mcp_diagnostico_aprova_ambiente_completo() {
    let dir = diretorio();
    cofre_com_perfil(&dir);
    replay_convenio(&dir);
    let servidor = servidor_tls(&dir);
    let (mut filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            (
                "CARIMBAR_REPLAY",
                caminho(&dir.join("replay.json")).to_owned(),
            ),
            ("CARIMBAR_RAIZES", caminho(&servidor.raizes).to_owned()),
            ("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url)),
            (
                "CARIMBAR_SONDA_ADN",
                format!("{}/contribuintes/DFe/0", servidor.url),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 7);

    assert_eq!(relatorio["ok"], true, "{relatorio}");
    let verificacoes = relatorio["verificacoes"]
        .as_array()
        .expect("lista de verificações");
    assert_eq!(verificacoes.len(), 7);
    for chave in [
        "cofre",
        "perfil",
        "certificado",
        "ambiente",
        "convenio",
        "sefin",
        "adn",
    ] {
        let item = verificacoes
            .iter()
            .find(|item| item["chave"] == chave)
            .unwrap_or_else(|| panic!("{chave} ausente: {relatorio}"));
        assert_eq!(item["status"], "ok", "{chave}: {relatorio}");
        assert!(item.get("acao").is_some(), "{chave}: {item}");
        assert!(item["acao"].is_null(), "{chave}: {item}");
        assert!(item.get("pergunta").is_some(), "{chave}: {item}");
        assert!(item["pergunta"].is_null(), "{chave}: {item}");
        assert_eq!(item["dados_necessarios"], json!([]), "{chave}: {item}");
    }
    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}

#[test]
fn mcp_diagnostico_com_falhas_devolve_relatorio_completo() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(
            dir.join("cofre.db"),
            Box::new(ChaveMestra::de_bytes([9; 32])),
        )
        .expect("cria cofre");
        cofre
            .importar(&empresa, "a1", &pfx(&dir, "a1"), SENHA)
            .expect("importa certificado");
    }
    let porta = porta_livre();
    let (mut filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            (
                "CARIMBAR_SONDA_SEFIN",
                format!("https://127.0.0.1:{porta}/nfse"),
            ),
            (
                "CARIMBAR_SONDA_ADN",
                format!("https://127.0.0.1:{porta}/contribuintes/DFe/0"),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 9);

    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let verificacoes = relatorio["verificacoes"]
        .as_array()
        .expect("lista de verificações");
    assert_eq!(verificacoes.len(), 7);
    let item = |chave: &str| {
        verificacoes
            .iter()
            .find(|item| item["chave"] == chave)
            .unwrap_or_else(|| panic!("{chave} ausente: {relatorio}"))
            .clone()
    };
    assert_eq!(item("cofre")["status"], "ok");
    assert_eq!(item("certificado")["status"], "ok");
    let perfil = item("perfil");
    assert_eq!(perfil["status"], "falha");
    assert_eq!(
        perfil["dados_necessarios"],
        json!(["razao_social", "municipio_ibge", "op_simp_nac", "serie_dps"])
    );
    assert!(
        perfil["acao"]
            .as_str()
            .is_some_and(|acao| acao.contains("empresa configurar")),
        "{perfil}"
    );
    assert!(
        perfil["pergunta"]
            .as_str()
            .is_some_and(|pergunta| pergunta.contains("razão social")),
        "{perfil}"
    );
    let convenio = item("convenio");
    assert_eq!(convenio["status"], "nao_verificado");
    assert_eq!(convenio["acao"], perfil["acao"], "{convenio}");
    assert_eq!(convenio["detalhe"], perfil["detalhe"], "{convenio}");
    assert!(convenio["pergunta"].is_null(), "{convenio}");
    assert_eq!(item("ambiente")["status"], "ok");
    assert_eq!(item("sefin")["classificacao"], "falha_de_rede");
    assert_eq!(item("adn")["classificacao"], "falha_de_rede");
    for chave in ["sefin", "adn"] {
        let item = item(chave);
        assert!(
            item["acao"]
                .as_str()
                .is_some_and(|acao| acao.contains("sem correção local")
                    && acao.contains("diagnostico --json")),
            "{chave}: {item}"
        );
        assert_eq!(item["dados_necessarios"], json!([]), "{chave}: {item}");
    }

    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}

fn relatorio_tem_sete(relatorio: &Value) -> bool {
    relatorio["verificacoes"]
        .as_array()
        .is_some_and(|lista| lista.len() == 7)
}

fn item_relatorio<'a>(relatorio: &'a Value, chave: &str) -> &'a Value {
    relatorio["verificacoes"]
        .as_array()
        .expect("lista de verificações")
        .iter()
        .find(|item| item["chave"] == chave)
        .unwrap_or_else(|| panic!("{chave} ausente: {relatorio}"))
}

fn encerrar_mcp(mut filho: Child, entrada: ChildStdin, recebido: mpsc::Receiver<String>) {
    drop(entrada);
    let _ = filho.kill();
    let _ = filho.wait();
    while let Ok(linha) = recebido.try_recv() {
        let valor: Value = serde_json::from_str(&linha).expect("stdout deve continuar JSON");
        assert!(valor.get("jsonrpc").is_some(), "{valor}");
    }
}

#[test]
fn mcp_diagnostico_kek_errada_devolve_relatorio_e_nao_cria_journal() {
    let dir = diretorio();
    cofre_com_perfil(&dir);
    let porta = porta_livre();
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_KEK", "08".repeat(32)),
            (
                "CARIMBAR_SONDA_SEFIN",
                format!("https://127.0.0.1:{porta}/nfse"),
            ),
            (
                "CARIMBAR_SONDA_ADN",
                format!("https://127.0.0.1:{porta}/contribuintes/DFe/0"),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 11);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let cofre = item_relatorio(&relatorio, "cofre");
    assert_eq!(cofre["status"], "falha");
    let acao_cofre = cofre["acao"].as_str().expect("ação do cofre");
    assert!(acao_cofre.contains("CARIMBAR_KEK"), "{acao_cofre}");
    assert!(acao_cofre.contains("--cofre "), "{acao_cofre}");
    assert!(acao_cofre.contains("--journal "), "{acao_cofre}");
    assert!(acao_cofre.ends_with(" init"), "{acao_cofre}");
    let perfil = item_relatorio(&relatorio, "perfil");
    assert_eq!(perfil["status"], "nao_verificado", "{perfil}");
    assert_eq!(perfil["dados_necessarios"], json!([]), "{perfil}");
    assert_eq!(perfil["acao"], acao_cofre, "{perfil}");
    assert!(perfil["pergunta"].is_null(), "{perfil}");
    assert_eq!(item_relatorio(&relatorio, "ambiente")["status"], "ok");
    assert!(!dir.join("journal.db").exists());
    assert!(!dir.join("journal.db-wal").exists());
    assert!(!dir.join("journal.db-shm").exists());
    encerrar_mcp(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_cofre_ausente_devolve_relatorio_e_nao_cria_journal() {
    let dir = diretorio();
    let porta = porta_livre();
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            (
                "CARIMBAR_SONDA_SEFIN",
                format!("https://127.0.0.1:{porta}/nfse"),
            ),
            (
                "CARIMBAR_SONDA_ADN",
                format!("https://127.0.0.1:{porta}/contribuintes/DFe/0"),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 12);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let cofre = item_relatorio(&relatorio, "cofre");
    assert_eq!(cofre["status"], "falha");
    let acao_cofre = cofre["acao"].as_str().expect("ação do cofre");
    assert!(acao_cofre.contains("--cofre "), "{acao_cofre}");
    assert!(acao_cofre.contains("--journal "), "{acao_cofre}");
    assert!(acao_cofre.ends_with(" init"), "{acao_cofre}");
    assert!(
        cofre["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("cofre ausente"),
        "{relatorio}"
    );
    let perfil = item_relatorio(&relatorio, "perfil");
    assert_eq!(perfil["status"], "nao_verificado", "{perfil}");
    assert_eq!(perfil["dados_necessarios"], json!([]), "{perfil}");
    assert_eq!(perfil["acao"], acao_cofre, "{perfil}");
    assert!(perfil["pergunta"].is_null(), "{perfil}");
    assert_eq!(item_relatorio(&relatorio, "ambiente")["status"], "ok");
    assert!(!dir.join("journal.db").exists());
    encerrar_mcp(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_sem_certificado_devolve_relatorio_completo() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(
            dir.join("cofre.db"),
            Box::new(ChaveMestra::de_bytes([9; 32])),
        )
        .expect("cria cofre");
        cofre
            .configurar_empresa(&empresa, &perfil_mei())
            .expect("configura perfil");
    }
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(&dir, &[]);
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 13);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let certificado = item_relatorio(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    assert!(
        certificado["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("certificado ausente"),
        "{relatorio}"
    );
    assert_eq!(item_relatorio(&relatorio, "cofre")["status"], "ok");
    assert_eq!(item_relatorio(&relatorio, "perfil")["status"], "ok");
    assert_eq!(item_relatorio(&relatorio, "ambiente")["status"], "ok");
    let certificado = item_relatorio(&relatorio, "certificado");
    assert_eq!(
        certificado["dados_necessarios"],
        json!(["certificado_arquivo", "certificado_senha", "certificado_id"])
    );
    assert!(
        certificado["acao"].as_str().is_some_and(
            |acao| acao.contains("CARIMBAR_SENHA_PFX=") && acao.contains("a1-principal")
        ),
        "{certificado}"
    );
    assert!(
        certificado["pergunta"]
            .as_str()
            .is_some_and(|pergunta| pergunta.contains("CARIMBAR_SENHA_PFX")),
        "{certificado}"
    );
    assert!(!dir.join("journal.db").exists());
    encerrar_mcp(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_certificado_ambiguo_devolve_relatorio_completo() {
    let dir = diretorio();
    cofre_com_dois_certificados(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(&dir, &[]);
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 14);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let certificado = item_relatorio(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    assert!(
        certificado["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("ambíguo"),
        "{relatorio}"
    );
    assert_eq!(certificado["dados_necessarios"], json!(["certificado_id"]));
    assert!(
        certificado["acao"]
            .as_str()
            .is_some_and(|acao| acao.contains("--certificado <id>")),
        "{certificado}"
    );
    assert!(
        certificado["pergunta"]
            .as_str()
            .is_some_and(|pergunta| pergunta.contains("Qual dos certificados importados")),
        "{certificado}"
    );
    assert_eq!(item_relatorio(&relatorio, "cofre")["status"], "ok");
    assert!(!dir.join("journal.db").exists());
    encerrar_mcp(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_titular_divergente_no_cofre_e_segue_verificando() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(
            dir.join("cofre.db"),
            Box::new(ChaveMestra::de_bytes([9; 32])),
        )
        .expect("cria cofre");
        cofre
            .configurar_empresa(&empresa, &perfil_mei())
            .expect("configura perfil");
        cofre
            .importar_para_diagnostico(&empresa, "a1", &pfx_de(&dir, "outro", CNPJ_OUTRO), SENHA)
            .expect("importa PFX divergente para diagnóstico");
    }
    replay_convenio(&dir);
    let servidor = servidor_tls(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            (
                "CARIMBAR_REPLAY",
                caminho(&dir.join("replay.json")).to_owned(),
            ),
            ("CARIMBAR_RAIZES", caminho(&servidor.raizes).to_owned()),
            ("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url)),
            (
                "CARIMBAR_SONDA_ADN",
                format!("{}/contribuintes/DFe/0", servidor.url),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 15);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let certificado = item_relatorio(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    let detalhe = certificado["detalhe"].as_str().unwrap_or_default();
    assert!(detalhe.contains("titular"), "{relatorio}");
    assert!(detalhe.contains(CNPJ_OUTRO), "{relatorio}");
    assert_eq!(item_relatorio(&relatorio, "convenio")["status"], "ok");
    assert_eq!(item_relatorio(&relatorio, "sefin")["status"], "ok");
    assert_eq!(item_relatorio(&relatorio, "adn")["status"], "ok");
    assert!(!dir.join("journal.db").exists());
    encerrar_mcp(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_nao_modifica_journal_existente() {
    let dir = diretorio();
    cofre_com_perfil(&dir);
    replay_convenio(&dir);
    let journal = dir.join("journal.db");
    {
        let journal = Journal::abrir(&journal).expect("journal");
        journal
            .garantir_empresa(&Cnpj::parse(CNPJ).expect("CNPJ"))
            .expect("empresa");
    }
    let antes = std::fs::read(&journal).expect("lê journal");
    let porta = porta_livre();
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            (
                "CARIMBAR_REPLAY",
                caminho(&dir.join("replay.json")).to_owned(),
            ),
            (
                "CARIMBAR_SONDA_SEFIN",
                format!("https://127.0.0.1:{porta}/nfse"),
            ),
            (
                "CARIMBAR_SONDA_ADN",
                format!("https://127.0.0.1:{porta}/contribuintes/DFe/0"),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 16);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    let depois = std::fs::read(&journal).expect("relê journal");
    assert_eq!(antes, depois);
    encerrar_mcp(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_certificado_vencido_real_e_segue_verificando() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(
            dir.join("cofre.db"),
            Box::new(ChaveMestra::de_bytes([9; 32])),
        )
        .expect("cria cofre");
        cofre
            .configurar_empresa(&empresa, &perfil_mei())
            .expect("configura perfil");
        cofre
            .importar_para_diagnostico(&empresa, "a1", &pfx_expirado(&dir, "vencido"), SENHA)
            .expect("importa PFX vencido para diagnóstico");
    }
    replay_convenio(&dir);
    let servidor = servidor_tls(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            (
                "CARIMBAR_REPLAY",
                caminho(&dir.join("replay.json")).to_owned(),
            ),
            ("CARIMBAR_RAIZES", caminho(&servidor.raizes).to_owned()),
            ("CARIMBAR_SONDA_SEFIN", format!("{}/nfse", servidor.url)),
            (
                "CARIMBAR_SONDA_ADN",
                format!("{}/contribuintes/DFe/0", servidor.url),
            ),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);

    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 17);

    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    assert_eq!(relatorio["ok"], false, "{relatorio}");
    let certificado = item_relatorio(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    assert!(
        certificado["detalhe"]
            .as_str()
            .unwrap_or_default()
            .contains("vencido"),
        "{relatorio}"
    );
    assert_eq!(item_relatorio(&relatorio, "convenio")["status"], "ok");
    assert_eq!(item_relatorio(&relatorio, "sefin")["status"], "ok");
    assert_eq!(item_relatorio(&relatorio, "adn")["status"], "ok");
    assert!(!dir.join("journal.db").exists());
    encerrar_mcp(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
fn chave_nfe_mcp() -> String {
    carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000001112345678")
        .expect("chave")
        .as_str()
        .to_owned()
}

#[cfg(feature = "nfe-sha1")]
fn nfe_xml_mcp(chave: &str) -> String {
    format!(
        r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><serie>1</serie><nNF>1</nNF><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ></emit></infNFe></NFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn protocolo_nfe_mcp(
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
fn preparar_cofre_nfe_mcp(dir: &Path) -> (PathBuf, PathBuf) {
    let cofre_path = dir.join("cofre.db");
    let journal_path = dir.join("journal.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes([9; 32])))
            .expect("cria cofre");
        cofre
            .importar(&empresa, "a1", &pfx(dir, "a1"), SENHA)
            .expect("importa certificado");
    }
    Journal::abrir(&journal_path)
        .expect("journal")
        .garantir_empresa(&empresa)
        .expect("empresa no journal");
    (cofre_path, journal_path)
}

#[cfg(feature = "nfe-sha1")]
fn replay_nfe_confirmacao_mcp(dir: &Path, chave: &str, nprot: Option<&str>) -> PathBuf {
    let protocolo = protocolo_nfe_mcp(Some(chave), nprot, "110", "Uso Denegado");
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo>{protocolo}</retEnviNFe>"#
    );
    let caminho = dir.join("replay.json");
    std::fs::write(
        &caminho,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]})
            .to_string(),
    )
    .expect("replay");
    caminho
}

#[cfg(feature = "nfe-sha1")]
fn replay_nfe_reconciliacao_mcp(dir: &Path, chave: &str, nprot: Option<&str>) -> PathBuf {
    let desconhecida = r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>108</cStat><xMotivo>Servico Paralisado Momentaneamente</xMotivo></retEnviNFe>"#;
    let protocolo = protocolo_nfe_mcp(
        Some(chave),
        nprot,
        "302",
        "Uso Denegado: irregularidade fiscal do destinatario",
    );
    let consulta = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>302</cStat><xMotivo>Uso Denegado: irregularidade fiscal do destinatario</xMotivo>{protocolo}</retConsSitNFe>"#
    );
    let caminho = dir.join("replay.json");
    std::fs::write(
        &caminho,
        json!({"respostas": [
            {"url_contem": "nfeautorizacao4", "status": 200, "corpo": desconhecida},
            {"url_contem": "nfeconsultaprotocolo4", "status": 200, "corpo": consulta}
        ]})
        .to_string(),
    )
    .expect("replay");
    caminho
}

#[cfg(feature = "nfe-sha1")]
fn replay_nfe_consulta_mcp(
    dir: &Path,
    chave_recebida: Option<&str>,
    nprot: Option<&str>,
    codigo_externo: &str,
    motivo_externo: &str,
    codigo_interno: &str,
    motivo_interno: &str,
) -> PathBuf {
    let protocolo = if chave_recebida.is_some() || nprot.is_some() {
        protocolo_nfe_mcp(chave_recebida, nprot, codigo_interno, motivo_interno)
    } else {
        String::new()
    };
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>{codigo_externo}</cStat><xMotivo>{motivo_externo}</xMotivo>{protocolo}</retConsSitNFe>"#
    );
    let caminho = dir.join("replay.json");
    std::fs::write(
        &caminho,
        json!({"respostas": [{"url_contem": "nfeconsultaprotocolo4", "status": 200, "corpo": corpo}]})
            .to_string(),
    )
    .expect("replay");
    caminho
}

#[cfg(feature = "nfe-sha1")]
fn conferir_denegada_mcp(
    valor: &Value,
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
fn preparar_emissao_nfe_mcp(
    entrada: &mut ChildStdin,
    recebido: &mpsc::Receiver<String>,
    id: u64,
    nfe: &str,
) -> (Value, String) {
    let preparada = conteudo_json(&chamar_ferramenta(
        entrada,
        recebido,
        id,
        "preparar_emissao_nfe",
        json!({"empresa": CNPJ, "nfe_xml": nfe}),
    ));
    let token = preparada["token"].as_str().expect("token").to_owned();
    (preparada, token)
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_nfe_denegada_confirmacao_json_com_e_sem_nprot() {
    let chave = chave_nfe_mcp();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio();
        let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
        let replay = replay_nfe_confirmacao_mcp(&dir, &chave, nprot);
        let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
        abrir_sessao(&mut entrada, &recebido);
        let (preparada, token) =
            preparar_emissao_nfe_mcp(&mut entrada, &recebido, 2, &nfe_xml_mcp(&chave));
        let operacao = preparada["operacao"].as_i64().expect("operação");
        let resultado = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao_nfe",
            json!({"token": token}),
        ));
        conferir_denegada_mcp(
            &resultado,
            operacao,
            &chave,
            nprot,
            "110",
            "Uso Denegado",
            rotulo,
        );
        encerrar(filho, entrada, recebido);
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_nfe_denegada_leitura_terminal_json_com_e_sem_nprot() {
    let chave = chave_nfe_mcp();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio();
        let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
        let replay = replay_nfe_confirmacao_mcp(&dir, &chave, nprot);
        let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
        abrir_sessao(&mut entrada, &recebido);
        let (preparada, token) =
            preparar_emissao_nfe_mcp(&mut entrada, &recebido, 2, &nfe_xml_mcp(&chave));
        let operacao = preparada["operacao"].as_i64().expect("operação");
        let primeira = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao_nfe",
            json!({"token": token}),
        ));
        assert_eq!(primeira["estado"], "denegada", "{rotulo}: {primeira}");
        let resultado = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            4,
            "reconciliar_nfe",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ));
        conferir_denegada_mcp(
            &resultado,
            operacao,
            &chave,
            nprot,
            "110",
            "Uso Denegado",
            rotulo,
        );
        encerrar(filho, entrada, recebido);
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_nfe_denegada_reconciliacao_json_com_e_sem_nprot() {
    let chave = chave_nfe_mcp();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio();
        let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
        let replay = replay_nfe_reconciliacao_mcp(&dir, &chave, nprot);
        let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
        abrir_sessao(&mut entrada, &recebido);
        let (preparada, token) =
            preparar_emissao_nfe_mcp(&mut entrada, &recebido, 2, &nfe_xml_mcp(&chave));
        let operacao = preparada["operacao"].as_i64().expect("operação");
        let pendente = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao_nfe",
            json!({"token": token}),
        ));
        assert_eq!(pendente["estado"], "desconhecida", "{rotulo}: {pendente}");
        let resultado = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            4,
            "reconciliar_nfe",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ));
        conferir_denegada_mcp(
            &resultado,
            operacao,
            &chave,
            nprot,
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
            rotulo,
        );
        encerrar(filho, entrada, recebido);
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_nfe_consulta_avulsa_json_separa_chaves_nao_altera_journal() {
    let chave = chave_nfe_mcp();
    for (rotulo, nprot) in [("com-nprot", Some("135260000000001")), ("sem-nprot", None)] {
        let dir = diretorio();
        let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
        let antes = std::fs::read(&journal).expect("journal antes");
        let replay = replay_nfe_consulta_mcp(
            &dir,
            Some(&chave),
            nprot,
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
        );
        let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
        abrir_sessao(&mut entrada, &recebido);
        let valor = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "consultar_nfe",
            json!({"empresa": CNPJ, "chave": chave}),
        ));
        let objeto = valor
            .as_object()
            .unwrap_or_else(|| panic!("{rotulo}: {valor}"));
        assert_eq!(objeto.len(), 6, "{rotulo}: {valor}");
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
        assert!(!objeto.contains_key("chave"), "{rotulo}: {valor}");
        assert!(!objeto.contains_key("erro"), "{rotulo}: {valor}");
        let depois = std::fs::read(&journal).expect("journal depois");
        assert_eq!(antes, depois, "{rotulo}: journal alterado");
        encerrar(filho, entrada, recebido);
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_nfe_consulta_avulsa_json_nao_combina_chave_pedida_com_protocolo_recebido() {
    let chave = chave_nfe_mcp();
    let outra_chave =
        carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000002112345678")
            .expect("outra chave")
            .as_str()
            .to_owned();
    let numero_outra = "999999999999999";
    let dir = diretorio();
    let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let motivo_externo = format!("Situacao da NF-e {outra_chave} protocolo {numero_outra}");
    let replay = replay_nfe_consulta_mcp(
        &dir,
        Some(&outra_chave),
        Some(numero_outra),
        "100",
        &motivo_externo,
        "100",
        "Autorizado o uso da NF-e",
    );
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let valor = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "consultar_nfe",
        json!({"empresa": CNPJ, "chave": chave}),
    ));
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
    assert!(valor.get("chave").is_none(), "{valor}");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_consulta_e_resultado_nfe_alcancam_caminhos_do_servidor() {
    use carimbar_cli::mcp;
    use rmcp::handler::server::wrapper::Parameters;
    let chave = chave_nfe_mcp();
    let dir = diretorio();
    let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
    let replay = replay_nfe_consulta_mcp(
        &dir,
        Some(&chave),
        Some("135260000000001"),
        "302",
        "Uso Denegado: irregularidade fiscal do destinatario",
        "302",
        "Uso Denegado: irregularidade fiscal do destinatario",
    );
    let config = mcp::Config {
        cofre,
        journal,
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: Some(replay),
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: std::sync::Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = mcp::ServidorCarimbar::novo(config);
    let consulta = servidor
        .consultar_nfe(Parameters(mcp::ConsultarNfeReq {
            empresa: CNPJ.to_owned(),
            chave: chave.clone(),
        }))
        .expect("consulta");
    assert_eq!(consulta.0["estado"], "denegada");
    assert_eq!(consulta.0["chave_pedida"], chave);
    assert_eq!(consulta.0["protocolo"], "135260000000001");
    let resultado = carimbar::ResultadoNfe::Denegada {
        operacao: 7,
        chave: carimbar::types::ChaveAcesso::parse(&chave).expect("chave"),
        protocolo: Some("135260000000001".to_owned()),
        codigo: "110".to_owned(),
        motivo: "Uso Denegado".to_owned(),
    };
    let valor = mcp::resultado_nfe(&resultado);
    assert_eq!(valor["estado"], "denegada");
    assert_eq!(valor["operacao"], 7);
    assert_eq!(valor["protocolo"], "135260000000001");
    assert_eq!(valor["codigo"], "110");
    assert_eq!(valor["motivo"], "Uso Denegado");
}

fn erro_ferramenta_json(resposta: &Value) -> Value {
    assert_eq!(
        resposta["result"]["isError"],
        json!(true),
        "erro de ferramenta esperado: {resposta}"
    );
    let texto = resposta["result"]["content"][0]["text"]
        .as_str()
        .unwrap_or_else(|| panic!("texto de erro ausente: {resposta}"));
    let valor: Value = serde_json::from_str(texto)
        .unwrap_or_else(|erro| panic!("erro JSON da ferramenta: {erro}; texto={texto}"));
    assert_eq!(
        resposta["result"]["structuredContent"], valor,
        "erro estruturado divergente: {resposta}"
    );
    assert!(
        valor["erro"]["codigo"].as_str().is_some(),
        "codigo ausente: {valor}"
    );
    assert!(
        valor["erro"]["mensagem"].as_str().is_some(),
        "mensagem ausente: {valor}"
    );
    assert_eq!(
        valor.as_object().expect("objeto").len(),
        1,
        "envelope inesperado: {valor}"
    );
    let objeto = valor["erro"].as_object().expect("erro objeto");
    for chave in objeto.keys() {
        assert!(
            matches!(
                chave.as_str(),
                "codigo" | "mensagem" | "operacao" | "estado" | "chave" | "acao"
            ),
            "campo inesperado no erro: {valor}"
        );
    }
    valor
}

fn conferir_erro_mcp(resposta: &Value, codigo: &str) -> Value {
    let valor = erro_ferramenta_json(resposta);
    assert_eq!(valor["erro"]["codigo"], codigo, "{resposta}");
    valor
}

#[test]
fn mcp_erros_estruturados_tem_codigo_estavel() {
    let dir = diretorio();
    let (filho, recebido, mut entrada) = iniciar(&dir.join("cofre.db"), &dir.join("journal.db"));
    abrir_sessao(&mut entrada, &recebido);

    let sem_cofre = chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    );
    conferir_erro_mcp(&sem_cofre, "cofre");
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let cofre = cofre_com_dois_certificados(&dir);
    let (filho, recebido, mut entrada) = iniciar(&cofre, &dir.join("journal.db"));
    abrir_sessao(&mut entrada, &recebido);

    let ausente = chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ}),
    );
    conferir_erro_mcp(&ausente, "uso");

    let empresa_invalida = chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "preparar_emissao",
        json!({"empresa": "invalido", "dps_xml": dps_xml()}),
    );
    conferir_erro_mcp(&empresa_invalida, "validacao");

    let ambiguo = chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    );
    let ambiguo_valor = conferir_erro_mcp(&ambiguo, "certificado");
    assert!(
        ambiguo_valor["erro"]["mensagem"]
            .as_str()
            .unwrap_or_default()
            .contains("certificado ambíguo"),
        "{ambiguo_valor}"
    );

    let perfil = chamar_ferramenta(
        &mut entrada,
        &recebido,
        5,
        "perfil_empresa",
        json!({"empresa": CNPJ}),
    );
    conferir_erro_mcp(&perfil, "perfil_incompleto");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_erros_estruturados_emissao_e_transporte() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some("1794142800"), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);

    let dps_invalida = dps_xml().replace(
        "<xDescServ>Servico sintetico de teste</xDescServ>",
        "<xDescServ></xDescServ>",
    );
    let invalida = chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_invalida}),
    );
    conferir_erro_mcp(&invalida, "validacao");

    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let token = preparada["token"].as_str().expect("token").to_owned();

    let conflito = chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "preparar_emissao",
        json!({
            "empresa": CNPJ,
            "pedido": pedido_com("venda-equivalencia", "99.00")
        }),
    );
    conferir_erro_mcp(&conflito, "conflito");

    std::fs::write(&replay, json!({"respostas": []}).to_string()).expect("replay vazio");
    let transporte = chamar_ferramenta(
        &mut entrada,
        &recebido,
        5,
        "confirmar_emissao",
        json!({"token": token}),
    );
    conferir_erro_mcp(&transporte, "transporte");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_rejeicao_nfe_continua_resultado_fiscal_e_erros_tem_codigo() {
    let dir = diretorio();
    let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
    let chave = chave_nfe_mcp();
    let protocolo = protocolo_nfe_mcp(Some(&chave), None, "539", "Rejeicao: teste");
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo>{protocolo}</retEnviNFe>"#
    );
    let replay = dir.join("replay.json");
    std::fs::write(
        &replay,
        json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]})
            .to_string(),
    )
    .expect("replay");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);

    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao_nfe",
        json!({"empresa": CNPJ, "nfe_xml": nfe_xml_mcp(&chave)}),
    ));
    let token = preparada["token"].as_str().expect("token").to_owned();
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao_nfe",
        json!({"token": token}),
    ));
    assert_eq!(resultado["estado"], "rejeitada", "{resultado}");
    assert_eq!(resultado["codigo"], "539", "{resultado}");
    assert_eq!(resultado["motivo"], "Rejeicao: teste", "{resultado}");
    assert!(resultado.get("erro").is_none(), "{resultado}");

    let chave_invalida = chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "consultar_nfe",
        json!({"empresa": CNPJ, "chave": "invalida"}),
    );
    conferir_erro_mcp(&chave_invalida, "validacao");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_biblioteca_diagnostico_usa_caminhos_e_dependencias() {
    use carimbar_cli::mcp;
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre_path = dir.join("cofre.db");
    {
        let mut cofre = Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes([9; 32])))
            .expect("cria cofre");
        cofre
            .configurar_empresa(&empresa, &perfil_mei())
            .expect("configura perfil");
    }
    let config = mcp::Config {
        cofre: cofre_path,
        journal: dir.join("journal.db"),
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: None,
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: std::sync::Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = mcp::ServidorCarimbar::novo(config);
    let relatorio = mcp::diagnosticar_relatorio(&servidor, CNPJ).expect("diagnóstico");
    let certificado = item_relatorio(&relatorio, "certificado");
    assert_eq!(certificado["status"], "falha");
    assert_eq!(
        certificado["dados_necessarios"],
        json!(["certificado_arquivo", "certificado_senha", "certificado_id"])
    );
    for chave in ["sefin", "adn"] {
        let item = item_relatorio(&relatorio, chave);
        assert_eq!(item["status"], "nao_verificado", "{chave}: {item}");
        assert_eq!(item["acao"], certificado["acao"], "{chave}: {item}");
    }
    assert_eq!(item_relatorio(&relatorio, "perfil")["status"], "ok");
    assert_eq!(relatorio["ok"], false);
}

#[test]
fn mcp_biblioteca_cobre_erros_estruturados() {
    use carimbar_cli::mcp;
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let config = mcp::Config {
        cofre,
        journal,
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: Some(replay),
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: std::sync::Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = mcp::ServidorCarimbar::novo(config);
    assert_eq!(
        mcp::cobertura_erros(&servidor),
        vec![
            "validacao",
            "conflito",
            "validacao",
            "conflito",
            "validacao",
            "validacao",
            "validacao",
            "validacao",
            "validacao"
        ]
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_biblioteca_cobre_erros_nfe() {
    use carimbar_cli::mcp;
    let dir = diretorio();
    let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
    let chave = chave_nfe_mcp();
    let replay = replay_nfe_confirmacao_mcp(&dir, &chave, None);
    let config = mcp::Config {
        cofre,
        journal,
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: Some(replay),
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: std::sync::Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = mcp::ServidorCarimbar::novo(config);
    assert_eq!(
        mcp::cobertura_erros_nfe(&servidor),
        vec![
            "conflito",
            "validacao",
            "validacao",
            "conflito",
            "validacao",
            "conflito",
            "validacao",
            "conflito",
            "validacao",
            "validacao",
            "validacao"
        ]
    );
}

#[test]
fn mcp_instrucoes_explicam_a_acao() {
    use carimbar_cli::mcp;
    use rmcp::ServerHandler;
    let dir = diretorio();
    let config = mcp::Config {
        cofre: dir.join("cofre.db"),
        journal: dir.join("journal.db"),
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: None,
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: std::sync::Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = mcp::ServidorCarimbar::novo(config);
    let instrucoes = servidor
        .get_info()
        .instructions
        .expect("instruções do servidor");
    for (acao, trecho) in [
        ("confirmar", "preparar de novo os mesmos dados"),
        ("reconciliar", "ferramenta reconciliar_*"),
        ("corrigir", "novo documento corrigido"),
        ("recuperar", "sem reemitir"),
        ("nenhuma", "operação encerrada"),
    ] {
        assert!(instrucoes.contains(acao), "{acao}: {instrucoes}");
        assert!(instrucoes.contains(trecho), "{acao}: {instrucoes}");
    }
}

#[test]
fn mcp_matriz_codigos_por_ferramenta() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some("1794142800"), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let casos: Vec<(u64, &str, Value, &str)> = vec![
        (
            2,
            "preparar_emissao",
            json!({"empresa": "invalido", "dps_xml": dps_xml()}),
            "validacao",
        ),
        (
            3,
            "confirmar_emissao",
            json!({"token": "desconhecido"}),
            "conflito",
        ),
        (
            4,
            "consultar_nfse",
            json!({"empresa": CNPJ, "chave": "invalida"}),
            "validacao",
        ),
        (
            5,
            "preparar_cancelamento",
            json!({
                "empresa": CNPJ,
                "chave": "invalida",
                "motivo": 1,
                "descricao": "Cancelamento sintetico de teste"
            }),
            "validacao",
        ),
        (
            6,
            "confirmar_cancelamento",
            json!({"token": "desconhecido"}),
            "conflito",
        ),
        (
            7,
            "gerar_danfse",
            json!({"empresa": CNPJ, "operacao": 999}),
            "validacao",
        ),
        (
            8,
            "sincronizar_adn",
            json!({"empresa": CNPJ, "limite_paginas": 1}),
            "transporte",
        ),
        (
            9,
            "consultar_convenio",
            json!({"empresa": CNPJ, "municipio": "3550308", "forcar": true}),
            "transporte",
        ),
        (
            10,
            "consultar_aliquota",
            json!({
                "empresa": CNPJ,
                "municipio": "3550308",
                "servico": "010101",
                "competencia": "2026-11",
                "forcar": true
            }),
            "transporte",
        ),
        (
            11,
            "estado_operacao",
            json!({"empresa": CNPJ, "operacao": 999}),
            "validacao",
        ),
        (
            12,
            "diagnosticar",
            json!({"empresa": "invalido"}),
            "validacao",
        ),
        (
            13,
            "perfil_empresa",
            json!({"empresa": "invalido"}),
            "validacao",
        ),
    ];
    for (id, nome, argumentos, esperado) in casos {
        let resposta = chamar_ferramenta(&mut entrada, &recebido, id, nome, argumentos);
        conferir_erro_mcp(&resposta, esperado);
    }
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_erros_bootstrap_preservam_codigo_original() {
    let dir = diretorio();
    preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com_ambiente(&dir, &[("CARIMBAR_RAIZES", "raizes-ausentes".to_owned())]);
    abrir_sessao(&mut entrada, &recebido);
    let raizes = chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    );
    conferir_erro_mcp(&raizes, "transporte");
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[("CARIMBAR_REPLAY", "replay-ausente.json".to_owned())],
    );
    abrir_sessao(&mut entrada, &recebido);
    let replay = chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    );
    conferir_erro_mcp(&replay, "arquivo");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_matriz_codigos_por_ferramenta_nfe() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some("1794142800"), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let casos: Vec<(u64, &str, Value, &str)> = vec![
        (
            2,
            "preparar_emissao_nfe",
            json!({"empresa": CNPJ, "nfe_xml": "invalido"}),
            "validacao",
        ),
        (
            3,
            "confirmar_emissao_nfe",
            json!({"token": "desconhecido"}),
            "conflito",
        ),
        (
            4,
            "gerar_danfe_nfe",
            json!({"empresa": CNPJ, "operacao": 999}),
            "validacao",
        ),
        (
            5,
            "consultar_nfe",
            json!({"empresa": CNPJ, "chave": "invalida"}),
            "validacao",
        ),
        (
            6,
            "preparar_cancelamento_nfe",
            json!({
                "empresa": CNPJ,
                "chave": "invalida",
                "protocolo": "135260000000001",
                "justificativa": "Cancelamento sintetico de teste"
            }),
            "validacao",
        ),
        (
            7,
            "confirmar_cancelamento_nfe",
            json!({"token": "desconhecido"}),
            "conflito",
        ),
        (
            8,
            "preparar_cce_nfe",
            json!({
                "empresa": CNPJ,
                "chave": "invalida",
                "correcao": "Correcao sintetica de teste"
            }),
            "validacao",
        ),
        (
            9,
            "confirmar_cce_nfe",
            json!({"token": "desconhecido"}),
            "conflito",
        ),
        (
            10,
            "preparar_inutilizacao_nfe",
            json!({
                "empresa": CNPJ,
                "uf": "XX",
                "ano": 26,
                "serie": 1,
                "numero_inicial": 10,
                "numero_final": 12,
                "justificativa": "Inutilizacao sintetica de teste"
            }),
            "validacao",
        ),
        (
            11,
            "confirmar_inutilizacao_nfe",
            json!({"token": "desconhecido"}),
            "conflito",
        ),
        (
            12,
            "reconciliar_nfe",
            json!({"empresa": CNPJ, "operacao": 999}),
            "validacao",
        ),
    ];
    for (id, nome, argumentos, esperado) in casos {
        let resposta = chamar_ferramenta(&mut entrada, &recebido, id, nome, argumentos);
        conferir_erro_mcp(&resposta, esperado);
    }
    encerrar(filho, entrada, recebido);
}

use carimbar::Emissor;
use carimbar::KillSwitchFixo;
use carimbar::nfse::{
    ChaveNfse, DataHoraFiscal, EventoCancelamento, Executor, InscricaoFederal, MotivoCancelamento,
};
use carimbar::transport::{ErroEnvio, Metodo, Requisicao, Resposta};
use std::cell::RefCell;
use std::collections::VecDeque;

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

    fn posts(&self) -> usize {
        self.pedidos
            .borrow()
            .iter()
            .filter(|pedido| pedido.metodo == Metodo::Post)
            .count()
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

fn resposta_simulada(status: u16, corpo: impl Into<Vec<u8>>) -> Result<Resposta, ErroEnvio> {
    Ok(Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: corpo.into(),
    })
}

fn chave_reconciliacao() -> String {
    format!("3550308{}{}{}{}", 2, 1, CNPJ, "0".repeat(27))
}

fn corpo_dps_reconciliacao(id_dps: &str, chave: &str) -> String {
    json!({"tipoAmbiente": 2, "idDps": id_dps, "chaveAcesso": chave}).to_string()
}

fn corpo_nfse_reconciliacao(chave: &str, xml: &str) -> String {
    json!({
        "tipoAmbiente": 2,
        "idDps": ID_DPS,
        "chaveAcesso": chave,
        "nfseXmlGZipB64": comprimir_b64(xml).expect("comprime")
    })
    .to_string()
}

fn corpo_evento_reconciliacao(xml: &str) -> String {
    json!({"eventoXmlGZipB64": comprimir_b64(xml).expect("comprime")}).to_string()
}

fn nfse_para_reconciliacao(chave: &str) -> String {
    format!(
        concat!(
            r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">"#,
            r#"<infNFSe Id="NFS{}"><nNFSe>1</nNFSe><cStat>100</cStat>"#,
            r#"<dhProc>2026-11-09T10:00:01-03:00</dhProc>"#,
            r#"<emit><CNPJ>{}</CNPJ></emit>{}</infNFSe></NFSe>"#
        ),
        chave,
        CNPJ,
        dps_xml()
    )
}

fn evento_registrado(chave: &str) -> String {
    format!(
        concat!(
            r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">"#,
            r#"<infEvento Id="EVT{}101101001"><tpAmb>2</tpAmb>"#,
            r#"<verAplic>carimbar-teste</verAplic>"#,
            r#"<dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe>"#,
            r#"<nSeqEvento>1</nSeqEvento><pedRegEvento versao="1.01">"#,
            r#"<infPedReg Id="PRE{}101101"><tpAmb>2</tpAmb>"#,
            r#"<verAplic>carimbar-teste</verAplic>"#,
            r#"<dhEvento>2026-11-09T10:00:00-03:00</dhEvento>"#,
            r#"<CNPJAutor>{}</CNPJAutor><chNFSe>{}</chNFSe>"#,
            r#"<e101101><xDesc>Cancelamento de NFS-e</xDesc><cMotivo>1</cMotivo>"#,
            r#"<xMotivo>Cancelamento sintetico de teste</xMotivo></e101101>"#,
            r#"</infPedReg></pedRegEvento></infEvento></evento>"#
        ),
        chave, chave, CNPJ, chave
    )
}

fn cofre_e_journal(dir: &Path) -> (PathBuf, PathBuf) {
    let cofre_path = dir.join("cofre.db");
    let journal_path = dir.join("journal.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut cofre = Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes([9; 32])))
            .expect("cria cofre");
        cofre
            .importar(&empresa, "a1", &pfx(dir, "a1"), SENHA)
            .expect("importa certificado");
        cofre
            .configurar_empresa(&empresa, &perfil_mei())
            .expect("configura perfil");
    }
    Journal::abrir(&journal_path)
        .expect("journal")
        .garantir_empresa(&empresa)
        .expect("empresa no journal");
    (cofre_path, journal_path)
}

fn emissor_de<'a>(cofre: &Path, journal: &Path, executor: &'a dyn Executor) -> Emissor<'a> {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = Cofre::abrir(cofre, Box::new(ChaveMestra::de_bytes([9; 32]))).expect("abre cofre");
    let journal = Journal::abrir(journal).expect("abre journal");
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor");
    emissor.selecionar_certificado("a1");
    emissor
}

fn operacao_nfse(
    dir: &Path,
    respostas: Vec<Result<Resposta, ErroEnvio>>,
    confirmar: bool,
) -> (PathBuf, PathBuf, i64, usize) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    let executor = ExecutorFalso::com(respostas);
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        let preparada = emissor.preparar_nfse_xml(&dps_xml()).expect("prepara");
        let id = preparada.id();
        if confirmar {
            let _ = emissor.confirmar_nfse(id);
        }
        id
    };
    (cofre_path, journal_path, id, executor.posts())
}

fn operacao_cancelamento(dir: &Path, registrar: bool) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    let ambiente = TpAmb::Homologacao;
    let evento = EventoCancelamento {
        ambiente,
        chave: ChaveNfse::parse(&chave_reconciliacao(), ambiente).expect("chave"),
        autor: InscricaoFederal::parse(CNPJ).expect("autor"),
        ver_aplic: "carimbar-teste".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-09T10:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Cancelamento sintetico de teste".to_owned(),
    };
    let primeiro = if registrar {
        resposta_simulada(
            200,
            corpo_evento_reconciliacao(&evento_registrado(&chave_reconciliacao())),
        )
    } else {
        resposta_simulada(500, "{}")
    };
    let executor = ExecutorFalso::com(vec![primeiro, resposta_simulada(500, "{}")]);
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        let preparada = emissor.preparar_cancelamento(&evento).expect("prepara");
        let id = preparada.id();
        let _ = emissor.confirmar_cancelamento(id);
        id
    };
    (cofre_path, journal_path, id)
}

fn replay_vazio(dir: &Path) -> PathBuf {
    let caminho = dir.join("replay.json");
    std::fs::write(&caminho, json!({"respostas": []}).to_string()).expect("replay vazio");
    caminho
}

fn relogio_adiantado() -> String {
    let agora = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("relógio")
        .as_secs();
    (agora + 400).to_string()
}

fn empresa_promovida(journal: &Path, certificado: &str) {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    Journal::abrir(journal)
        .expect("journal")
        .promover_empresa(&empresa, certificado)
        .expect("promove");
}

fn empresa_com_certificado_proprio(dir: &Path, cofre: &Path) {
    let outra = Cnpj::parse(CNPJ_OUTRO).expect("CNPJ outro");
    let mut cofre =
        Cofre::abrir(cofre, Box::new(ChaveMestra::de_bytes([9; 32]))).expect("abre cofre");
    cofre
        .importar(&outra, "b1", &pfx_de(dir, "b1", CNPJ_OUTRO), SENHA)
        .expect("importa certificado da outra empresa");
    let mut perfil = perfil_mei();
    perfil.razao_social = "Outra Empresa Sintetica".to_owned();
    cofre
        .configurar_empresa(&outra, &perfil)
        .expect("perfil da outra empresa");
}

fn conferir_contexto(valor: &Value, operacao: i64, estado: &str, acao: &str) {
    assert_eq!(valor["operacao"], operacao, "{valor}");
    assert_eq!(valor["estado"], estado, "{valor}");
    assert_eq!(valor["acao"], acao, "{valor}");
}

fn sem_dados_da_operacao(valor: &Value) {
    let objeto = valor["erro"].as_object().expect("erro objeto");
    for campo in ["operacao", "estado", "chave", "acao", "tipo"] {
        assert!(!objeto.contains_key(campo), "{campo} em {valor}");
    }
}

#[test]
fn mcp_tools_list_traz_reconciliar_nfse() {
    let dir = diretorio();
    let (filho, recebido, mut entrada) = iniciar(&dir.join("cofre.db"), &dir.join("journal.db"));
    abrir_sessao(&mut entrada, &recebido);
    writeln!(
        entrada,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    )
    .expect("tools/list");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 2);
    let ferramentas = resposta["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("lista de ferramentas: {resposta}"));
    let reconciliar = ferramentas
        .iter()
        .find(|ferramenta| ferramenta["name"] == "reconciliar_nfse")
        .unwrap_or_else(|| panic!("reconciliar_nfse ausente: {resposta}"));
    let descricao = reconciliar["description"]
        .as_str()
        .expect("descrição da ferramenta");
    assert!(
        descricao.to_lowercase().contains("só consulta"),
        "{descricao}"
    );
    assert_eq!(
        reconciliar["inputSchema"]["required"],
        json!(["empresa", "operacao"])
    );
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_reconciliar_nfse_autorizada_nao_transmite_e_mantem_journal() {
    let dir = diretorio();
    let chave = chave_reconciliacao();
    let (cofre, journal, operacao, posts) = operacao_nfse(
        &dir,
        vec![resposta_simulada(
            201,
            corpo_nfse_reconciliacao(&chave, &nfse_para_reconciliacao(&chave)),
        )],
        true,
    );
    assert_eq!(posts, 1, "só o envio inicial da confirmação");
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let reconciliada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfse",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    assert_eq!(reconciliada["estado"], "autorizada", "{reconciliada}");
    conferir_contexto(&reconciliada, operacao, "autorizada", "nenhuma");
    assert_eq!(reconciliada["chave"], chave, "{reconciliada}");
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "autorizada", "nenhuma");
    assert_eq!(estado["chave"], chave, "{estado}");
    assert_eq!(estado["tipo"], "nfse:emitir", "{estado}");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_reconciliar_nfse_rejeitada_devolve_corrigir_sem_transmitir() {
    let dir = diretorio();
    let corpo = json!({
        "idDps": ID_DPS,
        "erros": [{"codigo": "E001", "descricao": "rejeicao sintetica"}]
    })
    .to_string();
    let (cofre, journal, operacao, posts) =
        operacao_nfse(&dir, vec![resposta_simulada(400, corpo)], true);
    assert_eq!(posts, 1);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let reconciliada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfse",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    assert_eq!(reconciliada["estado"], "rejeitada", "{reconciliada}");
    conferir_contexto(&reconciliada, operacao, "rejeitada", "corrigir");
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "rejeitada", "corrigir");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_reconciliar_nfse_preparada_recusa_sem_transmitir() {
    let dir = diretorio();
    let (cofre, journal, operacao, posts) = operacao_nfse(&dir, Vec::new(), false);
    assert_eq!(posts, 0);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let erro = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "reconciliar_nfse",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ),
        "conflito",
    );
    conferir_contexto(&erro["erro"], operacao, "preparada", "confirmar");
    assert!(
        !erro["erro"]
            .as_object()
            .expect("erro")
            .contains_key("chave"),
        "{erro}"
    );
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "preparada", "confirmar");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_reconciliar_nfse_cancelamento_registrado_devolve_cancelada() {
    let dir = diretorio();
    let (cofre, journal, operacao) = operacao_cancelamento(&dir, true);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let reconciliada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfse",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    assert_eq!(reconciliada["estado"], "cancelada", "{reconciliada}");
    conferir_contexto(&reconciliada, operacao, "cancelada", "nenhuma");
    assert_eq!(
        reconciliada["xml_evento"],
        evento_registrado(&chave_reconciliacao())
    );
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "cancelada", "nenhuma");
    assert_eq!(estado["tipo"], "nfse:cancelar", "{estado}");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_reconciliar_nfse_cancelamento_pendente_consulta_e_registra() {
    let dir = diretorio();
    let (cofre, journal, operacao) = operacao_cancelamento(&dir, false);
    let resposta = json!({
        "respostas": [{
            "url_contem": "/eventos/",
            "status": 200,
            "corpo": corpo_evento_reconciliacao(&evento_registrado(&chave_reconciliacao()))
        }]
    });
    let replay = dir.join("replay.json");
    std::fs::write(&replay, resposta.to_string()).expect("replay de evento");
    let relogio = relogio_adiantado();
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some(&relogio), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let reconciliada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfse",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    assert_eq!(reconciliada["estado"], "cancelada", "{reconciliada}");
    conferir_contexto(&reconciliada, operacao, "cancelada", "nenhuma");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_reconciliar_nfse_recusa_id_alheio_ambiente_e_inexistente() {
    let dir = diretorio();
    let chave = chave_reconciliacao();
    let (cofre, journal, operacao, _posts) = operacao_nfse(
        &dir,
        vec![resposta_simulada(
            201,
            corpo_nfse_reconciliacao(&chave, &nfse_para_reconciliacao(&chave)),
        )],
        true,
    );
    empresa_com_certificado_proprio(&dir, &cofre);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let alheio = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "reconciliar_nfse",
            json!({"empresa": CNPJ_OUTRO, "operacao": operacao}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&alheio);
    let alheio = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "estado_operacao",
            json!({"empresa": CNPJ_OUTRO, "operacao": operacao}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&alheio);
    let inexistente = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            4,
            "reconciliar_nfse",
            json!({"empresa": CNPJ, "operacao": 999_999}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&inexistente);
    let inexistente = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            5,
            "estado_operacao",
            json!({"empresa": CNPJ, "operacao": 999_999}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&inexistente);
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "a empresa alheia não pode ser cadastrada"
    );
    encerrar(filho, entrada, recebido);

    empresa_promovida(&journal, "a1");
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let ambiente = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "reconciliar_nfse",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&ambiente);
    let ambiente = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "estado_operacao",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&ambiente);
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_confirmar_emissao_timeout_devolve_contexto_e_reconcilia() {
    let dir = diretorio();
    let chave = chave_reconciliacao();
    let (cofre, journal) = cofre_e_journal(&dir);
    let envio = json!({
        "respostas": [
            {"status": 500, "corpo": "{}"},
            {"url_contem": "/dps/", "status": 500, "corpo": "{}"}
        ]
    });
    let replay = dir.join("replay.json");
    std::fs::write(&replay, envio.to_string()).expect("replay de envio");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    assert_eq!(preparada["acao"], "confirmar", "{preparada}");
    let token = preparada["token"].as_str().expect("token").to_owned();
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    assert_eq!(resultado["estado"], "desconhecida", "{resultado}");
    conferir_contexto(&resultado, operacao, "desconhecida", "reconciliar");
    encerrar(filho, entrada, recebido);

    let recuperacao = json!({
        "respostas": [
            {"url_contem": "/dps/", "status": 200, "corpo": corpo_dps_reconciliacao(ID_DPS, &chave)},
            {"url_contem": "/nfse/", "status": 200, "corpo": corpo_nfse_reconciliacao(&chave, &nfse_para_reconciliacao(&chave))}
        ]
    });
    let replay = dir.join("replay.json");
    std::fs::write(&replay, recuperacao.to_string()).expect("replay de recuperação");
    let relogio = relogio_adiantado();
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some(&relogio), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let reconciliada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfse",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    assert_eq!(reconciliada["estado"], "autorizada", "{reconciliada}");
    conferir_contexto(&reconciliada, operacao, "autorizada", "nenhuma");
    assert_eq!(reconciliada["chave"], chave, "{reconciliada}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_confirmar_emissao_de_pendencia_de_pedido_nao_transmite() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let envio = json!({
        "respostas": [
            {"status": 500, "corpo": "{}"},
            {"url_contem": "/dps/", "status": 500, "corpo": "{}"}
        ]
    });
    std::fs::write(&replay, envio.to_string()).expect("replay de envio");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let token = preparada["token"].as_str().expect("token").to_owned();
    let pendente = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    assert_eq!(pendente["estado"], "desconhecida", "{pendente}");
    encerrar(filho, entrada, recebido);

    std::fs::write(&replay, json!({"respostas": []}).to_string()).expect("replay vazio");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let repetida = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    conferir_contexto(&repetida, operacao, "desconhecida", "reconciliar");
    let token = repetida["token"].as_str().expect("token").to_owned();
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    conferir_contexto(&resultado, operacao, "desconhecida", "reconciliar");
    assert_eq!(resultado["id_venda"], "venda-equivalencia", "{resultado}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_gerar_danfse_apos_autorizada_devolve_chave_recuperavel() {
    let dir = diretorio();
    let chave = chave_reconciliacao();
    let (cofre, journal, operacao, _posts) = operacao_nfse(
        &dir,
        vec![resposta_simulada(
            201,
            corpo_nfse_reconciliacao(&chave, "conteudo-invalido"),
        )],
        true,
    );
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let erro = erro_ferramenta_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "gerar_danfse",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&erro["erro"], operacao, "autorizada", "recuperar");
    assert_eq!(erro["erro"]["chave"], chave, "{erro}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_diagnostico_com_ambiente_ilegivel_nao_transmite() {
    let dir = diretorio();
    cofre_com_perfil(&dir);
    std::fs::write(dir.join("journal.db"), b"").expect("journal ilegível");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com_ambiente(&dir, &[("CARIMBAR_REPLAY", replay.display().to_string())]);
    abrir_sessao(&mut entrada, &recebido);
    let relatorio = chamar_diagnostico(&mut entrada, &recebido, 2);
    assert!(relatorio_tem_sete(&relatorio), "{relatorio}");
    let ambiente = item_relatorio(&relatorio, "ambiente");
    assert_eq!(ambiente["status"], "falha", "{ambiente}");
    assert!(
        ambiente["detalhe"]
            .as_str()
            .is_some_and(|detalhe| detalhe.contains("ambiente indeterminado")),
        "{ambiente}"
    );
    for chave in ["sefin", "adn"] {
        let item = item_relatorio(&relatorio, chave);
        assert_eq!(item["status"], "nao_verificado", "{chave}: {item}");
        assert!(
            item["detalhe"]
                .as_str()
                .is_some_and(|detalhe| detalhe.contains("ambiente indeterminado")),
            "{chave}: {item}"
        );
    }
    let texto = relatorio.to_string();
    assert!(
        !texto.contains("replay sem resposta"),
        "houve requisição: {texto}"
    );
    encerrar_mcp(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
fn evento_cancelamento_nfe() -> carimbar::nfe::EventoCancelamento {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let chave = chave_nfe_mcp();
    let uf = carimbar::endpoints::Uf::from_codigo(
        carimbar::types::ChaveAcesso::parse(&chave)
            .expect("chave")
            .c_uf(),
    )
    .expect("UF");
    carimbar::nfe::EventoCancelamento {
        ambiente: TpAmb::Producao,
        uf,
        cnpj: empresa,
        chave,
        protocolo: "135260000000001".to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: 1,
    }
}

#[cfg(feature = "nfe-sha1")]
fn operacao_evento_nfe(
    dir: &Path,
    respostas: Vec<Result<Resposta, ErroEnvio>>,
) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    empresa_promovida(&journal_path, "a1");
    let evento = evento_cancelamento_nfe();
    let executor = ExecutorFalso::com(respostas);
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        let preparada = emissor.preparar_cancelamento_nfe(&evento).expect("prepara");
        let id = preparada.id();
        let _ = emissor.confirmar_cancelamento_nfe(id);
        id
    };
    (cofre_path, journal_path, id)
}

#[cfg(feature = "nfe-sha1")]
fn operacao_inutilizacao_nfe(
    dir: &Path,
    respostas: Vec<Result<Resposta, ErroEnvio>>,
) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    empresa_promovida(&journal_path, "a1");
    let inutilizacao = carimbar::nfe::Inutilizacao {
        ambiente: TpAmb::Producao,
        uf: carimbar::endpoints::Uf::from_sigla("SP").expect("UF"),
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        ano: 26,
        serie: 1,
        numero_inicial: 10,
        numero_final: 12,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    };
    let executor = ExecutorFalso::com(respostas);
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        let preparada = emissor
            .preparar_inutilizacao_nfe(&inutilizacao)
            .expect("prepara");
        let id = preparada.id();
        let _ = emissor.confirmar_inutilizacao_nfe(id);
        id
    };
    (cofre_path, journal_path, id)
}

#[cfg(feature = "nfe-sha1")]
fn operacao_emissao_nfe(
    dir: &Path,
    respostas: Vec<Result<Resposta, ErroEnvio>>,
) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    empresa_promovida(&journal_path, "a1");
    let nfe = nfe_xml_mcp(&chave_nfe_mcp()).replace("<tpAmb>2</tpAmb>", "<tpAmb>1</tpAmb>");
    let executor = ExecutorFalso::com(respostas);
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        let preparada = emissor.preparar_nfe_xml(&nfe).expect("prepara");
        let id = preparada.id();
        let _ = emissor.confirmar_nfe(id);
        id
    };
    (cofre_path, journal_path, id)
}

#[cfg(feature = "nfe-sha1")]
fn retorno_evento_nfe(codigo: &str, motivo: &str) -> String {
    let chave = chave_nfe_mcp();
    format!(
        concat!(
            r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00">"#,
            r#"<idLote>1</idLote><cStat>128</cStat>"#,
            r#"<xMotivo>Lote de evento processado</xMotivo>"#,
            r#"<retEvento versao="1.00"><infEvento><cStat>{}</cStat>"#,
            r#"<xMotivo>{}</xMotivo><chNFe>{}</chNFe>"#,
            r#"<tpEvento>110111</tpEvento><nProt>135260000000001</nProt>"#,
            r#"</infEvento></retEvento></retEnvEvento>"#
        ),
        codigo, motivo, chave
    )
}

#[cfg(feature = "nfe-sha1")]
fn retorno_cce_nfe(codigo: &str, motivo: &str) -> String {
    let chave = chave_nfe_mcp();
    format!(
        concat!(
            r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00">"#,
            r#"<idLote>1</idLote><cStat>128</cStat>"#,
            r#"<xMotivo>Lote de evento processado</xMotivo>"#,
            r#"<retEvento versao="1.00"><infEvento><cStat>{}</cStat>"#,
            r#"<xMotivo>{}</xMotivo><chNFe>{}</chNFe>"#,
            r#"<tpEvento>110110</tpEvento><nSeqEvento>1</nSeqEvento>"#,
            r#"<nProt>135260000000003</nProt>"#,
            r#"</infEvento></retEvento></retEnvEvento>"#
        ),
        codigo, motivo, chave
    )
}

#[cfg(feature = "nfe-sha1")]
fn retorno_inutilizacao_nfe(codigo: &str, motivo: &str) -> String {
    format!(
        concat!(
            r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">"#,
            r#"<infInut><cStat>{}</cStat><xMotivo>{}</xMotivo>"#,
            r#"<CNPJ>{}</CNPJ><serie>1</serie><nNFIni>10</nNFIni><nNFFin>12</nNFFin>"#,
            r#"<nProt>135260000000002</nProt></infInut></retInutNFe>"#
        ),
        codigo, motivo, CNPJ
    )
}

#[cfg(feature = "nfe-sha1")]
fn replay_com(dir: &Path, nome: &str, url_contem: &str, status: u16, corpo: &str) -> PathBuf {
    let caminho = dir.join(nome);
    let replay = json!({
        "respostas": [{"url_contem": url_contem, "status": status, "corpo": corpo}]
    });
    std::fs::write(&caminho, replay.to_string()).expect("replay");
    caminho
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_tools_list_traz_confirmar_producao_em_reconciliar_nfe() {
    let dir = diretorio();
    let (filho, recebido, mut entrada) = iniciar(&dir.join("cofre.db"), &dir.join("journal.db"));
    abrir_sessao(&mut entrada, &recebido);
    writeln!(
        entrada,
        "{}",
        json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    )
    .expect("tools/list");
    entrada.flush().expect("flush");
    let resposta = ler_resposta(&recebido, 2);
    let ferramentas = resposta["result"]["tools"]
        .as_array()
        .unwrap_or_else(|| panic!("lista de ferramentas: {resposta}"));
    let reconciliar = ferramentas
        .iter()
        .find(|ferramenta| ferramenta["name"] == "reconciliar_nfe")
        .unwrap_or_else(|| panic!("reconciliar_nfe ausente: {resposta}"));
    assert!(
        reconciliar["inputSchema"]["properties"]
            .as_object()
            .expect("propriedades")
            .contains_key("confirmar_producao"),
        "{reconciliar}"
    );
    assert_eq!(
        reconciliar["inputSchema"]["required"],
        json!(["empresa", "operacao"])
    );
    let descricao = reconciliar["description"]
        .as_str()
        .expect("descrição da ferramenta");
    assert!(descricao.contains("confirmar_producao"), "{descricao}");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_reconciliar_nfe_exige_o_par_completo_em_producao() {
    let dir = diretorio();
    let (_journal, operacao) = conferir_matriz_de_producao(&dir, cancelamento_de_nfe_com_falha);
    conferir_matriz_de_producao(&diretorio(), operacao_cce_nfe_em_producao);
    conferir_matriz_de_producao(&diretorio(), inutilizacao_de_nfe_com_falha);

    let replay = replay_com(
        &dir,
        "replay-evento.json",
        "recepcaoevento",
        200,
        &retorno_evento_nfe("135", "Evento registrado"),
    );
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "1".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao, "confirmar_producao": true}),
    ));
    assert_eq!(resultado["operacao"], operacao, "{resultado}");
    assert_eq!(resultado["estado"], "cancelada", "{resultado}");
    assert_eq!(resultado["protocolo"], "135260000000001", "{resultado}");
    assert_eq!(resultado["comprovante_disponivel"], true, "{resultado}");
    assert_eq!(resultado["acao"], "nenhuma", "{resultado}");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_reconciliar_nfe_de_evento_terminal_nao_exige_confirmacao() {
    let chave = chave_nfe_mcp();
    conferir_terminal_em_producao(
        &diretorio(),
        cce_nfe_autorizada,
        "autorizada",
        "nenhuma",
        Some(chave.as_str()),
    );
    conferir_terminal_em_producao(
        &diretorio(),
        inutilizacao_de_nfe_autorizada,
        "autorizada",
        "nenhuma",
        None,
    );
    conferir_terminal_em_producao(
        &diretorio(),
        cancelamento_de_nfe_rejeitado,
        "rejeitada",
        "corrigir",
        Some(chave.as_str()),
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_reconciliar_nfe_par_completo_transmite_uma_vez_para_cce_e_inutilizacao() {
    let dir = diretorio();
    let (_cofre, journal, operacao) = operacao_cce_nfe_em_producao(&dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_com(
        &dir,
        "replay-cce.json",
        "recepcaoevento",
        200,
        &retorno_cce_nfe("135", "Evento registrado"),
    );
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "1".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao, "confirmar_producao": true}),
    ));
    conferir_contexto(&resultado, operacao, "autorizada", "nenhuma");
    assert_eq!(resultado["codigo"], 135, "{resultado}");
    assert_eq!(resultado["protocolo"], "135260000000003", "{resultado}");
    let depois = std::fs::read(&journal).expect("journal depois");
    assert_ne!(depois, antes, "a CC-e transmitida não foi persistida");
    let repetida = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&repetida, operacao, "autorizada", "nenhuma");
    assert_eq!(repetida["codigo"], 135, "{repetida}");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), depois);
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (_cofre, journal, operacao) = inutilizacao_de_nfe_com_falha(&dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_com(
        &dir,
        "replay-inutilizacao.json",
        "nfeinutilizacao4",
        200,
        &retorno_inutilizacao_nfe("102", "Inutilizacao homologada"),
    );
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "1".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao, "confirmar_producao": true}),
    ));
    conferir_contexto(&resultado, operacao, "autorizada", "nenhuma");
    assert_eq!(resultado["codigo"], 102, "{resultado}");
    assert_eq!(resultado["protocolo"], "135260000000002", "{resultado}");
    let depois = std::fs::read(&journal).expect("journal depois");
    assert_ne!(
        depois, antes,
        "a inutilização transmitida não foi persistida"
    );
    let repetida = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&repetida, operacao, "autorizada", "nenhuma");
    assert_eq!(repetida["codigo"], 102, "{repetida}");
    assert_eq!(std::fs::read(&journal).expect("journal depois"), depois);
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_reconciliar_nfe_de_emissao_nao_exige_confirmacao() {
    let dir = diretorio();
    let (_cofre, _journal, operacao) = operacao_emissao_nfe(
        &dir,
        vec![resposta_simulada(500, "{}"), resposta_simulada(500, "{}")],
    );
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "1".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let erro = erro_ferramenta_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    assert_ne!(erro["erro"]["codigo"], "producao_bloqueada", "{erro}");
    assert_eq!(erro["erro"]["operacao"], operacao, "{erro}");
    assert_eq!(erro["erro"]["acao"], "reconciliar", "{erro}");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_reconciliar_nfe_duplicidade_nao_apresenta_comprovante() {
    let dir = diretorio();
    let (_cofre, _journal, operacao) = operacao_evento_nfe(
        &dir,
        vec![resposta_simulada(500, "{}"), resposta_simulada(500, "{}")],
    );
    let replay = replay_com(
        &dir,
        "replay-573.json",
        "recepcaoevento",
        200,
        &retorno_evento_nfe("573", "Duplicidade de evento"),
    );
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "1".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao, "confirmar_producao": true}),
    ));
    assert_eq!(resultado["operacao"], operacao, "{resultado}");
    assert_eq!(resultado["estado"], "cancelada", "{resultado}");
    assert!(resultado["protocolo"].is_null(), "{resultado}");
    assert_eq!(resultado["comprovante_disponivel"], false, "{resultado}");
    assert!(resultado.get("xml").is_none(), "{resultado}");
    assert_eq!(resultado["acao"], "nenhuma", "{resultado}");
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (_cofre, _journal, operacao) = operacao_inutilizacao_nfe(
        &dir,
        vec![resposta_simulada(500, "{}"), resposta_simulada(500, "{}")],
    );
    let replay = replay_com(
        &dir,
        "replay-563.json",
        "nfeinutilizacao4",
        200,
        &retorno_inutilizacao_nfe("563", "Duplicidade de inutilizacao"),
    );
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "1".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "reconciliar_nfe",
        json!({"empresa": CNPJ, "operacao": operacao, "confirmar_producao": true}),
    ));
    assert_eq!(resultado["operacao"], operacao, "{resultado}");
    assert_eq!(resultado["codigo"], 563, "{resultado}");
    assert_eq!(
        resultado["motivo"], "Duplicidade de inutilizacao",
        "{resultado}"
    );
    assert!(resultado["protocolo"].is_null(), "{resultado}");
    assert_eq!(resultado["comprovante_disponivel"], false, "{resultado}");
    assert_eq!(resultado["xml"], "", "{resultado}");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_confirmar_emissao_nfe_timeout_devolve_contexto() {
    let dir = diretorio();
    let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
    let chave = chave_nfe_mcp();
    let replay = replay_com(&dir, "replay-timeout.json", "nfeautorizacao4", 500, "{}");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao_nfe",
        json!({"empresa": CNPJ, "nfe_xml": nfe_xml_mcp(&chave)}),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    assert_eq!(preparada["acao"], "confirmar", "{preparada}");
    let token = preparada["token"].as_str().expect("token").to_owned();
    let erro = erro_ferramenta_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao_nfe",
        json!({"token": token}),
    ));
    assert_eq!(erro["erro"]["codigo"], "transporte", "{erro}");
    conferir_contexto(&erro["erro"], operacao, "desconhecida", "reconciliar");
    assert_eq!(erro["erro"]["chave"], chave, "{erro}");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
fn operacao_nfse_em_producao(dir: &Path) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    empresa_promovida(&journal_path, "a1");
    let dps = dps_xml().replace("<tpAmb>2</tpAmb>", "<tpAmb>1</tpAmb>");
    let executor = ExecutorFalso::com(Vec::new());
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        emissor.preparar_nfse_xml(&dps).expect("prepara").id()
    };
    (cofre_path, journal_path, id)
}

#[cfg(feature = "nfe-sha1")]
fn operacao_nfe_homologacao(dir: &Path) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    let executor = ExecutorFalso::com(Vec::new());
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        emissor
            .preparar_nfe_xml(&nfe_xml_mcp(&chave_nfe_mcp()))
            .expect("prepara NF-e")
            .id()
    };
    (cofre_path, journal_path, id)
}

#[cfg(feature = "nfe-sha1")]
fn operacao_cce_nfe(
    dir: &Path,
    respostas: Vec<Result<Resposta, ErroEnvio>>,
) -> (PathBuf, PathBuf, i64) {
    let (cofre_path, journal_path) = cofre_e_journal(dir);
    empresa_promovida(&journal_path, "a1");
    let chave = chave_nfe_mcp();
    let uf = carimbar::endpoints::Uf::from_codigo(
        carimbar::types::ChaveAcesso::parse(&chave)
            .expect("chave")
            .c_uf(),
    )
    .expect("UF");
    let evento = carimbar::nfe::EventoCce {
        ambiente: TpAmb::Producao,
        uf,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        chave,
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        correcao: "Correcao sintetica de teste".to_owned(),
        n_seq_evento: 1,
    };
    let executor = ExecutorFalso::com(respostas);
    let id = {
        let mut emissor = emissor_de(&cofre_path, &journal_path, &executor);
        let id = emissor
            .preparar_cce_nfe(&evento)
            .expect("prepara CC-e")
            .id();
        let _ = emissor.confirmar_cce_nfe(id);
        id
    };
    (cofre_path, journal_path, id)
}

#[cfg(feature = "nfe-sha1")]
fn operacao_cce_nfe_em_producao(dir: &Path) -> (PathBuf, PathBuf, i64) {
    operacao_cce_nfe(
        dir,
        vec![resposta_simulada(500, "{}"), resposta_simulada(500, "{}")],
    )
}

#[cfg(feature = "nfe-sha1")]
fn cce_nfe_autorizada(dir: &Path) -> (PathBuf, PathBuf, i64) {
    operacao_cce_nfe(
        dir,
        vec![
            resposta_simulada(200, retorno_cce_nfe("135", "Evento registrado")),
            resposta_simulada(500, "{}"),
        ],
    )
}

#[cfg(feature = "nfe-sha1")]
fn cancelamento_de_nfe_com_falha(dir: &Path) -> (PathBuf, PathBuf, i64) {
    operacao_evento_nfe(
        dir,
        vec![resposta_simulada(500, "{}"), resposta_simulada(500, "{}")],
    )
}

#[cfg(feature = "nfe-sha1")]
fn cancelamento_de_nfe_rejeitado(dir: &Path) -> (PathBuf, PathBuf, i64) {
    operacao_evento_nfe(
        dir,
        vec![
            resposta_simulada(200, retorno_evento_nfe("501", "Rejeicao: evento sintetico")),
            resposta_simulada(500, "{}"),
        ],
    )
}

#[cfg(feature = "nfe-sha1")]
fn inutilizacao_de_nfe_com_falha(dir: &Path) -> (PathBuf, PathBuf, i64) {
    operacao_inutilizacao_nfe(
        dir,
        vec![resposta_simulada(500, "{}"), resposta_simulada(500, "{}")],
    )
}

#[cfg(feature = "nfe-sha1")]
fn inutilizacao_de_nfe_autorizada(dir: &Path) -> (PathBuf, PathBuf, i64) {
    operacao_inutilizacao_nfe(
        dir,
        vec![
            resposta_simulada(
                200,
                retorno_inutilizacao_nfe("102", "Inutilizacao homologada"),
            ),
            resposta_simulada(500, "{}"),
        ],
    )
}

#[cfg(feature = "nfe-sha1")]
fn conferir_terminal_em_producao(
    dir: &Path,
    preparar: fn(&Path) -> (PathBuf, PathBuf, i64),
    estado: &str,
    acao: &str,
    chave: Option<&str>,
) -> (PathBuf, i64) {
    let (_cofre, journal, operacao) = preparar(dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let casos: [(&str, Option<bool>); 4] = [
        ("0", None),
        ("0", Some(false)),
        ("1", None),
        ("1", Some(false)),
    ];
    for (trava, confirmar) in casos {
        let replay = replay_vazio(dir);
        let (filho, recebido, mut entrada) = iniciar_com_ambiente(
            dir,
            &[
                ("CARIMBAR_PRODUCAO", trava.to_owned()),
                ("CARIMBAR_REPLAY", replay.display().to_string()),
            ],
        );
        abrir_sessao(&mut entrada, &recebido);
        let mut argumentos = json!({"empresa": CNPJ, "operacao": operacao});
        if let Some(confirmar) = confirmar {
            argumentos["confirmar_producao"] = json!(confirmar);
        }
        let resultado = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "reconciliar_nfe",
            argumentos,
        ));
        conferir_contexto(&resultado, operacao, estado, acao);
        assert_eq!(resultado["chave"], json!(chave), "{resultado}");
        encerrar(filho, entrada, recebido);
        assert_eq!(
            std::fs::read(&journal).expect("journal depois"),
            antes,
            "trava {trava} confirmação {confirmar:?} alterou o journal"
        );
    }
    (journal, operacao)
}

#[cfg(feature = "nfe-sha1")]
fn conferir_matriz_de_producao(
    dir: &Path,
    preparar: fn(&Path) -> (PathBuf, PathBuf, i64),
) -> (PathBuf, i64) {
    let (_cofre, journal, operacao) = preparar(dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let casos: Vec<(&str, Option<bool>)> = vec![
        ("0", None),
        ("0", Some(false)),
        ("0", Some(true)),
        ("1", None),
        ("1", Some(false)),
    ];
    for (trava, confirmar) in casos {
        let replay = replay_vazio(dir);
        let (filho, recebido, mut entrada) = iniciar_com_ambiente(
            dir,
            &[
                ("CARIMBAR_PRODUCAO", trava.to_owned()),
                ("CARIMBAR_REPLAY", replay.display().to_string()),
            ],
        );
        abrir_sessao(&mut entrada, &recebido);
        let mut argumentos = json!({"empresa": CNPJ, "operacao": operacao});
        if let Some(confirmar) = confirmar {
            argumentos["confirmar_producao"] = json!(confirmar);
        }
        let erro = conferir_erro_mcp(
            &chamar_ferramenta(&mut entrada, &recebido, 2, "reconciliar_nfe", argumentos),
            "producao_bloqueada",
        );
        conferir_contexto(&erro["erro"], operacao, "desconhecida", "reconciliar");
        encerrar(filho, entrada, recebido);
        assert_eq!(
            std::fs::read(&journal).expect("journal depois"),
            antes,
            "trava {trava} confirmação {confirmar:?} alterou o journal"
        );
    }
    (journal, operacao)
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_ferramentas_recusam_id_do_outro_tipo_sem_dados() {
    let dir = diretorio();
    let (cofre, journal, operacao) = operacao_nfe_homologacao(&dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    for (id, ferramenta) in [(2_u64, "reconciliar_nfse"), (3, "gerar_danfse")] {
        let erro = conferir_erro_mcp(
            &chamar_ferramenta(
                &mut entrada,
                &recebido,
                id,
                ferramenta,
                json!({"empresa": CNPJ, "operacao": operacao}),
            ),
            "validacao",
        );
        sem_dados_da_operacao(&erro);
    }
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "id de outro tipo não pode transmitir nem escrever"
    );
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (cofre, journal, operacao, _posts) = operacao_nfse(&dir, Vec::new(), false);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    for (id, ferramenta) in [(2_u64, "reconciliar_nfe"), (3, "gerar_danfe_nfe")] {
        let erro = conferir_erro_mcp(
            &chamar_ferramenta(
                &mut entrada,
                &recebido,
                id,
                ferramenta,
                json!({"empresa": CNPJ, "operacao": operacao}),
            ),
            "validacao",
        );
        sem_dados_da_operacao(&erro);
    }
    assert_eq!(std::fs::read(&journal).expect("journal depois"), antes);
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (_cofre, journal, operacao) = operacao_nfse_em_producao(&dir);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_PRODUCAO", "0".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let erro = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "reconciliar_nfe",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&erro);
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "produção sem confirmação não pode transmitir nem escrever"
    );
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_estado_operacao_de_evento_devolve_chave_da_nota() {
    let dir = diretorio();
    let (cofre, journal, operacao) = cancelamento_de_nfe_com_falha(&dir);
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "desconhecida", "reconciliar");
    assert_eq!(estado["chave"], chave_nfe_mcp(), "{estado}");
    assert_eq!(estado["tipo"], "nfe:cancelar", "{estado}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_estado_operacao_de_cancelamento_nfse_devolve_chave_da_nota() {
    let dir = diretorio();
    let (cofre, journal, operacao) = operacao_cancelamento(&dir, true);
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "cancelada", "nenhuma");
    assert_eq!(estado["chave"], chave_reconciliacao(), "{estado}");
    assert_eq!(estado["tipo"], "nfse:cancelar", "{estado}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_tokens_recusados_nao_transmitem() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    ));
    let token = preparada["token"].as_str().expect("token").to_owned();
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let confirmada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    assert_eq!(confirmada["estado"], "autorizada", "{confirmada}");
    let antes = std::fs::read(&journal).expect("journal antes");
    let usado = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            4,
            "confirmar_emissao",
            json!({"token": token}),
        ),
        "conflito",
    );
    sem_dados_da_operacao(&usado);
    assert!(
        usado["erro"]["mensagem"]
            .as_str()
            .is_some_and(|mensagem| mensagem.contains("já usado")),
        "{usado}"
    );
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        5,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "autorizada", "nenhuma");
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "token usado não pode transmitir"
    );
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (_cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) = iniciar_com_ambiente(
        &dir,
        &[
            ("CARIMBAR_MCP_TTL_SEGUNDOS", "0".to_owned()),
            ("CARIMBAR_REPLAY", replay.display().to_string()),
        ],
    );
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    ));
    let token = preparada["token"].as_str().expect("token").to_owned();
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let antes = std::fs::read(&journal).expect("journal antes");
    let vencido = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao",
            json!({"token": token}),
        ),
        "conflito",
    );
    sem_dados_da_operacao(&vencido);
    assert!(
        vencido["erro"]["mensagem"]
            .as_str()
            .is_some_and(|mensagem| mensagem.contains("expirado")),
        "{vencido}"
    );
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "preparada", "confirmar");
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "token vencido não pode transmitir"
    );
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (cofre, journal) = cofre_e_journal(&dir);
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_cancelamento",
        json!({
            "empresa": CNPJ,
            "chave": chave_reconciliacao(),
            "motivo": 1,
            "descricao": "Cancelamento sintetico de teste"
        }),
    ));
    let token = preparado["token"].as_str().expect("token").to_owned();
    let operacao = preparado["operacao"].as_i64().expect("operação");
    let antes = std::fs::read(&journal).expect("journal antes");
    let outro_tipo = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao",
            json!({"token": token}),
        ),
        "uso",
    );
    sem_dados_da_operacao(&outro_tipo);
    let estado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "estado_operacao",
        json!({"empresa": CNPJ, "operacao": operacao}),
    ));
    conferir_contexto(&estado, operacao, "preparada", "confirmar");
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "token de outro tipo não pode transmitir"
    );
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_preparar_de_novo_os_mesmos_dados_devolve_o_mesmo_id() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let primeira = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    ));
    let operacao = primeira["operacao"].as_i64().expect("operação");
    assert_eq!(primeira["acao"], "confirmar", "{primeira}");
    let segunda = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "preparar_emissao",
        json!({"empresa": CNPJ, "dps_xml": dps_xml()}),
    ));
    assert_eq!(segunda["operacao"], operacao, "{segunda}");
    assert_eq!(segunda["estado"], "preparada", "{segunda}");
    assert_eq!(segunda["acao"], "confirmar", "{segunda}");
    let token = segunda["token"].as_str().expect("token");
    assert_ne!(
        token,
        primeira["token"].as_str().expect("token"),
        "{segunda}"
    );
    let confirmada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        4,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    assert_eq!(confirmada["estado"], "autorizada", "{confirmada}");
    conferir_contexto(&confirmada, operacao, "autorizada", "nenhuma");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_confirmar_emissao_cancelada_devolve_o_evento() {
    let relogio = "1794142800";
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some(relogio), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let token = preparada["token"].as_str().expect("token").to_owned();
    let confirmada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    assert_eq!(confirmada["estado"], "autorizada", "{confirmada}");
    let chave = confirmada["chave"].as_str().expect("chave").to_owned();
    assert_eq!(chave, chave_nfse(), "{confirmada}");
    encerrar(filho, entrada, recebido);

    let evento = evento_registrado(&chave);
    let executor = ExecutorFalso::com(vec![resposta_simulada(
        200,
        corpo_evento_reconciliacao(&evento),
    )]);
    {
        let mut emissor = emissor_de(&cofre, &journal, &executor)
            .com_relogio(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_142_800));
        let cancelamento = EventoCancelamento {
            ambiente: TpAmb::Homologacao,
            chave: ChaveNfse::parse(&chave, TpAmb::Homologacao).expect("chave"),
            autor: InscricaoFederal::parse(CNPJ).expect("autor"),
            ver_aplic: "carimbar-teste".to_owned(),
            dh_evento: DataHoraFiscal::parse("2026-11-09T10:00:00-03:00").expect("dhEvento"),
            motivo: MotivoCancelamento::ErroEmissao,
            descricao: "Cancelamento sintetico de teste".to_owned(),
        };
        let id = emissor
            .preparar_cancelamento(&cancelamento)
            .expect("prepara cancelamento")
            .id();
        let cancelada = emissor.confirmar_cancelamento(id).expect("confirma");
        let carimbar::ResultadoNfse::Cancelada { xml_evento, .. } = cancelada else {
            panic!("cancelamento sintético não registrado");
        };
        assert_eq!(xml_evento, evento);
    }

    std::fs::write(&replay, json!({"respostas": []}).to_string()).expect("replay vazio");
    let (filho, recebido, mut entrada) =
        iniciar_com(&cofre, &journal, Some(relogio), Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let reaberta = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    assert_eq!(reaberta["operacao"], operacao, "{reaberta}");
    assert_eq!(reaberta["estado"], "cancelada", "{reaberta}");
    assert_eq!(reaberta["acao"], "nenhuma", "{reaberta}");
    let token = reaberta["token"].as_str().expect("token").to_owned();
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    assert_eq!(resultado["estado"], "cancelada", "{resultado}");
    assert_eq!(resultado["xml_evento"], evento, "{resultado}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_confirmar_cancelamento_sem_resposta_devolve_chave_da_nota() {
    let dir = diretorio();
    let (cofre, journal) = cofre_e_journal(&dir);
    let replay = dir.join("replay.json");
    std::fs::write(
        &replay,
        json!({"respostas": [{"status": 500, "corpo": "{}"}, {"status": 500, "corpo": "{}"}]})
            .to_string(),
    )
    .expect("replay de envio");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_cancelamento",
        json!({
            "empresa": CNPJ,
            "chave": chave_reconciliacao(),
            "motivo": 1,
            "descricao": "Cancelamento sintetico de teste"
        }),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let token = preparada["token"].as_str().expect("token").to_owned();
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_cancelamento",
        json!({"token": token}),
    ));
    assert_eq!(resultado["estado"], "desconhecida", "{resultado}");
    conferir_contexto(&resultado, operacao, "desconhecida", "reconciliar");
    assert_eq!(resultado["chave"], chave_reconciliacao(), "{resultado}");
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_confirmar_emissao_nfe_nao_repete_apos_429_e_656() {
    let chave = chave_nfe_mcp();
    let autorizada = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo>{}</retEnviNFe>"#,
        protocolo_nfe_mcp(Some(&chave), Some("135260000000001"), "100", "Autorizado")
    );
    let consumo_indevido = r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>656</cStat><xMotivo>Consumo Indevido</xMotivo></retEnviNFe>"#;
    let casos: Vec<(&str, u16, &str, bool)> = vec![
        ("429", 429, "{}", true),
        ("656", 200, consumo_indevido, false),
    ];
    for (rotulo, status, corpo, erro) in casos {
        let dir = diretorio();
        let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
        let replay = dir.join("replay.json");
        std::fs::write(
            &replay,
            json!({"respostas": [
                {"url_contem": "nfeautorizacao4", "status": status, "corpo": corpo},
                {"url_contem": "nfeautorizacao4", "status": 200, "corpo": autorizada}
            ]})
            .to_string(),
        )
        .expect("replay");
        let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
        abrir_sessao(&mut entrada, &recebido);
        let (preparada, token) =
            preparar_emissao_nfe_mcp(&mut entrada, &recebido, 2, &nfe_xml_mcp(&chave));
        let operacao = preparada["operacao"].as_i64().expect("operação");
        let resposta = chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao_nfe",
            json!({"token": token}),
        );
        if erro {
            let erro = erro_ferramenta_json(&resposta);
            assert_eq!(erro["erro"]["codigo"], "transporte", "{rotulo}: {erro}");
            conferir_contexto(&erro["erro"], operacao, "desconhecida", "reconciliar");
        } else {
            let resultado = conteudo_json(&resposta);
            assert_eq!(resultado["estado"], "desconhecida", "{rotulo}: {resultado}");
            assert!(
                resultado["detalhe"]
                    .as_str()
                    .is_some_and(|detalhe| detalhe.contains("656")),
                "{rotulo}: {resultado}"
            );
        }
        let estado = conteudo_json(&chamar_ferramenta(
            &mut entrada,
            &recebido,
            4,
            "estado_operacao",
            json!({"empresa": CNPJ, "operacao": operacao}),
        ));
        conferir_contexto(&estado, operacao, "desconhecida", "reconciliar");
        encerrar(filho, entrada, recebido);
    }
}

#[test]
fn mcp_gerar_danfse_nao_cadastra_empresa_desconhecida() {
    let dir = diretorio();
    let (cofre, journal, operacao, _posts) = operacao_nfse(&dir, Vec::new(), false);
    empresa_com_certificado_proprio(&dir, &cofre);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let erro = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "gerar_danfse",
            json!({"empresa": CNPJ_OUTRO, "operacao": operacao}),
        ),
        "validacao",
    );
    sem_dados_da_operacao(&erro);
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "empresa nunca cadastrada não pode entrar no journal"
    );
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_danfe_e_reconciliacao_de_nfe_nao_cadastram_empresa_desconhecida() {
    let dir = diretorio();
    let (cofre, journal, operacao) = operacao_nfe_homologacao(&dir);
    empresa_com_certificado_proprio(&dir, &cofre);
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    for (id, ferramenta) in [(2_u64, "gerar_danfe_nfe"), (3, "reconciliar_nfe")] {
        let erro = conferir_erro_mcp(
            &chamar_ferramenta(
                &mut entrada,
                &recebido,
                id,
                ferramenta,
                json!({"empresa": CNPJ_OUTRO, "operacao": operacao}),
            ),
            "validacao",
        );
        sem_dados_da_operacao(&erro);
    }
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "empresa nunca cadastrada não pode entrar no journal"
    );
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_id_aceito_sobrevive_a_falha_de_leitura_do_contexto() {
    let dir = diretorio();
    let (cofre, journal) = cofre_e_journal(&dir);
    empresa_com_certificado_proprio(&dir, &cofre);
    let outra = Cnpj::parse(CNPJ_OUTRO).expect("CNPJ outro");
    let operacao = {
        let mut journal = Journal::abrir(&journal).expect("journal");
        journal
            .criar(
                &outra,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfse,
                &chave_reconciliacao(),
                &"0".repeat(64),
                &dps_xml(),
            )
            .expect("operação sem empresa no journal")
            .0
            .id
    };
    let antes = std::fs::read(&journal).expect("journal antes");
    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let erro = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            2,
            "reconciliar_nfse",
            json!({"empresa": CNPJ_OUTRO, "operacao": operacao}),
        ),
        "perfil_incompleto",
    );
    assert_eq!(erro["erro"]["operacao"], operacao, "{erro}");
    for campo in ["estado", "chave", "acao"] {
        assert!(
            !erro["erro"]
                .as_object()
                .expect("erro objeto")
                .contains_key(campo),
            "{campo} em {erro}"
        );
    }
    assert_eq!(
        std::fs::read(&journal).expect("journal depois"),
        antes,
        "a leitura do contexto não pode escrever"
    );
    encerrar(filho, entrada, recebido);
}

#[cfg(feature = "nfe-sha1")]
fn quebrar_leitura_do_contexto(journal: &Path) {
    let saida = Command::new("sqlite3")
        .arg(journal)
        .arg(
            "CREATE TRIGGER quebra_empresas AFTER UPDATE OF estado ON operacoes WHEN NEW.estado IN ('autorizada', 'rejeitada', 'desconhecida', 'cancelada') BEGIN UPDATE empresas SET cnpj = cnpj || '-ilegivel'; END",
        )
        .output()
        .expect("sqlite3 disponível");
    assert!(
        saida.status.success(),
        "sqlite3: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn mcp_contexto_ilegivel_depois_da_confirmacao_preserva_o_id() {
    let dir = diretorio();
    let (cofre, journal) = preparar_cofre_nfe_mcp(&dir);
    let chave = chave_nfe_mcp();
    quebrar_leitura_do_contexto(&journal);
    let replay = replay_com(&dir, "replay-429.json", "nfeautorizacao4", 429, "{}");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let (preparada, token) =
        preparar_emissao_nfe_mcp(&mut entrada, &recebido, 2, &nfe_xml_mcp(&chave));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let erro = conferir_erro_mcp(
        &chamar_ferramenta(
            &mut entrada,
            &recebido,
            3,
            "confirmar_emissao_nfe",
            json!({"token": token}),
        ),
        "transporte",
    );
    assert_eq!(erro["erro"]["operacao"], operacao, "{erro}");
    for campo in ["estado", "chave", "acao"] {
        assert!(
            !erro["erro"]
                .as_object()
                .expect("erro objeto")
                .contains_key(campo),
            "{campo} em {erro}"
        );
    }
    encerrar(filho, entrada, recebido);

    let dir = diretorio();
    let (cofre, journal) = cofre_e_journal(&dir);
    quebrar_leitura_do_contexto(&journal);
    let replay = dir.join("replay.json");
    std::fs::write(
        &replay,
        json!({"respostas": [{"status": 500, "corpo": "{}"}, {"status": 500, "corpo": "{}"}]})
            .to_string(),
    )
    .expect("replay de envio");
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_cancelamento",
        json!({
            "empresa": CNPJ,
            "chave": chave_reconciliacao(),
            "motivo": 1,
            "descricao": "Cancelamento sintetico de teste"
        }),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    let token = preparada["token"].as_str().expect("token").to_owned();
    let resposta = chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_cancelamento",
        json!({"token": token}),
    );
    let devolvido = if resposta["result"]["isError"] == json!(true) {
        erro_ferramenta_json(&resposta)["erro"]["operacao"].clone()
    } else {
        conteudo_json(&resposta)["operacao"].clone()
    };
    assert_eq!(devolvido, json!(operacao), "{resposta}");
    encerrar(filho, entrada, recebido);
}

#[test]
fn mcp_confirmar_emissao_de_pendencia_enviada_nao_transmite() {
    let dir = diretorio();
    let (cofre, journal, replay) = preparar_cofre_pedido(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let preparada = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    let operacao = preparada["operacao"].as_i64().expect("operação");
    encerrar(filho, entrada, recebido);

    {
        let mut journal = Journal::abrir(&journal).expect("journal");
        let xml = journal.operacao(operacao).expect("operação").xml_preparado;
        assert!(
            journal
                .reivindicar_envio(operacao, &xml)
                .expect("reivindica"),
            "a operação preparada precisa passar a enviada"
        );
    }

    let replay = replay_vazio(&dir);
    let (filho, recebido, mut entrada) = iniciar_com(&cofre, &journal, None, Some(&replay));
    abrir_sessao(&mut entrada, &recebido);
    let repetida = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        2,
        "preparar_emissao",
        json!({"empresa": CNPJ, "pedido": pedido_equivalencia()}),
    ));
    assert_eq!(repetida["operacao"], operacao, "{repetida}");
    conferir_contexto(&repetida, operacao, "enviada", "reconciliar");
    let token = repetida["token"].as_str().expect("token").to_owned();
    let resultado = conteudo_json(&chamar_ferramenta(
        &mut entrada,
        &recebido,
        3,
        "confirmar_emissao",
        json!({"token": token}),
    ));
    conferir_contexto(&resultado, operacao, "desconhecida", "reconciliar");
    assert_eq!(resultado["detalhe"], "operação já enviada", "{resultado}");
    encerrar(filho, entrada, recebido);
}
