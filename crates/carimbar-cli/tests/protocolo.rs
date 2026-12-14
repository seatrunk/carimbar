//! Teste de protocolo MCP sobre stdio: initialize, tools/list e disciplina de stdout.

use carimbar::Journal;
use carimbar::nfse::comprimir_b64;
use carimbar::types::{Cnpj, Decimal, TpAmb};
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
    r#"<verAplic>carimbar-0.0.4</verAplic>"#,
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
