//! Testes de integração do relatório de diagnóstico.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use aes_gcm::aead::{Aead, Nonce as AeadNonce, Payload};
use aes_gcm::{Aes256Gcm, KeyInit};
use carimbar::KillSwitchFixo;
use carimbar::cert::CertificadoA1;
use carimbar::diagnostico::{
    CHAVE_ADN, CHAVE_AMBIENTE, CHAVE_CERTIFICADO, CHAVE_COFRE, CHAVE_CONVENIO, CHAVE_PERFIL,
    CHAVE_SEFIN, Diagnostico, StatusVerificacao, avaliar_certificado,
};
use carimbar::types::{Cnpj, TpAmb};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional, PerfilEmpresa, ProvedorKek, RegimeEspecialTributacao,
};
use rusqlite::Connection;
use serde_json::Value;

const CNPJ: &str = "00000001000136";
const SENHA: &str = "senha-sintetica-123";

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

fn pfx_sintetico(dir: &Path) -> Vec<u8> {
    std::fs::create_dir_all(dir).expect("cria diretório temporário");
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
        "/CN=EMPRESA SINTETICA LIMITES",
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
    std::fs::read(pfx).expect("lê pfx")
}

#[test]
fn diagnostico_expoe_acao_pergunta_e_dados_necessarios() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
    diagnostico.falha_cofre = Some("cofre ausente".to_owned());

    let relatorio = diagnostico.executar();

    assert!(!relatorio.ok);
    assert_eq!(
        relatorio.status(CHAVE_PERFIL),
        Some(StatusVerificacao::NaoVerificado)
    );
    assert!(relatorio.falhou(CHAVE_PERFIL));
    assert!(!relatorio.falhou(CHAVE_AMBIENTE));
    assert!(!relatorio.falhou("inexistente"));
    assert!(!relatorio.passou(CHAVE_PERFIL));
    assert_eq!(StatusVerificacao::NaoVerificado.as_str(), "nao_verificado");
    assert_eq!(
        StatusVerificacao::NaoVerificado.to_string(),
        "nao_verificado"
    );
    let cofre = relatorio.verificacao(CHAVE_COFRE).expect("cofre");
    assert!(!cofre.sucesso());
    assert!(!cofre.nao_verificado());
    assert_eq!(cofre.status, StatusVerificacao::Falha);
    assert_eq!(cofre.acao.as_deref(), Some("carimbar init"));
    assert_eq!(cofre.pergunta, None);
    assert!(cofre.dados_necessarios.is_empty());

    let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
    assert!(perfil.nao_verificado());
    assert_eq!(perfil.acao.as_deref(), Some("carimbar init"));
    assert_eq!(perfil.pergunta, None);
    assert!(perfil.dados_necessarios.is_empty());

    let certificado = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("certificado");
    assert!(certificado.nao_verificado());
    assert_eq!(certificado.acao.as_deref(), Some("carimbar init"));
    let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
    assert!(ambiente.sucesso());
    assert_eq!(ambiente.acao, None);
    assert_eq!(ambiente.pergunta, None);

    let valor: Value = serde_json::to_value(&relatorio).expect("serializa relatório");
    let itens = valor["verificacoes"].as_array().expect("lista");
    assert_eq!(itens.len(), 7);
    for item in itens {
        assert!(item.get("acao").is_some(), "{item}");
        assert!(item.get("pergunta").is_some(), "{item}");
        assert!(item.get("dados_necessarios").is_some(), "{item}");
        assert!(item["dados_necessarios"].is_array(), "{item}");
    }
    assert_eq!(itens[1]["status"], "nao_verificado");

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diagnostico-limites");
    let pfx = pfx_sintetico(&dir);
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &empresa).expect("A1 sintético");
    let no_inicio = avaliar_certificado(&certificado, "a1", &empresa, certificado.valido_desde());
    assert!(no_inicio.sucesso(), "{no_inicio:?}");
    let no_fim = avaliar_certificado(&certificado, "a1", &empresa, certificado.valido_ate());
    assert!(no_fim.sucesso(), "{no_fim:?}");
    let antes = certificado.valido_desde() - Duration::from_secs(1);
    assert!(!avaliar_certificado(&certificado, "a1", &empresa, antes).sucesso());
    let depois = certificado.valido_ate() + Duration::from_secs(1);
    assert!(!avaliar_certificado(&certificado, "a1", &empresa, depois).sucesso());
}

fn perfil_valido() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica".to_owned(),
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

fn gravar_perfil_bruto(caminho: &Path, kek_bytes: [u8; 32], json: &str) {
    let conn = Connection::open(caminho).expect("sqlite");
    let (dek_selada, versao): (Vec<u8>, i64) = conn
        .query_row(
            "SELECT dek_selada, dek_versao FROM empresas WHERE cnpj = ?1",
            [CNPJ],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("dek da empresa");
    let versao = u32::try_from(versao).expect("versao");
    let kek = ChaveMestra::de_bytes(kek_bytes);
    let aad_dek = format!("carimbar-vault/v1/dek/{CNPJ}/{versao}");
    let dek = kek
        .abrir(&dek_selada, aad_dek.as_bytes())
        .expect("abre dek");
    let cifra = Aes256Gcm::new_from_slice(dek.as_slice()).expect("cifra");
    let nonce = [3_u8; 12];
    let nonce_ref = AeadNonce::<Aes256Gcm>::try_from(&nonce[..]).expect("nonce");
    let aad_perfil = format!("carimbar-vault/v1/perfil/{CNPJ}/{versao}");
    let cifrado = cifra
        .encrypt(
            &nonce_ref,
            Payload {
                msg: json.as_bytes(),
                aad: aad_perfil.as_bytes(),
            },
        )
        .expect("cifra perfil");
    let mut selado = nonce.to_vec();
    selado.extend_from_slice(&cifrado);
    conn.execute(
        "UPDATE perfis SET perfil_selado = ?1 WHERE empresa = ?2",
        rusqlite::params![selado, CNPJ],
    )
    .expect("grava perfil bruto");
}

fn cofre_com_perfil_bruto(nome: &str, json: &str) -> Cofre {
    let caminho = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("diagnostico-{nome}.db"));
    let _ = std::fs::remove_file(&caminho);
    let _ = std::fs::remove_file(format!("{}-wal", caminho.display()));
    let _ = std::fs::remove_file(format!("{}-shm", caminho.display()));
    let kek_bytes = [8_u8; 32];
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    {
        let mut cofre =
            Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes(kek_bytes))).expect("cofre");
        cofre
            .configurar_empresa(&empresa, &perfil_valido())
            .expect("perfil valido");
    }
    gravar_perfil_bruto(&caminho, kek_bytes, json);
    Cofre::abrir(&caminho, Box::new(ChaveMestra::de_bytes(kek_bytes))).expect("reabre cofre")
}

#[test]
fn perfil_invalido_gravado_lista_todos_os_campos_invalidos() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let bruto = r#"{
        "razao_social": "Empresa Sintetica",
        "inscricao_municipal": "12345",
        "email": "invalido",
        "municipio": "3550308",
        "op_simp_nac": 2,
        "reg_ap_trib_sn": null,
        "reg_esp_trib": 0,
        "p_tot_trib_sn": "99.99",
        "serie_padrao": 0,
        "servico_padrao": null
    }"#;
    let cofre = cofre_com_perfil_bruto("perfil-multiplos", bruto);
    assert!(cofre.perfil(&empresa).is_err());
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
    diagnostico.cofre = Some(&cofre);
    let relatorio = diagnostico.executar();
    let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
    assert_eq!(perfil.status, StatusVerificacao::Falha);
    assert_eq!(
        perfil.dados_necessarios,
        vec!["email", "p_tot_trib_sn", "serie_dps"]
    );
    assert!(!perfil.dados_necessarios.contains(&"op_simp_nac"));
    assert!(perfil.detalhe.contains("perfil fiscal inválido"));
    let acao = perfil.acao.as_deref().expect("ação");
    assert!(acao.contains("--inscricao-municipal \"12345\""), "{acao}");
    assert!(acao.contains("--email \"<email>\""), "{acao}");
    assert!(acao.contains("--serie <serie_dps>"), "{acao}");
    assert!(!acao.contains("--reg-ap-trib-sn"), "{acao}");
}

#[test]
fn perfil_me_epp_invalido_preserva_opcionais_e_condicionais() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let bruto = r#"{
        "razao_social": "Empresa ME",
        "inscricao_municipal": "98765",
        "email": "invalido",
        "municipio": "3550308",
        "op_simp_nac": 3,
        "reg_ap_trib_sn": 2,
        "reg_esp_trib": 5,
        "p_tot_trib_sn": "7.50",
        "serie_padrao": 7,
        "servico_padrao": {"codigo": "010101", "descricao": "Consultoria"}
    }"#;
    let cofre = cofre_com_perfil_bruto("perfil-meepp", bruto);
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
    diagnostico.cofre = Some(&cofre);
    let relatorio = diagnostico.executar();
    let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
    assert_eq!(perfil.status, StatusVerificacao::Falha);
    assert_eq!(perfil.dados_necessarios, vec!["email"]);
    let acao = perfil.acao.as_deref().expect("ação");
    assert!(acao.contains("--inscricao-municipal \"98765\""), "{acao}");
    assert!(acao.contains("--email \"<email>\""), "{acao}");
    assert!(acao.contains("--reg-ap-trib-sn 2"), "{acao}");
    assert!(acao.contains("--p-tot-trib-sn \"7.50\""), "{acao}");
    assert!(acao.contains("--reg-esp-trib 5"), "{acao}");
    assert!(acao.contains("--serie 7"), "{acao}");
    assert!(acao.contains("--servico-codigo 010101"), "{acao}");
    assert!(
        acao.contains("--servico-descricao \"Consultoria\""),
        "{acao}"
    );
}

#[test]
fn dependencias_falhas_ficam_nao_verificadas_apontando_item() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([9; 32]))).expect("cofre");
    cofre
        .configurar_empresa(&empresa, &perfil_valido())
        .expect("perfil");
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
    diagnostico.cofre = Some(&cofre);
    let relatorio = diagnostico.executar();
    let certificado = relatorio.verificacao(CHAVE_CERTIFICADO).expect("cert");
    assert_eq!(certificado.status, StatusVerificacao::Falha);
    let acao_cert = certificado.acao.as_deref().expect("ação cert");
    assert!(acao_cert.contains("a1-principal"), "{acao_cert}");
    for chave in [CHAVE_SEFIN, CHAVE_ADN, CHAVE_CONVENIO] {
        let item = relatorio.verificacao(chave).expect("dependente");
        assert_eq!(item.status, StatusVerificacao::NaoVerificado, "{chave}");
        assert_eq!(item.acao.as_deref(), Some(acao_cert), "{chave}");
    }
}

#[test]
fn convenio_sem_perfil_fica_nao_verificado_apontando_perfil() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diagnostico-convenio-sem-perfil");
    let pfx = pfx_sintetico(&dir);
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([9; 32]))).expect("cofre");
    cofre
        .importar_para_diagnostico(&empresa, "a1", &pfx, SENHA)
        .expect("importa pfx");
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
    diagnostico.cofre = Some(&cofre);
    let relatorio = diagnostico.executar();
    let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
    assert_eq!(perfil.status, StatusVerificacao::Falha);
    let convenio = relatorio.verificacao(CHAVE_CONVENIO).expect("convênio");
    assert_eq!(convenio.status, StatusVerificacao::NaoVerificado);
    assert_eq!(convenio.acao, perfil.acao);
    assert_eq!(convenio.detalhe, perfil.detalhe);
    let acao = convenio.acao.as_deref().expect("ação");
    assert!(acao.contains("empresa configurar"), "{acao}");
}

#[test]
fn avaliar_certificado_substituicao_orienta_selecao_com_flag_certificado() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let outro = Cnpj::parse("11222333000181").expect("outro CNPJ");
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diagnostico-substituicao-cert");
    let pfx = pfx_sintetico(&dir);
    let cert = CertificadoA1::abrir(&pfx, SENHA, &empresa).expect("A1 sintético");

    let v_titular = avaliar_certificado(&cert, "a1-antigo", &outro, cert.valido_desde());
    assert!(
        v_titular
            .acao
            .as_deref()
            .expect("acao titular")
            .contains("--certificado a1-principal")
    );
    let antes = cert.valido_desde() - Duration::from_secs(1);
    let v_antes = avaliar_certificado(&cert, "a1-antigo", &empresa, antes);
    assert!(
        v_antes
            .acao
            .as_deref()
            .expect("acao antes")
            .contains("--certificado a1-principal")
    );
    let depois = cert.valido_ate() + Duration::from_secs(1);
    let v_vencido = avaliar_certificado(&cert, "a1-antigo", &empresa, depois);
    assert!(
        v_vencido
            .acao
            .as_deref()
            .expect("acao vencido")
            .contains("--certificado a1-principal")
    );
}

#[test]
fn diagnostico_ambiente_indeterminado_quoting_e_bootstrap_journal_corrompido() {
    use carimbar::bootstrap::{AmbienteVars, Bootstrap, Opcoes};
    use carimbar::diagnostico::CHAVES_DIAGNOSTICO;
    use carimbar::vault::ChaveiroMemoria;

    assert_eq!(CHAVES_DIAGNOSTICO.len(), 7);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ sintético");
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Producao, &kill, UNIX_EPOCH);
    diagnostico.falha_ambiente = Some("journal corrompido".to_owned());
    diagnostico.cofre_caminho = Some("/tmp/meu cofre \"1\"/$HOME/cofre.db".to_owned());
    diagnostico.journal_caminho = Some("/tmp/meu journal `x`/journal.db".to_owned());

    let relatorio = diagnostico.executar();
    assert_eq!(relatorio.ambiente, "indeterminado");
    let acao_cofre = relatorio
        .verificacao(CHAVE_COFRE)
        .and_then(|v| v.acao.as_deref())
        .expect("acao cofre");
    assert!(
        acao_cofre.contains("--cofre \"/tmp/meu cofre \\\"1\\\"/\\$HOME/cofre.db\""),
        "{acao_cofre}"
    );
    assert!(
        acao_cofre.contains("--journal \"/tmp/meu journal \\`x\\`/journal.db\""),
        "{acao_cofre}"
    );

    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("diagnostico-bootstrap-corrompido");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let journal = dir.join("journal.db");
    std::fs::write(&journal, b"nao-e-sqlite-valido").expect("grava corrompido");
    let chaveiro = ChaveiroMemoria::default();
    let bootstrap = Bootstrap::novo(
        Opcoes {
            journal: Some(journal),
            ..Opcoes::default()
        },
        AmbienteVars::default(),
        &chaveiro,
    );
    let erro = bootstrap.abrir_journal_leitura().expect_err("corrompido");
    let (amb, falha) = bootstrap.ambiente_para_diagnostico(Err(&erro.to_string()), &empresa);
    assert_eq!(amb, TpAmb::Producao);
    assert!(falha.is_some());
}
