//! Testes de integração do relatório de diagnóstico.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, UNIX_EPOCH};

use carimbar::cert::CertificadoA1;
use carimbar::diagnostico::{
    CHAVE_AMBIENTE, CHAVE_CERTIFICADO, CHAVE_COFRE, CHAVE_PERFIL, Diagnostico, StatusVerificacao,
    avaliar_certificado,
};
use carimbar::emissor::KillSwitchFixo;
use carimbar::types::{Cnpj, TpAmb};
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
