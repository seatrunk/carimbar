//! Testes de integração dos endurecimentos de CLI e MCP das issues #106 e #123.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use carimbar::bootstrap::AmbienteVars;
use carimbar::vault::ChaveiroMemoria;

const CNPJ: &str = "00000001000136";

fn dir_teste(nome: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "endurecimento-cli-mcp-{nome}-{}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

#[test]
fn cli_diagnostico_reprova_ambiente_quando_journal_corrompido() {
    let dir = dir_teste("cli-diag-corrompido");
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");
    fs::write(&journal, b"nao-e-sqlite-valido").expect("grava journal corrompido");

    let chaveiro = ChaveiroMemoria::default();
    let err = carimbar_cli::cli::executar_com_ambiente(
        [
            "carimbar",
            "--cofre",
            cofre.to_str().expect("utf8"),
            "--journal",
            journal.to_str().expect("utf8"),
            "--empresa",
            CNPJ,
            "--json",
            "diagnostico",
        ],
        AmbienteVars::default(),
        &chaveiro,
    )
    .expect_err("diagnóstico deve reprovar com journal corrompido");
    assert!(
        err.to_string().contains("ambiente"),
        "esperava falha na chave ambiente, veio: {err}"
    );

    let err_forcado = carimbar_cli::cli::executar_com_ambiente(
        [
            "carimbar",
            "--cofre",
            cofre.to_str().expect("utf8"),
            "--journal",
            journal.to_str().expect("utf8"),
            "--empresa",
            CNPJ,
            "--json",
            "diagnostico",
            "--ambiente",
            "homologacao",
        ],
        AmbienteVars::default(),
        &chaveiro,
    )
    .expect_err("cofre ausente ainda reprova");
    assert!(
        !err_forcado.to_string().contains("ambiente"),
        "--ambiente explícito não pode reprovar ambiente: {err_forcado}"
    );
}

#[cfg(all(feature = "mcp", debug_assertions))]
#[test]
fn mcp_diagnostico_com_journal_corrompido_e_cobertura_confirmacao() {
    use std::sync::Arc;
    use std::time::Duration;

    let dir = dir_teste("mcp-diag-corrompido");
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");
    fs::write(&journal, b"nao-e-sqlite-valido").expect("grava journal corrompido");

    let cfg = carimbar_cli::mcp::Config {
        cofre,
        journal,
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: None,
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = carimbar_cli::mcp::ServidorCarimbar::novo(cfg);
    let relatorio = carimbar_cli::mcp::diagnosticar_relatorio(&servidor, CNPJ).expect("relatorio");
    assert_eq!(relatorio["ambiente"], "indeterminado", "{relatorio}");
    let ambiente = relatorio["verificacoes"]
        .as_array()
        .expect("verificacoes")
        .iter()
        .find(|item| item["chave"] == "ambiente")
        .expect("chave ambiente");
    assert_eq!(ambiente["status"], "falha", "{ambiente}");

    let codigos = carimbar_cli::mcp::cobertura_erros(&servidor);
    assert!(!codigos.is_empty());
}

#[cfg(all(feature = "mcp", feature = "nfe-sha1", debug_assertions))]
#[test]
fn mcp_diagnostico_corrompido_e_cobertura_confirmacao_nfe() {
    use std::sync::Arc;
    use std::time::Duration;

    let dir = dir_teste("mcp-diag-corrompido-nfe");
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");
    fs::write(&journal, b"nao-e-sqlite-valido").expect("grava journal corrompido");

    let cfg = carimbar_cli::mcp::Config {
        cofre,
        journal,
        kek: Some([9; 32]),
        raizes: None,
        certificado: None,
        replay: None,
        ttl_preparacao: Duration::from_secs(60),
        kill_switch: Arc::new(carimbar::KillSwitchFixo(true)),
        relogio: None,
        urls_sonda: carimbar::diagnostico::UrlsSonda::default(),
    };
    let servidor = carimbar_cli::mcp::ServidorCarimbar::novo(cfg);
    let relatorio = carimbar_cli::mcp::diagnosticar_relatorio(&servidor, CNPJ).expect("relatorio");
    assert_eq!(relatorio["ambiente"], "indeterminado", "{relatorio}");

    let codigos = carimbar_cli::mcp::cobertura_erros_nfe(&servidor);
    assert!(!codigos.is_empty());
}
