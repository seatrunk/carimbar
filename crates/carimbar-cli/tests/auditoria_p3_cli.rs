//! Testes de integração da telemetria `tracing` na CLI e MCP (rodada P3).

use std::path::PathBuf;
use std::process::Command;

use carimbar::bootstrap::AmbienteVars;
use carimbar::vault::ChaveiroMemoria;
use carimbar_cli::cli;

#[test]
fn telemetria_analisa_niveis_e_cli_mantem_stdout_limpo_com_carimbar_log() {
    use carimbar_cli::telemetria;
    assert!(telemetria::analisar_nivel("debug").is_some());
    assert!(telemetria::analisar_nivel("off").is_none());
    let _ = telemetria::nivel_do_ambiente();
    telemetria::inicializar_do_ambiente();

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("auditoria-p3-cli");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let cofre = dir.join("cofre.db");
    let journal = dir.join("journal.db");

    // Executa CLI em processo para validar stdout JSON limpo e filtro de nível em stderr
    let debug = Command::new(env!("CARGO_BIN_EXE_carimbar"))
        .args([
            "diagnostico",
            "--empresa",
            "00000001000136",
            "--cofre",
            cofre.to_str().expect("cofre"),
            "--journal",
            journal.to_str().expect("journal"),
            "--json",
        ])
        .env("CARIMBAR_LOG", "debug")
        .env_remove("RUST_LOG")
        .output()
        .expect("executa carimbar diagnostico debug");
    let stdout_debug = String::from_utf8_lossy(&debug.stdout);
    let stderr_debug = String::from_utf8_lossy(&debug.stderr);
    assert!(
        serde_json::from_str::<serde_json::Value>(&stdout_debug).is_ok(),
        "stdout deve ser JSON válido mesmo com CARIMBAR_LOG=debug: {stdout_debug}"
    );
    assert!(!stdout_debug.contains("telemetria ativada"));
    assert!(
        stderr_debug.contains("DEBUG") && stderr_debug.contains("telemetria ativada"),
        "stderr esperado com DEBUG: {stderr_debug}"
    );

    // Em nível info, evento debug (`telemetria ativada`) não deve ser emitido
    let info = Command::new(env!("CARGO_BIN_EXE_carimbar"))
        .args([
            "diagnostico",
            "--empresa",
            "00000001000136",
            "--cofre",
            cofre.to_str().expect("cofre"),
            "--journal",
            journal.to_str().expect("journal"),
            "--json",
        ])
        .env("CARIMBAR_LOG", "info")
        .env_remove("RUST_LOG")
        .output()
        .expect("executa carimbar diagnostico info");
    let stderr_info = String::from_utf8_lossy(&info.stderr);
    assert!(
        !stderr_info.contains("telemetria ativada"),
        "evento debug não pode vazar em CARIMBAR_LOG=info: {stderr_info}"
    );

    // Exercita diretamente executar_com_ambiente e ServidorCarimbar::novo
    let chaveiro = ChaveiroMemoria::novo();
    let _ = cli::executar_com_ambiente(
        [
            "carimbar",
            "diagnostico",
            "--empresa",
            "00000001000136",
            "--cofre",
            cofre.to_str().expect("cofre"),
            "--journal",
            journal.to_str().expect("journal"),
        ],
        AmbienteVars::default(),
        &chaveiro,
    );

    #[cfg(feature = "mcp")]
    {
        let cfg = carimbar_cli::mcp::Config::de_ambiente().expect("cfg mcp");
        let _srv = carimbar_cli::mcp::ServidorCarimbar::novo(cfg);
    }
}
