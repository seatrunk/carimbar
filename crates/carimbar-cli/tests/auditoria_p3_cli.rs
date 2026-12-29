//! Testes de integração da telemetria `tracing` na CLI (rodada P3).

use std::process::Command;

use carimbar_cli::telemetria;

#[test]
fn telemetria_analisa_niveis_e_cli_mantem_stdout_limpo_com_carimbar_log() {
    assert!(telemetria::analisar_nivel("debug").is_some());
    assert!(telemetria::analisar_nivel("off").is_none());

    let saida = Command::new(env!("CARGO_BIN_EXE_carimbar"))
        .arg("--version")
        .env("CARIMBAR_LOG", "debug")
        .env_remove("RUST_LOG")
        .output()
        .expect("executa carimbar --version");
    assert!(saida.status.success());
    let stdout = String::from_utf8_lossy(&saida.stdout);
    let stderr = String::from_utf8_lossy(&saida.stderr);
    assert!(stdout.contains("carimbar "));
    assert!(!stdout.contains("[DEBUG]"));
    assert!(
        stderr.contains("[DEBUG]") && stderr.contains("telemetria ativada"),
        "stderr inesperado: {stderr}"
    );

    let silencioso = Command::new(env!("CARGO_BIN_EXE_carimbar"))
        .arg("--version")
        .env_remove("CARIMBAR_LOG")
        .env_remove("RUST_LOG")
        .output()
        .expect("executa sem log");
    assert!(silencioso.status.success());
    let stderr_silencioso = String::from_utf8_lossy(&silencioso.stderr);
    assert!(!stderr_silencioso.contains("[DEBUG]"));
}
