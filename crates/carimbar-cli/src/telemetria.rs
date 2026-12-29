//! Inicialização de telemetria (`tracing`) em `stderr`.
//!
//! Ativada apenas quando `CARIMBAR_LOG` ou `RUST_LOG` está definido. Toda saída
//! vai para `stderr`, preservando `stdout` intacto para `--json` na CLI e para
//! o protocolo JSON-RPC stdio do `carimbar-mcp`.

use tracing::Level;

/// Analisa um nível textual (`error`, `warn`, `info`, `debug`, `trace`, `off`).
///
/// Valores vazios ou `off` retornam `None` (telemetria desativada).
pub fn analisar_nivel(valor: &str) -> Option<Level> {
    let primeiro = valor
        .trim()
        .split(',')
        .next()
        .unwrap_or_default()
        .rsplit('=')
        .next()
        .unwrap_or_default()
        .trim();
    if primeiro.eq_ignore_ascii_case("error") {
        Some(Level::ERROR)
    } else if primeiro.eq_ignore_ascii_case("warn") {
        Some(Level::WARN)
    } else if primeiro.eq_ignore_ascii_case("info") {
        Some(Level::INFO)
    } else if primeiro.eq_ignore_ascii_case("debug") {
        Some(Level::DEBUG)
    } else if primeiro.eq_ignore_ascii_case("trace") {
        Some(Level::TRACE)
    } else {
        None
    }
}

/// Resolve o nível de log a partir de `CARIMBAR_LOG` (prioridade) ou `RUST_LOG`.
pub fn nivel_do_ambiente() -> Option<Level> {
    let carimbar = std::env::var("CARIMBAR_LOG").ok();
    let rust = std::env::var("RUST_LOG").ok();
    nivel_de(carimbar.as_deref(), rust.as_deref())
}

fn nivel_de(carimbar_log: Option<&str>, rust_log: Option<&str>) -> Option<Level> {
    let valor = carimbar_log
        .filter(|v| !v.trim().is_empty())
        .or_else(|| rust_log.filter(|v| !v.trim().is_empty()))?;
    analisar_nivel(valor)
}

/// Instala o assinante `tracing` em `stderr` quando há nível configurado no ambiente.
pub fn inicializar_do_ambiente() {
    if let Some(nivel) = nivel_do_ambiente()
        && tracing_subscriber::fmt()
            .with_writer(std::io::stderr)
            .with_ansi(false)
            .with_max_level(nivel)
            .try_init()
            .is_ok()
    {
        tracing::debug!(nivel = %nivel, "telemetria ativada");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analisa_niveis_e_prioridade_de_ambiente() {
        assert_eq!(analisar_nivel("error"), Some(Level::ERROR));
        assert_eq!(analisar_nivel("WARN"), Some(Level::WARN));
        assert_eq!(analisar_nivel("info"), Some(Level::INFO));
        assert_eq!(analisar_nivel("carimbar=debug"), Some(Level::DEBUG));
        assert_eq!(
            analisar_nivel("carimbar::transport=trace,hyper=warn"),
            Some(Level::TRACE)
        );
        assert_eq!(analisar_nivel("off"), None);
        assert_eq!(analisar_nivel("   "), None);
        assert_eq!(analisar_nivel("invalido"), None);

        assert_eq!(nivel_de(Some("debug"), Some("error")), Some(Level::DEBUG));
        assert_eq!(nivel_de(Some("   "), Some("warn")), Some(Level::WARN));
        assert_eq!(nivel_de(None, Some("info")), Some(Level::INFO));
        assert_eq!(nivel_de(None, Some("  ")), None);
        assert_eq!(nivel_de(None, None), None);
    }
}
