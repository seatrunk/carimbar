//! Inicialização leve de telemetria (`tracing`) em `stderr`.
//!
//! Ativada apenas quando `CARIMBAR_LOG` ou `RUST_LOG` está definido. Toda saída
//! vai para `stderr`, preservando `stdout` intacto para `--json` na CLI e para
//! o protocolo JSON-RPC stdio do `carimbar-mcp`.

use std::fmt::{self, Write as _};
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

/// Analisa um nível textual (`error`, `warn`, `info`, `debug`, `trace`, `off`).
///
/// Valores vazios ou `off` retornam `None` (telemetria desativada).
pub fn analisar_nivel(valor: &str) -> Option<Level> {
    let limpo = valor.trim();
    if limpo.is_empty() || limpo.eq_ignore_ascii_case("off") {
        return None;
    }
    let primeiro = limpo
        .split(',')
        .next()
        .unwrap_or(limpo)
        .rsplit('=')
        .next()
        .unwrap_or(limpo)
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
        && tracing::subscriber::set_global_default(AssinanteStderr::novo(nivel)).is_ok()
    {
        tracing::debug!(nivel = %nivel, "telemetria ativada");
    }
}

struct AssinanteStderr {
    nivel_maximo: Level,
    proximo_id: AtomicU64,
}

impl AssinanteStderr {
    fn novo(nivel_maximo: Level) -> Self {
        Self {
            nivel_maximo,
            proximo_id: AtomicU64::new(1),
        }
    }
}

struct ColetorCampos {
    mensagem: Option<String>,
    campos: String,
}

impl ColetorCampos {
    fn novo() -> Self {
        Self {
            mensagem: None,
            campos: String::new(),
        }
    }

    fn formatar(self, metadata: &Metadata<'_>) -> String {
        let mut linha = format!("[{}] {}", metadata.level(), metadata.target());
        if let Some(mensagem) = self.mensagem {
            let _ = write!(linha, ": {mensagem}");
        }
        if !self.campos.is_empty() {
            linha.push_str(&self.campos);
        }
        linha
    }
}

impl Visit for ColetorCampos {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.mensagem = Some(format!("{value:?}"));
        } else {
            let _ = write!(self.campos, " {}={value:?}", field.name());
        }
    }

    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.mensagem = Some(value.to_owned());
        } else {
            let _ = write!(self.campos, " {}={value}", field.name());
        }
    }
}

impl Subscriber for AssinanteStderr {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() <= self.nivel_maximo
    }

    fn new_span(&self, _span: &Attributes<'_>) -> Id {
        Id::from_u64(self.proximo_id.fetch_add(1, Ordering::Relaxed))
    }

    fn record(&self, _span: &Id, _values: &Record<'_>) {}

    fn record_follows_from(&self, _span: &Id, _follows: &Id) {}

    fn event(&self, event: &Event<'_>) {
        if !self.enabled(event.metadata()) {
            return;
        }
        let linha = formatar_evento(event);
        let _ = writeln!(std::io::stderr().lock(), "{linha}");
    }

    fn enter(&self, _span: &Id) {}

    fn exit(&self, _span: &Id) {}
}

fn formatar_evento(event: &Event<'_>) -> String {
    let mut coletor = ColetorCampos::novo();
    event.record(&mut coletor);
    coletor.formatar(event.metadata())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    struct CapturaSubscriber {
        nivel: Level,
        linhas: Arc<Mutex<Vec<String>>>,
        proximo: AtomicU64,
    }

    impl Subscriber for CapturaSubscriber {
        fn enabled(&self, metadata: &Metadata<'_>) -> bool {
            *metadata.level() <= self.nivel
        }
        fn new_span(&self, _span: &Attributes<'_>) -> Id {
            Id::from_u64(self.proximo.fetch_add(1, Ordering::Relaxed))
        }
        fn record(&self, _span: &Id, _values: &Record<'_>) {}
        fn record_follows_from(&self, _span: &Id, _follows: &Id) {}
        fn event(&self, event: &Event<'_>) {
            if self.enabled(event.metadata()) {
                let linha = formatar_evento(event);
                self.linhas.lock().expect("lock").push(linha);
            }
        }
        fn enter(&self, _span: &Id) {}
        fn exit(&self, _span: &Id) {}
    }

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

    #[test]
    fn assinante_filtra_por_nivel_e_formata_campos_e_spans() {
        let linhas = Arc::new(Mutex::new(Vec::new()));
        let sub = CapturaSubscriber {
            nivel: Level::INFO,
            linhas: Arc::clone(&linhas),
            proximo: AtomicU64::new(1),
        };
        tracing::subscriber::with_default(sub, || {
            tracing::info!(host = "sefaz.invalid", status = 200u16, "req ok");
            tracing::warn!(tentativa = 2u32);
            tracing::error!("apenas mensagem");
            tracing::debug!("ignorado em info");
        });
        let capturadas = linhas.lock().expect("lock");
        assert_eq!(capturadas.len(), 3);
        assert!(capturadas[0].starts_with("[INFO] "));
        assert!(capturadas[0].contains(": req ok host=sefaz.invalid status=200"));
        assert!(capturadas[1].starts_with("[WARN] "));
        assert!(capturadas[1].ends_with(" tentativa=2"));
        assert!(capturadas[2].starts_with("[ERROR] "));
        assert!(capturadas[2].ends_with(": apenas mensagem"));

        let stderr_sub = AssinanteStderr::novo(Level::INFO);
        let ids = tracing::subscriber::with_default(stderr_sub, || {
            tracing::error!("erro de teste");
            tracing::debug!("oculto no nível info");
            let s1 = tracing::info_span!("s1");
            let s2 = tracing::info_span!("s2");
            (
                s1.id().map(|id| id.into_u64()),
                s2.id().map(|id| id.into_u64()),
            )
        });
        assert_eq!(ids, (Some(1), Some(2)));
    }
}
