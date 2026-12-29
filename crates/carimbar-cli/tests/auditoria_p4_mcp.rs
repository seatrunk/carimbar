//! Testes de integração das melhorias de MCP da rodada P4 (`block_in_place`).

#[cfg(feature = "mcp")]
#[test]
fn mcp_executar_bloqueante_separa_runtime_multithread_e_single_thread() {
    use carimbar_cli::mcp::{Config, ServidorCarimbar, executar_bloqueante, runtime_multithread};

    assert!(!runtime_multithread());
    assert_eq!(executar_bloqueante(|| 10), 10);

    let rt_single = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("rt single");
    rt_single.block_on(async {
        assert!(!runtime_multithread());
        assert_eq!(executar_bloqueante(|| 20), 20);
    });

    let rt_multi = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .build()
        .expect("rt multi");
    rt_multi.block_on(async {
        assert!(runtime_multithread());
        assert_eq!(executar_bloqueante(|| 30), 30);
        let cfg = Config::de_ambiente().expect("cfg");
        let srv = ServidorCarimbar::novo(cfg);
        #[cfg(debug_assertions)]
        {
            let codigos = carimbar_cli::mcp::cobertura_erros(&srv);
            assert!(!codigos.is_empty());
        }
        #[cfg(not(debug_assertions))]
        let _ = srv;
    });
}
