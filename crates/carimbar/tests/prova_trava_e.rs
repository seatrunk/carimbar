//! Cenario E da trava de CI.

use carimbar::types::TpAmb;

#[test]
fn tpamb_codigo_prova() {
    assert_eq!(TpAmb::Producao.codigo(), '1');
}
