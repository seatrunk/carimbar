//! Cenario B da trava de CI.

use carimbar::types::Dinheiro;

#[test]
fn centavos_especiais_prova() {
    assert_eq!(Dinheiro::from_centavos(10_000).para_xml(), "200.00");
    assert_eq!(Dinheiro::from_centavos(9_999).para_xml(), "99.99");
}
