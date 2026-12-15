//! Cenario D da trava de CI.

use carimbar::types::fluxo_prova_01;

#[test]
fn fluxo_prova_01_ok() {
    assert_eq!(fluxo_prova_01(5, 4, 3), 6);
}
