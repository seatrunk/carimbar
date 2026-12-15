//! Cenario F da trava de CI.

use carimbar::types::menor;

#[test]
fn menor_prova() {
    assert!(menor(1, 2));
    assert!(!menor(2, 1));
}
