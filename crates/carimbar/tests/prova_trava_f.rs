//! Cenario F da trava de CI.

#[test]
fn menor_prova() {
    assert!(carimbar::types::menor(1, 2));
    assert!(!carimbar::types::menor(2, 1));
}
