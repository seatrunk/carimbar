//! Cenario C da trava de CI.

#[test]
fn soma_zero_prova() {
    assert_eq!(carimbar::types::soma_zero(7, 0), 7);
}
