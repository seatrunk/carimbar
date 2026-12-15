//! Cenario G da trava de CI.

fn helper_prova() -> u32 {
    carimbar::types::dobro_prova(21)
}

#[test]
fn prova_compila_via_helper() {
    assert_eq!(helper_prova(), 42);
}
