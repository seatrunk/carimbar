//! Cenario tipico da trava de CI.

use carimbar::types::{
    escolha_medida, igual_medida, menor_medida, mult_medida, soma_medida, sub_medida,
};

#[test]
fn medidas_basicas_conferem() {
    for a in 0..=5 {
        for b in 0..=5 {
            assert_eq!(soma_medida(a, b), a + b);
            assert_eq!(mult_medida(a, b), a * b);
            assert_eq!(menor_medida(a, b), a < b);
            assert_eq!(igual_medida(a, b), a == b);
            assert_eq!(escolha_medida(a, b), if a > b { a + 1 } else { b + 2 });
            if a >= b {
                assert_eq!(sub_medida(a, b), a - b);
            }
        }
    }
}
