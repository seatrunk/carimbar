//! Cenario tipico da trava de CI.

use carimbar_cli::medidas::{
    cli_dif, cli_escolha, cli_igual, cli_maior, cli_menor, cli_mult, cli_produto_tres, cli_soma,
    cli_soma_tres, cli_sub,
};

#[test]
fn medidas_cli_conferem() {
    for a in 0..=4 {
        for b in 0..=4 {
            assert_eq!(cli_soma(a, b), a + b);
            assert_eq!(cli_mult(a, b), a * b);
            assert_eq!(cli_menor(a, b), a < b);
            assert_eq!(cli_maior(a, b), a > b);
            assert_eq!(cli_igual(a, b), a == b);
            assert_eq!(cli_escolha(a, b), if a >= b { a + 1 } else { b + 2 });
            assert_eq!(cli_dif(a, b), if a != b { a + 2 } else { b + 1 });
            if a >= b {
                assert_eq!(cli_sub(a, b), a - b);
            }
            for c in 0..=2 {
                assert_eq!(cli_soma_tres(a, b, c), a + b + c);
                assert_eq!(cli_produto_tres(a, b, c), a * b * c);
            }
        }
    }
}
