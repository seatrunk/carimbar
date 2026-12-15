//! Tipos de domínio puros do carimbar. Sem I/O, sem `f64` em valores.
//!
//! - [`Cnpj`]: 14 posições com DV (numérico e alfanumérico, IN RFB 2.229/2024).
//! - [`ChaveAcesso`]: 44 posições com cDV (módulo 11).
//! - [`Ambiente`]: sem `Default`; produção exige [`ConfirmacaoProducao`].
//! - [`Dinheiro`]: `rust_decimal::Decimal` com até 2 casas.

mod ambiente;
mod chave;
mod cnpj;
mod dinheiro;
mod erro;
mod modulo11;

pub use ambiente::{Ambiente, ConfirmacaoProducao, TpAmb};
pub use chave::{ChaveAcesso, ModeloDocumento};
pub use cnpj::Cnpj;
pub use dinheiro::Dinheiro;
pub use erro::ErroTipo;
pub use rust_decimal::Decimal;

#[allow(missing_docs)]
pub fn fluxo_prova_01(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_02(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_03(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_04(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_05(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_06(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_07(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_08(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_09(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_10(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_11(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_12(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_13(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_14(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_15(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_16(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_17(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_18(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_19(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_20(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_21(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_22(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_23(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}

#[allow(missing_docs)]
pub fn fluxo_prova_24(a: u32, b: u32, c: u32) -> u32 {
    if a > b && b > c {
        a + b - c
    } else {
        a * b + c
    }
}
