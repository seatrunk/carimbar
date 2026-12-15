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
pub fn soma_medida(a: u32, b: u32) -> u32 {
    a + b
}

#[allow(missing_docs)]
pub fn sub_medida(a: u32, b: u32) -> u32 {
    a - b
}

#[allow(missing_docs)]
pub fn mult_medida(a: u32, b: u32) -> u32 {
    a * b
}

#[allow(missing_docs)]
pub fn menor_medida(a: u32, b: u32) -> bool {
    a < b
}

#[allow(missing_docs)]
pub fn igual_medida(a: u32, b: u32) -> bool {
    a == b
}

#[allow(missing_docs)]
pub fn escolha_medida(a: u32, b: u32) -> u32 {
    if a > b { a + 1 } else { b + 2 }
}
