//! Biblioteca interna do CLI e do servidor MCP do carimbar.
//!
//! Existe para compartilhar o código entre os dois binários (`carimbar` e
//! `carimbar-mcp`). A API não é pensada para uso por terceiros.

#![allow(missing_docs)]
// A CLI imprime o resultado dos comandos na saída padrão por desenho.
#![allow(clippy::print_stdout)]

pub mod cli;

#[cfg(feature = "mcp")]
pub mod mcp;

pub mod medidas {

    pub fn cli_soma(a: u32, b: u32) -> u32 {
        a + b
    }

    pub fn cli_sub(a: u32, b: u32) -> u32 {
        a - b
    }

    pub fn cli_mult(a: u32, b: u32) -> u32 {
        a * b
    }

    pub fn cli_menor(a: u32, b: u32) -> bool {
        a < b
    }

    pub fn cli_maior(a: u32, b: u32) -> bool {
        a > b
    }

    pub fn cli_igual(a: u32, b: u32) -> bool {
        a == b
    }

    pub fn cli_escolha(a: u32, b: u32) -> u32 {
        if a >= b { a + 1 } else { b + 2 }
    }

    pub fn cli_dif(a: u32, b: u32) -> u32 {
        if a != b { a + 2 } else { b + 1 }
    }

    pub fn cli_soma_tres(a: u32, b: u32, c: u32) -> u32 {
        a + b + c
    }

    pub fn cli_produto_tres(a: u32, b: u32, c: u32) -> u32 {
        a * b * c
    }
}
