//! Biblioteca interna do CLI e do servidor MCP do carimbar.
//!
//! Existe para compartilhar o código entre os dois binários (`carimbar` e
//! `carimbar-mcp`). A API não é pensada para uso por terceiros.

#![allow(missing_docs)]

pub mod cli;
pub mod telemetria;

#[cfg(feature = "mcp")]
pub mod mcp;
