//! Armazenamento da KEK no chaveiro do sistema, atrás de uma abstração
//! substituível em testes.

use std::collections::HashMap;
use std::sync::Mutex;

use zeroize::Zeroizing;

use crate::vault::crypto::TAMANHO_CHAVE;
use crate::vault::erro::ErroCofre;

/// Serviço usado nas entradas do chaveiro do sistema.
pub const SERVICO_CHAVEIRO: &str = "carimbar";

/// Armazenamento seguro de KEKs indexadas por serviço e conta.
///
/// Implementações não devem registrar a chave em log nem em mensagens de erro.
pub trait Chaveiro: Send + Sync {
    /// Lê a KEK da entrada; `Ok(None)` significa que a entrada não existe.
    fn obter(
        &self,
        servico: &str,
        conta: &str,
    ) -> Result<Option<Zeroizing<[u8; TAMANHO_CHAVE]>>, ErroCofre>;

    /// Grava a KEK na entrada, substituindo o valor anterior.
    fn gravar(
        &self,
        servico: &str,
        conta: &str,
        chave: &[u8; TAMANHO_CHAVE],
    ) -> Result<(), ErroCofre>;

    /// Remove a entrada, se existir.
    fn remover(&self, servico: &str, conta: &str) -> Result<(), ErroCofre>;
}

/// Chaveiro do sistema operacional via crate `keyring`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemChaveiro;

impl Chaveiro for SystemChaveiro {
    fn obter(
        &self,
        servico: &str,
        conta: &str,
    ) -> Result<Option<Zeroizing<[u8; TAMANHO_CHAVE]>>, ErroCofre> {
        let entrada = keyring::Entry::new(servico, conta)
            .map_err(|erro| ErroCofre::Chaveiro(erro.to_string()))?;
        let texto = match entrada.get_password() {
            Ok(texto) => Zeroizing::new(texto),
            Err(keyring::Error::NoEntry) => return Ok(None),
            Err(erro) => return Err(ErroCofre::Chaveiro(erro.to_string())),
        };
        let chave = hex_para_chave(&texto)?;
        Ok(Some(chave))
    }

    fn gravar(
        &self,
        servico: &str,
        conta: &str,
        chave: &[u8; TAMANHO_CHAVE],
    ) -> Result<(), ErroCofre> {
        let entrada = keyring::Entry::new(servico, conta)
            .map_err(|erro| ErroCofre::Chaveiro(erro.to_string()))?;
        let texto = Zeroizing::new(chave_para_hex(chave));
        entrada
            .set_password(&texto)
            .map_err(|erro| ErroCofre::Chaveiro(erro.to_string()))
    }

    fn remover(&self, servico: &str, conta: &str) -> Result<(), ErroCofre> {
        let entrada = keyring::Entry::new(servico, conta)
            .map_err(|erro| ErroCofre::Chaveiro(erro.to_string()))?;
        match entrada.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(erro) => Err(ErroCofre::Chaveiro(erro.to_string())),
        }
    }
}

/// Chaveiro em memória para testes determinísticos, sem daemon do sistema.
#[derive(Debug, Default)]
pub struct ChaveiroMemoria {
    entradas: Mutex<EntradasMemoria>,
}

type EntradasMemoria = HashMap<(String, String), Zeroizing<[u8; TAMANHO_CHAVE]>>;

type GuardaMemoria<'a> = std::sync::MutexGuard<'a, EntradasMemoria>;

impl ChaveiroMemoria {
    /// Cria um chaveiro em memória vazio.
    pub fn novo() -> Self {
        Self::default()
    }

    /// Cria um chaveiro em memória com uma entrada já provisionada.
    pub fn com_entrada(servico: &str, conta: &str, chave: [u8; TAMANHO_CHAVE]) -> Self {
        let mut entradas = HashMap::new();
        entradas.insert(
            (servico.to_owned(), conta.to_owned()),
            Zeroizing::new(chave),
        );
        Self {
            entradas: Mutex::new(entradas),
        }
    }

    fn bloquear(&self) -> Result<GuardaMemoria<'_>, ErroCofre> {
        self.entradas
            .lock()
            .map_err(|_| ErroCofre::Chaveiro("chaveiro em memória indisponível".to_owned()))
    }
}

impl Chaveiro for ChaveiroMemoria {
    fn obter(
        &self,
        servico: &str,
        conta: &str,
    ) -> Result<Option<Zeroizing<[u8; TAMANHO_CHAVE]>>, ErroCofre> {
        let entradas = self.bloquear()?;
        Ok(entradas
            .get(&(servico.to_owned(), conta.to_owned()))
            .map(|chave| Zeroizing::new(**chave)))
    }

    fn gravar(
        &self,
        servico: &str,
        conta: &str,
        chave: &[u8; TAMANHO_CHAVE],
    ) -> Result<(), ErroCofre> {
        let mut entradas = self.bloquear()?;
        entradas.insert(
            (servico.to_owned(), conta.to_owned()),
            Zeroizing::new(*chave),
        );
        Ok(())
    }

    fn remover(&self, servico: &str, conta: &str) -> Result<(), ErroCofre> {
        let mut entradas = self.bloquear()?;
        entradas.remove(&(servico.to_owned(), conta.to_owned()));
        Ok(())
    }
}

pub(crate) fn hex_para_chave(texto: &str) -> Result<Zeroizing<[u8; TAMANHO_CHAVE]>, ErroCofre> {
    decodificar_kek_hex(texto).map_err(ErroCofre::Chaveiro)
}

/// Decodifica uma KEK hexadecimal de 32 bytes, aceitando prefixo `0x`.
pub(crate) fn decodificar_kek_hex(texto: &str) -> Result<Zeroizing<[u8; TAMANHO_CHAVE]>, String> {
    let texto = texto.strip_prefix("0x").unwrap_or(texto);
    if texto.len() != TAMANHO_CHAVE * 2 {
        return Err("KEK deve ter 64 caracteres hexadecimais".to_owned());
    }
    let mut chave = Zeroizing::new([0_u8; TAMANHO_CHAVE]);
    for (indice, par) in texto.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let par = std::str::from_utf8(par).map_err(|_| "KEK não é hexadecimal".to_owned())?;
        chave[indice] =
            u8::from_str_radix(par, 16).map_err(|_| "KEK não é hexadecimal".to_owned())?;
    }
    Ok(chave)
}

pub(crate) fn chave_para_hex(chave: &[u8; TAMANHO_CHAVE]) -> String {
    const DIGITOS: &[u8; 16] = b"0123456789abcdef";
    let mut saida = String::with_capacity(TAMANHO_CHAVE * 2);
    for byte in chave {
        saida.push(char::from(DIGITOS[usize::from(byte >> 4)]));
        saida.push(char::from(DIGITOS[usize::from(byte & 0x0f)]));
    }
    saida
}
