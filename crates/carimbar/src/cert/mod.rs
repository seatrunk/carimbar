//! Leitura de certificados A1 PKCS#12 ICP-Brasil: senha, validade, vínculo do
//! titular ao CNPJ e chave privada protegida em memória.
//!
//! A chave privada nunca sai do crate em forma de texto: [`CertificadoA1`]
//! só expõe assinatura RSA-SHA256 e a identidade para mTLS, e não tem
//! `Clone`. `Debug` oculta a chave e a senha nunca é guardada.
//! A feature opcional `nfe-sha1` acrescenta assinatura RSA-SHA1 pelo backend
//! OpenSSL para o contrato legado da NF-e. O grafo padrão não depende de OpenSSL.
//!
//! Limite conhecido: o `p12-keystore` mantém sua própria cópia da chave ao
//! abrir o arquivo, e essa cópia não é zerada. Só a cópia de [`CertificadoA1`]
//! é zerada ao sair de escopo.
//!
//! PKCS#12 no padrão `openssl pkcs12 -legacy` (certificados em RC2-40 e chave em
//! 3DES) é importado normalmente. Cifras que o crate não lê, como RC2-128 e RC4,
//! terminam em [`ErroCertificado::AlgoritmoNaoSuportado`], cuja mensagem traz o
//! comando `openssl pkcs12` que converte o arquivo para um PKCS#12 moderno.
//!
//! Status: implementação da Etapa 1 do plano (`docs/plano-mvp.md`, issue #8).

mod certificado;
mod erro;
mod legado;

#[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
pub(crate) use certificado::cnpj_do_der;
pub use certificado::{CertificadoA1, IdentidadeTls, OID_CNPJ_ICP_BRASIL};
pub use erro::ErroCertificado;
