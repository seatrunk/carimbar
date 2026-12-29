//! Raízes de confiança embutidas no transporte TLS.
//!
//! O conjunto padrão combina as raízes da Mozilla publicadas por
//! [`webpki_roots`] com as raízes da ICP-Brasil vendorizadas em `raizes/`.
//! Cadeias fornecidas explicitamente pelo chamador continuam substituindo o
//! conjunto padrão por completo.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use x509_parser::prelude::{FromDer, X509Certificate, X509Name};

use crate::transport::erro::ErroTransporte;

/// Raízes ICP-Brasil vendorizadas: nome do arquivo e conteúdo em DER.
const RAIZES_ICP_BRASIL: &[(&str, &[u8])] = &[
    (
        "icp-brasil-v2.der",
        include_bytes!("../../raizes/icp-brasil-v2.der"),
    ),
    (
        "icp-brasil-v5.der",
        include_bytes!("../../raizes/icp-brasil-v5.der"),
    ),
    (
        "icp-brasil-v10.der",
        include_bytes!("../../raizes/icp-brasil-v10.der"),
    ),
    (
        "icp-brasil-v11.der",
        include_bytes!("../../raizes/icp-brasil-v11.der"),
    ),
    (
        "icp-brasil-v12.der",
        include_bytes!("../../raizes/icp-brasil-v12.der"),
    ),
];

/// Conjunto padrão de raízes de confiança do transporte.
///
/// Contém as raízes da Mozilla e as raízes ICP-Brasil vendorizadas. O
/// [`RootCertStore`] é entregue por valor em [`Self::store`], porque o
/// construtor do cliente TLS o consome.
#[derive(Clone)]
pub struct RaizesPadrao {
    store: RootCertStore,
    titulares: Vec<String>,
}

impl fmt::Debug for RaizesPadrao {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RaizesPadrao")
            .field("total", &self.store.roots.len())
            .field("titulares", &self.titulares.len())
            .finish()
    }
}

impl RaizesPadrao {
    /// `RootCertStore` com todas as raízes do conjunto padrão.
    pub fn store(&self) -> RootCertStore {
        self.store.clone()
    }

    /// Nomes comuns (CN) dos certificados raiz, na ordem do conjunto.
    pub fn titulares(&self) -> &[String] {
        &self.titulares
    }

    /// Quantidade total de raízes de confiança.
    pub fn total(&self) -> usize {
        self.store.roots.len()
    }

    /// `true` se o conjunto contém uma raiz com este nome comum.
    pub fn contem(&self, titular: &str) -> bool {
        self.titulares.iter().any(|nome| nome == titular)
    }
}

/// Monta o conjunto padrão embutido: Mozilla mais ICP-Brasil.
///
/// O conjunto é inicializado uma única vez por processo em cache interno e
/// clonado a partir dele nas chamadas seguintes.
pub fn raizes_padrao() -> RaizesPadrao {
    static CACHE: OnceLock<RaizesPadrao> = OnceLock::new();
    if let Some(em_cache) = CACHE.get() {
        return em_cache.clone();
    }
    let montado = montar_raizes_padrao();
    CACHE.get_or_init(|| montado).clone()
}

fn montar_raizes_padrao() -> RaizesPadrao {
    let mut store = RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let mut titulares = Vec::new();

    for ancora in webpki_roots::TLS_SERVER_ROOTS {
        if let Some(titular) = nome_comum_do_conteudo(ancora.subject.as_ref()) {
            titulares.push(titular);
        }
    }

    for (nome, der) in RAIZES_ICP_BRASIL {
        let der = CertificateDer::from(*der);
        if let Some(titular) = titular_do_certificado(der.as_ref()) {
            titulares.push(titular);
        }
        if let Err(erro) = store.add(der) {
            panic!("raiz ICP-Brasil embutida {nome} inválida: {erro}");
        }
    }

    RaizesPadrao { store, titulares }
}

/// Lê as raízes `.der` de um diretório explícito, em ordem de nome.
///
/// O diretório precisa conter ao menos um arquivo `.der`; qualquer arquivo com
/// outra extensão é ignorado. As raízes retornadas substituem o conjunto
/// padrão, sem mistura.
pub fn carregar_diretorio(diretorio: &Path) -> Result<Vec<Vec<u8>>, ErroTransporte> {
    let entradas = std::fs::read_dir(diretorio).map_err(|erro| {
        ErroTransporte::Configuracao(format!(
            "diretório de raízes {}: {erro}",
            diretorio.display()
        ))
    })?;

    let mut caminhos: Vec<PathBuf> = Vec::new();
    for entrada in entradas {
        let caminho = entrada
            .map_err(|erro| {
                ErroTransporte::Configuracao(format!(
                    "diretório de raízes {}: {erro}",
                    diretorio.display()
                ))
            })?
            .path();
        let eh_der = caminho
            .extension()
            .and_then(|extensao| extensao.to_str())
            .is_some_and(|extensao| extensao.eq_ignore_ascii_case("der"));
        if eh_der && caminho.is_file() {
            caminhos.push(caminho);
        }
    }
    caminhos.sort();

    if caminhos.is_empty() {
        return Err(ErroTransporte::Configuracao(format!(
            "nenhum arquivo .der em {}",
            diretorio.display()
        )));
    }

    caminhos
        .iter()
        .map(|caminho| {
            std::fs::read(caminho).map_err(|erro| {
                ErroTransporte::Configuracao(format!("raiz {}: {erro}", caminho.display()))
            })
        })
        .collect()
}

fn titular_do_certificado(der: &[u8]) -> Option<String> {
    let (_, certificado) = X509Certificate::from_der(der).ok()?;
    nome_comum(certificado.subject())
}

/// Extrai o CN de um `TrustAnchor.subject`, que guarda apenas o conteúdo do
/// `Name` (a sequência de RDNs), sem a tag `SEQUENCE` externa.
fn nome_comum_do_conteudo(conteudo: &[u8]) -> Option<String> {
    let mut der = Vec::with_capacity(conteudo.len() + 5);
    der.push(0x30);
    let tamanho = conteudo.len();
    if tamanho < 0x80 {
        der.push(u8::try_from(tamanho).ok()?);
    } else if tamanho <= 0xff {
        der.push(0x81);
        der.push(u8::try_from(tamanho).ok()?);
    } else if tamanho <= 0xffff {
        der.push(0x82);
        der.extend_from_slice(&u16::try_from(tamanho).ok()?.to_be_bytes());
    } else {
        return None;
    }
    der.extend_from_slice(conteudo);

    let (_, nome) = X509Name::from_der(&der).ok()?;
    nome_comum(&nome)
}

fn nome_comum(nome: &X509Name<'_>) -> Option<String> {
    nome.iter_common_name()
        .next()
        .and_then(|atributo| atributo.as_str().ok())
        .map(str::to_owned)
}
