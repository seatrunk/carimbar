//! Códigos públicos e estáveis de erro.
//!
//! Cada variante pública de erro é classificada em exatamente um código por
//! `match` exaustivo, sem curinga. Quando um erro embrulha outro, vale a causa
//! mais interna (por exemplo, `ErroEmissor::Cofre(ErroCofre::Certificado(_))`
//! recebe `certificado`, não `cofre`).

use crate::bootstrap::ErroBootstrap;
use crate::cert::ErroCertificado;
use crate::danfe::ErroDanfe;
use crate::dsig::ErroDsig;
use crate::endpoints::ErroEndpoints;
use crate::erro::ErroEmissor;
use crate::nfe::ErroNfe;
use crate::nfse::ErroNfse;
use crate::transport::{ErroEnvio, ErroTransporte};
use crate::types::ErroTipo;
use crate::vault::ErroCofre;
use crate::xml::ErroXml;

/// Conjunto fechado de códigos estáveis de erro.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CodigoErro {
    /// Argumento inválido ou ausente, inclusive erro de parse da CLI.
    Uso,
    /// DPS, pedido ou campo inválido.
    Validacao,
    /// Perfil fiscal ausente ou incompleto.
    PerfilIncompleto,
    /// Certificado ausente, vencido, de outro titular, ambíguo ou ilegível.
    Certificado,
    /// Cofre, KEK ou chaveiro inacessível.
    Cofre,
    /// Journal inacessível ou corrompido.
    Journal,
    /// Erro de leitura ou gravação de arquivo.
    Arquivo,
    /// Kill switch ativo ou promoção de produção bloqueada.
    ProducaoBloqueada,
    /// Operação em andamento, número consumido ou idempotência divergente.
    Conflito,
    /// Rejeição do governo.
    Fiscal,
    /// Falha de rede ou HTTP operacional.
    Transporte,
    /// Demais falhas.
    Interno,
}

impl CodigoErro {
    /// Lista completa e ordenada de todos os códigos estáveis de erro.
    pub const TODOS: &'static [Self] = &[
        Self::Uso,
        Self::Validacao,
        Self::PerfilIncompleto,
        Self::Certificado,
        Self::Cofre,
        Self::Journal,
        Self::Arquivo,
        Self::ProducaoBloqueada,
        Self::Conflito,
        Self::Fiscal,
        Self::Transporte,
        Self::Interno,
    ];

    /// Texto canônico em `snake_case`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Uso => "uso",
            Self::Validacao => "validacao",
            Self::PerfilIncompleto => "perfil_incompleto",
            Self::Certificado => "certificado",
            Self::Cofre => "cofre",
            Self::Journal => "journal",
            Self::Arquivo => "arquivo",
            Self::ProducaoBloqueada => "producao_bloqueada",
            Self::Conflito => "conflito",
            Self::Fiscal => "fiscal",
            Self::Transporte => "transporte",
            Self::Interno => "interno",
        }
    }
}

/// Classificação de um erro público em um código estável.
pub trait ClassificarErro {
    /// Código estável correspondente à variante, considerando a causa interna.
    fn codigo_erro(&self) -> CodigoErro;
}

/// Classifica um erro público em seu código estável.
pub fn codigo_de_erro<E: ClassificarErro + ?Sized>(erro: &E) -> CodigoErro {
    erro.codigo_erro()
}

impl ClassificarErro for ErroTipo {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Tamanho { .. }
            | Self::Caractere { .. }
            | Self::DigitoVerificador { .. }
            | Self::Repetido { .. }
            | Self::Dominio { .. }
            | Self::Dinheiro(_) => CodigoErro::Validacao,
        }
    }
}

impl ClassificarErro for ErroCertificado {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::SenhaIncorreta
            | Self::ArquivoInvalido
            | Self::AlgoritmoNaoSuportado
            | Self::ArquivoGrande { .. }
            | Self::SemChavePrivada
            | Self::ChaveNaoSuportada(_)
            | Self::ChaveInvalida
            | Self::ChaveNaoCorresponde
            | Self::CertificadoInvalido
            | Self::SemCnpjTitular
            | Self::TitularIncompativel { .. }
            | Self::AindaNaoValido(_)
            | Self::Expirado(_)
            | Self::Assinatura(_) => CodigoErro::Certificado,
        }
    }
}

impl ClassificarErro for ErroCofre {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Banco(_)
            | Self::Formato(_)
            | Self::CofreJaExiste
            | Self::ChaveIncorreta
            | Self::RegistroAdulterado
            | Self::EmpresaNaoEncontrada
            | Self::Cripto
            | Self::Aleatorio(_)
            | Self::Chaveiro(_)
            | Self::Auditoria(_) => CodigoErro::Cofre,
            Self::CertificadoNaoEncontrado => CodigoErro::Certificado,
            Self::JaExiste => CodigoErro::Conflito,
            Self::Certificado(erro) => codigo_de_erro(erro),
            Self::Parametro(_) => CodigoErro::Validacao,
        }
    }
}

impl ClassificarErro for ErroXml {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Limite { .. }
            | Self::Sintaxe { .. }
            | Self::DtdProibida { .. }
            | Self::Entidade { .. }
            | Self::Namespace(_)
            | Self::Estrutura(_)
            | Self::Codificacao(_) => CodigoErro::Validacao,
            #[cfg(feature = "xsd")]
            Self::Xsd(_) => CodigoErro::Validacao,
        }
    }
}

impl ClassificarErro for ErroDsig {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::SemAssinatura
            | Self::MultiplasAssinaturas(_)
            | Self::FormatoNamespaceNaoPadrao
            | Self::AssinaturaForaDaRaiz
            | Self::Estrutura(_)
            | Self::AlgoritmoNaoSuportado { .. }
            | Self::ReferenciaInvalida(_)
            | Self::ReferenciaNaoEncontrada(_)
            | Self::ReferenciaAmbigua { .. }
            | Self::DigestDivergente
            | Self::AssinaturaInvalida
            | Self::Base64(_)
            | Self::Canonicalizacao(_) => CodigoErro::Validacao,
            Self::CertificadoInvalido | Self::Assinante(_) => CodigoErro::Certificado,
        }
    }
}

impl ClassificarErro for ErroEndpoints {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::NaoDisponivel { .. } | Self::Uf(_) | Self::ParametroAusente(_) => {
                CodigoErro::Validacao
            }
            Self::Placeholder(_) | Self::PlaceholderDesconhecido(_) => CodigoErro::Interno,
        }
    }
}

impl ClassificarErro for ErroTransporte {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Url(_)
            | Self::Dns { .. }
            | Self::Conexao { .. }
            | Self::Tls(_)
            | Self::Timeout(_)
            | Self::Protocolo(_)
            | Self::Io { .. }
            | Self::RespostaGrande { .. }
            | Self::Status { .. }
            | Self::Configuracao(_) => CodigoErro::Transporte,
        }
    }
}

impl ClassificarErro for ErroEnvio {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::AntesDoEnvio(erro) | Self::ResultadoDesconhecido(erro) => codigo_de_erro(erro),
        }
    }
}

impl ClassificarErro for ErroDanfe {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Xml(erro) => codigo_de_erro(erro),
            Self::NaoAutorizada(_) | Self::CampoAusente(_) => CodigoErro::Validacao,
            Self::Qr(_) | Self::Pdf(_) => CodigoErro::Interno,
        }
    }
}

impl ClassificarErro for ErroNfse {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Campo { .. } => CodigoErro::Validacao,
            Self::Endpoint(erro) => codigo_de_erro(erro),
            Self::Xml(erro) => codigo_de_erro(erro),
            Self::Assinatura(erro) => codigo_de_erro(erro),
            Self::AntesDoEnvio(erro) => codigo_de_erro(erro),
            Self::Transporte(_) => CodigoErro::Transporte,
            Self::ResultadoDesconhecido(erro) => codigo_de_erro(erro),
            Self::Http { .. } | Self::Json(_) | Self::NaoEncontrada => CodigoErro::Transporte,
            Self::Compressao(_) => CodigoErro::Interno,
            Self::ParametroAusente(_) => CodigoErro::Validacao,
            Self::Distribuicao(_) => CodigoErro::Fiscal,
            Self::Duplicidade(_) => CodigoErro::Conflito,
            #[cfg(feature = "xsd")]
            Self::Xsd(_) => CodigoErro::Validacao,
        }
    }
}

impl ClassificarErro for ErroNfe {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Campo { .. } => CodigoErro::Validacao,
            Self::Tipo(erro) => codigo_de_erro(erro),
            Self::Endpoint(erro) => codigo_de_erro(erro),
            Self::Xml(erro) => codigo_de_erro(erro),
            Self::Assinatura(erro) => codigo_de_erro(erro),
            Self::AntesDoEnvio(erro) => codigo_de_erro(erro),
            Self::ResultadoDesconhecido(erro) => codigo_de_erro(erro),
            Self::Transporte(_) | Self::Http { .. } | Self::Resposta(_) | Self::Pendente(_) => {
                CodigoErro::Transporte
            }
            Self::Rejeitada { .. } => CodigoErro::Fiscal,
            #[cfg(feature = "xsd")]
            Self::Xsd(_) => CodigoErro::Validacao,
        }
    }
}

impl ClassificarErro for ErroEmissor {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::Cofre(erro) => codigo_de_erro(erro),
            Self::Nfse(erro) => codigo_de_erro(erro),
            Self::Nfe(erro) => codigo_de_erro(erro),
            Self::Xml(erro) => codigo_de_erro(erro),
            Self::Assinatura(erro) => codigo_de_erro(erro),
            Self::Danfe(erro) => codigo_de_erro(erro),
            Self::Journal(_) | Self::VersaoJournalIncompativel { .. } => CodigoErro::Journal,
            Self::EmpresaNaoEncontrada(_) | Self::PerfilAusente(_) => CodigoErro::PerfilIncompleto,
            Self::OperacaoNaoEncontrada(_)
            | Self::OperacaoDeOutraEmpresa(_)
            | Self::Divergencia { .. } => CodigoErro::Validacao,
            Self::ConflitoIdempotencia { .. }
            | Self::EstadoInvalido { .. }
            | Self::ReconciliacaoNecessaria(_)
            | Self::EmAndamento(_) => CodigoErro::Conflito,
            Self::ProducaoBloqueada | Self::ConfirmacaoDivergente(_) => {
                CodigoErro::ProducaoBloqueada
            }
            Self::CertificadoAusente(_)
            | Self::CertificadoDeOutraEmpresa
            | Self::CertificadoAmbiguo { .. } => CodigoErro::Certificado,
        }
    }
}

impl ClassificarErro for ErroBootstrap {
    fn codigo_erro(&self) -> CodigoErro {
        match self {
            Self::CofreAusente(_)
            | Self::DiretorioDados(_)
            | Self::Kek(_)
            | Self::KekAusente
            | Self::Chaveiro(_)
            | Self::ChaveSemEntrada(_)
            | Self::ChaveJaExistente(_)
            | Self::Aleatorio(_) => CodigoErro::Cofre,
            Self::Caminho(_) => CodigoErro::Arquivo,
            #[cfg(any(debug_assertions, feature = "replay"))]
            Self::Replay(_) => CodigoErro::Arquivo,
            Self::Cofre(erro) => codigo_de_erro(erro),
            Self::Journal(erro) => codigo_de_erro(erro),
            Self::Transporte(erro) => codigo_de_erro(erro),
            Self::Nfse(erro) => codigo_de_erro(erro),
            Self::Diagnostico(_) => CodigoErro::Interno,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Cnpj;

    fn cnpj() -> Cnpj {
        Cnpj::parse("00000001000136").expect("CNPJ sintético")
    }

    fn xml_sintaxe() -> ErroXml {
        ErroXml::Sintaxe {
            posicao: 1,
            detalhe: "teste".to_owned(),
        }
    }

    fn transporte() -> ErroTransporte {
        ErroTransporte::Dns {
            host: "exemplo.invalid".to_owned(),
        }
    }

    #[test]
    fn codigos_textuais_sao_estaveis() {
        let tabela = [
            (CodigoErro::Uso, "uso"),
            (CodigoErro::Validacao, "validacao"),
            (CodigoErro::PerfilIncompleto, "perfil_incompleto"),
            (CodigoErro::Certificado, "certificado"),
            (CodigoErro::Cofre, "cofre"),
            (CodigoErro::Journal, "journal"),
            (CodigoErro::Arquivo, "arquivo"),
            (CodigoErro::ProducaoBloqueada, "producao_bloqueada"),
            (CodigoErro::Conflito, "conflito"),
            (CodigoErro::Fiscal, "fiscal"),
            (CodigoErro::Transporte, "transporte"),
            (CodigoErro::Interno, "interno"),
        ];
        for (codigo, texto) in tabela {
            assert_eq!(codigo.as_str(), texto);
        }
    }

    #[test]
    fn classifica_todas_as_variantes_publicas() {
        let casos_tipo: [(ErroTipo, CodigoErro); 6] = [
            (
                ErroTipo::Tamanho {
                    campo: "cnpj",
                    esperado: 14,
                    recebido: 2,
                },
                CodigoErro::Validacao,
            ),
            (
                ErroTipo::Caractere {
                    campo: "cnpj",
                    caractere: 'x',
                    posicao: 0,
                },
                CodigoErro::Validacao,
            ),
            (
                ErroTipo::DigitoVerificador { campo: "cnpj" },
                CodigoErro::Validacao,
            ),
            (ErroTipo::Repetido { campo: "cnpj" }, CodigoErro::Validacao),
            (
                ErroTipo::Dominio {
                    campo: "uf",
                    valor: "XX".to_owned(),
                },
                CodigoErro::Validacao,
            ),
            (ErroTipo::Dinheiro("1,00".to_owned()), CodigoErro::Validacao),
        ];
        for (erro, esperado) in casos_tipo {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_certificado: [(ErroCertificado, CodigoErro); 14] = [
            (ErroCertificado::SenhaIncorreta, CodigoErro::Certificado),
            (ErroCertificado::ArquivoInvalido, CodigoErro::Certificado),
            (
                ErroCertificado::AlgoritmoNaoSuportado,
                CodigoErro::Certificado,
            ),
            (
                ErroCertificado::ArquivoGrande { limite: 10 },
                CodigoErro::Certificado,
            ),
            (ErroCertificado::SemChavePrivada, CodigoErro::Certificado),
            (
                ErroCertificado::ChaveNaoSuportada("1.2.3".to_owned()),
                CodigoErro::Certificado,
            ),
            (ErroCertificado::ChaveInvalida, CodigoErro::Certificado),
            (
                ErroCertificado::ChaveNaoCorresponde,
                CodigoErro::Certificado,
            ),
            (
                ErroCertificado::CertificadoInvalido,
                CodigoErro::Certificado,
            ),
            (ErroCertificado::SemCnpjTitular, CodigoErro::Certificado),
            (
                ErroCertificado::TitularIncompativel {
                    esperado: "00000001000136".to_owned(),
                    encontrado: "00000002000180".to_owned(),
                },
                CodigoErro::Certificado,
            ),
            (
                ErroCertificado::AindaNaoValido("2027-01-01".to_owned()),
                CodigoErro::Certificado,
            ),
            (
                ErroCertificado::Expirado("2020-01-01".to_owned()),
                CodigoErro::Certificado,
            ),
            (
                ErroCertificado::Assinatura("falha".to_owned()),
                CodigoErro::Certificado,
            ),
        ];
        for (erro, esperado) in casos_certificado {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_cofre: [(ErroCofre, CodigoErro); 14] = [
            (ErroCofre::Banco("x".to_owned()), CodigoErro::Cofre),
            (ErroCofre::Formato("x".to_owned()), CodigoErro::Cofre),
            (ErroCofre::CofreJaExiste, CodigoErro::Cofre),
            (ErroCofre::ChaveIncorreta, CodigoErro::Cofre),
            (ErroCofre::RegistroAdulterado, CodigoErro::Cofre),
            (ErroCofre::EmpresaNaoEncontrada, CodigoErro::Cofre),
            (ErroCofre::CertificadoNaoEncontrado, CodigoErro::Certificado),
            (ErroCofre::JaExiste, CodigoErro::Conflito),
            (
                ErroCofre::Certificado(ErroCertificado::Expirado("x".to_owned())),
                CodigoErro::Certificado,
            ),
            (ErroCofre::Cripto, CodigoErro::Cofre),
            (ErroCofre::Aleatorio("x".to_owned()), CodigoErro::Cofre),
            (ErroCofre::Chaveiro("x".to_owned()), CodigoErro::Cofre),
            (ErroCofre::Parametro("x".to_owned()), CodigoErro::Validacao),
            (ErroCofre::Auditoria(1), CodigoErro::Cofre),
        ];
        for (erro, esperado) in casos_cofre {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_xml = [
            (
                ErroXml::Limite {
                    limite: "bytes",
                    valor: 2,
                    maximo: 1,
                },
                CodigoErro::Validacao,
            ),
            (xml_sintaxe(), CodigoErro::Validacao),
            (ErroXml::DtdProibida { posicao: 1 }, CodigoErro::Validacao),
            (
                ErroXml::Entidade {
                    nome: "x".to_owned(),
                    posicao: 1,
                },
                CodigoErro::Validacao,
            ),
            (ErroXml::Namespace("x".to_owned()), CodigoErro::Validacao),
            (ErroXml::Estrutura("x".to_owned()), CodigoErro::Validacao),
            (
                ErroXml::Codificacao("latin1".to_owned()),
                CodigoErro::Validacao,
            ),
        ];
        for (erro, esperado) in casos_xml {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }
        #[cfg(feature = "xsd")]
        assert_eq!(
            codigo_de_erro(&ErroXml::Xsd("x".to_owned())),
            CodigoErro::Validacao
        );

        let casos_dsig = [
            (ErroDsig::SemAssinatura, CodigoErro::Validacao),
            (ErroDsig::MultiplasAssinaturas(2), CodigoErro::Validacao),
            (ErroDsig::FormatoNamespaceNaoPadrao, CodigoErro::Validacao),
            (ErroDsig::AssinaturaForaDaRaiz, CodigoErro::Validacao),
            (ErroDsig::Estrutura("x".to_owned()), CodigoErro::Validacao),
            (
                ErroDsig::AlgoritmoNaoSuportado {
                    campo: "x",
                    uri: "y".to_owned(),
                },
                CodigoErro::Validacao,
            ),
            (
                ErroDsig::ReferenciaInvalida("x".to_owned()),
                CodigoErro::Validacao,
            ),
            (
                ErroDsig::ReferenciaNaoEncontrada("x".to_owned()),
                CodigoErro::Validacao,
            ),
            (
                ErroDsig::ReferenciaAmbigua {
                    id: "x".to_owned(),
                    ocorrencias: 2,
                },
                CodigoErro::Validacao,
            ),
            (ErroDsig::DigestDivergente, CodigoErro::Validacao),
            (ErroDsig::AssinaturaInvalida, CodigoErro::Validacao),
            (ErroDsig::CertificadoInvalido, CodigoErro::Certificado),
            (ErroDsig::Base64("x"), CodigoErro::Validacao),
            (
                ErroDsig::Canonicalizacao("x".to_owned()),
                CodigoErro::Validacao,
            ),
            (ErroDsig::Assinante("x".to_owned()), CodigoErro::Certificado),
        ];
        for (erro, esperado) in casos_dsig {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_endpoints = [
            (
                ErroEndpoints::NaoDisponivel {
                    servico: "nfse",
                    contexto: "x".to_owned(),
                    ambiente: "homologacao",
                },
                CodigoErro::Validacao,
            ),
            (ErroEndpoints::Uf("XX".to_owned()), CodigoErro::Validacao),
            (
                ErroEndpoints::ParametroAusente("x".to_owned()),
                CodigoErro::Validacao,
            ),
            (
                ErroEndpoints::Placeholder("x".to_owned()),
                CodigoErro::Interno,
            ),
            (
                ErroEndpoints::PlaceholderDesconhecido("x".to_owned()),
                CodigoErro::Interno,
            ),
        ];
        for (erro, esperado) in casos_endpoints {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_transporte = [
            (ErroTransporte::Url("x".to_owned()), CodigoErro::Transporte),
            (transporte(), CodigoErro::Transporte),
            (
                ErroTransporte::Conexao {
                    host: "x".to_owned(),
                    porta: 443,
                },
                CodigoErro::Transporte,
            ),
            (ErroTransporte::Tls("x".to_owned()), CodigoErro::Transporte),
            (ErroTransporte::Timeout("leitura"), CodigoErro::Transporte),
            (
                ErroTransporte::Protocolo("x".to_owned()),
                CodigoErro::Transporte,
            ),
            (
                ErroTransporte::Io {
                    fase: "leitura",
                    detalhe: "x".to_owned(),
                },
                CodigoErro::Transporte,
            ),
            (
                ErroTransporte::RespostaGrande { limite: 1 },
                CodigoErro::Transporte,
            ),
            (
                ErroTransporte::Status { status: 500 },
                CodigoErro::Transporte,
            ),
            (
                ErroTransporte::Configuracao("x".to_owned()),
                CodigoErro::Transporte,
            ),
        ];
        for (erro, esperado) in casos_transporte {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }
        assert_eq!(
            codigo_de_erro(&ErroEnvio::AntesDoEnvio(transporte())),
            CodigoErro::Transporte
        );
        assert_eq!(
            codigo_de_erro(&ErroEnvio::ResultadoDesconhecido(transporte())),
            CodigoErro::Transporte
        );

        let casos_danfe = [
            (ErroDanfe::Xml(xml_sintaxe()), CodigoErro::Validacao),
            (
                ErroDanfe::NaoAutorizada("x".to_owned()),
                CodigoErro::Validacao,
            ),
            (ErroDanfe::CampoAusente("x"), CodigoErro::Validacao),
            (ErroDanfe::Qr("x".to_owned()), CodigoErro::Interno),
            (ErroDanfe::Pdf("x".to_owned()), CodigoErro::Interno),
        ];
        for (erro, esperado) in casos_danfe {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_nfse = [
            (
                ErroNfse::Campo {
                    campo: "x",
                    detalhe: "y".to_owned(),
                },
                CodigoErro::Validacao,
            ),
            (
                ErroNfse::Endpoint(ErroEndpoints::Uf("XX".to_owned())),
                CodigoErro::Validacao,
            ),
            (ErroNfse::Xml(xml_sintaxe()), CodigoErro::Validacao),
            (
                ErroNfse::Assinatura(ErroDsig::CertificadoInvalido),
                CodigoErro::Certificado,
            ),
            (ErroNfse::AntesDoEnvio(transporte()), CodigoErro::Transporte),
            (ErroNfse::Transporte("x".to_owned()), CodigoErro::Transporte),
            (
                ErroNfse::ResultadoDesconhecido(transporte()),
                CodigoErro::Transporte,
            ),
            (
                ErroNfse::Http {
                    status: 500,
                    corpo: "x".to_owned(),
                },
                CodigoErro::Transporte,
            ),
            (ErroNfse::Json("x".to_owned()), CodigoErro::Transporte),
            (ErroNfse::Compressao("x".to_owned()), CodigoErro::Interno),
            (ErroNfse::NaoEncontrada, CodigoErro::Transporte),
            (
                ErroNfse::ParametroAusente("x".to_owned()),
                CodigoErro::Validacao,
            ),
            (ErroNfse::Distribuicao("x".to_owned()), CodigoErro::Fiscal),
            (ErroNfse::Duplicidade("x".to_owned()), CodigoErro::Conflito),
        ];
        for (erro, esperado) in casos_nfse {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }
        #[cfg(feature = "xsd")]
        assert_eq!(
            codigo_de_erro(&ErroNfse::Xsd("x".to_owned())),
            CodigoErro::Validacao
        );

        let casos_nfe = [
            (
                ErroNfe::Campo {
                    campo: "x",
                    detalhe: "y".to_owned(),
                },
                CodigoErro::Validacao,
            ),
            (
                ErroNfe::Tipo(ErroTipo::Repetido { campo: "cnpj" }),
                CodigoErro::Validacao,
            ),
            (
                ErroNfe::Endpoint(ErroEndpoints::Uf("XX".to_owned())),
                CodigoErro::Validacao,
            ),
            (ErroNfe::Xml(xml_sintaxe()), CodigoErro::Validacao),
            (
                ErroNfe::Assinatura(ErroDsig::SemAssinatura),
                CodigoErro::Validacao,
            ),
            (ErroNfe::AntesDoEnvio(transporte()), CodigoErro::Transporte),
            (
                ErroNfe::ResultadoDesconhecido(transporte()),
                CodigoErro::Transporte,
            ),
            (ErroNfe::Transporte("x".to_owned()), CodigoErro::Transporte),
            (
                ErroNfe::Http {
                    status: 500,
                    corpo: "x".to_owned(),
                },
                CodigoErro::Transporte,
            ),
            (ErroNfe::Resposta("x".to_owned()), CodigoErro::Transporte),
            (
                ErroNfe::Rejeitada {
                    codigo: "539".to_owned(),
                    motivo: "x".to_owned(),
                },
                CodigoErro::Fiscal,
            ),
            (ErroNfe::Pendente("x".to_owned()), CodigoErro::Transporte),
        ];
        for (erro, esperado) in casos_nfe {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }
        #[cfg(feature = "xsd")]
        assert_eq!(
            codigo_de_erro(&ErroNfe::Xsd("x".to_owned())),
            CodigoErro::Validacao
        );

        let casos_emissor: Vec<(ErroEmissor, CodigoErro)> = vec![
            (
                ErroEmissor::Cofre(ErroCofre::Certificado(ErroCertificado::SenhaIncorreta)),
                CodigoErro::Certificado,
            ),
            (
                ErroEmissor::Cofre(ErroCofre::ChaveIncorreta),
                CodigoErro::Cofre,
            ),
            (
                ErroEmissor::Nfse(ErroNfse::AntesDoEnvio(transporte())),
                CodigoErro::Transporte,
            ),
            (
                ErroEmissor::Nfe(ErroNfe::Rejeitada {
                    codigo: "539".to_owned(),
                    motivo: "x".to_owned(),
                }),
                CodigoErro::Fiscal,
            ),
            (
                ErroEmissor::Nfe(ErroNfe::Assinatura(ErroDsig::CertificadoInvalido)),
                CodigoErro::Certificado,
            ),
            (
                ErroEmissor::Cofre(ErroCofre::Parametro("x".to_owned())),
                CodigoErro::Validacao,
            ),
            (ErroEmissor::Xml(xml_sintaxe()), CodigoErro::Validacao),
            (
                ErroEmissor::Assinatura(ErroDsig::CertificadoInvalido),
                CodigoErro::Certificado,
            ),
            (
                ErroEmissor::Danfe(ErroDanfe::Xml(xml_sintaxe())),
                CodigoErro::Validacao,
            ),
            (ErroEmissor::Journal("x".to_owned()), CodigoErro::Journal),
            (
                ErroEmissor::VersaoJournalIncompativel {
                    encontrada: 2,
                    suportada: 1,
                },
                CodigoErro::Journal,
            ),
            (
                ErroEmissor::EmpresaNaoEncontrada(cnpj()),
                CodigoErro::PerfilIncompleto,
            ),
            (
                ErroEmissor::PerfilAusente(cnpj()),
                CodigoErro::PerfilIncompleto,
            ),
            (ErroEmissor::OperacaoNaoEncontrada(1), CodigoErro::Validacao),
            (
                ErroEmissor::OperacaoDeOutraEmpresa(1),
                CodigoErro::Validacao,
            ),
            (
                ErroEmissor::ConflitoIdempotencia {
                    chave: "x".to_owned(),
                },
                CodigoErro::Conflito,
            ),
            (
                ErroEmissor::ProducaoBloqueada,
                CodigoErro::ProducaoBloqueada,
            ),
            (
                ErroEmissor::ConfirmacaoDivergente(cnpj()),
                CodigoErro::ProducaoBloqueada,
            ),
            (
                ErroEmissor::CertificadoAusente(cnpj()),
                CodigoErro::Certificado,
            ),
            (
                ErroEmissor::CertificadoDeOutraEmpresa,
                CodigoErro::Certificado,
            ),
            (
                ErroEmissor::CertificadoAmbiguo {
                    empresa: cnpj(),
                    disponiveis: "a1, b1".to_owned(),
                },
                CodigoErro::Certificado,
            ),
            (
                ErroEmissor::EstadoInvalido {
                    id: 1,
                    estado: "rejeitada",
                    acao: "confirmar",
                },
                CodigoErro::Conflito,
            ),
            (
                ErroEmissor::Divergencia { campo: "x" },
                CodigoErro::Validacao,
            ),
            (
                ErroEmissor::ReconciliacaoNecessaria(1),
                CodigoErro::Conflito,
            ),
            (ErroEmissor::EmAndamento(1), CodigoErro::Conflito),
        ];
        for (erro, esperado) in casos_emissor {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }

        let casos_bootstrap: Vec<(ErroBootstrap, CodigoErro)> = vec![
            (ErroBootstrap::CofreAusente("x".into()), CodigoErro::Cofre),
            (
                ErroBootstrap::DiretorioDados("x".to_owned()),
                CodigoErro::Cofre,
            ),
            (ErroBootstrap::Caminho("x".to_owned()), CodigoErro::Arquivo),
            (ErroBootstrap::Kek("x".to_owned()), CodigoErro::Cofre),
            (ErroBootstrap::KekAusente, CodigoErro::Cofre),
            (ErroBootstrap::Chaveiro("x".to_owned()), CodigoErro::Cofre),
            (
                ErroBootstrap::ChaveSemEntrada("x".into()),
                CodigoErro::Cofre,
            ),
            (
                ErroBootstrap::ChaveJaExistente("x".into()),
                CodigoErro::Cofre,
            ),
            (ErroBootstrap::Aleatorio("x".to_owned()), CodigoErro::Cofre),
            (
                ErroBootstrap::Cofre(ErroCofre::Certificado(ErroCertificado::ArquivoInvalido)),
                CodigoErro::Certificado,
            ),
            (
                ErroBootstrap::Journal(ErroEmissor::Journal("x".to_owned())),
                CodigoErro::Journal,
            ),
            (
                ErroBootstrap::Transporte(transporte()),
                CodigoErro::Transporte,
            ),
            (
                ErroBootstrap::Nfse(ErroNfse::Duplicidade("x".to_owned())),
                CodigoErro::Conflito,
            ),
            (
                ErroBootstrap::Diagnostico("x".to_owned()),
                CodigoErro::Interno,
            ),
        ];
        for (erro, esperado) in casos_bootstrap {
            assert_eq!(codigo_de_erro(&erro), esperado, "{erro}");
        }
        #[cfg(any(debug_assertions, feature = "replay"))]
        assert_eq!(
            codigo_de_erro(&ErroBootstrap::Replay("x".to_owned())),
            CodigoErro::Arquivo
        );
    }
}
