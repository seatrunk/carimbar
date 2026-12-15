//! Diagnóstico ponta a ponta do ambiente de emissão.
//!
//! O relatório é montado aqui, uma única vez, para CLI, Python e MCP: cofre e
//! KEK, perfil fiscal, certificado, ambiente e kill switch, convênio municipal
//! no ADN e sondas mTLS da Sefin e do ADN.
//!
//! Cada verificação é independente: uma falha nunca interrompe as seguintes, e
//! todas aparecem no relatório com chave estável, situação, classificação
//! quando for sonda mTLS e uma mensagem legível. Nada é escrito no serviço: a
//! consulta de convênio é de leitura e as sondas enviam um único `GET`.
//!
//! # Exemplo
//!
//! ```no_run
//! use carimbar::diagnostico::Diagnostico;
//! use carimbar::types::{Cnpj, TpAmb};
//! use std::time::SystemTime;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let empresa = Cnpj::parse("00000001000136")?;
//! let relatorio = Diagnostico::novo(
//!     empresa,
//!     TpAmb::Homologacao,
//!     &carimbar::KillSwitchAmbiente,
//!     SystemTime::now(),
//! )
//! .executar();
//! assert_eq!(relatorio.verificacoes.len(), 7);
//! # Ok(())
//! # }
//! ```

use std::time::SystemTime;

use serde::Serialize;

use crate::bootstrap::formatar_tempo;
use crate::cert::CertificadoA1;
use crate::emissor::KillSwitch;
use crate::endpoints::{ConsultaNfse, ServicoNfse, resolver_nfse};
use crate::journal::Journal;
use crate::nfse::{ClienteParametros, Executor};
use crate::transport::SondaMtls;
use crate::types::{Cnpj, TpAmb};
use crate::vault::{Cofre, PerfilEmpresa};

/// Variáveis de ambiente que apontam as sondas para outro endereço.
#[cfg(any(debug_assertions, feature = "replay"))]
const VARIAVEL_SONDA_SEFIN: &str = "CARIMBAR_SONDA_SEFIN";
/// Variável de ambiente da sonda do ADN.
#[cfg(any(debug_assertions, feature = "replay"))]
const VARIAVEL_SONDA_ADN: &str = "CARIMBAR_SONDA_ADN";

/// Chave estável da verificação de cofre e KEK.
pub const CHAVE_COFRE: &str = "cofre";
/// Chave estável da verificação de perfil fiscal.
pub const CHAVE_PERFIL: &str = "perfil";
/// Chave estável da verificação de certificado.
pub const CHAVE_CERTIFICADO: &str = "certificado";
/// Chave estável da verificação de ambiente e kill switch.
pub const CHAVE_AMBIENTE: &str = "ambiente";
/// Chave estável da verificação de convênio municipal.
pub const CHAVE_CONVENIO: &str = "convenio";
/// Chave estável da sonda mTLS da Sefin.
pub const CHAVE_SEFIN: &str = "sefin";
/// Chave estável da sonda mTLS do ADN.
pub const CHAVE_ADN: &str = "adn";

/// Situação de uma verificação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StatusVerificacao {
    /// A verificação passou.
    Ok,
    /// A verificação falhou.
    Falha,
}

impl StatusVerificacao {
    /// Texto canônico em `snake_case`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Falha => "falha",
        }
    }
}

impl std::fmt::Display for StatusVerificacao {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Uma verificação do relatório de diagnóstico.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerificacaoDiagnostico {
    /// Chave estável, uma das constantes deste módulo.
    pub chave: &'static str,
    /// Situação da verificação.
    pub status: StatusVerificacao,
    /// Classificação da sonda mTLS, quando a verificação for uma sonda.
    pub classificacao: Option<&'static str>,
    /// Mensagem legível, sem segredo, certificado ou conteúdo de resposta.
    pub detalhe: String,
}

impl VerificacaoDiagnostico {
    /// `true` quando a verificação passou.
    pub fn sucesso(&self) -> bool {
        self.status == StatusVerificacao::Ok
    }
}

/// Relatório do diagnóstico, serializável para JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RelatorioDiagnostico {
    /// `true` somente quando todas as verificações passaram.
    pub ok: bool,
    /// CNPJ diagnosticado.
    pub empresa: String,
    /// Ambiente efetivo, `homologacao` ou `producao`.
    pub ambiente: String,
    /// Verificações, sempre na mesma ordem.
    pub verificacoes: Vec<VerificacaoDiagnostico>,
}

impl RelatorioDiagnostico {
    /// Verificação pela chave estável.
    pub fn verificacao(&self, chave: &str) -> Option<&VerificacaoDiagnostico> {
        self.verificacoes
            .iter()
            .find(|verificacao| verificacao.chave == chave)
    }

    /// Situação de uma verificação pela chave; `None` quando ela não existe.
    pub fn status(&self, chave: &str) -> Option<StatusVerificacao> {
        self.verificacao(chave)
            .map(|verificacao| verificacao.status)
    }

    /// `true` quando a verificação existe e falhou.
    pub fn falhou(&self, chave: &str) -> bool {
        self.status(chave) == Some(StatusVerificacao::Falha)
    }

    /// `true` quando a verificação existe e passou.
    pub fn passou(&self, chave: &str) -> bool {
        self.status(chave) == Some(StatusVerificacao::Ok)
    }
}

/// URLs usadas pelas sondas mTLS.
///
/// `None` usa o endpoint publicado para o ambiente; valores explícitos
/// existem para testes locais, sempre em build de depuração.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UrlsSonda {
    /// URL da Sefin.
    pub sefin: Option<String>,
    /// URL do ADN.
    pub adn: Option<String>,
}

impl UrlsSonda {
    /// Lê as URLs de teste das variáveis de ambiente em build de depuração.
    ///
    /// Em release o resultado é sempre vazio: o portão fica dentro do próprio
    /// tipo, para valer em CLI, MCP e Python. Variáveis definidas e vazias
    /// contam como ausentes.
    #[cfg(debug_assertions)]
    pub fn do_ambiente() -> Self {
        Self::do_ambiente_teste()
    }

    /// Lê as URLs de teste das variáveis de ambiente em build de depuração.
    ///
    /// Em release o resultado é sempre vazio: o portão fica dentro do próprio
    /// tipo, para valer em CLI, MCP e Python. Variáveis definidas e vazias
    /// contam como ausentes.
    #[cfg(not(debug_assertions))]
    pub fn do_ambiente() -> Self {
        Self::default()
    }

    /// Lê as URLs de teste das variáveis de ambiente sem o portão de release.
    ///
    /// Use apenas em testes ou em replay explicitamente habilitado; o
    /// chamador de release não deve expor esta leitura.
    #[cfg(any(debug_assertions, feature = "replay"))]
    pub fn do_ambiente_teste() -> Self {
        let sefin = std::env::var(VARIAVEL_SONDA_SEFIN)
            .ok()
            .map(|valor| valor.trim().to_owned())
            .filter(|valor| !valor.is_empty());
        let adn = std::env::var(VARIAVEL_SONDA_ADN)
            .ok()
            .map(|valor| valor.trim().to_owned())
            .filter(|valor| !valor.is_empty());
        Self { sefin, adn }
    }

    /// `true` quando alguma URL de teste foi configurada.
    pub fn configurada(&self) -> bool {
        self.sefin.is_some() || self.adn.is_some()
    }
}

/// Entrada do diagnóstico: tudo o que as verificações podem precisar.
///
/// Campos opcionais representam ausência real de recurso (cofre fechado,
/// transporte indisponível); a verificação correspondente falha com o motivo e
/// as demais continuam.
pub struct Diagnostico<'a> {
    /// Empresa diagnosticada.
    pub empresa: Cnpj,
    /// Ambiente efetivo das sondas e do convênio.
    pub ambiente: TpAmb,
    /// Kill switch consultado na verificação de ambiente.
    pub kill_switch: &'a dyn KillSwitch,
    /// Relógio usado na validade do certificado.
    pub relogio: SystemTime,
    /// Certificado escolhido explicitamente; `None` resolve pelo cofre.
    pub certificado: Option<&'a str>,
    /// Cofre aberto.
    pub cofre: Option<&'a Cofre>,
    /// Motivo da indisponibilidade do cofre, quando ele não abriu.
    pub falha_cofre: Option<String>,
    /// Motivo da indisponibilidade do journal em leitura.
    pub falha_journal: Option<String>,
    /// Executor usado na consulta de convênio.
    pub executor: Option<&'a dyn Executor>,
    /// Motivo da indisponibilidade do executor de convênio.
    pub falha_executor: Option<String>,
    /// Sonda mTLS das verificações de Sefin e ADN.
    pub sonda: Option<&'a dyn SondaMtls>,
    /// Motivo da indisponibilidade da sonda.
    pub falha_sonda: Option<String>,
    /// URLs de teste das sondas.
    pub urls: UrlsSonda,
    /// `true` quando o ambiente foi escolhido na linha de comando.
    pub ambiente_forcado: bool,
}

impl<'a> Diagnostico<'a> {
    /// Cria a entrada mínima; os demais campos começam vazios.
    pub fn novo(
        empresa: Cnpj,
        ambiente: TpAmb,
        kill_switch: &'a dyn KillSwitch,
        relogio: SystemTime,
    ) -> Self {
        Self {
            empresa,
            ambiente,
            kill_switch,
            relogio,
            certificado: None,
            cofre: None,
            falha_cofre: None,
            falha_journal: None,
            executor: None,
            falha_executor: None,
            sonda: None,
            falha_sonda: None,
            urls: UrlsSonda::default(),
            ambiente_forcado: false,
        }
    }

    /// Executa as sete verificações, na ordem, sem interromper na primeira.
    pub fn executar(&self) -> RelatorioDiagnostico {
        let perfil = self.perfil();
        let verificacoes = vec![
            self.verificar_cofre(),
            verificar_perfil(&perfil),
            self.verificar_certificado(),
            self.verificar_ambiente(),
            self.verificar_convenio(&perfil),
            self.verificar_sonda(ChaveSonda::Sefin),
            self.verificar_sonda(ChaveSonda::Adn),
        ];
        let ok = verificacoes.iter().all(VerificacaoDiagnostico::sucesso);
        RelatorioDiagnostico {
            ok,
            empresa: self.empresa.as_str().to_owned(),
            ambiente: ambiente_texto(self.ambiente).to_owned(),
            verificacoes,
        }
    }

    fn perfil(&self) -> Result<PerfilEmpresa, String> {
        let Some(cofre) = self.cofre else {
            return Err(self.motivo_sem_cofre());
        };
        let perfil = cofre
            .perfil(&self.empresa)
            .map_err(|erro| format!("cofre: {erro}"))?
            .ok_or_else(|| format!("perfil fiscal ausente para {}", self.empresa))?;
        perfil
            .validar()
            .map_err(|erro| format!("perfil fiscal inválido: {erro}"))?;
        Ok(perfil)
    }

    fn motivo_sem_cofre(&self) -> String {
        match &self.falha_cofre {
            Some(motivo) => format!("cofre indisponível: {motivo}"),
            None => "cofre indisponível".to_owned(),
        }
    }

    fn verificar_cofre(&self) -> VerificacaoDiagnostico {
        let Some(cofre) = self.cofre else {
            return falha(CHAVE_COFRE, self.motivo_sem_cofre());
        };
        match cofre.listar(&self.empresa) {
            Ok(lista) => sucesso(
                CHAVE_COFRE,
                format!(
                    "cofre e KEK acessíveis; {} certificado(s) da empresa",
                    lista.len()
                ),
            ),
            Err(erro) => falha(CHAVE_COFRE, format!("cofre: {erro}")),
        }
    }

    fn verificar_certificado(&self) -> VerificacaoDiagnostico {
        let Some(cofre) = self.cofre else {
            return falha(CHAVE_CERTIFICADO, self.motivo_sem_cofre());
        };
        let id = match self.certificado.map(str::trim).filter(|id| !id.is_empty()) {
            Some(id) => id.to_owned(),
            None => match cofre.listar(&self.empresa) {
                Ok(lista) => match lista.as_slice() {
                    [] => {
                        return falha(
                            CHAVE_CERTIFICADO,
                            format!("certificado ausente para {}", self.empresa),
                        );
                    }
                    [unico] => unico.id.clone(),
                    varios => {
                        let disponiveis = varios
                            .iter()
                            .map(|meta| meta.id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        return falha(
                            CHAVE_CERTIFICADO,
                            format!("certificado ambíguo; escolha um entre {disponiveis}"),
                        );
                    }
                },
                Err(erro) => return falha(CHAVE_CERTIFICADO, format!("cofre: {erro}")),
            },
        };
        match cofre.certificado_para_diagnostico(&self.empresa, &id) {
            Ok(certificado) => avaliar_certificado(&certificado, &id, &self.empresa, self.relogio),
            Err(erro) => falha(CHAVE_CERTIFICADO, format!("certificado {id}: {erro}")),
        }
    }

    fn verificar_ambiente(&self) -> VerificacaoDiagnostico {
        let liberado = self.kill_switch.producao_permitida();
        let origem = if self.ambiente_forcado {
            "ambiente escolhido na linha de comando; ".to_owned()
        } else if let Some(motivo) = &self.falha_journal {
            format!("journal indisponível ({motivo}); ")
        } else {
            String::new()
        };
        match (self.ambiente, liberado) {
            (TpAmb::Homologacao, _) => sucesso(
                CHAVE_AMBIENTE,
                format!(
                    "{origem}homologação (produção restrita); kill switch de produção {}",
                    if liberado { "liberado" } else { "bloqueado" }
                ),
            ),
            (TpAmb::Producao, true) => sucesso(
                CHAVE_AMBIENTE,
                format!("{origem}produção com kill switch liberado"),
            ),
            (TpAmb::Producao, false) => falha(
                CHAVE_AMBIENTE,
                format!("{origem}produção com kill switch bloqueado: defina CARIMBAR_PRODUCAO=1"),
            ),
        }
    }

    fn verificar_convenio(&self, perfil: &Result<PerfilEmpresa, String>) -> VerificacaoDiagnostico {
        let perfil = match perfil {
            Ok(perfil) => perfil,
            Err(motivo) => return falha(CHAVE_CONVENIO, motivo.clone()),
        };
        let Some(executor) = self.executor else {
            let detalhe = match &self.falha_executor {
                Some(motivo) => format!(
                    "executor de transporte indisponível para consultar o convênio: {motivo}"
                ),
                None => "executor de transporte indisponível para consultar o convênio".to_owned(),
            };
            return falha(CHAVE_CONVENIO, detalhe);
        };
        let cliente = ClienteParametros::new(self.ambiente, executor, None);
        match cliente.consultar_convenio(&perfil.municipio, true) {
            Ok(convenio) => {
                if convenio.tipo_convenio.trim().is_empty() {
                    return falha(
                        CHAVE_CONVENIO,
                        format!(
                            "município {} sem tipo de convênio informado pelo ADN",
                            perfil.municipio
                        ),
                    );
                }
                sucesso(
                    CHAVE_CONVENIO,
                    format!(
                        "convênio do município {}: tipo {}, aderente ao emissor nacional {}",
                        perfil.municipio,
                        convenio.tipo_convenio,
                        convenio.aderente_emissor_nacional
                    ),
                )
            }
            Err(erro) => falha(
                CHAVE_CONVENIO,
                format!("convênio do município {}: {erro}", perfil.municipio),
            ),
        }
    }

    fn verificar_sonda(&self, alvo: ChaveSonda) -> VerificacaoDiagnostico {
        let chave = alvo.chave();
        let Some(sonda) = self.sonda else {
            let motivo = self
                .falha_sonda
                .clone()
                .unwrap_or_else(|| "sonda mTLS indisponível".to_owned());
            return falha(chave, motivo);
        };
        let url = match self.url_sonda(alvo) {
            Ok(url) => url,
            Err(motivo) => return falha(chave, motivo),
        };
        let resultado = sonda.sondar(&url);
        let status = if resultado.sucesso() {
            StatusVerificacao::Ok
        } else {
            StatusVerificacao::Falha
        };
        VerificacaoDiagnostico {
            chave,
            status,
            classificacao: Some(resultado.classificacao.as_str()),
            detalhe: format!("{}: {}", url, resultado.detalhe),
        }
    }

    fn url_sonda(&self, alvo: ChaveSonda) -> Result<String, String> {
        if let Some(url) = alvo.url_override(&self.urls) {
            return Ok(url);
        }
        let endpoint = resolver_nfse(&ConsultaNfse::new(alvo.servico(), self.ambiente))
            .map_err(|erro| format!("endpoint não publicado para o ambiente: {erro}"))?;
        endpoint
            .preencher(alvo.parametros())
            .map_err(|erro| format!("endpoint da sonda: {erro}"))
    }
}

/// Alvo de uma sonda mTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ChaveSonda {
    Sefin,
    Adn,
}

impl ChaveSonda {
    fn chave(self) -> &'static str {
        match self {
            Self::Sefin => CHAVE_SEFIN,
            Self::Adn => CHAVE_ADN,
        }
    }

    fn servico(self) -> ServicoNfse {
        match self {
            Self::Sefin => ServicoNfse::EmitirDps,
            Self::Adn => ServicoNfse::DistribuicaoDfe,
        }
    }

    fn parametros(self) -> &'static [(&'static str, &'static str)] {
        match self {
            Self::Sefin => &[],
            Self::Adn => &[("nsu", "0")],
        }
    }

    fn url_override(self, urls: &UrlsSonda) -> Option<String> {
        match self {
            Self::Sefin => urls.sefin.clone(),
            Self::Adn => urls.adn.clone(),
        }
    }
}

/// Texto canônico do ambiente.
pub fn ambiente_texto(ambiente: TpAmb) -> &'static str {
    match ambiente {
        TpAmb::Producao => "producao",
        TpAmb::Homologacao => "homologacao",
    }
}

/// Lê o ambiente a partir do texto aceito na linha de comando.
pub fn ambiente_de_texto(texto: &str) -> Result<TpAmb, String> {
    match texto.trim().to_ascii_lowercase().as_str() {
        "producao" | "produção" => Ok(TpAmb::Producao),
        "homologacao" | "homologação" | "producao-restrita" | "produção-restrita" => {
            Ok(TpAmb::Homologacao)
        }
        outro => Err(format!(
            "ambiente {outro:?} inválido; use homologacao ou producao"
        )),
    }
}

/// Resolve o certificado do diagnóstico sem depender de journal criado.
///
/// A ordem é escolha explícita, certificado de produção lido do journal em
/// somente leitura e certificado único do cofre. Erros de cofre ausente,
/// certificado ausente ou ambíguo são devolvidos como texto para o relatório.
pub fn resolver_certificado_diagnostico(
    cofre: Option<&Cofre>,
    journal: Option<&Journal>,
    empresa: &Cnpj,
    escolhido: Option<&str>,
) -> Result<String, String> {
    if let Some(id) = escolhido.map(str::trim).filter(|id| !id.is_empty()) {
        return Ok(id.to_owned());
    }
    if let Some(journal) = journal
        && let Ok(Some(id)) = journal.certificado_producao(empresa)
    {
        return Ok(id);
    }
    let Some(cofre) = cofre else {
        return Err("cofre indisponível".to_owned());
    };
    match cofre.listar(empresa) {
        Ok(lista) => match lista.as_slice() {
            [] => Err(format!("certificado ausente para {empresa}")),
            [unico] => Ok(unico.id.clone()),
            varios => {
                let disponiveis = varios
                    .iter()
                    .map(|meta| meta.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                Err(format!(
                    "certificado ambíguo; escolha um entre {disponiveis}"
                ))
            }
        },
        Err(erro) => Err(format!("cofre: {erro}")),
    }
}

/// Avalia presença, titular e validade de um certificado A1 já aberto.
///
/// O titular precisa ser o CNPJ da empresa e o relógio do emissor precisa
/// estar dentro da janela de validade da folha.
pub fn avaliar_certificado(
    certificado: &CertificadoA1,
    id: &str,
    empresa: &Cnpj,
    relogio: SystemTime,
) -> VerificacaoDiagnostico {
    if certificado.cnpj() != empresa {
        return falha(
            CHAVE_CERTIFICADO,
            format!(
                "titular do certificado {id} é {} e difere do CNPJ {empresa} da empresa",
                certificado.cnpj()
            ),
        );
    }
    if relogio < certificado.valido_desde() {
        return falha(
            CHAVE_CERTIFICADO,
            format!(
                "certificado {id} ainda não é válido: começa em {}",
                formatar_tempo(certificado.valido_desde())
            ),
        );
    }
    if relogio > certificado.valido_ate() {
        return falha(
            CHAVE_CERTIFICADO,
            format!(
                "certificado {id} vencido em {}",
                formatar_tempo(certificado.valido_ate())
            ),
        );
    }
    sucesso(
        CHAVE_CERTIFICADO,
        format!(
            "certificado {id} válido até {} para {}",
            formatar_tempo(certificado.valido_ate()),
            certificado.cnpj()
        ),
    )
}

fn verificar_perfil(perfil: &Result<PerfilEmpresa, String>) -> VerificacaoDiagnostico {
    match perfil {
        Ok(perfil) => sucesso(
            CHAVE_PERFIL,
            format!(
                "perfil fiscal válido: {} no município {}, série {}",
                perfil.razao_social, perfil.municipio, perfil.serie_padrao
            ),
        ),
        Err(motivo) => falha(CHAVE_PERFIL, motivo.clone()),
    }
}

fn sucesso(chave: &'static str, detalhe: impl Into<String>) -> VerificacaoDiagnostico {
    VerificacaoDiagnostico {
        chave,
        status: StatusVerificacao::Ok,
        classificacao: None,
        detalhe: detalhe.into(),
    }
}

fn falha(chave: &'static str, detalhe: impl Into<String>) -> VerificacaoDiagnostico {
    VerificacaoDiagnostico {
        chave,
        status: StatusVerificacao::Falha,
        classificacao: None,
        detalhe: detalhe.into(),
    }
}
