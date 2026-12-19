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
use crate::types::{Cnpj, Decimal, TpAmb};
use crate::vault::{Cofre, ErroCofre, OpSimplesNacional, PerfilEmpresa};

/// Identificador de `dados_necessarios` para o CNPJ da empresa.
pub const DADO_CNPJ: &str = "cnpj";
/// Identificador de `dados_necessarios` para o arquivo PFX ou P12 do certificado A1.
pub const DADO_CERTIFICADO_ARQUIVO: &str = "certificado_arquivo";
/// Identificador de `dados_necessarios` para a senha do PFX, lida apenas de
/// `CARIMBAR_SENHA_PFX`.
pub const DADO_CERTIFICADO_SENHA: &str = "certificado_senha";
/// Identificador de `dados_necessarios` para o identificador local do
/// certificado no cofre.
pub const DADO_CERTIFICADO_ID: &str = "certificado_id";
/// Identificador de `dados_necessarios` para a razão social da empresa.
pub const DADO_RAZAO_SOCIAL: &str = "razao_social";
/// Identificador de `dados_necessarios` para o código IBGE do município.
pub const DADO_MUNICIPIO_IBGE: &str = "municipio_ibge";
/// Identificador de `dados_necessarios` para a opção do Simples Nacional.
pub const DADO_OP_SIMP_NAC: &str = "op_simp_nac";
/// Identificador de `dados_necessarios` para a inscrição municipal opcional.
pub const DADO_INSCRICAO_MUNICIPAL: &str = "inscricao_municipal";
/// Identificador de `dados_necessarios` para o e-mail opcional.
pub const DADO_EMAIL: &str = "email";
/// Identificador de `dados_necessarios` para a série padrão da DPS.
pub const DADO_SERIE_DPS: &str = "serie_dps";
/// Identificador de `dados_necessarios` para o regime de apuração do Simples
/// Nacional.
pub const DADO_REG_AP_TRIB_SN: &str = "reg_ap_trib_sn";
/// Identificador de `dados_necessarios` para o percentual de tributos do
/// Simples Nacional.
pub const DADO_P_TOT_TRIB_SN: &str = "p_tot_trib_sn";
/// Identificador de `dados_necessarios` para o regime especial de tributação.
pub const DADO_REGIME_ESPECIAL: &str = "regime_especial";

/// Lista pública de identificadores válidos de `dados_necessarios`.
///
/// É a fonte única do código para a tabela `dados-configuracao` da
/// documentação de instalação.
pub const DADOS_NECESSARIOS_VALIDOS: &[&str] = &[
    DADO_CNPJ,
    DADO_CERTIFICADO_ARQUIVO,
    DADO_CERTIFICADO_SENHA,
    DADO_CERTIFICADO_ID,
    DADO_RAZAO_SOCIAL,
    DADO_MUNICIPIO_IBGE,
    DADO_OP_SIMP_NAC,
    DADO_INSCRICAO_MUNICIPAL,
    DADO_EMAIL,
    DADO_SERIE_DPS,
    DADO_REG_AP_TRIB_SN,
    DADO_P_TOT_TRIB_SN,
    DADO_REGIME_ESPECIAL,
];

/// Alias público da lista canônica de identificadores de configuração.
pub const DADOS_CONFIGURACAO: &[&str] = DADOS_NECESSARIOS_VALIDOS;

const CAMPOS_PERFIL_OBRIGATORIOS: &[&str] = &[
    DADO_RAZAO_SOCIAL,
    DADO_MUNICIPIO_IBGE,
    DADO_OP_SIMP_NAC,
    DADO_SERIE_DPS,
];

const ID_CERTIFICADO_SUGERIDO: &str = "a1-principal";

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
    /// A verificação depende de outra que falhou e não pôde ser concluída.
    NaoVerificado,
}

impl StatusVerificacao {
    /// Texto canônico em `snake_case`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Falha => "falha",
            Self::NaoVerificado => "nao_verificado",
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
    /// Comando exato que corrige o item, ou `None` quando o status é `ok`.
    pub acao: Option<String>,
    /// Pergunta pronta em pt-BR para obter dado que só o usuário possui.
    pub pergunta: Option<String>,
    /// Identificadores da tabela `dados-configuracao` necessários ao item.
    pub dados_necessarios: Vec<&'static str>,
}

impl VerificacaoDiagnostico {
    /// `true` quando a verificação passou.
    pub fn sucesso(&self) -> bool {
        self.status == StatusVerificacao::Ok
    }

    /// `true` quando a verificação ficou pendente de outra que falhou.
    pub fn nao_verificado(&self) -> bool {
        self.status == StatusVerificacao::NaoVerificado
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
        let perfil = self.estado_perfil();
        let verificacoes = vec![
            self.verificar_cofre(),
            verificar_perfil(&self.empresa, &perfil),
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

    fn estado_perfil(&self) -> EstadoPerfil {
        let Some(cofre) = self.cofre else {
            return EstadoPerfil::CofreIndisponivel(self.motivo_sem_cofre());
        };
        match cofre.perfil(&self.empresa) {
            Ok(Some(perfil)) => match perfil.validar() {
                Ok(()) => EstadoPerfil::Valido(perfil),
                Err(erro) => EstadoPerfil::Invalido {
                    motivo: format!("perfil fiscal inválido: {erro}"),
                    dados: campos_invalidos_perfil(&perfil),
                },
            },
            Ok(None) => EstadoPerfil::Ausente,
            Err(erro) => EstadoPerfil::Invalido {
                motivo: format!("perfil fiscal inválido: {erro}"),
                dados: dados_do_erro_perfil(&erro),
            },
        }
    }

    fn motivo_sem_cofre(&self) -> String {
        match &self.falha_cofre {
            Some(motivo) => format!("cofre indisponível: {motivo}"),
            None => "cofre indisponível".to_owned(),
        }
    }

    fn verificar_cofre(&self) -> VerificacaoDiagnostico {
        let Some(cofre) = self.cofre else {
            return falha_com(
                CHAVE_COFRE,
                self.motivo_sem_cofre(),
                Some(acao_cofre()),
                None,
                Vec::new(),
            );
        };
        match cofre.listar(&self.empresa) {
            Ok(lista) => sucesso(
                CHAVE_COFRE,
                format!(
                    "cofre e KEK acessíveis; {} certificado(s) da empresa",
                    lista.len()
                ),
            ),
            Err(erro) => falha_com(
                CHAVE_COFRE,
                format!("cofre: {erro}"),
                Some(acao_cofre()),
                None,
                Vec::new(),
            ),
        }
    }

    fn verificar_certificado(&self) -> VerificacaoDiagnostico {
        let Some(cofre) = self.cofre else {
            return nao_verificado(CHAVE_CERTIFICADO, self.motivo_sem_cofre(), acao_cofre());
        };
        let id = match self.certificado.map(str::trim).filter(|id| !id.is_empty()) {
            Some(id) => id.to_owned(),
            None => match cofre.listar(&self.empresa) {
                Ok(lista) => match lista.as_slice() {
                    [] => {
                        return falha_certificado(
                            CHAVE_CERTIFICADO,
                            format!("certificado ausente para {}", self.empresa),
                            acao_importar_certificado(&self.empresa, ID_CERTIFICADO_SUGERIDO),
                            pergunta_certificado(&self.empresa),
                            dados_certificado(),
                        );
                    }
                    [unico] => unico.id.clone(),
                    varios => {
                        let disponiveis = varios
                            .iter()
                            .map(|meta| meta.id.as_str())
                            .collect::<Vec<_>>()
                            .join(", ");
                        let pergunta = format!(
                            "Qual dos certificados importados devo usar para {}: {disponiveis}?",
                            self.empresa
                        );
                        return falha_com(
                            CHAVE_CERTIFICADO,
                            format!("certificado ambíguo; escolha um entre {disponiveis}"),
                            Some(format!(
                                "carimbar --empresa {} --certificado <id> diagnostico --json",
                                self.empresa
                            )),
                            Some(pergunta),
                            vec![DADO_CERTIFICADO_ID],
                        );
                    }
                },
                Err(erro) => {
                    return falha_com(
                        CHAVE_CERTIFICADO,
                        format!("cofre: {erro}"),
                        Some(acao_cofre()),
                        None,
                        Vec::new(),
                    );
                }
            },
        };
        match cofre.certificado_para_diagnostico(&self.empresa, &id) {
            Ok(certificado) => avaliar_certificado(&certificado, &id, &self.empresa, self.relogio),
            Err(ErroCofre::CertificadoNaoEncontrado) => falha_certificado(
                CHAVE_CERTIFICADO,
                format!("certificado {id}: certificado não encontrado"),
                acao_importar_certificado(&self.empresa, &id),
                pergunta_certificado(&self.empresa),
                dados_certificado(),
            ),
            Err(erro) => falha_com(
                CHAVE_CERTIFICADO,
                format!("certificado {id}: {erro}"),
                Some(acao_cofre()),
                None,
                Vec::new(),
            ),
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
            (TpAmb::Producao, false) => falha_com(
                CHAVE_AMBIENTE,
                format!("{origem}produção com kill switch bloqueado: defina CARIMBAR_PRODUCAO=1"),
                Some(format!(
                    "CARIMBAR_PRODUCAO=1 carimbar --empresa {} diagnostico --ambiente producao --json",
                    self.empresa
                )),
                None,
                Vec::new(),
            ),
        }
    }

    fn verificar_convenio(&self, perfil: &EstadoPerfil) -> VerificacaoDiagnostico {
        let perfil = match perfil {
            EstadoPerfil::Valido(perfil) => perfil,
            EstadoPerfil::CofreIndisponivel(motivo) => {
                return nao_verificado(
                    CHAVE_CONVENIO,
                    motivo.clone(),
                    acao_externa(
                        "O convênio municipal depende do ADN e da prefeitura; sem correção local, corrija antes o cofre e encaminhe o erro à prefeitura ou ao ADN se persistir.",
                        &self.empresa,
                    ),
                );
            }
            EstadoPerfil::Ausente => {
                return falha_externa(
                    CHAVE_CONVENIO,
                    format!("perfil fiscal ausente para {}", self.empresa),
                    "O convênio municipal é definido no ADN e na prefeitura; sem correção local, configure antes o perfil fiscal e encaminhe à prefeitura ou ao ADN se o município continuar sem convênio.",
                    &self.empresa,
                );
            }
            EstadoPerfil::Invalido { motivo, .. } => {
                return falha_externa(
                    CHAVE_CONVENIO,
                    motivo.clone(),
                    "O convênio municipal é definido no ADN e na prefeitura; sem correção local, corrija antes o perfil fiscal e encaminhe à prefeitura ou ao ADN se o município continuar sem convênio.",
                    &self.empresa,
                );
            }
        };
        let Some(executor) = self.executor else {
            let detalhe = match &self.falha_executor {
                Some(motivo) => format!(
                    "executor de transporte indisponível para consultar o convênio: {motivo}"
                ),
                None => "executor de transporte indisponível para consultar o convênio".to_owned(),
            };
            return falha_externa(
                CHAVE_CONVENIO,
                detalhe,
                "O convênio é consultado no ADN; sem correção local, verifique certificado e conectividade e encaminhe o erro à prefeitura ou ao ADN se persistir.",
                &self.empresa,
            );
        };
        let cliente = ClienteParametros::new(self.ambiente, executor, None);
        match cliente.consultar_convenio(&perfil.municipio, true) {
            Ok(convenio) => {
                if convenio.tipo_convenio.trim().is_empty() {
                    return falha_externa(
                        CHAVE_CONVENIO,
                        format!(
                            "município {} sem tipo de convênio informado pelo ADN",
                            perfil.municipio
                        ),
                        "O convênio municipal é definido no ADN e na prefeitura; sem correção local, consulte a prefeitura e encaminhe o município ao ADN se necessário.",
                        &self.empresa,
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
            Err(erro) => falha_externa(
                CHAVE_CONVENIO,
                format!("convênio do município {}: {erro}", perfil.municipio),
                "O convênio municipal depende do ADN e da prefeitura; sem correção local, verifique certificado, conectividade e o município e encaminhe o erro à prefeitura ou ao ADN.",
                &self.empresa,
            ),
        }
    }

    fn verificar_sonda(&self, alvo: ChaveSonda) -> VerificacaoDiagnostico {
        let chave = alvo.chave();
        let orientacao = alvo.orientacao_externa();
        let Some(sonda) = self.sonda else {
            let motivo = self
                .falha_sonda
                .clone()
                .unwrap_or_else(|| "sonda mTLS indisponível".to_owned());
            if self.cofre.is_none() {
                return nao_verificado(chave, motivo, acao_externa(orientacao, &self.empresa));
            }
            return falha_externa(chave, motivo, orientacao, &self.empresa);
        };
        let url = match self.url_sonda(alvo) {
            Ok(url) => url,
            Err(motivo) => return falha_externa(chave, motivo, orientacao, &self.empresa),
        };
        let resultado = sonda.sondar(&url);
        let status = if resultado.sucesso() {
            StatusVerificacao::Ok
        } else {
            StatusVerificacao::Falha
        };
        let mut verificacao = VerificacaoDiagnostico {
            chave,
            status,
            classificacao: Some(resultado.classificacao.as_str()),
            detalhe: format!("{}: {}", url, resultado.detalhe),
            acao: None,
            pergunta: None,
            dados_necessarios: Vec::new(),
        };
        if !verificacao.sucesso() {
            verificacao.acao = Some(acao_externa(orientacao, &self.empresa));
        }
        verificacao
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

    fn orientacao_externa(self) -> &'static str {
        match self {
            Self::Sefin => {
                "A Sefin é um serviço externo; sem correção local, verifique certificado, conectividade e disponibilidade e encaminhe o erro ao suporte da Sefin se persistir."
            }
            Self::Adn => {
                "O ADN é um serviço externo; sem correção local, verifique certificado, conectividade e disponibilidade e encaminhe o erro ao suporte do ADN se persistir."
            }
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
        return falha_com(
            CHAVE_CERTIFICADO,
            format!(
                "titular do certificado {id} é {} e difere do CNPJ {empresa} da empresa",
                certificado.cnpj()
            ),
            Some(acao_importar_certificado(empresa, ID_CERTIFICADO_SUGERIDO)),
            Some(pergunta_certificado(empresa)),
            vec![
                DADO_CNPJ,
                DADO_CERTIFICADO_ARQUIVO,
                DADO_CERTIFICADO_SENHA,
                DADO_CERTIFICADO_ID,
            ],
        );
    }
    if relogio < certificado.valido_desde() {
        return falha_certificado(
            CHAVE_CERTIFICADO,
            format!(
                "certificado {id} ainda não é válido: começa em {}",
                formatar_tempo(certificado.valido_desde())
            ),
            acao_importar_certificado(empresa, ID_CERTIFICADO_SUGERIDO),
            pergunta_certificado(empresa),
            dados_certificado(),
        );
    }
    if relogio > certificado.valido_ate() {
        return falha_certificado(
            CHAVE_CERTIFICADO,
            format!(
                "certificado {id} vencido em {}",
                formatar_tempo(certificado.valido_ate())
            ),
            acao_importar_certificado(empresa, ID_CERTIFICADO_SUGERIDO),
            pergunta_certificado(empresa),
            dados_certificado(),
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

enum EstadoPerfil {
    Valido(PerfilEmpresa),
    Ausente,
    Invalido {
        motivo: String,
        dados: Vec<&'static str>,
    },
    CofreIndisponivel(String),
}

fn verificar_perfil(empresa: &Cnpj, perfil: &EstadoPerfil) -> VerificacaoDiagnostico {
    match perfil {
        EstadoPerfil::Valido(perfil) => sucesso(
            CHAVE_PERFIL,
            format!(
                "perfil fiscal válido: {} no município {}, série {}",
                perfil.razao_social, perfil.municipio, perfil.serie_padrao
            ),
        ),
        EstadoPerfil::Ausente => {
            let dados = CAMPOS_PERFIL_OBRIGATORIOS.to_vec();
            falha_com(
                CHAVE_PERFIL,
                format!("perfil fiscal ausente para {empresa}"),
                Some(acao_configurar_perfil(empresa, &dados)),
                Some(pergunta_perfil(empresa, &dados)),
                dados,
            )
        }
        EstadoPerfil::Invalido { motivo, dados } => falha_com(
            CHAVE_PERFIL,
            motivo.clone(),
            Some(acao_configurar_perfil(empresa, dados)),
            Some(pergunta_perfil(empresa, dados)),
            dados.clone(),
        ),
        EstadoPerfil::CofreIndisponivel(motivo) => {
            nao_verificado(CHAVE_PERFIL, motivo.clone(), acao_cofre())
        }
    }
}

fn campos_invalidos_perfil(perfil: &PerfilEmpresa) -> Vec<&'static str> {
    let mut dados = Vec::new();
    let tamanho_razao = perfil.razao_social.chars().count();
    if tamanho_razao == 0 || tamanho_razao > 300 || perfil.razao_social.trim().is_empty() {
        dados.push(DADO_RAZAO_SOCIAL);
    }
    if let Some(inscricao) = &perfil.inscricao_municipal
        && (inscricao.trim().is_empty() || inscricao.chars().count() > 15)
    {
        dados.push(DADO_INSCRICAO_MUNICIPAL);
    }
    if let Some(email) = &perfil.email
        && !email_valido(email)
    {
        dados.push(DADO_EMAIL);
    }
    if perfil.municipio.len() != 7 || !perfil.municipio.bytes().all(|byte| byte.is_ascii_digit()) {
        dados.push(DADO_MUNICIPIO_IBGE);
    }
    match perfil.op_simp_nac {
        OpSimplesNacional::Mei => {
            if perfil.reg_ap_trib_sn.is_some() {
                dados.push(DADO_REG_AP_TRIB_SN);
            }
            if perfil.p_tot_trib_sn.is_some() {
                dados.push(DADO_P_TOT_TRIB_SN);
            }
        }
        OpSimplesNacional::MeEpp => {
            if perfil.reg_ap_trib_sn.is_none() {
                dados.push(DADO_REG_AP_TRIB_SN);
            }
            if perfil.p_tot_trib_sn.is_none() {
                dados.push(DADO_P_TOT_TRIB_SN);
            }
        }
    }
    if let Some(percentual) = perfil.p_tot_trib_sn
        && !percentual_valido(percentual)
        && !dados.contains(&DADO_P_TOT_TRIB_SN)
    {
        dados.push(DADO_P_TOT_TRIB_SN);
    }
    if !(1..=49_999).contains(&perfil.serie_padrao) {
        dados.push(DADO_SERIE_DPS);
    }
    dados
}

fn percentual_valido(valor: Decimal) -> bool {
    let maximo = Decimal::from_parts(9_999, 0, 0, false, 2);
    !(valor.is_sign_negative() && !valor.is_zero())
        && valor <= maximo
        && valor.normalize().scale() <= 2
}

fn email_valido(valor: &str) -> bool {
    let tamanho = valor.chars().count();
    if tamanho == 0 || tamanho > 80 || valor.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, dominio)) = valor.split_once('@') else {
        return false;
    };
    if local.is_empty() || dominio.is_empty() || dominio.contains('@') {
        return false;
    }
    let rotulos = dominio.split('.').collect::<Vec<_>>();
    rotulos.len() >= 2 && rotulos.iter().all(|rotulo| !rotulo.is_empty())
}

fn dados_do_erro_perfil(erro: &ErroCofre) -> Vec<&'static str> {
    let texto = erro.to_string();
    let mut dados = Vec::new();
    for (marcador, identificador) in [
        ("razao_social", DADO_RAZAO_SOCIAL),
        ("inscricao_municipal", DADO_INSCRICAO_MUNICIPAL),
        ("email", DADO_EMAIL),
        ("municipio", DADO_MUNICIPIO_IBGE),
        ("op_simp_nac", DADO_OP_SIMP_NAC),
        ("reg_ap_trib_sn", DADO_REG_AP_TRIB_SN),
        ("reg_esp_trib", DADO_REGIME_ESPECIAL),
        ("p_tot_trib_sn", DADO_P_TOT_TRIB_SN),
        ("serie_padrao", DADO_SERIE_DPS),
    ] {
        if texto.contains(marcador) {
            dados.push(identificador);
        }
    }
    if dados.is_empty() {
        dados.extend_from_slice(CAMPOS_PERFIL_OBRIGATORIOS);
    }
    dados
}

fn sucesso(chave: &'static str, detalhe: impl Into<String>) -> VerificacaoDiagnostico {
    VerificacaoDiagnostico {
        chave,
        status: StatusVerificacao::Ok,
        classificacao: None,
        detalhe: detalhe.into(),
        acao: None,
        pergunta: None,
        dados_necessarios: Vec::new(),
    }
}

fn falha_com(
    chave: &'static str,
    detalhe: impl Into<String>,
    acao: Option<String>,
    pergunta: Option<String>,
    dados_necessarios: Vec<&'static str>,
) -> VerificacaoDiagnostico {
    VerificacaoDiagnostico {
        chave,
        status: StatusVerificacao::Falha,
        classificacao: None,
        detalhe: detalhe.into(),
        acao,
        pergunta,
        dados_necessarios,
    }
}

fn nao_verificado(
    chave: &'static str,
    detalhe: impl Into<String>,
    acao: String,
) -> VerificacaoDiagnostico {
    VerificacaoDiagnostico {
        chave,
        status: StatusVerificacao::NaoVerificado,
        classificacao: None,
        detalhe: detalhe.into(),
        acao: Some(acao),
        pergunta: None,
        dados_necessarios: Vec::new(),
    }
}

fn falha_certificado(
    chave: &'static str,
    detalhe: impl Into<String>,
    acao: String,
    pergunta: String,
    dados_necessarios: Vec<&'static str>,
) -> VerificacaoDiagnostico {
    falha_com(
        chave,
        detalhe,
        Some(acao),
        Some(pergunta),
        dados_necessarios,
    )
}

fn acao_cofre() -> String {
    "carimbar init".to_owned()
}

fn dados_certificado() -> Vec<&'static str> {
    vec![
        DADO_CERTIFICADO_ARQUIVO,
        DADO_CERTIFICADO_SENHA,
        DADO_CERTIFICADO_ID,
    ]
}

fn acao_importar_certificado(empresa: &Cnpj, id: &str) -> String {
    format!(
        "CARIMBAR_SENHA_PFX='<senha-do-pfx>' carimbar --empresa {} empresa importar --id {id} --pfx <certificado.p12>",
        empresa.as_str()
    )
}

fn pergunta_certificado(empresa: &Cnpj) -> String {
    format!(
        "Qual é o caminho do certificado A1 (.pfx/.p12) dessa empresa? Defina a senha somente em CARIMBAR_SENHA_PFX, nunca no chat nem em argumento, e use o identificador {ID_CERTIFICADO_SUGERIDO} ao importar o certificado de {}.",
        empresa.as_str()
    )
}

fn comando_diagnostico(empresa: &Cnpj) -> String {
    format!("carimbar --empresa {} diagnostico --json", empresa.as_str())
}

fn acao_externa(orientacao: &str, empresa: &Cnpj) -> String {
    format!("{orientacao} Repita: {}", comando_diagnostico(empresa))
}

fn falha_externa(
    chave: &'static str,
    detalhe: impl Into<String>,
    orientacao: &str,
    empresa: &Cnpj,
) -> VerificacaoDiagnostico {
    falha_com(
        chave,
        detalhe,
        Some(acao_externa(orientacao, empresa)),
        None,
        Vec::new(),
    )
}

fn acao_configurar_perfil(empresa: &Cnpj, dados: &[&str]) -> String {
    let mut acao = format!(
        "carimbar --empresa {} empresa configurar --razao-social \"<razao_social>\" --municipio <municipio_ibge> --op-simp-nac <2|3> --serie <serie_dps>",
        empresa.as_str()
    );
    if dados.contains(&DADO_INSCRICAO_MUNICIPAL) {
        acao.push_str(" --inscricao-municipal \"<inscricao_municipal>\"");
    }
    if dados.contains(&DADO_EMAIL) {
        acao.push_str(" --email \"<email>\"");
    }
    if dados.contains(&DADO_REG_AP_TRIB_SN) {
        acao.push_str(" --reg-ap-trib-sn <1|2|3>");
    }
    if dados.contains(&DADO_P_TOT_TRIB_SN) {
        acao.push_str(" --p-tot-trib-sn <0.00-99.99>");
    }
    if dados.contains(&DADO_REGIME_ESPECIAL) {
        acao.push_str(" --reg-esp-trib <0|1|2|3|4|5|6|9>");
    }
    acao
}

fn pergunta_perfil(empresa: &Cnpj, dados: &[&str]) -> String {
    if dados.is_empty() {
        return format!(
            "Quais são os dados fiscais corretos da empresa {}?",
            empresa.as_str()
        );
    }
    let rotulos = dados
        .iter()
        .map(|dado| match *dado {
            DADO_CNPJ => "CNPJ",
            DADO_RAZAO_SOCIAL => "razão social",
            DADO_MUNICIPIO_IBGE => "código IBGE do município",
            DADO_OP_SIMP_NAC => "opção do Simples Nacional (2 para MEI ou 3 para ME/EPP)",
            DADO_INSCRICAO_MUNICIPAL => "inscrição municipal opcional",
            DADO_EMAIL => "e-mail opcional",
            DADO_SERIE_DPS => "série da DPS",
            DADO_REG_AP_TRIB_SN => "regime de apuração do Simples Nacional (1, 2 ou 3)",
            DADO_P_TOT_TRIB_SN => "percentual de tributos do Simples Nacional (0.00 a 99.99)",
            DADO_REGIME_ESPECIAL => "regime especial de tributação (0 a 6 ou 9; padrão 0)",
            _ => "outro dado fiscal",
        })
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "Quais são os dados corretos para {} da empresa {}?",
        rotulos,
        empresa.as_str()
    )
}

#[cfg(test)]
mod testes {
    use std::time::UNIX_EPOCH;

    use crate::emissor::KillSwitchFixo;
    use crate::nfse::Executor;
    use crate::transport::{ErroEnvio, Requisicao, Resposta, ResultadoSonda, SondaMtls};
    use crate::types::{Cnpj, Decimal, TpAmb};
    use crate::vault::{
        ChaveMestra, Cofre, ErroCofre, OpSimplesNacional, PerfilEmpresa, RegimeEspecialTributacao,
    };

    use super::{
        CHAVE_ADN, CHAVE_AMBIENTE, CHAVE_CERTIFICADO, CHAVE_COFRE, CHAVE_CONVENIO, CHAVE_PERFIL,
        CHAVE_SEFIN, ChaveSonda, DADO_CERTIFICADO_ARQUIVO, DADO_CERTIFICADO_ID,
        DADO_CERTIFICADO_SENHA, DADO_CNPJ, DADO_EMAIL, DADO_INSCRICAO_MUNICIPAL,
        DADO_MUNICIPIO_IBGE, DADO_OP_SIMP_NAC, DADO_P_TOT_TRIB_SN, DADO_RAZAO_SOCIAL,
        DADO_REG_AP_TRIB_SN, DADO_REGIME_ESPECIAL, DADO_SERIE_DPS, DADOS_CONFIGURACAO,
        DADOS_NECESSARIOS_VALIDOS, Diagnostico, EstadoPerfil, StatusVerificacao, UrlsSonda,
        campos_invalidos_perfil, dados_do_erro_perfil, verificar_perfil,
    };

    const CNPJ: &str = "00000001000136";

    struct SondaTeste(ResultadoSonda);

    impl SondaMtls for SondaTeste {
        fn sondar(&self, _url: &str) -> ResultadoSonda {
            self.0.clone()
        }
    }

    struct ExecutorConvenio {
        status: u16,
        corpo: Vec<u8>,
    }

    impl Executor for ExecutorConvenio {
        fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
            Ok(Resposta {
                status: self.status,
                cabecalhos: Vec::new(),
                corpo: self.corpo.clone(),
            })
        }
    }

    fn empresa() -> Cnpj {
        Cnpj::parse(CNPJ).expect("CNPJ sintético")
    }

    fn cofre_memoria() -> Cofre {
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([7; 32]))).expect("cofre")
    }

    fn perfil_mei() -> PerfilEmpresa {
        PerfilEmpresa {
            razao_social: "Empresa Sintetica".to_owned(),
            inscricao_municipal: None,
            email: None,
            municipio: "3550308".to_owned(),
            op_simp_nac: OpSimplesNacional::Mei,
            reg_ap_trib_sn: None,
            reg_esp_trib: RegimeEspecialTributacao::Nenhum,
            p_tot_trib_sn: None,
            serie_padrao: 1,
            servico_padrao: None,
        }
    }

    fn perfil_me_epp() -> PerfilEmpresa {
        let mut perfil = perfil_mei();
        perfil.op_simp_nac = OpSimplesNacional::MeEpp;
        perfil.reg_ap_trib_sn =
            Some(crate::vault::RegimeApuracaoSimples::de_codigo(1).expect("regime de apuração"));
        perfil.p_tot_trib_sn = Some("5.00".parse::<Decimal>().expect("decimal"));
        perfil
    }

    fn corpo_convenio(tipo: &str) -> Vec<u8> {
        serde_json::json!({
            "parametrosConvenio": {
                "tipoConvenioDeserializationSetter": tipo,
                "aderenteAmbienteNacional": "1",
                "aderenteEmissorNacional": "1",
                "situacaoEmissaoPadraoContribuintesRFB": "1",
                "aderenteMAN": "1"
            }
        })
        .to_string()
        .into_bytes()
    }

    fn chaves_do_relatorio(relatorio: &super::RelatorioDiagnostico) -> Vec<&'static str> {
        relatorio
            .verificacoes
            .iter()
            .map(|verificacao| verificacao.chave)
            .collect()
    }

    #[test]
    fn identificadores_validos_sao_publicos_unicos_e_completos() {
        assert_eq!(DADOS_CONFIGURACAO, DADOS_NECESSARIOS_VALIDOS);
        assert_eq!(DADOS_NECESSARIOS_VALIDOS.len(), 13);
        let mut vistos = std::collections::BTreeSet::new();
        for identificador in DADOS_NECESSARIOS_VALIDOS {
            assert!(vistos.insert(*identificador), "duplicado: {identificador}");
        }
        for identificador in [
            DADO_CNPJ,
            DADO_CERTIFICADO_ARQUIVO,
            DADO_CERTIFICADO_SENHA,
            DADO_CERTIFICADO_ID,
            DADO_RAZAO_SOCIAL,
            DADO_MUNICIPIO_IBGE,
            DADO_OP_SIMP_NAC,
            DADO_INSCRICAO_MUNICIPAL,
            DADO_EMAIL,
            DADO_SERIE_DPS,
            DADO_REG_AP_TRIB_SN,
            DADO_P_TOT_TRIB_SN,
            DADO_REGIME_ESPECIAL,
        ] {
            assert!(DADOS_NECESSARIOS_VALIDOS.contains(&identificador));
        }
    }

    #[test]
    fn status_nao_verificado_usa_texto_canonico() {
        assert_eq!(StatusVerificacao::NaoVerificado.as_str(), "nao_verificado");
        assert_eq!(
            StatusVerificacao::NaoVerificado.to_string(),
            "nao_verificado"
        );
        assert_eq!(
            serde_json::to_string(&StatusVerificacao::NaoVerificado).expect("serializa"),
            "\"nao_verificado\""
        );
        assert_eq!(StatusVerificacao::Ok.as_str(), "ok");
        assert_eq!(StatusVerificacao::Falha.as_str(), "falha");
    }

    #[test]
    fn cofre_inacessivel_deixa_perfil_nao_verificado_sem_dados() {
        let kill = KillSwitchFixo(true);
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.falha_cofre = Some("cofre ausente".to_owned());

        let relatorio = diagnostico.executar();

        assert!(!relatorio.ok);
        assert_eq!(
            chaves_do_relatorio(&relatorio),
            vec![
                CHAVE_COFRE,
                CHAVE_PERFIL,
                CHAVE_CERTIFICADO,
                CHAVE_AMBIENTE,
                CHAVE_CONVENIO,
                CHAVE_SEFIN,
                CHAVE_ADN,
            ]
        );
        let cofre = relatorio.verificacao(CHAVE_COFRE).expect("cofre");
        assert_eq!(cofre.status, StatusVerificacao::Falha);
        assert_eq!(cofre.acao.as_deref(), Some("carimbar init"));
        assert_eq!(cofre.pergunta, None);
        assert!(cofre.dados_necessarios.is_empty());

        let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
        assert_eq!(perfil.status, StatusVerificacao::NaoVerificado);
        assert!(perfil.nao_verificado());
        assert!(!perfil.sucesso());
        assert_eq!(perfil.acao.as_deref(), Some("carimbar init"));
        assert_eq!(perfil.pergunta, None);
        assert!(perfil.dados_necessarios.is_empty());
        assert!(perfil.detalhe.contains("cofre indisponível"));

        let certificado = relatorio
            .verificacao(CHAVE_CERTIFICADO)
            .expect("certificado");
        assert_eq!(certificado.status, StatusVerificacao::NaoVerificado);
        assert_eq!(certificado.acao.as_deref(), Some("carimbar init"));
        assert!(certificado.dados_necessarios.is_empty());

        let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
        assert_eq!(ambiente.status, StatusVerificacao::Ok);
        assert_eq!(ambiente.acao, None);
        assert_eq!(ambiente.pergunta, None);
        assert!(ambiente.dados_necessarios.is_empty());

        for chave in [CHAVE_CONVENIO, CHAVE_SEFIN, CHAVE_ADN] {
            let verificacao = relatorio.verificacao(chave).expect("externa");
            assert_eq!(
                verificacao.status,
                StatusVerificacao::NaoVerificado,
                "{chave}"
            );
            let acao = verificacao.acao.as_deref().expect("ação externa");
            assert!(acao.contains("sem correção local"), "{chave}: {acao}");
            assert!(acao.contains("carimbar --empresa 00000001000136 diagnostico --json"));
            assert_eq!(verificacao.pergunta, None, "{chave}");
            assert!(verificacao.dados_necessarios.is_empty(), "{chave}");
        }
    }

    #[test]
    fn perfil_ausente_em_cofre_legivel_lista_campos_obrigatorios() {
        let kill = KillSwitchFixo(true);
        let cofre = cofre_memoria();
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);

        let relatorio = diagnostico.executar();

        assert!(relatorio.passou(CHAVE_COFRE));
        let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
        assert_eq!(perfil.status, StatusVerificacao::Falha);
        assert_eq!(
            perfil.dados_necessarios,
            vec![
                DADO_RAZAO_SOCIAL,
                DADO_MUNICIPIO_IBGE,
                DADO_OP_SIMP_NAC,
                DADO_SERIE_DPS,
            ]
        );
        let acao = perfil.acao.as_deref().expect("ação do perfil");
        assert!(acao.contains("carimbar --empresa 00000001000136 empresa configurar"));
        assert!(acao.contains("--razao-social"));
        assert!(acao.contains("--municipio"));
        assert!(acao.contains("--op-simp-nac"));
        assert!(acao.contains("--serie"));
        let pergunta = perfil.pergunta.as_deref().expect("pergunta do perfil");
        assert!(pergunta.contains("razão social"));
        assert!(pergunta.contains("código IBGE do município"));
        assert!(pergunta.contains("opção do Simples Nacional"));
        assert!(pergunta.contains("série da DPS"));
        assert!(perfil.detalhe.contains("perfil fiscal ausente"));

        let certificado = relatorio
            .verificacao(CHAVE_CERTIFICADO)
            .expect("certificado");
        assert_eq!(certificado.status, StatusVerificacao::Falha);
        assert_eq!(
            certificado.dados_necessarios,
            vec![
                DADO_CERTIFICADO_ARQUIVO,
                DADO_CERTIFICADO_SENHA,
                DADO_CERTIFICADO_ID,
            ]
        );
        let acao_cert = certificado.acao.as_deref().expect("ação do certificado");
        assert!(acao_cert.contains("CARIMBAR_SENHA_PFX="));
        assert!(acao_cert.contains("empresa importar --id a1-principal"));
        assert!(!acao_cert.contains("--senha"));
        let pergunta_cert = certificado.pergunta.as_deref().expect("pergunta cert");
        assert!(pergunta_cert.contains("CARIMBAR_SENHA_PFX"));
        assert!(pergunta_cert.contains("a1-principal"));
        assert!(!pergunta_cert.contains("--senha"));
    }

    #[test]
    fn perfil_valido_em_cofre_legivel_fica_ok_sem_acao() {
        let kill = KillSwitchFixo(true);
        let mut cofre = cofre_memoria();
        cofre
            .configurar_empresa(&empresa(), &perfil_mei())
            .expect("perfil");
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);

        let relatorio = diagnostico.executar();

        assert!(relatorio.passou(CHAVE_PERFIL));
        let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
        assert_eq!(perfil.acao, None);
        assert_eq!(perfil.pergunta, None);
        assert!(perfil.dados_necessarios.is_empty());
        assert!(perfil.detalhe.contains("perfil fiscal válido"));
    }

    #[test]
    fn perfil_invalido_lista_apenas_campos_invalidos() {
        let mut razao = perfil_mei();
        razao.razao_social = "   ".to_owned();
        assert_eq!(campos_invalidos_perfil(&razao), vec![DADO_RAZAO_SOCIAL]);

        let mut razao_longa = perfil_mei();
        razao_longa.razao_social = "x".repeat(301);
        assert_eq!(
            campos_invalidos_perfil(&razao_longa),
            vec![DADO_RAZAO_SOCIAL]
        );

        let mut inscricao = perfil_mei();
        inscricao.inscricao_municipal = Some(" ".to_owned());
        assert_eq!(
            campos_invalidos_perfil(&inscricao),
            vec![DADO_INSCRICAO_MUNICIPAL]
        );
        inscricao.inscricao_municipal = Some("1".repeat(16));
        assert_eq!(
            campos_invalidos_perfil(&inscricao),
            vec![DADO_INSCRICAO_MUNICIPAL]
        );

        let mut email = perfil_mei();
        email.email = Some("sem-arroba".to_owned());
        assert_eq!(campos_invalidos_perfil(&email), vec![DADO_EMAIL]);
        email.email = Some("a@b".to_owned());
        assert_eq!(campos_invalidos_perfil(&email), vec![DADO_EMAIL]);
        email.email = Some("a b@c.com".to_owned());
        assert_eq!(campos_invalidos_perfil(&email), vec![DADO_EMAIL]);
        email.email = Some(format!("{}@c.com", "a".repeat(80)));
        assert_eq!(campos_invalidos_perfil(&email), vec![DADO_EMAIL]);

        let mut municipio = perfil_mei();
        municipio.municipio = "355030".to_owned();
        assert_eq!(
            campos_invalidos_perfil(&municipio),
            vec![DADO_MUNICIPIO_IBGE]
        );
        municipio.municipio = "35503a8".to_owned();
        assert_eq!(
            campos_invalidos_perfil(&municipio),
            vec![DADO_MUNICIPIO_IBGE]
        );

        let mut mei_reg = perfil_mei();
        mei_reg.reg_ap_trib_sn =
            Some(crate::vault::RegimeApuracaoSimples::de_codigo(1).expect("regime de apuração"));
        assert_eq!(campos_invalidos_perfil(&mei_reg), vec![DADO_REG_AP_TRIB_SN]);

        let mut mei_pct = perfil_mei();
        mei_pct.p_tot_trib_sn = Some("10.00".parse::<Decimal>().expect("decimal"));
        assert_eq!(campos_invalidos_perfil(&mei_pct), vec![DADO_P_TOT_TRIB_SN]);

        let mut miejpp_sem = perfil_me_epp();
        miejpp_sem.reg_ap_trib_sn = None;
        miejpp_sem.p_tot_trib_sn = None;
        assert_eq!(
            campos_invalidos_perfil(&miejpp_sem),
            vec![DADO_REG_AP_TRIB_SN, DADO_P_TOT_TRIB_SN]
        );

        let mut serie = perfil_mei();
        serie.serie_padrao = 0;
        assert_eq!(campos_invalidos_perfil(&serie), vec![DADO_SERIE_DPS]);
        serie.serie_padrao = 50_000;
        assert_eq!(campos_invalidos_perfil(&serie), vec![DADO_SERIE_DPS]);

        for texto in ["-0.01", "100.00", "12.345"] {
            let mut pct = perfil_me_epp();
            pct.p_tot_trib_sn = Some(texto.parse::<Decimal>().expect("decimal"));
            assert_eq!(campos_invalidos_perfil(&pct), vec![DADO_P_TOT_TRIB_SN]);
        }

        let mut varios = perfil_mei();
        varios.email = Some("invalido".to_owned());
        varios.municipio = "123".to_owned();
        assert_eq!(
            campos_invalidos_perfil(&varios),
            vec![DADO_EMAIL, DADO_MUNICIPIO_IBGE]
        );

        let mut valido_me_epp = perfil_me_epp();
        valido_me_epp.serie_padrao = 49_999;
        valido_me_epp.p_tot_trib_sn = Some("99.99".parse::<Decimal>().expect("decimal"));
        valido_me_epp.email = Some("fiscal@exemplo.com.br".to_owned());
        valido_me_epp.inscricao_municipal = Some("12345".to_owned());
        assert!(campos_invalidos_perfil(&valido_me_epp).is_empty());

        valido_me_epp.razao_social = "x".repeat(300);
        valido_me_epp.inscricao_municipal = Some("1".repeat(15));
        assert!(campos_invalidos_perfil(&valido_me_epp).is_empty());
    }

    #[test]
    fn estado_de_perfil_invalido_preserva_so_os_campos_invalidos() {
        let estado = EstadoPerfil::Invalido {
            motivo: "perfil fiscal inválido: email inválido".to_owned(),
            dados: vec![DADO_EMAIL],
        };
        let verificacao = verificar_perfil(&empresa(), &estado);
        assert_eq!(verificacao.status, StatusVerificacao::Falha);
        assert_eq!(verificacao.dados_necessarios, vec![DADO_EMAIL]);
        assert_eq!(
            verificacao.detalhe,
            "perfil fiscal inválido: email inválido"
        );
        let acao = verificacao.acao.as_deref().expect("ação");
        assert!(acao.contains("--email"));
        let pergunta = verificacao.pergunta.as_deref().expect("pergunta");
        assert!(pergunta.contains("e-mail"));
        assert!(!pergunta.contains("razão social"));
    }

    #[test]
    fn erro_de_perfil_mapeia_identificador_e_usa_fallback() {
        let casos = [
            ("razao_social inválida", vec![DADO_RAZAO_SOCIAL]),
            ("inscricao_municipal vazia", vec![DADO_INSCRICAO_MUNICIPAL]),
            ("email inválido", vec![DADO_EMAIL]),
            ("municipio inválido", vec![DADO_MUNICIPIO_IBGE]),
            ("op_simp_nac deve ser 2", vec![DADO_OP_SIMP_NAC]),
            ("reg_ap_trib_sn ausente", vec![DADO_REG_AP_TRIB_SN]),
            ("reg_esp_trib fora da faixa", vec![DADO_REGIME_ESPECIAL]),
            ("p_tot_trib_sn inválido", vec![DADO_P_TOT_TRIB_SN]),
            ("serie_padrao fora da faixa", vec![DADO_SERIE_DPS]),
        ];
        for (texto, esperado) in casos {
            let erro = ErroCofre::Parametro(texto.to_owned());
            assert_eq!(dados_do_erro_perfil(&erro), esperado, "{texto}");
        }
        let erro = ErroCofre::Formato("perfil armazenado inválido".to_owned());
        assert_eq!(
            dados_do_erro_perfil(&erro),
            vec![
                DADO_RAZAO_SOCIAL,
                DADO_MUNICIPIO_IBGE,
                DADO_OP_SIMP_NAC,
                DADO_SERIE_DPS,
            ]
        );
    }

    #[test]
    fn ambiente_producao_bloqueado_tem_comando_de_reteste_e_desbloqueio() {
        let cofre = cofre_memoria();
        let kill = KillSwitchFixo(false);
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Producao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);
        let relatorio = diagnostico.executar();
        let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
        assert_eq!(ambiente.status, StatusVerificacao::Falha);
        assert_eq!(ambiente.pergunta, None);
        assert!(ambiente.dados_necessarios.is_empty());
        let acao = ambiente.acao.as_deref().expect("ação do ambiente");
        assert!(acao.contains("CARIMBAR_PRODUCAO=1"));
        assert!(acao.contains("diagnostico --ambiente producao"));

        let kill_liberado = KillSwitchFixo(true);
        let mut liberado =
            Diagnostico::novo(empresa(), TpAmb::Producao, &kill_liberado, UNIX_EPOCH);
        liberado.cofre = Some(&cofre);
        let relatorio = liberado.executar();
        let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
        assert_eq!(ambiente.status, StatusVerificacao::Ok);
        assert_eq!(ambiente.acao, None);
    }

    #[test]
    fn convenio_ok_nao_tem_acao_e_municipio_sem_convenio_orienta_reteste() {
        let mut cofre = cofre_memoria();
        cofre
            .configurar_empresa(&empresa(), &perfil_mei())
            .expect("perfil");
        let executor_ok = ExecutorConvenio {
            status: 200,
            corpo: corpo_convenio("1"),
        };
        let sonda = SondaTeste(ResultadoSonda::ok(Some(200)));
        let kill = KillSwitchFixo(true);
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);
        diagnostico.executor = Some(&executor_ok);
        diagnostico.sonda = Some(&sonda);
        diagnostico.urls = UrlsSonda {
            sefin: Some("https://sefin.exemplo.invalid/nfse".to_owned()),
            adn: Some("https://adn.exemplo.invalid/contribuintes/DFe/0".to_owned()),
        };
        let relatorio = diagnostico.executar();
        assert!(relatorio.passou(CHAVE_CONVENIO));
        for chave in [CHAVE_CONVENIO, CHAVE_SEFIN, CHAVE_ADN] {
            let verificacao = relatorio.verificacao(chave).expect("verificação");
            assert_eq!(verificacao.status, StatusVerificacao::Ok, "{chave}");
            assert_eq!(verificacao.acao, None, "{chave}");
            assert_eq!(verificacao.pergunta, None, "{chave}");
            assert!(verificacao.dados_necessarios.is_empty(), "{chave}");
        }

        let executor_vazio = ExecutorConvenio {
            status: 200,
            corpo: corpo_convenio(""),
        };
        let mut sem_convenio = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        sem_convenio.cofre = Some(&cofre);
        sem_convenio.executor = Some(&executor_vazio);
        let relatorio = sem_convenio.executar();
        let convenio = relatorio.verificacao(CHAVE_CONVENIO).expect("convênio");
        assert_eq!(convenio.status, StatusVerificacao::Falha);
        let acao = convenio.acao.as_deref().expect("ação do convênio");
        assert!(acao.contains("ADN"));
        assert!(acao.contains("prefeitura"));
        assert!(acao.contains("sem correção local"));
        assert!(acao.contains("carimbar --empresa 00000001000136 diagnostico --json"));
        assert_eq!(convenio.pergunta, None);
        assert!(convenio.dados_necessarios.is_empty());
    }

    #[test]
    fn convenio_sem_executor_ou_com_erro_orienta_encaminhamento() {
        let mut cofre = cofre_memoria();
        cofre
            .configurar_empresa(&empresa(), &perfil_mei())
            .expect("perfil");
        let kill = KillSwitchFixo(true);
        let mut sem_executor = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        sem_executor.cofre = Some(&cofre);
        sem_executor.falha_executor = Some("transporte desligado".to_owned());
        let relatorio = sem_executor.executar();
        let convenio = relatorio.verificacao(CHAVE_CONVENIO).expect("convênio");
        assert_eq!(convenio.status, StatusVerificacao::Falha);
        assert!(convenio.detalhe.contains("transporte desligado"));
        let acao = convenio.acao.as_deref().expect("ação");
        assert!(acao.contains("sem correção local"));
        assert!(acao.contains("diagnostico --json"));

        let executor_erro = ExecutorConvenio {
            status: 404,
            corpo: b"{\"mensagem\":\"sem parametros\"}".to_vec(),
        };
        let mut com_erro = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        com_erro.cofre = Some(&cofre);
        com_erro.executor = Some(&executor_erro);
        let relatorio = com_erro.executar();
        let convenio = relatorio.verificacao(CHAVE_CONVENIO).expect("convênio");
        assert_eq!(convenio.status, StatusVerificacao::Falha);
        let acao = convenio.acao.as_deref().expect("ação");
        assert!(acao.contains("sem correção local"));
        assert!(acao.contains("prefeitura"));
        assert!(acao.contains("diagnostico --json"));
    }

    #[test]
    fn sonda_ok_nao_tem_acao_e_falha_orienta_servico_externo() {
        let kill = KillSwitchFixo(true);
        let sonda_ok = SondaTeste(ResultadoSonda::ok(Some(200)));
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.sonda = Some(&sonda_ok);
        diagnostico.urls = UrlsSonda {
            sefin: Some("https://sefin.exemplo.invalid/nfse".to_owned()),
            adn: Some("https://adn.exemplo.invalid/contribuintes/DFe/0".to_owned()),
        };
        for alvo in [ChaveSonda::Sefin, ChaveSonda::Adn] {
            let verificacao = diagnostico.verificar_sonda(alvo);
            assert_eq!(verificacao.status, StatusVerificacao::Ok);
            assert_eq!(verificacao.acao, None);
            assert_eq!(verificacao.pergunta, None);
            assert!(verificacao.dados_necessarios.is_empty());
            assert_eq!(verificacao.classificacao, Some("ok"));
        }

        let sonda_falha = SondaTeste(ResultadoSonda::falha_de_rede("host inexistente"));
        let mut falho = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        falho.sonda = Some(&sonda_falha);
        falho.urls = UrlsSonda {
            sefin: Some("https://sefin.exemplo.invalid/nfse".to_owned()),
            adn: Some("https://adn.exemplo.invalid/contribuintes/DFe/0".to_owned()),
        };
        let sefin = falho.verificar_sonda(ChaveSonda::Sefin);
        assert_eq!(sefin.status, StatusVerificacao::Falha);
        assert_eq!(sefin.classificacao, Some("falha_de_rede"));
        let acao = sefin.acao.as_deref().expect("ação");
        assert!(acao.contains("Sefin"));
        assert!(acao.contains("sem correção local"));
        assert!(acao.contains("diagnostico --json"));
        assert_eq!(sefin.pergunta, None);
        let adn = falho.verificar_sonda(ChaveSonda::Adn);
        let acao = adn.acao.as_deref().expect("ação");
        assert!(acao.contains("ADN"));
        assert!(acao.contains("sem correção local"));
    }

    #[test]
    fn sonda_sem_falha_configurada_ainda_orienta_reteste() {
        let kill = KillSwitchFixo(true);
        let cofre = cofre_memoria();
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);
        let sefin = diagnostico.verificar_sonda(ChaveSonda::Sefin);
        assert_eq!(sefin.status, StatusVerificacao::Falha);
        assert!(sefin.detalhe.contains("sonda mTLS indisponível"));
        let acao = sefin.acao.as_deref().expect("ação");
        assert!(acao.contains("Sefin"));
        assert!(acao.contains("carimbar --empresa 00000001000136 diagnostico --json"));
    }
    #[test]
    fn convenio_depende_de_perfil_invalido_e_mantem_orientacao_externa() {
        let kill = KillSwitchFixo(true);
        let cofre = cofre_memoria();
        let mut diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);
        let estado = EstadoPerfil::Invalido {
            motivo: "perfil fiscal inválido: email inválido".to_owned(),
            dados: vec![DADO_EMAIL],
        };
        let convenio = diagnostico.verificar_convenio(&estado);
        assert_eq!(convenio.status, StatusVerificacao::Falha);
        assert_eq!(convenio.detalhe, "perfil fiscal inválido: email inválido");
        let acao = convenio.acao.as_deref().expect("ação do convênio");
        assert!(acao.contains("sem correção local"));
        assert!(acao.contains("ADN"));
        assert!(acao.contains("carimbar --empresa 00000001000136 diagnostico --json"));
        assert_eq!(convenio.pergunta, None);
        assert!(convenio.dados_necessarios.is_empty());
    }

    #[test]
    fn comandos_e_perguntas_do_perfil_cobrem_campos_opcionais_e_condicionais() {
        let empresa = empresa();
        let dados = [
            DADO_INSCRICAO_MUNICIPAL,
            DADO_EMAIL,
            DADO_REG_AP_TRIB_SN,
            DADO_P_TOT_TRIB_SN,
            DADO_REGIME_ESPECIAL,
        ];
        let acao = super::acao_configurar_perfil(&empresa, &dados);
        assert!(acao.contains("--inscricao-municipal"));
        assert!(acao.contains("--email"));
        assert!(acao.contains("--reg-ap-trib-sn"));
        assert!(acao.contains("--p-tot-trib-sn"));
        assert!(acao.contains("--reg-esp-trib"));

        let pergunta = super::pergunta_perfil(&empresa, &dados);
        assert!(pergunta.contains("inscrição municipal"));
        assert!(pergunta.contains("e-mail"));
        assert!(pergunta.contains("regime de apuração"));
        assert!(pergunta.contains("percentual de tributos"));
        assert!(pergunta.contains("regime especial"));
        assert!(super::pergunta_perfil(&empresa, &[]).contains("dados fiscais"));

        for (dado, rotulo) in [
            (DADO_CNPJ, "CNPJ"),
            (DADO_RAZAO_SOCIAL, "razão social"),
            (DADO_MUNICIPIO_IBGE, "código IBGE"),
            (DADO_OP_SIMP_NAC, "Simples Nacional"),
            (DADO_SERIE_DPS, "série da DPS"),
        ] {
            assert!(
                super::pergunta_perfil(&empresa, &[dado]).contains(rotulo),
                "{dado}"
            );
        }
        assert!(super::pergunta_perfil(&empresa, &["desconhecido"]).contains("outro dado"));
    }

    #[test]
    fn validacao_de_email_recusa_casos_de_borda() {
        for valido in ["a@b.com", "fiscal@exemplo.com.br"] {
            assert!(super::email_valido(valido), "{valido}");
        }
        for invalido in [
            "",
            "sem-arroba",
            "@b.com",
            "a@",
            "a@b",
            "a@@b.com",
            "a@.com",
            "a@b..com",
            "a b@c.com",
        ] {
            assert!(!super::email_valido(invalido), "{invalido}");
        }
        assert!(!super::email_valido(&format!("{}@c.com", "a".repeat(80))));
        let largo = format!("a@{}", "b".repeat(79));
        assert!(!super::email_valido(&largo));
        let limite = format!("{}@b.com", "a".repeat(74));
        assert_eq!(limite.chars().count(), 80);
        assert!(super::email_valido(&limite));
        let mut perfil = perfil_mei();
        perfil.email = Some("".to_owned());
        assert_eq!(campos_invalidos_perfil(&perfil), vec![DADO_EMAIL]);
        perfil.email = Some("a@b..com".to_owned());
        assert_eq!(campos_invalidos_perfil(&perfil), vec![DADO_EMAIL]);
        perfil.email = Some("a@b.com".to_owned());
        assert!(campos_invalidos_perfil(&perfil).is_empty());
    }

    #[test]
    fn percentual_zero_e_valido_e_metodo_nao_verificado_distingue_os_status() {
        let mut perfil = perfil_me_epp();
        perfil.p_tot_trib_sn = Some("0.00".parse::<Decimal>().expect("decimal"));
        assert!(campos_invalidos_perfil(&perfil).is_empty());
        let kill = KillSwitchFixo(true);
        let diagnostico = Diagnostico::novo(empresa(), TpAmb::Homologacao, &kill, UNIX_EPOCH);
        let relatorio = diagnostico.executar();
        let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
        assert!(!ambiente.nao_verificado());
        let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
        assert!(perfil.nao_verificado());
    }
    static PROXIMO_BANCO: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    fn banco_temporario(nome: &str) -> std::path::PathBuf {
        let numero = PROXIMO_BANCO.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let caminho = std::env::temp_dir().join(format!(
            "carimbar-diagnostico-{nome}-{}-{numero}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&caminho);
        caminho
    }

    fn limpar_banco(caminho: &std::path::Path) {
        let _ = std::fs::remove_file(caminho);
        let _ = std::fs::remove_file(format!("{}-wal", caminho.display()));
        let _ = std::fs::remove_file(format!("{}-shm", caminho.display()));
    }

    #[test]
    fn cofre_com_leitura_ruim_reporta_falha_com_acao_do_cofre() {
        let caminho = banco_temporario("listar");
        let empresa = empresa();
        {
            let mut cofre =
                Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes([5; 32]))).expect("cofre");
            cofre
                .configurar_empresa(&empresa, &perfil_mei())
                .expect("perfil");
        }
        {
            let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
            conn.execute("ALTER TABLE certificados DROP COLUMN sha256", [])
                .expect("quebra certificados");
        }
        let cofre =
            Cofre::abrir(&caminho, Box::new(ChaveMestra::de_bytes([5; 32]))).expect("reabre");
        let kill = KillSwitchFixo(true);
        let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);
        let relatorio = diagnostico.executar();
        let cofre_item = relatorio.verificacao(CHAVE_COFRE).expect("cofre");
        assert_eq!(cofre_item.status, StatusVerificacao::Falha);
        assert_eq!(cofre_item.acao.as_deref(), Some("carimbar init"));
        let certificado = relatorio
            .verificacao(CHAVE_CERTIFICADO)
            .expect("certificado");
        assert_eq!(certificado.status, StatusVerificacao::Falha);
        assert_eq!(certificado.acao.as_deref(), Some("carimbar init"));
        assert!(certificado.dados_necessarios.is_empty());
        limpar_banco(&caminho);
    }

    #[test]
    fn perfil_adulterado_reporta_falha_com_campos_obrigatorios() {
        let caminho = banco_temporario("perfil");
        let empresa = empresa();
        {
            let mut cofre =
                Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes([6; 32]))).expect("cofre");
            cofre
                .configurar_empresa(&empresa, &perfil_mei())
                .expect("perfil");
        }
        {
            let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
            conn.execute(
                "UPDATE perfis SET perfil_selado = ?1 WHERE empresa = ?2",
                rusqlite::params![vec![0_u8; 4], empresa.as_str()],
            )
            .expect("adultera perfil");
        }
        let cofre =
            Cofre::abrir(&caminho, Box::new(ChaveMestra::de_bytes([6; 32]))).expect("reabre");
        let kill = KillSwitchFixo(true);
        let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
        diagnostico.cofre = Some(&cofre);
        let relatorio = diagnostico.executar();
        let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
        assert_eq!(perfil.status, StatusVerificacao::Falha);
        assert!(perfil.detalhe.contains("perfil fiscal inválido"));
        assert_eq!(
            perfil.dados_necessarios,
            vec![
                DADO_RAZAO_SOCIAL,
                DADO_MUNICIPIO_IBGE,
                DADO_OP_SIMP_NAC,
                DADO_SERIE_DPS,
            ]
        );
        assert!(
            perfil
                .acao
                .as_deref()
                .is_some_and(|acao| acao.contains("empresa configurar"))
        );
        assert!(perfil.pergunta.is_some());
        limpar_banco(&caminho);
    }
}
