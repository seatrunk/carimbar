//! Implementação dos comandos da CLI.

#![allow(clippy::print_stdout)]

#[cfg(feature = "nfe-sha1")]
use carimbar::ResultadoNfe;
use carimbar::bootstrap::{self, AmbienteVars, Bootstrap, ErroBootstrap};
use carimbar::contexto_operacao::{AcaoOperacao, ContextoOperacao, operacao_do_erro};
use carimbar::diagnostico::{
    Diagnostico, UrlsSonda, ambiente_de_texto, resolver_certificado_diagnostico,
};
#[cfg(feature = "nfe-sha1")]
use carimbar::endpoints::Uf;
#[cfg(feature = "nfe-sha1")]
use carimbar::nfe::{
    EventoCancelamento as EventoCancelamentoNfe, EventoCce as EventoCceNfe,
    Inutilizacao as InutilizacaoNfe,
};
use carimbar::nfse::{
    ChaveNfse, ErroNfse, EventoCancelamento, Executor, InscricaoFederal, MotivoCancelamento,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta, SondaMtls};
#[cfg(feature = "nfe-sha1")]
use carimbar::types::{ChaveAcesso, TpAmb};
use carimbar::types::{Cnpj, ConfirmacaoProducao};
use carimbar::vault::{
    Chaveiro, Cofre, OpSimplesNacional, PerfilEmpresa, RegimeApuracaoSimples,
    RegimeEspecialTributacao, ServicoPadrao, SystemChaveiro, percentual_de_texto,
};
use carimbar::xml::Documento;
use carimbar::{
    CodigoErro, Emissor, ErroEmissor, EstadoOperacao, KillSwitchAmbiente, ResultadoNfse,
    TipoOperacao, codigo_de_erro,
};
use clap::{Parser, Subcommand};
use serde_json::{Value, json};
use std::ffi::OsString;
use std::fmt;
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::time::SystemTime;
#[cfg(debug_assertions)]
use std::time::{Duration, UNIX_EPOCH};

const CODIGO_OPERACIONAL: u8 = 1;
const CODIGO_USO: u8 = 2;
const CODIGO_FISCAL: u8 = 3;
const CODIGO_TRANSPORTE: u8 = 4;
const CODIGO_PRODUCAO: u8 = 5;
const CODIGO_CONFLITO: u8 = 6;

/// Contexto anotado ao resultado ou ao erro de um comando por id.
///
/// O id sai sempre que a operação é do emissor; estado, chave e ação saem
/// quando a leitura deu certo, que pode falhar depois do efeito fiscal.
#[derive(Clone, Debug, Default)]
struct ContextoAnotado {
    operacao: Option<i64>,
    contexto: Option<ContextoOperacao>,
}

impl ContextoAnotado {
    /// Contexto de melhor esforço de uma operação já concluída.
    fn melhor_esforco(emissor: &Emissor<'_>, operacao: i64) -> Self {
        Self {
            operacao: Some(operacao),
            contexto: emissor.contexto_operacao(operacao).ok(),
        }
    }

    /// Contexto do erro do núcleo, que pode ter recusado o id.
    fn do_erro(emissor: &Emissor<'_>, operacao: i64, erro: &ErroEmissor) -> Self {
        Self {
            operacao: operacao_do_erro(operacao, erro),
            contexto: emissor.contexto_do_erro(operacao, erro),
        }
    }

    /// Marca a falha como leitura de artefato já emitido.
    fn com_falha_local(self) -> Self {
        Self {
            contexto: self.contexto.map(ContextoOperacao::com_falha_local),
            ..self
        }
    }

    /// Chave de acesso conhecida da operação.
    fn chave(&self) -> Option<&str> {
        self.contexto.as_ref()?.chave.as_deref()
    }

    /// Campos do contexto no JSON, só com os valores conhecidos.
    fn campos(&self) -> Value {
        let mut objeto = serde_json::Map::new();
        let Some(operacao) = self.operacao else {
            return Value::Object(objeto);
        };
        objeto.insert("operacao".to_owned(), json!(operacao));
        if let Some(contexto) = &self.contexto {
            objeto.insert("estado".to_owned(), json!(contexto.estado.as_str()));
            if let Some(chave) = &contexto.chave {
                objeto.insert("chave".to_owned(), json!(chave));
            }
            objeto.insert("acao".to_owned(), json!(contexto.acao.as_str()));
        }
        Value::Object(objeto)
    }

    /// Texto humano com o id, a chave e o próximo comando.
    fn resumo(&self) -> Option<String> {
        let operacao = self.operacao?;
        let mut texto = format!("operação {operacao}");
        let Some(contexto) = &self.contexto else {
            return Some(texto);
        };
        if let Some(chave) = &contexto.chave {
            texto.push_str(&format!(", chave {chave}"));
        }
        let instrucao = match contexto.acao {
            AcaoOperacao::Confirmar => format!(
                "use carimbar {} com os mesmos dados",
                comando_de_emissao(contexto.tipo)
            ),
            AcaoOperacao::Reconciliar => format!(
                "use carimbar {} --operacao {operacao}",
                comando_de_reconciliacao(contexto.tipo)
            ),
            AcaoOperacao::Corrigir => "corrija os dados e repita o comando".to_owned(),
            AcaoOperacao::Recuperar => {
                let xml = format!(
                    "use carimbar {} --operacao {operacao} --saida",
                    comando_de_reconciliacao(contexto.tipo)
                );
                match comando_de_pdf(contexto.tipo) {
                    Some(pdf) => format!(
                        "{xml} para o XML e carimbar {pdf} --operacao {operacao} --saida para o PDF"
                    ),
                    None => format!("{xml} para o XML"),
                }
            }
            AcaoOperacao::Nenhuma => "nenhuma ação necessária".to_owned(),
        };
        Some(format!("{texto}: {instrucao}"))
    }
}

/// Comando que pede os mesmos dados de novo, pelo tipo da operação.
fn comando_de_emissao(tipo: TipoOperacao) -> &'static str {
    match tipo {
        TipoOperacao::EmitirNfse => "emitir",
        TipoOperacao::CancelarNfse => "cancelar",
        TipoOperacao::EmitirNfe => "emitir-nfe",
        TipoOperacao::CancelarNfe => "cancelar-nfe",
        TipoOperacao::CceNfe => "cce-nfe",
        TipoOperacao::InutilizarNfe => "inutilizar-nfe",
    }
}

/// Comando de reconciliação que atende o tipo da operação.
fn comando_de_reconciliacao(tipo: TipoOperacao) -> &'static str {
    match tipo {
        TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse => "reconciliar-nfse",
        TipoOperacao::EmitirNfe
        | TipoOperacao::CancelarNfe
        | TipoOperacao::CceNfe
        | TipoOperacao::InutilizarNfe => "reconciliar-nfe",
    }
}

/// Comando que gera o PDF da operação, quando o núcleo gera esse PDF.
fn comando_de_pdf(tipo: TipoOperacao) -> Option<&'static str> {
    match tipo {
        TipoOperacao::EmitirNfse => Some("danfse"),
        TipoOperacao::EmitirNfe => Some("danfe-nfe"),
        TipoOperacao::CancelarNfse
        | TipoOperacao::CancelarNfe
        | TipoOperacao::CceNfe
        | TipoOperacao::InutilizarNfe => None,
    }
}

/// Erro do núcleo com o contexto da operação que ele ainda descreve.
///
/// Ponto único onde o contexto entra no erro: um HTTP que deixa a operação
/// pendente é falha de transporte, e o código estável do JSON não muda.
fn erro_do_nucleo(emissor: &Emissor<'_>, operacao: i64, erro: ErroEmissor) -> ErroCli {
    let contexto = ContextoAnotado::do_erro(emissor, operacao, &erro);
    let http = matches!(
        &erro,
        ErroEmissor::Nfse(ErroNfse::Http { .. })
            | ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { .. })
    );
    let mut erro = ErroCli::from(erro);
    if http {
        erro.codigo = CODIGO_TRANSPORTE;
    }
    erro.com_contexto(contexto)
}

/// Erro local depois do efeito fiscal, com o contexto da operação.
fn erro_local(emissor: &Emissor<'_>, operacao: i64, erro: ErroCli) -> ErroCli {
    erro.com_contexto(ContextoAnotado::melhor_esforco(emissor, operacao))
        .com_falha_local()
}

/// Acrescenta os campos do contexto que o resultado ainda não traz: campo
/// ausente ou nulo recebe o valor conhecido pela operação.
fn contextualizar(valor: Value, contexto: &ContextoAnotado) -> Value {
    let mut valor = valor;
    if let Some(objeto) = valor.as_object_mut()
        && let Value::Object(campos) = contexto.campos()
    {
        for (chave, campo) in campos {
            if objeto.get(&chave).is_none_or(Value::is_null) {
                objeto.insert(chave, campo);
            }
        }
    }
    valor
}

/// Erro com código de saída e código estável.
#[derive(Debug)]
pub struct ErroCli {
    mensagem: String,
    codigo: u8,
    codigo_erro: CodigoErro,
    contexto: ContextoAnotado,
}

impl ErroCli {
    fn com_codigos(mensagem: impl Into<String>, codigo: u8, codigo_erro: CodigoErro) -> Self {
        Self {
            mensagem: mensagem.into(),
            codigo,
            codigo_erro,
            contexto: ContextoAnotado::default(),
        }
    }
    /// Anexa o contexto da operação.
    fn com_contexto(mut self, contexto: ContextoAnotado) -> Self {
        self.contexto = contexto;
        self
    }
    /// Marca a falha como leitura de artefato já emitido.
    fn com_falha_local(mut self) -> Self {
        self.contexto = self.contexto.com_falha_local();
        self
    }
    fn operacional(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_OPERACIONAL, CodigoErro::Interno)
    }
    fn uso(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_USO, CodigoErro::Uso)
    }
    fn arquivo(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_OPERACIONAL, CodigoErro::Arquivo)
    }
    fn arquivo_uso(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_USO, CodigoErro::Arquivo)
    }
    fn validacao(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_OPERACIONAL, CodigoErro::Validacao)
    }
    fn perfil_incompleto(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_OPERACIONAL, CodigoErro::PerfilIncompleto)
    }
    fn journal(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_OPERACIONAL, CodigoErro::Journal)
    }
    fn certificado_uso(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_USO, CodigoErro::Certificado)
    }
    fn fiscal(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_FISCAL, CodigoErro::Fiscal)
    }
    fn transporte(mensagem: impl Into<String>) -> Self {
        Self::com_codigos(mensagem, CODIGO_TRANSPORTE, CodigoErro::Transporte)
    }
    /// Código de saída.
    pub fn codigo(&self) -> u8 {
        self.codigo
    }
    /// Código estável de erro em `snake_case`.
    pub fn codigo_erro(&self) -> &'static str {
        self.codigo_erro.as_str()
    }
}

impl fmt::Display for ErroCli {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.mensagem)?;
        match self.contexto.resumo() {
            Some(resumo) => write!(f, " ({resumo})"),
            None => Ok(()),
        }
    }
}

impl From<ErroEmissor> for ErroCli {
    fn from(erro: ErroEmissor) -> Self {
        let codigo_erro = codigo_de_erro(&erro);
        let mensagem = erro.to_string();
        let codigo = match &erro {
            ErroEmissor::ProducaoBloqueada => CODIGO_PRODUCAO,
            ErroEmissor::ConflitoIdempotencia { .. } => CODIGO_CONFLITO,
            ErroEmissor::EmAndamento(_) => CODIGO_TRANSPORTE,
            ErroEmissor::Nfse(ErroNfse::AntesDoEnvio(_))
            | ErroEmissor::Nfse(ErroNfse::ResultadoDesconhecido(_))
            | ErroEmissor::Nfse(ErroNfse::Transporte(_)) => CODIGO_TRANSPORTE,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::AntesDoEnvio(_))
            | ErroEmissor::Nfe(carimbar::nfe::ErroNfe::ResultadoDesconhecido(_))
            | ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Transporte(_))
            | ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Pendente(_)) => CODIGO_TRANSPORTE,
            _ => CODIGO_OPERACIONAL,
        };
        Self::com_codigos(mensagem, codigo, codigo_erro)
    }
}

impl From<ErroNfse> for ErroCli {
    fn from(erro: ErroNfse) -> Self {
        let codigo_erro = codigo_de_erro(&erro);
        let mensagem = erro.to_string();
        let codigo = match &erro {
            ErroNfse::AntesDoEnvio(_)
            | ErroNfse::ResultadoDesconhecido(_)
            | ErroNfse::Transporte(_) => CODIGO_TRANSPORTE,
            _ => CODIGO_OPERACIONAL,
        };
        Self::com_codigos(mensagem, codigo, codigo_erro)
    }
}

impl From<carimbar::types::ErroTipo> for ErroCli {
    fn from(erro: carimbar::types::ErroTipo) -> Self {
        Self::com_codigos(erro.to_string(), CODIGO_OPERACIONAL, codigo_de_erro(&erro))
    }
}

impl From<carimbar::vault::ErroCofre> for ErroCli {
    fn from(erro: carimbar::vault::ErroCofre) -> Self {
        Self::com_codigos(erro.to_string(), CODIGO_OPERACIONAL, codigo_de_erro(&erro))
    }
}

impl From<ErroBootstrap> for ErroCli {
    fn from(erro: ErroBootstrap) -> Self {
        Self::com_codigos(erro.to_string(), CODIGO_OPERACIONAL, codigo_de_erro(&erro))
    }
}

impl From<carimbar::transport::ErroTransporte> for ErroCli {
    fn from(erro: carimbar::transport::ErroTransporte) -> Self {
        Self::com_codigos(erro.to_string(), CODIGO_OPERACIONAL, codigo_de_erro(&erro))
    }
}

#[derive(Parser, Debug)]
#[command(
    name = "carimbar",
    version,
    about = "Emissão de NFS-e e administração do cofre"
)]
struct Cli {
    /// Caminho do cofre SQLite.
    #[arg(long, global = true)]
    cofre: Option<PathBuf>,
    /// Caminho do journal SQLite.
    #[arg(long, global = true)]
    journal: Option<PathBuf>,
    /// CNPJ da empresa.
    #[arg(long, global = true)]
    empresa: Option<Cnpj>,
    /// Saída em JSON.
    #[arg(long, global = true)]
    json: bool,
    /// Diretório com raízes de confiança em DER.
    #[arg(long, global = true)]
    raizes: Option<PathBuf>,
    /// Identificador do certificado no cofre.
    #[arg(long, global = true, env = "CARIMBAR_CERTIFICADO")]
    certificado: Option<String>,
    /// Respostas simuladas (somente build de depuração).
    #[cfg(debug_assertions)]
    #[arg(long, global = true, hide = true)]
    replay: Option<PathBuf>,
    /// Relógio fixo em segundos Unix (somente build de depuração).
    #[cfg(debug_assertions)]
    #[arg(long, global = true, hide = true)]
    relogio: Option<u64>,
    #[command(subcommand)]
    comando: Comando,
}

#[derive(Debug, Clone)]
struct Config {
    cofre: Option<PathBuf>,
    journal: Option<PathBuf>,
    json: bool,
    raizes: Option<PathBuf>,
    certificado: Option<String>,
    #[cfg(debug_assertions)]
    replay: Option<PathBuf>,
    #[cfg(debug_assertions)]
    relogio: Option<u64>,
}

impl Config {
    fn de_cli(cli: &Cli) -> Self {
        Self {
            cofre: cli.cofre.clone(),
            journal: cli.journal.clone(),
            json: cli.json,
            raizes: cli.raizes.clone(),
            certificado: cli.certificado.clone(),
            #[cfg(debug_assertions)]
            replay: cli.replay.clone(),
            #[cfg(debug_assertions)]
            relogio: cli.relogio,
        }
    }

    fn opcoes(&self) -> bootstrap::Opcoes {
        let opcoes = bootstrap::Opcoes {
            cofre: self.cofre.clone(),
            journal: self.journal.clone(),
            kek: None,
            raizes: self.raizes.clone(),
            certificado: self.certificado.clone(),
            ..bootstrap::Opcoes::default()
        };
        #[cfg(debug_assertions)]
        let opcoes = {
            let mut opcoes = opcoes;
            opcoes.replay = self.replay.clone();
            opcoes
        };
        opcoes
    }
}

#[derive(Subcommand, Debug)]
enum Comando {
    /// Inicializa o diretório de dados, o cofre e o journal.
    Init,
    /// Administração de empresas e certificados.
    Empresa {
        #[command(subcommand)]
        acao: EmpresaAcao,
    },
    /// Emite uma DPS em XML ou um pedido JSON.
    Emitir {
        /// Arquivo XML da DPS.
        #[arg(long, conflicts_with = "pedido")]
        dps: Option<PathBuf>,
        /// Arquivo JSON do pedido, ou `-` para ler da entrada padrão.
        #[arg(long, conflicts_with = "dps")]
        pedido: Option<PathBuf>,
        /// Onde gravar o XML autorizado.
        #[arg(long)]
        xml_saida: Option<PathBuf>,
        /// Onde gravar o DANFSe.
        #[arg(long)]
        pdf_saida: Option<PathBuf>,
    },
    /// Emite uma NF-e modelo 55 em XML (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    EmitirNfe {
        /// Arquivo XML da NF-e.
        #[arg(long)]
        nfe: PathBuf,
        /// Onde gravar o XML autorizado.
        #[arg(long)]
        saida: Option<PathBuf>,
    },
    /// Gera o DANFE de uma NF-e autorizada (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    DanfeNfe {
        /// Identificador local da operação.
        #[arg(long)]
        operacao: i64,
        /// Arquivo PDF de saída.
        #[arg(long)]
        saida: PathBuf,
    },
    /// Consulta uma NF-e pela chave (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    ConsultarNfe {
        /// Chave de acesso de 44 posições.
        #[arg(long)]
        chave: String,
        /// Onde gravar o XML retornado.
        #[arg(long)]
        saida: Option<PathBuf>,
    },
    /// Cancela uma NF-e (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    CancelarNfe {
        /// Chave de acesso de 44 posições.
        #[arg(long)]
        chave: String,
        /// Protocolo de autorização da NF-e.
        #[arg(long, alias = "nprot", alias = "n-prot")]
        protocolo: String,
        /// Justificativa (15 a 255 caracteres).
        #[arg(long, alias = "descricao")]
        justificativa: String,
        /// Sequencial do evento (1 a 20).
        #[arg(
            long = "seq-evento",
            alias = "n-seq-evento",
            alias = "seq",
            default_value_t = 1
        )]
        seq_evento: u8,
        /// Data/hora do evento; padrão é o relógio fiscal.
        #[arg(long, alias = "dh-evento")]
        dh_evento: Option<String>,
    },
    /// Emite uma carta de correção da NF-e (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    CceNfe {
        /// Chave de acesso de 44 posições.
        #[arg(long)]
        chave: String,
        /// Correção (15 a 1000 caracteres).
        #[arg(long, alias = "descricao", alias = "x-correcao")]
        correcao: String,
        /// Sequencial do evento (1 a 20).
        #[arg(
            long = "seq-evento",
            alias = "n-seq-evento",
            alias = "seq",
            default_value_t = 1
        )]
        seq_evento: u8,
        /// Data/hora do evento; padrão é o relógio fiscal.
        #[arg(long, alias = "dh-evento")]
        dh_evento: Option<String>,
    },
    /// Inutiliza uma faixa de numeração da NF-e (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    InutilizarNfe {
        /// UF por sigla ou código IBGE.
        #[arg(long)]
        uf: String,
        /// Ano com dois dígitos.
        #[arg(long)]
        ano: u8,
        /// Série (0 a 999).
        #[arg(long)]
        serie: u32,
        /// Número inicial da faixa.
        #[arg(long, alias = "n-nf-ini", alias = "inicial")]
        numero_inicial: u64,
        /// Número final da faixa.
        #[arg(long, alias = "n-nf-fin", alias = "final")]
        numero_final: u64,
        /// Justificativa (15 a 255 caracteres).
        #[arg(long, alias = "descricao")]
        justificativa: String,
    },
    /// Reconcilia uma operação de NF-e (requer feature nfe-sha1).
    #[cfg(feature = "nfe-sha1")]
    ReconciliarNfe {
        /// Identificador local da operação.
        #[arg(long)]
        operacao: i64,
        /// Onde gravar o XML retornado.
        #[arg(long)]
        saida: Option<PathBuf>,
        /// Confirma a transmissão em produção de evento de NF-e pendente;
        /// resultado terminal no journal dispensa.
        #[arg(long)]
        confirmar_producao: bool,
    },
    /// Reconcilia a emissão ou o cancelamento de uma NFS-e.
    ReconciliarNfse {
        /// Identificador local da operação.
        #[arg(long)]
        operacao: i64,
        /// Onde gravar o XML retornado.
        #[arg(long)]
        saida: Option<PathBuf>,
    },
    /// Consulta uma NFS-e pela chave.
    Consultar {
        /// Chave de acesso.
        #[arg(long)]
        chave: String,
        /// Onde gravar o XML.
        #[arg(long)]
        saida: Option<PathBuf>,
    },
    /// Cancela uma NFS-e.
    Cancelar {
        /// Chave de acesso.
        #[arg(long)]
        chave: String,
        /// 1 erro na emissão, 2 serviço não prestado, 9 outros.
        #[arg(long, default_value_t = 1)]
        motivo: u8,
        /// Descrição do motivo (15 a 255 caracteres).
        #[arg(long)]
        descricao: String,
    },
    /// Gera o DANFSe de uma operação autorizada.
    Danfse {
        /// Identificador local da operação.
        #[arg(long)]
        operacao: i64,
        /// Arquivo PDF de saída.
        #[arg(long)]
        saida: PathBuf,
    },
    /// Distribuição ADN.
    Adn {
        #[command(subcommand)]
        acao: AdnAcao,
    },
    /// Parâmetros municipais.
    Parametros {
        #[command(subcommand)]
        acao: ParametrosAcao,
    },
    /// Diagnostica cofre, perfil, certificado, ambiente, convênio, Sefin e ADN.
    Diagnostico {
        /// Ambiente a sondar: `homologacao` ou `producao`. O padrão vem do
        /// journal da empresa.
        #[arg(long)]
        ambiente: Option<String>,
    },
}

#[derive(Subcommand, Debug)]
enum EmpresaAcao {
    /// Importa um certificado A1. A senha vem de CARIMBAR_SENHA_PFX.
    Importar {
        /// Identificador do certificado.
        #[arg(long)]
        id: String,
        /// Arquivo PKCS#12.
        #[arg(long)]
        pfx: PathBuf,
    },
    /// Lista os certificados da empresa.
    Listar,
    /// Promove a empresa para produção.
    Promover {
        /// Identificador do certificado.
        #[arg(long)]
        id: String,
        /// CNPJ confirmado para produção (precisa ser o mesmo da empresa).
        #[arg(long)]
        confirmar: Cnpj,
    },
    /// Devolve a empresa para homologação.
    Rebaixar,
    /// Configura o perfil fiscal da empresa no cofre.
    Configurar {
        /// Razão social ou nome.
        #[arg(long)]
        razao_social: String,
        /// Inscrição municipal opcional.
        #[arg(long)]
        inscricao_municipal: Option<String>,
        /// E-mail opcional.
        #[arg(long)]
        email: Option<String>,
        /// Código IBGE do município com 7 dígitos.
        #[arg(long)]
        municipio: String,
        /// Situação no Simples Nacional: 2 (MEI) ou 3 (ME/EPP).
        #[arg(long)]
        op_simp_nac: u8,
        /// Regime de apuração: 1, 2 ou 3 (obrigatório para ME/EPP).
        #[arg(long)]
        reg_ap_trib_sn: Option<u8>,
        /// Regime especial de tributação (0 a 6 ou 9).
        #[arg(long, default_value_t = 0)]
        reg_esp_trib: u8,
        /// Percentual de tributos do Simples (0.00 a 99.99).
        #[arg(long)]
        p_tot_trib_sn: Option<String>,
        /// Série padrão da DPS (1 a 49999).
        #[arg(long)]
        serie: u32,
        /// Código de tributação nacional com 6 dígitos.
        #[arg(long)]
        servico_codigo: Option<String>,
        /// Descrição do serviço padrão.
        #[arg(long)]
        servico_descricao: Option<String>,
    },
    /// Exibe o perfil fiscal configurado da empresa.
    Perfil,
}

#[derive(Subcommand, Debug)]
enum AdnAcao {
    /// Sincroniza documentos por NSU.
    Sincronizar {
        /// Máximo de páginas nesta rodada.
        #[arg(long, default_value_t = 10)]
        limite_paginas: u32,
    },
    /// Lista documentos já persistidos.
    Documentos,
}

#[derive(Subcommand, Debug)]
enum ParametrosAcao {
    /// Convênio do município.
    Convenio {
        /// Código IBGE do município.
        #[arg(long)]
        municipio: String,
        /// Ignora o cache.
        #[arg(long)]
        forcar: bool,
    },
    /// Alíquotas de um serviço.
    Aliquota {
        /// Código IBGE do município.
        #[arg(long)]
        municipio: String,
        /// Código de tributação nacional.
        #[arg(long)]
        servico: String,
        /// Competência AAAA-MM-DD.
        #[arg(long)]
        competencia: String,
        /// Ignora o cache.
        #[arg(long)]
        forcar: bool,
    },
    /// Retenções do município (JSON bruto).
    Retencoes {
        /// Código IBGE do município.
        #[arg(long)]
        municipio: String,
        /// Competência AAAA-MM-DD.
        #[arg(long)]
        competencia: String,
        /// Ignora o cache.
        #[arg(long)]
        forcar: bool,
    },
}

struct ExecutorIndisponivel;

impl Executor for ExecutorIndisponivel {
    fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Configuracao(
            "transporte não configurado para este comando".to_owned(),
        )))
    }
}

/// Monta o envelope JSON de erro usado pela CLI com `--json`.
pub fn erro_json(codigo: &str, mensagem: &str) -> Value {
    json!({
        "erro": {
            "codigo": codigo,
            "mensagem": mensagem,
        }
    })
}

/// Envelope JSON do erro, com o contexto da operação dentro de `erro`.
fn erro_json_com_contexto(erro: &ErroCli) -> Value {
    let mut valor = erro_json(erro.codigo_erro(), &erro.mensagem);
    if let Some(objeto) = valor.get_mut("erro").and_then(Value::as_object_mut)
        && let Value::Object(campos) = erro.contexto.campos()
    {
        for (chave, campo) in campos {
            objeto.insert(chave, campo);
        }
    }
    valor
}

/// Executa a CLI.
pub fn executar() -> Result<(), ErroCli> {
    let json = std::env::args_os().any(|arg| arg.to_string_lossy() == "--json");
    let resultado = executar_processo(json);
    if json && let Err(erro) = &resultado {
        eprintln!("{}", erro_json_com_contexto(erro));
        std::process::exit(i32::from(erro.codigo()));
    }
    resultado
}

fn executar_processo(json: bool) -> Result<(), ErroCli> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(erro) => {
            let tipo = erro.kind();
            if !json
                || matches!(
                    tipo,
                    clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
                )
            {
                erro.exit();
            }
            return Err(ErroCli::uso(erro.to_string()));
        }
    };
    executar_cli(cli, AmbienteVars::do_processo(), &SystemChaveiro)
}

/// Executa a CLI com ambiente e chaveiro injetados, para testes determinísticos.
pub fn executar_com_ambiente<I, T>(
    args: I,
    ambiente: AmbienteVars,
    chaveiro: &dyn Chaveiro,
) -> Result<(), ErroCli>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = Cli::try_parse_from(args).map_err(|erro| ErroCli::uso(erro.to_string()))?;
    executar_cli(cli, ambiente, chaveiro)
}

fn executar_cli(cli: Cli, ambiente: AmbienteVars, chaveiro: &dyn Chaveiro) -> Result<(), ErroCli> {
    crate::telemetria::inicializar_do_ambiente();
    let config = Config::de_cli(&cli);
    let bootstrap = Bootstrap::novo(config.opcoes(), ambiente, chaveiro);
    let json = cli.json;
    if matches!(&cli.comando, Comando::Init) {
        let inicializacao = bootstrap.inicializar()?;
        imprimir(
            json,
            &json!({
                "cofre": inicializacao.cofre.display().to_string(),
                "journal": inicializacao.journal.display().to_string(),
                "criado": inicializacao.criado,
            }),
            &format!(
                "carimbar inicializado: cofre {} e journal {}",
                inicializacao.cofre.display(),
                inicializacao.journal.display()
            ),
        );
        return Ok(());
    }
    if let Comando::Diagnostico { ambiente } = &cli.comando {
        return executar_diagnostico(&bootstrap, &config, cli.empresa, ambiente.as_deref());
    }
    if let Comando::Emitir {
        dps: None,
        pedido: None,
        ..
    } = &cli.comando
    {
        return Err(ErroCli::uso("informe exatamente um de --dps ou --pedido"));
    }
    let cofre = bootstrap.abrir_cofre()?;
    let empresa = cli
        .empresa
        .ok_or_else(|| ErroCli::uso("--empresa é obrigatório"))?;

    match cli.comando {
        Comando::Empresa { acao } => executar_empresa(&bootstrap, &config, cofre, empresa, acao),
        comando => executar_fiscal(&bootstrap, &config, cofre, empresa, comando),
    }
}

/// Executa o diagnóstico ponta a ponta de uma empresa.
///
/// O cofre é opcional: quando ele ou a KEK falham, o relatório continua e as
/// verificações que não dependem do cofre (ambiente e kill switch) ainda rodam.
/// Sai com zero quando todas passam e com o código operacional quando alguma
/// falha, sempre com o relatório já impresso.
fn executar_diagnostico(
    bootstrap: &Bootstrap<'_>,
    cli: &Config,
    empresa: Option<Cnpj>,
    ambiente: Option<&str>,
) -> Result<(), ErroCli> {
    let urls = UrlsSonda::do_ambiente();
    let empresa = empresa.ok_or_else(|| ErroCli::uso("--empresa é obrigatório"))?;
    let forcado = match ambiente {
        Some(texto) => Some(ambiente_de_texto(texto).map_err(ErroCli::uso)?),
        None => None,
    };
    #[cfg(debug_assertions)]
    let relogio = match cli.relogio {
        Some(segundos) => UNIX_EPOCH
            .checked_add(Duration::from_secs(segundos))
            .ok_or_else(|| ErroCli::uso("relógio inválido"))?,
        None => SystemTime::now(),
    };
    #[cfg(not(debug_assertions))]
    let relogio = SystemTime::now();

    let (cofre, falha_cofre) = match bootstrap.abrir_cofre() {
        Ok(cofre) => (Some(cofre), None),
        Err(erro) => (None, Some(erro.to_string())),
    };
    let resultado_journal = bootstrap.abrir_journal_leitura();
    let (ambiente_journal, falha_ambiente_journal) = match &resultado_journal {
        Ok(journal) => bootstrap.ambiente_para_diagnostico(Ok(journal), &empresa),
        Err(erro) => bootstrap.ambiente_para_diagnostico(Err(&erro.to_string()), &empresa),
    };
    let (journal, falha_journal) = match resultado_journal {
        Ok(journal) => (Some(journal), None),
        Err(erro) => (None, Some(erro.to_string())),
    };
    let falha_ambiente = match &falha_ambiente_journal {
        Some(motivo) if forcado.is_none() => Some(motivo.clone()),
        _ => None,
    };
    let resolucao = resolver_certificado_diagnostico(
        cofre.as_ref(),
        journal.as_ref(),
        &empresa,
        cli.certificado.as_deref(),
    );
    let certificado = match &resolucao {
        Ok(id) => Some(id.clone()),
        Err(_) => None,
    };
    let falha_certificado = match &resolucao {
        Err(erro) => Some(erro.clone()),
        Ok(_) => None,
    };
    let mut falha_executor = None;
    let mut executor: Option<Box<dyn Executor>> = None;
    if falha_ambiente.is_none() {
        match bootstrap.criar_executor_diagnostico(cofre.as_ref(), &empresa, certificado.as_deref())
        {
            Ok(criado) => executor = Some(criado),
            Err(erro) => falha_executor = Some(erro.to_string()),
        }
    }
    let mut falha_sonda = falha_certificado;
    let mut sonda: Option<Box<dyn SondaMtls>> = None;
    if falha_ambiente.is_none()
        && let Some(id) = certificado.as_deref()
    {
        match bootstrap.criar_sonda_diagnostico(cofre.as_ref(), &empresa, Some(id)) {
            Ok(criada) => sonda = Some(criada),
            Err(erro) => falha_sonda = Some(erro.to_string()),
        }
    }
    if falha_ambiente.is_none() && sonda.is_none() && falha_sonda.is_none() {
        falha_sonda = Some("sonda mTLS exige certificado resolvido no cofre".to_owned());
    }

    let kill_switch = KillSwitchAmbiente;
    let mut diagnostico = Diagnostico::novo(
        empresa,
        forcado.unwrap_or(ambiente_journal),
        &kill_switch,
        relogio,
    );
    diagnostico.ambiente_forcado = forcado.is_some();
    diagnostico.certificado = certificado.as_deref();
    diagnostico.cofre = cofre.as_ref();
    diagnostico.cofre_caminho = bootstrap
        .resolver_cofre()
        .ok()
        .map(|caminho| caminho.display().to_string());
    diagnostico.journal_caminho = bootstrap
        .resolver_journal()
        .ok()
        .map(|caminho| caminho.display().to_string());
    diagnostico.falha_cofre = falha_cofre;
    diagnostico.falha_journal = falha_journal;
    diagnostico.falha_ambiente = falha_ambiente;
    diagnostico.executor = executor.as_deref();
    diagnostico.falha_executor = falha_executor;
    diagnostico.sonda = sonda.as_deref();
    diagnostico.falha_sonda = falha_sonda;
    diagnostico.urls = urls;

    let relatorio = diagnostico.executar();
    let valor = serde_json::to_value(&relatorio)
        .map_err(|erro| ErroCli::operacional(format!("relatório de diagnóstico: {erro}")))?;
    let texto = relatorio
        .verificacoes
        .iter()
        .map(|verificacao| match verificacao.classificacao {
            Some(classificacao) => format!(
                "{}: {} ({}) - {}",
                verificacao.chave,
                verificacao.status.as_str(),
                classificacao,
                verificacao.detalhe
            ),
            None => format!(
                "{}: {} - {}",
                verificacao.chave,
                verificacao.status.as_str(),
                verificacao.detalhe
            ),
        })
        .collect::<Vec<_>>()
        .join("\n");
    imprimir(cli.json, &valor, &texto);
    if relatorio.ok {
        return Ok(());
    }
    let falhas = relatorio
        .verificacoes
        .iter()
        .filter(|verificacao| !verificacao.sucesso())
        .map(|verificacao| verificacao.chave)
        .collect::<Vec<_>>()
        .join(", ");
    Err(ErroCli::operacional(format!(
        "diagnóstico reprovado para {empresa}: {falhas}"
    )))
}

fn executar_empresa(
    bootstrap: &Bootstrap<'_>,
    cli: &Config,
    mut cofre: Cofre,
    empresa: Cnpj,
    acao: EmpresaAcao,
) -> Result<(), ErroCli> {
    match acao {
        EmpresaAcao::Importar { id, pfx } => {
            let bytes = fs::read(&pfx).map_err(|erro| {
                ErroCli::arquivo_uso(format!("não foi possível ler {}: {erro}", pfx.display()))
            })?;
            let senha = std::env::var("CARIMBAR_SENHA_PFX").map_err(|_| {
                ErroCli::uso("defina CARIMBAR_SENHA_PFX; a senha não é aceita em argumento")
            })?;
            let meta = cofre.importar(&empresa, &id, &bytes, &senha)?;
            imprimir(
                cli.json,
                &json!({
                    "id": meta.id,
                    "empresa": meta.empresa.as_str(),
                    "titular": meta.titular.as_str(),
                    "sha256": meta.sha256,
                    "valido_ate": formatar_tempo(meta.valido_ate),
                }),
                &format!(
                    "certificado {} importado para {} (sha256 {})",
                    id, empresa, meta.sha256
                ),
            );
            Ok(())
        }
        EmpresaAcao::Listar => {
            let lista = cofre.listar(&empresa)?;
            let valores = lista
                .iter()
                .map(|meta| {
                    json!({
                        "id": meta.id,
                        "titular": meta.titular.as_str(),
                        "sha256": meta.sha256,
                        "valido_de": formatar_tempo(meta.valido_de),
                        "valido_ate": formatar_tempo(meta.valido_ate),
                    })
                })
                .collect::<Vec<_>>();
            imprimir(
                cli.json,
                &Value::Array(valores),
                &format!("{} certificado(s) para {empresa}", lista.len()),
            );
            Ok(())
        }
        EmpresaAcao::Promover { id, confirmar } => {
            let journal = bootstrap.abrir_journal()?;
            let executor = ExecutorIndisponivel;
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)?;
            emissor.promover_producao(ConfirmacaoProducao::new(confirmar), &id)?;
            imprimir(
                cli.json,
                &json!({"empresa": empresa.as_str(), "ambiente": "producao", "certificado": id}),
                &format!("{empresa} promovida para produção com o certificado {id}"),
            );
            Ok(())
        }
        EmpresaAcao::Rebaixar => {
            let journal = bootstrap.abrir_journal()?;
            let executor = ExecutorIndisponivel;
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor)?;
            emissor.rebaixar_homologacao()?;
            imprimir(
                cli.json,
                &json!({"empresa": empresa.as_str(), "ambiente": "homologacao"}),
                &format!("{empresa} voltou para homologação"),
            );
            Ok(())
        }
        EmpresaAcao::Configurar {
            razao_social,
            inscricao_municipal,
            email,
            municipio,
            op_simp_nac,
            reg_ap_trib_sn,
            reg_esp_trib,
            p_tot_trib_sn,
            serie,
            servico_codigo,
            servico_descricao,
        } => {
            let servico_padrao = match (servico_codigo, servico_descricao) {
                (Some(codigo), Some(descricao)) => Some(ServicoPadrao { codigo, descricao }),
                (None, None) => None,
                _ => {
                    return Err(ErroCli::uso(
                        "--servico-codigo e --servico-descricao devem ser informados juntos",
                    ));
                }
            };
            let perfil = PerfilEmpresa {
                razao_social,
                inscricao_municipal,
                email,
                municipio,
                op_simp_nac: OpSimplesNacional::de_codigo(op_simp_nac)?,
                reg_ap_trib_sn: reg_ap_trib_sn
                    .map(RegimeApuracaoSimples::de_codigo)
                    .transpose()?,
                reg_esp_trib: RegimeEspecialTributacao::de_codigo(reg_esp_trib)?,
                p_tot_trib_sn: p_tot_trib_sn
                    .as_deref()
                    .map(percentual_de_texto)
                    .transpose()?,
                serie_padrao: serie,
                servico_padrao,
            };
            cofre.configurar_empresa(&empresa, &perfil)?;
            imprimir(
                cli.json,
                &perfil_json(&empresa, &perfil),
                &format!(
                    "perfil fiscal de {empresa} configurado: {}",
                    perfil.razao_social
                ),
            );
            Ok(())
        }
        EmpresaAcao::Perfil => {
            let perfil = cofre.perfil(&empresa)?.ok_or_else(|| {
                ErroCli::perfil_incompleto(format!("perfil fiscal não configurado para {empresa}"))
            })?;
            imprimir(
                cli.json,
                &perfil_json(&empresa, &perfil),
                &format!(
                    "perfil fiscal de {empresa}: {} (município {}, série {})",
                    perfil.razao_social, perfil.municipio, perfil.serie_padrao
                ),
            );
            Ok(())
        }
    }
}

fn perfil_json(empresa: &Cnpj, perfil: &PerfilEmpresa) -> Value {
    json!({
        "empresa": empresa.as_str(),
        "razao_social": perfil.razao_social.as_str(),
        "inscricao_municipal": perfil.inscricao_municipal.as_deref(),
        "email": perfil.email.as_deref(),
        "municipio": perfil.municipio.as_str(),
        "op_simp_nac": perfil.op_simp_nac.codigo(),
        "reg_ap_trib_sn": perfil.reg_ap_trib_sn.map(RegimeApuracaoSimples::codigo),
        "reg_esp_trib": perfil.reg_esp_trib.codigo(),
        "p_tot_trib_sn": perfil.p_tot_trib_sn_texto(),
        "serie_padrao": perfil.serie_padrao,
        "servico_padrao": perfil.servico_padrao.as_ref().map(|servico| {
            json!({
                "codigo": servico.codigo.as_str(),
                "descricao": servico.descricao.as_str(),
            })
        }),
    })
}

fn executar_fiscal(
    bootstrap: &Bootstrap<'_>,
    cli: &Config,
    cofre: Cofre,
    empresa: Cnpj,
    comando: Comando,
) -> Result<(), ErroCli> {
    let journal = bootstrap.abrir_journal()?;
    let certificado =
        Emissor::resolver_certificado(&cofre, &journal, &empresa, cli.certificado.as_deref())
            .map_err(|erro| erro_do_certificado(erro, &empresa))?;
    let executor = bootstrap.criar_executor(&cofre, &empresa, &certificado)?;
    #[cfg(feature = "nfe-sha1")]
    let consulta = matches!(
        &comando,
        Comando::ReconciliarNfse { .. }
            | Comando::ConsultarNfe { .. }
            | Comando::ReconciliarNfe { .. }
            | Comando::Danfse { .. }
            | Comando::DanfeNfe { .. }
    );
    #[cfg(not(feature = "nfe-sha1"))]
    let consulta = matches!(
        &comando,
        Comando::ReconciliarNfse { .. } | Comando::Danfse { .. }
    );
    let mut emissor = if consulta {
        Emissor::para_consulta(cofre, journal, empresa, executor.as_ref())
    } else {
        Emissor::novo(cofre, journal, empresa, executor.as_ref())?
    };
    emissor.selecionar_certificado(certificado);
    #[cfg(debug_assertions)]
    if let Some(segundos) = cli.relogio {
        let instante = UNIX_EPOCH
            .checked_add(Duration::from_secs(segundos))
            .ok_or_else(|| ErroCli::uso("relógio inválido"))?;
        emissor = emissor.com_relogio(instante);
    }
    match comando {
        Comando::Emitir {
            dps,
            pedido,
            xml_saida,
            pdf_saida,
        } => match (dps, pedido) {
            (Some(dps), None) => {
                let xml = fs::read_to_string(&dps).map_err(|erro| {
                    ErroCli::arquivo_uso(format!("não foi possível ler {}: {erro}", dps.display()))
                })?;
                let preparada = emissor.preparar_nfse_xml(&xml)?;
                let operacao = preparada.id();
                let numero_dps = numero_dps_da_operacao(&emissor, operacao)?;
                let resultado = emissor
                    .confirmar_nfse(operacao)
                    .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
                imprimir_emissao_nfse(
                    cli.json,
                    &emissor,
                    operacao,
                    resultado,
                    (None, numero_dps),
                    OrigemEmissao::Dps,
                    (xml_saida.as_ref(), pdf_saida.as_ref()),
                )
            }
            (None, Some(pedido)) => {
                let texto = ler_pedido(&pedido)?;
                let preparada = emissor.preparar_pedido(&texto)?;
                let operacao = preparada.id();
                let (id_venda, numero_dps) = metadados_da_operacao(&emissor, operacao)?;
                let resultado = match preparada.estado() {
                    EstadoOperacao::Enviada | EstadoOperacao::Desconhecida => {
                        ResultadoNfse::Desconhecido {
                            operacao,
                            detalhe: preparada
                                .operacao
                                .erro
                                .clone()
                                .unwrap_or_else(|| "operação já enviada".to_owned()),
                        }
                    }
                    _ => emissor
                        .confirmar_nfse(operacao)
                        .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?,
                };
                imprimir_emissao_nfse(
                    cli.json,
                    &emissor,
                    operacao,
                    resultado,
                    (id_venda, numero_dps),
                    OrigemEmissao::Pedido,
                    (xml_saida.as_ref(), pdf_saida.as_ref()),
                )
            }
            _ => Err(ErroCli::uso("informe exatamente um de --dps ou --pedido")),
        },
        #[cfg(feature = "nfe-sha1")]
        Comando::EmitirNfe { nfe, saida } => {
            let xml = fs::read_to_string(&nfe).map_err(|erro| {
                ErroCli::arquivo_uso(format!("não foi possível ler {}: {erro}", nfe.display()))
            })?;
            let preparada = emissor.preparar_nfe_xml(&xml)?;
            let operacao = preparada.id();
            let resultado = emissor
                .confirmar_nfe(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
            imprimir_emissao_nfe(cli.json, &emissor, operacao, resultado, saida.as_ref())
        }
        #[cfg(feature = "nfe-sha1")]
        Comando::DanfeNfe { operacao, saida } => {
            let contexto = ContextoAnotado::melhor_esforco(&emissor, operacao);
            let pdf = emissor
                .gerar_danfe_nfe(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro).com_falha_local())?;
            gravar_arquivo(&saida, &pdf, contexto.clone())?;
            imprimir(
                cli.json,
                &contextualizar(
                    json!({"operacao": operacao, "pdf": saida.display().to_string()}),
                    &contexto,
                ),
                &format!("DANFE gravado em {}", saida.display()),
            );
            Ok(())
        }
        #[cfg(feature = "nfe-sha1")]
        Comando::ConsultarNfe { chave, saida } => {
            let chave = ChaveAcesso::parse(&chave)?;
            let consulta = emissor.consultar_nfe(&chave)?;
            let xml = consulta
                .protocolo
                .as_ref()
                .map(|protocolo| protocolo.xml.clone())
                .unwrap_or_default();
            let protocolo = consulta
                .protocolo
                .as_ref()
                .map(|protocolo| protocolo.numero.clone())
                .filter(|numero| !numero.is_empty());
            if let Some(caminho) = &saida {
                fs::write(caminho, &xml).map_err(|erro| {
                    ErroCli::arquivo(format!(
                        "não foi possível gravar {}: {erro}",
                        caminho.display()
                    ))
                })?;
            }
            imprimir(
                cli.json,
                &json!({
                    "estado": consulta.estado.as_str(),
                    "chave_pedida": consulta.chave_pedida,
                    "chave_recebida": consulta.chave_recebida,
                    "protocolo": protocolo,
                    "codigo": consulta.codigo,
                    "motivo": consulta.motivo,
                    "xml": xml,
                }),
                &format!("NF-e {}: {} {}", chave, consulta.codigo, consulta.motivo),
            );
            Ok(())
        }
        #[cfg(feature = "nfe-sha1")]
        Comando::CancelarNfe {
            chave,
            protocolo,
            justificativa,
            seq_evento,
            dh_evento,
        } => {
            let ambiente = emissor.ambiente().tp_amb();
            let chave = ChaveAcesso::parse(&chave)?;
            let uf = Uf::from_codigo(chave.c_uf()).map_err(|erro| {
                let codigo_erro = codigo_de_erro(&erro);
                ErroCli::com_codigos(erro.to_string(), CODIGO_USO, codigo_erro)
            })?;
            let dh_evento = match dh_evento {
                Some(valor) => valor,
                None => bootstrap.agora_fiscal()?.to_string(),
            };
            let evento = EventoCancelamentoNfe {
                ambiente,
                uf,
                cnpj: empresa,
                chave: chave.as_str().to_owned(),
                protocolo,
                dh_evento,
                justificativa,
                n_seq_evento: seq_evento,
            };
            let preparada = emissor.preparar_cancelamento_nfe(&evento)?;
            let operacao = preparada.id();
            let resultado = emissor
                .confirmar_cancelamento_nfe(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
            imprimir_resultado_nfe_evento(
                cli.json,
                &emissor,
                operacao,
                RotuloEvento {
                    nome: "cancelamento",
                    chave: Some(chave.as_str()),
                    saida: None,
                },
                resultado,
            )
        }
        #[cfg(feature = "nfe-sha1")]
        Comando::CceNfe {
            chave,
            correcao,
            seq_evento,
            dh_evento,
        } => {
            let ambiente = emissor.ambiente().tp_amb();
            let chave = ChaveAcesso::parse(&chave)?;
            let uf = Uf::from_codigo(chave.c_uf()).map_err(|erro| {
                let codigo_erro = codigo_de_erro(&erro);
                ErroCli::com_codigos(erro.to_string(), CODIGO_USO, codigo_erro)
            })?;
            let dh_evento = match dh_evento {
                Some(valor) => valor,
                None => bootstrap.agora_fiscal()?.to_string(),
            };
            let evento = EventoCceNfe {
                ambiente,
                uf,
                cnpj: empresa,
                chave: chave.as_str().to_owned(),
                dh_evento,
                correcao,
                n_seq_evento: seq_evento,
            };
            let preparada = emissor.preparar_cce_nfe(&evento)?;
            let operacao = preparada.id();
            let resultado = emissor
                .confirmar_cce_nfe(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
            imprimir_resultado_nfe_evento(
                cli.json,
                &emissor,
                operacao,
                RotuloEvento {
                    nome: "cce",
                    chave: Some(chave.as_str()),
                    saida: None,
                },
                resultado,
            )
        }
        #[cfg(feature = "nfe-sha1")]
        Comando::InutilizarNfe {
            uf,
            ano,
            serie,
            numero_inicial,
            numero_final,
            justificativa,
        } => {
            let ambiente = emissor.ambiente().tp_amb();
            let uf = Uf::from_sigla(&uf)
                .or_else(|_| Uf::from_codigo(uf.trim()))
                .map_err(|erro| {
                    let codigo_erro = codigo_de_erro(&erro);
                    ErroCli::com_codigos(erro.to_string(), CODIGO_USO, codigo_erro)
                })?;
            let inutilizacao = InutilizacaoNfe {
                ambiente,
                uf,
                cnpj: empresa,
                ano,
                serie,
                numero_inicial,
                numero_final,
                justificativa,
            };
            let preparada = emissor.preparar_inutilizacao_nfe(&inutilizacao)?;
            let operacao = preparada.id();
            let resultado = emissor
                .confirmar_inutilizacao_nfe(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
            imprimir_resultado_nfe_evento(
                cli.json,
                &emissor,
                operacao,
                RotuloEvento {
                    nome: "inutilizacao",
                    chave: None,
                    saida: None,
                },
                resultado,
            )
        }
        #[cfg(feature = "nfe-sha1")]
        Comando::ReconciliarNfe {
            operacao,
            saida,
            confirmar_producao,
        } => {
            exigir_confirmacao_de_producao(&emissor, operacao, confirmar_producao)?;
            let resultado = emissor
                .reconciliar_nfe(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
            imprimir_resultado_nfe_evento(
                cli.json,
                &emissor,
                operacao,
                RotuloEvento {
                    nome: "reconciliacao",
                    chave: None,
                    saida: saida.as_ref(),
                },
                resultado,
            )
        }
        Comando::ReconciliarNfse { operacao, saida } => {
            reconciliar_nfse(cli.json, &mut emissor, operacao, saida.as_ref())
        }
        Comando::Consultar { chave, saida } => {
            let chave = ChaveNfse::parse(&chave, emissor.ambiente().tp_amb())?;
            let xml = emissor.consultar_nfse(&chave)?;
            if let Some(caminho) = &saida {
                fs::write(caminho, &xml).map_err(|erro| {
                    ErroCli::arquivo(format!(
                        "não foi possível gravar {}: {erro}",
                        caminho.display()
                    ))
                })?;
            }
            imprimir(
                cli.json,
                &json!({"chave": chave.as_str(), "xml": xml}),
                &xml,
            );
            Ok(())
        }
        Comando::Cancelar {
            chave,
            motivo,
            descricao,
        } => {
            let ambiente = emissor.ambiente().tp_amb();
            let evento = EventoCancelamento {
                ambiente,
                chave: ChaveNfse::parse(&chave, ambiente)?,
                autor: InscricaoFederal::parse(empresa.as_str())
                    .map_err(|erro| ErroCli::validacao(erro.to_string()))?,
                ver_aplic: versao_aplic(),
                dh_evento: bootstrap.agora_fiscal()?,
                motivo: motivo_cancelamento(motivo)?,
                descricao,
            };
            let preparada = emissor.preparar_cancelamento(&evento)?;
            let operacao = preparada.id();
            let resultado = emissor
                .confirmar_cancelamento(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro))?;
            imprimir_cancelamento_nfse(cli.json, &emissor, operacao, chave, resultado)
        }
        Comando::Danfse { operacao, saida } => {
            let contexto = ContextoAnotado::melhor_esforco(&emissor, operacao);
            let pdf = emissor
                .gerar_danfse(operacao)
                .map_err(|erro| erro_do_nucleo(&emissor, operacao, erro).com_falha_local())?;
            gravar_arquivo(&saida, &pdf, contexto.clone())?;
            imprimir(
                cli.json,
                &contextualizar(
                    json!({"operacao": operacao, "pdf": saida.display().to_string()}),
                    &contexto,
                ),
                &format!("DANFSe gravado em {}", saida.display()),
            );
            Ok(())
        }
        Comando::Adn { acao } => match acao {
            AdnAcao::Sincronizar { limite_paginas } => {
                let resultado = emissor.sincronizar_adn(limite_paginas)?;
                imprimir(
                    cli.json,
                    &json!({
                        "inicio_nsu": resultado.inicio_nsu,
                        "ultimo_nsu": resultado.ultimo_nsu,
                        "documentos_novos": resultado.documentos_novos,
                        "paginas": resultado.paginas,
                    }),
                    &format!(
                        "ADN: {} documento(s) novo(s), NSU {} -> {}",
                        resultado.documentos_novos, resultado.inicio_nsu, resultado.ultimo_nsu
                    ),
                );
                Ok(())
            }
            AdnAcao::Documentos => {
                let documentos = emissor.documentos_adn()?;
                let valores = documentos
                    .iter()
                    .map(|documento| {
                        json!({
                            "nsu": documento.nsu,
                            "chave": documento.chave_acesso,
                            "tipo": documento.tipo_documento,
                            "tipo_evento": documento.tipo_evento,
                            "data_hora_geracao": documento.data_hora_geracao,
                        })
                    })
                    .collect::<Vec<_>>();
                imprimir(
                    cli.json,
                    &Value::Array(valores),
                    &format!("{} documento(s) do ADN", documentos.len()),
                );
                Ok(())
            }
        },
        Comando::Parametros { acao } => match acao {
            ParametrosAcao::Convenio { municipio, forcar } => {
                let convenio = emissor.consultar_convenio(&municipio, forcar)?;
                imprimir(
                    cli.json,
                    &json!({
                        "tipo_convenio": convenio.tipo_convenio,
                        "aderente_ambiente_nacional": convenio.aderente_ambiente_nacional,
                        "aderente_emissor_nacional": convenio.aderente_emissor_nacional,
                        "situacao_emissao_padrao": convenio.situacao_emissao_padrao,
                        "aderente_man": convenio.aderente_man,
                        "permite_aproveitamento_creditos": convenio.permite_aproveitamento_creditos,
                    }),
                    &format!("convênio do município {municipio} consultado"),
                );
                Ok(())
            }
            ParametrosAcao::Aliquota {
                municipio,
                servico,
                competencia,
                forcar,
            } => {
                let consulta =
                    emissor.consultar_aliquota(&municipio, &servico, &competencia, forcar)?;
                let mut mapa = serde_json::Map::new();
                for (codigo, lista) in &consulta.aliquotas {
                    let itens = lista
                        .iter()
                        .map(|aliquota| {
                            json!({
                                "incidencia": aliquota.incidencia,
                                "aliquota": aliquota.aliquota,
                                "data_inicio": aliquota.data_inicio,
                                "data_fim": aliquota.data_fim,
                            })
                        })
                        .collect();
                    mapa.insert(codigo.clone(), Value::Array(itens));
                }
                imprimir(
                    cli.json,
                    &json!({"mensagem": consulta.mensagem, "aliquotas": mapa}),
                    &format!("alíquotas de {servico} em {municipio}/{competencia}"),
                );
                Ok(())
            }
            ParametrosAcao::Retencoes {
                municipio,
                competencia,
                forcar,
            } => {
                let corpo = {
                    let cliente = carimbar::nfse::ClienteParametros::new(
                        emissor.ambiente().tp_amb(),
                        executor.as_ref(),
                        None,
                    );
                    cliente.consultar_retencoes(&municipio, &competencia, forcar)?
                };
                if cli.json {
                    let valor: Value = serde_json::from_str(&corpo).map_err(|erro| {
                        ErroCli::transporte(format!(
                            "resposta de retenções não é JSON válido: {erro}"
                        ))
                    })?;
                    imprimir(true, &valor, &corpo);
                } else {
                    println!("{corpo}");
                }
                Ok(())
            }
        },
        Comando::Empresa { .. } | Comando::Init | Comando::Diagnostico { .. } => {
            Err(ErroCli::operacional("comando administrativo inesperado"))
        }
    }
}

/// Traduz a resolução do certificado preservando o erro histórico de uso.
///
/// Empresa sem certificado continua saindo com código 2 e a mesma mensagem;
/// a ambiguidade entre vários certificados é erro operacional (código 1).
fn erro_do_certificado(erro: ErroEmissor, empresa: &Cnpj) -> ErroCli {
    match erro {
        ErroEmissor::CertificadoAusente(_) => {
            ErroCli::certificado_uso(format!("empresa {empresa} não tem certificado importado"))
        }
        outro => ErroCli::from(outro),
    }
}

fn numero_dps_do_xml(xml: &str) -> Option<u64> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infDPS")?;
    inf.primeiro_filho("nDPS")?.texto().parse().ok()
}

fn metadados_da_operacao(
    emissor: &Emissor<'_>,
    operacao: i64,
) -> Result<(Option<String>, u64), ErroCli> {
    let conferida = emissor
        .operacao_conferida(operacao)
        .map_err(|erro| erro_do_nucleo(emissor, operacao, erro))?;
    let numero = numero_dps_do_xml(&conferida.xml_preparado).ok_or_else(|| {
        erro_local(
            emissor,
            operacao,
            ErroCli::journal("operação sem número de DPS"),
        )
    })?;
    Ok((conferida.id_venda, numero))
}

fn numero_dps_da_operacao(emissor: &Emissor<'_>, operacao: i64) -> Result<u64, ErroCli> {
    Ok(metadados_da_operacao(emissor, operacao)?.1)
}

/// Grava bytes no caminho de forma atômica (arquivo temporário + rename),
/// anotando a recuperação da saída no erro.
fn gravar_arquivo(
    caminho: &std::path::Path,
    bytes: &[u8],
    contexto: ContextoAnotado,
) -> Result<(), ErroCli> {
    let erro_arquivo = |erro: std::io::Error| {
        ErroCli::arquivo(format!(
            "não foi possível gravar {}: {erro}",
            caminho.display()
        ))
        .com_contexto(contexto.clone())
        .com_falha_local()
    };
    let mut temporario = caminho.as_os_str().to_os_string();
    let sufixo = format!(".carimbar-tmp-{}", std::process::id());
    temporario.push(&sufixo);
    let caminho_temp = std::path::PathBuf::from(temporario);
    fs::write(&caminho_temp, bytes).map_err(erro_arquivo)?;
    if let Err(erro) = fs::rename(&caminho_temp, caminho) {
        let _ = fs::remove_file(&caminho_temp);
        return Err(erro_arquivo(erro));
    }
    Ok(())
}

/// Grava o XML de retorno da operação pedida quando o comprovante está
/// disponível; devolve o caminho gravado.
fn gravar_comprovante(
    emissor: &Emissor<'_>,
    operacao: i64,
    saida: Option<&PathBuf>,
    disponivel: bool,
    contexto: &ContextoAnotado,
) -> Result<Option<String>, ErroCli> {
    let Some(caminho) = saida else {
        return Ok(None);
    };
    if !disponivel {
        return Ok(None);
    }
    let conferida = emissor
        .operacao_conferida(operacao)
        .map_err(|erro| erro_do_nucleo(emissor, operacao, erro).com_falha_local())?;
    let Some(xml) = conferida.xml_retorno.filter(|xml| !xml.is_empty()) else {
        return Ok(None);
    };
    gravar_arquivo(caminho, xml.as_bytes(), contexto.clone())?;
    Ok(Some(caminho.display().to_string()))
}

/// Acrescenta à mensagem o aviso de comprovante indisponível.
fn mensagem_com_saida(base: &str, saida: Option<&PathBuf>, gravado: &Option<String>) -> String {
    if saida.is_some() && gravado.is_none() {
        return format!("{base}; comprovante indisponível, arquivo não gravado");
    }
    base.to_owned()
}

/// Origem da emissão de NFS-e, que muda o texto humano da nota autorizada.
#[derive(Clone, Copy)]
enum OrigemEmissao {
    Dps,
    Pedido,
}

/// Imprime o resultado de uma emissão de NFS-e, gravando XML e PDF pedidos.
fn imprimir_emissao_nfse(
    json_modo: bool,
    emissor: &Emissor<'_>,
    operacao: i64,
    resultado: ResultadoNfse,
    metadados: (Option<String>, u64),
    origem: OrigemEmissao,
    saidas: (Option<&PathBuf>, Option<&PathBuf>),
) -> Result<(), ErroCli> {
    let contexto = ContextoAnotado::melhor_esforco(emissor, operacao);
    let (id_venda, numero_dps) = metadados;
    let (xml_saida, pdf_saida) = saidas;
    match resultado {
        ResultadoNfse::Autorizada {
            chave, xml_nfse, ..
        } => {
            if let Some(caminho) = xml_saida {
                gravar_arquivo(caminho, xml_nfse.as_bytes(), contexto.clone())?;
            }
            if let Some(caminho) = pdf_saida {
                let pdf = emissor
                    .gerar_danfse(operacao)
                    .map_err(|erro| erro_local(emissor, operacao, ErroCli::from(erro)))?;
                gravar_arquivo(caminho, &pdf, contexto.clone())?;
            }
            let texto = match origem {
                OrigemEmissao::Dps => format!("NFS-e autorizada: {chave} (operação {operacao})"),
                OrigemEmissao::Pedido => format!(
                    "NFS-e autorizada: {chave} (operação {operacao}, DPS {numero_dps}, venda {})",
                    id_venda.as_deref().unwrap_or_default()
                ),
            };
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "autorizada",
                        "chave": chave.as_str(),
                        "numero_dps": numero_dps,
                        "id_venda": id_venda,
                        "xml_saida": xml_saida.map(|caminho| caminho.display().to_string()),
                        "pdf_saida": pdf_saida.map(|caminho| caminho.display().to_string()),
                    }),
                    &contexto,
                ),
                &texto,
            );
            Ok(())
        }
        ResultadoNfse::Cancelada { .. } => {
            let chave = contexto.chave().map(str::to_owned);
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "cancelada",
                        "chave": chave.as_deref(),
                        "numero_dps": numero_dps,
                        "id_venda": id_venda,
                    }),
                    &contexto,
                ),
                &format!(
                    "NFS-e cancelada: {} (operação {operacao})",
                    chave.unwrap_or_default()
                ),
            );
            Ok(())
        }
        ResultadoNfse::Rejeitada { detalhe, .. } => {
            Err(ErroCli::fiscal(format!("NFS-e rejeitada: {detalhe}")).com_contexto(contexto))
        }
        ResultadoNfse::Desconhecido { detalhe, .. } => Err(ErroCli::transporte(format!(
            "resultado desconhecido na operação {operacao}: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfse::NaoEncontrada { detalhe, .. } => Err(ErroCli::transporte(format!(
            "operação {operacao} não encontrada na reconciliação: {detalhe}"
        ))
        .com_contexto(contexto)),
    }
}

fn ler_pedido(caminho: &std::path::Path) -> Result<String, ErroCli> {
    if caminho == std::path::Path::new("-") {
        let mut texto = String::new();
        std::io::stdin()
            .read_to_string(&mut texto)
            .map_err(|erro| {
                ErroCli::arquivo_uso(format!("não foi possível ler o pedido: {erro}"))
            })?;
        return Ok(texto);
    }
    fs::read_to_string(caminho).map_err(|erro| {
        ErroCli::arquivo_uso(format!(
            "não foi possível ler {}: {erro}",
            caminho.display()
        ))
    })
}

fn motivo_cancelamento(codigo: u8) -> Result<MotivoCancelamento, ErroCli> {
    match codigo {
        1 => Ok(MotivoCancelamento::ErroEmissao),
        2 => Ok(MotivoCancelamento::ServicoNaoPrestado),
        9 => Ok(MotivoCancelamento::Outros),
        outro => Err(ErroCli::uso(format!(
            "motivo {outro} inválido; use 1, 2 ou 9"
        ))),
    }
}

fn versao_aplic() -> String {
    std::env::var("CARIMBAR_VER_APLIC")
        .unwrap_or_else(|_| format!("carimbar-cli-{}", env!("CARGO_PKG_VERSION")))
}

fn formatar_tempo(tempo: std::time::SystemTime) -> String {
    bootstrap::formatar_tempo(tempo)
}

/// Rótulo do resultado de uma operação de NF-e nas interfaces.
#[cfg(feature = "nfe-sha1")]
struct RotuloEvento<'a> {
    nome: &'a str,
    chave: Option<&'a str>,
    saida: Option<&'a PathBuf>,
}

/// Imprime o resultado de uma emissão de NF-e.
#[cfg(feature = "nfe-sha1")]
fn imprimir_emissao_nfe(
    json_modo: bool,
    emissor: &Emissor<'_>,
    operacao_pedida: i64,
    resultado: ResultadoNfe,
    saida: Option<&PathBuf>,
) -> Result<(), ErroCli> {
    let contexto = ContextoAnotado::melhor_esforco(emissor, operacao_pedida);
    match resultado {
        ResultadoNfe::Autorizada {
            operacao,
            chave,
            xml,
        } => {
            if let Some(caminho) = saida {
                gravar_arquivo(caminho, xml.as_bytes(), contexto.clone())?;
            }
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "autorizada",
                        "chave": chave.as_str(),
                    }),
                    &contexto,
                ),
                &format!("NF-e autorizada: {chave} (operação {operacao})"),
            );
            Ok(())
        }
        ResultadoNfe::Cancelada {
            operacao,
            protocolo,
        } => {
            let chave = contexto.chave().map(str::to_owned);
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "cancelada",
                        "chave": chave.as_deref(),
                        "protocolo": protocolo.as_deref(),
                        "comprovante_disponivel": protocolo.is_some(),
                    }),
                    &contexto,
                ),
                &format!(
                    "NF-e cancelada: {} (operação {operacao})",
                    chave.unwrap_or_default()
                ),
            );
            Ok(())
        }
        ResultadoNfe::Recibo { recibo, .. } => Err(ErroCli::transporte(format!(
            "lote recebido; consulte o recibo {recibo}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::Rejeitada { codigo, motivo, .. } => Err(ErroCli::fiscal(format!(
            "NF-e rejeitada: {codigo} {motivo}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::Desconhecida { detalhe, .. } => Err(ErroCli::transporte(format!(
            "resultado desconhecido: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::NaoEncontrada { detalhe, .. } => Err(ErroCli::transporte(format!(
            "NF-e não encontrada: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::Denegada {
            operacao,
            chave,
            protocolo,
            codigo,
            motivo,
        } => {
            let mensagem = format!("NF-e denegada: {codigo} {motivo}");
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "estado": "denegada",
                        "operacao": operacao,
                        "chave": chave.as_str(),
                        "protocolo": protocolo,
                        "codigo": codigo,
                        "motivo": motivo,
                    }),
                    &contexto,
                ),
                &mensagem,
            );
            Err(ErroCli::fiscal(mensagem).com_contexto(contexto))
        }
        ResultadoNfe::EventoRegistrado { .. } => Err(ErroCli::operacional(
            "operação de emissão retornou evento de NF-e",
        )
        .com_contexto(contexto)),
    }
}

/// Imprime o resultado de um evento de NF-e ou da reconciliação.
#[cfg(feature = "nfe-sha1")]
fn imprimir_resultado_nfe_evento(
    json_modo: bool,
    emissor: &Emissor<'_>,
    operacao_pedida: i64,
    rotulo: RotuloEvento<'_>,
    resultado: ResultadoNfe,
) -> Result<(), ErroCli> {
    let contexto = ContextoAnotado::melhor_esforco(emissor, operacao_pedida);
    match resultado {
        ResultadoNfe::Autorizada {
            operacao,
            chave,
            xml,
        } => {
            let gravado = gravar_comprovante(
                emissor,
                operacao_pedida,
                rotulo.saida,
                !xml.is_empty(),
                &contexto,
            )?;
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "autorizada",
                        "chave": chave.as_str(),
                        "xml": xml,
                        "saida": gravado.as_deref(),
                    }),
                    &contexto,
                ),
                &mensagem_com_saida(
                    &format!("NF-e autorizada: {chave} (operação {operacao})"),
                    rotulo.saida,
                    &gravado,
                ),
            );
            Ok(())
        }
        ResultadoNfe::EventoRegistrado {
            operacao,
            codigo,
            motivo,
            protocolo,
            xml,
        } => {
            let disponivel = !xml.is_empty();
            let gravado = gravar_comprovante(
                emissor,
                operacao_pedida,
                rotulo.saida,
                disponivel,
                &contexto,
            )?;
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "autorizada",
                        "evento": rotulo.nome,
                        "chave": rotulo.chave,
                        "codigo": codigo,
                        "motivo": motivo,
                        "protocolo": protocolo.as_deref(),
                        "xml": xml,
                        "comprovante_disponivel": disponivel,
                        "saida": gravado.as_deref(),
                    }),
                    &contexto,
                ),
                &mensagem_com_saida(
                    &format!("evento {} autorizado (operação {operacao})", rotulo.nome),
                    rotulo.saida,
                    &gravado,
                ),
            );
            Ok(())
        }
        ResultadoNfe::Cancelada {
            operacao,
            protocolo,
        } => {
            let disponivel = protocolo.is_some();
            let gravado = gravar_comprovante(
                emissor,
                operacao_pedida,
                rotulo.saida,
                disponivel,
                &contexto,
            )?;
            let chave = rotulo
                .chave
                .map(str::to_owned)
                .or_else(|| contexto.chave().map(str::to_owned));
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "cancelada",
                        "evento": rotulo.nome,
                        "chave": chave.as_deref(),
                        "protocolo": protocolo.as_deref(),
                        "comprovante_disponivel": disponivel,
                        "saida": gravado.as_deref(),
                    }),
                    &contexto,
                ),
                &mensagem_com_saida(
                    &format!(
                        "NF-e cancelada{} (operação {operacao})",
                        chave
                            .as_deref()
                            .map(|chave| format!(": {chave}"))
                            .unwrap_or_default()
                    ),
                    rotulo.saida,
                    &gravado,
                ),
            );
            Ok(())
        }
        ResultadoNfe::Recibo { recibo, .. } => Err(ErroCli::transporte(format!(
            "lote recebido; consulte o recibo {recibo}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::Rejeitada { codigo, motivo, .. } => Err(ErroCli::fiscal(format!(
            "NF-e rejeitada: {codigo} {motivo}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::Desconhecida { detalhe, .. } => Err(ErroCli::transporte(format!(
            "resultado desconhecido: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::NaoEncontrada { detalhe, .. } => Err(ErroCli::transporte(format!(
            "NF-e não encontrada: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfe::Denegada {
            operacao,
            chave,
            protocolo,
            codigo,
            motivo,
        } => {
            let mensagem = format!("NF-e denegada: {codigo} {motivo}");
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "estado": "denegada",
                        "operacao": operacao,
                        "chave": chave.as_str(),
                        "protocolo": protocolo,
                        "codigo": codigo,
                        "motivo": motivo,
                    }),
                    &contexto,
                ),
                &mensagem,
            );
            Err(ErroCli::fiscal(mensagem).com_contexto(contexto))
        }
    }
}

/// Imprime o resultado do cancelamento de NFS-e da operação.
fn imprimir_cancelamento_nfse(
    json_modo: bool,
    emissor: &Emissor<'_>,
    operacao: i64,
    chave: String,
    resultado: ResultadoNfse,
) -> Result<(), ErroCli> {
    let contexto = ContextoAnotado::melhor_esforco(emissor, operacao);
    match resultado {
        ResultadoNfse::Cancelada { .. } => {
            imprimir(
                json_modo,
                &contextualizar(
                    json!({"operacao": operacao, "estado": "cancelada", "chave": chave.as_str()}),
                    &contexto,
                ),
                &format!("cancelamento registrado para {chave} (operação {operacao})"),
            );
            Ok(())
        }
        ResultadoNfse::Rejeitada { detalhe, .. } => Err(ErroCli::fiscal(format!(
            "cancelamento rejeitado: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfse::Desconhecido { detalhe, .. } => Err(ErroCli::transporte(format!(
            "resultado desconhecido no cancelamento: {detalhe}"
        ))
        .com_contexto(contexto)),
        outro => Err(ErroCli::operacional(format!(
            "resultado inesperado do cancelamento: {outro:?}"
        ))
        .com_contexto(contexto)),
    }
}

/// Reconcilia a emissão ou o cancelamento de NFS-e da operação pedida.
fn reconciliar_nfse(
    json_modo: bool,
    emissor: &mut Emissor<'_>,
    operacao: i64,
    saida: Option<&PathBuf>,
) -> Result<(), ErroCli> {
    let tipo = emissor
        .operacao_conferida(operacao)
        .map_err(|erro| erro_do_nucleo(emissor, operacao, erro))?
        .tipo;
    let resultado = if tipo == TipoOperacao::CancelarNfse {
        emissor.reconciliar_cancelamento(operacao)
    } else {
        emissor.reconciliar_nfse(operacao)
    };
    let resultado = match resultado {
        Ok(resultado) => resultado,
        Err(erro) => return Err(erro_do_nucleo(emissor, operacao, erro)),
    };
    let contexto = ContextoAnotado::melhor_esforco(emissor, operacao);
    match resultado {
        ResultadoNfse::Autorizada { chave, .. } => {
            let gravado = gravar_comprovante(emissor, operacao, saida, true, &contexto)?;
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "autorizada",
                        "chave": chave.as_str(),
                        "saida": gravado.as_deref(),
                    }),
                    &contexto,
                ),
                &mensagem_com_saida(
                    &format!("NFS-e autorizada: {chave} (operação {operacao})"),
                    saida,
                    &gravado,
                ),
            );
            Ok(())
        }
        ResultadoNfse::Cancelada { .. } => {
            let chave = contexto.chave().map(str::to_owned);
            let gravado = gravar_comprovante(emissor, operacao, saida, true, &contexto)?;
            imprimir(
                json_modo,
                &contextualizar(
                    json!({
                        "operacao": operacao,
                        "estado": "cancelada",
                        "chave": chave.as_deref(),
                        "saida": gravado.as_deref(),
                    }),
                    &contexto,
                ),
                &mensagem_com_saida(
                    &format!(
                        "cancelamento registrado{} (operação {operacao})",
                        chave
                            .as_deref()
                            .map(|chave| format!(": {chave}"))
                            .unwrap_or_default()
                    ),
                    saida,
                    &gravado,
                ),
            );
            Ok(())
        }
        ResultadoNfse::Rejeitada { detalhe, .. } => {
            let rotulo = if tipo == TipoOperacao::CancelarNfse {
                "cancelamento rejeitado"
            } else {
                "NFS-e rejeitada"
            };
            Err(ErroCli::fiscal(format!("{rotulo}: {detalhe}")).com_contexto(contexto))
        }
        ResultadoNfse::Desconhecido { detalhe, .. } => Err(ErroCli::transporte(format!(
            "resultado desconhecido na operação {operacao}: {detalhe}"
        ))
        .com_contexto(contexto)),
        ResultadoNfse::NaoEncontrada { detalhe, .. } => Err(ErroCli::transporte(format!(
            "operação {operacao} não encontrada na reconciliação: {detalhe}"
        ))
        .com_contexto(contexto)),
    }
}

/// Exige a confirmação de produção para reconciliar evento de NF-e que pode
/// retransmitir.
///
/// Evento `autorizada` ou `rejeitada` só devolve o que está no journal, sem
/// transmissão, e dispensa a confirmação; os demais estados continuam exigindo,
/// porque outro processo pode mudá-los entre a conferência e a chamada.
#[cfg(feature = "nfe-sha1")]
fn exigir_confirmacao_de_producao(
    emissor: &Emissor<'_>,
    operacao: i64,
    confirmada: bool,
) -> Result<(), ErroCli> {
    if confirmada {
        return Ok(());
    }
    let conferida = emissor
        .operacao_conferida(operacao)
        .map_err(|erro| erro_do_nucleo(emissor, operacao, erro))?;
    if conferida.ambiente != TpAmb::Producao
        || !evento_de_nfe(conferida.tipo)
        || conferida.estado == EstadoOperacao::Autorizada
        || conferida.estado == EstadoOperacao::Rejeitada
    {
        return Ok(());
    }
    Err(ErroCli::com_codigos(
        "produção bloqueada: reconciliar evento de NF-e em produção exige --confirmar-producao",
        CODIGO_PRODUCAO,
        CodigoErro::ProducaoBloqueada,
    )
    .com_contexto(ContextoAnotado::melhor_esforco(emissor, operacao)))
}

/// `true` quando o tipo é um evento de NF-e que pode retransmitir.
#[cfg(feature = "nfe-sha1")]
fn evento_de_nfe(tipo: TipoOperacao) -> bool {
    matches!(
        tipo,
        TipoOperacao::CancelarNfe | TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe
    )
}

fn imprimir(json_modo: bool, valor: &Value, texto: &str) {
    if json_modo {
        match serde_json::to_string_pretty(valor) {
            Ok(saida) => println!("{saida}"),
            Err(_) => println!("{valor}"),
        }
    } else {
        println!("{texto}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use carimbar::cert::ErroCertificado;
    use carimbar::types::ErroTipo;
    use carimbar::vault::ErroCofre;

    #[test]
    fn envelope_json_usa_codigo_e_mensagem() {
        let valor = erro_json("uso", "argumento ausente");
        assert_eq!(valor["erro"]["codigo"], "uso");
        assert_eq!(valor["erro"]["mensagem"], "argumento ausente");
        assert_eq!(valor.as_object().expect("objeto").len(), 1);
    }

    #[test]
    fn conversoes_preservam_saida_e_atribuem_codigo_estavel() {
        let casos = [
            (
                ErroEmissor::ProducaoBloqueada,
                CODIGO_PRODUCAO,
                "producao_bloqueada",
            ),
            (
                ErroEmissor::ConflitoIdempotencia {
                    chave: "x".to_owned(),
                },
                CODIGO_CONFLITO,
                "conflito",
            ),
            (
                ErroEmissor::Nfse(ErroNfse::AntesDoEnvio(
                    carimbar::transport::ErroTransporte::Dns {
                        host: "x".to_owned(),
                    },
                )),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (
                ErroEmissor::Nfse(ErroNfse::ResultadoDesconhecido(
                    carimbar::transport::ErroTransporte::Timeout("leitura"),
                )),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (
                ErroEmissor::Nfse(ErroNfse::Transporte("x".to_owned())),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (
                ErroEmissor::Nfse(ErroNfse::Http {
                    status: 500,
                    corpo: "x".to_owned(),
                }),
                CODIGO_OPERACIONAL,
                "transporte",
            ),
            (
                ErroEmissor::Nfe(carimbar::nfe::ErroNfe::AntesDoEnvio(
                    carimbar::transport::ErroTransporte::Timeout("leitura"),
                )),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (
                ErroEmissor::Nfe(carimbar::nfe::ErroNfe::ResultadoDesconhecido(
                    carimbar::transport::ErroTransporte::Timeout("leitura"),
                )),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (
                ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Transporte("x".to_owned())),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (
                ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Pendente("x".to_owned())),
                CODIGO_TRANSPORTE,
                "transporte",
            ),
            (ErroEmissor::EmAndamento(7), CODIGO_TRANSPORTE, "conflito"),
            (
                ErroEmissor::Cofre(ErroCofre::ChaveIncorreta),
                CODIGO_OPERACIONAL,
                "cofre",
            ),
            (
                ErroEmissor::Xml(carimbar::xml::ErroXml::Estrutura("x".to_owned())),
                CODIGO_OPERACIONAL,
                "validacao",
            ),
            (
                ErroEmissor::Cofre(ErroCofre::Certificado(ErroCertificado::SenhaIncorreta)),
                CODIGO_OPERACIONAL,
                "certificado",
            ),
            (
                ErroEmissor::PerfilAusente(Cnpj::parse("00000001000136").expect("CNPJ sintético")),
                CODIGO_OPERACIONAL,
                "perfil_incompleto",
            ),
            (
                ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Rejeitada {
                    codigo: "539".to_owned(),
                    motivo: "x".to_owned(),
                }),
                CODIGO_OPERACIONAL,
                "fiscal",
            ),
        ];
        for (erro, saida, codigo) in casos {
            let convertido = ErroCli::from(erro);
            assert_eq!(convertido.codigo(), saida);
            assert_eq!(convertido.codigo_erro(), codigo);
        }

        let tipo = ErroCli::from(ErroTipo::Repetido { campo: "cnpj" });
        assert_eq!(tipo.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(tipo.codigo_erro(), "validacao");

        let cofre = ErroCli::from(ErroCofre::ChaveIncorreta);
        assert_eq!(cofre.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(cofre.codigo_erro(), "cofre");

        let bootstrap = ErroCli::from(ErroBootstrap::KekAusente);
        assert_eq!(bootstrap.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(bootstrap.codigo_erro(), "cofre");

        let transporte = ErroCli::from(carimbar::transport::ErroTransporte::Tls("x".to_owned()));
        assert_eq!(transporte.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(transporte.codigo_erro(), "transporte");

        let nfse = ErroCli::from(ErroNfse::ResultadoDesconhecido(
            carimbar::transport::ErroTransporte::Timeout("leitura"),
        ));
        assert_eq!(nfse.codigo(), CODIGO_TRANSPORTE);
        assert_eq!(nfse.codigo_erro(), "transporte");

        let nfse_antes = ErroCli::from(ErroNfse::AntesDoEnvio(
            carimbar::transport::ErroTransporte::Timeout("leitura"),
        ));
        assert_eq!(nfse_antes.codigo(), CODIGO_TRANSPORTE);
        assert_eq!(nfse_antes.codigo_erro(), "transporte");

        let nfse_transporte = ErroCli::from(ErroNfse::Transporte("x".to_owned()));
        assert_eq!(nfse_transporte.codigo(), CODIGO_TRANSPORTE);
        assert_eq!(nfse_transporte.codigo_erro(), "transporte");

        let nfse_http = ErroCli::from(ErroNfse::Http {
            status: 500,
            corpo: "x".to_owned(),
        });
        assert_eq!(nfse_http.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(nfse_http.codigo_erro(), "transporte");
    }

    #[test]
    fn construtores_locais_atribuem_codigo_por_causa() {
        let uso = ErroCli::uso("x");
        assert_eq!(uso.codigo(), CODIGO_USO);
        assert_eq!(uso.codigo_erro(), "uso");

        let arquivo = ErroCli::arquivo("x");
        assert_eq!(arquivo.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(arquivo.codigo_erro(), "arquivo");

        let arquivo_uso = ErroCli::arquivo_uso("x");
        assert_eq!(arquivo_uso.codigo(), CODIGO_USO);
        assert_eq!(arquivo_uso.codigo_erro(), "arquivo");

        let perfil = ErroCli::perfil_incompleto("x");
        assert_eq!(perfil.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(perfil.codigo_erro(), "perfil_incompleto");

        let journal = ErroCli::journal("x");
        assert_eq!(journal.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(journal.codigo_erro(), "journal");

        let certificado = ErroCli::certificado_uso("x");
        assert_eq!(certificado.codigo(), CODIGO_USO);
        assert_eq!(certificado.codigo_erro(), "certificado");

        let fiscal = ErroCli::fiscal("x");
        assert_eq!(fiscal.codigo(), CODIGO_FISCAL);
        assert_eq!(fiscal.codigo_erro(), "fiscal");

        let transporte = ErroCli::transporte("x");
        assert_eq!(transporte.codigo(), CODIGO_TRANSPORTE);
        assert_eq!(transporte.codigo_erro(), "transporte");

        let interno = ErroCli::operacional("x");
        assert_eq!(interno.codigo(), CODIGO_OPERACIONAL);
        assert_eq!(interno.codigo_erro(), "interno");
    }

    #[test]
    fn gravar_arquivo_substitui_atomicamente_e_limpa_temporario_em_erro() {
        let dir = std::env::temp_dir().join(format!(
            "carimbar-cli-gravar-atomico-{}",
            std::process::id()
        ));
        let _ = fs::create_dir_all(&dir);
        let destino = dir.join("saida.xml");
        let ctx = ContextoAnotado {
            operacao: Some(1),
            contexto: None,
        };
        gravar_arquivo(&destino, b"v1", ctx.clone()).expect("grava v1");
        assert_eq!(fs::read(&destino).expect("lê v1"), b"v1");
        gravar_arquivo(&destino, b"v2", ctx.clone()).expect("substitui por v2");
        assert_eq!(fs::read(&destino).expect("lê v2"), b"v2");

        let sub_dir = dir.join("eh-diretorio");
        let _ = fs::create_dir_all(&sub_dir);
        assert!(gravar_arquivo(&sub_dir, b"x", ctx).is_err());
        let mut esperado_temp = sub_dir.as_os_str().to_os_string();
        esperado_temp.push(format!(".carimbar-tmp-{}", std::process::id()));
        assert!(!PathBuf::from(esperado_temp).exists());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn executar_diagnostico_reprova_ambiente_quando_journal_existe_e_corrompido() {
        let dir = std::env::temp_dir().join(format!(
            "carimbar-cli-diag-journal-corrompido-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let cofre = dir.join("cofre.db");
        let journal = dir.join("journal.db");
        fs::write(&journal, b"nao-e-sqlite-valido").expect("grava journal corrompido");

        let empresa = Cnpj::parse("00000001000136").expect("CNPJ sintético");
        let cfg = Config {
            cofre: Some(cofre),
            journal: Some(journal),
            json: true,
            raizes: None,
            certificado: None,
            #[cfg(debug_assertions)]
            replay: None,
            #[cfg(debug_assertions)]
            relogio: None,
        };
        let chaveiro = carimbar::vault::ChaveiroMemoria::default();
        let bootstrap = Bootstrap::novo(cfg.opcoes(), AmbienteVars::default(), &chaveiro);

        let err = executar_diagnostico(&bootstrap, &cfg, Some(empresa), None)
            .expect_err("diagnóstico deve reprovar");
        assert!(
            err.to_string().contains("ambiente"),
            "journal corrompido deve reprovar a chave ambiente: {err}"
        );

        let err_forcado =
            executar_diagnostico(&bootstrap, &cfg, Some(empresa), Some("homologacao"))
                .expect_err("cofre ausente ainda reprova");
        assert!(
            !err_forcado.to_string().contains("ambiente"),
            "--ambiente explícito libera a chave ambiente: {err_forcado}"
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
