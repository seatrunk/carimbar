//! Implementação das ferramentas MCP e do estado de preparação.
//!
//! Operações com efeito fiscal usam duas fases: `preparar_*` devolve um token
//! de uso único, vinculado à empresa, ambiente e conteúdo exato; `confirmar_*`
//! executa. Tokens expiram e não sobrevivem ao reinício do processo.
//!
//! O servidor não expõe importação de certificado, senha, chave ou promoção de
//! produção. Essas ações ficam na CLI. O kill switch da fachada continua valendo
//! em todos os caminhos fiscais.

use base64::Engine;
#[cfg(feature = "nfe-sha1")]
use carimbar::Operacao;
#[cfg(feature = "nfe-sha1")]
use carimbar::ResultadoNfe;
use carimbar::bootstrap::{self, AmbienteVars, Bootstrap, ErroBootstrap, Opcoes};
use carimbar::contexto_operacao::{ContextoOperacao, operacao_do_erro};
use carimbar::diagnostico::{Diagnostico, UrlsSonda, resolver_certificado_diagnostico};
use carimbar::endpoints::ErroEndpoints;
#[cfg(feature = "nfe-sha1")]
use carimbar::endpoints::Uf;
#[cfg(feature = "nfe-sha1")]
use carimbar::nfe::{
    EventoCancelamento as EventoCancelamentoNfe, EventoCce as EventoCceNfe,
    Inutilizacao as InutilizacaoNfe,
};
use carimbar::nfse::{
    Aliquota, ChaveNfse, ConsultaAliquotas, ErroNfse, EventoCancelamento, InscricaoFederal,
    MotivoCancelamento, ParametrosConvenio,
};
#[cfg(feature = "nfe-sha1")]
use carimbar::types::ChaveAcesso;
use carimbar::types::{Cnpj, ErroTipo, TpAmb};
use carimbar::vault::{ErroCofre, SystemChaveiro};
use carimbar::xml::Documento;
use carimbar::{
    CodigoErro, Emissor, ErroEmissor, EstadoOperacao, KillSwitch, KillSwitchAmbiente,
    ResultadoNfse, TipoOperacao, codigo_de_erro,
};
use rmcp::ErrorData;
use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::tool::IntoCallToolResult;
use rmcp::handler::server::wrapper::{Json, Parameters};
use rmcp::model::{CallToolResponse, CallToolResult, ServerCapabilities, ServerConfig};
use rmcp::{ServerHandler, schemars, tool, tool_handler, tool_router};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
#[cfg(debug_assertions)]
use std::time::UNIX_EPOCH;
use std::time::{Duration, Instant, SystemTime};

/// Configuração do servidor MCP.
pub struct Config {
    /// Caminho do cofre.
    pub cofre: PathBuf,
    /// Caminho do journal.
    pub journal: PathBuf,
    /// KEK explícita, quando injetada por testes.
    pub kek: Option<[u8; 32]>,
    /// Diretório de raízes DER.
    pub raizes: Option<PathBuf>,
    /// Identificador do certificado que governa mTLS e assinatura
    /// (`CARIMBAR_CERTIFICADO`).
    pub certificado: Option<String>,
    /// Respostas simuladas (somente build de depuração).
    #[cfg(debug_assertions)]
    pub replay: Option<PathBuf>,
    /// Validade dos tokens de preparação.
    pub ttl_preparacao: Duration,
    /// Kill switch compartilhado.
    pub kill_switch: Arc<dyn KillSwitch>,
    /// Relógio fixo usado em testes determinísticos.
    #[cfg(debug_assertions)]
    pub relogio: Option<SystemTime>,
    /// URLs de teste das sondas do diagnóstico.
    pub urls_sonda: UrlsSonda,
}

impl std::fmt::Debug for Config {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut debug = f.debug_struct("Config");
        debug
            .field("cofre", &self.cofre)
            .field("journal", &self.journal)
            .field("kek", &self.kek.as_ref().map(|_| "<oculta>"))
            .field("raizes", &self.raizes)
            .field("certificado", &self.certificado);
        #[cfg(debug_assertions)]
        debug.field("replay", &self.replay);
        debug
            .field("ttl_preparacao", &self.ttl_preparacao)
            .field("urls_sonda", &self.urls_sonda)
            .finish_non_exhaustive()
    }
}

impl Config {
    /// Lê a configuração das variáveis de ambiente.
    pub fn de_ambiente() -> Result<Self, String> {
        let bootstrap = Bootstrap::novo(
            Opcoes::default(),
            AmbienteVars::do_processo(),
            &SystemChaveiro,
        );
        let cofre = bootstrap
            .resolver_cofre()
            .map_err(|erro| erro.to_string())?;
        let journal = bootstrap
            .resolver_journal()
            .map_err(|erro| erro.to_string())?;
        let raizes = bootstrap
            .resolver_raizes()
            .map_err(|erro| erro.to_string())?;
        let certificado = std::env::var("CARIMBAR_CERTIFICADO").ok();
        #[cfg(debug_assertions)]
        let replay = std::env::var("CARIMBAR_REPLAY")
            .ok()
            .filter(|caminho| !caminho.is_empty())
            .map(PathBuf::from);
        let ttl = std::env::var("CARIMBAR_MCP_TTL_SEGUNDOS")
            .ok()
            .and_then(|valor| valor.parse::<u64>().ok())
            .unwrap_or(300)
            .min(TTL_MAX_SEGUNDOS);
        #[cfg(debug_assertions)]
        let relogio = relogio_de_ambiente()?;
        let urls_sonda = UrlsSonda::do_ambiente();
        Ok(Self {
            cofre,
            journal,
            kek: None,
            raizes,
            certificado,
            #[cfg(debug_assertions)]
            replay,
            ttl_preparacao: Duration::from_secs(ttl),
            kill_switch: Arc::new(KillSwitchAmbiente),
            #[cfg(debug_assertions)]
            relogio,
            urls_sonda,
        })
    }

    fn opcoes(&self) -> Opcoes {
        let mut opcoes = Opcoes {
            cofre: Some(self.cofre.clone()),
            journal: Some(self.journal.clone()),
            raizes: self.raizes.clone(),
            certificado: self.certificado.clone(),
            ..Opcoes::default()
        };
        #[cfg(debug_assertions)]
        {
            opcoes.replay = self.replay.clone();
        }
        if let Some(kek) = self.kek {
            opcoes = opcoes.com_kek(kek);
        }
        opcoes
    }
}

/// Erro de ferramenta MCP com código estável e mensagem legível.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroFerramenta {
    codigo: CodigoErro,
    mensagem: String,
    contexto: Option<Box<ContextoOperacao>>,
    operacao: Option<i64>,
}

impl ErroFerramenta {
    fn novo(codigo: CodigoErro, mensagem: impl Into<String>) -> Self {
        Self {
            codigo,
            mensagem: mensagem.into(),
            contexto: None,
            operacao: None,
        }
    }
    fn uso(mensagem: impl Into<String>) -> Self {
        Self::novo(CodigoErro::Uso, mensagem)
    }
    fn conflito(mensagem: impl Into<String>) -> Self {
        Self::novo(CodigoErro::Conflito, mensagem)
    }
    fn interno(mensagem: impl Into<String>) -> Self {
        Self::novo(CodigoErro::Interno, mensagem)
    }

    /// Anexa o contexto da operação conferida, quando ele é conhecido.
    fn com_contexto(mut self, contexto: Option<ContextoOperacao>) -> Self {
        self.contexto = contexto.map(Box::new);
        self
    }

    /// Anexa o id quando a leitura do contexto falha depois do efeito fiscal.
    fn com_operacao(mut self, operacao: Option<i64>) -> Self {
        self.operacao = operacao;
        self
    }

    /// Falha local de PDF de operação autorizada: a saída é recuperável.
    fn com_falha_local(mut self) -> Self {
        if let Some(contexto) = self.contexto.take() {
            self.contexto = Some(Box::new(contexto.com_falha_local()));
        }
        self
    }

    fn json(&self) -> Value {
        let mut objeto = serde_json::Map::new();
        objeto.insert("codigo".to_owned(), json!(self.codigo.as_str()));
        objeto.insert("mensagem".to_owned(), json!(self.mensagem));
        inserir_contexto(&mut objeto, self.contexto.as_deref());
        if let Some(operacao) = self.operacao {
            objeto
                .entry("operacao".to_owned())
                .or_insert_with(|| json!(operacao));
        }
        json!({ "erro": Value::Object(objeto) })
    }
}

impl From<ErroEmissor> for ErroFerramenta {
    fn from(erro: ErroEmissor) -> Self {
        Self::novo(codigo_de_erro(&erro), erro.to_string())
    }
}

impl From<ErroBootstrap> for ErroFerramenta {
    fn from(erro: ErroBootstrap) -> Self {
        Self::novo(codigo_de_erro(&erro), erro.to_string())
    }
}

impl From<ErroCofre> for ErroFerramenta {
    fn from(erro: ErroCofre) -> Self {
        Self::novo(codigo_de_erro(&erro), erro.to_string())
    }
}

impl From<ErroNfse> for ErroFerramenta {
    fn from(erro: ErroNfse) -> Self {
        Self::novo(codigo_de_erro(&erro), erro.to_string())
    }
}

impl From<ErroTipo> for ErroFerramenta {
    fn from(erro: ErroTipo) -> Self {
        Self::novo(codigo_de_erro(&erro), erro.to_string())
    }
}

impl From<ErroEndpoints> for ErroFerramenta {
    fn from(erro: ErroEndpoints) -> Self {
        Self::novo(codigo_de_erro(&erro), erro.to_string())
    }
}

impl IntoCallToolResult for ErroFerramenta {
    fn into_call_tool_result(self) -> Result<CallToolResponse, ErrorData> {
        Ok(CallToolResult::structured_error(self.json()).into())
    }
}

/// Monta o contexto no objeto sem sobrescrever campo já presente no resultado
/// e sem inventar `chave` quando ela não é conhecida.
fn inserir_contexto(
    objeto: &mut serde_json::Map<String, Value>,
    contexto: Option<&ContextoOperacao>,
) {
    let Some(contexto) = contexto else {
        return;
    };
    objeto
        .entry("operacao".to_owned())
        .or_insert_with(|| json!(contexto.operacao));
    objeto
        .entry("estado".to_owned())
        .or_insert_with(|| json!(contexto.estado.as_str()));
    if let Some(chave) = &contexto.chave {
        objeto
            .entry("chave".to_owned())
            .or_insert_with(|| json!(chave));
    }
    objeto.insert("acao".to_owned(), json!(contexto.acao.as_str()));
}

/// Contexto depois da chamada e o id de melhor esforço.
///
/// O núcleo recusa o id em [`ErroEmissor::OperacaoDeOutraEmpresa`] e
/// [`ErroEmissor::OperacaoNaoEncontrada`], e aí não há nem contexto nem id. Em
/// qualquer outro erro o id foi aceito e continua valendo, mesmo que a leitura
/// do contexto falhe depois do efeito fiscal.
fn contexto_do_resultado(
    emissor: &Emissor<'_>,
    id: i64,
    erro: Option<&ErroEmissor>,
) -> (Option<ContextoOperacao>, Option<i64>) {
    let Some(erro) = erro else {
        return (emissor.contexto_operacao(id).ok(), None);
    };
    (
        emissor.contexto_do_erro(id, erro),
        operacao_do_erro(id, erro),
    )
}

fn valor_com_contexto(mut valor: Value, contexto: Option<&ContextoOperacao>) -> Value {
    if let Some(objeto) = valor.as_object_mut() {
        inserir_contexto(objeto, contexto);
    }
    valor
}

fn concluir<T>(
    resultado: Result<T, ErroEmissor>,
    contexto: Option<ContextoOperacao>,
    operacao: Option<i64>,
) -> Result<(T, Option<ContextoOperacao>), ErroFerramenta> {
    match resultado {
        Ok(valor) => Ok((valor, contexto)),
        Err(erro) => Err(ErroFerramenta::from(erro)
            .com_contexto(contexto)
            .com_operacao(operacao)),
    }
}

fn concluir_json<T>(
    resultado: Result<T, ErroEmissor>,
    contexto: Option<ContextoOperacao>,
    operacao: Option<i64>,
    valor: fn(&T) -> Value,
) -> Result<Json<Value>, ErroFerramenta> {
    let (resultado, contexto) = concluir(resultado, contexto, operacao)?;
    Ok(Json(valor_com_contexto(
        valor(&resultado),
        contexto.as_ref(),
    )))
}

/// Reconciliação de evento em produção exige a confirmação da interface.
///
/// `autorizada` e `rejeitada` são terminais e só devolvem o que está no
/// journal: os demais estados podem mudar entre a conferência e a chamada.
#[cfg(feature = "nfe-sha1")]
fn evento_exige_confirmacao(
    operacao: &Operacao,
    confirmar_producao: Option<bool>,
) -> Result<(), ErroFerramenta> {
    if operacao.ambiente != TpAmb::Producao {
        return Ok(());
    }
    let evento = operacao.tipo == TipoOperacao::CancelarNfe
        || operacao.tipo == TipoOperacao::CceNfe
        || operacao.tipo == TipoOperacao::InutilizarNfe;
    if !evento {
        return Ok(());
    }
    let terminal = operacao.estado == EstadoOperacao::Autorizada
        || operacao.estado == EstadoOperacao::Rejeitada;
    if terminal {
        return Ok(());
    }
    if confirmar_producao == Some(true) {
        return Ok(());
    }
    Err(ErroFerramenta::novo(
        CodigoErro::ProducaoBloqueada,
        "reconciliação de evento de NF-e em produção exige confirmar_producao=true: o evento pode ser retransmitido",
    ))
}

/// Payload exato vinculado a um token.
#[derive(Debug, Clone)]
enum Payload {
    Emissao(String),
    EmissaoPedido(i64),
    #[cfg(feature = "nfe-sha1")]
    EmissaoNfe(i64),
    #[cfg(feature = "nfe-sha1")]
    CancelamentoNfe(i64),
    #[cfg(feature = "nfe-sha1")]
    CceNfe(i64),
    #[cfg(feature = "nfe-sha1")]
    InutilizacaoNfe(i64),
    Cancelamento(EventoCancelamento),
}

#[derive(Debug, Clone)]
struct Preparacao {
    empresa: Cnpj,
    ambiente: TpAmb,
    payload: Payload,
    expira_em: Instant,
}

/// Estado dos tokens de preparação.
#[derive(Debug)]
pub struct Preparacoes {
    ttl: Duration,
    mapa: Mutex<HashMap<String, Preparacao>>,
}

impl Preparacoes {
    fn novo(ttl: Duration) -> Self {
        Self {
            ttl,
            mapa: Mutex::new(HashMap::new()),
        }
    }

    fn inserir(
        &self,
        empresa: Cnpj,
        ambiente: TpAmb,
        payload: Payload,
    ) -> Result<String, ErroFerramenta> {
        let mut mapa = self.mapa.lock().expect("preparações");
        let agora = Instant::now();
        limpar_expiradas_em(&mut mapa, agora);
        if mapa.len() >= MAX_PREPARACOES {
            return Err(ErroFerramenta::conflito(
                "limite de preparações pendentes atingido; confirme ou aguarde a expiração",
            ));
        }
        let expira_em = agora
            .checked_add(self.ttl)
            .ok_or_else(|| ErroFerramenta::uso("TTL de preparação fora do intervalo suportado"))?;
        let token = token()?;
        mapa.insert(
            token.clone(),
            Preparacao {
                empresa,
                ambiente,
                payload,
                expira_em,
            },
        );
        Ok(token)
    }

    fn conferir(&self, token: &str) -> Result<Preparacao, ErroFerramenta> {
        let preparacao = self
            .mapa
            .lock()
            .expect("preparações")
            .get(token)
            .cloned()
            .ok_or_else(|| ErroFerramenta::conflito("token desconhecido, expirado ou já usado"))?;
        if preparacao.expira_em <= Instant::now() {
            return Err(ErroFerramenta::conflito("token expirado"));
        }
        Ok(preparacao)
    }

    fn retirar(&self, token: &str) -> Result<Preparacao, ErroFerramenta> {
        let preparacao = self
            .mapa
            .lock()
            .expect("preparações")
            .remove(token)
            .ok_or_else(|| ErroFerramenta::conflito("token desconhecido, expirado ou já usado"))?;
        if preparacao.expira_em <= Instant::now() {
            return Err(ErroFerramenta::conflito("token expirado"));
        }
        Ok(preparacao)
    }
}

const MAX_PREPARACOES: usize = 256;
const TTL_MAX_SEGUNDOS: u64 = 3600;

fn limpar_expiradas_em(mapa: &mut HashMap<String, Preparacao>, agora: Instant) {
    mapa.retain(|_, preparacao| preparacao.expira_em > agora);
}

fn token() -> Result<String, ErroFerramenta> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|erro| {
        ErroFerramenta::novo(
            CodigoErro::Interno,
            format!("entropia indisponível para gerar token: {erro}"),
        )
    })?;
    let mut saida = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(saida, "{byte:02x}");
    }
    Ok(saida)
}

struct KillSwitchCompartilhado(Arc<dyn KillSwitch>);

impl KillSwitch for KillSwitchCompartilhado {
    fn producao_permitida(&self) -> bool {
        self.0.producao_permitida()
    }
}

/// `true` quando o código está rodando em um runtime Tokio multi-thread.
pub fn runtime_multithread() -> bool {
    tokio::runtime::Handle::try_current()
        .map(|handle| handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread)
        .unwrap_or(false)
}

/// Executa I/O síncrono bloqueante fora do pool async quando em runtime multi-thread.
pub fn executar_bloqueante<T>(f: impl FnOnce() -> T) -> T {
    if runtime_multithread() {
        tokio::task::block_in_place(f)
    } else {
        f()
    }
}

/// Servidor MCP com as ferramentas da fachada.
#[derive(Clone)]
pub struct ServidorCarimbar {
    config: Arc<Config>,
    preparacoes: Arc<Preparacoes>,
    tool_router: ToolRouter<Self>,
}

impl ServidorCarimbar {
    /// Cria o servidor com a configuração informada.
    pub fn novo(config: Config) -> Self {
        crate::telemetria::inicializar_do_ambiente();
        let preparacoes = Arc::new(Preparacoes::novo(config.ttl_preparacao));
        #[cfg(feature = "nfe-sha1")]
        let tool_router = {
            let mut router = Self::tool_router();
            router.merge(Self::tool_router_nfe());
            router
        };
        #[cfg(not(feature = "nfe-sha1"))]
        let tool_router = Self::tool_router();
        Self {
            config: Arc::new(config),
            preparacoes,
            tool_router,
        }
    }

    fn com_emissor<T>(
        &self,
        empresa: Cnpj,
        f: impl FnOnce(&mut Emissor<'_>) -> Result<T, ErroEmissor>,
    ) -> Result<T, ErroFerramenta> {
        executar_bloqueante(|| {
            let bootstrap = Bootstrap::novo(
                self.config.opcoes(),
                AmbienteVars::do_processo(),
                &SystemChaveiro,
            );
            let cofre = bootstrap.abrir_cofre().map_err(ErroFerramenta::from)?;
            let journal = bootstrap.abrir_journal().map_err(ErroFerramenta::from)?;
            let certificado = Emissor::resolver_certificado(
                &cofre,
                &journal,
                &empresa,
                self.config.certificado.as_deref(),
            )
            .map_err(ErroFerramenta::from)?;
            let executor = bootstrap
                .criar_executor(&cofre, &empresa, &certificado)
                .map_err(ErroFerramenta::from)?;
            let mut emissor = Emissor::com_kill_switch(
                cofre,
                journal,
                empresa,
                executor.as_ref(),
                Box::new(KillSwitchCompartilhado(self.config.kill_switch.clone())),
            )
            .map_err(ErroFerramenta::from)?;
            emissor.selecionar_certificado(certificado);
            #[cfg(debug_assertions)]
            if let Some(relogio) = self.config.relogio {
                emissor = emissor.com_relogio(relogio);
            }
            f(&mut emissor).map_err(ErroFerramenta::from)
        })
    }

    /// Abre o emissor e só consome o token de uso único depois que cofre e journal abrirem.
    fn com_emissor_confirmacao<T>(
        &self,
        token: &str,
        empresa: Cnpj,
        f: impl FnOnce(&mut Emissor<'_>, Preparacao) -> Result<T, ErroEmissor>,
    ) -> Result<T, ErroFerramenta> {
        self.com_emissor(empresa, |emissor| {
            let preparacao = match self.preparacoes.retirar(token) {
                Ok(preparacao) => preparacao,
                Err(erro) => return Ok(Err(erro)),
            };
            f(emissor, preparacao).map(Ok)
        })?
    }

    /// Abre a fachada de consulta, que nunca cadastra a empresa no journal.
    fn com_emissor_consulta<T>(
        &self,
        empresa: Cnpj,
        f: impl FnOnce(&mut Emissor<'_>) -> Result<T, ErroEmissor>,
    ) -> Result<T, ErroFerramenta> {
        executar_bloqueante(|| {
            let bootstrap = Bootstrap::novo(
                self.config.opcoes(),
                AmbienteVars::do_processo(),
                &SystemChaveiro,
            );
            let cofre = bootstrap.abrir_cofre().map_err(ErroFerramenta::from)?;
            let journal = bootstrap.abrir_journal().map_err(ErroFerramenta::from)?;
            let certificado = Emissor::resolver_certificado(
                &cofre,
                &journal,
                &empresa,
                self.config.certificado.as_deref(),
            )
            .map_err(ErroFerramenta::from)?;
            let executor = bootstrap
                .criar_executor(&cofre, &empresa, &certificado)
                .map_err(ErroFerramenta::from)?;
            let mut emissor = Emissor::para_consulta(cofre, journal, empresa, executor.as_ref());
            emissor.selecionar_certificado(certificado);
            #[cfg(debug_assertions)]
            if let Some(relogio) = self.config.relogio {
                emissor = emissor.com_relogio(relogio);
            }
            f(&mut emissor).map_err(ErroFerramenta::from)
        })
    }

    /// Executa uma ação por identificador e devolve o contexto conferido
    /// depois da chamada, usado tanto no sucesso quanto no erro.
    #[cfg(feature = "nfe-sha1")]
    fn executar_por_id<T>(
        &self,
        empresa: Cnpj,
        id: i64,
        f: impl FnOnce(&mut Emissor<'_>) -> Result<T, ErroEmissor>,
    ) -> Result<(T, Option<ContextoOperacao>), ErroFerramenta> {
        let (resultado, contexto, operacao) = self.com_emissor(empresa, |emissor| {
            let resultado = f(emissor);
            let (contexto, operacao) = contexto_do_resultado(emissor, id, resultado.as_ref().err());
            Ok((resultado, contexto, operacao))
        })?;
        concluir(resultado, contexto, operacao)
    }

    /// Igual a [`ServidorCarimbar::executar_por_id`], na fachada de consulta.
    fn consultar_por_id<T>(
        &self,
        empresa: Cnpj,
        id: i64,
        f: impl FnOnce(&mut Emissor<'_>) -> Result<T, ErroEmissor>,
    ) -> Result<(T, Option<ContextoOperacao>), ErroFerramenta> {
        let (resultado, contexto, operacao) = self.com_emissor_consulta(empresa, |emissor| {
            let resultado = f(emissor);
            let (contexto, operacao) = contexto_do_resultado(emissor, id, resultado.as_ref().err());
            Ok((resultado, contexto, operacao))
        })?;
        concluir(resultado, contexto, operacao)
    }
}

#[cfg(debug_assertions)]
fn relogio_de_ambiente() -> Result<Option<SystemTime>, String> {
    let Ok(texto) = std::env::var("CARIMBAR_RELOGIO") else {
        return Ok(None);
    };
    let segundos = texto
        .trim()
        .parse::<u64>()
        .map_err(|_| "CARIMBAR_RELOGIO deve ser inteiro em segundos".to_owned())?;
    UNIX_EPOCH
        .checked_add(Duration::from_secs(segundos))
        .map(Some)
        .ok_or_else(|| "CARIMBAR_RELOGIO fora do intervalo".to_owned())
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PrepararEmissaoReq {
    #[schemars(description = "CNPJ da empresa")]
    empresa: String,
    #[schemars(description = "XML da DPS, assinado ou não. Alternativo a pedido.")]
    #[serde(default)]
    dps_xml: Option<String>,
    #[schemars(description = "Pedido simples de emissão em JSON. Alternativo a dps_xml.")]
    #[serde(default)]
    pedido: Option<Value>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConfirmarEmissaoReq {
    #[schemars(description = "Token devolvido por preparar_emissao")]
    token: String,
    #[schemars(description = "Confirmação humana explícita para produção")]
    confirmar_producao: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConsultarNfseReq {
    empresa: String,
    chave: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PrepararCancelamentoReq {
    empresa: String,
    chave: String,
    /// 1 erro na emissão, 2 serviço não prestado, 9 outros.
    motivo: u8,
    descricao: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConfirmarCancelamentoReq {
    token: String,
    confirmar_producao: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GerarDanfseReq {
    empresa: String,
    operacao: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct SincronizarAdnReq {
    empresa: String,
    limite_paginas: Option<u32>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConsultarConvenioReq {
    empresa: String,
    municipio: String,
    forcar: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConsultarAliquotaReq {
    empresa: String,
    municipio: String,
    servico: String,
    competencia: String,
    forcar: Option<bool>,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct DiagnosticarReq {
    #[schemars(description = "CNPJ da empresa")]
    empresa: String,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct EstadoOperacaoReq {
    empresa: String,
    operacao: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ReconciliarNfseReq {
    #[schemars(description = "CNPJ da empresa")]
    empresa: String,
    #[schemars(description = "Identificador local da emissão ou do cancelamento de NFS-e")]
    operacao: i64,
}

#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PerfilEmpresaReq {
    #[schemars(description = "CNPJ da empresa")]
    empresa: String,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PrepararEmissaoNfeReq {
    empresa: String,
    nfe_xml: String,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConfirmarEmissaoNfeReq {
    token: String,
    confirmar_producao: Option<bool>,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ConsultarNfeReq {
    /// CNPJ da empresa.
    empresa: String,
    /// Chave de acesso de 44 posições.
    chave: String,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct GerarDanfeNfeReq {
    empresa: String,
    operacao: i64,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct ReconciliarNfeReq {
    empresa: String,
    operacao: i64,
    #[schemars(
        description = "Confirmação humana explícita para reconciliar evento de NF-e em produção; dispensada quando o evento já está autorizado ou rejeitado"
    )]
    #[serde(default)]
    confirmar_producao: Option<bool>,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PrepararCancelamentoNfeReq {
    empresa: String,
    chave: String,
    protocolo: String,
    justificativa: String,
    #[serde(default, alias = "n_seq_evento", alias = "sequencia")]
    seq_evento: Option<u8>,
    #[serde(default, alias = "dh_evento")]
    dh_evento: Option<String>,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PrepararCceNfeReq {
    empresa: String,
    chave: String,
    #[serde(alias = "x_correcao")]
    correcao: String,
    #[serde(default, alias = "n_seq_evento", alias = "sequencia")]
    seq_evento: Option<u8>,
    #[serde(default, alias = "dh_evento")]
    dh_evento: Option<String>,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Deserialize, schemars::JsonSchema)]
struct PrepararInutilizacaoNfeReq {
    empresa: String,
    uf: String,
    ano: u8,
    serie: u32,
    #[serde(alias = "n_nf_ini", alias = "inicial")]
    numero_inicial: u64,
    #[serde(alias = "n_nf_fin", alias = "final")]
    numero_final: u64,
    justificativa: String,
}

#[tool_router]
impl ServidorCarimbar {
    /// Prepara uma emissão de NFS-e sem enviar.
    #[tool(
        description = "Prepara uma emissão (DPS em XML ou pedido simples) e devolve um token de uso único. Não envia à Sefin."
    )]
    fn preparar_emissao(
        &self,
        Parameters(req): Parameters<PrepararEmissaoReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        match (req.dps_xml, req.pedido) {
            (Some(dps_xml), None) => {
                let (operacao, estado, acao, ambiente) = self.com_emissor(empresa, |emissor| {
                    let preparada = emissor.preparar_nfse_xml(&dps_xml)?;
                    Ok((
                        preparada.id(),
                        preparada.estado(),
                        emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                        emissor.ambiente().tp_amb(),
                    ))
                })?;
                let token =
                    self.preparacoes
                        .inserir(empresa, ambiente, Payload::Emissao(dps_xml))?;
                Ok(Json(json!({
                    "token": token,
                    "operacao": operacao,
                    "estado": estado.as_str(),
                    "acao": acao,
                    "empresa": empresa.as_str(),
                    "ambiente": ambiente_texto(ambiente),
                    "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
                })))
            }
            (None, Some(pedido)) => {
                let pedido = pedido.to_string();
                let (operacao, estado, acao, nova, chave, numero_dps, id_venda, ambiente) = self
                    .com_emissor(empresa, |emissor| {
                        let preparada = emissor.preparar_pedido(&pedido)?;
                        let numero_dps = numero_dps_do_xml(&preparada.operacao.xml_preparado)
                            .ok_or_else(|| {
                                ErroEmissor::Journal("operação sem número de DPS".to_owned())
                            })?;
                        Ok((
                            preparada.id(),
                            preparada.estado().as_str(),
                            emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                            preparada.nova,
                            preparada.operacao.chave_operacao.clone(),
                            numero_dps,
                            preparada.operacao.id_venda.clone(),
                            emissor.ambiente().tp_amb(),
                        ))
                    })?;
                let token = self.preparacoes.inserir(
                    empresa,
                    ambiente,
                    Payload::EmissaoPedido(operacao),
                )?;
                Ok(Json(json!({
                    "token": token,
                    "operacao": operacao,
                    "estado": estado,
                    "acao": acao,
                    "nova": nova,
                    "chave": chave,
                    "numero_dps": numero_dps,
                    "id_venda": id_venda,
                    "empresa": empresa.as_str(),
                    "ambiente": ambiente_texto(ambiente),
                    "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
                })))
            }
            _ => Err(ErroFerramenta::uso(
                "informe exatamente um de dps_xml ou pedido",
            )),
        }
    }

    /// Confirma a emissão preparada.
    #[tool(
        description = "Confirma a emissão pelo token de preparação. O token é de uso único e expira."
    )]
    fn confirmar_emissao(
        &self,
        Parameters(req): Parameters<ConfirmarEmissaoReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let preparacao = self.preparacoes.conferir(&req.token)?;
        let payload = preparacao.payload.clone();
        if !matches!(&payload, Payload::Emissao(_) | Payload::EmissaoPedido(_)) {
            return Err(ErroFerramenta::uso("token não é de emissão"));
        }
        exigir_confirmacao_producao(preparacao.ambiente, req.confirmar_producao)?;
        match payload {
            Payload::Emissao(dps_xml) => {
                let (resultado, contexto, operacao) =
                    self.com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                        let preparada = emissor.preparar_nfse_xml(&dps_xml)?;
                        let resultado = emissor.confirmar_nfse(preparada.id());
                        let (contexto, operacao) = contexto_do_resultado(
                            emissor,
                            preparada.id(),
                            resultado.as_ref().err(),
                        );
                        Ok((resultado, contexto, operacao))
                    })?;
                concluir_json(resultado, contexto, operacao, resultado_nfse)
            }
            Payload::EmissaoPedido(operacao_id) => {
                let (resultado, contexto, operacao, id_venda, numero_dps) = self
                    .com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                        let conferida = emissor.operacao_conferida(operacao_id)?;
                        let resultado = if conferida.estado == EstadoOperacao::Enviada
                            || conferida.estado == EstadoOperacao::Desconhecida
                        {
                            Ok(ResultadoNfse::Desconhecido {
                                operacao: conferida.id,
                                detalhe: conferida
                                    .erro
                                    .clone()
                                    .unwrap_or_else(|| "operação já enviada".to_owned()),
                            })
                        } else {
                            emissor.confirmar_nfse(operacao_id)
                        };
                        let (contexto, operacao) =
                            contexto_do_resultado(emissor, operacao_id, resultado.as_ref().err());
                        Ok((
                            resultado,
                            contexto,
                            operacao,
                            conferida.id_venda.clone(),
                            numero_dps_do_xml(&conferida.xml_preparado),
                        ))
                    })?;
                let (resultado, contexto) = concluir(resultado, contexto, operacao)?;
                let mut valor = valor_com_contexto(resultado_nfse(&resultado), contexto.as_ref());
                if let Some(objeto) = valor.as_object_mut() {
                    objeto.insert("id_venda".to_owned(), json!(id_venda));
                    objeto.insert("numero_dps".to_owned(), json!(numero_dps));
                }
                Ok(Json(valor))
            }
            _ => Err(ErroFerramenta::uso("token não é de emissão")),
        }
    }

    /// Consulta uma NFS-e pela chave.
    #[tool(description = "Consulta a NFS-e pela chave de acesso e devolve o XML.")]
    fn consultar_nfse(
        &self,
        Parameters(req): Parameters<ConsultarNfseReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let chave = req.chave;
        let xml = self.com_emissor(empresa, |emissor| {
            let chave =
                ChaveNfse::parse(&chave, emissor.ambiente().tp_amb()).map_err(ErroEmissor::Nfse)?;
            emissor.consultar_nfse(&chave)
        })?;
        Ok(Json(json!({ "chave": chave, "xml": xml })))
    }

    /// Prepara um cancelamento.
    #[tool(
        description = "Prepara o cancelamento de uma NFS-e e devolve um token de uso único. Não envia à Sefin."
    )]
    fn preparar_cancelamento(
        &self,
        Parameters(req): Parameters<PrepararCancelamentoReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let motivo = motivo_cancelamento(req.motivo)?;
        let descricao = req.descricao;
        let (operacao, estado, acao, ambiente, evento) = self.com_emissor(empresa, |emissor| {
            let ambiente = emissor.ambiente().tp_amb();
            let evento = EventoCancelamento {
                ambiente,
                chave: ChaveNfse::parse(&req.chave, ambiente).map_err(ErroEmissor::Nfse)?,
                autor: InscricaoFederal::parse(empresa.as_str()).map_err(ErroEmissor::Nfse)?,
                ver_aplic: versao_aplic(),
                dh_evento: bootstrap::agora_fiscal()
                    .map_err(|erro| ErroEmissor::Journal(erro.to_string()))?,
                motivo,
                descricao,
            };
            let preparada = emissor.preparar_cancelamento(&evento)?;
            Ok((
                preparada.id(),
                preparada.estado().as_str(),
                emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                ambiente,
                evento,
            ))
        })?;
        let token = self
            .preparacoes
            .inserir(empresa, ambiente, Payload::Cancelamento(evento))?;
        Ok(Json(json!({
            "token": token,
            "operacao": operacao,
            "estado": estado,
            "acao": acao,
            "empresa": empresa.as_str(),
            "ambiente": ambiente_texto(ambiente),
            "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
        })))
    }

    /// Confirma o cancelamento preparado.
    #[tool(
        description = "Confirma o cancelamento pelo token de preparação. O token é de uso único e expira."
    )]
    fn confirmar_cancelamento(
        &self,
        Parameters(req): Parameters<ConfirmarCancelamentoReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let preparacao = self.preparacoes.conferir(&req.token)?;
        let Payload::Cancelamento(evento) = preparacao.payload.clone() else {
            return Err(ErroFerramenta::uso("token não é de cancelamento"));
        };
        exigir_confirmacao_producao(preparacao.ambiente, req.confirmar_producao)?;
        let (resultado, contexto, operacao) =
            self.com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                let preparada = emissor.preparar_cancelamento(&evento)?;
                let resultado = emissor.confirmar_cancelamento(preparada.id());
                let (contexto, operacao) =
                    contexto_do_resultado(emissor, preparada.id(), resultado.as_ref().err());
                Ok((resultado, contexto, operacao))
            })?;
        concluir_json(resultado, contexto, operacao, resultado_nfse)
    }

    /// Reconcilia uma emissão ou um cancelamento de NFS-e.
    #[tool(
        description = "Reconcilia uma emissão ou um cancelamento de NFS-e pelo identificador local. Só consulta o serviço: nunca emite, nunca transmite e não consome autorização para emitir."
    )]
    fn reconciliar_nfse(
        &self,
        Parameters(req): Parameters<ReconciliarNfseReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let id = req.operacao;
        let (resultado, contexto) = self.consultar_por_id(empresa, id, |emissor| {
            let tipo = emissor.operacao_conferida(id)?.tipo;
            if tipo == TipoOperacao::CancelarNfse {
                emissor.reconciliar_cancelamento(id)
            } else {
                emissor.reconciliar_nfse(id)
            }
        })?;
        Ok(Json(valor_com_contexto(
            resultado_nfse(&resultado),
            contexto.as_ref(),
        )))
    }

    /// Gera o DANFSe de uma operação autorizada.
    #[tool(
        description = "Gera o DANFSe em PDF de uma operação autorizada e devolve o PDF em base64."
    )]
    fn gerar_danfse(
        &self,
        Parameters(req): Parameters<GerarDanfseReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let operacao = req.operacao;
        let (pdf, contexto) = self
            .consultar_por_id(empresa, operacao, |emissor| emissor.gerar_danfse(operacao))
            .map_err(|erro| erro.com_falha_local())?;
        let mut valor = json!({
            "operacao": operacao,
            "pdf_base64": base64::engine::general_purpose::STANDARD.encode(pdf),
        });
        if let Some(objeto) = valor.as_object_mut() {
            inserir_contexto(objeto, contexto.as_ref());
        }
        Ok(Json(valor))
    }

    /// Sincroniza documentos do ADN.
    #[tool(description = "Sincroniza documentos do ADN por NSU para a empresa.")]
    fn sincronizar_adn(
        &self,
        Parameters(req): Parameters<SincronizarAdnReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let limite = req.limite_paginas.unwrap_or(10);
        let resultado = self.com_emissor(empresa, |emissor| emissor.sincronizar_adn(limite))?;
        Ok(Json(json!({
            "inicio_nsu": resultado.inicio_nsu,
            "ultimo_nsu": resultado.ultimo_nsu,
            "documentos_novos": resultado.documentos_novos,
            "paginas": resultado.paginas,
        })))
    }

    /// Consulta o convênio de um município.
    #[tool(description = "Consulta o convênio municipal no ADN, com cache e atualização opcional.")]
    fn consultar_convenio(
        &self,
        Parameters(req): Parameters<ConsultarConvenioReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let forcar = req.forcar.unwrap_or(false);
        let convenio = self.com_emissor(empresa, |emissor| {
            emissor.consultar_convenio(&req.municipio, forcar)
        })?;
        Ok(Json(convenio_json(&convenio)))
    }

    /// Consulta alíquotas de um serviço.
    #[tool(description = "Consulta alíquotas municipais por serviço e competência.")]
    fn consultar_aliquota(
        &self,
        Parameters(req): Parameters<ConsultarAliquotaReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let forcar = req.forcar.unwrap_or(false);
        let consulta = self.com_emissor(empresa, |emissor| {
            emissor.consultar_aliquota(&req.municipio, &req.servico, &req.competencia, forcar)
        })?;
        Ok(Json(aliquotas_json(&consulta)))
    }

    /// Consulta o estado local de uma operação.
    #[tool(description = "Consulta o estado local de uma operação no journal.")]
    fn estado_operacao(
        &self,
        Parameters(req): Parameters<EstadoOperacaoReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let operacao_id = req.operacao;
        let (operacao, contexto) = self.com_emissor_consulta(empresa, |emissor| {
            let operacao = emissor.operacao_conferida(operacao_id)?;
            let contexto = emissor.contexto_operacao(operacao_id)?;
            Ok((operacao, contexto))
        })?;
        Ok(Json(json!({
            "operacao": operacao.id,
            "estado": operacao.estado.as_str(),
            "chave": contexto.chave,
            "tipo": operacao.tipo.as_str(),
            "erro": operacao.erro,
            "acao": contexto.acao.as_str(),
        })))
    }

    /// Diagnostica o ambiente de emissão da empresa.
    #[tool(
        description = "Diagnóstico somente leitura do ambiente: cofre e KEK, perfil fiscal, certificado, kill switch e ambiente, convênio municipal no ADN e conexão mTLS com Sefin e ADN. Cada verificação é independente e o relatório traz todas."
    )]
    fn diagnosticar(
        &self,
        Parameters(req): Parameters<DiagnosticarReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let urls = self.config.urls_sonda.clone();
        let bootstrap = Bootstrap::novo(
            self.config.opcoes(),
            AmbienteVars::do_processo(),
            &SystemChaveiro,
        );
        let (cofre, falha_cofre) = match bootstrap.abrir_cofre() {
            Ok(cofre) => (Some(cofre), None),
            Err(erro) => (None, Some(erro.to_string())),
        };
        let resultado_journal = bootstrap.abrir_journal_leitura();
        let (ambiente, falha_ambiente) = match &resultado_journal {
            Ok(journal) => bootstrap.ambiente_para_diagnostico(Ok(journal), &empresa),
            Err(erro) => bootstrap.ambiente_para_diagnostico(Err(&erro.to_string()), &empresa),
        };
        let (journal, falha_journal) = match resultado_journal {
            Ok(journal) => (Some(journal), None),
            Err(erro) => (None, Some(erro.to_string())),
        };
        let resolucao = resolver_certificado_diagnostico(
            cofre.as_ref(),
            journal.as_ref(),
            &empresa,
            self.config.certificado.as_deref(),
        );
        let certificado = match &resolucao {
            Ok(id) => Some(id.clone()),
            Err(_) => None,
        };
        let mut falha_sonda = match &resolucao {
            Err(erro) => Some(erro.clone()),
            Ok(_) => None,
        };
        let ambiente_conhecido = falha_ambiente.is_none();
        let (executor, falha_executor) = if ambiente_conhecido {
            match bootstrap.criar_executor_diagnostico(
                cofre.as_ref(),
                &empresa,
                certificado.as_deref(),
            ) {
                Ok(executor) => (Some(executor), None),
                Err(erro) => (None, Some(erro.to_string())),
            }
        } else {
            (None, None)
        };
        let sonda = if ambiente_conhecido {
            match bootstrap.criar_sonda_diagnostico(
                cofre.as_ref(),
                &empresa,
                certificado.as_deref(),
            ) {
                Ok(sonda) => Some(sonda),
                Err(erro) => {
                    falha_sonda.get_or_insert_with(|| erro.to_string());
                    None
                }
            }
        } else {
            None
        };
        if sonda.is_none() && falha_sonda.is_none() {
            falha_sonda = Some("sonda mTLS exige certificado resolvido no cofre".to_owned());
        }
        let kill_switch = self.config.kill_switch.as_ref();
        #[cfg(debug_assertions)]
        let relogio = self.config.relogio.unwrap_or_else(SystemTime::now);
        #[cfg(not(debug_assertions))]
        let relogio = SystemTime::now();
        let mut diagnostico = Diagnostico::novo(empresa, ambiente, kill_switch, relogio);
        diagnostico.certificado = certificado.as_deref();
        diagnostico.falha_ambiente = falha_ambiente;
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
        diagnostico.executor = executor.as_deref();
        diagnostico.falha_executor = falha_executor;
        diagnostico.sonda = sonda.as_deref();
        diagnostico.falha_sonda = falha_sonda;
        diagnostico.urls = urls;
        let relatorio = diagnostico.executar();
        serde_json::to_value(&relatorio)
            .map(Json)
            .map_err(|erro| ErroFerramenta::interno(format!("relatório de diagnóstico: {erro}")))
    }

    /// Consulta o perfil fiscal da empresa.
    #[tool(
        description = "Consulta somente leitura do perfil fiscal configurado da empresa no cofre."
    )]
    fn perfil_empresa(
        &self,
        Parameters(req): Parameters<PerfilEmpresaReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let bootstrap = Bootstrap::novo(
            self.config.opcoes(),
            AmbienteVars::do_processo(),
            &SystemChaveiro,
        );
        let cofre = bootstrap.abrir_cofre().map_err(ErroFerramenta::from)?;
        let perfil = cofre
            .perfil(&empresa)
            .map_err(ErroFerramenta::from)?
            .ok_or_else(|| {
                ErroFerramenta::novo(
                    CodigoErro::PerfilIncompleto,
                    format!("perfil fiscal não configurado para {empresa}"),
                )
            })?;
        Ok(Json(json!({
            "empresa": empresa.as_str(),
            "razao_social": perfil.razao_social.as_str(),
            "inscricao_municipal": perfil.inscricao_municipal.as_deref(),
            "email": perfil.email.as_deref(),
            "municipio": perfil.municipio.as_str(),
            "op_simp_nac": perfil.op_simp_nac.codigo(),
            "reg_ap_trib_sn": perfil.reg_ap_trib_sn.map(carimbar::vault::RegimeApuracaoSimples::codigo),
            "reg_esp_trib": perfil.reg_esp_trib.codigo(),
            "p_tot_trib_sn": perfil.p_tot_trib_sn_texto(),
            "serie_padrao": perfil.serie_padrao,
            "servico_padrao": perfil.servico_padrao.as_ref().map(|servico| {
                json!({
                    "codigo": servico.codigo.as_str(),
                    "descricao": servico.descricao.as_str(),
                })
            }),
        })))
    }
}

#[cfg(feature = "nfe-sha1")]
#[tool_router(router = tool_router_nfe)]
impl ServidorCarimbar {
    /// Prepara uma NF-e sem enviar.
    #[tool(
        description = "Prepara uma NF-e modelo 55 e devolve um token de uso único. Não envia à Sefaz."
    )]
    fn preparar_emissao_nfe(
        &self,
        Parameters(req): Parameters<PrepararEmissaoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let nfe_xml = req.nfe_xml;
        let (operacao, estado, acao, ambiente) = self.com_emissor(empresa, |emissor| {
            let preparada = emissor.preparar_nfe_xml(&nfe_xml)?;
            Ok((
                preparada.id(),
                preparada.estado().as_str(),
                emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                emissor.ambiente().tp_amb(),
            ))
        })?;
        let token = self
            .preparacoes
            .inserir(empresa, ambiente, Payload::EmissaoNfe(operacao))?;
        Ok(Json(json!({
            "token": token,
            "operacao": operacao,
            "estado": estado,
            "acao": acao,
            "empresa": empresa.as_str(),
            "ambiente": ambiente_texto(ambiente),
            "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
        })))
    }

    /// Confirma a NF-e preparada.
    #[tool(
        description = "Confirma a NF-e pelo token de preparação. O token é de uso único e expira."
    )]
    fn confirmar_emissao_nfe(
        &self,
        Parameters(req): Parameters<ConfirmarEmissaoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let preparacao = self.preparacoes.conferir(&req.token)?;
        let Payload::EmissaoNfe(operacao) = preparacao.payload.clone() else {
            return Err(ErroFerramenta::uso("token não é de emissão de NF-e"));
        };
        exigir_confirmacao_producao(preparacao.ambiente, req.confirmar_producao)?;
        let (resultado, contexto, operacao) =
            self.com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                let resultado = emissor.confirmar_nfe(operacao);
                let (contexto, operacao) =
                    contexto_do_resultado(emissor, operacao, resultado.as_ref().err());
                Ok((resultado, contexto, operacao))
            })?;
        concluir_json(resultado, contexto, operacao, resultado_nfe)
    }

    /// Gera o DANFE de uma NF-e autorizada.
    #[tool(description = "Gera o DANFE em PDF de uma NF-e autorizada e devolve o PDF em base64.")]
    fn gerar_danfe_nfe(
        &self,
        Parameters(req): Parameters<GerarDanfeNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let operacao = req.operacao;
        let (pdf, contexto) = self
            .consultar_por_id(empresa, operacao, |emissor| {
                emissor.gerar_danfe_nfe(operacao)
            })
            .map_err(|erro| erro.com_falha_local())?;
        let mut valor = json!({
            "operacao": operacao,
            "pdf_base64": base64::engine::general_purpose::STANDARD.encode(pdf),
        });
        if let Some(objeto) = valor.as_object_mut() {
            inserir_contexto(objeto, contexto.as_ref());
        }
        Ok(Json(valor))
    }

    /// Consulta uma NF-e pela chave.
    #[tool(description = "Consulta a situação de uma NF-e pela chave.")]
    fn consultar_nfe(
        &self,
        Parameters(req): Parameters<ConsultarNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let chave = ChaveAcesso::parse(&req.chave).map_err(ErroFerramenta::from)?;
        let consulta =
            self.com_emissor_consulta(empresa, |emissor| emissor.consultar_nfe(&chave))?;
        let protocolo = consulta
            .protocolo
            .as_ref()
            .map(|protocolo| protocolo.numero.clone())
            .filter(|numero| !numero.is_empty());
        Ok(Json(json!({
            "estado": consulta.estado.as_str(),
            "chave_pedida": consulta.chave_pedida,
            "chave_recebida": consulta.chave_recebida,
            "protocolo": protocolo,
            "codigo": consulta.codigo,
            "motivo": consulta.motivo,
        })))
    }

    /// Prepara o cancelamento de uma NF-e sem enviar.
    #[tool(
        description = "Prepara o cancelamento de uma NF-e e devolve um token de uso único. Não envia à Sefaz."
    )]
    fn preparar_cancelamento_nfe(
        &self,
        Parameters(req): Parameters<PrepararCancelamentoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let chave = ChaveAcesso::parse(&req.chave).map_err(ErroFerramenta::from)?;
        let uf = Uf::from_codigo(chave.c_uf()).map_err(ErroFerramenta::from)?;
        let dh_evento = match req.dh_evento {
            Some(valor) => valor,
            None => bootstrap::agora_fiscal()
                .map(|horario| horario.to_string())
                .map_err(ErroFerramenta::from)?,
        };
        let seq = req.seq_evento.unwrap_or(1);
        let protocolo = req.protocolo;
        let justificativa = req.justificativa;
        let chave_texto = chave.as_str().to_owned();
        let (operacao, estado, acao, ambiente) = self.com_emissor(empresa, |emissor| {
            let ambiente = emissor.ambiente().tp_amb();
            let evento = EventoCancelamentoNfe {
                ambiente,
                uf,
                cnpj: empresa,
                chave: chave_texto,
                protocolo,
                dh_evento,
                justificativa,
                n_seq_evento: seq,
            };
            let preparada = emissor.preparar_cancelamento_nfe(&evento)?;
            Ok((
                preparada.id(),
                preparada.estado().as_str(),
                emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                ambiente,
            ))
        })?;
        let token =
            self.preparacoes
                .inserir(empresa, ambiente, Payload::CancelamentoNfe(operacao))?;
        Ok(Json(json!({
            "token": token,
            "operacao": operacao,
            "estado": estado,
            "acao": acao,
            "tipo": "cancelamento",
            "chave": chave.as_str(),
            "empresa": empresa.as_str(),
            "ambiente": ambiente_texto(ambiente),
            "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
        })))
    }

    /// Confirma o cancelamento de NF-e preparado.
    #[tool(
        description = "Confirma o cancelamento de NF-e pelo token de preparação. O token é de uso único e expira."
    )]
    fn confirmar_cancelamento_nfe(
        &self,
        Parameters(req): Parameters<ConfirmarEmissaoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let preparacao = self.preparacoes.conferir(&req.token)?;
        let Payload::CancelamentoNfe(operacao) = preparacao.payload.clone() else {
            return Err(ErroFerramenta::uso("token não é de cancelamento de NF-e"));
        };
        exigir_confirmacao_producao(preparacao.ambiente, req.confirmar_producao)?;
        let (resultado, contexto, operacao) =
            self.com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                let resultado = emissor.confirmar_cancelamento_nfe(operacao);
                let (contexto, operacao) =
                    contexto_do_resultado(emissor, operacao, resultado.as_ref().err());
                Ok((resultado, contexto, operacao))
            })?;
        concluir_json(resultado, contexto, operacao, resultado_nfe)
    }

    /// Prepara a carta de correção da NF-e sem enviar.
    #[tool(
        description = "Prepara uma carta de correção de NF-e e devolve um token de uso único. Não envia à Sefaz."
    )]
    fn preparar_cce_nfe(
        &self,
        Parameters(req): Parameters<PrepararCceNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let chave = ChaveAcesso::parse(&req.chave).map_err(ErroFerramenta::from)?;
        let uf = Uf::from_codigo(chave.c_uf()).map_err(ErroFerramenta::from)?;
        let dh_evento = match req.dh_evento {
            Some(valor) => valor,
            None => bootstrap::agora_fiscal()
                .map(|horario| horario.to_string())
                .map_err(ErroFerramenta::from)?,
        };
        let seq = req.seq_evento.unwrap_or(1);
        let correcao = req.correcao;
        let chave_texto = chave.as_str().to_owned();
        let (operacao, estado, acao, ambiente) = self.com_emissor(empresa, |emissor| {
            let ambiente = emissor.ambiente().tp_amb();
            let evento = EventoCceNfe {
                ambiente,
                uf,
                cnpj: empresa,
                chave: chave_texto,
                dh_evento,
                correcao,
                n_seq_evento: seq,
            };
            let preparada = emissor.preparar_cce_nfe(&evento)?;
            Ok((
                preparada.id(),
                preparada.estado().as_str(),
                emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                ambiente,
            ))
        })?;
        let token = self
            .preparacoes
            .inserir(empresa, ambiente, Payload::CceNfe(operacao))?;
        Ok(Json(json!({
            "token": token,
            "operacao": operacao,
            "estado": estado,
            "acao": acao,
            "tipo": "cce",
            "chave": chave.as_str(),
            "empresa": empresa.as_str(),
            "ambiente": ambiente_texto(ambiente),
            "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
        })))
    }

    /// Confirma a carta de correção da NF-e preparada.
    #[tool(
        description = "Confirma a carta de correção de NF-e pelo token de preparação. O token é de uso único e expira."
    )]
    fn confirmar_cce_nfe(
        &self,
        Parameters(req): Parameters<ConfirmarEmissaoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let preparacao = self.preparacoes.conferir(&req.token)?;
        let Payload::CceNfe(operacao) = preparacao.payload.clone() else {
            return Err(ErroFerramenta::uso(
                "token não é de carta de correção de NF-e",
            ));
        };
        exigir_confirmacao_producao(preparacao.ambiente, req.confirmar_producao)?;
        let (resultado, contexto, operacao) =
            self.com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                let resultado = emissor.confirmar_cce_nfe(operacao);
                let (contexto, operacao) =
                    contexto_do_resultado(emissor, operacao, resultado.as_ref().err());
                Ok((resultado, contexto, operacao))
            })?;
        concluir_json(resultado, contexto, operacao, resultado_nfe)
    }

    /// Prepara a inutilização de NF-e sem enviar.
    #[tool(
        description = "Prepara a inutilização de numeração de NF-e e devolve um token de uso único. Não envia à Sefaz."
    )]
    fn preparar_inutilizacao_nfe(
        &self,
        Parameters(req): Parameters<PrepararInutilizacaoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let uf = Uf::from_sigla(&req.uf)
            .or_else(|_| Uf::from_codigo(req.uf.trim()))
            .map_err(ErroFerramenta::from)?;
        let (operacao, estado, acao, ambiente) = self.com_emissor(empresa, |emissor| {
            let ambiente = emissor.ambiente().tp_amb();
            let inutilizacao = InutilizacaoNfe {
                ambiente,
                uf,
                cnpj: empresa,
                ano: req.ano,
                serie: req.serie,
                numero_inicial: req.numero_inicial,
                numero_final: req.numero_final,
                justificativa: req.justificativa,
            };
            let preparada = emissor.preparar_inutilizacao_nfe(&inutilizacao)?;
            Ok((
                preparada.id(),
                preparada.estado().as_str(),
                emissor.contexto_operacao(preparada.id())?.acao.as_str(),
                ambiente,
            ))
        })?;
        let token =
            self.preparacoes
                .inserir(empresa, ambiente, Payload::InutilizacaoNfe(operacao))?;
        Ok(Json(json!({
            "token": token,
            "operacao": operacao,
            "estado": estado,
            "acao": acao,
            "tipo": "inutilizacao",
            "empresa": empresa.as_str(),
            "ambiente": ambiente_texto(ambiente),
            "expira_em_segundos": self.config.ttl_preparacao.as_secs(),
        })))
    }

    /// Confirma a inutilização de NF-e preparada.
    #[tool(
        description = "Confirma a inutilização de NF-e pelo token de preparação. O token é de uso único e expira."
    )]
    fn confirmar_inutilizacao_nfe(
        &self,
        Parameters(req): Parameters<ConfirmarEmissaoNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let preparacao = self.preparacoes.conferir(&req.token)?;
        let Payload::InutilizacaoNfe(operacao) = preparacao.payload.clone() else {
            return Err(ErroFerramenta::uso("token não é de inutilização de NF-e"));
        };
        exigir_confirmacao_producao(preparacao.ambiente, req.confirmar_producao)?;
        let (resultado, contexto, operacao) =
            self.com_emissor_confirmacao(&req.token, preparacao.empresa, |emissor, _| {
                let resultado = emissor.confirmar_inutilizacao_nfe(operacao);
                let (contexto, operacao) =
                    contexto_do_resultado(emissor, operacao, resultado.as_ref().err());
                Ok((resultado, contexto, operacao))
            })?;
        concluir_json(resultado, contexto, operacao, resultado_nfe)
    }

    /// Reconcilia uma operação de NF-e enviada ou desconhecida.
    #[tool(
        description = "Reconcilia uma operação de NF-e pelo identificador local. Cancelamento, carta de correção e inutilização podem ser retransmitidos; em produção, informe confirmar_producao=true enquanto o evento não está autorizado nem rejeitado, porque esses dois estados só devolvem o journal. A emissão só consulta."
    )]
    fn reconciliar_nfe(
        &self,
        Parameters(req): Parameters<ReconciliarNfeReq>,
    ) -> Result<Json<Value>, ErroFerramenta> {
        let empresa = parse_empresa(&req.empresa)?;
        let operacao = req.operacao;
        let confirmar_producao = req.confirmar_producao;
        let (conferida, contexto) = self.com_emissor_consulta(empresa, |emissor| {
            let conferida = emissor.operacao_conferida(operacao)?;
            Ok((conferida, emissor.contexto_operacao(operacao).ok()))
        })?;
        evento_exige_confirmacao(&conferida, confirmar_producao)
            .map_err(|erro| erro.com_contexto(contexto))?;
        let (resultado, contexto) = self.executar_por_id(empresa, operacao, |emissor| {
            emissor.reconciliar_nfe(operacao)
        })?;
        Ok(Json(valor_com_contexto(
            resultado_nfe(&resultado),
            contexto.as_ref(),
        )))
    }
}
#[tool_handler(router = self.tool_router)]
impl ServerHandler for ServidorCarimbar {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build()).with_instructions(
            "Ferramentas fiscais do carimbar. Operações com efeito fiscal usam preparar_*/confirmar_*; confirmações são de uso único, expiram e não sobrevivem ao reinício. Produção exige confirmar_producao=true. O campo acao diz o que fazer: confirmar é preparar de novo os mesmos dados e confirmar com o token novo, com o mesmo id; reconciliar é a ferramenta reconciliar_*; corrigir é um novo documento corrigido; recuperar é gerar de novo a saída, sem reemitir; nenhuma é operação encerrada. O perfil fiscal da empresa é somente leitura no MCP.",
        )
    }
}

fn parse_empresa(empresa: &str) -> Result<Cnpj, ErroFerramenta> {
    Cnpj::parse(empresa).map_err(ErroFerramenta::from)
}

fn ambiente_texto(ambiente: TpAmb) -> &'static str {
    match ambiente {
        TpAmb::Producao => "producao",
        TpAmb::Homologacao => "homologacao",
    }
}

fn exigir_confirmacao_producao(
    ambiente: TpAmb,
    confirmar_producao: Option<bool>,
) -> Result<(), ErroFerramenta> {
    if ambiente == TpAmb::Producao && confirmar_producao != Some(true) {
        return Err(ErroFerramenta::novo(
            CodigoErro::ProducaoBloqueada,
            "produção exige confirmar_producao=true",
        ));
    }
    Ok(())
}

fn numero_dps_do_xml(xml: &str) -> Option<u64> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infDPS")?;
    inf.primeiro_filho("nDPS")?.texto().parse().ok()
}

fn resultado_nfse(resultado: &ResultadoNfse) -> Value {
    match resultado {
        ResultadoNfse::Autorizada {
            operacao,
            chave,
            xml_nfse,
        } => json!({
            "estado": "autorizada",
            "operacao": operacao,
            "chave": chave.as_str(),
            "xml_nfse": xml_nfse,
        }),
        ResultadoNfse::Rejeitada {
            operacao,
            erros,
            detalhe,
        } => json!({
            "estado": "rejeitada",
            "operacao": operacao,
            "erros": erros.iter().map(|erro| json!({
                "codigo": erro.codigo,
                "descricao": erro.descricao,
                "complemento": erro.complemento,
            })).collect::<Vec<_>>(),
            "detalhe": detalhe,
        }),
        ResultadoNfse::Desconhecido { operacao, detalhe } => json!({
            "estado": "desconhecida",
            "operacao": operacao,
            "detalhe": detalhe,
        }),
        ResultadoNfse::NaoEncontrada { operacao, detalhe } => json!({
            "estado": "nao_encontrada",
            "operacao": operacao,
            "detalhe": detalhe,
        }),
        ResultadoNfse::Cancelada {
            operacao,
            xml_evento,
        } => json!({
            "estado": "cancelada",
            "operacao": operacao,
            "xml_evento": xml_evento,
        }),
    }
}

#[cfg(feature = "nfe-sha1")]
fn resultado_nfe(resultado: &ResultadoNfe) -> Value {
    match resultado {
        ResultadoNfe::Autorizada {
            operacao,
            chave,
            xml,
        } => json!({
            "estado": "autorizada",
            "operacao": operacao,
            "chave": chave.as_str(),
            "xml": xml,
        }),
        ResultadoNfe::Recibo { operacao, recibo } => json!({
            "estado": "recibo",
            "operacao": operacao,
            "recibo": recibo,
        }),
        ResultadoNfe::Rejeitada {
            operacao,
            codigo,
            motivo,
        } => json!({
            "estado": "rejeitada",
            "operacao": operacao,
            "codigo": codigo,
            "motivo": motivo,
        }),
        ResultadoNfe::Desconhecida { operacao, detalhe } => json!({
            "estado": "desconhecida",
            "operacao": operacao,
            "detalhe": detalhe,
        }),
        ResultadoNfe::NaoEncontrada { operacao, detalhe } => json!({
            "estado": "nao_encontrada",
            "operacao": operacao,
            "detalhe": detalhe,
        }),
        ResultadoNfe::Denegada {
            operacao,
            chave,
            protocolo,
            codigo,
            motivo,
        } => json!({
            "estado": "denegada",
            "operacao": operacao,
            "chave": chave.as_str(),
            "protocolo": protocolo,
            "codigo": codigo,
            "motivo": motivo,
        }),
        ResultadoNfe::Cancelada {
            operacao,
            protocolo,
        } => json!({
            "estado": "cancelada",
            "operacao": operacao,
            "protocolo": protocolo,
            "comprovante_disponivel": protocolo.is_some(),
        }),
        ResultadoNfe::EventoRegistrado {
            operacao,
            codigo,
            motivo,
            protocolo,
            xml,
        } => json!({
            "estado": "autorizada",
            "operacao": operacao,
            "codigo": codigo,
            "motivo": motivo,
            "protocolo": protocolo,
            "comprovante_disponivel": !xml.is_empty(),
            "xml": xml,
        }),
    }
}

fn convenio_json(convenio: &ParametrosConvenio) -> Value {
    json!({
        "tipo_convenio": convenio.tipo_convenio,
        "aderente_ambiente_nacional": convenio.aderente_ambiente_nacional,
        "aderente_emissor_nacional": convenio.aderente_emissor_nacional,
        "situacao_emissao_padrao": convenio.situacao_emissao_padrao,
        "aderente_man": convenio.aderente_man,
        "permite_aproveitamento_creditos": convenio.permite_aproveitamento_creditos,
    })
}

fn aliquotas_json(consulta: &ConsultaAliquotas) -> Value {
    let mut mapa = serde_json::Map::new();
    for (codigo, lista) in &consulta.aliquotas {
        let itens = lista.iter().map(aliquota_json).collect::<Vec<_>>();
        mapa.insert(codigo.clone(), Value::Array(itens));
    }
    json!({"mensagem": consulta.mensagem, "aliquotas": mapa})
}

fn aliquota_json(aliquota: &Aliquota) -> Value {
    json!({
        "incidencia": aliquota.incidencia,
        "aliquota": aliquota.aliquota,
        "data_inicio": aliquota.data_inicio,
        "data_fim": aliquota.data_fim,
    })
}

fn motivo_cancelamento(codigo: u8) -> Result<MotivoCancelamento, ErroFerramenta> {
    match codigo {
        1 => Ok(MotivoCancelamento::ErroEmissao),
        2 => Ok(MotivoCancelamento::ServicoNaoPrestado),
        9 => Ok(MotivoCancelamento::Outros),
        outro => Err(ErroFerramenta::uso(format!(
            "motivo {outro} inválido; use 1, 2 ou 9"
        ))),
    }
}

fn versao_aplic() -> String {
    std::env::var("CARIMBAR_VER_APLIC")
        .unwrap_or_else(|_| format!("carimbar-mcp-{}", env!("CARGO_PKG_VERSION")))
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn diagnosticar_relatorio(
    servidor: &ServidorCarimbar,
    empresa: &str,
) -> Result<Value, ErroFerramenta> {
    servidor
        .diagnosticar(Parameters(DiagnosticarReq {
            empresa: empresa.to_owned(),
        }))
        .map(|resposta| resposta.0)
}

#[cfg(debug_assertions)]
#[doc(hidden)]
pub fn cobertura_erros(servidor: &ServidorCarimbar) -> Vec<&'static str> {
    let mut codigos = Vec::new();
    let _ = ErroFerramenta::from(ErroCofre::ChaveIncorreta);
    if let Err(erro) = servidor.preparar_emissao(Parameters(PrepararEmissaoReq {
        empresa: "invalido".to_owned(),
        dps_xml: None,
        pedido: None,
    })) {
        let codigo = erro.codigo.as_str();
        let _ = erro.mensagem.is_empty();
        let _ = IntoCallToolResult::into_call_tool_result(erro);
        codigos.push(codigo);
    }
    if let Err(erro) = servidor.confirmar_emissao(Parameters(ConfirmarEmissaoReq {
        token: "desconhecido".to_owned(),
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.preparar_cancelamento(Parameters(PrepararCancelamentoReq {
        empresa: "00000001000136".to_owned(),
        chave: "invalida".to_owned(),
        motivo: 1,
        descricao: "descricao sintetica".to_owned(),
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.confirmar_cancelamento(Parameters(ConfirmarCancelamentoReq {
        token: "desconhecido".to_owned(),
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.diagnosticar(Parameters(DiagnosticarReq {
        empresa: "invalido".to_owned(),
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.perfil_empresa(Parameters(PerfilEmpresaReq {
        empresa: "invalido".to_owned(),
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.reconciliar_nfse(Parameters(ReconciliarNfseReq {
        empresa: "00000001000136".to_owned(),
        operacao: 1,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.estado_operacao(Parameters(EstadoOperacaoReq {
        empresa: "00000001000136".to_owned(),
        operacao: 1,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.gerar_danfse(Parameters(GerarDanfseReq {
        empresa: "00000001000136".to_owned(),
        operacao: 1,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    codigos
}

#[cfg(all(debug_assertions, feature = "nfe-sha1"))]
#[doc(hidden)]
pub fn cobertura_erros_nfe(servidor: &ServidorCarimbar) -> Vec<&'static str> {
    let mut codigos = Vec::new();
    if let Err(erro) = servidor.confirmar_emissao_nfe(Parameters(ConfirmarEmissaoNfeReq {
        token: "desconhecido".to_owned(),
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.consultar_nfe(Parameters(ConsultarNfeReq {
        empresa: "invalido".to_owned(),
        chave: "invalida".to_owned(),
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.preparar_cancelamento_nfe(Parameters(PrepararCancelamentoNfeReq {
        empresa: "invalido".to_owned(),
        chave: "invalida".to_owned(),
        protocolo: "135260000000001".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        seq_evento: None,
        dh_evento: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.confirmar_cancelamento_nfe(Parameters(ConfirmarEmissaoNfeReq {
        token: "desconhecido".to_owned(),
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.preparar_cce_nfe(Parameters(PrepararCceNfeReq {
        empresa: "invalido".to_owned(),
        chave: "invalida".to_owned(),
        correcao: "Correcao sintetica de teste".to_owned(),
        seq_evento: None,
        dh_evento: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.confirmar_cce_nfe(Parameters(ConfirmarEmissaoNfeReq {
        token: "desconhecido".to_owned(),
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.preparar_inutilizacao_nfe(Parameters(PrepararInutilizacaoNfeReq {
        empresa: "invalido".to_owned(),
        uf: "XX".to_owned(),
        ano: 26,
        serie: 1,
        numero_inicial: 10,
        numero_final: 12,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.confirmar_inutilizacao_nfe(Parameters(ConfirmarEmissaoNfeReq {
        token: "desconhecido".to_owned(),
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.preparar_emissao_nfe(Parameters(PrepararEmissaoNfeReq {
        empresa: "invalido".to_owned(),
        nfe_xml: "<NFe/>".to_owned(),
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.reconciliar_nfe(Parameters(ReconciliarNfeReq {
        empresa: "00000001000136".to_owned(),
        operacao: 1,
        confirmar_producao: None,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    if let Err(erro) = servidor.gerar_danfe_nfe(Parameters(GerarDanfeNfeReq {
        empresa: "00000001000136".to_owned(),
        operacao: 1,
    })) {
        codigos.push(erro.codigo.as_str());
    }
    codigos
}

#[cfg(all(test, debug_assertions))]
mod tests {
    use super::*;
    use carimbar::Journal;
    use carimbar::KillSwitchFixo;
    use carimbar::contexto_operacao::AcaoOperacao;
    use carimbar::nfse::comprimir_b64;
    use carimbar::vault::{ChaveMestra, Cofre};
    use std::path::Path;
    use std::process::{Command, Stdio};

    pub(super) const CNPJ: &str = "00000001000136";
    const SENHA: &str = "senha-sintetica-123";
    const KEK: [u8; 32] = [9; 32];
    const ID_DPS: &str = "DPS355030820000000100013600001000000000000001";

    fn cnpj() -> Cnpj {
        Cnpj::parse(CNPJ).expect("CNPJ")
    }

    fn chave() -> String {
        format!("{}{}{}", "355030", CNPJ, "0".repeat(30))
    }

    fn diretorio(nome: &str) -> PathBuf {
        let unico = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duracao| duracao.as_nanos())
            .unwrap_or_default();
        let dir = std::env::temp_dir().join(format!("carimbar-mcp-{nome}-{unico}"));
        std::fs::create_dir_all(&dir).expect("diretório");
        dir
    }

    fn openssl(args: &[&str]) {
        let saida = Command::new("openssl")
            .args(args)
            .env("CARIMBAR_SENHA_TESTE", SENHA)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("openssl disponível");
        assert!(
            saida.status.success(),
            "openssl {args:?}: {}",
            String::from_utf8_lossy(&saida.stderr)
        );
    }

    fn pfx(dir: &Path) -> Vec<u8> {
        let chave = dir.join("chave.pem");
        let cert = dir.join("cert.pem");
        let pfx = dir.join("a1.p12");
        openssl(&[
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            cert.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA MCP",
            "-addext",
            &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
        ]);
        openssl(&[
            "pkcs12",
            "-export",
            "-in",
            cert.to_str().expect("utf-8"),
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-out",
            pfx.to_str().expect("utf-8"),
            "-passout",
            "env:CARIMBAR_SENHA_TESTE",
        ]);
        std::fs::read(pfx).expect("pfx")
    }

    fn dps_xml(ambiente: u8) -> String {
        format!(
            r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infDPS Id="{ID_DPS}"><tpAmb>{ambiente}</tpAmb><dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.0.2</verAplic><serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit><cLocEmi>3550308</cLocEmi><prest><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest><serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico de teste</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun><totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores></infDPS></DPS>"#
        )
    }

    fn dps_xml_invalida(ambiente: u8) -> String {
        dps_xml(ambiente).replace(
            "<xDescServ>Servico sintetico de teste</xDescServ>",
            "<xDescServ></xDescServ>",
        )
    }

    fn nfse_xml() -> String {
        format!(
            r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{}"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="{ID_DPS}"><tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>"#,
            chave()
        )
    }

    pub(super) fn cenario(
        nome: &str,
        ambiente: TpAmb,
        kill_switch: Arc<dyn KillSwitch>,
    ) -> (Config, PathBuf) {
        let dir = diretorio(nome);
        let cofre_path = dir.join("cofre.db");
        let journal_path = dir.join("journal.db");
        let empresa = cnpj();
        let mut cofre =
            Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
        cofre
            .importar(&empresa, "a1", &pfx(&dir), SENHA)
            .expect("importa");
        if ambiente == TpAmb::Producao {
            let journal = Journal::abrir(&journal_path).expect("journal");
            journal.garantir_empresa(&empresa).expect("empresa");
            journal.promover_empresa(&empresa, "a1").expect("promove");
        }
        let corpo = json!({
            "idDps": ID_DPS,
            "chaveAcesso": chave(),
            "nfseXmlGZipB64": comprimir_b64(&nfse_xml()).expect("gzip"),
            "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
            "alertas": []
        })
        .to_string();
        let replay = json!({"respostas":[{"url_contem":"/nfse","status":201,"corpo":corpo}]});
        let replay_path = dir.join("replay.json");
        std::fs::write(&replay_path, replay.to_string()).expect("replay");
        let config = Config {
            cofre: cofre_path,
            journal: journal_path,
            kek: Some(KEK),
            raizes: None,
            certificado: None,
            replay: Some(replay_path),
            ttl_preparacao: Duration::from_secs(300),
            kill_switch,
            relogio: None,
            urls_sonda: UrlsSonda::default(),
        };
        (config, dir)
    }

    #[test]
    fn token_expira_e_e_de_uso_unico() {
        let preparacoes = Preparacoes::novo(Duration::from_secs(60));
        let token = preparacoes
            .inserir(
                cnpj(),
                TpAmb::Homologacao,
                Payload::Emissao("<DPS/>".to_owned()),
            )
            .expect("insere token");
        assert!(preparacoes.retirar(&token).is_ok());
        assert!(preparacoes.retirar(&token).is_err());

        let expiradas = Preparacoes::novo(Duration::ZERO);
        let token = expiradas
            .inserir(
                cnpj(),
                TpAmb::Homologacao,
                Payload::Emissao("<DPS/>".to_owned()),
            )
            .expect("insere expirado");
        assert!(expiradas.retirar(&token).is_err());
    }

    #[test]
    fn preparacoes_respeita_limite_e_ttl_overflow() {
        let preparacoes = Preparacoes::novo(Duration::from_secs(60));
        for _ in 0..MAX_PREPARACOES {
            preparacoes
                .inserir(
                    cnpj(),
                    TpAmb::Homologacao,
                    Payload::Emissao("<DPS/>".to_owned()),
                )
                .expect("dentro do limite");
        }
        let excesso = preparacoes
            .inserir(
                cnpj(),
                TpAmb::Homologacao,
                Payload::Emissao("<DPS/>".to_owned()),
            )
            .expect_err("acima do limite deve falhar");
        assert_eq!(excesso.codigo, CodigoErro::Conflito);

        let estourado = Preparacoes::novo(Duration::MAX);
        let erro_ttl = estourado
            .inserir(
                cnpj(),
                TpAmb::Homologacao,
                Payload::Emissao("<DPS/>".to_owned()),
            )
            .expect_err("TTL gigante não deve dar panic");
        assert_eq!(erro_ttl.codigo, CodigoErro::Uso);

        let agora = Instant::now();
        let mut mapa = HashMap::new();
        mapa.insert(
            "no-limite".to_owned(),
            Preparacao {
                empresa: cnpj(),
                ambiente: TpAmb::Homologacao,
                payload: Payload::Emissao("<DPS/>".to_owned()),
                expira_em: agora,
            },
        );
        mapa.insert(
            "ativa".to_owned(),
            Preparacao {
                empresa: cnpj(),
                ambiente: TpAmb::Homologacao,
                payload: Payload::Emissao("<DPS/>".to_owned()),
                expira_em: agora + Duration::from_secs(1),
            },
        );
        limpar_expiradas_em(&mut mapa, agora);
        assert_eq!(mapa.len(), 1);
        assert!(mapa.contains_key("ativa"));

        let expiradas = Preparacoes::novo(Duration::ZERO);
        for _ in 0..=MAX_PREPARACOES {
            expiradas
                .inserir(
                    cnpj(),
                    TpAmb::Homologacao,
                    Payload::Emissao("<DPS/>".to_owned()),
                )
                .expect("entradas expiradas devem ser limpas ao inserir");
        }
    }

    #[test]
    fn lista_ferramentas_sem_administracao() {
        let (config, _dir) = cenario("lista", TpAmb::Homologacao, Arc::new(KillSwitchFixo(true)));
        let servidor = ServidorCarimbar::novo(config);
        let nomes = servidor
            .tool_router
            .list_all()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect::<Vec<_>>();
        for esperado in [
            "preparar_emissao",
            "confirmar_emissao",
            "consultar_nfse",
            "preparar_cancelamento",
            "confirmar_cancelamento",
            "gerar_danfse",
            "sincronizar_adn",
            "consultar_convenio",
            "consultar_aliquota",
            "estado_operacao",
            "perfil_empresa",
        ] {
            assert!(
                nomes.iter().any(|nome| nome == esperado),
                "{esperado}: {nomes:?}"
            );
        }
        assert!(!nomes.iter().any(|nome| nome.contains("importar")));
        assert!(!nomes.iter().any(|nome| nome.contains("promover")));
        assert!(!nomes.iter().any(|nome| nome.contains("configurar")));
        assert!(
            !nomes
                .iter()
                .any(|nome| nome.contains("perfil_empresa_configurar"))
        );
        #[cfg(not(feature = "nfe-sha1"))]
        assert!(
            !nomes
                .iter()
                .any(|nome| nome.to_ascii_lowercase().contains("nfe")),
            "{nomes:?}"
        );
    }

    #[test]
    fn prepara_confirma_e_gera_danfse_com_replay() {
        let (config, _dir) = cenario("fluxo", TpAmb::Homologacao, Arc::new(KillSwitchFixo(true)));
        let servidor = ServidorCarimbar::novo(config);
        let preparada = servidor
            .preparar_emissao(Parameters(PrepararEmissaoReq {
                empresa: CNPJ.to_owned(),
                dps_xml: Some(dps_xml(2)),
                pedido: None,
            }))
            .expect("prepara");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let resultado = servidor
            .confirmar_emissao(Parameters(ConfirmarEmissaoReq {
                token: token.clone(),
                confirmar_producao: None,
            }))
            .expect("confirma");
        assert_eq!(resultado.0["estado"], "autorizada");
        let operacao = resultado.0["operacao"].as_i64().expect("operação");
        assert!(
            servidor
                .confirmar_emissao(Parameters(ConfirmarEmissaoReq {
                    token,
                    confirmar_producao: None,
                }))
                .is_err()
        );
        let pdf = servidor
            .gerar_danfse(Parameters(GerarDanfseReq {
                empresa: CNPJ.to_owned(),
                operacao,
            }))
            .expect("DANFSe");
        assert!(
            pdf.0["pdf_base64"]
                .as_str()
                .expect("base64")
                .starts_with("JVBERi")
        );
        let estado = servidor
            .estado_operacao(Parameters(EstadoOperacaoReq {
                empresa: CNPJ.to_owned(),
                operacao,
            }))
            .expect("estado");
        assert_eq!(estado.0["estado"], "autorizada");
    }

    #[test]
    fn dps_invalida_devolve_erro_de_campo_sem_operacao() {
        let (config, dir) = cenario(
            "invalida",
            TpAmb::Homologacao,
            Arc::new(KillSwitchFixo(true)),
        );
        let servidor = ServidorCarimbar::novo(config);
        let erro = match servidor.preparar_emissao(Parameters(PrepararEmissaoReq {
            empresa: CNPJ.to_owned(),
            dps_xml: Some(dps_xml_invalida(2)),
            pedido: None,
        })) {
            Ok(_) => panic!("DPS inválida deveria falhar"),
            Err(erro) => erro,
        };
        assert_eq!(erro.codigo.as_str(), "validacao");
        assert!(erro.mensagem.contains("xDescServ"), "{erro:?}");
        let journal = Journal::abrir(dir.join("journal.db")).expect("journal");
        assert_eq!(
            journal
                .total_operacoes(&cnpj(), TpAmb::Homologacao)
                .expect("total"),
            0
        );
    }

    #[test]
    fn producao_exige_confirmacao_humana() {
        let (config, _dir) = cenario("producao", TpAmb::Producao, Arc::new(KillSwitchFixo(true)));
        let servidor = ServidorCarimbar::novo(config);
        let preparada = servidor
            .preparar_emissao(Parameters(PrepararEmissaoReq {
                empresa: CNPJ.to_owned(),
                dps_xml: Some(dps_xml(1)),
                pedido: None,
            }))
            .expect("prepara");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let erro = match servidor.confirmar_emissao(Parameters(ConfirmarEmissaoReq {
            token: token.clone(),
            confirmar_producao: None,
        })) {
            Ok(_) => panic!("sem confirmação humana deveria falhar"),
            Err(erro) => erro,
        };
        assert_eq!(erro.codigo.as_str(), "producao_bloqueada");
        assert!(erro.mensagem.contains("confirmar_producao"));
        let resultado = servidor
            .confirmar_emissao(Parameters(ConfirmarEmissaoReq {
                token,
                confirmar_producao: Some(true),
            }))
            .expect("com confirmação humana");
        assert_eq!(resultado.0["estado"], "autorizada");
    }

    #[test]
    fn kill_switch_bloqueia_confirmacao() {
        let (config, _dir) = cenario("kill", TpAmb::Producao, Arc::new(KillSwitchFixo(false)));
        let servidor = ServidorCarimbar::novo(config);
        let preparada = servidor
            .preparar_emissao(Parameters(PrepararEmissaoReq {
                empresa: CNPJ.to_owned(),
                dps_xml: Some(dps_xml(1)),
                pedido: None,
            }))
            .expect("prepara");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let erro = match servidor.confirmar_emissao(Parameters(ConfirmarEmissaoReq {
            token,
            confirmar_producao: Some(true),
        })) {
            Ok(_) => panic!("kill switch deveria bloquear"),
            Err(erro) => erro,
        };
        assert_eq!(erro.codigo.as_str(), "producao_bloqueada");
        assert!(erro.mensagem.contains("produção bloqueada"));
    }

    #[test]
    fn erro_ferramenta_serializa_envelope_json_estruturado() {
        let erro = ErroFerramenta::novo(CodigoErro::Fiscal, "rejeitada pelo governo");
        let valor = erro.json();
        assert_eq!(valor["erro"]["codigo"], "fiscal");
        assert_eq!(valor["erro"]["mensagem"], "rejeitada pelo governo");
        assert!(IntoCallToolResult::into_call_tool_result(erro).is_ok());
        assert_eq!(ErroFerramenta::uso("x").codigo, CodigoErro::Uso);
        assert_eq!(ErroFerramenta::conflito("x").codigo, CodigoErro::Conflito);
        assert_eq!(ErroFerramenta::interno("x").codigo, CodigoErro::Interno);
    }

    #[cfg(feature = "nfe-sha1")]
    pub(super) fn operacao_de(estado: EstadoOperacao, tipo: TipoOperacao) -> Operacao {
        Operacao {
            id: 7,
            empresa: cnpj(),
            ambiente: TpAmb::Homologacao,
            tipo,
            chave_operacao: "chave-operacao".to_owned(),
            hash_conteudo: "0".repeat(64),
            estado,
            xml_preparado: "<DPS/>".to_owned(),
            xml_enviado: None,
            xml_retorno: None,
            chave_nfse: None,
            protocolo: None,
            erro: None,
            criado_em: 0,
            atualizado_em: 0,
            id_venda: None,
            identidade_pedido: None,
        }
    }

    fn contexto_de(
        estado: EstadoOperacao,
        tipo: TipoOperacao,
        chave: Option<&str>,
        acao: AcaoOperacao,
    ) -> ContextoOperacao {
        ContextoOperacao {
            operacao: 7,
            tipo,
            estado,
            chave: chave.map(str::to_owned),
            acao,
        }
    }

    #[test]
    fn erro_ferramenta_carrega_contexto_e_marca_falha_local() {
        let preparada = contexto_de(
            EstadoOperacao::Preparada,
            TipoOperacao::EmitirNfse,
            None,
            AcaoOperacao::Confirmar,
        );
        let erro = ErroFerramenta::from(ErroEmissor::EmAndamento(7))
            .com_contexto(Some(preparada))
            .json();
        assert_eq!(erro["erro"]["codigo"], "conflito");
        assert_eq!(erro["erro"]["operacao"], json!(7));
        assert_eq!(erro["erro"]["estado"], json!("preparada"));
        assert_eq!(erro["erro"]["acao"], json!("confirmar"));
        assert!(
            !erro["erro"]
                .as_object()
                .expect("erro")
                .contains_key("chave")
        );

        let autorizada = contexto_de(
            EstadoOperacao::Autorizada,
            TipoOperacao::EmitirNfse,
            Some("chave-nfse"),
            AcaoOperacao::Nenhuma,
        );
        let erro = ErroFerramenta::interno("falha de PDF")
            .com_contexto(Some(autorizada))
            .com_falha_local()
            .json();
        assert_eq!(erro["erro"]["codigo"], "interno");
        assert_eq!(erro["erro"]["estado"], json!("autorizada"));
        assert_eq!(erro["erro"]["chave"], json!("chave-nfse"));
        assert_eq!(erro["erro"]["acao"], json!("recuperar"));

        let preparada = contexto_de(
            EstadoOperacao::Preparada,
            TipoOperacao::EmitirNfse,
            None,
            AcaoOperacao::Confirmar,
        );
        let erro = ErroFerramenta::interno("falha de PDF")
            .com_contexto(Some(preparada))
            .com_falha_local()
            .json();
        assert_eq!(erro["erro"]["acao"], json!("confirmar"));

        let sem_operacao = ErroFerramenta::uso("token desconhecido")
            .com_contexto(None)
            .com_falha_local()
            .com_operacao(None)
            .json();
        assert_eq!(sem_operacao["erro"]["codigo"], "uso");
        assert!(
            !sem_operacao["erro"]
                .as_object()
                .expect("erro")
                .contains_key("operacao")
        );

        let sem_contexto = ErroFerramenta::interno("falha de PDF")
            .com_contexto(None)
            .com_operacao(Some(7))
            .com_falha_local()
            .json();
        assert_eq!(sem_contexto["erro"]["operacao"], json!(7));
        assert!(
            !sem_contexto["erro"]
                .as_object()
                .expect("erro")
                .contains_key("acao")
        );
        assert!(
            !sem_contexto["erro"]
                .as_object()
                .expect("erro")
                .contains_key("estado")
        );
    }

    #[test]
    fn contexto_nao_sobrescreve_campo_do_resultado() {
        let contexto = contexto_de(
            EstadoOperacao::Enviada,
            TipoOperacao::EmitirNfse,
            Some("chave-nfse"),
            AcaoOperacao::Reconciliar,
        );
        let valor = valor_com_contexto(
            json!({"estado": "recibo", "operacao": 9, "recibo": "135"}),
            Some(&contexto),
        );
        assert_eq!(valor["estado"], json!("recibo"));
        assert_eq!(valor["operacao"], json!(9));
        assert_eq!(valor["chave"], json!("chave-nfse"));
        assert_eq!(valor["acao"], json!("reconciliar"));
        assert_eq!(valor["recibo"], json!("135"));

        let sem_contexto = valor_com_contexto(json!({"operacao": 9}), None);
        assert_eq!(sem_contexto, json!({"operacao": 9}));
    }

    #[test]
    fn confirmar_nfse_preserva_token_quando_cofre_ou_journal_falha_e_diagnostico_reprova_journal_corrompido()
     {
        let (mut config, dir) = cenario(
            "token-preservado-nfse",
            TpAmb::Homologacao,
            Arc::new(carimbar::KillSwitchFixo(true)),
        );
        config.kek = Some([0xAB; 32]);
        let servidor = ServidorCarimbar::novo(config);
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");

        let tok_em = servidor
            .preparacoes
            .inserir(
                empresa,
                TpAmb::Homologacao,
                Payload::Emissao("<DPS/>".to_owned()),
            )
            .expect("tok em");
        let err_em = servidor
            .confirmar_emissao(Parameters(ConfirmarEmissaoReq {
                token: tok_em.clone(),
                confirmar_producao: None,
            }))
            .err()
            .expect("kek errada deve falhar");
        assert_eq!(err_em.codigo, CodigoErro::Cofre);
        assert!(
            servidor.preparacoes.conferir(&tok_em).is_ok(),
            "token de emissão não pode ser consumido quando o cofre falha"
        );

        let tok_ped = servidor
            .preparacoes
            .inserir(empresa, TpAmb::Homologacao, Payload::EmissaoPedido(1))
            .expect("tok ped");
        let err_ped = servidor
            .confirmar_emissao(Parameters(ConfirmarEmissaoReq {
                token: tok_ped.clone(),
                confirmar_producao: None,
            }))
            .err()
            .expect("kek errada deve falhar");
        assert_eq!(err_ped.codigo, CodigoErro::Cofre);
        assert!(
            servidor.preparacoes.conferir(&tok_ped).is_ok(),
            "token de pedido não pode ser consumido quando o cofre falha"
        );

        let evento = EventoCancelamento {
            ambiente: TpAmb::Homologacao,
            chave: ChaveNfse::parse(
                "35503082200000001000136000000000000000000000000001",
                TpAmb::Homologacao,
            )
            .expect("chave"),
            autor: InscricaoFederal::parse(CNPJ).expect("autor"),
            ver_aplic: "teste".to_owned(),
            dh_evento: carimbar::nfse::DataHoraFiscal::parse("2026-04-01T10:00:00-03:00")
                .expect("dh"),
            motivo: MotivoCancelamento::ErroEmissao,
            descricao: "Cancelamento sintetico para teste".to_owned(),
        };
        let tok_canc = servidor
            .preparacoes
            .inserir(empresa, TpAmb::Homologacao, Payload::Cancelamento(evento))
            .expect("tok canc");
        let err_canc = servidor
            .confirmar_cancelamento(Parameters(ConfirmarCancelamentoReq {
                token: tok_canc.clone(),
                confirmar_producao: None,
            }))
            .err()
            .expect("kek errada deve falhar");
        assert_eq!(err_canc.codigo, CodigoErro::Cofre);
        assert!(
            servidor.preparacoes.conferir(&tok_canc).is_ok(),
            "token de cancelamento não pode ser consumido quando o cofre falha"
        );

        std::fs::write(dir.join("journal.db"), b"nao-e-sqlite-valido").expect("corrompe journal");
        let rel = servidor
            .diagnosticar(Parameters(DiagnosticarReq {
                empresa: CNPJ.to_owned(),
            }))
            .expect("diagnostico");
        assert_eq!(rel.0["ambiente"], "indeterminado", "{}", rel.0);
        let verificacoes = rel.0["verificacoes"].as_array().expect("verificacoes");
        let amb = verificacoes
            .iter()
            .find(|v| v["chave"] == "ambiente")
            .expect("ambiente");
        assert_eq!(amb["status"], "falha", "{amb}");
    }

    #[test]
    fn matriz_de_conversoes_entrega_codigo_e_exigencia() {
        let empresa = cnpj();
        assert_eq!(
            ErroFerramenta::from(ErroEmissor::PerfilAusente(empresa))
                .codigo
                .as_str(),
            "perfil_incompleto"
        );
        assert_eq!(
            ErroFerramenta::from(ErroEmissor::ConflitoIdempotencia {
                chave: "x".to_owned(),
            })
            .codigo
            .as_str(),
            "conflito"
        );
        assert_eq!(
            ErroFerramenta::from(ErroEmissor::CertificadoAmbiguo {
                empresa,
                disponiveis: "a1, b1".to_owned(),
            })
            .codigo
            .as_str(),
            "certificado"
        );
        assert_eq!(
            ErroFerramenta::from(ErroEmissor::ProducaoBloqueada)
                .codigo
                .as_str(),
            "producao_bloqueada"
        );
        assert_eq!(
            ErroFerramenta::from(ErroCofre::ChaveIncorreta)
                .codigo
                .as_str(),
            "cofre"
        );
        assert_eq!(
            ErroFerramenta::from(ErroCofre::Certificado(
                carimbar::cert::ErroCertificado::SenhaIncorreta,
            ))
            .codigo
            .as_str(),
            "certificado"
        );
        assert_eq!(
            ErroFerramenta::from(ErroTipo::Repetido { campo: "cnpj" })
                .codigo
                .as_str(),
            "validacao"
        );
        assert_eq!(
            ErroFerramenta::from(ErroEndpoints::Uf("XX".to_owned()))
                .codigo
                .as_str(),
            "validacao"
        );
        assert_eq!(
            ErroFerramenta::from(ErroNfse::Http {
                status: 500,
                corpo: "x".to_owned(),
            })
            .codigo
            .as_str(),
            "transporte"
        );
        assert_eq!(
            ErroFerramenta::from(ErroBootstrap::KekAusente)
                .codigo
                .as_str(),
            "cofre"
        );
    }
}

#[cfg(all(test, debug_assertions, feature = "nfe-sha1"))]
mod tests_nfe {
    use super::tests::*;
    use super::*;

    #[test]
    fn prepara_confirma_nfe_com_replay() {
        let (config, dir) = cenario(
            "nfe",
            TpAmb::Homologacao,
            Arc::new(carimbar::KillSwitchFixo(true)),
        );
        let chave =
            carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000001112345678")
                .expect("chave")
                .as_str()
                .to_owned();
        let nfe = format!(
            r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><serie>1</serie><nNF>1</nNF><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ></emit></infNFe></NFe>"#
        );
        let corpo = format!(
            r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat><xMotivo>Lote processado</xMotivo><protNFe versao="4.00"><infProt><chNFe>{chave}</chNFe><nProt>135</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></retEnviNFe>"#
        );
        let replay = json!({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]});
        std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
        let servidor = ServidorCarimbar::novo(config);
        let preparada = servidor
            .preparar_emissao_nfe(Parameters(PrepararEmissaoNfeReq {
                empresa: CNPJ.to_owned(),
                nfe_xml: nfe,
            }))
            .expect("prepara NF-e");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let resultado = servidor
            .confirmar_emissao_nfe(Parameters(ConfirmarEmissaoNfeReq {
                token,
                confirmar_producao: None,
            }))
            .expect("confirma NF-e");
        assert_eq!(resultado.0["estado"], "autorizada");
        assert_eq!(resultado.0["chave"], chave);
    }

    #[test]
    fn prepara_confirma_eventos_nfe_em_duas_fases_sem_remontar_xml() {
        let (config, dir) = cenario(
            "nfe-eventos",
            TpAmb::Homologacao,
            Arc::new(carimbar::KillSwitchFixo(true)),
        );
        let chave =
            carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000001112345678")
                .expect("chave")
                .as_str()
                .to_owned();
        let ret_evento = format!(
            r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>135</cStat><xMotivo>Evento registrado</xMotivo><chNFe>{chave}</chNFe><tpEvento>110111</tpEvento><nProt>135260000000001</nProt></infEvento></retEvento></retEnvEvento>"#
        );
        let ret_evento_cce =
            ret_evento.replace("<tpEvento>110111</tpEvento>", "<tpEvento>110110</tpEvento>");
        let ret_inut = r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut><cStat>102</cStat><xMotivo>Inutilizacao homologada</xMotivo><nProt>135260000000002</nProt></infInut></retInutNFe>"#;
        let replay = json!({
            "respostas": [
                {"url_contem": "recepcaoevento", "status": 200, "corpo": ret_evento},
                {"url_contem": "nfeinutilizacao4", "status": 200, "corpo": ret_inut}
            ]
        });
        std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
        let servidor = ServidorCarimbar::novo(config);

        let preparada = servidor
            .preparar_cancelamento_nfe(Parameters(PrepararCancelamentoNfeReq {
                empresa: CNPJ.to_owned(),
                chave: chave.clone(),
                protocolo: "135260000000001".to_owned(),
                justificativa: "Cancelamento sintetico de teste".to_owned(),
                seq_evento: Some(2),
                dh_evento: Some("2026-11-09T10:00:00-03:00".to_owned()),
            }))
            .expect("prepara cancelamento");
        let operacao = preparada.0["operacao"].as_i64().expect("operação");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let antes = carimbar::Journal::abrir(dir.join("journal.db"))
            .expect("journal")
            .operacao(operacao)
            .expect("operação preparada");
        assert_eq!(antes.estado, carimbar::EstadoOperacao::Preparada);
        let confirmada = servidor
            .confirmar_cancelamento_nfe(Parameters(ConfirmarEmissaoNfeReq {
                token: token.clone(),
                confirmar_producao: None,
            }))
            .expect("confirma cancelamento");
        assert_eq!(confirmada.0["operacao"].as_i64(), Some(operacao));
        assert!(
            servidor
                .confirmar_cancelamento_nfe(Parameters(ConfirmarEmissaoNfeReq {
                    token,
                    confirmar_producao: None,
                }))
                .is_err()
        );
        let depois = carimbar::Journal::abrir(dir.join("journal.db"))
            .expect("journal")
            .operacao(operacao)
            .expect("operação confirmada");
        assert_eq!(depois.estado, carimbar::EstadoOperacao::Autorizada);
        assert_eq!(antes.xml_preparado, depois.xml_preparado);
        assert_eq!(antes.chave_operacao, depois.chave_operacao);
        assert!(depois.xml_preparado.contains("<nSeqEvento>2</nSeqEvento>"));
        assert!(
            depois
                .xml_enviado
                .as_deref()
                .unwrap_or_default()
                .contains("Signature")
        );

        let replay = json!({
            "respostas": [
                {"url_contem": "recepcaoevento", "status": 200, "corpo": ret_evento_cce},
                {"url_contem": "nfeinutilizacao4", "status": 200, "corpo": ret_inut}
            ]
        });
        std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay CC-e");
        let preparada = servidor
            .preparar_cce_nfe(Parameters(PrepararCceNfeReq {
                empresa: CNPJ.to_owned(),
                chave: chave.clone(),
                correcao: "Correcao sintetica de teste".to_owned(),
                seq_evento: Some(4),
                dh_evento: Some("2026-11-09T10:00:00-03:00".to_owned()),
            }))
            .expect("prepara CC-e");
        let operacao_cce = preparada.0["operacao"].as_i64().expect("operação CC-e");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let antes_cce = carimbar::Journal::abrir(dir.join("journal.db"))
            .expect("journal")
            .operacao(operacao_cce)
            .expect("operação CC-e");
        let confirmada = servidor
            .confirmar_cce_nfe(Parameters(ConfirmarEmissaoNfeReq {
                token,
                confirmar_producao: None,
            }))
            .expect("confirma CC-e");
        assert_eq!(confirmada.0["codigo"], 135);
        let depois_cce = carimbar::Journal::abrir(dir.join("journal.db"))
            .expect("journal")
            .operacao(operacao_cce)
            .expect("operação CC-e confirmada");
        assert_eq!(depois_cce.estado, carimbar::EstadoOperacao::Autorizada);
        assert_eq!(antes_cce.xml_preparado, depois_cce.xml_preparado);
        assert_eq!(antes_cce.chave_operacao, depois_cce.chave_operacao);
        assert!(
            depois_cce
                .xml_preparado
                .contains("<nSeqEvento>4</nSeqEvento>")
        );

        let preparada = servidor
            .preparar_inutilizacao_nfe(Parameters(PrepararInutilizacaoNfeReq {
                empresa: CNPJ.to_owned(),
                uf: "SP".to_owned(),
                ano: 26,
                serie: 1,
                numero_inicial: 10,
                numero_final: 12,
                justificativa: "Inutilizacao sintetica de teste".to_owned(),
            }))
            .expect("prepara inutilização");
        let operacao_inut = preparada.0["operacao"].as_i64().expect("operação inut");
        let token = preparada.0["token"].as_str().expect("token").to_owned();
        let antes_inut = carimbar::Journal::abrir(dir.join("journal.db"))
            .expect("journal")
            .operacao(operacao_inut)
            .expect("operação inutilização");
        let confirmada = servidor
            .confirmar_inutilizacao_nfe(Parameters(ConfirmarEmissaoNfeReq {
                token,
                confirmar_producao: None,
            }))
            .expect("confirma inutilização");
        assert_eq!(confirmada.0["codigo"], 102);
        let depois_inut = carimbar::Journal::abrir(dir.join("journal.db"))
            .expect("journal")
            .operacao(operacao_inut)
            .expect("operação inutilização confirmada");
        assert_eq!(depois_inut.estado, carimbar::EstadoOperacao::Autorizada);
        assert_eq!(antes_inut.xml_preparado, depois_inut.xml_preparado);
        assert_eq!(antes_inut.chave_operacao, depois_inut.chave_operacao);
        assert!(
            depois_inut
                .xml_enviado
                .as_deref()
                .unwrap_or_default()
                .contains("Signature")
        );
    }

    #[test]
    fn consulta_nfe_json_expoe_protocolo_e_campos() {
        let (config, dir) = cenario(
            "nfe-consulta-json",
            TpAmb::Homologacao,
            Arc::new(carimbar::KillSwitchFixo(true)),
        );
        let chave = "35261100000001000136550010000000011123456788";
        let corpo = format!(
            r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>302</cStat><xMotivo>Uso Denegado: irregularidade fiscal do destinatario</xMotivo><protNFe versao="4.00"><infProt><chNFe>{chave}</chNFe><nProt>135260000000001</nProt><cStat>302</cStat><xMotivo>Uso Denegado: irregularidade fiscal do destinatario</xMotivo></infProt></protNFe></retConsSitNFe>"#
        );
        let replay = json!({"respostas": [{"url_contem": "nfeconsultaprotocolo4", "status": 200, "corpo": corpo}]});
        std::fs::write(dir.join("replay.json"), replay.to_string()).expect("replay");
        let servidor = ServidorCarimbar::novo(config);
        let consulta = servidor
            .consultar_nfe(Parameters(ConsultarNfeReq {
                empresa: CNPJ.to_owned(),
                chave: chave.to_owned(),
            }))
            .expect("consulta");
        assert_eq!(consulta.0["estado"], "denegada");
        assert_eq!(consulta.0["chave_pedida"], chave);
        assert_eq!(consulta.0["chave_recebida"], chave);
        assert_eq!(consulta.0["protocolo"], "135260000000001");
        assert_eq!(consulta.0["codigo"], "302");
        let resultado = ResultadoNfe::Denegada {
            operacao: 7,
            chave: carimbar::types::ChaveAcesso::parse(chave).expect("chave"),
            protocolo: Some("135260000000001".to_owned()),
            codigo: "110".to_owned(),
            motivo: "Uso Denegado".to_owned(),
        };
        let valor = resultado_nfe(&resultado);
        assert_eq!(valor["estado"], "denegada");
        assert_eq!(valor["operacao"], 7);
        assert_eq!(valor["chave"], chave);
        assert_eq!(valor["protocolo"], "135260000000001");
        assert_eq!(valor["codigo"], "110");
        assert_eq!(valor["motivo"], "Uso Denegado");
    }

    #[test]
    fn executar_bloqueante_detecta_runtime_multithread_e_single_thread() {
        assert!(!runtime_multithread());
        assert_eq!(executar_bloqueante(|| 7), 7);

        let rt_single = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("rt single");
        rt_single.block_on(async {
            assert!(!runtime_multithread());
            assert_eq!(executar_bloqueante(|| 11), 11);
        });

        let rt_multi = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .build()
            .expect("rt multi");
        rt_multi.block_on(async {
            assert!(runtime_multithread());
            assert_eq!(executar_bloqueante(|| 23), 23);
        });
    }
}

#[cfg(all(test, debug_assertions, feature = "nfe-sha1"))]
mod testes_evento_nfe {
    use super::tests::*;
    use super::*;

    fn operacao_evento(ambiente: TpAmb, tipo: TipoOperacao) -> Operacao {
        let mut operacao = operacao_de(EstadoOperacao::Enviada, tipo);
        operacao.ambiente = ambiente;
        operacao
    }

    fn evento_em_producao_no_estado(estado: EstadoOperacao, tipo: TipoOperacao) -> Operacao {
        let mut operacao = operacao_de(estado, tipo);
        operacao.ambiente = TpAmb::Producao;
        operacao
    }

    #[test]
    fn evento_de_nfe_em_producao_exige_confirmacao_explicita() {
        let producao = [
            TipoOperacao::CancelarNfe,
            TipoOperacao::CceNfe,
            TipoOperacao::InutilizarNfe,
        ];
        for tipo in producao {
            let operacao = operacao_evento(TpAmb::Producao, tipo);
            for (confirmar, permitido) in [(None, false), (Some(false), false), (Some(true), true)]
            {
                let resultado = evento_exige_confirmacao(&operacao, confirmar);
                assert_eq!(resultado.is_ok(), permitido, "{tipo:?} {confirmar:?}");
                if let Err(erro) = resultado {
                    assert_eq!(erro.codigo, CodigoErro::ProducaoBloqueada);
                    assert!(erro.mensagem.contains("confirmar_producao"));
                }
            }
            for estado in [EstadoOperacao::Autorizada, EstadoOperacao::Rejeitada] {
                let operacao = evento_em_producao_no_estado(estado, tipo);
                for confirmar in [None, Some(false)] {
                    assert!(
                        evento_exige_confirmacao(&operacao, confirmar).is_ok(),
                        "{tipo:?} {estado:?} {confirmar:?}"
                    );
                }
            }
            for estado in [
                EstadoOperacao::Preparada,
                EstadoOperacao::Enviada,
                EstadoOperacao::Desconhecida,
                EstadoOperacao::FalhaAntesDoEnvio,
                EstadoOperacao::NaoEncontrada,
            ] {
                let operacao = evento_em_producao_no_estado(estado, tipo);
                for confirmar in [None, Some(false)] {
                    assert_eq!(
                        evento_exige_confirmacao(&operacao, confirmar)
                            .expect_err("estado não terminal em produção exige confirmação")
                            .codigo,
                        CodigoErro::ProducaoBloqueada,
                        "{tipo:?} {estado:?} {confirmar:?}"
                    );
                }
            }
        }
        for tipo in [
            TipoOperacao::EmitirNfe,
            TipoOperacao::EmitirNfse,
            TipoOperacao::CancelarNfse,
        ] {
            assert!(
                evento_exige_confirmacao(&operacao_evento(TpAmb::Producao, tipo), None).is_ok(),
                "{tipo:?}"
            );
        }
        for tipo in [
            TipoOperacao::EmitirNfe,
            TipoOperacao::CancelarNfe,
            TipoOperacao::CceNfe,
            TipoOperacao::InutilizarNfe,
            TipoOperacao::EmitirNfse,
            TipoOperacao::CancelarNfse,
        ] {
            assert!(
                evento_exige_confirmacao(&operacao_evento(TpAmb::Homologacao, tipo), None).is_ok(),
                "{tipo:?}"
            );
        }
    }

    #[test]
    fn comprovante_disponivel_distingue_xml_vazio_de_recuperado() {
        let sem_comprovante = ResultadoNfe::EventoRegistrado {
            operacao: 7,
            codigo: 573,
            motivo: "Duplicidade de evento".to_owned(),
            protocolo: None,
            xml: String::new(),
        };
        let valor = resultado_nfe(&sem_comprovante);
        assert_eq!(valor["comprovante_disponivel"], false);
        assert_eq!(valor["xml"], "");
        assert_eq!(valor["codigo"], 573);
        assert_eq!(valor["motivo"], "Duplicidade de evento");

        let com_comprovante = ResultadoNfe::EventoRegistrado {
            operacao: 7,
            codigo: 135,
            motivo: "Evento registrado".to_owned(),
            protocolo: Some("135260000000001".to_owned()),
            xml: "<procEventoNFe/>".to_owned(),
        };
        let valor = resultado_nfe(&com_comprovante);
        assert_eq!(valor["comprovante_disponivel"], true);
        assert_eq!(valor["xml"], "<procEventoNFe/>");

        let cancelada = ResultadoNfe::Cancelada {
            operacao: 7,
            protocolo: None,
        };
        assert_eq!(resultado_nfe(&cancelada)["comprovante_disponivel"], false);
        let cancelada = ResultadoNfe::Cancelada {
            operacao: 7,
            protocolo: Some("135260000000002".to_owned()),
        };
        assert_eq!(resultado_nfe(&cancelada)["comprovante_disponivel"], true);
    }

    #[test]
    fn confirmar_nfe_e_eventos_preservam_token_quando_cofre_falha() {
        let (mut config, _dir) = cenario(
            "token-preservado-nfe",
            TpAmb::Homologacao,
            Arc::new(carimbar::KillSwitchFixo(true)),
        );
        config.kek = Some([0xAB; 32]);
        let servidor = ServidorCarimbar::novo(config);
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");

        let tok_em = servidor
            .preparacoes
            .inserir(empresa, TpAmb::Homologacao, Payload::EmissaoNfe(1))
            .expect("tok em");
        assert_eq!(
            servidor
                .confirmar_emissao_nfe(Parameters(ConfirmarEmissaoNfeReq {
                    token: tok_em.clone(),
                    confirmar_producao: None,
                }))
                .err()
                .expect("cofre falha")
                .codigo,
            CodigoErro::Cofre
        );
        assert!(servidor.preparacoes.conferir(&tok_em).is_ok());

        let tok_canc = servidor
            .preparacoes
            .inserir(empresa, TpAmb::Homologacao, Payload::CancelamentoNfe(2))
            .expect("tok canc");
        assert_eq!(
            servidor
                .confirmar_cancelamento_nfe(Parameters(ConfirmarEmissaoNfeReq {
                    token: tok_canc.clone(),
                    confirmar_producao: None,
                }))
                .err()
                .expect("cofre falha")
                .codigo,
            CodigoErro::Cofre
        );
        assert!(servidor.preparacoes.conferir(&tok_canc).is_ok());

        let tok_cce = servidor
            .preparacoes
            .inserir(empresa, TpAmb::Homologacao, Payload::CceNfe(3))
            .expect("tok cce");
        assert_eq!(
            servidor
                .confirmar_cce_nfe(Parameters(ConfirmarEmissaoNfeReq {
                    token: tok_cce.clone(),
                    confirmar_producao: None,
                }))
                .err()
                .expect("cofre falha")
                .codigo,
            CodigoErro::Cofre
        );
        assert!(servidor.preparacoes.conferir(&tok_cce).is_ok());

        let tok_inut = servidor
            .preparacoes
            .inserir(empresa, TpAmb::Homologacao, Payload::InutilizacaoNfe(4))
            .expect("tok inut");
        assert_eq!(
            servidor
                .confirmar_inutilizacao_nfe(Parameters(ConfirmarEmissaoNfeReq {
                    token: tok_inut.clone(),
                    confirmar_producao: None,
                }))
                .err()
                .expect("cofre falha")
                .codigo,
            CodigoErro::Cofre
        );
        assert!(servidor.preparacoes.conferir(&tok_inut).is_ok());
    }
}
