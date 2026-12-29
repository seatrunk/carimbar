use std::fmt::Write as _;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::cert::CertificadoA1;
use base64::Engine as _;
use flate2::read::{GzDecoder, ZlibDecoder};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use zeroize::Zeroizing;

use crate::transport::erro::{ErroEnvio, ErroTransporte};
use crate::transport::raizes::{carregar_diretorio, raizes_padrao};
use crate::transport::requisicao::{Metodo, Requisicao};

/// Limite padrão de resposta: 8 MiB.
pub const LIMITE_PADRAO: usize = 8 * 1024 * 1024;

/// Opções do cliente mTLS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opcoes {
    /// Tempo limite de conexão, escrita e leitura.
    pub timeout: Duration,
    /// Tamanho máximo da resposta, em bytes.
    pub limite_resposta: usize,
    /// Total de tentativas de `executar_seguro` (mínimo 1).
    pub tentativas: u32,
    /// Espera entre tentativas.
    pub espera_entre_tentativas: Duration,
}

impl Default for Opcoes {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(30),
            limite_resposta: LIMITE_PADRAO,
            tentativas: 3,
            espera_entre_tentativas: Duration::from_millis(200),
        }
    }
}

/// Identidade de cliente (cadeia folha→raiz e chave PKCS#8) para mTLS.
///
/// A chave é zerada ao sair de escopo e nunca aparece em `Debug`.
pub struct Identidade {
    cadeia: Vec<Vec<u8>>,
    chave: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for Identidade {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identidade")
            .field("certificados", &self.cadeia.len())
            .field("chave", &"<oculta>")
            .finish()
    }
}

impl Identidade {
    /// Monta a identidade a partir de certificados DER (folha primeiro) e chave PKCS#8.
    pub fn de_der(cadeia: Vec<Vec<u8>>, chave_pkcs8: Vec<u8>) -> Result<Self, ErroTransporte> {
        if cadeia.is_empty() || cadeia.iter().any(Vec::is_empty) {
            return Err(ErroTransporte::Configuracao(
                "cadeia de certificados vazia".to_owned(),
            ));
        }
        if chave_pkcs8.is_empty() {
            return Err(ErroTransporte::Configuracao(
                "chave privada vazia".to_owned(),
            ));
        }
        Ok(Self {
            cadeia,
            chave: Zeroizing::new(chave_pkcs8),
        })
    }

    /// Copia a identidade de um certificado A1 já aberto.
    pub fn do_a1(certificado: &CertificadoA1) -> Result<Self, ErroTransporte> {
        let identidade = certificado.identidade_tls();
        Self::de_der(
            identidade.cadeia_der().to_vec(),
            identidade.chave_pkcs8_der().to_vec(),
        )
    }
}

/// Resposta HTTP recebida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resposta {
    /// Código de status.
    pub status: u16,
    /// Cabeçalhos com nome em minúsculas, na ordem recebida.
    pub cabecalhos: Vec<(String, String)>,
    /// Corpo completo dentro do limite configurado.
    pub corpo: Vec<u8>,
}

impl Resposta {
    /// `true` para 2xx.
    pub fn sucesso(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Primeiro valor do cabeçalho, sem diferenciar maiúsculas de minúsculas.
    pub fn cabecalho(&self, nome: &str) -> Option<&str> {
        self.cabecalhos
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(nome))
            .map(|(_, v)| v.as_str())
    }

    /// Corpo como UTF-8.
    pub fn texto(&self) -> Result<&str, ErroTransporte> {
        std::str::from_utf8(&self.corpo)
            .map_err(|_| ErroTransporte::Protocolo("corpo não é UTF-8".to_owned()))
    }

    /// Converte status fora de 2xx em erro, preservando o corpo no chamador.
    pub fn exigir_sucesso(&self) -> Result<(), ErroTransporte> {
        if self.sucesso() {
            Ok(())
        } else {
            Err(ErroTransporte::Status {
                status: self.status,
            })
        }
    }
}

/// Cliente HTTP/1.1 sobre TLS mútuo.
///
/// O cliente pode usar o conjunto padrão embutido (raízes da Mozilla e
/// ICP-Brasil) ou uma lista explícita de raízes em DER. Raízes explícitas
/// substituem o conjunto padrão por completo: nada é misturado. Suporta túnel
/// HTTP `CONNECT` (proxy corporativo) e descompressão `gzip`/`deflate`. Toda
/// conexão usa `Connection: close` e um único par requisição/resposta.
pub struct ClienteMtls {
    config: Arc<ClientConfig>,
    opcoes: Opcoes,
    proxy: Option<ProxyHttp>,
    no_proxy: Vec<String>,
}

impl std::fmt::Debug for ClienteMtls {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClienteMtls")
            .field("opcoes", &self.opcoes)
            .field("proxy", &self.proxy)
            .field("no_proxy", &self.no_proxy)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct ProxyHttp {
    host: String,
    porta: u16,
    autorizacao: Option<Zeroizing<String>>,
}

impl std::fmt::Debug for ProxyHttp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProxyHttp")
            .field("host", &self.host)
            .field("porta", &self.porta)
            .field("autenticado", &self.autorizacao.is_some())
            .finish()
    }
}

impl ProxyHttp {
    fn parse(url: &str) -> Result<Self, ErroTransporte> {
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ErroTransporte::Configuracao(
                "URL do proxy contém caractere inválido".to_owned(),
            ));
        }
        let resto = url.strip_prefix("http://").ok_or_else(|| {
            ErroTransporte::Configuracao("URL do proxy deve começar com http://".to_owned())
        })?;
        let autoridade = resto.strip_suffix('/').unwrap_or(resto);
        if autoridade.is_empty() || autoridade.contains(['/', '?', '#']) {
            return Err(ErroTransporte::Configuracao(
                "URL do proxy não pode conter caminho ou query".to_owned(),
            ));
        }
        let (credenciais, host_porta) = match autoridade.rsplit_once('@') {
            Some((cred, hp)) => (Some(cred), hp),
            None => (None, autoridade),
        };
        if host_porta.is_empty() {
            return Err(ErroTransporte::Configuracao(
                "host do proxy vazio".to_owned(),
            ));
        }
        let (host, porta) = if let Some(sem_colchete) = host_porta.strip_prefix('[') {
            let (host, depois) = sem_colchete.split_once(']').ok_or_else(|| {
                ErroTransporte::Configuracao("endereço IPv6 do proxy inválido".to_owned())
            })?;
            let porta = match depois {
                "" => 80,
                resto if resto.starts_with(':') => parse_porta(&resto[1..])?,
                _ => {
                    return Err(ErroTransporte::Configuracao(
                        "porta do proxy inválida".to_owned(),
                    ));
                }
            };
            (host.to_owned(), porta)
        } else if let Some((host, porta)) = host_porta.rsplit_once(':') {
            (host.to_owned(), parse_porta(porta)?)
        } else {
            (host_porta.to_owned(), 80)
        };
        if host.is_empty() {
            return Err(ErroTransporte::Configuracao(
                "host do proxy vazio".to_owned(),
            ));
        }
        let autorizacao = credenciais.map(|cred| {
            let codificado = base64::engine::general_purpose::STANDARD.encode(cred.as_bytes());
            Zeroizing::new(format!("Basic {codificado}"))
        });
        Ok(Self {
            host,
            porta,
            autorizacao,
        })
    }
}

fn parse_no_proxy(valor: &str) -> Vec<String> {
    valor
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn primeira_nao_vazia(candidatas: &[Option<String>]) -> Option<&str> {
    candidatas
        .iter()
        .flatten()
        .map(String::as_str)
        .map(str::trim)
        .find(|s| !s.is_empty())
}

fn resolver_proxy_de(
    proxy: Option<&str>,
    no_proxy: Option<&str>,
) -> Result<(Option<ProxyHttp>, Option<Vec<String>>), ErroTransporte> {
    let regras = match no_proxy {
        Some(valor) => {
            let lista = parse_no_proxy(valor);
            if lista.is_empty() { None } else { Some(lista) }
        }
        None => None,
    };
    let configurado = match proxy.map(str::trim).filter(|s| !s.is_empty()) {
        Some(url) => Some(ProxyHttp::parse(url)?),
        None => None,
    };
    Ok((configurado, regras))
}

fn host_em_no_proxy(host: &str, regras: &[String]) -> bool {
    let host_norm = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase();
    for regra in regras {
        let limpa = regra.trim().to_ascii_lowercase();
        if limpa.is_empty() {
            continue;
        }
        if limpa == "*" {
            return true;
        }
        let sem_porta = if let Some(sem_colchete) = limpa.strip_prefix('[') {
            sem_colchete
                .split_once(']')
                .map_or(limpa.as_str(), |(h, _)| h)
        } else {
            limpa.split(':').next().unwrap_or(&limpa)
        };
        let dominio = sem_porta.trim_start_matches('.');
        if dominio.is_empty() {
            continue;
        }
        if host_norm == dominio || host_norm.ends_with(&format!(".{dominio}")) {
            return true;
        }
    }
    false
}

impl ClienteMtls {
    /// Cria o cliente com identidade, raízes DER explícitas e opções.
    ///
    /// A lista informada é a única fonte de confiança; o conjunto padrão não é
    /// consultado.
    pub fn novo(
        identidade: Identidade,
        raizes: &[Vec<u8>],
        opcoes: Opcoes,
    ) -> Result<Self, ErroTransporte> {
        if raizes.is_empty() {
            return Err(ErroTransporte::Configuracao(
                "nenhuma raiz de confiança informada".to_owned(),
            ));
        }

        Self::com_store(identidade, store_explicito(raizes)?, opcoes)
    }

    /// Cria o cliente com o conjunto padrão embutido de raízes.
    ///
    /// O conjunto cobre as raízes da Mozilla, incluindo GlobalSign Root R46 e
    /// ISRG Root X1, e as raízes ICP-Brasil vendorizadas.
    pub fn com_raizes_padrao(
        identidade: Identidade,
        opcoes: Opcoes,
    ) -> Result<Self, ErroTransporte> {
        Self::com_store(identidade, raizes_padrao().store(), opcoes)
    }

    /// Cria o cliente com as raízes `.der` de um diretório explícito.
    ///
    /// As raízes do diretório substituem o conjunto padrão por completo. O
    /// diretório precisa conter ao menos um arquivo `.der`.
    pub fn com_diretorio_raizes(
        identidade: Identidade,
        diretorio: &Path,
        opcoes: Opcoes,
    ) -> Result<Self, ErroTransporte> {
        let raizes = carregar_diretorio(diretorio)?;
        Self::novo(identidade, &raizes, opcoes)
    }

    fn com_store(
        identidade: Identidade,
        store: RootCertStore,
        opcoes: Opcoes,
    ) -> Result<Self, ErroTransporte> {
        if opcoes.limite_resposta == 0 {
            return Err(ErroTransporte::Configuracao(
                "limite de resposta deve ser maior que zero".to_owned(),
            ));
        }
        if opcoes.tentativas == 0 {
            return Err(ErroTransporte::Configuracao(
                "tentativas deve ser pelo menos 1".to_owned(),
            ));
        }

        let cadeia: Vec<CertificateDer<'static>> = identidade
            .cadeia
            .iter()
            .map(|der| CertificateDer::from(der.clone()))
            .collect();
        let chave = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(identidade.chave.to_vec()));

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| ErroTransporte::Configuracao(format!("protocolos TLS: {e}")))?
            .with_root_certificates(store)
            .with_client_auth_cert(cadeia, chave)
            .map_err(|e| ErroTransporte::Configuracao(format!("identidade TLS: {e}")))?;

        Ok(Self {
            config: Arc::new(config),
            opcoes,
            proxy: None,
            no_proxy: Vec::new(),
        })
    }

    /// Configura um proxy HTTP (`CONNECT`) explícito para conexões HTTPS.
    ///
    /// A URL deve usar esquema `http://` (com credenciais opcionais
    /// `http://usuario:senha@host:porta`). Credenciais nunca aparecem em logs ou `Debug`.
    pub fn com_proxy(mut self, url: &str) -> Result<Self, ErroTransporte> {
        self.proxy = Some(ProxyHttp::parse(url)?);
        Ok(self)
    }

    /// Configura lista de hosts ou sufixos que ignoram o proxy (`NO_PROXY`).
    pub fn com_no_proxy(mut self, regras: Vec<String>) -> Self {
        self.no_proxy = regras;
        self
    }

    /// Carrega `HTTPS_PROXY`/`https_proxy` e `NO_PROXY`/`no_proxy` do ambiente.
    pub fn com_proxy_do_ambiente(mut self) -> Result<Self, ErroTransporte> {
        let proxy_env = [
            std::env::var("HTTPS_PROXY").ok(),
            std::env::var("https_proxy").ok(),
        ];
        let no_proxy_env = [
            std::env::var("NO_PROXY").ok(),
            std::env::var("no_proxy").ok(),
        ];
        let (proxy, no_proxy) = resolver_proxy_de(
            primeira_nao_vazia(&proxy_env),
            primeira_nao_vazia(&no_proxy_env),
        )?;
        self.proxy = proxy.or(self.proxy);
        if let Some(regras) = no_proxy {
            self.no_proxy = regras;
        }
        Ok(self)
    }

    /// Atalho para um certificado A1 aberto.
    pub fn com_a1(
        certificado: &CertificadoA1,
        raizes: &[Vec<u8>],
        opcoes: Opcoes,
    ) -> Result<Self, ErroTransporte> {
        Self::novo(Identidade::do_a1(certificado)?, raizes, opcoes)
    }

    /// Opções em uso.
    pub fn opcoes(&self) -> &Opcoes {
        &self.opcoes
    }

    /// Executa uma única vez.
    ///
    /// Use em envio de emissão: uma falha depois do início da escrita retorna
    /// [`ErroEnvio::ResultadoDesconhecido`] e **não** deve ser reenviada sem
    /// consultar o estado no servidor.
    pub fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        match self.uma_vez(requisicao) {
            Ok(resposta) => Ok(resposta),
            Err(Falha::Antes(erro)) => Err(ErroEnvio::AntesDoEnvio(erro)),
            Err(Falha::Depois(erro)) => Err(ErroEnvio::ResultadoDesconhecido(erro)),
        }
    }

    /// Executa com retry, para operações comprovadamente seguras.
    ///
    /// Repete erros transitórios (DNS, conexão, timeout) e respostas 429/5xx.
    /// O chamador declara que a operação é segura; envio de emissão deve usar
    /// [`Self::executar`].
    pub fn executar_seguro(&self, requisicao: &Requisicao) -> Result<Resposta, ErroTransporte> {
        let mut tentativa = 0;
        loop {
            tentativa += 1;
            let ultima = tentativa >= self.opcoes.tentativas;
            match self.executar(requisicao) {
                Ok(resposta) if !ultima && (resposta.status == 429 || resposta.status >= 500) => {
                    tracing::warn!(
                        tentativa,
                        max_tentativas = self.opcoes.tentativas,
                        status = resposta.status,
                        "repetindo requisição mTLS após resposta transitória"
                    );
                    self.esperar();
                }
                Ok(resposta) => return Ok(resposta),
                Err(ErroEnvio::AntesDoEnvio(erro)) if !ultima && erro.transitorio() => {
                    tracing::warn!(
                        tentativa,
                        max_tentativas = self.opcoes.tentativas,
                        "repetindo requisição mTLS após falha transitória antes do envio"
                    );
                    self.esperar();
                }
                Err(ErroEnvio::AntesDoEnvio(erro)) => return Err(erro),
                // Em operação declarada segura, repetir é permitido mesmo que a
                // requisição possa ter chegado ao servidor.
                Err(ErroEnvio::ResultadoDesconhecido(_erro)) if !ultima => {
                    tracing::warn!(
                        tentativa,
                        max_tentativas = self.opcoes.tentativas,
                        "repetindo requisição segura após resultado desconhecido"
                    );
                    self.esperar();
                }
                Err(ErroEnvio::ResultadoDesconhecido(erro)) => return Err(erro),
            }
        }
    }

    fn esperar(&self) {
        if !self.opcoes.espera_entre_tentativas.is_zero() {
            std::thread::sleep(self.opcoes.espera_entre_tentativas);
        }
    }

    fn uma_vez(&self, requisicao: &Requisicao) -> Result<Resposta, Falha> {
        let inicio = Instant::now();
        let prazo = inicio + self.opcoes.timeout;
        let url = Url::parse(&requisicao.url).map_err(Falha::antes)?;
        let bytes = montar_requisicao(requisicao, &url)?;
        let usa_proxy = self.proxy_para(&url.host).is_some();
        tracing::debug!(
            metodo = requisicao.metodo.as_str(),
            host = %url.host,
            porta = url.porta,
            proxy = usa_proxy,
            "iniciando requisição mTLS"
        );
        let mut stream = self.conectar(&url, prazo).map_err(Falha::antes)?;

        // Completa o handshake antes de escrever, para classificar recusa de
        // certificado como falha anterior ao envio.
        while stream.conn.is_handshaking() {
            aplicar_prazo(&stream.sock, prazo, "TLS").map_err(Falha::antes)?;
            stream
                .conn
                .complete_io(&mut stream.sock)
                .map_err(|e| Falha::antes(erro_tls(&e)))?;
        }

        aplicar_prazo(&stream.sock, prazo, "escrita").map_err(Falha::antes)?;
        stream
            .write_all(&bytes)
            .map_err(|e| Falha::depois(erro_io(e, "escrita")))?;
        stream
            .flush()
            .map_err(|e| Falha::depois(erro_io(e, "escrita")))?;

        aplicar_prazo(&stream.sock, prazo, "leitura").map_err(Falha::depois)?;
        let resposta = ler_resposta(&mut stream, self.opcoes.limite_resposta, requisicao.metodo)
            .map_err(Falha::depois)?;
        tracing::debug!(
            metodo = requisicao.metodo.as_str(),
            host = %url.host,
            status = resposta.status,
            bytes = resposta.corpo.len(),
            duracao_ms = inicio.elapsed().as_millis() as u64,
            "requisição mTLS concluída"
        );
        Ok(resposta)
    }

    fn proxy_para(&self, host: &str) -> Option<&ProxyHttp> {
        let proxy = self.proxy.as_ref()?;
        if host_em_no_proxy(host, &self.no_proxy) {
            None
        } else {
            Some(proxy)
        }
    }

    fn conectar(
        &self,
        url: &Url,
        prazo: Instant,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, ErroTransporte> {
        let tcp = if let Some(proxy) = self.proxy_para(&url.host) {
            let mut tcp = conectar_tcp(&proxy.host, proxy.porta, prazo)?;
            negociar_connect(&mut tcp, url, proxy, prazo)?;
            tcp
        } else {
            conectar_tcp(&url.host, url.porta, prazo)?
        };
        aplicar_prazo(&tcp, prazo, "TLS")?;

        let nome = ServerName::try_from(url.host.clone())
            .map_err(|e| ErroTransporte::Tls(format!("nome do servidor inválido: {e}")))?;
        let conn = ClientConnection::new(Arc::clone(&self.config), nome)
            .map_err(|e| ErroTransporte::Tls(e.to_string()))?;
        Ok(StreamOwned::new(conn, tcp))
    }
}

fn tempo_restante(prazo: Instant, fase: &'static str) -> Result<Duration, ErroTransporte> {
    prazo
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(ErroTransporte::Timeout(fase))
}

fn aplicar_prazo(
    tcp: &TcpStream,
    prazo: Instant,
    fase: &'static str,
) -> Result<(), ErroTransporte> {
    let restante = tempo_restante(prazo, fase)?;
    tcp.set_read_timeout(Some(restante))
        .map_err(|e| erro_io(e, "leitura"))?;
    tcp.set_write_timeout(Some(restante))
        .map_err(|e| erro_io(e, "escrita"))?;
    Ok(())
}

fn conectar_tcp(host: &str, porta: u16, prazo: Instant) -> Result<TcpStream, ErroTransporte> {
    let enderecos = (host, porta)
        .to_socket_addrs()
        .map_err(|_| ErroTransporte::Dns {
            host: host.to_owned(),
        })?;

    let mut ultima_falha = None;
    let mut tcp = None;
    for endereco in enderecos {
        let restante = tempo_restante(prazo, "conexão")?;
        match TcpStream::connect_timeout(&endereco, restante) {
            Ok(stream) => {
                tcp = Some(stream);
                break;
            }
            Err(erro) => ultima_falha = Some(erro),
        }
    }
    let tcp = tcp.ok_or_else(|| erro_conexao_tcp(host, porta, ultima_falha))?;
    tcp.set_nodelay(true).ok();
    Ok(tcp)
}

fn erro_conexao_tcp(host: &str, porta: u16, falha: Option<std::io::Error>) -> ErroTransporte {
    match falha {
        Some(erro) if erro.kind() == std::io::ErrorKind::TimedOut => {
            ErroTransporte::Timeout("conexão")
        }
        _ => ErroTransporte::Conexao {
            host: host.to_owned(),
            porta,
        },
    }
}

fn montar_connect(url: &Url, proxy: &ProxyHttp) -> Vec<u8> {
    let destino = format!("{}:{}", url.host_cabecalho, url.porta);
    let mut req = format!("CONNECT {destino} HTTP/1.1\r\nHost: {destino}\r\n");
    if let Some(auth) = &proxy.autorizacao {
        let _ = write!(req, "Proxy-Authorization: {}\r\n", auth.as_str());
    }
    req.push_str("Proxy-Connection: keep-alive\r\n\r\n");
    req.into_bytes()
}

fn negociar_connect(
    tcp: &mut TcpStream,
    url: &Url,
    proxy: &ProxyHttp,
    prazo: Instant,
) -> Result<(), ErroTransporte> {
    aplicar_prazo(tcp, prazo, "proxy")?;
    let pedido = montar_connect(url, proxy);
    tcp.write_all(&pedido).map_err(|e| erro_io(e, "proxy"))?;
    tcp.flush().map_err(|e| erro_io(e, "proxy"))?;
    aplicar_prazo(tcp, prazo, "proxy")?;
    ler_resposta_connect(tcp, 8192)
}

fn ler_resposta_connect<R: Read>(leitor: &mut R, limite: usize) -> Result<(), ErroTransporte> {
    let mut dados = Vec::new();
    let mut byte = [0_u8; 1];
    while !dados.ends_with(b"\r\n\r\n") {
        let lidos = leitor.read(&mut byte).map_err(|e| erro_io(e, "proxy"))?;
        if lidos == 0 {
            return Err(ErroTransporte::Protocolo(
                "proxy encerrou conexão antes da resposta CONNECT".to_owned(),
            ));
        }
        dados.push(byte[0]);
        if dados.len() > limite {
            return Err(ErroTransporte::Protocolo(
                "cabeçalho de resposta do proxy excedeu o limite".to_owned(),
            ));
        }
    }
    match status_http(&dados) {
        Some(200) => Ok(()),
        Some(status) => Err(ErroTransporte::Protocolo(format!(
            "proxy CONNECT recusou túnel (HTTP {status})"
        ))),
        None => Err(ErroTransporte::Protocolo(
            "resposta CONNECT do proxy inválida".to_owned(),
        )),
    }
}

/// Aviso obrigatório nas falhas de TLS posteriores ao handshake.
const AVISO_RENEGOCIACAO_TLS12: &str =
    "em TLS 1.2 com rustls isso pode ser renegociação recusada pelo servidor";

/// Categoria canônica de uma sonda mTLS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClassificacaoSonda {
    /// Handshake concluído e resposta HTTP recebida fora de 401 e 403.
    Ok,
    /// Alerta TLS de certificado do cliente ou resposta HTTP 401/403.
    CertificadoRecusado,
    /// O peer pediu renegociação TLS mais vezes que o limite do rustls.
    Renegociacao,
    /// Outro alerta TLS, encerramento ou reset depois do handshake.
    FalhaTls,
    /// DNS, conexão TCP recusada/interrompida antes do TLS ou tempo esgotado.
    FalhaDeRede,
}

impl ClassificacaoSonda {
    /// Texto canônico em `snake_case`, usado em relatórios e no JSON.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::CertificadoRecusado => "certificado_recusado",
            Self::Renegociacao => "renegociacao",
            Self::FalhaTls => "falha_tls",
            Self::FalhaDeRede => "falha_de_rede",
        }
    }
}

impl std::fmt::Display for ClassificacaoSonda {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Resultado de uma sonda mTLS, sempre em uma das cinco categorias.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoSonda {
    /// Categoria obtida.
    pub classificacao: ClassificacaoSonda,
    /// Status HTTP recebido, quando houve resposta legível.
    pub status_http: Option<u16>,
    /// Mensagem legível, sem segredo, certificado ou conteúdo de resposta.
    pub detalhe: String,
}

impl ResultadoSonda {
    /// Handshake concluído e resposta HTTP fora de 401/403.
    pub fn ok(status_http: Option<u16>) -> Self {
        let detalhe = match status_http {
            Some(status) => format!("handshake mTLS concluído e resposta HTTP {status} recebida"),
            None => "handshake mTLS concluído".to_owned(),
        };
        Self {
            classificacao: ClassificacaoSonda::Ok,
            status_http,
            detalhe,
        }
    }

    /// Certificado de cliente recusado pelo peer ou resposta HTTP 401/403.
    pub fn certificado_recusado(status_http: Option<u16>, detalhe: impl Into<String>) -> Self {
        Self {
            classificacao: ClassificacaoSonda::CertificadoRecusado,
            status_http,
            detalhe: detalhe.into(),
        }
    }

    /// O peer pediu renegociação TLS além do limite aceito.
    pub fn renegociacao(detalhe: impl Into<String>) -> Self {
        Self {
            classificacao: ClassificacaoSonda::Renegociacao,
            status_http: None,
            detalhe: detalhe.into(),
        }
    }

    /// Outro alerta TLS, encerramento ou reset; o aviso de renegociação entra sempre.
    pub fn falha_tls(detalhe: impl Into<String>) -> Self {
        Self {
            classificacao: ClassificacaoSonda::FalhaTls,
            status_http: None,
            detalhe: format!("{}; {AVISO_RENEGOCIACAO_TLS12}", detalhe.into()),
        }
    }

    /// DNS, conexão TCP recusada/interrompida ou tempo esgotado.
    pub fn falha_de_rede(detalhe: impl Into<String>) -> Self {
        Self {
            classificacao: ClassificacaoSonda::FalhaDeRede,
            status_http: None,
            detalhe: detalhe.into(),
        }
    }

    /// `true` quando a sonda terminou em [`ClassificacaoSonda::Ok`].
    pub fn sucesso(&self) -> bool {
        self.classificacao == ClassificacaoSonda::Ok
    }
}

/// Sonda mTLS injetável.
///
/// Permite que a fachada use o transporte real, um duplo de teste ou um
/// cliente apontado para um servidor local, sem rede externa.
pub trait SondaMtls: Send + Sync {
    /// Sonda a URL com uma requisição de leitura sem efeito fiscal.
    fn sondar(&self, url: &str) -> ResultadoSonda;
}

impl SondaMtls for ClienteMtls {
    fn sondar(&self, url: &str) -> ResultadoSonda {
        ClienteMtls::sondar(self, url)
    }
}

impl ClienteMtls {
    /// Sonda a URL e classifica o resultado em uma das cinco categorias.
    ///
    /// Completa o handshake mTLS com a identidade e as raízes configuradas e
    /// envia um único `GET` com `Connection: close`. Nada é escrito no serviço
    /// além do cabeçalho da requisição: a sonda é de leitura e sem efeito
    /// fiscal. Nenhuma exceção escapa; toda falha vira uma categoria.
    pub fn sondar(&self, url: &str) -> ResultadoSonda {
        let texto = url.to_owned();
        let url = match Url::parse(&texto) {
            Ok(url) => url,
            Err(erro) => {
                return ResultadoSonda::falha_de_rede(format!("URL da sonda inválida: {erro}"));
            }
        };
        let prazo = Instant::now() + self.opcoes.timeout;
        let mut fluxo = match self.conectar(&url, prazo) {
            Ok(fluxo) => fluxo,
            Err(erro) => return classificar_conexao(&erro),
        };

        while fluxo.conn.is_handshaking() {
            if let Err(erro) = fluxo.conn.complete_io(&mut fluxo.sock) {
                return classificar_falha_io(&erro, false);
            }
        }

        let requisicao = Requisicao::get(texto);
        let bytes = match montar_requisicao(&requisicao, &url) {
            Ok(bytes) => bytes,
            Err(_) => return ResultadoSonda::falha_tls("requisição da sonda inválida"),
        };
        if let Err(erro) = fluxo.write_all(&bytes) {
            return classificar_falha_io(&erro, true);
        }
        if let Err(erro) = fluxo.flush() {
            return classificar_falha_io(&erro, true);
        }

        let mut dados = Vec::new();
        let mut temp = [0_u8; 4096];
        loop {
            match fluxo.read(&mut temp) {
                Ok(0) => break,
                Ok(lidos) => {
                    dados.extend_from_slice(&temp[..lidos]);
                    let fim = dados.windows(4).any(|janela| janela == b"\r\n\r\n");
                    if fim || dados.len() >= 65_536 {
                        break;
                    }
                }
                Err(erro) => return classificar_falha_io(&erro, true),
            }
        }

        match status_http(&dados) {
            Some(status) if status == 401 || status == 403 => ResultadoSonda::certificado_recusado(
                Some(status),
                format!("o serviço respondeu HTTP {status} ao certificado apresentado"),
            ),
            Some(status) => ResultadoSonda::ok(Some(status)),
            None => ResultadoSonda::falha_tls("resposta HTTP ilegível depois do handshake"),
        }
    }
}

fn classificar_conexao(erro: &ErroTransporte) -> ResultadoSonda {
    match erro {
        ErroTransporte::Dns { host } => {
            ResultadoSonda::falha_de_rede(format!("falha ao resolver o host {host}"))
        }
        ErroTransporte::Conexao { host, porta } => {
            ResultadoSonda::falha_de_rede(format!("conexão TCP recusada em {host}:{porta}"))
        }
        ErroTransporte::Timeout(fase) => {
            ResultadoSonda::falha_de_rede(format!("tempo esgotado em {fase}"))
        }
        outro => ResultadoSonda::falha_tls(format!("TLS não iniciado: {outro}")),
    }
}

fn classificar_falha_io(erro: &std::io::Error, depois_do_handshake: bool) -> ResultadoSonda {
    let fase = if depois_do_handshake {
        "depois do handshake"
    } else {
        "durante o handshake"
    };
    if matches!(
        erro.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
    ) {
        return ResultadoSonda::falha_de_rede(format!("tempo esgotado {fase}"));
    }
    if let Some(rustls) = erro_rustls(erro) {
        if matches!(
            rustls,
            rustls::Error::PeerMisbehaved(rustls::PeerMisbehaved::TooManyRenegotiationRequests)
        ) {
            return ResultadoSonda::renegociacao(format!(
                "o peer enviou pedidos de renegociação TLS além do limite aceito {fase}"
            ));
        }
        if let rustls::Error::AlertReceived(alerta) = rustls
            && alerta_de_certificado(*alerta)
        {
            return ResultadoSonda::certificado_recusado(
                None,
                format!("alerta TLS {alerta:?} recusou o certificado do cliente {fase}"),
            );
        }
        return ResultadoSonda::falha_tls(format!("falha de TLS {fase}: {rustls}"));
    }
    ResultadoSonda::falha_tls(format!("conexão encerrada {fase}: {erro}"))
}

fn alerta_de_certificado(alerta: rustls::AlertDescription) -> bool {
    matches!(
        alerta,
        rustls::AlertDescription::BadCertificate
            | rustls::AlertDescription::CertificateRequired
            | rustls::AlertDescription::CertificateRevoked
            | rustls::AlertDescription::CertificateExpired
            | rustls::AlertDescription::CertificateUnknown
            | rustls::AlertDescription::UnknownCA
            | rustls::AlertDescription::UnsupportedCertificate
            | rustls::AlertDescription::AccessDenied
    )
}

/// Procura um [`rustls::Error`] na cadeia de causas de um erro de I/O.
///
/// O `rustls` embrulha o próprio erro em [`std::io::Error`], e `source()` de um
/// erro de I/O personalizado começa na causa interna: o erro embrulhado precisa
/// ser consultado antes da cadeia.
fn erro_rustls(erro: &std::io::Error) -> Option<&rustls::Error> {
    let interno = erro.get_ref()?;
    if let Some(rustls) = interno.downcast_ref::<rustls::Error>() {
        return Some(rustls);
    }
    let mut atual = interno.source();
    while let Some(fonte) = atual {
        if let Some(rustls) = fonte.downcast_ref::<rustls::Error>() {
            return Some(rustls);
        }
        atual = fonte.source();
    }
    None
}

/// Lê o status da primeira linha de uma resposta HTTP.
fn status_http(dados: &[u8]) -> Option<u16> {
    let fim = dados
        .windows(2)
        .position(|janela| janela == b"\r\n")
        .unwrap_or(dados.len());
    let linha = std::str::from_utf8(&dados[..fim]).ok()?;
    let mut partes = linha.split_whitespace();
    let versao = partes.next()?;
    if !versao.starts_with("HTTP/1.") {
        return None;
    }
    partes.next()?.parse().ok()
}

/// Monta o [`RootCertStore`] apenas com as raízes informadas.
///
/// O conjunto padrão embutido nunca é consultado: nada de Mozilla nem de
/// ICP-Brasil entra por aqui.
fn store_explicito(raizes: &[Vec<u8>]) -> Result<RootCertStore, ErroTransporte> {
    let mut store = RootCertStore::empty();
    for der in raizes {
        store
            .add(CertificateDer::from(der.clone()))
            .map_err(|e| ErroTransporte::Configuracao(format!("raiz inválida: {e}")))?;
    }
    Ok(store)
}

enum Falha {
    Antes(ErroTransporte),
    Depois(ErroTransporte),
}

impl Falha {
    fn antes(erro: ErroTransporte) -> Self {
        Self::Antes(erro)
    }

    fn depois(erro: ErroTransporte) -> Self {
        Self::Depois(erro)
    }
}

fn erro_io(erro: std::io::Error, fase: &'static str) -> ErroTransporte {
    match erro.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            ErroTransporte::Timeout(fase)
        }
        // Erros de protocolo TLS chegam embrulhados em `InvalidData`; separá-los
        // permite reconhecer recusa de certificado também após o handshake.
        std::io::ErrorKind::InvalidData
            if erro
                .get_ref()
                .is_some_and(|interno| interno.downcast_ref::<rustls::Error>().is_some()) =>
        {
            ErroTransporte::Tls(erro.to_string())
        }
        _ => ErroTransporte::Io {
            fase,
            detalhe: erro.to_string(),
        },
    }
}

fn erro_tls(erro: &std::io::Error) -> ErroTransporte {
    match erro.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
            ErroTransporte::Timeout("TLS")
        }
        _ => ErroTransporte::Tls(erro.to_string()),
    }
}

struct Url {
    /// Host para resolução DNS e SNI, sem colchetes.
    host: String,
    /// Valor do cabeçalho `Host`, com colchetes quando o host é IPv6.
    host_cabecalho: String,
    porta: u16,
    caminho: String,
}

impl Url {
    fn parse(url: &str) -> Result<Self, ErroTransporte> {
        if url.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(ErroTransporte::Url(url.to_owned()));
        }
        // Fragmento não é enviado ao servidor.
        let url = url.split('#').next().unwrap_or_default();
        let resto = url
            .strip_prefix("https://")
            .ok_or_else(|| ErroTransporte::Url(url.to_owned()))?;
        if resto.is_empty() {
            return Err(ErroTransporte::Url(url.to_owned()));
        }

        let fim_autoridade = resto.find(['/', '?']).unwrap_or(resto.len());
        let autoridade = &resto[..fim_autoridade];
        if autoridade.is_empty() || autoridade.contains('@') {
            return Err(ErroTransporte::Url(url.to_owned()));
        }

        let (host, porta) = if let Some(sem_colchete) = autoridade.strip_prefix('[') {
            let (host, depois) = sem_colchete
                .split_once(']')
                .ok_or_else(|| ErroTransporte::Url(url.to_owned()))?;
            let porta = match depois {
                "" => 443,
                resto if resto.starts_with(':') => parse_porta(&resto[1..])?,
                _ => return Err(ErroTransporte::Url(url.to_owned())),
            };
            (host.to_owned(), porta)
        } else if let Some((host, porta)) = autoridade.rsplit_once(':') {
            (host.to_owned(), parse_porta(porta)?)
        } else {
            (autoridade.to_owned(), 443)
        };
        if host.is_empty() {
            return Err(ErroTransporte::Url(url.to_owned()));
        }
        let host_cabecalho = if autoridade.starts_with('[') {
            format!("[{host}]")
        } else {
            host.clone()
        };

        let mut caminho = resto[fim_autoridade..].to_owned();
        if caminho.is_empty() {
            caminho.push('/');
        } else if !caminho.starts_with('/') {
            caminho.insert(0, '/');
        }
        Ok(Self {
            host,
            host_cabecalho,
            porta,
            caminho,
        })
    }
}

fn parse_porta(texto: &str) -> Result<u16, ErroTransporte> {
    texto
        .parse()
        .ok()
        .filter(|porta| *porta > 0)
        .ok_or_else(|| ErroTransporte::Url(format!("porta inválida: {texto}")))
}

fn montar_requisicao(requisicao: &Requisicao, url: &Url) -> Result<Vec<u8>, Falha> {
    validar_cabecalho(&requisicao.url, "URL")?;
    if let Some(tipo) = &requisicao.tipo_conteudo {
        validar_cabecalho(tipo, "Content-Type")?;
    }
    if let Some(aceitar) = &requisicao.aceitar {
        validar_cabecalho(aceitar, "Accept")?;
    }

    let mut cabecalho = String::new();
    write!(
        cabecalho,
        "{} {} HTTP/1.1\r\nHost: {}",
        requisicao.metodo.as_str(),
        url.caminho,
        url.host_cabecalho
    )
    .map_err(|_| Falha::antes(ErroTransporte::Configuracao("cabeçalho".to_owned())))?;
    if url.porta != 443 {
        write!(cabecalho, ":{}", url.porta)
            .map_err(|_| Falha::antes(ErroTransporte::Configuracao("cabeçalho".to_owned())))?;
    }
    cabecalho.push_str("\r\n");
    if let Some(tipo) = &requisicao.tipo_conteudo {
        write!(cabecalho, "Content-Type: {tipo}\r\n")
            .map_err(|_| Falha::antes(ErroTransporte::Configuracao("cabeçalho".to_owned())))?;
    }
    if let Some(aceitar) = &requisicao.aceitar {
        write!(cabecalho, "Accept: {aceitar}\r\n")
            .map_err(|_| Falha::antes(ErroTransporte::Configuracao("cabeçalho".to_owned())))?;
    }
    let tem_corpo = requisicao.metodo == Metodo::Post;
    if tem_corpo {
        write!(cabecalho, "Content-Length: {}\r\n", requisicao.corpo.len())
            .map_err(|_| Falha::antes(ErroTransporte::Configuracao("cabeçalho".to_owned())))?;
    }
    cabecalho.push_str("Accept-Encoding: gzip, deflate\r\n");
    cabecalho.push_str("Connection: close\r\n");
    cabecalho.push_str(concat!(
        "User-Agent: carimbar-transport/",
        env!("CARGO_PKG_VERSION"),
        "\r\n\r\n"
    ));

    let mut bytes = cabecalho.into_bytes();
    if tem_corpo {
        bytes.extend_from_slice(&requisicao.corpo);
    }
    Ok(bytes)
}

fn validar_cabecalho(valor: &str, campo: &str) -> Result<(), Falha> {
    if valor.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        Err(Falha::antes(ErroTransporte::Configuracao(format!(
            "{campo} contém caractere de controle"
        ))))
    } else {
        Ok(())
    }
}

fn ler_resposta<R: Read>(
    stream: &mut R,
    limite: usize,
    metodo: Metodo,
) -> Result<Resposta, ErroTransporte> {
    let mut leitor = Leitor::novo(stream, limite);
    let status_linha = leitor.linha(8192)?;
    let mut partes = status_linha.split_whitespace();
    let versao = partes
        .next()
        .ok_or_else(|| ErroTransporte::Protocolo("status line vazia".to_owned()))?;
    if !versao.starts_with("HTTP/1.") {
        return Err(ErroTransporte::Protocolo(format!(
            "versão inesperada: {versao}"
        )));
    }
    let status: u16 = partes
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| ErroTransporte::Protocolo("status HTTP ausente".to_owned()))?;

    let mut cabecalhos = Vec::new();
    loop {
        let linha = leitor.linha(8192)?;
        if linha.is_empty() {
            break;
        }
        if cabecalhos.len() >= 100 {
            return Err(ErroTransporte::Protocolo("cabeçalhos demais".to_owned()));
        }
        let (nome, valor) = linha
            .split_once(':')
            .ok_or_else(|| ErroTransporte::Protocolo(format!("cabeçalho inválido: {linha}")))?;
        cabecalhos.push((nome.trim().to_ascii_lowercase(), valor.trim().to_owned()));
    }

    let mut content_length: Option<usize> = None;
    for (nome, valor) in &cabecalhos {
        if nome != "content-length" {
            continue;
        }
        let tamanho: usize = valor
            .parse()
            .map_err(|_| ErroTransporte::Protocolo("Content-Length inválido".to_owned()))?;
        if let Some(anterior) = content_length
            && anterior != tamanho
        {
            return Err(ErroTransporte::Protocolo(
                "Content-Length duplicado conflitante".to_owned(),
            ));
        }
        content_length = Some(tamanho);
    }

    let chunked = cabecalhos.iter().any(|(nome, valor)| {
        nome == "transfer-encoding" && valor.to_ascii_lowercase().contains("chunked")
    });
    let corpo = if metodo == Metodo::Head || status == 204 || status == 304 {
        Vec::new()
    } else if chunked {
        leitor.chunked()?
    } else if let Some(tamanho) = content_length {
        if tamanho > limite {
            return Err(ErroTransporte::RespostaGrande { limite });
        }
        leitor.exato(tamanho)?
    } else {
        leitor.ate_o_fim()?
    };

    let corpo = decodificar_conteudo(&cabecalhos, corpo, limite)?;

    Ok(Resposta {
        status,
        cabecalhos,
        corpo,
    })
}

fn decodificar_conteudo(
    cabecalhos: &[(String, String)],
    corpo: Vec<u8>,
    limite: usize,
) -> Result<Vec<u8>, ErroTransporte> {
    if corpo.is_empty() {
        return Ok(corpo);
    }
    let encoding = cabecalhos
        .iter()
        .find(|(nome, _)| nome == "content-encoding")
        .map(|(_, valor)| valor.trim().to_ascii_lowercase());
    match encoding.as_deref() {
        None | Some("" | "identity") => Ok(corpo),
        Some("gzip" | "x-gzip") => descomprimir_limitado(GzDecoder::new(&corpo[..]), limite),
        Some("deflate") => descomprimir_limitado(ZlibDecoder::new(&corpo[..]), limite),
        Some(outro) => Err(ErroTransporte::Protocolo(format!(
            "Content-Encoding não suportado: {outro}"
        ))),
    }
}

fn descomprimir_limitado<R: Read>(leitor: R, limite: usize) -> Result<Vec<u8>, ErroTransporte> {
    let mut saida = Vec::new();
    leitor
        .take((limite as u64).saturating_add(1))
        .read_to_end(&mut saida)
        .map_err(|e| ErroTransporte::Protocolo(format!("corpo comprimido inválido: {e}")))?;
    if saida.len() > limite {
        return Err(ErroTransporte::RespostaGrande { limite });
    }
    Ok(saida)
}

struct Leitor<'a, R: Read> {
    stream: &'a mut R,
    buf: Vec<u8>,
    limite: usize,
}

impl<'a, R: Read> Leitor<'a, R> {
    fn novo(stream: &'a mut R, limite: usize) -> Self {
        Self {
            stream,
            buf: Vec::new(),
            limite,
        }
    }

    fn encher(&mut self) -> Result<usize, ErroTransporte> {
        if self.buf.len() >= self.limite {
            return Err(ErroTransporte::RespostaGrande {
                limite: self.limite,
            });
        }
        let mut temp = [0_u8; 8192];
        let max = temp.len().min(self.limite - self.buf.len());
        let lidos = self
            .stream
            .read(&mut temp[..max])
            .map_err(|e| erro_io(e, "leitura"))?;
        self.buf.extend_from_slice(&temp[..lidos]);
        Ok(lidos)
    }

    fn garantir(&mut self, minimo: usize) -> Result<(), ErroTransporte> {
        while self.buf.len() < minimo {
            if self.encher()? == 0 {
                return Err(ErroTransporte::Protocolo(
                    "conexão encerrada antes do corpo completo".to_owned(),
                ));
            }
        }
        Ok(())
    }

    fn linha(&mut self, maximo: usize) -> Result<String, ErroTransporte> {
        loop {
            if let Some(pos) = self.buf.windows(2).position(|par| par == b"\r\n") {
                let linha = self.buf[..pos].to_vec();
                self.buf.drain(..pos + 2);
                return String::from_utf8(linha)
                    .map_err(|_| ErroTransporte::Protocolo("linha não é UTF-8".to_owned()));
            }
            if self.buf.len() > maximo {
                return Err(ErroTransporte::Protocolo("linha longa demais".to_owned()));
            }
            if self.encher()? == 0 {
                return Err(ErroTransporte::Protocolo(
                    "conexão encerrada no cabeçalho".to_owned(),
                ));
            }
        }
    }

    fn exato(&mut self, tamanho: usize) -> Result<Vec<u8>, ErroTransporte> {
        if tamanho > self.limite {
            return Err(ErroTransporte::RespostaGrande {
                limite: self.limite,
            });
        }
        self.garantir(tamanho)?;
        Ok(self.buf.drain(..tamanho).collect())
    }

    fn ate_o_fim(&mut self) -> Result<Vec<u8>, ErroTransporte> {
        loop {
            if self.encher()? == 0 {
                break;
            }
        }
        Ok(std::mem::take(&mut self.buf))
    }

    fn chunked(&mut self) -> Result<Vec<u8>, ErroTransporte> {
        const MAX_TRAILERS: usize = 100;
        let mut corpo = Vec::new();
        loop {
            let linha = self.linha(1024)?;
            let tamanho_texto = linha.split(';').next().unwrap_or("").trim();
            if tamanho_texto.is_empty() || !tamanho_texto.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ErroTransporte::Protocolo("chunk inválido".to_owned()));
            }
            let tamanho = usize::from_str_radix(tamanho_texto, 16)
                .map_err(|_| ErroTransporte::Protocolo("chunk inválido".to_owned()))?;
            if tamanho == 0 {
                let mut trailers = 0_usize;
                loop {
                    if self.linha(8192)?.is_empty() {
                        break;
                    }
                    trailers += 1;
                    if trailers > MAX_TRAILERS {
                        return Err(ErroTransporte::Protocolo("trailers demais".to_owned()));
                    }
                }
                return Ok(corpo);
            }
            if corpo.len().saturating_add(tamanho) > self.limite {
                return Err(ErroTransporte::RespostaGrande {
                    limite: self.limite,
                });
            }
            corpo.extend(self.exato(tamanho)?);
            let crlf = self.exato(2)?;
            if crlf != b"\r\n" {
                return Err(ErroTransporte::Protocolo("chunk sem CRLF final".to_owned()));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_exige_https_e_separa_porta() {
        let url = Url::parse("https://exemplo.invalid:8443/nfse?x=1").expect("URL");
        assert_eq!(url.host, "exemplo.invalid");
        assert_eq!(url.porta, 8443);
        assert_eq!(url.caminho, "/nfse?x=1");
        assert!(Url::parse("http://exemplo.invalid").is_err());
        assert!(Url::parse("https://exemplo.invalid:0").is_err());
        assert!(Url::parse("https://usuario@exemplo.invalid").is_err());
        assert!(Url::parse("https://exemplo.invalid/a b").is_err());
    }

    #[test]
    fn url_sem_caminho_usa_barra() {
        let url = Url::parse("https://exemplo.invalid").expect("URL");
        assert_eq!(url.caminho, "/");
        assert_eq!(url.porta, 443);
    }

    #[test]
    fn url_ipv6_usa_colchetes_no_host() {
        let url = Url::parse("https://[::1]:8443/nfse").expect("URL");
        assert_eq!(url.host, "::1");
        assert_eq!(url.host_cabecalho, "[::1]");
        assert_eq!(url.porta, 8443);
        assert_eq!(url.caminho, "/nfse");
    }

    #[test]
    fn url_descarta_fragmento() {
        let url = Url::parse("https://exemplo.invalid/nfse#secao").expect("URL");
        assert_eq!(url.caminho, "/nfse");
    }

    #[test]
    fn identidade_nao_mostra_chave() {
        let identidade = Identidade::de_der(vec![vec![1, 2, 3]], vec![4, 5, 6]).expect("id");
        let debug = format!("{identidade:?}");
        assert!(debug.contains("oculta"));
        assert!(!debug.contains("4, 5, 6"));
    }

    #[test]
    fn opcoes_padrao_sao_utilitarias() {
        let opcoes = Opcoes::default();
        assert!(opcoes.tentativas >= 1);
        assert!(opcoes.timeout > Duration::ZERO);
        assert_eq!(opcoes.limite_resposta, LIMITE_PADRAO);
    }

    fn identidade_teste() -> Identidade {
        Identidade::de_der(vec![vec![1, 2, 3]], vec![4, 5, 6]).expect("id")
    }

    #[test]
    fn configuracao_invalida_e_recusada() {
        assert!(matches!(
            ClienteMtls::novo(identidade_teste(), &[], Opcoes::default()),
            Err(ErroTransporte::Configuracao(_))
        ));
        assert!(matches!(
            ClienteMtls::novo(
                identidade_teste(),
                &[vec![0]],
                Opcoes {
                    limite_resposta: 0,
                    ..Opcoes::default()
                }
            ),
            Err(ErroTransporte::Configuracao(_))
        ));
        assert!(matches!(
            ClienteMtls::novo(
                identidade_teste(),
                &[vec![0]],
                Opcoes {
                    tentativas: 0,
                    ..Opcoes::default()
                }
            ),
            Err(ErroTransporte::Configuracao(_))
        ));
    }

    #[test]
    fn store_explicito_nao_soma_o_conjunto_padrao() {
        const RAIZ_ICP_BRASIL: &[u8] = include_bytes!("../../raizes/icp-brasil-v12.der");
        let store = store_explicito(&[RAIZ_ICP_BRASIL.to_vec()]).expect("raiz DER válida");
        assert_eq!(store.roots.len(), 1, "só a raiz informada entra");
        assert!(
            raizes_padrao().total() > store.roots.len(),
            "conjunto padrão não pode ser misturado"
        );
    }

    fn erro_io_rustls(erro: rustls::Error) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, erro)
    }

    #[test]
    fn renegociacao_vem_do_tipo_do_rustls_e_nao_do_texto() {
        let erro = erro_io_rustls(rustls::Error::PeerMisbehaved(
            rustls::PeerMisbehaved::TooManyRenegotiationRequests,
        ));
        let resultado = classificar_falha_io(&erro, true);
        assert_eq!(resultado.classificacao, ClassificacaoSonda::Renegociacao);
        assert!(resultado.status_http.is_none());
        assert!(!resultado.sucesso());
    }

    #[test]
    fn alerta_de_certificado_vira_certificado_recusado() {
        for alerta in [
            rustls::AlertDescription::BadCertificate,
            rustls::AlertDescription::CertificateRequired,
            rustls::AlertDescription::CertificateRevoked,
            rustls::AlertDescription::CertificateExpired,
            rustls::AlertDescription::CertificateUnknown,
            rustls::AlertDescription::UnknownCA,
        ] {
            let erro = erro_io_rustls(rustls::Error::AlertReceived(alerta));
            assert_eq!(
                classificar_falha_io(&erro, false).classificacao,
                ClassificacaoSonda::CertificadoRecusado,
                "{alerta:?}"
            );
        }
    }

    #[test]
    fn outro_alerta_tls_vira_falha_tls_com_aviso_de_renegociacao() {
        let erro = erro_io_rustls(rustls::Error::AlertReceived(
            rustls::AlertDescription::HandshakeFailure,
        ));
        let resultado = classificar_falha_io(&erro, true);
        assert_eq!(resultado.classificacao, ClassificacaoSonda::FalhaTls);
        assert!(
            resultado.detalhe.contains("renegociação recusada"),
            "{}",
            resultado.detalhe
        );
    }

    #[test]
    fn tempo_esgotado_e_encerramento_caem_em_categorias_distintas() {
        let timeout = std::io::Error::new(std::io::ErrorKind::WouldBlock, "sem resposta");
        assert_eq!(
            classificar_falha_io(&timeout, true).classificacao,
            ClassificacaoSonda::FalhaDeRede
        );

        let encerrado = std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "fim");
        let resultado = classificar_falha_io(&encerrado, true);
        assert_eq!(resultado.classificacao, ClassificacaoSonda::FalhaTls);
        assert!(resultado.detalhe.contains("renegociação recusada"));
    }

    #[test]
    fn erro_de_conexao_vira_falha_de_rede() {
        for erro in [
            ErroTransporte::Dns {
                host: "exemplo.invalid".to_owned(),
            },
            ErroTransporte::Conexao {
                host: "127.0.0.1".to_owned(),
                porta: 9,
            },
            ErroTransporte::Timeout("conexão"),
        ] {
            assert_eq!(
                classificar_conexao(&erro).classificacao,
                ClassificacaoSonda::FalhaDeRede,
                "{erro:?}"
            );
        }
    }

    #[test]
    fn categorias_serializam_em_snake_case() {
        assert_eq!(ClassificacaoSonda::Ok.as_str(), "ok");
        assert_eq!(
            ClassificacaoSonda::CertificadoRecusado.as_str(),
            "certificado_recusado"
        );
        assert_eq!(ClassificacaoSonda::Renegociacao.as_str(), "renegociacao");
        assert_eq!(ClassificacaoSonda::FalhaTls.as_str(), "falha_tls");
        assert_eq!(ClassificacaoSonda::FalhaDeRede.as_str(), "falha_de_rede");
        assert_eq!(ResultadoSonda::ok(Some(404)).classificacao.as_str(), "ok");
    }

    #[test]
    fn identidade_vazia_e_recusada() {
        assert!(Identidade::de_der(Vec::new(), vec![1]).is_err());
        assert!(Identidade::de_der(vec![Vec::new()], vec![1]).is_err());
        assert!(Identidade::de_der(vec![vec![1]], Vec::new()).is_err());
    }

    #[test]
    fn validar_cabecalho_recusa_controles_e_permite_tab_e_espaco() {
        assert!(validar_cabecalho("application/json; charset=utf-8", "Content-Type").is_ok());
        assert!(validar_cabecalho("valor\tcom\ttab e espaco", "Accept").is_ok());
        assert!(validar_cabecalho("valor\x00nulo", "Accept").is_err());
        assert!(validar_cabecalho("valor\x1fcontrole", "Accept").is_err());
        assert!(validar_cabecalho("valor\x7fdel", "Accept").is_err());
        assert!(validar_cabecalho("linha\r\nX-Injected: 1", "Accept").is_err());
    }

    #[test]
    fn ler_resposta_recusa_content_length_conflitante_chunk_com_sinal_e_trailers_em_excesso() {
        use std::io::Cursor;

        let identicos = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok";
        let resp = ler_resposta(&mut Cursor::new(&identicos[..]), 1024, Metodo::Get)
            .expect("Content-Length repetido com mesmo valor é aceito");
        assert_eq!(resp.corpo, b"ok");

        let conflitantes = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok!";
        assert!(matches!(
            ler_resposta(&mut Cursor::new(&conflitantes[..]), 1024, Metodo::Get),
            Err(ErroTransporte::Protocolo(_))
        ));

        let chunk_sinal =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+1\r\na\r\n0\r\n\r\n";
        assert!(matches!(
            ler_resposta(&mut Cursor::new(&chunk_sinal[..]), 1024, Metodo::Get),
            Err(ErroTransporte::Protocolo(_))
        ));

        let mut com_100_trailers =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n".to_vec();
        for i in 0..100 {
            com_100_trailers.extend_from_slice(format!("X-T{i}: 1\r\n").as_bytes());
        }
        com_100_trailers.extend_from_slice(b"\r\n");
        let resp = ler_resposta(&mut Cursor::new(&com_100_trailers[..]), 65536, Metodo::Get)
            .expect("100 trailers dentro do limite");
        assert_eq!(resp.corpo, b"a");

        let mut com_101_trailers =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\n".to_vec();
        for i in 0..101 {
            com_101_trailers.extend_from_slice(format!("X-T{i}: 1\r\n").as_bytes());
        }
        com_101_trailers.extend_from_slice(b"\r\n");
        assert!(matches!(
            ler_resposta(&mut Cursor::new(&com_101_trailers[..]), 65536, Metodo::Get),
            Err(ErroTransporte::Protocolo(_))
        ));
    }

    #[test]
    fn proxy_parse_no_proxy_debug_e_connect_funcionam() {
        let proxy = ProxyHttp::parse("http://usuario:segredo123@proxy.local:3128/").expect("proxy");
        assert_eq!(proxy.host, "proxy.local");
        assert_eq!(proxy.porta, 3128);
        assert_eq!(
            proxy.autorizacao.as_deref().map(String::as_str),
            Some("Basic dXN1YXJpbzpzZWdyZWRvMTIz")
        );
        let dbg = format!("{proxy:?}");
        assert!(dbg.contains("proxy.local"));
        assert!(dbg.contains("3128"));
        assert!(dbg.contains("autenticado: true"));
        assert!(!dbg.contains("segredo123"));

        let sem_porta = ProxyHttp::parse("http://proxy.local").expect("sem porta");
        assert_eq!(sem_porta.porta, 80);
        assert!(sem_porta.autorizacao.is_none());

        let ipv6 = ProxyHttp::parse("http://[::1]:8080").expect("ipv6");
        assert_eq!(ipv6.host, "::1");
        assert_eq!(ipv6.porta, 8080);

        let ipv6_padrao = ProxyHttp::parse("http://[::1]").expect("ipv6 padrao");
        assert_eq!(ipv6_padrao.porta, 80);

        assert!(ProxyHttp::parse("https://proxy.local:3128").is_err());
        assert!(ProxyHttp::parse("http://proxy.local/caminho").is_err());
        assert!(ProxyHttp::parse("http://proxy.local?q=1").is_err());
        assert!(ProxyHttp::parse("http://proxy.local:0").is_err());
        assert!(ProxyHttp::parse("http://:3128").is_err());
        assert!(ProxyHttp::parse("http://user@").is_err());
        assert!(ProxyHttp::parse("http://[::1").is_err());
        assert!(ProxyHttp::parse("http://[::1]abc").is_err());
        assert!(ProxyHttp::parse("http://[::1]x8080").is_err());
        assert!(ProxyHttp::parse("http://proxy.local\r\n").is_err());
        assert!(ProxyHttp::parse("http://proxy local:3128").is_err());
        assert!(ProxyHttp::parse("http://").is_err());

        let regras = parse_no_proxy(" localhost, .gov.br , [::1]:443 , sefaz.sp.gov.br:443 , ");
        assert_eq!(
            regras,
            vec!["localhost", ".gov.br", "[::1]:443", "sefaz.sp.gov.br:443"]
        );
        assert!(host_em_no_proxy("localhost", &regras));
        assert!(host_em_no_proxy("LOCALHOST", &regras));
        assert!(host_em_no_proxy("adn.nfse.gov.br", &regras));
        assert!(host_em_no_proxy("gov.br", &regras));
        assert!(host_em_no_proxy("[::1]", &regras));
        assert!(!host_em_no_proxy("exemplo.invalid", &regras));
        assert!(!host_em_no_proxy("maliciosogov.br", &regras));
        assert!(host_em_no_proxy("qualquer.invalid", &["*".to_owned()]));
        assert!(!host_em_no_proxy(
            "a.invalid",
            &[".".to_owned(), " ".to_owned()]
        ));

        let url = Url::parse("https://sefaz.invalid:8443/ws").expect("url");
        let connect = String::from_utf8(montar_connect(&url, &proxy)).expect("utf8");
        assert!(connect.starts_with("CONNECT sefaz.invalid:8443 HTTP/1.1\r\n"));
        assert!(connect.contains("Host: sefaz.invalid:8443\r\n"));
        assert!(connect.contains("Proxy-Authorization: Basic dXN1YXJpbzpzZWdyZWRvMTIz\r\n"));
        assert!(connect.ends_with("\r\n\r\n"));

        let connect_sem_auth = String::from_utf8(montar_connect(&url, &sem_porta)).expect("utf8");
        assert!(!connect_sem_auth.contains("Proxy-Authorization"));

        let futuro = Instant::now() + Duration::from_secs(5);
        assert!(tempo_restante(futuro, "teste").is_ok());
        let passado = Instant::now() - Duration::from_secs(1);
        assert!(matches!(
            tempo_restante(passado, "teste"),
            Err(ErroTransporte::Timeout("teste"))
        ));

        assert_eq!(
            primeira_nao_vazia(&[Some("  ".to_owned()), Some(" http://p:80 ".to_owned())]),
            Some("http://p:80")
        );
        assert_eq!(primeira_nao_vazia(&[None, Some("".to_owned())]), None);

        let (p_ok, np_ok) = resolver_proxy_de(
            Some(" http://proxy.local:8080 "),
            Some("localhost, .gov.br"),
        )
        .expect("config");
        assert_eq!(p_ok.as_ref().map(|p| p.porta), Some(8080));
        assert_eq!(
            np_ok,
            Some(vec!["localhost".to_owned(), ".gov.br".to_owned()])
        );

        let (p_vazio, np_vazio) = resolver_proxy_de(Some("   "), Some(" , ")).expect("vazio");
        assert!(p_vazio.is_none());
        assert!(np_vazio.is_none());

        use std::io::Cursor;
        let ok_resp = b"HTTP/1.1 200 OK\r\n\r\n";
        assert!(ler_resposta_connect(&mut Cursor::new(&ok_resp[..]), ok_resp.len()).is_ok());
        assert!(ler_resposta_connect(&mut Cursor::new(&ok_resp[..]), ok_resp.len() - 1).is_err());
        assert!(ler_resposta_connect(&mut Cursor::new(b"HTTP/1.1 200 OK\r\n"), 64).is_err());
        assert!(
            ler_resposta_connect(&mut Cursor::new(b"HTTP/1.1 407 Denied\r\n\r\n"), 64).is_err()
        );
        assert!(ler_resposta_connect(&mut Cursor::new(b"LIXO\r\n\r\n"), 64).is_err());

        assert!(matches!(
            erro_conexao_tcp(
                "sefaz.invalid",
                443,
                Some(std::io::Error::new(std::io::ErrorKind::TimedOut, "timeout"))
            ),
            ErroTransporte::Timeout("conexão")
        ));
        assert!(matches!(
            erro_conexao_tcp(
                "sefaz.invalid",
                443,
                Some(std::io::Error::new(
                    std::io::ErrorKind::ConnectionRefused,
                    "recusada"
                ))
            ),
            ErroTransporte::Conexao { porta: 443, .. }
        ));
    }

    #[test]
    fn ler_resposta_descomprime_gzip_deflate_e_respeita_limite() {
        use flate2::Compression;
        use flate2::write::{GzEncoder, ZlibEncoder};
        use std::io::Cursor;

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"<ok>gzip</ok>").expect("gz write");
        let gz_bytes = gz.finish().expect("gz finish");
        let mut resp_gz = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            gz_bytes.len()
        )
        .into_bytes();
        resp_gz.extend_from_slice(&gz_bytes);
        let lida = ler_resposta(&mut Cursor::new(&resp_gz[..]), 1024, Metodo::Get).expect("gzip");
        assert_eq!(lida.corpo, b"<ok>gzip</ok>");

        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(b"<ok>deflate</ok>").expect("zl write");
        let zl_bytes = zl.finish().expect("zl finish");
        let mut resp_zl = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\n\r\n",
            zl_bytes.len()
        )
        .into_bytes();
        resp_zl.extend_from_slice(&zl_bytes);
        let lida_zl =
            ler_resposta(&mut Cursor::new(&resp_zl[..]), 1024, Metodo::Get).expect("deflate");
        assert_eq!(lida_zl.corpo, b"<ok>deflate</ok>");

        // Exatamente no limite é aceito; 1 byte acima é rejeitado
        let mut exato = GzEncoder::new(Vec::new(), Compression::default());
        exato.write_all(&[b'B'; 100]).expect("exato");
        let exato_bytes = exato.finish().expect("exato finish");
        let mut resp_exato = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip\r\nContent-Length: {}\r\n\r\n",
            exato_bytes.len()
        )
        .into_bytes();
        resp_exato.extend_from_slice(&exato_bytes);
        assert_eq!(
            ler_resposta(&mut Cursor::new(&resp_exato[..]), 100, Metodo::Get)
                .expect("limite exato")
                .corpo
                .len(),
            100
        );

        let mut bomba = GzEncoder::new(Vec::new(), Compression::default());
        bomba.write_all(&[b'A'; 101]).expect("bomba");
        let bomba_bytes = bomba.finish().expect("bomba finish");
        let mut resp_bomba = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: x-gzip\r\nContent-Length: {}\r\n\r\n",
            bomba_bytes.len()
        )
        .into_bytes();
        resp_bomba.extend_from_slice(&bomba_bytes);
        assert!(matches!(
            ler_resposta(&mut Cursor::new(&resp_bomba[..]), 100, Metodo::Get),
            Err(ErroTransporte::RespostaGrande { limite: 100 })
        ));

        let resp_br = b"HTTP/1.1 200 OK\r\nContent-Encoding: br\r\nContent-Length: 2\r\n\r\nab";
        assert!(matches!(
            ler_resposta(&mut Cursor::new(&resp_br[..]), 1024, Metodo::Get),
            Err(ErroTransporte::Protocolo(_))
        ));

        let resp_id =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: identity\r\nContent-Length: 2\r\n\r\nok";
        let lida_id =
            ler_resposta(&mut Cursor::new(&resp_id[..]), 1024, Metodo::Get).expect("identity");
        assert_eq!(lida_id.corpo, b"ok");

        let resp_corrupta =
            b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\nxxxx";
        assert!(matches!(
            ler_resposta(&mut Cursor::new(&resp_corrupta[..]), 1024, Metodo::Get),
            Err(ErroTransporte::Protocolo(_))
        ));
    }
}
