//! Bootstrap único de ambiente para CLI, MCP e Python.
//!
//! Resolve diretório de dados, cofre, journal, KEK, raízes de confiança,
//! executor e o relógio fiscal seguro. A precedência é sempre: argumento
//! explícito, variável de ambiente, configuração criada por `init` (diretório
//! padrão e chaveiro do sistema), erro.

#[cfg(any(debug_assertions, feature = "replay"))]
use std::collections::VecDeque;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
#[cfg(any(debug_assertions, feature = "replay"))]
use std::sync::Mutex;
use std::time::SystemTime;

#[cfg(any(debug_assertions, feature = "replay"))]
use serde_json::Value;
use thiserror::Error;
use zeroize::Zeroizing;

use crate::cert::CertificadoA1;
use crate::erro::ErroEmissor;
use crate::journal::Journal;
use crate::nfse::{DataHoraFiscal, ErroNfse, Executor};
use crate::transport::{
    ClienteMtls, ErroTransporte, Identidade, Opcoes as OpcoesTransporte, SondaMtls,
};
#[cfg(any(debug_assertions, feature = "replay"))]
use crate::transport::{ErroEnvio, Requisicao, Resposta};
use crate::types::{Cnpj, TpAmb};
use crate::vault::{
    ChaveMestra, Chaveiro, Cofre, ErroCofre, SERVICO_CHAVEIRO, SystemChaveiro, TAMANHO_CHAVE,
    decodificar_kek_hex,
};

/// Falha ao resolver ou inicializar o ambiente local.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum ErroBootstrap {
    /// O cofre ainda não foi inicializado no caminho resolvido.
    #[error("cofre ausente em {0}: rode carimbar init")]
    CofreAusente(PathBuf),
    /// Não foi possível determinar o diretório de dados do sistema.
    #[error("não foi possível resolver o diretório de dados: {0}")]
    DiretorioDados(String),
    /// Falha ao resolver ou criar um caminho.
    #[error("caminho inválido: {0}")]
    Caminho(String),
    /// A KEK informada é inválida.
    #[error("{0}")]
    Kek(String),
    /// A KEK não está disponível no ambiente.
    #[error(
        "KEK ausente: rode carimbar init ou defina CARIMBAR_KEK com 64 caracteres hexadecimais"
    )]
    KekAusente,
    /// O chaveiro do sistema não pôde ser acessado.
    #[error(
        "chaveiro do sistema indisponível: {0}; defina CARIMBAR_KEK com 64 caracteres hexadecimais"
    )]
    Chaveiro(String),
    /// O chaveiro não tem entrada para o cofre resolvido.
    #[error(
        "KEK de {0} não encontrada no chaveiro: defina CARIMBAR_KEK com 64 caracteres hexadecimais"
    )]
    ChaveSemEntrada(PathBuf),
    /// O chaveiro já tem entrada para um cofre que não existe no caminho.
    #[error(
        "já existe KEK no chaveiro para o cofre ausente {0}: a entrada existente não foi sobrescrita nem apagada"
    )]
    ChaveJaExistente(PathBuf),
    /// Falha ao gerar entropia para a KEK.
    #[error("gerador aleatório indisponível: {0}")]
    Aleatorio(String),
    /// Respostas simuladas inválidas.
    #[cfg(any(debug_assertions, feature = "replay"))]
    #[error("{0}")]
    Replay(String),
    /// Falha no cofre.
    #[error(transparent)]
    Cofre(#[from] ErroCofre),
    /// Falha no journal ou na fachada.
    #[error(transparent)]
    Journal(#[from] ErroEmissor),
    /// Falha no transporte.
    #[error(transparent)]
    Transporte(#[from] ErroTransporte),
    /// Falha na camada NFS-e.
    #[error(transparent)]
    Nfse(#[from] ErroNfse),
    /// O diagnóstico não pôde montar a identidade mTLS.
    #[error("transporte mTLS do diagnóstico indisponível: {0}")]
    Diagnostico(String),
}

/// Variáveis de ambiente relevantes ao bootstrap, capturadas em um snapshot.
#[derive(Clone, Default)]
pub struct AmbienteVars {
    /// `CARIMBAR_COFRE`.
    pub carimbar_cofre: Option<PathBuf>,
    /// `CARIMBAR_JOURNAL`.
    pub carimbar_journal: Option<PathBuf>,
    /// `CARIMBAR_KEK`.
    pub carimbar_kek: Option<Zeroizing<String>>,
    /// `CARIMBAR_RAIZES`.
    pub carimbar_raizes: Option<PathBuf>,
    /// `XDG_DATA_HOME`.
    pub xdg_data_home: Option<PathBuf>,
    /// `HOME`.
    pub home: Option<PathBuf>,
    /// `APPDATA`.
    pub appdata: Option<PathBuf>,
}

impl AmbienteVars {
    /// Lê o snapshot do processo atual.
    ///
    /// `CARIMBAR_COFRE`, `CARIMBAR_JOURNAL` e as demais variáveis de caminho
    /// definidas e vazias contam como ausentes. Já `CARIMBAR_KEK` definida e
    /// vazia é KEK inválida: a resolução falha de forma explícita, sem cair no
    /// chaveiro do sistema.
    pub fn do_processo() -> Self {
        Self {
            carimbar_cofre: std::env::var_os("CARIMBAR_COFRE")
                .map(PathBuf::from)
                .filter(|caminho| !caminho.as_os_str().is_empty()),
            carimbar_journal: std::env::var_os("CARIMBAR_JOURNAL")
                .map(PathBuf::from)
                .filter(|caminho| !caminho.as_os_str().is_empty()),
            carimbar_kek: std::env::var("CARIMBAR_KEK").ok().map(Zeroizing::new),
            carimbar_raizes: std::env::var_os("CARIMBAR_RAIZES")
                .map(PathBuf::from)
                .filter(|caminho| !caminho.as_os_str().is_empty()),
            xdg_data_home: std::env::var_os("XDG_DATA_HOME")
                .map(PathBuf::from)
                .filter(|caminho| !caminho.as_os_str().is_empty()),
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|caminho| !caminho.as_os_str().is_empty()),
            appdata: std::env::var_os("APPDATA")
                .map(PathBuf::from)
                .filter(|caminho| !caminho.as_os_str().is_empty()),
        }
    }
}

impl fmt::Debug for AmbienteVars {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AmbienteVars")
            .field("carimbar_cofre", &self.carimbar_cofre)
            .field("carimbar_journal", &self.carimbar_journal)
            .field(
                "carimbar_kek",
                &self.carimbar_kek.as_ref().map(|_| "<oculta>"),
            )
            .field("carimbar_raizes", &self.carimbar_raizes)
            .field("xdg_data_home", &self.xdg_data_home)
            .field("home", &self.home)
            .field("appdata", &self.appdata)
            .finish()
    }
}

/// Opções explícitas recebidas de CLI, MCP ou Python.
#[derive(Default)]
pub struct Opcoes {
    /// Caminho explícito do cofre.
    pub cofre: Option<PathBuf>,
    /// Caminho explícito do journal.
    pub journal: Option<PathBuf>,
    /// KEK explícita já decodificada.
    pub kek: Option<Zeroizing<[u8; TAMANHO_CHAVE]>>,
    /// Diretório explícito de raízes DER.
    pub raizes: Option<PathBuf>,
    /// Identificador explícito do certificado.
    pub certificado: Option<String>,
    /// Arquivo de respostas simuladas.
    #[cfg(any(debug_assertions, feature = "replay"))]
    pub replay: Option<PathBuf>,
}

impl Opcoes {
    /// Define a KEK explícita já decodificada.
    pub fn com_kek(mut self, chave: [u8; TAMANHO_CHAVE]) -> Self {
        self.kek = Some(Zeroizing::new(chave));
        self
    }
}

impl fmt::Debug for Opcoes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Opcoes");
        debug
            .field("cofre", &self.cofre)
            .field("journal", &self.journal)
            .field("kek", &self.kek.as_ref().map(|_| "<oculta>"))
            .field("raizes", &self.raizes)
            .field("certificado", &self.certificado);
        #[cfg(any(debug_assertions, feature = "replay"))]
        debug.field("replay", &self.replay);
        debug.finish()
    }
}

/// Resultado da inicialização do ambiente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inicializacao {
    /// Caminho do cofre criado ou reaberto.
    pub cofre: PathBuf,
    /// Caminho do journal criado ou reaberto.
    pub journal: PathBuf,
    /// `true` quando o cofre foi criado nesta chamada.
    pub criado: bool,
}

static CHAVEIRO_SISTEMA: SystemChaveiro = SystemChaveiro;

/// Contexto único de bootstrap.
pub struct Bootstrap<'a> {
    opcoes: Opcoes,
    ambiente: AmbienteVars,
    chaveiro: &'a dyn Chaveiro,
    relogio: Option<SystemTime>,
}

impl Bootstrap<'static> {
    /// Cria o contexto com o ambiente e o chaveiro do sistema.
    pub fn sistema(opcoes: Opcoes) -> Self {
        Self::novo(opcoes, AmbienteVars::do_processo(), &CHAVEIRO_SISTEMA)
    }
}

impl<'a> Bootstrap<'a> {
    /// Cria o contexto com opções, variáveis e chaveiro injetados.
    pub fn novo(opcoes: Opcoes, ambiente: AmbienteVars, chaveiro: &'a dyn Chaveiro) -> Self {
        Self {
            opcoes,
            ambiente,
            chaveiro,
            relogio: None,
        }
    }

    /// Fixa o relógio usado nas operações fiscais.
    pub fn com_relogio(mut self, instante: SystemTime) -> Self {
        self.relogio = Some(instante);
        self
    }

    /// Caminho resolvido do cofre.
    pub fn resolver_cofre(&self) -> Result<PathBuf, ErroBootstrap> {
        if let Some(caminho) = self
            .opcoes
            .cofre
            .as_ref()
            .filter(|caminho| !caminho.as_os_str().is_empty())
        {
            return Ok(caminho.clone());
        }
        if let Some(caminho) = &self.ambiente.carimbar_cofre {
            return Ok(caminho.clone());
        }
        Ok(diretorio_dados(&self.ambiente)?.join("cofre.db"))
    }

    /// Caminho resolvido do journal.
    pub fn resolver_journal(&self) -> Result<PathBuf, ErroBootstrap> {
        if let Some(caminho) = self
            .opcoes
            .journal
            .as_ref()
            .filter(|caminho| !caminho.as_os_str().is_empty())
        {
            return Ok(caminho.clone());
        }
        if let Some(caminho) = &self.ambiente.carimbar_journal {
            return Ok(caminho.clone());
        }
        Ok(diretorio_dados(&self.ambiente)?.join("journal.db"))
    }

    /// Diretório explícito de raízes, quando houver; `None` usa as raízes
    /// padrão embutidas.
    pub fn resolver_raizes(&self) -> Result<Option<PathBuf>, ErroBootstrap> {
        if let Some(caminho) = self
            .opcoes
            .raizes
            .as_ref()
            .filter(|caminho| !caminho.as_os_str().is_empty())
        {
            return Ok(Some(caminho.clone()));
        }
        if let Some(caminho) = &self.ambiente.carimbar_raizes {
            return Ok(Some(caminho.clone()));
        }
        Ok(None)
    }

    /// KEK resolvida: explícita, `CARIMBAR_KEK` ou chaveiro do sistema.
    pub fn resolver_kek(
        &self,
        cofre: &Path,
    ) -> Result<Zeroizing<[u8; TAMANHO_CHAVE]>, ErroBootstrap> {
        if let Some(kek) = &self.opcoes.kek {
            return Ok(kek.clone());
        }
        if let Some(texto) = &self.ambiente.carimbar_kek {
            return decodificar_kek_hex(texto)
                .map_err(|erro| ErroBootstrap::Kek(format!("CARIMBAR_KEK: {erro}")));
        }
        let conta = conta_chaveiro(cofre)?;
        match self.chaveiro.obter(SERVICO_CHAVEIRO, &conta) {
            Ok(Some(kek)) => Ok(kek),
            Ok(None) => Err(ErroBootstrap::ChaveSemEntrada(cofre.to_path_buf())),
            Err(erro) => Err(ErroBootstrap::Chaveiro(erro.to_string())),
        }
    }

    /// Abre o cofre existente sem nunca criar arquivo vazio.
    pub fn abrir_cofre(&self) -> Result<Cofre, ErroBootstrap> {
        let caminho = self.resolver_cofre()?;
        if !caminho.is_file() {
            return Err(ErroBootstrap::CofreAusente(caminho));
        }
        let kek = self.resolver_kek(&caminho)?;
        Ok(Cofre::abrir(
            &caminho,
            Box::new(ChaveMestra::de_bytes(*kek)),
        )?)
    }

    /// Abre ou cria o journal resolvido.
    pub fn abrir_journal(&self) -> Result<Journal, ErroBootstrap> {
        let caminho = self.resolver_journal()?;
        criar_diretorio_pai(&caminho)?;
        Ok(Journal::abrir(&caminho)?)
    }

    /// Abre o journal existente somente para leitura, sem criar arquivo.
    pub fn abrir_journal_leitura(&self) -> Result<Journal, ErroBootstrap> {
        let caminho = self.resolver_journal()?;
        if !caminho.is_file() {
            return Err(ErroBootstrap::Journal(ErroEmissor::Journal(format!(
                "journal ausente em {}: rode carimbar init",
                caminho.display()
            ))));
        }
        Ok(Journal::abrir_leitura(&caminho)?)
    }

    /// Resolve o ambiente da empresa para diagnóstico sem criar o journal.
    ///
    /// Quando o arquivo do journal não existe, assume homologação (ambiente
    /// inicial). Quando o journal existe mas não pôde ser aberto ou lido,
    /// devolve erro de ambiente indeterminado para impedir sondas no alvo errado.
    pub fn ambiente_para_diagnostico(
        &self,
        journal: Result<&Journal, &str>,
        empresa: &Cnpj,
    ) -> (TpAmb, Option<String>) {
        match journal {
            Ok(journal) => match journal.ambiente_empresa(empresa) {
                Ok(ambiente) => (ambiente, None),
                Err(ErroEmissor::EmpresaNaoEncontrada(_)) => (TpAmb::Homologacao, None),
                Err(erro) => (TpAmb::Producao, Some(erro.to_string())),
            },
            Err(motivo) => {
                let ausente = self.resolver_journal().is_ok_and(|caminho| {
                    matches!(
                        fs::symlink_metadata(&caminho),
                        Err(erro) if erro.kind() == std::io::ErrorKind::NotFound
                    )
                });
                if ausente {
                    (TpAmb::Homologacao, None)
                } else {
                    (TpAmb::Producao, Some(motivo.to_owned()))
                }
            }
        }
    }

    /// Inicializa diretório de dados, cofre e journal de forma idempotente.
    pub fn inicializar(&self) -> Result<Inicializacao, ErroBootstrap> {
        let cofre = self.resolver_cofre()?;
        let journal = self.resolver_journal()?;
        if cofre.exists() {
            let kek = self.resolver_kek(&cofre)?;
            let _cofre = Cofre::abrir(&cofre, Box::new(ChaveMestra::de_bytes(*kek)))?;
            criar_diretorio_pai(&journal)?;
            let _journal = Journal::abrir(&journal)?;
            return Ok(Inicializacao {
                cofre,
                journal,
                criado: false,
            });
        }

        let (kek, gravada_no_chaveiro, conta) = if let Some(kek) = &self.opcoes.kek {
            (kek.clone(), false, None)
        } else if let Some(texto) = &self.ambiente.carimbar_kek {
            (
                decodificar_kek_hex(texto)
                    .map_err(|erro| ErroBootstrap::Kek(format!("CARIMBAR_KEK: {erro}")))?,
                false,
                None,
            )
        } else {
            let conta = conta_chaveiro(&cofre)?;
            match self.chaveiro.obter(SERVICO_CHAVEIRO, &conta) {
                Ok(None) => {}
                Ok(Some(_)) => return Err(ErroBootstrap::ChaveJaExistente(cofre)),
                Err(erro) => return Err(ErroBootstrap::Chaveiro(erro.to_string())),
            }
            let kek = gerar_kek()?;
            self.chaveiro
                .gravar(SERVICO_CHAVEIRO, &conta, &kek)
                .map_err(|erro| ErroBootstrap::Chaveiro(erro.to_string()))?;
            (kek, true, Some(conta))
        };

        let criacao = (|| -> Result<(), ErroBootstrap> {
            criar_diretorio_pai(&cofre)?;
            criar_diretorio_pai(&journal)?;
            let _cofre = Cofre::criar(&cofre, Box::new(ChaveMestra::de_bytes(*kek)))?;
            let _journal = Journal::abrir(&journal)?;
            Ok(())
        })();
        if let Err(erro) = criacao {
            if gravada_no_chaveiro && let Some(conta) = &conta {
                let _ = self.chaveiro.remover(SERVICO_CHAVEIRO, conta);
            }
            if !matches!(erro, ErroBootstrap::Cofre(ErroCofre::CofreJaExiste)) {
                let _ = fs::remove_file(&cofre);
                let mut wal = cofre.as_os_str().to_os_string();
                wal.push("-wal");
                let _ = fs::remove_file(&wal);
                let mut shm = cofre.as_os_str().to_os_string();
                shm.push("-shm");
                let _ = fs::remove_file(&shm);
            }
            return Err(erro);
        }

        Ok(Inicializacao {
            cofre,
            journal,
            criado: true,
        })
    }

    /// Cria o executor de transporte ou de replay configurado.
    pub fn criar_executor(
        &self,
        cofre: &Cofre,
        empresa: &Cnpj,
        certificado_id: &str,
    ) -> Result<Box<dyn Executor>, ErroBootstrap> {
        #[cfg(any(debug_assertions, feature = "replay"))]
        if let Some(caminho) = &self.opcoes.replay {
            return Ok(Box::new(ExecutorReplay::de_arquivo(caminho)?));
        }
        Ok(Box::new(self.cliente_mtls(
            cofre,
            empresa,
            certificado_id,
        )?))
    }

    /// Cria o executor do diagnóstico, aceitando cofre ou certificado ausentes.
    ///
    /// Com replay configurado, devolve o executor simulado mesmo sem
    /// certificado; sem replay, monta o cliente mTLS a partir do certificado
    /// aberto em modo de diagnóstico.
    pub fn criar_executor_diagnostico(
        &self,
        cofre: Option<&Cofre>,
        empresa: &Cnpj,
        certificado_id: Option<&str>,
    ) -> Result<Box<dyn Executor>, ErroBootstrap> {
        #[cfg(any(debug_assertions, feature = "replay"))]
        if let Some(caminho) = &self.opcoes.replay {
            return Ok(Box::new(ExecutorReplay::de_arquivo(caminho)?));
        }
        Ok(Box::new(self.cliente_mtls_diagnostico(
            cofre,
            empresa,
            certificado_id,
        )?))
    }

    /// Cria a sonda mTLS do diagnóstico, sempre com o transporte real.
    ///
    /// O replay não vale aqui por escolha: o diagnóstico precisa medir a
    /// conexão TLS de verdade, e a sonda só lê. O certificado é aberto em modo
    /// de diagnóstico, sem recusar expiração ou titular divergente.
    pub fn criar_sonda(
        &self,
        cofre: &Cofre,
        empresa: &Cnpj,
        certificado_id: &str,
    ) -> Result<Box<dyn SondaMtls>, ErroBootstrap> {
        Ok(Box::new(self.cliente_mtls_diagnostico(
            Some(cofre),
            empresa,
            Some(certificado_id),
        )?))
    }

    /// Cria a sonda mTLS do diagnóstico com campos opcionais.
    pub fn criar_sonda_diagnostico(
        &self,
        cofre: Option<&Cofre>,
        empresa: &Cnpj,
        certificado_id: Option<&str>,
    ) -> Result<Box<dyn SondaMtls>, ErroBootstrap> {
        Ok(Box::new(self.cliente_mtls_diagnostico(
            cofre,
            empresa,
            certificado_id,
        )?))
    }

    fn cliente_mtls(
        &self,
        cofre: &Cofre,
        empresa: &Cnpj,
        certificado_id: &str,
    ) -> Result<ClienteMtls, ErroBootstrap> {
        let certificado = cofre.certificado(empresa, certificado_id)?;
        self.cliente_mtls_com_certificado(&certificado)
    }

    fn cliente_mtls_diagnostico(
        &self,
        cofre: Option<&Cofre>,
        empresa: &Cnpj,
        certificado_id: Option<&str>,
    ) -> Result<ClienteMtls, ErroBootstrap> {
        let cofre =
            cofre.ok_or_else(|| ErroBootstrap::Diagnostico("cofre indisponível".to_owned()))?;
        let certificado_id = certificado_id.ok_or_else(|| {
            ErroBootstrap::Diagnostico("certificado não resolvido no cofre".to_owned())
        })?;
        let certificado = cofre.certificado_para_diagnostico(empresa, certificado_id)?;
        self.cliente_mtls_com_certificado(&certificado)
    }

    fn cliente_mtls_com_certificado(
        &self,
        certificado: &CertificadoA1,
    ) -> Result<ClienteMtls, ErroBootstrap> {
        let identidade = Identidade::do_a1(certificado)?;
        let opcoes = OpcoesTransporte::default();
        let cliente = match self.resolver_raizes()? {
            Some(diretorio) => ClienteMtls::com_diretorio_raizes(identidade, &diretorio, opcoes)?,
            None => ClienteMtls::com_raizes_padrao(identidade, opcoes)?,
        };
        Ok(cliente.com_proxy_do_ambiente()?)
    }

    /// Relógio fiscal seguro, respeitando o relógio injetado.
    pub fn agora_fiscal(&self) -> Result<DataHoraFiscal, ErroBootstrap> {
        match self.relogio {
            Some(instante) => agora_fiscal_em(instante),
            None => agora_fiscal(),
        }
    }

    /// Identificador explícito do certificado, quando configurado.
    pub fn certificado(&self) -> Option<&str> {
        self.opcoes.certificado.as_deref()
    }

    /// Caminho de replay configurado, quando houver.
    #[cfg(any(debug_assertions, feature = "replay"))]
    pub fn replay(&self) -> Option<&Path> {
        self.opcoes.replay.as_deref()
    }
}

/// Resolve o diretório de dados padrão da plataforma.
pub fn diretorio_dados(ambiente: &AmbienteVars) -> Result<PathBuf, ErroBootstrap> {
    diretorio_dados_plataforma(ambiente)
}

#[cfg(target_os = "windows")]
fn diretorio_dados_plataforma(ambiente: &AmbienteVars) -> Result<PathBuf, ErroBootstrap> {
    ambiente
        .appdata
        .as_ref()
        .map(|caminho| caminho.join("carimbar"))
        .ok_or_else(|| ErroBootstrap::DiretorioDados("defina APPDATA".to_owned()))
}

#[cfg(target_os = "macos")]
fn diretorio_dados_plataforma(ambiente: &AmbienteVars) -> Result<PathBuf, ErroBootstrap> {
    ambiente
        .home
        .as_ref()
        .map(|caminho| caminho.join("Library/Application Support/carimbar"))
        .ok_or_else(|| ErroBootstrap::DiretorioDados("defina HOME".to_owned()))
}

#[cfg(not(any(target_os = "windows", target_os = "macos")))]
fn diretorio_dados_plataforma(ambiente: &AmbienteVars) -> Result<PathBuf, ErroBootstrap> {
    if let Some(xdg) = &ambiente.xdg_data_home
        && !xdg.as_os_str().is_empty()
    {
        return Ok(xdg.join("carimbar"));
    }
    ambiente
        .home
        .as_ref()
        .map(|caminho| caminho.join(".local/share/carimbar"))
        .ok_or_else(|| ErroBootstrap::DiretorioDados("defina XDG_DATA_HOME ou HOME".to_owned()))
}

/// Caminho absoluto do cofre usado como conta no chaveiro.
pub fn conta_chaveiro(cofre: &Path) -> Result<String, ErroBootstrap> {
    let absoluto = std::path::absolute(cofre).map_err(|erro| {
        ErroBootstrap::Caminho(format!(
            "não foi possível absolutizar {}: {erro}",
            cofre.display()
        ))
    })?;
    absoluto.into_os_string().into_string().map_err(|_| {
        ErroBootstrap::Caminho(format!("caminho do cofre não é UTF-8: {}", cofre.display()))
    })
}

/// Decodifica uma KEK hexadecimal de 32 bytes, aceitando prefixo `0x`.
pub fn kek_de_hex(texto: &str) -> Result<Zeroizing<[u8; TAMANHO_CHAVE]>, ErroBootstrap> {
    decodificar_kek_hex(texto).map_err(ErroBootstrap::Kek)
}

/// Relógio fiscal seguro atual: 60 segundos atrás, em `-03:00`.
pub fn agora_fiscal() -> Result<DataHoraFiscal, ErroBootstrap> {
    DataHoraFiscal::agora().map_err(ErroBootstrap::Nfse)
}

/// Relógio fiscal seguro para um instante injetado.
pub fn agora_fiscal_em(instante: SystemTime) -> Result<DataHoraFiscal, ErroBootstrap> {
    DataHoraFiscal::fiscal_em(instante).map_err(ErroBootstrap::Nfse)
}

/// Gera `dhEmi` seguro para um instante injetado.
pub fn dh_emi_em(instante: SystemTime) -> Result<DataHoraFiscal, ErroBootstrap> {
    agora_fiscal_em(instante)
}

/// Formata um instante em UTC no padrão aceito pela CLI.
pub fn formatar_tempo(instante: SystemTime) -> String {
    DataHoraFiscal::formatar_utc(instante).unwrap_or_default()
}

fn gerar_kek() -> Result<Zeroizing<[u8; TAMANHO_CHAVE]>, ErroBootstrap> {
    let mut chave = Zeroizing::new([0_u8; TAMANHO_CHAVE]);
    getrandom::fill(&mut chave[..]).map_err(|erro| ErroBootstrap::Aleatorio(erro.to_string()))?;
    Ok(chave)
}

fn criar_diretorio_pai(caminho: &Path) -> Result<(), ErroBootstrap> {
    if let Some(pai) = caminho.parent().filter(|pai| !pai.as_os_str().is_empty()) {
        fs::create_dir_all(pai).map_err(|erro| {
            ErroBootstrap::Caminho(format!("não foi possível criar {}: {erro}", pai.display()))
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(pai, fs::Permissions::from_mode(0o700));
        }
    }
    Ok(())
}

#[cfg(any(debug_assertions, feature = "replay"))]
#[derive(Debug, Clone)]
struct RespostaReplay {
    url_contem: Option<String>,
    status: u16,
    corpo: String,
}

/// Executor de respostas simuladas para testes de protocolo.
#[cfg(any(debug_assertions, feature = "replay"))]
#[derive(Debug)]
pub struct ExecutorReplay {
    respostas: Mutex<VecDeque<RespostaReplay>>,
}

#[cfg(any(debug_assertions, feature = "replay"))]
impl ExecutorReplay {
    /// Lê o arquivo `{"respostas":[{"url_contem":"/nfse","status":201,"corpo":"..."}]}`.
    pub fn de_arquivo(caminho: impl AsRef<Path>) -> Result<Self, ErroBootstrap> {
        let texto = fs::read_to_string(caminho.as_ref()).map_err(|erro| {
            ErroBootstrap::Replay(format!("replay: não foi possível ler: {erro}"))
        })?;
        let valor: Value = serde_json::from_str(&texto)
            .map_err(|erro| ErroBootstrap::Replay(format!("replay: JSON: {erro}")))?;
        let lista = valor
            .get("respostas")
            .and_then(Value::as_array)
            .ok_or_else(|| ErroBootstrap::Replay("replay: campo respostas ausente".to_owned()))?;
        let mut respostas = VecDeque::new();
        for item in lista {
            let objeto = item
                .as_object()
                .ok_or_else(|| ErroBootstrap::Replay("replay: resposta não é objeto".to_owned()))?;
            let status = objeto
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|valor| u16::try_from(valor).ok())
                .ok_or_else(|| ErroBootstrap::Replay("replay: status inválido".to_owned()))?;
            let corpo = objeto
                .get("corpo")
                .and_then(Value::as_str)
                .ok_or_else(|| ErroBootstrap::Replay("replay: corpo ausente".to_owned()))?
                .to_owned();
            respostas.push_back(RespostaReplay {
                url_contem: objeto
                    .get("url_contem")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                status,
                corpo,
            });
        }
        Ok(Self {
            respostas: Mutex::new(respostas),
        })
    }
}

#[cfg(any(debug_assertions, feature = "replay"))]
impl Executor for ExecutorReplay {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        let mut respostas = self.respostas.lock().expect("replay");
        let indice = respostas.iter().position(|resposta| {
            resposta
                .url_contem
                .as_deref()
                .is_none_or(|trecho| requisicao.url.contains(trecho))
        });
        let Some(indice) = indice else {
            return Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Configuracao(
                format!("replay sem resposta para {}", requisicao.url),
            )));
        };
        let resposta = respostas.remove(indice).expect("resposta encontrada");
        Ok(Resposta {
            status: resposta.status,
            cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
            corpo: resposta.corpo.into_bytes(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vault::ChaveiroMemoria;

    fn bootstrap_com_journal(journal: PathBuf) -> Bootstrap<'static> {
        let chaveiro: &'static ChaveiroMemoria = Box::leak(Box::new(ChaveiroMemoria::default()));
        Bootstrap::novo(
            Opcoes {
                journal: Some(journal),
                ..Opcoes::default()
            },
            AmbienteVars::default(),
            chaveiro,
        )
    }

    #[test]
    fn ambiente_para_diagnostico_distingue_journal_ausente_de_corrompido_e_ilegivel() {
        let dir = std::env::temp_dir().join(format!("bootstrap-diag-amb-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        let empresa = Cnpj::parse("00000001000136").expect("cnpj");

        // 1. Journal ausente -> homologação sem falha
        let ausente = dir.join("nao-existe.db");
        let b_ausente = bootstrap_com_journal(ausente);
        let err_ausente = b_ausente.abrir_journal_leitura().expect_err("ausente");
        assert_eq!(
            b_ausente.ambiente_para_diagnostico(Err(&err_ausente.to_string()), &empresa),
            (TpAmb::Homologacao, None)
        );

        // 2. Journal existente e corrompido -> ambiente indeterminado (falha)
        let corrompido = dir.join("corrompido.db");
        fs::write(&corrompido, b"nao-e-sqlite-valido").expect("write");
        let b_corrompido = bootstrap_com_journal(corrompido);
        let err_corrompido = b_corrompido
            .abrir_journal_leitura()
            .expect_err("corrompido");
        let (amb, falha) =
            b_corrompido.ambiente_para_diagnostico(Err(&err_corrompido.to_string()), &empresa);
        assert_eq!(amb, TpAmb::Producao);
        assert!(falha.is_some(), "esperava falha de ambiente");

        // 3. Journal válido: empresa ausente -> homologação; cadastrada -> ambiente dela
        let valido = dir.join("valido.db");
        let b_valido = bootstrap_com_journal(valido.clone());
        {
            let j = Journal::abrir(&valido).expect("abre");
            assert_eq!(
                b_valido.ambiente_para_diagnostico(Ok(&j), &empresa),
                (TpAmb::Homologacao, None)
            );
            j.garantir_empresa(&empresa).expect("empresa");
            j.promover_empresa(&empresa, "a1").expect("promove");
            assert_eq!(
                b_valido.ambiente_para_diagnostico(Ok(&j), &empresa),
                (TpAmb::Producao, None)
            );
        }

        // 4. Journal aberto mas tabela empresas ilegível -> falha
        let vazio = dir.join("vazio.db");
        fs::write(&vazio, b"").expect("vazio");
        let b_vazio = bootstrap_com_journal(vazio);
        let j_vazio = b_vazio.abrir_journal_leitura().expect("abre vazio");
        let (amb_v, falha_v) = b_vazio.ambiente_para_diagnostico(Ok(&j_vazio), &empresa);
        assert_eq!(amb_v, TpAmb::Producao);
        assert!(falha_v.is_some());

        let _ = fs::remove_dir_all(&dir);
    }
}
