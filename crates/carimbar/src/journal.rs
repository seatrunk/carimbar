//! Journal local de operações fiscais e estado de produção por empresa.
//!
//! O journal é um SQLite separado do cofre. Ele guarda apenas XML fiscal,
//! identificadores públicos, hash de conteúdo e estado da operação; nenhum
//! segredo, certificado ou senha.
//!
//! A idempotência é garantida por uma chave única composta de empresa,
//! ambiente, tipo e identificador da operação. O hash do conteúdo detecta o
//! reuso da mesma chave com dados divergentes. O envio é reivindicado por um
//! `UPDATE` atômico antes da chamada de rede, para que duas instâncias não
//! enviem a mesma operação.

use crate::erro::ErroEmissor;
use crate::nfse::{ChaveNfse, DocumentoDistribuido, InscricaoFederal};
use crate::types::{Cnpj, TpAmb};
use crate::xml::Documento;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const TAMANHO_PREFIXO_CANCELAMENTO_NFSE: usize = 59;
const TAMANHO_PREFIXO_CANCELAMENTO_NFE: usize = 52;
pub(crate) const SEQUENCIA_CANCELAMENTO: u16 = 1;

/// Tipo de operação persistida.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipoOperacao {
    /// Emissão de NFS-e a partir de uma DPS.
    EmitirNfse,
    /// Cancelamento de NFS-e.
    CancelarNfse,
    /// Emissão de NF-e.
    EmitirNfe,
    /// Cancelamento de NF-e.
    CancelarNfe,
    /// Carta de correção da NF-e.
    CceNfe,
    /// Inutilização de numeração da NF-e.
    InutilizarNfe,
}

impl TipoOperacao {
    /// Texto estável no banco.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::EmitirNfse => "nfse:emitir",
            Self::CancelarNfse => "nfse:cancelar",
            Self::EmitirNfe => "nfe:emitir",
            Self::CancelarNfe => "nfe:cancelar",
            Self::CceNfe => "nfe:cce",
            Self::InutilizarNfe => "nfe:inutilizar",
        }
    }

    fn from_str(texto: &str) -> Result<Self, ErroEmissor> {
        match texto {
            "nfse:emitir" => Ok(Self::EmitirNfse),
            "nfse:cancelar" => Ok(Self::CancelarNfse),
            "nfe:emitir" => Ok(Self::EmitirNfe),
            "nfe:cancelar" => Ok(Self::CancelarNfe),
            "nfe:cce" => Ok(Self::CceNfe),
            "nfe:inutilizar" => Ok(Self::InutilizarNfe),
            outro => Err(ErroEmissor::Journal(format!("tipo desconhecido: {outro}"))),
        }
    }
}

/// Estado persistido de uma operação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EstadoOperacao {
    /// Conteúdo preparado; nenhum envio realizado.
    Preparada,
    /// A requisição foi escrita; o resultado ainda não foi lido.
    Enviada,
    /// NFS-e autorizada e XML preservado.
    Autorizada,
    /// Rejeição fiscal persistida.
    Rejeitada,
    /// O envio falhou antes de começar; repetir é seguro.
    FalhaAntesDoEnvio,
    /// O resultado não pôde ser lido; consulte antes de reenviar.
    Desconhecida,
    /// Uso denegado pela SEFAZ; terminal e sem reenvio.
    Denegada,
    /// A reconciliação confirmou que a operação não foi processada.
    NaoEncontrada,
    /// Cancelamento registrado.
    Cancelada,
}

impl EstadoOperacao {
    /// Texto estável no banco.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Preparada => "preparada",
            Self::Enviada => "enviada",
            Self::Autorizada => "autorizada",
            Self::Rejeitada => "rejeitada",
            Self::FalhaAntesDoEnvio => "falha_antes_envio",
            Self::Desconhecida => "desconhecida",
            Self::Denegada => "denegada",
            Self::NaoEncontrada => "nao_encontrada",
            Self::Cancelada => "cancelada",
        }
    }

    fn from_str(texto: &str) -> Result<Self, ErroEmissor> {
        match texto {
            "preparada" => Ok(Self::Preparada),
            "enviada" => Ok(Self::Enviada),
            "autorizada" => Ok(Self::Autorizada),
            "rejeitada" => Ok(Self::Rejeitada),
            "falha_antes_envio" => Ok(Self::FalhaAntesDoEnvio),
            "desconhecida" => Ok(Self::Desconhecida),
            "denegada" => Ok(Self::Denegada),
            "nao_encontrada" => Ok(Self::NaoEncontrada),
            "cancelada" => Ok(Self::Cancelada),
            outro => Err(ErroEmissor::Journal(format!(
                "estado desconhecido: {outro}"
            ))),
        }
    }
}

/// Operação fiscal persistida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operacao {
    /// Identificador local.
    pub id: i64,
    /// Empresa emitente.
    pub empresa: Cnpj,
    /// Ambiente no momento da preparação.
    pub ambiente: TpAmb,
    /// Tipo da operação.
    pub tipo: TipoOperacao,
    /// Chave de idempotência (Id da DPS ou Id do pedido de evento).
    pub chave_operacao: String,
    /// SHA-256 do XML preparado, em hexadecimal.
    pub hash_conteudo: String,
    /// Estado atual.
    pub estado: EstadoOperacao,
    /// XML preparado (sem assinatura).
    pub xml_preparado: String,
    /// XML assinado efetivamente enviado.
    pub xml_enviado: Option<String>,
    /// XML autorizado ou evento retornado.
    pub xml_retorno: Option<String>,
    /// Chave da NFS-e, quando autorizada.
    pub chave_nfse: Option<String>,
    /// Protocolo/data de processamento, quando disponível.
    pub protocolo: Option<String>,
    /// Diagnóstico da última falha ou rejeição.
    pub erro: Option<String>,
    /// Criação, em segundos desde a época.
    pub criado_em: i64,
    /// Última atualização, em segundos desde a época.
    pub atualizado_em: i64,
    /// Identificador da venda no cliente, quando a operação veio de pedido.
    pub id_venda: Option<String>,
    /// Identidade canônica do pedido, quando a operação veio de pedido.
    pub identidade_pedido: Option<String>,
}

/// Salto de numeração da DPS registrado em retry E0014.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaltoDps {
    /// Operação que mudou de número.
    pub operacao: i64,
    /// Número da tentativa de salto, de 1 a 5.
    pub tentativa: u32,
    /// Número anterior da DPS.
    pub numero_anterior: u64,
    /// Número novo reservado para a DPS.
    pub numero_novo: u64,
    /// Motivo do salto.
    pub motivo: String,
    /// Instante do salto, em segundos desde a época.
    pub em: i64,
}

/// Situação da evidência de envio de uma identidade fiscal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SituacaoEnvio {
    /// Nenhuma tentativa anterior; o próximo envio é o primeiro.
    PrimeiroEnvio,
    /// A última tentativa falhou comprovadamente antes da transmissão.
    FalhaAntesDaTransmissao,
    /// Há tentativa que pode ter chegado ao servidor.
    PodeTerChegado,
}

/// Estado persistido de uma tentativa de envio.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EstadoTentativa {
    /// Tentativa reservada antes da transmissão.
    Reservada,
    /// Falha comprovadamente anterior à transmissão.
    FalhaAntesDaTransmissao,
    /// Tentativa que pode ter chegado ao servidor.
    PodeTerChegado,
}

impl EstadoTentativa {
    /// Texto estável no banco.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Reservada => "reservada",
            Self::FalhaAntesDaTransmissao => "falha_antes_transmissao",
            Self::PodeTerChegado => "pode_ter_chegado",
        }
    }

    fn from_str(texto: &str) -> Result<Self, ErroEmissor> {
        match texto {
            "reservada" => Ok(Self::Reservada),
            "falha_antes_transmissao" => Ok(Self::FalhaAntesDaTransmissao),
            "pode_ter_chegado" => Ok(Self::PodeTerChegado),
            outro => Err(ErroEmissor::Journal(format!(
                "estado de tentativa desconhecido: {outro}"
            ))),
        }
    }
}

/// Evidência durável de uma tentativa de envio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TentativaEnvio {
    /// Identificador local da tentativa.
    pub id: i64,
    /// Operação dona da tentativa.
    pub operacao: i64,
    /// Identidade fiscal (Id da DPS ou Id do evento de cancelamento).
    pub identidade_fiscal: String,
    /// Sequência da tentativa para a mesma operação e identidade fiscal.
    pub numero_tentativa: u32,
    /// Indica que não havia evidência anterior para a identidade fiscal.
    pub primeiro_envio: bool,
    /// Estado persistido da tentativa.
    pub estado: EstadoTentativa,
    /// Instante da reserva, em segundos desde a época.
    pub reservada_em: i64,
    /// Prazo para admitir reconciliação, em segundos desde a época.
    pub prazo_em: i64,
    /// Instante em que a reconciliação exclusiva foi concedida.
    pub reconciliacao_em: Option<i64>,
    /// Última atualização da tentativa, em segundos desde a época.
    pub atualizada_em: i64,
}

/// Resultado da tentativa de reservar o envio de NFS-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReservaEnvioNfse {
    /// Nova tentativa reservada para transmissão.
    Reservada {
        /// Operação reservada.
        operacao: i64,
        /// Tentativa recém-criada.
        tentativa: TentativaEnvio,
    },
    /// Há tentativa em curso ou reconciliação já concedida.
    Pendente {
        /// Operação existente.
        operacao: i64,
    },
    /// Prazo cumprido; este chamador obteve a reconciliação exclusiva.
    Reconciliacao {
        /// Operação a reconciliar.
        operacao: i64,
        /// Tentativa reconciliada.
        tentativa: TentativaEnvio,
    },
}

/// Desfecho informado pelo dono de uma tentativa de NFS-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DesfechoTentativaNfse {
    /// Autorização da NFS-e.
    Autorizada {
        /// Chave da NFS-e.
        chave_nfse: String,
        /// XML autorizado.
        xml_retorno: String,
        /// Protocolo, quando houver.
        protocolo: Option<String>,
    },
    /// Cancelamento registrado.
    Cancelada {
        /// XML do evento registrado.
        xml_evento: String,
    },
    /// Rejeição fiscal.
    Rejeitada {
        /// Diagnóstico da rejeição.
        erro: String,
    },
    /// Resultado desconhecido.
    Desconhecida {
        /// Diagnóstico da falha.
        erro: String,
    },
    /// Reconciliação confirmou ausência da operação.
    NaoEncontrada {
        /// Diagnóstico da consulta.
        detalhe: String,
    },
    /// Uso denegado.
    Denegada {
        /// Chave da NFS-e.
        chave: String,
        /// Protocolo, quando houver.
        protocolo: Option<String>,
        /// Diagnóstico da denegação.
        erro: String,
    },
    /// Falha comprovadamente anterior à transmissão.
    FalhaAntesDaTransmissao {
        /// Diagnóstico da falha.
        erro: String,
    },
}

/// Documento do ADN persistido no journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentoAdnArmazenado {
    /// NSU.
    pub nsu: i64,
    /// Chave de acesso.
    pub chave_acesso: Option<String>,
    /// Tipo do documento.
    pub tipo_documento: String,
    /// Tipo do evento.
    pub tipo_evento: Option<String>,
    /// XML.
    pub xml: String,
    /// Data e hora de geração.
    pub data_hora_geracao: Option<String>,
}

const VERSAO_SCHEMA: i64 = 1;
const PRAZO_REIVINDICACAO_NFE_SEGUNDOS: i64 = 300;
const PRAZO_TENTATIVA_NFSE_SEGUNDOS: i64 = 300;
pub(crate) const LIMITE_SALTOS_DPS: usize = 5;

/// Journal SQLite de operações e empresas.
pub struct Journal {
    conn: Connection,
}

impl std::fmt::Debug for Journal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Journal").finish_non_exhaustive()
    }
}

#[cfg(unix)]
fn restringir_arquivo_privado(caminho: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(caminho, std::fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restringir_arquivo_privado(_caminho: &Path) {}

impl Journal {
    /// Abre ou cria o journal no caminho informado.
    pub fn abrir(caminho: impl AsRef<Path>) -> Result<Self, ErroEmissor> {
        let caminho = caminho.as_ref();
        let conn = Connection::open(caminho)?;
        restringir_arquivo_privado(caminho);
        Self::iniciar(conn, true)
    }

    /// Abre um journal existente somente para leitura, sem criar ou migrar.
    ///
    /// # Errors
    ///
    /// Retorna erro de SQLite ou de versão de schema quando o arquivo não pode
    /// ser lido no modo somente leitura.
    pub fn abrir_leitura(caminho: impl AsRef<Path>) -> Result<Self, ErroEmissor> {
        let conn = Connection::open_with_flags(caminho, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let versao: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !(0..=VERSAO_SCHEMA).contains(&versao) {
            return Err(ErroEmissor::VersaoJournalIncompativel {
                encontrada: versao,
                suportada: VERSAO_SCHEMA,
            });
        }
        Ok(Self { conn })
    }

    /// Cria um journal efêmero em memória.
    pub fn em_memoria() -> Result<Self, ErroEmissor> {
        Self::iniciar(Connection::open_in_memory()?, false)
    }

    fn iniciar(mut conn: Connection, em_arquivo: bool) -> Result<Self, ErroEmissor> {
        conn.busy_timeout(std::time::Duration::from_secs(5))?;
        let versao: i64 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
        if !(0..=VERSAO_SCHEMA).contains(&versao) {
            return Err(ErroEmissor::VersaoJournalIncompativel {
                encontrada: versao,
                suportada: VERSAO_SCHEMA,
            });
        }
        conn.execute_batch("PRAGMA foreign_keys = ON;")?;
        if em_arquivo {
            conn.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = NORMAL;")?;
        }
        if versao < VERSAO_SCHEMA {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let versao: i64 = tx.pragma_query_value(None, "user_version", |row| row.get(0))?;
            if versao > VERSAO_SCHEMA {
                return Err(ErroEmissor::VersaoJournalIncompativel {
                    encontrada: versao,
                    suportada: VERSAO_SCHEMA,
                });
            }
            if versao < VERSAO_SCHEMA {
                criar_schema(&tx)?;
                garantir_schema_pedido(&tx)?;
                garantir_schema_tentativas(&tx)?;
                tx.pragma_update(None, "user_version", VERSAO_SCHEMA)?;
            }
            tx.commit()?;
        } else if !schema_pedido_completo(&conn)? || !schema_tentativas_completo(&conn)? {
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            garantir_schema_pedido(&tx)?;
            garantir_schema_tentativas(&tx)?;
            tx.commit()?;
        }
        reconciliar_cancelamentos_nfse_legados(&mut conn)?;
        reconciliar_nfe_204_legadas(&conn)?;
        Ok(Self { conn })
    }

    /// Garante que a empresa existe no journal, em homologação por padrão.
    pub fn garantir_empresa(&self, empresa: &Cnpj) -> Result<TpAmb, ErroEmissor> {
        let agora = agora();
        self.conn.execute(
            "INSERT OR IGNORE INTO empresas (cnpj, ambiente, criado_em, atualizado_em)
             VALUES (?1, 'homologacao', ?2, ?2)",
            params![empresa.as_str(), agora],
        )?;
        self.ambiente_empresa(empresa)
    }

    /// Ambiente configurado para a empresa.
    pub fn ambiente_empresa(&self, empresa: &Cnpj) -> Result<TpAmb, ErroEmissor> {
        let ambiente: Option<String> = self
            .conn
            .query_row(
                "SELECT ambiente FROM empresas WHERE cnpj = ?1",
                [empresa.as_str()],
                |row| row.get(0),
            )
            .optional()?;
        match ambiente.as_deref() {
            Some("producao") => Ok(TpAmb::Producao),
            Some("homologacao") => Ok(TpAmb::Homologacao),
            Some(outro) => Err(ErroEmissor::Journal(format!(
                "ambiente desconhecido: {outro}"
            ))),
            None => Err(ErroEmissor::EmpresaNaoEncontrada(*empresa)),
        }
    }

    /// Promove a empresa para produção, vinculando o certificado.
    pub fn promover_empresa(
        &self,
        empresa: &Cnpj,
        certificado_id: &str,
    ) -> Result<(), ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE empresas SET ambiente = 'producao', certificado_id = ?2, atualizado_em = ?3
             WHERE cnpj = ?1",
            params![empresa.as_str(), certificado_id, agora()],
        )?;
        if alteradas == 0 {
            return Err(ErroEmissor::EmpresaNaoEncontrada(*empresa));
        }
        Ok(())
    }

    /// Devolve a empresa para homologação.
    pub fn rebaixar_empresa(&self, empresa: &Cnpj) -> Result<(), ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE empresas SET ambiente = 'homologacao', certificado_id = NULL, atualizado_em = ?2
             WHERE cnpj = ?1",
            params![empresa.as_str(), agora()],
        )?;
        if alteradas == 0 {
            return Err(ErroEmissor::EmpresaNaoEncontrada(*empresa));
        }
        Ok(())
    }

    /// Certificado vinculado à promoção para produção, se houver.
    pub fn certificado_producao(&self, empresa: &Cnpj) -> Result<Option<String>, ErroEmissor> {
        Ok(self
            .conn
            .query_row(
                "SELECT certificado_id FROM empresas WHERE cnpj = ?1",
                [empresa.as_str()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }

    /// Busca uma operação pela chave de idempotência.
    pub fn buscar(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        tipo: TipoOperacao,
        chave_operacao: &str,
    ) -> Result<Option<Operacao>, ErroEmissor> {
        let linha = self
            .conn
            .query_row(
                "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                        xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                        criado_em, atualizado_em, id_venda, identidade_pedido
                 FROM operacoes
                 WHERE empresa = ?1 AND ambiente = ?2 AND tipo = ?3 AND chave_operacao = ?4",
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    tipo.as_str(),
                    chave_operacao
                ],
                ler_linha,
            )
            .optional()?;
        linha.transpose()
    }

    /// Cria a operação ou devolve a existente com o mesmo hash.
    ///
    /// Retorna `true` quando a operação foi criada agora.
    pub fn criar(
        &mut self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        tipo: TipoOperacao,
        chave_operacao: &str,
        hash_conteudo: &str,
        xml_preparado: &str,
    ) -> Result<(Operacao, bool), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existente = tx
            .query_row(
                "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                        xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                        criado_em, atualizado_em, id_venda, identidade_pedido
                 FROM operacoes
                 WHERE empresa = ?1 AND ambiente = ?2 AND tipo = ?3 AND chave_operacao = ?4",
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    tipo.as_str(),
                    chave_operacao
                ],
                ler_linha,
            )
            .optional()?;
        if let Some(linha) = existente {
            let operacao = linha?;
            if operacao.hash_conteudo != hash_conteudo {
                return Err(ErroEmissor::ConflitoIdempotencia {
                    chave: chave_operacao.to_owned(),
                });
            }
            tx.commit()?;
            return Ok((operacao, false));
        }
        let agora = agora();
        tx.execute(
            "INSERT INTO operacoes
             (empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, criado_em, atualizado_em)
             VALUES (?1, ?2, ?3, ?4, ?5, 'preparada', ?6, ?7, ?7)",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                tipo.as_str(),
                chave_operacao,
                hash_conteudo,
                xml_preparado,
                agora
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        let operacao = self.operacao(id)?;
        Ok((operacao, true))
    }

    /// Prepara um cancelamento considerando a intenção fiscal e o histórico
    /// da nota.
    ///
    /// Repetir a mesma intenção devolve a operação existente conforme o estado
    /// da última tentativa. Outra intenção só abre operação nova quando a
    /// anterior está abandonada, falhou antes do envio ou foi rejeitada; nesse
    /// caso a chave natural recebe um sufixo numérico.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn preparar_cancelamento(
        &mut self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        tipo: TipoOperacao,
        chave_natural: &str,
        hash_conteudo: &str,
        xml_preparado: &str,
        instante: i64,
    ) -> Result<(Operacao, bool), ErroEmissor> {
        if !matches!(tipo, TipoOperacao::CancelarNfse | TipoOperacao::CancelarNfe) {
            return Err(ErroEmissor::Journal(
                "preparação idempotente de cancelamento só se aplica a cancelamentos".to_owned(),
            ));
        }
        let intencao = intencao_cancelamento(tipo, xml_preparado)?;
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let prefixo = prefixo_nota_cancelamento(tipo, chave_natural);
        let operacoes = operacoes_cancelamento_da_nota(&tx, empresa, ambiente, tipo, &prefixo)?;
        let mut referencia = None;
        for operacao in &operacoes {
            if operacao_bloqueia_nova_transmissao(&tx, operacao.id)? {
                referencia = Some(operacao);
                break;
            }
        }
        let referencia = referencia.or_else(|| operacoes.first());
        if let Some(referencia) = referencia {
            let mesma_intencao = intencao_cancelamento(tipo, &referencia.xml_preparado)
                .ok()
                .as_ref()
                == Some(&intencao);
            if mesma_intencao {
                tx.commit()?;
                return Ok((referencia.clone(), false));
            }
            if operacao_bloqueia_nova_transmissao(&tx, referencia.id)? {
                return Err(ErroEmissor::ConflitoIdempotencia {
                    chave: chave_natural.to_owned(),
                });
            }
        }
        let chave = chave_disponivel_cancelamento(&tx, empresa, ambiente, tipo, chave_natural)?;
        tx.execute(
            "INSERT INTO operacoes
             (empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, criado_em, atualizado_em)
             VALUES (?1, ?2, ?3, ?4, ?5, 'preparada', ?6, ?7, ?7)",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                tipo.as_str(),
                chave,
                hash_conteudo,
                xml_preparado,
                instante
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        let operacao = self.operacao(id)?;
        Ok((operacao, true))
    }

    /// Busca a operação ativa de um pedido pelo `id_venda`.
    ///
    /// Operações rejeitadas ficam no histórico e não bloqueiam o mesmo
    /// `id_venda`.
    pub fn buscar_por_id_venda(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        id_venda: &str,
    ) -> Result<Option<Operacao>, ErroEmissor> {
        let linha = self
            .conn
            .query_row(
                "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                        xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                        criado_em, atualizado_em, id_venda, identidade_pedido
                 FROM operacoes
                 WHERE empresa = ?1 AND ambiente = ?2 AND id_venda = ?3
                   AND estado != 'rejeitada'
                 LIMIT 1",
                params![empresa.as_str(), ambiente_str(ambiente), id_venda],
                ler_linha,
            )
            .optional()?;
        linha.transpose()
    }

    /// Conta as operações ativas de um pedido pelo `id_venda`.
    ///
    /// Operações rejeitadas ficam no histórico e não entram na contagem.
    pub fn contar_operacoes_ativas_por_id_venda(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        id_venda: &str,
    ) -> Result<i64, ErroEmissor> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM operacoes
             WHERE empresa = ?1 AND ambiente = ?2 AND id_venda = ?3
               AND estado != 'rejeitada'",
            params![empresa.as_str(), ambiente_str(ambiente), id_venda],
            |row| row.get(0),
        )?)
    }

    /// Cria a operação de um pedido ou devolve a ativa com a mesma identidade.
    ///
    /// O índice único parcial de `id_venda` impede duas operações ativas com
    /// a mesma venda no mesmo ambiente e empresa; identidade divergente
    /// retorna [`ErroEmissor::ConflitoIdempotencia`].
    #[allow(clippy::too_many_arguments)]
    pub fn criar_pedido(
        &mut self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        tipo: TipoOperacao,
        chave_operacao: &str,
        id_venda: &str,
        identidade_pedido: &str,
        hash_conteudo: &str,
        xml_preparado: &str,
    ) -> Result<(Operacao, bool), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existente = tx
            .query_row(
                "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                        xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                        criado_em, atualizado_em, id_venda, identidade_pedido
                 FROM operacoes
                 WHERE empresa = ?1 AND ambiente = ?2 AND id_venda = ?3
                   AND estado != 'rejeitada'
                 LIMIT 1",
                params![empresa.as_str(), ambiente_str(ambiente), id_venda],
                ler_linha,
            )
            .optional()?;
        if let Some(linha) = existente {
            let operacao = linha?;
            if operacao.identidade_pedido.as_deref() != Some(identidade_pedido) {
                return Err(ErroEmissor::ConflitoIdempotencia {
                    chave: id_venda.to_owned(),
                });
            }
            tx.commit()?;
            return Ok((operacao, false));
        }
        let agora = agora();
        tx.execute(
            "INSERT INTO operacoes
             (empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, criado_em, atualizado_em, id_venda, identidade_pedido)
             VALUES (?1, ?2, ?3, ?4, ?5, 'preparada', ?6, ?7, ?7, ?8, ?9)",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                tipo.as_str(),
                chave_operacao,
                hash_conteudo,
                xml_preparado,
                agora,
                id_venda,
                identidade_pedido
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        let operacao = self.operacao(id)?;
        Ok((operacao, true))
    }

    /// Cria a operação de um pedido ou devolve a vigente com o mesmo conteúdo.
    ///
    /// A venda é identificada por empresa, ambiente e `id_venda`. Repetição
    /// com a mesma identidade canônica, tipo e hash recupera a operação
    /// vigente. Qualquer divergência de conteúdo durante pendência ou após
    /// autorização, cancelamento ou denegação retorna conflito. Operações
    /// rejeitadas permanecem no histórico e não bloqueiam uma nova tentativa.
    #[allow(clippy::too_many_arguments)]
    pub fn criar_pedido_com_conteudo(
        &mut self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        tipo: TipoOperacao,
        chave_operacao: &str,
        id_venda: &str,
        identidade_pedido: &str,
        hash_conteudo: &str,
        xml_preparado: &str,
    ) -> Result<(Operacao, bool), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existente = tx
            .query_row(
                "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                        xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                        criado_em, atualizado_em, id_venda, identidade_pedido
                 FROM operacoes
                 WHERE empresa = ?1 AND ambiente = ?2 AND id_venda = ?3
                   AND estado != 'rejeitada'
                 LIMIT 1",
                params![empresa.as_str(), ambiente_str(ambiente), id_venda],
                ler_linha,
            )
            .optional()?;
        if let Some(linha) = existente {
            let operacao = linha?;
            if operacao.identidade_pedido.as_deref() != Some(identidade_pedido)
                || operacao.tipo != tipo
                || operacao.hash_conteudo != hash_conteudo
            {
                return Err(ErroEmissor::ConflitoIdempotencia {
                    chave: id_venda.to_owned(),
                });
            }
            tx.commit()?;
            return Ok((operacao, false));
        }
        let agora = agora();
        tx.execute(
            "INSERT INTO operacoes
             (empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, criado_em, atualizado_em, id_venda, identidade_pedido)
             VALUES (?1, ?2, ?3, ?4, ?5, 'preparada', ?6, ?7, ?7, ?8, ?9)",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                tipo.as_str(),
                chave_operacao,
                hash_conteudo,
                xml_preparado,
                agora,
                id_venda,
                identidade_pedido
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.commit()?;
        let operacao = self.operacao(id)?;
        Ok((operacao, true))
    }

    /// Lê a operação pelo identificador local.
    pub fn operacao(&self, id: i64) -> Result<Operacao, ErroEmissor> {
        let linha = self
            .conn
            .query_row(
                "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                        xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                        criado_em, atualizado_em, id_venda, identidade_pedido
                 FROM operacoes WHERE id = ?1",
                [id],
                ler_linha,
            )
            .optional()?;
        linha
            .transpose()?
            .ok_or(ErroEmissor::OperacaoNaoEncontrada(id))
    }

    /// Reivindica o envio de forma atômica e reserva a evidência da tentativa.
    ///
    /// Só uma instância consegue mudar `preparada`, `falha_antes_envio` ou
    /// `nao_encontrada` para `enviada`. Retorna `false` se outra instância já
    /// reivindicou ou se o estado não permite envio. A transição de estado e a
    /// nova tentativa são gravadas na mesma transação; qualquer falha de
    /// persistência desfaz ambas.
    pub fn reivindicar_envio(&mut self, id: i64, xml_enviado: &str) -> Result<bool, ErroEmissor> {
        self.reivindicar_envio_em(id, xml_enviado, agora())
    }

    pub(crate) fn reivindicar_envio_em(
        &mut self,
        id: i64,
        xml_enviado: &str,
        instante: i64,
    ) -> Result<bool, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(dados) = dados_operacao(&tx, id)? else {
            tx.commit()?;
            return Ok(false);
        };
        if !matches!(
            dados.estado,
            EstadoOperacao::Preparada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::NaoEncontrada
        ) {
            tx.commit()?;
            return Ok(false);
        }
        conferir_transmissao_unica_cancelamento(&tx, id, &dados)?;
        materializar_evidencia_legada(&tx, id, &dados)?;
        let situacao_anterior = situacao_da_identidade(&tx, id, &dados.chave_operacao, &dados)?;
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = 'enviada', xml_enviado = ?2, erro = NULL, atualizado_em = ?3
             WHERE id = ?1 AND estado IN ('preparada','falha_antes_envio','nao_encontrada')",
            params![id, xml_enviado, instante],
        )?;
        if alteradas != 1 {
            tx.commit()?;
            return Ok(false);
        }
        inserir_tentativa(
            &tx,
            id,
            &dados.chave_operacao,
            situacao_anterior == SituacaoEnvio::PrimeiroEnvio,
            instante,
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Situação da evidência de envio de uma identidade fiscal da operação.
    ///
    /// Lê também journals ainda não migrados, derivando a situação do estado
    /// legado e dos saltos sem alterar o arquivo.
    pub fn situacao_envio(
        &self,
        operacao: i64,
        identidade_fiscal: &str,
    ) -> Result<SituacaoEnvio, ErroEmissor> {
        let dados = dados_operacao(&self.conn, operacao)?
            .ok_or(ErroEmissor::OperacaoNaoEncontrada(operacao))?;
        situacao_da_identidade(&self.conn, operacao, identidade_fiscal, &dados)
    }

    /// Situação da evidência de envio para a identidade fiscal vigente.
    pub fn situacao_envio_atual(&self, operacao: i64) -> Result<SituacaoEnvio, ErroEmissor> {
        let dados = dados_operacao(&self.conn, operacao)?
            .ok_or(ErroEmissor::OperacaoNaoEncontrada(operacao))?;
        situacao_da_identidade(&self.conn, operacao, &dados.chave_operacao, &dados)
    }

    /// Tentativas de envio persistidas da operação, em ordem de criação.
    pub fn tentativas_envio(&self, operacao: i64) -> Result<Vec<TentativaEnvio>, ErroEmissor> {
        tentativas_por_operacao(&self.conn, operacao)
    }

    /// Tentativa de envio mais recente da operação, se houver.
    pub fn tentativa_atual(&self, operacao: i64) -> Result<Option<TentativaEnvio>, ErroEmissor> {
        ultima_tentativa(&self.conn, operacao)
    }

    /// Reserva de forma exclusiva a tentativa de envio de NFS-e.
    ///
    /// Para emissão e cancelamento de NFS-e, até completar 300 s desde a
    /// reserva uma segunda chamada recebe [`ReservaEnvioNfse::Pendente`] com o
    /// id da operação, sem criar tentativa nova. A partir de 300 s, uma única
    /// chamada recebe [`ReservaEnvioNfse::Reconciliacao`]; as demais continuam
    /// pendentes. A concessão de reconciliação também expira após 300 s, quando
    /// uma única chamada pode receber outra reconciliação exclusiva, sem criar
    /// tentativa. Evidência legada ambígua conta como possível envio.
    pub fn reservar_envio_nfse(
        &mut self,
        id: i64,
        xml_enviado: &str,
        agora: i64,
    ) -> Result<ReservaEnvioNfse, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        if !matches!(
            dados.tipo,
            TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse
        ) {
            return Err(ErroEmissor::Journal(
                "reserva com prazo só se aplica a emissão e cancelamento de NFS-e".to_owned(),
            ));
        }
        if matches!(
            dados.estado,
            EstadoOperacao::Autorizada
                | EstadoOperacao::Rejeitada
                | EstadoOperacao::Denegada
                | EstadoOperacao::Cancelada
        ) {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: dados.estado.as_str(),
                acao: "reservar envio de NFS-e",
            });
        }
        if dados.tipo == TipoOperacao::CancelarNfse {
            conferir_transmissao_unica_cancelamento(&tx, id, &dados)?;
        }
        materializar_evidencia_legada(&tx, id, &dados)?;
        if let Some(tentativa) = tentativa_possivel_da_identidade(&tx, id, &dados.chave_operacao)? {
            if let Some(reconciliada) = conceder_reconciliacao_no_prazo(&tx, tentativa, agora)? {
                tx.commit()?;
                return Ok(ReservaEnvioNfse::Reconciliacao {
                    operacao: id,
                    tentativa: reconciliada,
                });
            }
            tx.commit()?;
            return Ok(ReservaEnvioNfse::Pendente { operacao: id });
        }
        let situacao_anterior = situacao_da_identidade(&tx, id, &dados.chave_operacao, &dados)?;
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = 'enviada', xml_enviado = ?2, erro = NULL, atualizado_em = ?3
             WHERE id = ?1",
            params![id, xml_enviado, agora],
        )?;
        if alteradas != 1 {
            tx.commit()?;
            return Ok(ReservaEnvioNfse::Pendente { operacao: id });
        }
        let tentativa = inserir_tentativa(
            &tx,
            id,
            &dados.chave_operacao,
            situacao_anterior == SituacaoEnvio::PrimeiroEnvio,
            agora,
        )?;
        tx.commit()?;
        Ok(ReservaEnvioNfse::Reservada {
            operacao: id,
            tentativa,
        })
    }

    /// Concede a reconciliação exclusiva de uma tentativa de NFS-e já
    /// existente, sem criar tentativa nova.
    ///
    /// Antes de completar 300 s desde a reserva, devolve `None`. Depois,
    /// devolve a tentativa reconciliada para uma única chamada; enquanto a
    /// concessão estiver em curso, as demais recebem `None`.
    pub(crate) fn conceder_reconciliacao_nfse(
        &mut self,
        id: i64,
        agora: i64,
    ) -> Result<Option<TentativaEnvio>, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        if !matches!(
            dados.tipo,
            TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse
        ) {
            return Err(ErroEmissor::Journal(
                "reconciliação com prazo só se aplica a emissão e cancelamento de NFS-e".to_owned(),
            ));
        }
        if matches!(
            dados.estado,
            EstadoOperacao::Autorizada
                | EstadoOperacao::Rejeitada
                | EstadoOperacao::Denegada
                | EstadoOperacao::Cancelada
        ) {
            tx.commit()?;
            return Ok(None);
        }
        materializar_evidencia_legada(&tx, id, &dados)?;
        let Some(tentativa) = tentativa_possivel_da_identidade(&tx, id, &dados.chave_operacao)?
        else {
            tx.commit()?;
            return Ok(None);
        };
        let concedida = conceder_reconciliacao_no_prazo(&tx, tentativa, agora)?;
        tx.commit()?;
        Ok(concedida)
    }

    /// Concede uma consulta imediata da tentativa em curso ao seu dono.
    ///
    /// Não cria tentativa. Devolve `None` quando a tentativa já não é a vigente
    /// ou quando outra concessão está em curso.
    pub(crate) fn conceder_consulta_imediata_nfse(
        &mut self,
        id: i64,
        tentativa_id: i64,
        agora: i64,
    ) -> Result<Option<TentativaEnvio>, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        if !matches!(
            dados.tipo,
            TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse
        ) {
            return Err(ErroEmissor::Journal(
                "consulta imediata só se aplica a emissão e cancelamento de NFS-e".to_owned(),
            ));
        }
        let Some(tentativa) = tentativa_por_id(&tx, tentativa_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        if tentativa.operacao != id {
            tx.commit()?;
            return Ok(None);
        }
        if tentativa.identidade_fiscal != dados.chave_operacao {
            tx.commit()?;
            return Ok(None);
        }
        if tentativa_possivel_da_identidade(&tx, id, &dados.chave_operacao)?.map(|t| t.id)
            != Some(tentativa.id)
        {
            tx.commit()?;
            return Ok(None);
        }
        if let Some(reconciliacao_em) = tentativa.reconciliacao_em
            && agora < reconciliacao_em.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS)
        {
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "UPDATE tentativas_envio
             SET reconciliacao_em = ?2, estado = 'pode_ter_chegado', atualizada_em = ?2
             WHERE id = ?1",
            params![tentativa.id, agora],
        )?;
        let concedida = tentativa_por_id(&tx, tentativa.id)?;
        tx.commit()?;
        Ok(concedida)
    }

    /// Reserva reconciliação exclusiva para evento de NF-e por 300 s.
    ///
    /// Retorna `Ok(true)` quando obteve a reserva e `Ok(false)` quando outra
    /// reconciliação do mesmo evento ainda está dentro da janela.
    #[cfg(feature = "nfe-sha1")]
    pub(crate) fn reservar_reconciliacao_evento_nfe(
        &mut self,
        id: i64,
        agora: i64,
    ) -> Result<bool, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        let em_curso: Option<i64> = tx.query_row(
            "SELECT MAX(reconciliacao_em) FROM tentativas_envio WHERE operacao_id = ?1",
            [id],
            |row| row.get(0),
        )?;
        if let Some(em) = em_curso
            && agora < em.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS)
        {
            tx.commit()?;
            return Ok(false);
        }
        let prazo = agora.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS);
        let numero: i64 = tx.query_row(
            "SELECT COALESCE(MAX(numero_tentativa), 0) + 1 FROM tentativas_envio
             WHERE operacao_id = ?1 AND identidade_fiscal = ?2",
            params![id, dados.chave_operacao],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO tentativas_envio (
                operacao_id, identidade_fiscal, numero_tentativa, primeiro_envio,
                estado, reservada_em, prazo_em, reconciliacao_em, atualizada_em
             ) VALUES (?1, ?2, ?3, 0, 'pode_ter_chegado', ?4, ?5, ?4, ?4)",
            params![id, dados.chave_operacao, numero, agora, prazo],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Libera a reserva de reconciliação de evento de NF-e após a conclusão.
    #[cfg(feature = "nfe-sha1")]
    pub(crate) fn concluir_reconciliacao_evento_nfe(
        &mut self,
        id: i64,
        agora: i64,
    ) -> Result<(), ErroEmissor> {
        self.conn.execute(
            "UPDATE tentativas_envio
             SET reconciliacao_em = NULL, atualizada_em = ?2
             WHERE operacao_id = ?1 AND reconciliacao_em IS NOT NULL",
            params![id, agora],
        )?;
        Ok(())
    }

    /// Reserva um novo envio explícito de uma operação legada
    /// `nao_encontrada`, sem criar a primeira tentativa.
    ///
    /// Exige pelo menos 300 s desde a reserva de referência e nenhuma consulta
    /// concedida em curso. A nova tentativa nunca é marcada como primeiro
    /// envio e preserva a evidência anterior.
    pub(crate) fn reservar_reenvio_nao_encontrada_nfse(
        &mut self,
        id: i64,
        xml_enviado: &str,
        agora: i64,
    ) -> Result<ReservaEnvioNfse, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        if dados.tipo != TipoOperacao::EmitirNfse {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: dados.estado.as_str(),
                acao: "reservar reenvio de NFS-e não encontrada",
            });
        }
        let permitido = dados.estado == EstadoOperacao::NaoEncontrada
            || reenvio_apos_falha_repetida(&tx, id, &dados)?;
        if !permitido {
            tx.commit()?;
            if dados.estado == EstadoOperacao::FalhaAntesDoEnvio {
                return Err(ErroEmissor::EstadoInvalido {
                    id,
                    estado: dados.estado.as_str(),
                    acao: "reservar reenvio de NFS-e",
                });
            }
            return Ok(ReservaEnvioNfse::Pendente { operacao: id });
        }
        materializar_evidencia_legada(&tx, id, &dados)?;
        let possivel = tentativa_possivel_da_identidade(&tx, id, &dados.chave_operacao)?;
        let referencia = possivel
            .as_ref()
            .map_or(dados.atualizado_em, |tentativa| tentativa.reservada_em);
        if agora < referencia.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS) {
            tx.commit()?;
            return Ok(ReservaEnvioNfse::Pendente { operacao: id });
        }
        if possivel
            .as_ref()
            .and_then(|tentativa| tentativa.reconciliacao_em)
            .is_some_and(|em| agora < em.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS))
        {
            tx.commit()?;
            return Ok(ReservaEnvioNfse::Pendente { operacao: id });
        }
        let estado = dados.estado.as_str();
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = 'enviada', xml_enviado = ?2, erro = NULL, atualizado_em = ?3
             WHERE id = ?1 AND estado = ?4",
            params![id, xml_enviado, agora, estado],
        )?;
        if alteradas != 1 {
            tx.commit()?;
            return Ok(ReservaEnvioNfse::Pendente { operacao: id });
        }
        let tentativa = inserir_tentativa(&tx, id, &dados.chave_operacao, false, agora)?;
        tx.commit()?;
        Ok(ReservaEnvioNfse::Reservada {
            operacao: id,
            tentativa,
        })
    }

    /// Avalia se a tentativa informada pode receber um salto inicial de DPS.
    pub(crate) fn pode_saltar_inicial_dps(
        &self,
        id: i64,
        tentativa_id: i64,
    ) -> Result<bool, ErroEmissor> {
        let dados =
            dados_operacao(&self.conn, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        let Some(tentativa) = tentativa_por_id(&self.conn, tentativa_id)? else {
            return Ok(false);
        };
        if tentativa.operacao != id {
            return Ok(false);
        }
        salto_inicial_permitido(&self.conn, id, &dados, &tentativa)
    }

    /// Registra um salto inicial de DPS na mesma transação em que confere as
    /// condições de colisão inicial.
    ///
    /// Devolve `None` sem alterar a operação quando a tentativa já não é a
    /// vigente, quando há envio anterior possível, consulta concedida ou o
    /// limite de cinco saltos foi atingido.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn registrar_salto_inicial_dps(
        &mut self,
        id: i64,
        tentativa_id: i64,
        numero_anterior: u64,
        numero_novo: u64,
        motivo: &str,
        chave_operacao: &str,
        xml_preparado: &str,
        xml_enviado: &str,
        agora: i64,
    ) -> Result<Option<TentativaEnvio>, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        let Some(tentativa) = tentativa_por_id(&tx, tentativa_id)? else {
            tx.commit()?;
            return Ok(None);
        };
        if tentativa.operacao != id || !salto_inicial_permitido(&tx, id, &dados, &tentativa)? {
            tx.commit()?;
            return Ok(None);
        }
        let saltos: i64 = tx.query_row(
            "SELECT COUNT(*) FROM saltos_dps WHERE operacao = ?1",
            [id],
            |row| row.get(0),
        )?;
        if usize::try_from(saltos).unwrap_or(usize::MAX) >= LIMITE_SALTOS_DPS {
            tx.commit()?;
            return Ok(None);
        }
        let situacao_nova = situacao_da_identidade(&tx, id, chave_operacao, &dados)?;
        let hash = hash_conteudo(xml_preparado);
        let chave_anterior = dados.chave_operacao.clone();
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET chave_operacao = ?2, hash_conteudo = ?3, xml_preparado = ?4,
                 xml_enviado = ?5, estado = 'enviada', erro = NULL, atualizado_em = ?6
             WHERE id = ?1 AND estado = 'enviada' AND chave_operacao = ?7",
            params![
                id,
                chave_operacao,
                hash,
                xml_preparado,
                xml_enviado,
                agora,
                chave_anterior
            ],
        )?;
        if alteradas != 1 {
            tx.commit()?;
            return Ok(None);
        }
        tx.execute(
            "UPDATE tentativas_envio
             SET estado = 'pode_ter_chegado', atualizada_em = ?2
             WHERE id = ?1",
            params![tentativa.id, agora],
        )?;
        let numero_salto: i64 = tx.query_row(
            "SELECT COALESCE(MAX(tentativa), 0) + 1 FROM saltos_dps WHERE operacao = ?1",
            [id],
            |row| row.get(0),
        )?;
        tx.execute(
            "INSERT INTO saltos_dps
             (operacao, tentativa, numero_anterior, numero_novo, motivo, em)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                numero_salto,
                i64::try_from(numero_anterior).map_err(|_| {
                    ErroEmissor::Journal("número anterior fora de i64".to_owned())
                })?,
                i64::try_from(numero_novo)
                    .map_err(|_| ErroEmissor::Journal("número novo fora de i64".to_owned()))?,
                motivo,
                agora
            ],
        )?;
        let nova = inserir_tentativa(
            &tx,
            id,
            chave_operacao,
            situacao_nova == SituacaoEnvio::PrimeiroEnvio,
            agora,
        )?;
        tx.commit()?;
        Ok(Some(nova))
    }

    /// Conclui uma tentativa de NFS-e usando a identidade do dono.
    ///
    /// Retorna `false` sem alterar nada quando a tentativa não é a mais
    /// recente da identidade fiscal vigente que pode ter chegado, quando há
    /// estado mais novo incompatível ou quando o desfecho não é aceito no
    /// estado atual. Autorização tardia da mesma tentativa é aceita a partir
    /// de `desconhecida`, `nao_encontrada` e `falha_antes_envio`.
    pub fn concluir_tentativa_nfse(
        &mut self,
        tentativa_id: i64,
        desfecho: DesfechoTentativaNfse,
        agora: i64,
    ) -> Result<bool, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let Some(tentativa) = tentativa_por_id(&tx, tentativa_id)? else {
            return Err(ErroEmissor::Journal(format!(
                "tentativa de envio {tentativa_id} não encontrada"
            )));
        };
        let dados = dados_operacao(&tx, tentativa.operacao)?
            .ok_or(ErroEmissor::OperacaoNaoEncontrada(tentativa.operacao))?;
        if !matches!(
            dados.tipo,
            TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse
        ) {
            return Err(ErroEmissor::Journal(
                "conclusão por tentativa só se aplica a NFS-e".to_owned(),
            ));
        }
        if tentativa_possivel_da_identidade(&tx, tentativa.operacao, &dados.chave_operacao)?
            .map(|vigente| vigente.id)
            != Some(tentativa.id)
        {
            tx.commit()?;
            return Ok(false);
        }
        let permitido = match &desfecho {
            DesfechoTentativaNfse::Autorizada { .. } => matches!(
                dados.estado,
                EstadoOperacao::Enviada
                    | EstadoOperacao::Desconhecida
                    | EstadoOperacao::NaoEncontrada
                    | EstadoOperacao::FalhaAntesDoEnvio
            ),
            DesfechoTentativaNfse::Cancelada { .. } | DesfechoTentativaNfse::Rejeitada { .. } => {
                matches!(
                    dados.estado,
                    EstadoOperacao::Enviada
                        | EstadoOperacao::Desconhecida
                        | EstadoOperacao::NaoEncontrada
                        | EstadoOperacao::FalhaAntesDoEnvio
                )
            }
            DesfechoTentativaNfse::Desconhecida { .. }
            | DesfechoTentativaNfse::NaoEncontrada { .. } => matches!(
                dados.estado,
                EstadoOperacao::Enviada
                    | EstadoOperacao::Desconhecida
                    | EstadoOperacao::FalhaAntesDoEnvio
            ),
            DesfechoTentativaNfse::Denegada { .. } => matches!(
                dados.estado,
                EstadoOperacao::Enviada
                    | EstadoOperacao::Desconhecida
                    | EstadoOperacao::NaoEncontrada
                    | EstadoOperacao::FalhaAntesDoEnvio
            ),
            DesfechoTentativaNfse::FalhaAntesDaTransmissao { .. } => {
                dados.estado == EstadoOperacao::Enviada
                    && tentativa.estado == EstadoTentativa::Reservada
            }
        };
        if !permitido {
            tx.commit()?;
            return Ok(false);
        }
        let falha_antes = matches!(
            &desfecho,
            DesfechoTentativaNfse::FalhaAntesDaTransmissao { .. }
        );
        match desfecho {
            DesfechoTentativaNfse::Autorizada {
                chave_nfse,
                xml_retorno,
                protocolo,
            } => {
                let estado_final = if dados.tipo == TipoOperacao::EmitirNfse
                    && evento_cancelamento_nfse_confirmado(
                        &tx,
                        &dados.empresa,
                        dados.ambiente,
                        &chave_nfse,
                    )?
                    .is_some()
                {
                    "cancelada"
                } else {
                    "autorizada"
                };
                tx.execute(
                    "UPDATE operacoes
                     SET estado = ?2, chave_nfse = ?3, xml_retorno = ?4,
                         protocolo = ?5, erro = NULL, atualizado_em = ?6
                     WHERE id = ?1",
                    params![
                        tentativa.operacao,
                        estado_final,
                        chave_nfse,
                        xml_retorno,
                        protocolo,
                        agora
                    ],
                )?;
            }
            DesfechoTentativaNfse::Cancelada { xml_evento } => {
                tx.execute(
                    "UPDATE operacoes
                     SET estado = 'cancelada', xml_retorno = ?2, erro = NULL, atualizado_em = ?3
                     WHERE id = ?1",
                    params![tentativa.operacao, xml_evento, agora],
                )?;
                if dados.tipo == TipoOperacao::CancelarNfse {
                    let xml_preparado: Option<String> = tx
                        .query_row(
                            "SELECT xml_preparado FROM operacoes WHERE id = ?1",
                            [tentativa.operacao],
                            |row| row.get(0),
                        )
                        .optional()?;
                    let chave = match xml_preparado.as_deref() {
                        Some(xml) => chave_evento_nfse_do_xml(xml),
                        None => None,
                    };
                    if let Some(chave) = chave {
                        cancelar_emissao_nfse_por_chave(
                            &tx,
                            &dados.empresa,
                            dados.ambiente,
                            &chave,
                            agora,
                        )?;
                    }
                }
            }
            DesfechoTentativaNfse::Rejeitada { erro } => {
                tx.execute(
                    "UPDATE operacoes
                     SET estado = 'rejeitada', erro = ?2, atualizado_em = ?3
                     WHERE id = ?1",
                    params![tentativa.operacao, erro, agora],
                )?;
            }
            DesfechoTentativaNfse::Desconhecida { erro } => {
                tx.execute(
                    "UPDATE operacoes
                     SET estado = 'desconhecida', erro = ?2, atualizado_em = ?3
                     WHERE id = ?1",
                    params![tentativa.operacao, erro, agora],
                )?;
            }
            DesfechoTentativaNfse::NaoEncontrada { detalhe } => {
                tx.execute(
                    "UPDATE operacoes
                     SET estado = 'nao_encontrada', erro = ?2, atualizado_em = ?3
                     WHERE id = ?1",
                    params![tentativa.operacao, detalhe, agora],
                )?;
            }
            DesfechoTentativaNfse::Denegada {
                chave,
                protocolo,
                erro,
            } => {
                tx.execute(
                    "UPDATE operacoes
                     SET estado = 'denegada', chave_nfse = ?2, protocolo = ?3,
                         erro = ?4, atualizado_em = ?5
                     WHERE id = ?1",
                    params![tentativa.operacao, chave, protocolo, erro, agora],
                )?;
            }
            DesfechoTentativaNfse::FalhaAntesDaTransmissao { erro } => {
                tx.execute(
                    "UPDATE operacoes
                     SET estado = 'falha_antes_envio', erro = ?2, atualizado_em = ?3
                     WHERE id = ?1",
                    params![tentativa.operacao, erro, agora],
                )?;
            }
        }
        let estado_tentativa = if falha_antes {
            EstadoTentativa::FalhaAntesDaTransmissao
        } else {
            EstadoTentativa::PodeTerChegado
        };
        tx.execute(
            "UPDATE tentativas_envio SET estado = ?2, atualizada_em = ?3 WHERE id = ?1",
            params![tentativa.id, estado_tentativa.as_str(), agora],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Reivindica o envio de NF-e e reserva a série e o número no journal.
    ///
    /// A reserva e a transição para `enviada` acontecem na mesma transação.
    /// Retorna `false` sem alterar o estado quando a operação não pode ser
    /// reivindicada, e retorna conflito sem alterar o journal quando outra
    /// operação consome a mesma série e número.
    pub fn reivindicar_nfe(
        &mut self,
        id: i64,
        empresa: &Cnpj,
        ambiente: TpAmb,
        serie: u32,
        numero: u64,
    ) -> Result<bool, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let estado: Option<String> = tx
            .query_row("SELECT estado FROM operacoes WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        let Some(estado) = estado else {
            return Err(ErroEmissor::OperacaoNaoEncontrada(id));
        };
        if !matches!(
            EstadoOperacao::from_str(&estado)?,
            EstadoOperacao::Preparada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::NaoEncontrada
        ) {
            tx.commit()?;
            return Ok(false);
        }
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = 'enviada', erro = NULL, atualizado_em = ?2
             WHERE id = ?1 AND estado IN ('preparada','falha_antes_envio','nao_encontrada')",
            params![id, agora()],
        )?;
        if alteradas != 1 {
            tx.commit()?;
            return Ok(false);
        }
        let serie_numero = format!("{serie:03}:{numero:09}");
        let reserva: Option<i64> = tx
            .query_row(
                "SELECT operacao FROM reservas_nfe
                 WHERE empresa = ?1 AND ambiente = ?2 AND serie = ?3 AND numero = ?4",
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    i64::from(serie),
                    i64::try_from(numero).map_err(|_| {
                        ErroEmissor::Journal("número de NF-e fora de i64".to_owned())
                    })?
                ],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(dono) = reserva.filter(|dono| *dono != id) {
            let estado_dono: Option<String> = tx
                .query_row(
                    "SELECT estado FROM operacoes WHERE id = ?1",
                    [dono],
                    |row| row.get(0),
                )
                .optional()?;
            let liberado = match estado_dono.as_deref() {
                Some(estado) => matches!(
                    EstadoOperacao::from_str(estado)?,
                    EstadoOperacao::Rejeitada
                        | EstadoOperacao::NaoEncontrada
                        | EstadoOperacao::FalhaAntesDoEnvio
                ),
                None => false,
            };
            if !liberado {
                return Err(ErroEmissor::ConflitoIdempotencia {
                    chave: serie_numero,
                });
            }
        }
        let serie_txt = format!("{serie:03}");
        let numero_txt = format!("{numero:09}");
        let outra: Option<i64> = tx
            .query_row(
                "SELECT id FROM operacoes
                 WHERE empresa = ?1 AND ambiente = ?2 AND tipo = ?3 AND id != ?4
                   AND substr(chave_operacao, 23, 3) = ?5
                   AND substr(chave_operacao, 26, 9) = ?6
                   AND estado NOT IN ('preparada','rejeitada','nao_encontrada','falha_antes_envio')
                 LIMIT 1",
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    TipoOperacao::EmitirNfe.as_str(),
                    id,
                    serie_txt,
                    numero_txt
                ],
                |row| row.get(0),
            )
            .optional()?;
        if outra.is_some() {
            return Err(ErroEmissor::ConflitoIdempotencia {
                chave: serie_numero,
            });
        }
        let prazo = agora().saturating_add(PRAZO_REIVINDICACAO_NFE_SEGUNDOS);
        tx.execute(
            "INSERT INTO reservas_nfe (empresa, ambiente, serie, numero, operacao, em_voo)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(empresa, ambiente, serie, numero)
             DO UPDATE SET operacao = excluded.operacao, em_voo = excluded.em_voo",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                i64::from(serie),
                i64::try_from(numero)
                    .map_err(|_| ErroEmissor::Journal("número de NF-e fora de i64".to_owned()))?,
                id,
                prazo
            ],
        )?;
        tx.commit()?;
        Ok(true)
    }

    /// Registra o XML assinado efetivamente enviado pela operação.
    pub fn registrar_xml_enviado_nfe(
        &mut self,
        id: i64,
        xml_enviado: &str,
    ) -> Result<(), ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE operacoes SET xml_enviado = ?2, atualizado_em = ?3
             WHERE id = ?1 AND estado = 'enviada'",
            params![id, xml_enviado, agora()],
        )?;
        self.exigir_transicao(id, alteradas, "registrar XML enviado da NF-e")
    }

    /// Confere, antes do envio, que a reserva da série e número é da operação.
    pub fn conferir_reserva_nfe(
        &self,
        id: i64,
        empresa: &Cnpj,
        ambiente: TpAmb,
        serie: u32,
        numero: u64,
    ) -> Result<(), ErroEmissor> {
        let dono: Option<i64> = self
            .conn
            .query_row(
                "SELECT operacao FROM reservas_nfe
                 WHERE empresa = ?1 AND ambiente = ?2 AND serie = ?3 AND numero = ?4",
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    i64::from(serie),
                    i64::try_from(numero).map_err(|_| {
                        ErroEmissor::Journal("número de NF-e fora de i64".to_owned())
                    })?
                ],
                |row| row.get(0),
            )
            .optional()?;
        if dono == Some(id) {
            return Ok(());
        }
        Err(ErroEmissor::ConflitoIdempotencia {
            chave: format!("{serie:03}:{numero:09}"),
        })
    }

    /// Indica se há uma reivindicação de envio de NF-e dentro do prazo.
    pub fn envio_nfe_em_voo(&self, id: i64) -> Result<bool, ErroEmissor> {
        let em_voo: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM reservas_nfe WHERE operacao = ?1 AND em_voo > ?2",
            params![id, agora()],
            |row| row.get(0),
        )?;
        Ok(em_voo != 0)
    }

    /// Desfaz uma reivindicação de NF-e que falhou antes do envio.
    pub fn abortar_reivindicacao_nfe(
        &mut self,
        id: i64,
        estado_anterior: EstadoOperacao,
    ) -> Result<(), ErroEmissor> {
        if !matches!(
            estado_anterior,
            EstadoOperacao::Preparada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::NaoEncontrada
        ) {
            return Ok(());
        }
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let alteradas = tx.execute(
            "UPDATE operacoes SET estado = ?2, atualizado_em = ?3
             WHERE id = ?1 AND estado = 'enviada'",
            params![id, estado_anterior.as_str(), agora()],
        )?;
        if alteradas == 1 {
            tx.execute("DELETE FROM reservas_nfe WHERE operacao = ?1", [id])?;
        }
        tx.commit()?;
        Ok(())
    }

    /// Persiste uma autorização.
    pub fn marcar_autorizada(
        &mut self,
        id: i64,
        chave_nfse: &str,
        xml_retorno: &str,
        protocolo: Option<&str>,
    ) -> Result<(), ErroEmissor> {
        self.marcar_autorizada_em(id, chave_nfse, Some(xml_retorno), protocolo, None, agora())
    }

    pub(crate) fn marcar_autorizada_em(
        &mut self,
        id: i64,
        chave_nfse: &str,
        xml_retorno: Option<&str>,
        protocolo: Option<&str>,
        erro: Option<&str>,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let alvo: Option<(String, String, String)> = tx
            .query_row(
                "SELECT empresa, ambiente, tipo FROM operacoes WHERE id = ?1",
                [id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        let estado_final = match alvo {
            Some((empresa, ambiente, tipo_txt)) => {
                let empresa =
                    Cnpj::parse(&empresa).map_err(|erro| ErroEmissor::Journal(erro.to_string()))?;
                let ambiente = ambiente_de_str(&ambiente)?;
                let tipo = TipoOperacao::from_str(&tipo_txt)?;
                let cancelada = tipo == TipoOperacao::EmitirNfe
                    && cancelamento_nfe_confirmado(&tx, &empresa, ambiente, chave_nfse)?;
                if cancelada { "cancelada" } else { "autorizada" }
            }
            None => "autorizada",
        };
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = ?2, chave_nfse = ?3, xml_retorno = ?4, protocolo = ?5,
                 erro = ?6, atualizado_em = ?7
             WHERE id = ?1
               AND (estado IN ('enviada','desconhecida')
                    OR (estado = 'preparada' AND ?4 IS NOT NULL))",
            params![
                id,
                estado_final,
                chave_nfse,
                xml_retorno,
                protocolo,
                erro,
                instante
            ],
        )?;
        if alteradas == 1 {
            tx.commit()?;
            return Ok(());
        }
        drop(tx);
        self.exigir_transicao(id, alteradas, "marcar autorizada")
    }

    /// Persiste uma rejeição.
    pub fn marcar_rejeitada(&mut self, id: i64, erro: &str) -> Result<(), ErroEmissor> {
        self.marcar_rejeitada_em(id, erro, agora())
    }

    pub(crate) fn marcar_rejeitada_em(
        &mut self,
        id: i64,
        erro: &str,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let alteradas = tx.execute(
            "UPDATE operacoes SET estado = 'rejeitada', erro = ?2, atualizado_em = ?3
             WHERE id = ?1 AND estado IN ('enviada','desconhecida')",
            params![id, erro, instante],
        )?;
        if alteradas == 1 {
            atualizar_tentativa_evento_nfe(&tx, id, "pode_ter_chegado", instante)?;
            tx.commit()?;
            return Ok(());
        }
        drop(tx);
        self.exigir_transicao(id, alteradas, "marcar rejeitada")
    }

    /// Persiste uma falha antes do envio.
    pub fn marcar_falha_antes_envio(&mut self, id: i64, erro: &str) -> Result<(), ErroEmissor> {
        self.marcar_falha_antes_envio_em(id, erro, agora())
    }

    pub(crate) fn marcar_falha_antes_envio_em(
        &mut self,
        id: i64,
        erro: &str,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = 'falha_antes_envio', erro = ?2, atualizado_em = ?3
             WHERE id = ?1 AND estado IN ('enviada')",
            params![id, erro, instante],
        )?;
        if alteradas == 1 {
            atualizar_tentativa_evento_nfe(&tx, id, "falha_antes_transmissao", instante)?;
            tx.commit()?;
            return Ok(());
        }
        drop(tx);
        self.exigir_transicao(id, alteradas, "marcar falha antes do envio")
    }

    /// Persiste um resultado desconhecido.
    pub fn marcar_desconhecida(&mut self, id: i64, erro: &str) -> Result<(), ErroEmissor> {
        self.marcar_desconhecida_em(id, erro, agora())
    }

    pub(crate) fn marcar_desconhecida_em(
        &mut self,
        id: i64,
        erro: &str,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let alteradas = tx.execute(
            "UPDATE operacoes SET estado = 'desconhecida', erro = ?2, atualizado_em = ?3
             WHERE id = ?1 AND estado IN ('enviada','desconhecida')",
            params![id, erro, instante],
        )?;
        if alteradas == 1 {
            atualizar_tentativa_evento_nfe(&tx, id, "pode_ter_chegado", instante)?;
            tx.commit()?;
            return Ok(());
        }
        drop(tx);
        self.exigir_transicao(id, alteradas, "marcar desconhecida")
    }

    /// Persiste que a operação não foi encontrada na reconciliação.
    pub fn marcar_nao_encontrada(&mut self, id: i64, detalhe: &str) -> Result<(), ErroEmissor> {
        self.marcar_nao_encontrada_em(id, detalhe, agora())
    }

    pub(crate) fn marcar_nao_encontrada_em(
        &mut self,
        id: i64,
        detalhe: &str,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE operacoes
             SET estado = 'nao_encontrada', erro = ?2, atualizado_em = ?3
             WHERE id = ?1 AND estado IN ('enviada','desconhecida')",
            params![id, detalhe, instante],
        )?;
        self.exigir_transicao(id, alteradas, "marcar não encontrada")
    }

    /// Persiste um evento de cancelamento registrado.
    pub fn marcar_cancelada(&mut self, id: i64, xml_evento: &str) -> Result<(), ErroEmissor> {
        self.marcar_cancelada_em(id, xml_evento, agora())
    }

    pub(crate) fn marcar_cancelada_em(
        &mut self,
        id: i64,
        xml_evento: &str,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE operacoes
             SET estado = 'cancelada', xml_retorno = ?2, erro = NULL, atualizado_em = ?3
             WHERE id = ?1 AND estado IN ('autorizada','enviada','desconhecida')",
            params![id, xml_evento, instante],
        )?;
        self.exigir_transicao(id, alteradas, "marcar cancelada")
    }

    /// Marca como cancelada a emissão de NF-e autorizada de uma chave.
    ///
    /// Retorna `true` quando uma operação `EmitirNfe` em estado `autorizada`
    /// foi efetivamente cancelada. Ausência de operação ou estado diferente de
    /// `autorizada` não é erro e devolve `false` sem alterar nada.
    pub fn cancelar_emissao_nfe(
        &mut self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        chave: &str,
    ) -> Result<bool, ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE operacoes
             SET estado = 'cancelada', erro = NULL, atualizado_em = ?4
             WHERE empresa = ?1 AND ambiente = ?2 AND tipo = ?3 AND chave_operacao = ?5
               AND estado IN ('autorizada')",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                TipoOperacao::EmitirNfe.as_str(),
                agora(),
                chave
            ],
        )?;
        if alteradas > 1 {
            return Err(ErroEmissor::Journal(
                "mais de uma emissão de NF-e cancelada para a mesma chave".to_owned(),
            ));
        }
        Ok(alteradas == 1)
    }

    /// Persiste o cancelamento confirmado de NF-e e cancela a emissão local
    /// na mesma transação.
    #[cfg(feature = "nfe-sha1")]
    pub(crate) fn marcar_cancelamento_nfe_confirmado(
        &mut self,
        id: i64,
        xml_evento: Option<&str>,
        protocolo: Option<&str>,
        erro: Option<&str>,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let alvo: Option<(String, String, String, String, String)> = tx
            .query_row(
                "SELECT empresa, ambiente, tipo, chave_operacao, xml_preparado
                 FROM operacoes WHERE id = ?1",
                [id],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((empresa, ambiente, tipo_txt, chave_operacao, xml_preparado)) = alvo else {
            return Err(ErroEmissor::OperacaoNaoEncontrada(id));
        };
        if TipoOperacao::from_str(&tipo_txt)? != TipoOperacao::CancelarNfe {
            return Err(ErroEmissor::Journal(
                "conclusão atômica só se aplica a cancelamento de NF-e".to_owned(),
            ));
        }
        let ambiente = ambiente_de_str(&ambiente)?;
        let documento = Documento::parse(xml_preparado.as_bytes())?;
        let inf = inf_evento_nfe(&documento).ok_or(ErroEmissor::Divergencia {
            campo: "evento de NF-e",
        })?;
        let chave = inf
            .primeiro_filho("chNFe")
            .map(crate::xml::Elemento::texto)
            .map(|texto| texto.trim().to_owned())
            .filter(|texto| !texto.is_empty())
            .ok_or(ErroEmissor::Divergencia {
                campo: "evento.chNFe",
            })?;
        let id_evento = inf
            .atributo("Id")
            .map(str::to_owned)
            .unwrap_or(chave_operacao);
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET estado = 'autorizada', chave_nfse = ?2, xml_retorno = ?3, protocolo = ?4,
                 erro = ?5, atualizado_em = ?6
             WHERE id = ?1
               AND (estado IN ('enviada','desconhecida')
                    OR (estado = 'preparada' AND ?3 IS NOT NULL))",
            params![id, id_evento, xml_evento, protocolo, erro, instante],
        )?;
        if alteradas != 1 {
            let estado: Option<String> = tx
                .query_row("SELECT estado FROM operacoes WHERE id = ?1", [id], |row| {
                    row.get(0)
                })
                .optional()?;
            drop(tx);
            let Some(estado) = estado else {
                return Err(ErroEmissor::OperacaoNaoEncontrada(id));
            };
            let estado = EstadoOperacao::from_str(&estado)?;
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: estado.as_str(),
                acao: "marcar cancelamento de NF-e",
            });
        }
        tx.execute(
            "UPDATE operacoes
             SET estado = 'cancelada', erro = NULL, atualizado_em = ?4
             WHERE empresa = ?1 AND ambiente = ?2 AND tipo = 'nfe:emitir'
               AND chave_operacao = ?3 AND estado = 'autorizada'",
            params![empresa, ambiente_str(ambiente), chave, instante],
        )?;
        atualizar_tentativa_evento_nfe(&tx, id, "pode_ter_chegado", instante)?;
        tx.commit()?;
        Ok(())
    }

    /// XML do evento de cancelamento confirmado de uma NFS-e, se houver.
    pub(crate) fn evento_cancelamento_nfse(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        chave: &str,
    ) -> Result<Option<String>, ErroEmissor> {
        evento_cancelamento_nfse_confirmado(&self.conn, empresa, ambiente, chave)
    }

    /// Persiste a denegação com a chave e o protocolo, quando houver.
    pub fn marcar_denegada(
        &mut self,
        id: i64,
        chave: &str,
        protocolo: Option<&str>,
        erro: &str,
    ) -> Result<(), ErroEmissor> {
        self.marcar_denegada_em(id, chave, protocolo, erro, agora())
    }

    pub(crate) fn marcar_denegada_em(
        &mut self,
        id: i64,
        chave: &str,
        protocolo: Option<&str>,
        erro: &str,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let alteradas = self.conn.execute(
            "UPDATE operacoes
             SET estado = 'denegada', chave_nfse = ?2, protocolo = ?3, erro = ?4,
                 atualizado_em = ?5
             WHERE id = ?1 AND estado IN ('enviada','desconhecida')",
            params![id, chave, protocolo, erro, instante],
        )?;
        self.exigir_transicao(id, alteradas, "marcar denegada")
    }

    fn exigir_transicao(
        &self,
        id: i64,
        alteradas: usize,
        acao: &'static str,
    ) -> Result<(), ErroEmissor> {
        if alteradas == 1 {
            return Ok(());
        }
        let estado: Option<String> = self
            .conn
            .query_row("SELECT estado FROM operacoes WHERE id = ?1", [id], |row| {
                row.get(0)
            })
            .optional()?;
        let Some(estado) = estado else {
            return Err(ErroEmissor::OperacaoNaoEncontrada(id));
        };
        let estado = EstadoOperacao::from_str(&estado)?;
        Err(ErroEmissor::EstadoInvalido {
            id,
            estado: estado.as_str(),
            acao,
        })
    }

    /// Reserva o próximo número da DPS para empresa/ambiente/série.
    ///
    /// Usa o modelo `DPS` na tabela `numeracao`, independente do modelo `55`
    /// da NF-e, com reserva atômica no SQLite inclusive entre conexões.
    pub fn reservar_numero_dps(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        serie: u32,
    ) -> Result<u64, ErroEmissor> {
        if !(1..=49_999).contains(&serie) {
            return Err(ErroEmissor::Journal(format!(
                "série de DPS fora de 1..=49999: {serie}"
            )));
        }
        let numero: i64 = self.conn.query_row(
            "INSERT INTO numeracao (empresa, ambiente, modelo, serie, ultimo)
             VALUES (?1, ?2, 'DPS', ?3, 1)
             ON CONFLICT(empresa, ambiente, modelo, serie)
             DO UPDATE SET ultimo = ultimo + 1
             RETURNING ultimo",
            params![empresa.as_str(), ambiente_str(ambiente), i64::from(serie)],
            |row| row.get(0),
        )?;
        let numero = u64::try_from(numero)
            .map_err(|_| ErroEmissor::Journal("numeração da DPS negativa".to_owned()))?;
        if numero > 999_999_999_999_999 {
            return Err(ErroEmissor::Journal(
                "numeração da DPS acima do limite".to_owned(),
            ));
        }
        Ok(numero)
    }

    /// Último número de DPS reservado para empresa, ambiente e série.
    pub fn ultimo_numero_dps(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        serie: u32,
    ) -> Result<Option<u64>, ErroEmissor> {
        let valor: Option<i64> = self
            .conn
            .query_row(
                "SELECT ultimo FROM numeracao
                 WHERE empresa = ?1 AND ambiente = ?2 AND modelo = 'DPS' AND serie = ?3",
                params![empresa.as_str(), ambiente_str(ambiente), i64::from(serie)],
                |row| row.get(0),
            )
            .optional()?;
        valor
            .map(|numero| {
                u64::try_from(numero)
                    .map_err(|_| ErroEmissor::Journal("numeração da DPS negativa".to_owned()))
            })
            .transpose()
    }

    /// Registra um salto de numeração da DPS e troca a chave/XML da operação
    /// na mesma transação.
    ///
    /// Só aceita a transição `enviada -> enviada`; qualquer outro estado falha
    /// sem alterar a operação nem gravar o salto. A evidência do número
    /// anterior é preservada e a nova tentativa do número novo é reservada na
    /// mesma transação.
    #[allow(clippy::too_many_arguments)]
    pub fn registrar_salto_dps(
        &mut self,
        id: i64,
        tentativa: u32,
        numero_anterior: u64,
        numero_novo: u64,
        motivo: &str,
        chave_operacao: &str,
        xml_preparado: &str,
        xml_enviado: &str,
    ) -> Result<(), ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let dados = dados_operacao(&tx, id)?.ok_or(ErroEmissor::OperacaoNaoEncontrada(id))?;
        if dados.estado != EstadoOperacao::Enviada {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: dados.estado.as_str(),
                acao: "registrar salto de DPS",
            });
        }
        materializar_evidencia_legada(&tx, id, &dados)?;
        let agora = agora();
        let situacao_nova = situacao_da_identidade(&tx, id, chave_operacao, &dados)?;
        let hash = hash_conteudo(xml_preparado);
        let alteradas = tx.execute(
            "UPDATE operacoes
             SET chave_operacao = ?2, hash_conteudo = ?3, xml_preparado = ?4,
                 xml_enviado = ?5, estado = 'enviada', atualizado_em = ?6
             WHERE id = ?1 AND estado = 'enviada'",
            params![id, chave_operacao, hash, xml_preparado, xml_enviado, agora],
        )?;
        if alteradas != 1 {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: dados.estado.as_str(),
                acao: "registrar salto de DPS",
            });
        }
        tx.execute(
            "INSERT INTO saltos_dps
             (operacao, tentativa, numero_anterior, numero_novo, motivo, em)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                id,
                i64::from(tentativa),
                i64::try_from(numero_anterior).map_err(|_| {
                    ErroEmissor::Journal("número anterior fora de i64".to_owned())
                })?,
                i64::try_from(numero_novo)
                    .map_err(|_| ErroEmissor::Journal("número novo fora de i64".to_owned()))?,
                motivo,
                agora
            ],
        )?;
        inserir_tentativa(
            &tx,
            id,
            chave_operacao,
            situacao_nova == SituacaoEnvio::PrimeiroEnvio,
            agora,
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Saltos de numeração registrados para a operação, em ordem de tentativa.
    pub fn saltos_dps(&self, operacao: i64) -> Result<Vec<SaltoDps>, ErroEmissor> {
        let mut stmt = self.conn.prepare(
            "SELECT operacao, tentativa, numero_anterior, numero_novo, motivo, em
             FROM saltos_dps WHERE operacao = ?1 ORDER BY tentativa",
        )?;
        let linhas = stmt
            .query_map([operacao], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        linhas
            .into_iter()
            .map(
                |(operacao, tentativa, numero_anterior, numero_novo, motivo, em)| {
                    Ok(SaltoDps {
                        operacao,
                        tentativa: u32::try_from(tentativa).map_err(|_| {
                            ErroEmissor::Journal("tentativa de salto inválida".to_owned())
                        })?,
                        numero_anterior: u64::try_from(numero_anterior).map_err(|_| {
                            ErroEmissor::Journal("número anterior inválido".to_owned())
                        })?,
                        numero_novo: u64::try_from(numero_novo)
                            .map_err(|_| ErroEmissor::Journal("número novo inválido".to_owned()))?,
                        motivo,
                        em,
                    })
                },
            )
            .collect()
    }

    /// Reserva o próximo número da NF-e para empresa/ambiente/modelo/série.
    ///
    /// A reserva é atômica no SQLite, inclusive entre conexões.
    pub fn reservar_numero_nfe(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        serie: u32,
    ) -> Result<u64, ErroEmissor> {
        let numero: i64 = self.conn.query_row(
            "INSERT INTO numeracao (empresa, ambiente, modelo, serie, ultimo)
             VALUES (?1, ?2, '55', ?3, 1)
             ON CONFLICT(empresa, ambiente, modelo, serie)
             DO UPDATE SET ultimo = ultimo + 1
             RETURNING ultimo",
            params![empresa.as_str(), ambiente_str(ambiente), i64::from(serie)],
            |row| row.get(0),
        )?;
        u64::try_from(numero).map_err(|_| ErroEmissor::Journal("numeração negativa".to_owned()))
    }

    /// Cursor de distribuição do ADN, começando em zero.
    pub fn adn_cursor(&self, empresa: &Cnpj, ambiente: TpAmb) -> Result<i64, ErroEmissor> {
        Ok(self
            .conn
            .query_row(
                "SELECT ultimo_nsu FROM adn_cursor WHERE empresa = ?1 AND ambiente = ?2",
                params![empresa.as_str(), ambiente_str(ambiente)],
                |row| row.get(0),
            )
            .optional()?
            .unwrap_or(0))
    }

    /// Persiste documentos e avança o cursor na mesma transação.
    ///
    /// O cursor só é atualizado depois que os documentos foram inseridos. NSUs
    /// repetidos são ignorados. Retorna quantos documentos eram novos.
    pub fn adn_persistir_lote(
        &mut self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        documentos: &[DocumentoDistribuido],
        novo_cursor: u64,
    ) -> Result<usize, ErroEmissor> {
        let tx = self
            .conn
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let agora = agora();
        let mut novos = 0_usize;
        for documento in documentos {
            let inseridos = tx.execute(
                "INSERT OR IGNORE INTO adn_documentos
                 (empresa, ambiente, nsu, chave_acesso, tipo_documento, tipo_evento, xml,
                  data_hora_geracao, criado_em)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    i64::try_from(documento.nsu)
                        .map_err(|_| ErroEmissor::Journal("NSU fora de i64".to_owned()))?,
                    documento.chave_acesso,
                    documento.tipo_documento.as_str(),
                    documento.tipo_evento,
                    documento.xml,
                    documento.data_hora_geracao,
                    agora
                ],
            )?;
            novos += inseridos;
        }
        tx.execute(
            "INSERT INTO adn_cursor (empresa, ambiente, ultimo_nsu, atualizado_em)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(empresa, ambiente) DO UPDATE SET
                 ultimo_nsu = MAX(ultimo_nsu, excluded.ultimo_nsu),
                 atualizado_em = excluded.atualizado_em",
            params![
                empresa.as_str(),
                ambiente_str(ambiente),
                i64::try_from(novo_cursor)
                    .map_err(|_| ErroEmissor::Journal("cursor fora de i64".to_owned()))?,
                agora
            ],
        )?;
        tx.commit()?;
        Ok(novos)
    }

    /// Documentos do ADN já persistidos, ordenados por NSU.
    pub fn adn_documentos(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
    ) -> Result<Vec<DocumentoAdnArmazenado>, ErroEmissor> {
        let mut stmt = self.conn.prepare(
            "SELECT nsu, chave_acesso, tipo_documento, tipo_evento, xml, data_hora_geracao
             FROM adn_documentos WHERE empresa = ?1 AND ambiente = ?2 ORDER BY nsu",
        )?;
        let linhas = stmt
            .query_map(params![empresa.as_str(), ambiente_str(ambiente)], |row| {
                Ok(DocumentoAdnArmazenado {
                    nsu: row.get(0)?,
                    chave_acesso: row.get(1)?,
                    tipo_documento: row.get(2)?,
                    tipo_evento: row.get(3)?,
                    xml: row.get(4)?,
                    data_hora_geracao: row.get(5)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(linhas)
    }

    /// Documentos do ADN persistidos com paginação por cursor (`nsu > a_partir_nsu`).
    pub fn adn_documentos_paginados(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
        a_partir_nsu: i64,
        limite: usize,
    ) -> Result<Vec<DocumentoAdnArmazenado>, ErroEmissor> {
        if limite == 0 {
            return Ok(Vec::new());
        }
        let limite_sql = i64::try_from(limite).unwrap_or(i64::MAX);
        let mut stmt = self.conn.prepare(
            "SELECT nsu, chave_acesso, tipo_documento, tipo_evento, xml, data_hora_geracao
             FROM adn_documentos
             WHERE empresa = ?1 AND ambiente = ?2 AND nsu > ?3
             ORDER BY nsu
             LIMIT ?4",
        )?;
        let linhas = stmt
            .query_map(
                params![
                    empresa.as_str(),
                    ambiente_str(ambiente),
                    a_partir_nsu,
                    limite_sql
                ],
                |row| {
                    Ok(DocumentoAdnArmazenado {
                        nsu: row.get(0)?,
                        chave_acesso: row.get(1)?,
                        tipo_documento: row.get(2)?,
                        tipo_evento: row.get(3)?,
                        xml: row.get(4)?,
                        data_hora_geracao: row.get(5)?,
                    })
                },
            )?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(linhas)
    }

    /// Lista operações não-terminais da empresa no ambiente, ordenadas por `id`.
    ///
    /// Útil para descoberta e reconciliação de pendências após crash ou reinício.
    pub fn listar_pendentes(
        &self,
        empresa: &Cnpj,
        ambiente: TpAmb,
    ) -> Result<Vec<Operacao>, ErroEmissor> {
        let mut stmt = self.conn.prepare(
            "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                    xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                    criado_em, atualizado_em, id_venda, identidade_pedido
             FROM operacoes
             WHERE empresa = ?1 AND ambiente = ?2
               AND estado IN ('preparada', 'enviada', 'desconhecida', 'falha_antes_envio', 'nao_encontrada')
             ORDER BY id ASC",
        )?;
        let linhas =
            stmt.query_map(params![empresa.as_str(), ambiente_str(ambiente)], ler_linha)?;
        let mut operacoes = Vec::new();
        for linha in linhas {
            operacoes.push(linha??);
        }
        Ok(operacoes)
    }

    /// Total de operações da empresa no ambiente, para diagnóstico e testes.
    pub fn total_operacoes(&self, empresa: &Cnpj, ambiente: TpAmb) -> Result<i64, ErroEmissor> {
        Ok(self.conn.query_row(
            "SELECT COUNT(*) FROM operacoes WHERE empresa = ?1 AND ambiente = ?2",
            params![empresa.as_str(), ambiente_str(ambiente)],
            |row| row.get(0),
        )?)
    }
}

fn ambiente_de_str(texto: &str) -> Result<TpAmb, ErroEmissor> {
    match texto {
        "producao" => Ok(TpAmb::Producao),
        "homologacao" => Ok(TpAmb::Homologacao),
        outro => Err(ErroEmissor::Journal(format!(
            "ambiente desconhecido: {outro}"
        ))),
    }
}

fn elemento_local<'a>(documento: &'a Documento, local: &str) -> Option<&'a crate::xml::Elemento> {
    documento
        .caminhos_por_local(local)
        .first()
        .and_then(|caminho| documento.elemento_em(caminho))
}

fn texto_filho(elemento: &crate::xml::Elemento, local: &str) -> Option<String> {
    elemento
        .primeiro_filho(local)
        .map(crate::xml::Elemento::texto)
        .map(|texto| texto.trim().to_owned())
        .filter(|texto| !texto.is_empty())
}

pub(crate) fn inf_ped_reg(documento: &Documento) -> Option<&crate::xml::Elemento> {
    documento
        .raiz()
        .primeiro_filho("infPedReg")
        .or_else(|| elemento_local(documento, "infPedReg"))
}

pub(crate) fn dados_inf_ped_reg(
    documento: &Documento,
) -> Result<(String, InscricaoFederal), ErroEmissor> {
    let inf = inf_ped_reg(documento).ok_or(ErroEmissor::Divergencia {
        campo: "evento.infPedReg",
    })?;
    let chave = texto_filho(inf, "chNFSe").ok_or(ErroEmissor::Divergencia {
        campo: "evento.chave",
    })?;
    let autor = if let Some(cnpj) = inf.primeiro_filho("CNPJAutor") {
        InscricaoFederal::parse(cnpj.texto().trim())?
    } else if let Some(cpf) = inf.primeiro_filho("CPFAutor") {
        InscricaoFederal::parse(cpf.texto().trim())?
    } else {
        return Err(ErroEmissor::Divergencia {
            campo: "evento.autor",
        });
    };
    Ok((chave, autor))
}

pub(crate) fn inf_evento_nfe(documento: &Documento) -> Option<&crate::xml::Elemento> {
    documento
        .raiz()
        .primeiro_filho("infEvento")
        .or_else(|| elemento_local(documento, "infEvento"))
}

fn prefixo_nota_cancelamento(tipo: TipoOperacao, chave: &str) -> String {
    let tamanho = match tipo {
        TipoOperacao::CancelarNfse => TAMANHO_PREFIXO_CANCELAMENTO_NFSE,
        TipoOperacao::CancelarNfe => TAMANHO_PREFIXO_CANCELAMENTO_NFE,
        _ => return chave.to_owned(),
    };
    chave.get(..tamanho).unwrap_or(chave).to_owned()
}

#[derive(Debug, PartialEq, Eq)]
enum IntencaoCancelamento {
    Nfse {
        autor: InscricaoFederal,
        motivo: String,
        descricao: String,
    },
    Nfe {
        orgao: String,
        cnpj: String,
        protocolo: String,
        justificativa: String,
        sequencia: String,
    },
}

fn intencao_cancelamento(
    tipo: TipoOperacao,
    xml: &str,
) -> Result<IntencaoCancelamento, ErroEmissor> {
    let documento = Documento::parse(xml.as_bytes())?;
    match tipo {
        TipoOperacao::CancelarNfse => {
            let (_, autor) = dados_inf_ped_reg(&documento)?;
            let inf = inf_ped_reg(&documento).ok_or(ErroEmissor::Divergencia {
                campo: "evento.infPedReg",
            })?;
            let evento = inf
                .primeiro_filho("e101101")
                .or_else(|| elemento_local(&documento, "e101101"))
                .ok_or(ErroEmissor::Divergencia {
                    campo: "evento.e101101",
                })?;
            let motivo = texto_filho(evento, "cMotivo").ok_or(ErroEmissor::Divergencia {
                campo: "evento.cMotivo",
            })?;
            let descricao = texto_filho(evento, "xMotivo").ok_or(ErroEmissor::Divergencia {
                campo: "evento.xMotivo",
            })?;
            Ok(IntencaoCancelamento::Nfse {
                autor,
                motivo,
                descricao,
            })
        }
        TipoOperacao::CancelarNfe => {
            let inf = inf_evento_nfe(&documento).ok_or(ErroEmissor::Divergencia {
                campo: "evento.infEvento",
            })?;
            let orgao = texto_filho(inf, "cOrgao").ok_or(ErroEmissor::Divergencia {
                campo: "evento.cOrgao",
            })?;
            let cnpj = texto_filho(inf, "CNPJ").ok_or(ErroEmissor::Divergencia {
                campo: "evento.CNPJ",
            })?;
            let sequencia = texto_filho(inf, "nSeqEvento")
                .map(|valor| {
                    valor
                        .parse::<u8>()
                        .map(|numero| numero.to_string())
                        .unwrap_or(valor)
                })
                .ok_or(ErroEmissor::Divergencia {
                    campo: "evento.nSeqEvento",
                })?;
            let det = inf
                .primeiro_filho("detEvento")
                .ok_or(ErroEmissor::Divergencia {
                    campo: "evento.detEvento",
                })?;
            let protocolo = texto_filho(det, "nProt").ok_or(ErroEmissor::Divergencia {
                campo: "evento.nProt",
            })?;
            let justificativa = texto_filho(det, "xJust").ok_or(ErroEmissor::Divergencia {
                campo: "evento.xJust",
            })?;
            Ok(IntencaoCancelamento::Nfe {
                orgao,
                cnpj,
                protocolo,
                justificativa,
                sequencia,
            })
        }
        _ => Err(ErroEmissor::Journal(
            "intenção só se aplica a cancelamento".to_owned(),
        )),
    }
}

fn operacoes_cancelamento_da_nota(
    conn: &Connection,
    empresa: &Cnpj,
    ambiente: TpAmb,
    tipo: TipoOperacao,
    prefixo: &str,
) -> Result<Vec<Operacao>, ErroEmissor> {
    let mut stmt = conn.prepare(
        "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
                xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro,
                criado_em, atualizado_em, id_venda, identidade_pedido
         FROM operacoes
         WHERE empresa = ?1 AND ambiente = ?2 AND tipo = ?3
           AND substr(chave_operacao, 1, length(?4)) = ?4
         ORDER BY id DESC",
    )?;
    let linhas = stmt.query_map(
        params![
            empresa.as_str(),
            ambiente_str(ambiente),
            tipo.as_str(),
            prefixo
        ],
        ler_linha,
    )?;
    let mut operacoes = Vec::new();
    for linha in linhas {
        operacoes.push(linha??);
    }
    Ok(operacoes)
}

fn chave_disponivel_cancelamento(
    conn: &Connection,
    empresa: &Cnpj,
    ambiente: TpAmb,
    tipo: TipoOperacao,
    chave_natural: &str,
) -> Result<String, ErroEmissor> {
    let prefixo = format!("{chave_natural}-");
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM operacoes
         WHERE empresa = ?1 AND ambiente = ?2 AND tipo = ?3
           AND (chave_operacao = ?4 OR substr(chave_operacao, 1, length(?5)) = ?5)",
        params![
            empresa.as_str(),
            ambiente_str(ambiente),
            tipo.as_str(),
            chave_natural,
            prefixo
        ],
        |row| row.get(0),
    )?;
    if total == 0 {
        return Ok(chave_natural.to_owned());
    }
    Ok(format!("{chave_natural}-{}", total.saturating_add(1)))
}

fn atualizar_tentativa_evento_nfe(
    conn: &Connection,
    id: i64,
    estado: &str,
    instante: i64,
) -> Result<(), ErroEmissor> {
    let tipo: Option<String> = conn
        .query_row("SELECT tipo FROM operacoes WHERE id = ?1", [id], |row| {
            row.get(0)
        })
        .optional()?;
    if tipo.as_deref() != Some(TipoOperacao::CancelarNfe.as_str()) {
        return Ok(());
    }
    let tentativa: Option<i64> = conn
        .query_row(
            "SELECT id FROM tentativas_envio WHERE operacao = ?1 ORDER BY id DESC LIMIT 1",
            [id],
            |row| row.get(0),
        )
        .optional()?;
    if let Some(tentativa) = tentativa {
        conn.execute(
            "UPDATE tentativas_envio SET estado = ?2, atualizada_em = ?3
             WHERE id = ?1 AND estado = 'reservada'",
            params![tentativa, estado, instante],
        )?;
    }
    Ok(())
}

fn chave_evento_nfse_do_xml(xml: &str) -> Option<String> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = inf_ped_reg(&documento)?;
    texto_filho(inf, "chNFSe")
}

fn operacao_bloqueia_nova_transmissao(conn: &Connection, id: i64) -> Result<bool, ErroEmissor> {
    let Some(dados) = dados_operacao(conn, id)? else {
        return Ok(false);
    };
    match dados.estado {
        EstadoOperacao::Rejeitada => Ok(false),
        EstadoOperacao::Preparada | EstadoOperacao::FalhaAntesDoEnvio => Ok(
            situacao_da_identidade(conn, id, &dados.chave_operacao, &dados)?
                == SituacaoEnvio::PodeTerChegado,
        ),
        EstadoOperacao::Enviada
        | EstadoOperacao::Autorizada
        | EstadoOperacao::Desconhecida
        | EstadoOperacao::Denegada
        | EstadoOperacao::NaoEncontrada
        | EstadoOperacao::Cancelada => Ok(true),
    }
}

fn conferir_transmissao_unica_cancelamento(
    conn: &Connection,
    id: i64,
    dados: &DadosOperacao,
) -> Result<(), ErroEmissor> {
    if !matches!(
        dados.tipo,
        TipoOperacao::CancelarNfse | TipoOperacao::CancelarNfe
    ) {
        return Ok(());
    }
    let prefixo = prefixo_nota_cancelamento(dados.tipo, &dados.chave_operacao);
    let operacoes =
        operacoes_cancelamento_da_nota(conn, &dados.empresa, dados.ambiente, dados.tipo, &prefixo)?;
    if operacoes.first().map(|operacao| operacao.id) != Some(id) {
        return Err(ErroEmissor::ConflitoIdempotencia {
            chave: dados.chave_operacao.clone(),
        });
    }
    for operacao in operacoes.iter().skip(1) {
        if operacao_bloqueia_nova_transmissao(conn, operacao.id)? {
            return Err(ErroEmissor::ConflitoIdempotencia {
                chave: dados.chave_operacao.clone(),
            });
        }
    }
    Ok(())
}

fn evento_nfse_cancela_xml(xml: &str, empresa: &Cnpj, ambiente: TpAmb, chave: &str) -> bool {
    let Ok(chave_nfse) = ChaveNfse::parse(chave, ambiente) else {
        return false;
    };
    let Ok(documento) = Documento::parse(xml.as_bytes()) else {
        return false;
    };
    let autor = InscricaoFederal::Cnpj(*empresa);
    crate::nfse::validar_evento_cancelamento(
        &documento,
        &chave_nfse,
        &autor,
        SEQUENCIA_CANCELAMENTO,
        ambiente,
    )
    .is_ok()
}

fn evento_cancelamento_nfse_confirmado(
    conn: &Connection,
    empresa: &Cnpj,
    ambiente: TpAmb,
    chave: &str,
) -> Result<Option<String>, ErroEmissor> {
    let prefixo = format!("PRE{chave}101101");
    let xmls = {
        let mut stmt = conn.prepare(
            "SELECT xml_retorno FROM operacoes
             WHERE empresa = ?1 AND ambiente = ?2 AND tipo = 'nfse:cancelar'
               AND estado = 'cancelada' AND xml_retorno IS NOT NULL
               AND substr(chave_operacao, 1, length(?3)) = ?3
             ORDER BY id DESC",
        )?;
        stmt.query_map(
            params![empresa.as_str(), ambiente_str(ambiente), prefixo],
            |row| row.get::<_, String>(0),
        )?
        .collect::<Result<Vec<_>, _>>()?
    };
    for xml in xmls {
        if evento_nfse_cancela_xml(&xml, empresa, ambiente, chave) {
            return Ok(Some(xml));
        }
    }
    Ok(None)
}

fn cancelar_emissao_nfse_por_chave(
    conn: &Connection,
    empresa: &Cnpj,
    ambiente: TpAmb,
    chave: &str,
    instante: i64,
) -> Result<(), ErroEmissor> {
    conn.execute(
        "UPDATE operacoes
         SET estado = 'cancelada', erro = NULL, atualizado_em = ?4
         WHERE empresa = ?1 AND ambiente = ?2 AND tipo = 'nfse:emitir'
           AND chave_nfse = ?3 AND estado = 'autorizada'",
        params![empresa.as_str(), ambiente_str(ambiente), chave, instante],
    )?;
    Ok(())
}

fn cancelamento_nfe_confirmado(
    conn: &Connection,
    empresa: &Cnpj,
    ambiente: TpAmb,
    chave: &str,
) -> Result<bool, ErroEmissor> {
    let prefixo = format!("ID110111{chave}");
    let linhas = {
        let mut stmt = conn.prepare(
            "SELECT xml_retorno, protocolo, erro FROM operacoes
             WHERE empresa = ?1 AND ambiente = ?2 AND tipo = 'nfe:cancelar'
               AND estado IN ('autorizada','cancelada')
               AND substr(chave_operacao, 1, length(?3)) = ?3",
        )?;
        stmt.query_map(
            params![empresa.as_str(), ambiente_str(ambiente), prefixo],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, Option<String>>(2)?,
                ))
            },
        )?
        .collect::<Result<Vec<_>, _>>()?
    };
    Ok(linhas.into_iter().any(|(xml, protocolo, erro)| {
        let evento_valido = xml
            .as_deref()
            .is_some_and(|xml| crate::danfe::evento_cancela_nfe(xml, chave));
        let duplicidade = match protocolo.as_deref() {
            Some("") => xml
                .as_deref()
                .is_some_and(|xml| duplicidade_cancelamento_nfe(xml, chave)),
            None => {
                xml.is_none()
                    && codigo_e_motivo_erro_nfe(erro.as_deref().unwrap_or_default()).0 == 573
            }
            Some(_) => false,
        };
        evento_valido || duplicidade
    }))
}

fn duplicidade_cancelamento_nfe(xml: &str, chave: &str) -> bool {
    let Ok(documento) = Documento::parse(xml.as_bytes()) else {
        return false;
    };
    documento
        .caminhos_por_local("retEvento")
        .into_iter()
        .filter_map(|caminho| documento.elemento_em(&caminho))
        .filter_map(|ret| ret.primeiro_filho("infEvento"))
        .any(|inf| {
            texto_filho(inf, "cStat").as_deref() == Some("573")
                && texto_filho(inf, "tpEvento").as_deref() == Some("110111")
                && texto_filho(inf, "chNFe").as_deref() == Some(chave)
        })
}

#[cfg(feature = "nfe-sha1")]
pub(crate) fn codigo_retorno_nfe(xml: &str) -> Option<u16> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = inf_evento_nfe(&documento).or_else(|| elemento_local(&documento, "infInut"));
    let valor = inf
        .and_then(|inf| inf.primeiro_filho("cStat"))
        .or_else(|| documento.raiz().primeiro_filho("cStat"))
        .map(crate::xml::Elemento::texto)?;
    valor.trim().parse().ok()
}

pub(crate) fn codigo_e_motivo_erro_nfe(detalhe: &str) -> (u16, String) {
    match detalhe.split_once(": ") {
        Some((codigo, motivo)) => (codigo.trim().parse().unwrap_or(0), motivo.to_owned()),
        None => (0, detalhe.to_owned()),
    }
}

fn reconciliar_cancelamentos_nfse_legados(conn: &mut Connection) -> Result<(), ErroEmissor> {
    let candidatos = {
        let mut stmt = conn.prepare(
            "SELECT c.empresa, c.ambiente, e.chave_nfse, c.xml_retorno
             FROM operacoes c
             JOIN operacoes e
               ON e.empresa = c.empresa AND e.ambiente = c.ambiente
              AND e.tipo = 'nfse:emitir' AND e.estado = 'autorizada'
              AND e.chave_nfse = substr(c.chave_operacao, 4, 50)
             WHERE c.tipo = 'nfse:cancelar' AND c.estado = 'cancelada'
               AND c.xml_retorno IS NOT NULL",
        )?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
            ))
        })?
        .collect::<Result<Vec<_>, _>>()?
    };
    if candidatos.is_empty() {
        return Ok(());
    }
    let mut validos = Vec::new();
    for (empresa, ambiente, chave, xml) in candidatos {
        let Ok(empresa_cnpj) = Cnpj::parse(&empresa) else {
            continue;
        };
        let Ok(ambiente_tp) = ambiente_de_str(&ambiente) else {
            continue;
        };
        if evento_nfse_cancela_xml(&xml, &empresa_cnpj, ambiente_tp, &chave) {
            validos.push((empresa_cnpj, ambiente_tp, chave));
        }
    }
    if validos.is_empty() {
        return Ok(());
    }
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    let instante = agora();
    for (empresa, ambiente, chave) in validos {
        cancelar_emissao_nfse_por_chave(&tx, &empresa, ambiente, &chave, instante)?;
    }
    tx.commit()?;
    Ok(())
}

/// Converte emissões de NF-e legadas (0.1.0) gravadas como `rejeitada` por
/// `cStat 204` (duplicidade) para `desconhecida`, permitindo reconciliação.
fn reconciliar_nfe_204_legadas(conn: &Connection) -> Result<(), ErroEmissor> {
    conn.execute(
        "UPDATE operacoes
         SET estado = 'desconhecida', atualizado_em = ?1
         WHERE tipo = 'nfe:emitir'
           AND estado = 'rejeitada'
           AND (erro = '204' OR erro LIKE '204:%')",
        params![agora()],
    )?;
    Ok(())
}

fn criar_schema(conn: &Connection) -> Result<(), ErroEmissor> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS empresas (
             cnpj TEXT PRIMARY KEY,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('homologacao','producao')),
             certificado_id TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL
         );
         CREATE TABLE IF NOT EXISTS operacoes (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             tipo TEXT NOT NULL,
             chave_operacao TEXT NOT NULL,
             hash_conteudo TEXT NOT NULL,
             estado TEXT NOT NULL,
             xml_preparado TEXT NOT NULL,
             xml_enviado TEXT,
             xml_retorno TEXT,
             chave_nfse TEXT,
             protocolo TEXT,
             erro TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             id_venda TEXT,
             identidade_pedido TEXT,
             UNIQUE (empresa, ambiente, tipo, chave_operacao)
         );
         CREATE INDEX IF NOT EXISTS operacoes_empresa_estado
             ON operacoes (empresa, ambiente, estado);
         CREATE INDEX IF NOT EXISTS operacoes_chave_nfse
             ON operacoes (empresa, ambiente, tipo, chave_nfse);
         CREATE TABLE IF NOT EXISTS adn_cursor (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             ultimo_nsu INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente)
         );
         CREATE TABLE IF NOT EXISTS numeracao (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             modelo TEXT NOT NULL,
             serie INTEGER NOT NULL,
             ultimo INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, modelo, serie)
         );
         CREATE TABLE IF NOT EXISTS adn_documentos (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             nsu INTEGER NOT NULL,
             chave_acesso TEXT,
             tipo_documento TEXT NOT NULL,
             tipo_evento TEXT,
             xml TEXT NOT NULL,
             data_hora_geracao TEXT,
             criado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, nsu)
         );
         CREATE TABLE IF NOT EXISTS reservas_nfe (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             serie INTEGER NOT NULL,
             numero INTEGER NOT NULL,
             operacao INTEGER NOT NULL,
             em_voo INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (empresa, ambiente, serie, numero)
         );
         CREATE INDEX IF NOT EXISTS reservas_nfe_operacao
             ON reservas_nfe (operacao);",
    )?;
    Ok(())
}

fn garantir_schema_pedido(conn: &Connection) -> Result<(), ErroEmissor> {
    let mut stmt = conn.prepare("PRAGMA table_info(operacoes)")?;
    let colunas = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !colunas.iter().any(|nome| nome == "id_venda") {
        conn.execute_batch("ALTER TABLE operacoes ADD COLUMN id_venda TEXT;")?;
    }
    if !colunas.iter().any(|nome| nome == "identidade_pedido") {
        conn.execute_batch("ALTER TABLE operacoes ADD COLUMN identidade_pedido TEXT;")?;
    }
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS saltos_dps (
             operacao INTEGER NOT NULL,
             tentativa INTEGER NOT NULL,
             numero_anterior INTEGER NOT NULL,
             numero_novo INTEGER NOT NULL,
             motivo TEXT NOT NULL,
             em INTEGER NOT NULL,
             PRIMARY KEY (operacao, tentativa)
         );
         CREATE UNIQUE INDEX IF NOT EXISTS operacoes_id_venda_ativa
             ON operacoes (empresa, ambiente, id_venda)
             WHERE id_venda IS NOT NULL AND estado != 'rejeitada';
         CREATE TABLE IF NOT EXISTS reservas_nfe (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             serie INTEGER NOT NULL,
             numero INTEGER NOT NULL,
             operacao INTEGER NOT NULL,
             em_voo INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (empresa, ambiente, serie, numero)
         );
         CREATE INDEX IF NOT EXISTS reservas_nfe_operacao
             ON reservas_nfe (operacao);",
    )?;
    Ok(())
}

fn garantir_schema_tentativas(conn: &Connection) -> Result<(), ErroEmissor> {
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS tentativas_envio (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             operacao INTEGER NOT NULL,
             identidade_fiscal TEXT NOT NULL,
             numero_tentativa INTEGER NOT NULL,
             primeiro_envio INTEGER NOT NULL CHECK (primeiro_envio IN (0,1)),
             estado TEXT NOT NULL CHECK (
                 estado IN ('reservada','falha_antes_transmissao','pode_ter_chegado')
             ),
             reservada_em INTEGER NOT NULL,
             prazo_em INTEGER NOT NULL,
             reconciliacao_em INTEGER,
             atualizada_em INTEGER NOT NULL,
             UNIQUE (operacao, identidade_fiscal, numero_tentativa)
         );
         CREATE INDEX IF NOT EXISTS tentativas_envio_operacao
             ON tentativas_envio (operacao, id);",
    )?;
    Ok(())
}

fn schema_tentativas_completo(conn: &Connection) -> Result<bool, ErroEmissor> {
    let tabela: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'tentativas_envio'",
        [],
        |row| row.get(0),
    )?;
    let indice: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'index' AND name = 'tentativas_envio_operacao'",
        [],
        |row| row.get(0),
    )?;
    Ok(tabela == 1 && indice == 1)
}

type LinhaTentativa = (
    i64,
    i64,
    String,
    i64,
    i64,
    String,
    i64,
    i64,
    Option<i64>,
    i64,
);

struct DadosOperacao {
    empresa: Cnpj,
    ambiente: TpAmb,
    chave_operacao: String,
    tipo: TipoOperacao,
    estado: EstadoOperacao,
    tem_xml_enviado: bool,
    atualizado_em: i64,
}

fn dados_operacao(conn: &Connection, id: i64) -> Result<Option<DadosOperacao>, ErroEmissor> {
    let linha = conn
        .query_row(
            "SELECT chave_operacao, tipo, estado,
                    CASE WHEN xml_enviado IS NULL THEN 0 ELSE 1 END, atualizado_em,
                    empresa, ambiente
             FROM operacoes WHERE id = ?1",
            [id],
            |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, String>(6)?,
                ))
            },
        )
        .optional()?;
    let Some((chave, tipo, estado, tem_xml, atualizado_em, empresa, ambiente)) = linha else {
        return Ok(None);
    };
    let empresa = Cnpj::parse(&empresa).map_err(|erro| ErroEmissor::Journal(erro.to_string()))?;
    let ambiente = ambiente_de_str(&ambiente)?;
    Ok(Some(DadosOperacao {
        empresa,
        ambiente,
        chave_operacao: chave,
        tipo: TipoOperacao::from_str(&tipo)?,
        estado: EstadoOperacao::from_str(&estado)?,
        tem_xml_enviado: tem_xml != 0,
        atualizado_em,
    }))
}

fn operacao_id_venda(conn: &Connection, id: i64) -> Result<Option<String>, ErroEmissor> {
    Ok(conn
        .query_row(
            "SELECT id_venda FROM operacoes WHERE id = ?1",
            [id],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()?
        .flatten())
}

fn tabela_existe(conn: &Connection, nome: &str) -> Result<bool, ErroEmissor> {
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [nome],
        |row| row.get(0),
    )?;
    Ok(total == 1)
}

macro_rules! ler_linha_tentativa {
    ($row:expr) => {
        Ok::<LinhaTentativa, rusqlite::Error>((
            $row.get(0)?,
            $row.get(1)?,
            $row.get(2)?,
            $row.get(3)?,
            $row.get(4)?,
            $row.get(5)?,
            $row.get(6)?,
            $row.get(7)?,
            $row.get(8)?,
            $row.get(9)?,
        ))
    };
}

fn converter_tentativa(linha: LinhaTentativa) -> Result<TentativaEnvio, ErroEmissor> {
    let (
        id,
        operacao,
        identidade_fiscal,
        numero_tentativa,
        primeiro_envio,
        estado,
        reservada_em,
        prazo_em,
        reconciliacao_em,
        atualizada_em,
    ) = linha;
    Ok(TentativaEnvio {
        id,
        operacao,
        identidade_fiscal,
        numero_tentativa: u32::try_from(numero_tentativa)
            .map_err(|_| ErroEmissor::Journal("número de tentativa inválido".to_owned()))?,
        primeiro_envio: primeiro_envio != 0,
        estado: EstadoTentativa::from_str(&estado)?,
        reservada_em,
        prazo_em,
        reconciliacao_em,
        atualizada_em,
    })
}

fn tentativas_por_operacao(
    conn: &Connection,
    operacao: i64,
) -> Result<Vec<TentativaEnvio>, ErroEmissor> {
    if !tabela_existe(conn, "tentativas_envio")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT id, operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
                reservada_em, prazo_em, reconciliacao_em, atualizada_em
         FROM tentativas_envio WHERE operacao = ?1 ORDER BY id",
    )?;
    let linhas = stmt
        .query_map([operacao], |linha| ler_linha_tentativa!(linha))?
        .collect::<Result<Vec<_>, _>>()?;
    let mut saida = Vec::with_capacity(linhas.len());
    for linha in linhas {
        saida.push(converter_tentativa(linha)?);
    }
    Ok(saida)
}

fn ultima_tentativa(
    conn: &Connection,
    operacao: i64,
) -> Result<Option<TentativaEnvio>, ErroEmissor> {
    if !tabela_existe(conn, "tentativas_envio")? {
        return Ok(None);
    }
    let linha = conn
        .query_row(
            "SELECT id, operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
                    reservada_em, prazo_em, reconciliacao_em, atualizada_em
             FROM tentativas_envio WHERE operacao = ?1 ORDER BY id DESC LIMIT 1",
            [operacao],
            |linha| ler_linha_tentativa!(linha),
        )
        .optional()?;
    match linha {
        Some(linha) => Ok(Some(converter_tentativa(linha)?)),
        None => Ok(None),
    }
}

fn tentativas_da_identidade(
    conn: &Connection,
    operacao: i64,
    identidade_fiscal: &str,
) -> Result<Vec<TentativaEnvio>, ErroEmissor> {
    if !tabela_existe(conn, "tentativas_envio")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT id, operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
                reservada_em, prazo_em, reconciliacao_em, atualizada_em
         FROM tentativas_envio
         WHERE operacao = ?1 AND identidade_fiscal = ?2
         ORDER BY numero_tentativa, id",
    )?;
    let linhas = stmt
        .query_map(params![operacao, identidade_fiscal], |linha| {
            ler_linha_tentativa!(linha)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    let mut saida = Vec::with_capacity(linhas.len());
    for linha in linhas {
        saida.push(converter_tentativa(linha)?);
    }
    Ok(saida)
}

fn tentativa_possivel_da_identidade(
    conn: &Connection,
    operacao: i64,
    identidade_fiscal: &str,
) -> Result<Option<TentativaEnvio>, ErroEmissor> {
    let tentativas = tentativas_da_identidade(conn, operacao, identidade_fiscal)?;
    Ok(tentativas
        .into_iter()
        .rev()
        .find(|tentativa| tentativa.estado != EstadoTentativa::FalhaAntesDaTransmissao))
}

fn conceder_reconciliacao_no_prazo(
    conn: &Connection,
    tentativa: TentativaEnvio,
    agora: i64,
) -> Result<Option<TentativaEnvio>, ErroEmissor> {
    if agora
        < tentativa
            .reservada_em
            .saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS)
    {
        return Ok(None);
    }
    if let Some(reconciliacao_em) = tentativa.reconciliacao_em
        && agora < reconciliacao_em.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS)
    {
        return Ok(None);
    }
    conn.execute(
        "UPDATE tentativas_envio
         SET reconciliacao_em = ?2, estado = 'pode_ter_chegado', atualizada_em = ?2
         WHERE id = ?1",
        params![tentativa.id, agora],
    )?;
    tentativa_por_id(conn, tentativa.id)?
        .map(Some)
        .ok_or_else(|| ErroEmissor::Journal("tentativa reservada não encontrada".to_owned()))
}

fn reenvio_apos_falha_repetida(
    conn: &Connection,
    operacao: i64,
    dados: &DadosOperacao,
) -> Result<bool, ErroEmissor> {
    if dados.estado != EstadoOperacao::FalhaAntesDoEnvio {
        return Ok(false);
    }
    let tentativas = tentativas_da_identidade(conn, operacao, &dados.chave_operacao)?;
    let Some((ultima, anteriores)) = tentativas.split_last() else {
        return Ok(false);
    };
    let ultima_falha =
        ultima.estado == EstadoTentativa::FalhaAntesDaTransmissao && !ultima.primeiro_envio;
    let anterior_possivel = anteriores.iter().any(|tentativa| {
        matches!(
            tentativa.estado,
            EstadoTentativa::Reservada | EstadoTentativa::PodeTerChegado
        )
    });
    Ok(ultima_falha && anterior_possivel)
}

fn salto_inicial_permitido(
    conn: &Connection,
    id: i64,
    dados: &DadosOperacao,
    tentativa: &TentativaEnvio,
) -> Result<bool, ErroEmissor> {
    if dados.tipo != TipoOperacao::EmitirNfse
        || dados.estado != EstadoOperacao::Enviada
        || operacao_id_venda(conn, id)?.is_none()
        || dados.chave_operacao != tentativa.identidade_fiscal
        || tentativa.estado != EstadoTentativa::Reservada
        || tentativa.reconciliacao_em.is_some()
    {
        return Ok(false);
    }
    if tentativa_possivel_da_identidade(conn, id, &dados.chave_operacao)?.map(|atual| atual.id)
        != Some(tentativa.id)
    {
        return Ok(false);
    }
    let outras = tentativas_da_identidade(conn, id, &dados.chave_operacao)?;
    Ok(outras
        .into_iter()
        .filter(|outra| outra.id != tentativa.id)
        .all(|outra| outra.estado == EstadoTentativa::FalhaAntesDaTransmissao))
}

fn tentativa_por_id(conn: &Connection, id: i64) -> Result<Option<TentativaEnvio>, ErroEmissor> {
    if !tabela_existe(conn, "tentativas_envio")? {
        return Ok(None);
    }
    let linha = conn
        .query_row(
            "SELECT id, operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
                    reservada_em, prazo_em, reconciliacao_em, atualizada_em
             FROM tentativas_envio WHERE id = ?1",
            [id],
            |linha| ler_linha_tentativa!(linha),
        )
        .optional()?;
    match linha {
        Some(linha) => Ok(Some(converter_tentativa(linha)?)),
        None => Ok(None),
    }
}

fn numero_dps_da_identidade(identidade: &str) -> Option<u64> {
    if identidade.len() != 45 || !identidade.starts_with("DPS") {
        return None;
    }
    identidade.get(30..45)?.parse().ok()
}

fn salto_contem_numero(conn: &Connection, operacao: i64, numero: u64) -> Result<bool, ErroEmissor> {
    if !tabela_existe(conn, "saltos_dps")? {
        return Ok(false);
    }
    let numero = i64::try_from(numero)
        .map_err(|_| ErroEmissor::Journal("número de DPS fora de i64".to_owned()))?;
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM saltos_dps
         WHERE operacao = ?1 AND (numero_anterior = ?2 OR numero_novo = ?2)",
        params![operacao, numero],
        |row| row.get(0),
    )?;
    Ok(total != 0)
}

fn situacao_legada(
    conn: &Connection,
    operacao: i64,
    identidade_fiscal: &str,
    dados: &DadosOperacao,
) -> Result<SituacaoEnvio, ErroEmissor> {
    if let Some(numero) = numero_dps_da_identidade(identidade_fiscal)
        && salto_contem_numero(conn, operacao, numero)?
    {
        return Ok(SituacaoEnvio::PodeTerChegado);
    }
    if identidade_fiscal != dados.chave_operacao {
        return Ok(SituacaoEnvio::PrimeiroEnvio);
    }
    Ok(match (dados.estado, dados.tem_xml_enviado) {
        (EstadoOperacao::Preparada, false) => SituacaoEnvio::PrimeiroEnvio,
        (EstadoOperacao::FalhaAntesDoEnvio, false) => SituacaoEnvio::FalhaAntesDaTransmissao,
        _ => SituacaoEnvio::PodeTerChegado,
    })
}

fn situacao_da_identidade(
    conn: &Connection,
    operacao: i64,
    identidade_fiscal: &str,
    dados: &DadosOperacao,
) -> Result<SituacaoEnvio, ErroEmissor> {
    let tentativas = tentativas_da_identidade(conn, operacao, identidade_fiscal)?;
    if !tentativas.is_empty() {
        let pode_ter_chegado = tentativas.iter().any(|tentativa| {
            matches!(
                tentativa.estado,
                EstadoTentativa::Reservada | EstadoTentativa::PodeTerChegado
            )
        });
        return Ok(if pode_ter_chegado {
            SituacaoEnvio::PodeTerChegado
        } else {
            SituacaoEnvio::FalhaAntesDaTransmissao
        });
    }
    situacao_legada(conn, operacao, identidade_fiscal, dados)
}

fn materializar_evidencia_legada(
    conn: &Connection,
    operacao: i64,
    dados: &DadosOperacao,
) -> Result<(), ErroEmissor> {
    let existentes: i64 = conn.query_row(
        "SELECT COUNT(*) FROM tentativas_envio
         WHERE operacao = ?1 AND identidade_fiscal = ?2",
        params![operacao, dados.chave_operacao],
        |row| row.get(0),
    )?;
    if existentes != 0 {
        return Ok(());
    }
    let situacao = situacao_legada(conn, operacao, &dados.chave_operacao, dados)?;
    let estado = match situacao {
        SituacaoEnvio::PrimeiroEnvio => return Ok(()),
        SituacaoEnvio::FalhaAntesDaTransmissao => EstadoTentativa::FalhaAntesDaTransmissao,
        SituacaoEnvio::PodeTerChegado => EstadoTentativa::PodeTerChegado,
    };
    conn.execute(
        "INSERT INTO tentativas_envio
         (operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
          reservada_em, prazo_em, reconciliacao_em, atualizada_em)
         VALUES (?1, ?2, 1, 0, ?3, ?4, ?5, NULL, ?4)",
        params![
            operacao,
            dados.chave_operacao,
            estado.as_str(),
            dados.atualizado_em,
            dados
                .atualizado_em
                .saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS)
        ],
    )?;
    Ok(())
}

fn inserir_tentativa(
    conn: &Connection,
    operacao: i64,
    identidade_fiscal: &str,
    primeiro_envio: bool,
    instante: i64,
) -> Result<TentativaEnvio, ErroEmissor> {
    let maximo: i64 = conn.query_row(
        "SELECT COALESCE(MAX(numero_tentativa), 0) FROM tentativas_envio
         WHERE operacao = ?1 AND identidade_fiscal = ?2",
        params![operacao, identidade_fiscal],
        |row| row.get(0),
    )?;
    let numero = u32::try_from(maximo + 1)
        .map_err(|_| ErroEmissor::Journal("número de tentativa acima do limite".to_owned()))?;
    let prazo = instante.saturating_add(PRAZO_TENTATIVA_NFSE_SEGUNDOS);
    conn.execute(
        "INSERT INTO tentativas_envio
         (operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
          reservada_em, prazo_em, reconciliacao_em, atualizada_em)
         VALUES (?1, ?2, ?3, ?4, 'reservada', ?5, ?6, NULL, ?5)",
        params![
            operacao,
            identidade_fiscal,
            i64::from(numero),
            if primeiro_envio { 1_i64 } else { 0_i64 },
            instante,
            prazo
        ],
    )?;
    let id = conn.last_insert_rowid();
    tentativa_por_id(conn, id)?
        .ok_or_else(|| ErroEmissor::Journal("tentativa inserida não encontrada".to_owned()))
}

fn schema_pedido_completo(conn: &Connection) -> Result<bool, ErroEmissor> {
    let mut stmt = conn.prepare("PRAGMA table_info(operacoes)")?;
    let colunas = stmt
        .query_map([], |row| row.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !colunas.iter().any(|nome| nome == "id_venda")
        || !colunas.iter().any(|nome| nome == "identidade_pedido")
    {
        return Ok(false);
    }
    let tabela: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'saltos_dps'",
        [],
        |row| row.get(0),
    )?;
    let indice: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'index' AND name = 'operacoes_id_venda_ativa'",
        [],
        |row| row.get(0),
    )?;
    let reservas: i64 = conn.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'table' AND name = 'reservas_nfe'",
        [],
        |row| row.get(0),
    )?;
    Ok(tabela == 1 && indice == 1 && reservas == 1)
}

fn ler_linha(row: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Operacao, ErroEmissor>> {
    let empresa: String = row.get(1)?;
    let ambiente: String = row.get(2)?;
    let tipo: String = row.get(3)?;
    let estado: String = row.get(6)?;
    let empresa = match Cnpj::parse(&empresa) {
        Ok(cnpj) => cnpj,
        Err(erro) => return Ok(Err(ErroEmissor::Journal(erro.to_string()))),
    };
    let ambiente = match ambiente.as_str() {
        "producao" => TpAmb::Producao,
        "homologacao" => TpAmb::Homologacao,
        outro => {
            return Ok(Err(ErroEmissor::Journal(format!(
                "ambiente desconhecido: {outro}"
            ))));
        }
    };
    let tipo = match TipoOperacao::from_str(&tipo) {
        Ok(tipo) => tipo,
        Err(erro) => return Ok(Err(erro)),
    };
    let estado = match EstadoOperacao::from_str(&estado) {
        Ok(estado) => estado,
        Err(erro) => return Ok(Err(erro)),
    };
    Ok(Ok(Operacao {
        id: row.get(0)?,
        empresa,
        ambiente,
        tipo,
        chave_operacao: row.get(4)?,
        hash_conteudo: row.get(5)?,
        estado,
        xml_preparado: row.get(7)?,
        xml_enviado: row.get(8)?,
        xml_retorno: row.get(9)?,
        chave_nfse: row.get(10)?,
        protocolo: row.get(11)?,
        erro: row.get(12)?,
        criado_em: row.get(13)?,
        atualizado_em: row.get(14)?,
        id_venda: row.get(15)?,
        identidade_pedido: row.get(16)?,
    }))
}

fn ambiente_str(ambiente: TpAmb) -> &'static str {
    match ambiente {
        TpAmb::Producao => "producao",
        TpAmb::Homologacao => "homologacao",
    }
}

fn agora() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| i64::try_from(duracao.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or_default()
}

/// SHA-256 em hexadecimal minúsculo.
pub fn hash_conteudo(texto: &str) -> String {
    let digest = Sha256::digest(texto.as_bytes());
    let mut saida = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        let _ = write!(saida, "{byte:02x}");
    }
    saida
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cnpj() -> Cnpj {
        Cnpj::parse("00000001000136").expect("CNPJ sintético")
    }

    #[test]
    fn cria_uma_vez_e_devolve_a_mesma_operacao() {
        let mut journal = Journal::em_memoria().expect("journal");
        journal.garantir_empresa(&cnpj()).expect("empresa");
        let (primeira, nova) = journal
            .criar(
                &cnpj(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("a"),
                "<DPS/>",
            )
            .expect("cria");
        assert!(nova);
        let (segunda, nova) = journal
            .criar(
                &cnpj(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("a"),
                "<DPS/>",
            )
            .expect("repete");
        assert!(!nova);
        assert_eq!(primeira.id, segunda.id);
        assert_eq!(
            journal
                .total_operacoes(&cnpj(), TpAmb::Homologacao)
                .expect("total"),
            1
        );
    }

    #[test]
    fn mesmo_id_com_conteudo_diferente_conflita() {
        let mut journal = Journal::em_memoria().expect("journal");
        journal.garantir_empresa(&cnpj()).expect("empresa");
        journal
            .criar(
                &cnpj(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("a"),
                "<DPS/>",
            )
            .expect("cria");
        let erro = journal
            .criar(
                &cnpj(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("b"),
                "<DPS>outro</DPS>",
            )
            .expect_err("conflito");
        assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    }

    #[test]
    fn reivindicacao_de_envio_e_atomica() {
        let mut journal = Journal::em_memoria().expect("journal");
        journal.garantir_empresa(&cnpj()).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &cnpj(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("a"),
                "<DPS/>",
            )
            .expect("cria");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<assinada/>")
                .expect("primeira")
        );
        assert!(
            !journal
                .reivindicar_envio(operacao.id, "<assinada/>")
                .expect("segunda")
        );
        assert_eq!(
            journal.operacao(operacao.id).expect("lê").estado,
            EstadoOperacao::Enviada
        );
    }

    #[test]
    fn denegada_recusa_promocoes_posteriores() {
        let mut journal = Journal::em_memoria().expect("journal");
        journal.garantir_empresa(&cnpj()).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &cnpj(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("a"),
                "<DPS/>",
            )
            .expect("cria");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<assinada/>")
                .expect("primeira")
        );
        journal
            .marcar_denegada(operacao.id, "DPS1", Some("135"), "110: Uso Denegado")
            .expect("denegada");

        assert!(
            !journal
                .reivindicar_envio(operacao.id, "<outra/>")
                .expect("reivindica")
        );
        let tentativas = vec![
            journal.marcar_autorizada(operacao.id, "DPS1", "<nfeProc/>", Some("135")),
            journal.marcar_rejeitada(operacao.id, "539: rejeicao"),
            journal.marcar_falha_antes_envio(operacao.id, "falha de transporte"),
            journal.marcar_desconhecida(operacao.id, "108: paralisado"),
            journal.marcar_nao_encontrada(operacao.id, "217: nao consta"),
            journal.marcar_cancelada(operacao.id, "<evento/>"),
            journal.marcar_denegada(operacao.id, "DPS1", Some("135"), "301: outra denegacao"),
        ];
        for tentativa in tentativas {
            assert!(matches!(
                tentativa,
                Err(ErroEmissor::EstadoInvalido {
                    estado: "denegada",
                    ..
                })
            ));
        }

        let estado = journal.operacao(operacao.id).expect("lê");
        assert_eq!(estado.estado, EstadoOperacao::Denegada);
        assert_eq!(estado.erro.as_deref(), Some("110: Uso Denegado"));
        assert_eq!(estado.protocolo.as_deref(), Some("135"));
        assert_eq!(estado.xml_retorno, None);
    }

    #[test]
    fn promocao_e_rebaixamento_ficam_persistidos() {
        let journal = Journal::em_memoria().expect("journal");
        journal.garantir_empresa(&cnpj()).expect("empresa");
        assert_eq!(
            journal.ambiente_empresa(&cnpj()).expect("ambiente"),
            TpAmb::Homologacao
        );
        journal.promover_empresa(&cnpj(), "a1").expect("promove");
        assert_eq!(
            journal.ambiente_empresa(&cnpj()).expect("ambiente"),
            TpAmb::Producao
        );
        assert_eq!(
            journal.certificado_producao(&cnpj()).expect("cert"),
            Some("a1".to_owned())
        );
        journal.rebaixar_empresa(&cnpj()).expect("rebaixa");
        assert_eq!(
            journal.ambiente_empresa(&cnpj()).expect("ambiente"),
            TpAmb::Homologacao
        );
    }
}

#[cfg(test)]
mod tests_concorrencia {
    use super::*;
    use std::path::PathBuf;

    fn caminho() -> PathBuf {
        let unico = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or_default();
        std::env::temp_dir().join(format!("carimbar-journal-{unico}.db"))
    }

    #[test]
    fn duas_conexoes_reivindicam_o_envio_uma_unica_vez() {
        let caminho = caminho();
        let _ = std::fs::remove_file(&caminho);
        let mut primeira = Journal::abrir(&caminho).expect("primeira conexão");
        let empresa = Cnpj::parse("00000001000136").expect("CNPJ");
        primeira.garantir_empresa(&empresa).expect("empresa");
        let (operacao, _) = primeira
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS-concorrente",
                &hash_conteudo("a"),
                "<DPS/>",
            )
            .expect("cria");
        let mut segunda = Journal::abrir(&caminho).expect("segunda conexão");
        assert!(
            primeira
                .reivindicar_envio(operacao.id, "<assinada/>")
                .expect("primeira")
        );
        assert!(
            !segunda
                .reivindicar_envio(operacao.id, "<assinada/>")
                .expect("segunda")
        );
    }
}

#[cfg(test)]
mod tests_numeracao {
    use super::*;
    use std::collections::BTreeSet;

    fn caminho() -> std::path::PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQUENCIA: AtomicU64 = AtomicU64::new(0);

        let sequencia = SEQUENCIA.fetch_add(1, Ordering::Relaxed);
        let unico = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duracao| duracao.as_nanos())
            .unwrap_or_default();
        std::env::temp_dir().join(format!(
            "carimbar-numeracao-{}-{unico}-{sequencia}.db",
            std::process::id()
        ))
    }

    #[test]
    fn duas_conexoes_reservam_numeros_sem_colisao() {
        let caminho = caminho();
        let _ = std::fs::remove_file(&caminho);
        let empresa = Cnpj::parse("00000001000136").expect("CNPJ");
        let primeira = Journal::abrir(&caminho).expect("journal");
        primeira
            .conn
            .busy_timeout(std::time::Duration::from_secs(60))
            .expect("busy_timeout");
        primeira
            .conn
            .execute_batch("PRAGMA synchronous = OFF;")
            .expect("synchronous");
        primeira.garantir_empresa(&empresa).expect("empresa");
        let segunda = Journal::abrir(&caminho).expect("journal");
        segunda
            .conn
            .busy_timeout(std::time::Duration::from_secs(60))
            .expect("busy_timeout");
        segunda
            .conn
            .execute_batch("PRAGMA synchronous = OFF;")
            .expect("synchronous");
        let numeros = std::thread::scope(|escopo| {
            let a = escopo.spawn(move || {
                let mut lista = Vec::new();
                for _ in 0..10 {
                    lista.push(
                        primeira
                            .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 1)
                            .expect("número"),
                    );
                }
                lista
            });
            let b = escopo.spawn(move || {
                let mut lista = Vec::new();
                for _ in 0..10 {
                    lista.push(
                        segunda
                            .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 1)
                            .expect("número"),
                    );
                }
                lista
            });
            let mut todos = a.join().expect("thread A");
            todos.extend(b.join().expect("thread B"));
            todos
        });
        let unicos: BTreeSet<u64> = numeros.iter().copied().collect();
        assert_eq!(unicos.len(), 20);
        assert_eq!(unicos.iter().next(), Some(&1));
        assert_eq!(unicos.iter().next_back(), Some(&20));
        let _ = std::fs::remove_file(&caminho);
    }
}

#[cfg(test)]
mod tests_pedido {
    use super::*;

    fn cnpj() -> Cnpj {
        Cnpj::parse("00000001000136").expect("CNPJ sintético")
    }

    #[test]
    fn numeracao_dps_e_independente_da_nfe_e_por_serie() {
        let journal = Journal::em_memoria().expect("journal");
        let empresa = cnpj();
        journal.garantir_empresa(&empresa).expect("empresa");
        assert_eq!(
            journal
                .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 1)
                .expect("NF-e 1"),
            1
        );
        assert_eq!(
            journal
                .reservar_numero_dps(&empresa, TpAmb::Homologacao, 1)
                .expect("DPS 1"),
            1
        );
        assert_eq!(
            journal
                .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 1)
                .expect("NF-e 2"),
            2
        );
        assert_eq!(
            journal
                .reservar_numero_dps(&empresa, TpAmb::Homologacao, 1)
                .expect("DPS 2"),
            2
        );
        assert_eq!(
            journal
                .reservar_numero_dps(&empresa, TpAmb::Homologacao, 2)
                .expect("DPS série 2"),
            1
        );
    }

    #[test]
    fn salto_dps_exige_enviada_e_e_atomico() {
        let mut journal = Journal::em_memoria().expect("journal");
        let empresa = cnpj();
        journal.garantir_empresa(&empresa).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                &hash_conteudo("<DPS>1</DPS>"),
                "<DPS>1</DPS>",
            )
            .expect("cria");
        let erro = journal
            .registrar_salto_dps(
                operacao.id,
                1,
                1,
                2,
                "E0014",
                "DPS2",
                "<DPS>2</DPS>",
                "<DPS assinada/>",
            )
            .expect_err("preparada recusa salto");
        assert!(matches!(
            erro,
            ErroEmissor::EstadoInvalido {
                estado: "preparada",
                ..
            }
        ));
        assert!(journal.saltos_dps(operacao.id).expect("saltos").is_empty());
        let inalterada = journal.operacao(operacao.id).expect("op");
        assert_eq!(inalterada.chave_operacao, "DPS1");
        assert_eq!(inalterada.xml_preparado, "<DPS>1</DPS>");
        assert_eq!(inalterada.estado, EstadoOperacao::Preparada);

        assert!(
            journal
                .reivindicar_envio(operacao.id, "<DPS assinada 1/>")
                .expect("envia")
        );
        journal
            .registrar_salto_dps(
                operacao.id,
                1,
                1,
                2,
                "E0014: número utilizado",
                "DPS2",
                "<DPS>2</DPS>",
                "<DPS assinada 2/>",
            )
            .expect("salto");
        let atualizada = journal.operacao(operacao.id).expect("op");
        assert_eq!(atualizada.estado, EstadoOperacao::Enviada);
        assert_eq!(atualizada.chave_operacao, "DPS2");
        assert_eq!(atualizada.xml_preparado, "<DPS>2</DPS>");
        assert_eq!(atualizada.xml_enviado.as_deref(), Some("<DPS assinada 2/>"));
        assert_eq!(atualizada.hash_conteudo, hash_conteudo("<DPS>2</DPS>"));
        let saltos = journal.saltos_dps(operacao.id).expect("saltos");
        assert_eq!(saltos.len(), 1);
        assert_eq!(saltos[0].operacao, operacao.id);
        assert_eq!(saltos[0].tentativa, 1);
        assert_eq!(saltos[0].numero_anterior, 1);
        assert_eq!(saltos[0].numero_novo, 2);
        assert!(saltos[0].motivo.contains("E0014"));

        journal
            .marcar_autorizada(operacao.id, "chave", "<NFSe/>", None)
            .expect("autoriza");
        let erro = journal
            .registrar_salto_dps(
                operacao.id,
                2,
                2,
                3,
                "E0014",
                "DPS3",
                "<DPS>3</DPS>",
                "<DPS assinada 3/>",
            )
            .expect_err("autorizada recusa salto");
        assert!(matches!(
            erro,
            ErroEmissor::EstadoInvalido {
                estado: "autorizada",
                ..
            }
        ));
        assert_eq!(journal.saltos_dps(operacao.id).expect("saltos").len(), 1);
    }

    #[test]
    fn id_venda_ativo_e_unico_e_rejeitada_libera_novo_pedido() {
        let mut journal = Journal::em_memoria().expect("journal");
        let empresa = cnpj();
        journal.garantir_empresa(&empresa).expect("empresa");
        let (primeira, nova) = journal
            .criar_pedido(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS1",
                "venda-1",
                "identidade-a",
                &hash_conteudo("<DPS>1</DPS>"),
                "<DPS>1</DPS>",
            )
            .expect("cria pedido");
        assert!(nova);
        assert_eq!(primeira.id_venda.as_deref(), Some("venda-1"));
        let (mesma, nova) = journal
            .criar_pedido(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS2",
                "venda-1",
                "identidade-a",
                &hash_conteudo("<DPS>2</DPS>"),
                "<DPS>2</DPS>",
            )
            .expect("repete pedido");
        assert!(!nova);
        assert_eq!(mesma.id, primeira.id);
        let erro = journal
            .criar_pedido(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS3",
                "venda-1",
                "identidade-b",
                &hash_conteudo("<DPS>3</DPS>"),
                "<DPS>3</DPS>",
            )
            .expect_err("identidade divergente");
        assert!(matches!(
            erro,
            ErroEmissor::ConflitoIdempotencia { chave } if chave == "venda-1"
        ));
        assert_eq!(
            journal
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            1
        );
        assert_eq!(
            journal
                .contar_operacoes_ativas_por_id_venda(&empresa, TpAmb::Homologacao, "venda-1")
                .expect("conta ativa"),
            1
        );
        assert!(
            journal
                .reivindicar_envio(primeira.id, "<assinada/>")
                .expect("envia")
        );
        journal
            .marcar_rejeitada(primeira.id, "E0001: rejeitada")
            .expect("rejeita");
        assert_eq!(
            journal
                .contar_operacoes_ativas_por_id_venda(&empresa, TpAmb::Homologacao, "venda-1")
                .expect("conta após rejeição"),
            0
        );
        let (segunda, nova) = journal
            .criar_pedido(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS4",
                "venda-1",
                "identidade-b",
                &hash_conteudo("<DPS>4</DPS>"),
                "<DPS>4</DPS>",
            )
            .expect("cria após rejeição");
        assert!(nova);
        assert_ne!(segunda.id, primeira.id);
        assert_eq!(
            journal.operacao(primeira.id).expect("histórico").estado,
            EstadoOperacao::Rejeitada
        );
        assert_eq!(
            journal
                .buscar_por_id_venda(&empresa, TpAmb::Homologacao, "venda-1")
                .expect("busca")
                .expect("ativa")
                .id,
            segunda.id
        );
    }
}

#[cfg(test)]
mod testes_emissao_prazos {
    use super::*;

    fn empresa() -> Cnpj {
        Cnpj::parse("00000001000136").expect("CNPJ sintético")
    }

    fn criar_operacao(journal: &mut Journal, tipo: TipoOperacao, chave: &str) -> i64 {
        journal.garantir_empresa(&empresa()).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &empresa(),
                TpAmb::Homologacao,
                tipo,
                chave,
                &hash_conteudo("<DPS/>"),
                "<DPS/>",
            )
            .expect("cria");
        operacao.id
    }

    fn criar_pedido(journal: &mut Journal, chave: &str, venda: &str) -> i64 {
        journal.garantir_empresa(&empresa()).expect("empresa");
        let (operacao, _) = journal
            .criar_pedido_com_conteudo(
                &empresa(),
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                chave,
                venda,
                &format!("identidade-{venda}"),
                &hash_conteudo("<DPS/>"),
                "<DPS/>",
            )
            .expect("cria pedido");
        operacao.id
    }

    fn marcar_legado(journal: &Journal, id: i64, instante: i64) {
        let sql = format!(
            "UPDATE operacoes SET estado = 'nao_encontrada', xml_enviado = '<antigo/>',
                 atualizado_em = {instante} WHERE id = {id};"
        );
        journal.conn.execute_batch(&sql).expect("marca legado");
    }

    fn reservar(journal: &mut Journal, id: i64, instante: i64) -> TentativaEnvio {
        match journal
            .reservar_envio_nfse(id, "<xml/>", instante)
            .expect("reserva")
        {
            ReservaEnvioNfse::Reservada { tentativa, .. } => tentativa,
            outro => panic!("esperava reserva: {outro:?}"),
        }
    }

    #[test]
    fn concessao_de_consulta_respeita_prazos_e_nao_cria_tentativa() {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS1");
        let tentativa = reservar(&mut journal, id, 1_000);
        assert_eq!(
            journal
                .conceder_reconciliacao_nfse(id, 1_299)
                .expect("antes do prazo"),
            None
        );
        assert_eq!(
            journal
                .tentativa_atual(id)
                .expect("atual")
                .expect("x")
                .reconciliacao_em,
            None
        );
        let concedida = journal
            .conceder_reconciliacao_nfse(id, 1_300)
            .expect("no prazo")
            .expect("concedida");
        assert_eq!(concedida.id, tentativa.id);
        assert_eq!(concedida.reconciliacao_em, Some(1_300));
        assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 1);
        assert_eq!(
            journal
                .conceder_reconciliacao_nfse(id, 1_599)
                .expect("em curso"),
            None
        );
        let segunda = journal
            .conceder_reconciliacao_nfse(id, 1_600)
            .expect("expirada")
            .expect("nova concessão");
        assert_eq!(segunda.reconciliacao_em, Some(1_600));
        assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 1);
        assert_eq!(
            journal
                .conceder_consulta_imediata_nfse(id, tentativa.id, 1_601)
                .expect("consulta em curso"),
            None
        );
        let imediata = journal
            .conceder_consulta_imediata_nfse(id, tentativa.id, 1_900)
            .expect("consulta imediata")
            .expect("concedida");
        assert_eq!(imediata.reconciliacao_em, Some(1_900));
        assert_eq!(
            journal
                .conceder_consulta_imediata_nfse(id, 999_999, 1_901)
                .expect("tentativa inexistente"),
            None
        );

        let outro = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS2");
        let t2 = reservar(&mut journal, outro, 2_000);
        let antes = journal
            .conceder_consulta_imediata_nfse(outro, t2.id, 2_001)
            .expect("imediata antes do prazo")
            .expect("concedida");
        assert_eq!(antes.reconciliacao_em, Some(2_001));
        assert_eq!(
            journal
                .conceder_consulta_imediata_nfse(outro, t2.id, 2_002)
                .expect("em curso"),
            None
        );
        assert_eq!(
            journal
                .conceder_consulta_imediata_nfse(outro, tentativa.id, 2_003)
                .expect("outra operação"),
            None
        );

        let preparada = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS3");
        assert_eq!(
            journal
                .conceder_reconciliacao_nfse(preparada, 3_000)
                .expect("sem tentativa"),
            None
        );
        assert!(
            journal
                .tentativas_envio(preparada)
                .expect("tentativas")
                .is_empty()
        );
        let terminal = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS4");
        assert!(
            journal
                .reivindicar_envio(terminal, "<xml/>")
                .expect("envia")
        );
        journal
            .marcar_autorizada(terminal, "chave", "<NFSe/>", None)
            .expect("autoriza");
        assert_eq!(
            journal
                .conceder_reconciliacao_nfse(terminal, 4_300)
                .expect("terminal"),
            None
        );
        let nfe = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfe,
            "3526010000000100013655001000000000112345678",
        );
        assert!(matches!(
            journal.conceder_reconciliacao_nfse(nfe, 5_000),
            Err(ErroEmissor::Journal(_))
        ));
        assert!(matches!(
            journal.conceder_consulta_imediata_nfse(nfe, 1, 5_000),
            Err(ErroEmissor::Journal(_))
        ));
    }

    #[test]
    fn reenvio_legado_respeita_prazo_e_nao_e_primeiro_envio() {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS10");
        marcar_legado(&journal, id, 1_000);
        assert!(matches!(
            journal.reservar_reenvio_nao_encontrada_nfse(id, "<novo/>", 1_299),
            Ok(ReservaEnvioNfse::Pendente { .. })
        ));
        let reservada = journal
            .reservar_reenvio_nao_encontrada_nfse(id, "<novo/>", 1_300)
            .expect("reenvia");
        let ReservaEnvioNfse::Reservada { tentativa, .. } = reservada else {
            panic!("esperava reserva: {reservada:?}");
        };
        assert!(!tentativa.primeiro_envio);
        assert_eq!(tentativa.numero_tentativa, 2);
        assert_eq!(tentativa.reservada_em, 1_300);
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::Enviada
        );
        assert_eq!(
            journal.operacao(id).expect("op").xml_enviado.as_deref(),
            Some("<novo/>")
        );
        assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 2);
        assert!(matches!(
            journal.reservar_reenvio_nao_encontrada_nfse(id, "<outro/>", 2_000),
            Ok(ReservaEnvioNfse::Pendente { .. })
        ));

        let outro = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS11");
        marcar_legado(&journal, outro, 100);
        assert!(
            journal
                .conceder_reconciliacao_nfse(outro, 400)
                .expect("concede")
                .is_some()
        );
        assert!(matches!(
            journal.reservar_reenvio_nao_encontrada_nfse(outro, "<novo/>", 500),
            Ok(ReservaEnvioNfse::Pendente { .. })
        ));
        assert!(matches!(
            journal.reservar_reenvio_nao_encontrada_nfse(outro, "<novo/>", 700),
            Ok(ReservaEnvioNfse::Reservada { .. })
        ));
    }

    #[test]
    fn salto_inicial_exige_pedido_tentativa_vigente_sem_consulta_e_limite() {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = criar_pedido(&mut journal, "DPS100", "venda-salto");
        let tentativa = reservar(&mut journal, id, 1_000);
        assert!(
            journal
                .pode_saltar_inicial_dps(id, tentativa.id)
                .expect("pode")
        );
        let nova = journal
            .registrar_salto_inicial_dps(
                id,
                tentativa.id,
                100,
                101,
                "E0014",
                "DPS101",
                "<DPS101/>",
                "<ass101/>",
                1_100,
            )
            .expect("salta")
            .expect("registrado");
        assert_eq!(nova.identidade_fiscal, "DPS101");
        assert!(nova.primeiro_envio);
        let operacao = journal.operacao(id).expect("op");
        assert_eq!(operacao.chave_operacao, "DPS101");
        assert_eq!(operacao.xml_preparado, "<DPS101/>");
        assert_eq!(operacao.xml_enviado.as_deref(), Some("<ass101/>"));
        assert_eq!(journal.saltos_dps(id).expect("saltos").len(), 1);
        let antiga = &journal.tentativas_envio(id).expect("tentativas")[0];
        assert_eq!(antiga.estado, EstadoTentativa::PodeTerChegado);
        assert!(
            journal
                .registrar_salto_inicial_dps(
                    id,
                    tentativa.id,
                    100,
                    102,
                    "E0014",
                    "DPS102",
                    "<DPS102/>",
                    "<ass102/>",
                    1_200,
                )
                .expect("tentativa antiga")
                .is_none()
        );

        let mut ultima = nova;
        let mut numero = 101_u64;
        for indice in 0..4_u64 {
            let proximo = numero + 1;
            let chave = format!("DPS{proximo}");
            let novo = journal
                .registrar_salto_inicial_dps(
                    id,
                    ultima.id,
                    numero,
                    proximo,
                    "E0014",
                    &chave,
                    &format!("<DPS{proximo}/>"),
                    &format!("<ass{proximo}/>"),
                    1_300 + indice as i64,
                )
                .expect("salta")
                .expect("registrado");
            ultima = novo;
            numero = proximo;
        }
        assert_eq!(journal.saltos_dps(id).expect("saltos").len(), 5);
        assert!(
            journal
                .registrar_salto_inicial_dps(
                    id,
                    ultima.id,
                    numero,
                    numero + 1,
                    "E0014",
                    &format!("DPS{}", numero + 1),
                    "<DPS107/>",
                    "<ass107/>",
                    2_000,
                )
                .expect("limite")
                .is_none()
        );
        assert_eq!(journal.saltos_dps(id).expect("saltos").len(), 5);

        let cru = criar_operacao(&mut journal, TipoOperacao::EmitirNfse, "DPS200");
        let tentativa_cru = reservar(&mut journal, cru, 3_000);
        assert!(
            !journal
                .pode_saltar_inicial_dps(cru, tentativa_cru.id)
                .expect("cru")
        );
        assert!(
            journal
                .registrar_salto_inicial_dps(
                    cru,
                    tentativa_cru.id,
                    200,
                    201,
                    "E0014",
                    "DPS201",
                    "<DPS201/>",
                    "<ass201/>",
                    3_100,
                )
                .expect("cru")
                .is_none()
        );

        let com_consulta = criar_pedido(&mut journal, "DPS300", "venda-consulta");
        let tentativa_consulta = reservar(&mut journal, com_consulta, 4_000);
        assert!(
            journal
                .conceder_reconciliacao_nfse(com_consulta, 4_300)
                .expect("concede")
                .is_some()
        );
        assert!(
            !journal
                .pode_saltar_inicial_dps(com_consulta, tentativa_consulta.id)
                .expect("consulta")
        );
        assert!(
            journal
                .registrar_salto_inicial_dps(
                    com_consulta,
                    tentativa_consulta.id,
                    300,
                    301,
                    "E0014",
                    "DPS301",
                    "<DPS301/>",
                    "<ass301/>",
                    4_400,
                )
                .expect("consulta")
                .is_none()
        );
        assert!(journal.saltos_dps(com_consulta).expect("saltos").is_empty());

        let nfe = criar_pedido(&mut journal, "DPS-nfe", "venda-nfe");
        let tn = reservar(&mut journal, nfe, 5_000);
        let outro = criar_pedido(&mut journal, "DPS-estado", "venda-estado");
        let to = reservar(&mut journal, outro, 5_100);
        journal
            .conn
            .execute_batch(&format!(
                "UPDATE operacoes SET tipo = 'nfe:emitir' WHERE id = {nfe};
                 UPDATE tentativas_envio SET estado = 'pode_ter_chegado' WHERE id = {};",
                to.id
            ))
            .expect("ajusta condicoes do salto");
        assert!(!journal.pode_saltar_inicial_dps(nfe, tn.id).expect("tipo"));
        let pode_estado = journal
            .pode_saltar_inicial_dps(outro, to.id)
            .expect("estado");
        assert!(!pode_estado);
    }
}

#[cfg(all(test, feature = "nfe-sha1"))]
mod tests_cancelamento_nfe_confirmado {
    use super::*;

    const EVENTO: &str = r#"<evento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><infEvento Id="ID11011135261100000001000136550010000000001123456780"><chNFe>35261100000001000136550010000000001123456780</chNFe><tpEvento>110111</tpEvento></infEvento></evento>"#;

    fn criar_cancelamento(journal: &mut Journal) -> i64 {
        let empresa = Cnpj::parse("00000001000136").expect("CNPJ sintetico");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfe,
                "ID11011135261100000001000136550010000000001123456780",
                &hash_conteudo(EVENTO),
                EVENTO,
            )
            .expect("cria cancelamento");
        assert_eq!(operacao.estado, EstadoOperacao::Preparada);
        operacao.id
    }

    #[test]
    fn sem_xml_nao_conclui_cancelamento_nfe_a_partir_de_preparada() {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = criar_cancelamento(&mut journal);
        let erro = journal
            .marcar_cancelamento_nfe_confirmado(id, None, None, Some("573: Motivo 573"), 100)
            .expect_err("sem xml nao conclui preparada");
        assert!(matches!(
            erro,
            ErroEmissor::EstadoInvalido {
                estado: "preparada",
                ..
            }
        ));
        let persistida = journal.operacao(id).expect("op");
        assert_eq!(persistida.estado, EstadoOperacao::Preparada);
        assert!(persistida.xml_retorno.is_none());
        assert!(persistida.protocolo.is_none());
    }

    #[test]
    fn com_xml_conclui_cancelamento_nfe_a_partir_de_preparada() {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = criar_cancelamento(&mut journal);
        let retorno = r#"<retEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><infEvento><cStat>135</cStat><xMotivo>Evento registrado</xMotivo></infEvento></retEvento>"#;
        journal
            .marcar_cancelamento_nfe_confirmado(id, Some(retorno), Some("135"), None, 100)
            .expect("com xml conclui preparada");
        let persistida = journal.operacao(id).expect("op");
        assert_eq!(persistida.estado, EstadoOperacao::Autorizada);
        assert_eq!(persistida.xml_retorno.as_deref(), Some(retorno));
        assert_eq!(persistida.protocolo.as_deref(), Some("135"));
    }
}
