//! Contexto de operação: estado, chave e ação possível num lugar só.
//!
//! CLI, MCP e Python montam o mesmo contexto a partir daqui, sobre
//! [`Emissor::operacao_conferida`]. A `chave` é sempre a chave de acesso do
//! documento — nunca um identificador de evento ou de DPS —, e a `acao` é a
//! única ação que faz sentido no estado atual.

use crate::emissor::Emissor;
use crate::erro::ErroEmissor;
use crate::journal::{
    EstadoOperacao, Operacao, SituacaoEnvio, TipoOperacao, dados_inf_ped_reg, inf_evento_nfe,
};
use crate::xml::Documento;

/// Ação possível sobre uma operação no estado atual.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcaoOperacao {
    /// Enviar o que já está preparado.
    Confirmar,
    /// Consultar o serviço antes de qualquer reenvio.
    Reconciliar,
    /// Corrigir o conteúdo rejeitado.
    Corrigir,
    /// Reobter um artefato local de uma operação já concluída.
    Recuperar,
    /// Nada a fazer: o estado é terminal.
    Nenhuma,
}

impl AcaoOperacao {
    /// Texto estável, em minúsculas, usado pela CLI, pelo MCP e pelo Python.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Confirmar => "confirmar",
            Self::Reconciliar => "reconciliar",
            Self::Corrigir => "corrigir",
            Self::Recuperar => "recuperar",
            Self::Nenhuma => "nenhuma",
        }
    }
}

/// Contexto de uma operação identificada, comum a resultados e erros.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextoOperacao {
    /// Identificador local da operação.
    pub operacao: i64,
    /// Tipo da operação persistida.
    pub tipo: TipoOperacao,
    /// Estado atual da operação.
    pub estado: EstadoOperacao,
    /// Chave de acesso do documento, quando já existe.
    pub chave: Option<String>,
    /// Ação possível no estado atual.
    pub acao: AcaoOperacao,
}

impl ContextoOperacao {
    /// Marca a falha como local, de leitura ou gravação de artefato já emitido.
    ///
    /// Operações `autorizada` ou `cancelada` mudam para `recuperar`: o efeito
    /// fiscal já foi concluído e o que falta é reobter o artefato, não reenviar.
    #[must_use]
    pub fn com_falha_local(mut self) -> Self {
        if matches!(
            self.estado,
            EstadoOperacao::Autorizada | EstadoOperacao::Cancelada
        ) {
            self.acao = AcaoOperacao::Recuperar;
        }
        self
    }
}

impl Emissor<'_> {
    /// Contexto da operação, conferindo empresa e ambiente.
    ///
    /// Propaga os erros de [`Emissor::operacao_conferida`] e da leitura da
    /// evidência de envio. A `chave` é o único campo de melhor esforço: quando
    /// o XML preparado está ilegível ela sai `None` e o estado e a ação
    /// continuam descrevendo a operação.
    pub fn contexto_operacao(&self, id: i64) -> Result<ContextoOperacao, ErroEmissor> {
        let operacao = self.operacao_conferida(id)?;
        Ok(ContextoOperacao {
            operacao: operacao.id,
            tipo: operacao.tipo,
            estado: operacao.estado,
            chave: chave_da_operacao(&operacao),
            acao: acao_da_operacao(self, &operacao)?,
        })
    }

    /// Contexto para o erro devolvido pelo núcleo, quando o id ainda descreve
    /// uma operação da empresa e do ambiente.
    ///
    /// Devolve `None` quando o núcleo recusou o id, como em
    /// [`operacao_do_erro`], e também quando a leitura do contexto falha.
    #[must_use]
    pub fn contexto_do_erro(&self, id: i64, erro: &ErroEmissor) -> Option<ContextoOperacao> {
        operacao_do_erro(id, erro)?;
        self.contexto_operacao(id).ok()
    }
}

/// Identificador da operação que o erro do núcleo ainda descreve.
///
/// Devolve `None` só quando o próprio núcleo recusou o id: outra empresa,
/// outro ambiente ou outro tipo devolvem [`ErroEmissor::OperacaoDeOutraEmpresa`],
/// e id inexistente devolve [`ErroEmissor::OperacaoNaoEncontrada`]. Em
/// qualquer outro erro o id foi aceito e continua valendo, mesmo que a leitura
/// do contexto falhe depois.
#[must_use]
pub fn operacao_do_erro(id: i64, erro: &ErroEmissor) -> Option<i64> {
    match erro {
        ErroEmissor::OperacaoDeOutraEmpresa(_) | ErroEmissor::OperacaoNaoEncontrada(_) => None,
        _ => Some(id),
    }
}

fn chave_da_operacao(operacao: &Operacao) -> Option<String> {
    match operacao.tipo {
        TipoOperacao::EmitirNfse => operacao.chave_nfse.clone(),
        TipoOperacao::EmitirNfe => Some(operacao.chave_operacao.clone()),
        TipoOperacao::CancelarNfse => chave_nfse_do_evento(operacao),
        TipoOperacao::CancelarNfe | TipoOperacao::CceNfe => chave_nfe_do_evento(operacao),
        TipoOperacao::InutilizarNfe => None,
    }
}

fn chave_nfse_do_evento(operacao: &Operacao) -> Option<String> {
    let documento = Documento::parse(operacao.xml_preparado.as_bytes()).ok()?;
    let (chave, _) = dados_inf_ped_reg(&documento).ok()?;
    Some(chave)
}

fn chave_nfe_do_evento(operacao: &Operacao) -> Option<String> {
    let documento = Documento::parse(operacao.xml_preparado.as_bytes()).ok()?;
    let evento = inf_evento_nfe(&documento)?;
    evento
        .primeiro_filho("chNFe")
        .map(|chave| chave.texto().trim().to_owned())
        .filter(|chave| !chave.is_empty())
}

fn acao_da_operacao(
    emissor: &Emissor<'_>,
    operacao: &Operacao,
) -> Result<AcaoOperacao, ErroEmissor> {
    Ok(match operacao.estado {
        EstadoOperacao::Preparada => AcaoOperacao::Confirmar,
        EstadoOperacao::FalhaAntesDoEnvio => {
            if operacao.tipo == TipoOperacao::CancelarNfse
                && emissor.journal().situacao_envio_atual(operacao.id)?
                    == SituacaoEnvio::PodeTerChegado
            {
                AcaoOperacao::Reconciliar
            } else {
                AcaoOperacao::Confirmar
            }
        }
        EstadoOperacao::Enviada | EstadoOperacao::Desconhecida => AcaoOperacao::Reconciliar,
        EstadoOperacao::NaoEncontrada => {
            if operacao.tipo == TipoOperacao::EmitirNfse
                || operacao.tipo == TipoOperacao::CancelarNfse
            {
                AcaoOperacao::Reconciliar
            } else {
                AcaoOperacao::Confirmar
            }
        }
        EstadoOperacao::Rejeitada => AcaoOperacao::Corrigir,
        EstadoOperacao::Autorizada | EstadoOperacao::Cancelada | EstadoOperacao::Denegada => {
            AcaoOperacao::Nenhuma
        }
    })
}
