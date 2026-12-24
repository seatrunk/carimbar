//! Fachada `Emissor`: journal, idempotência, controles de produção e
//! integração entre cofre, DPS e transporte.
//!
//! O fluxo é sempre em duas fases:
//!
//! 1. [`Emissor::preparar_nfse`] valida a DPS, calcula o hash do conteúdo e
//!    persiste a operação no estado `preparada`;
//! 2. [`Emissor::confirmar_nfse`] assina, reivindica o envio de forma atômica e
//!    chama a Sefin uma única vez.
//!
//! Repetir a preparação com o mesmo Id e o mesmo conteúdo devolve a operação
//! existente. Reutilizar o Id com conteúdo diferente retorna
//! [`ErroEmissor::ConflitoIdempotencia`]. Um resultado desconhecido nunca é
//! reenviado às cegas: [`Emissor::reconciliar_nfse`] consulta o estado na Sefin
//! antes de qualquer nova tentativa.

#![deny(clippy::wildcard_enum_match_arm)]

use crate::cert::CertificadoA1;
use crate::diagnostico::{Diagnostico, RelatorioDiagnostico, UrlsSonda};
use crate::dsig::{PerfilAssinatura, assinar, verificar, verificar_com_perfil};
#[cfg(feature = "nfe-sha1")]
use crate::endpoints::Uf;
use crate::erro::ErroEmissor;
use crate::journal::{
    DesfechoTentativaNfse, EstadoOperacao, Journal, LIMITE_SALTOS_DPS, Operacao, ReservaEnvioNfse,
    SEQUENCIA_CANCELAMENTO, SituacaoEnvio, TentativaEnvio, TipoOperacao, dados_inf_ped_reg,
    hash_conteudo, inf_ped_reg,
};
#[cfg(feature = "nfe-sha1")]
use crate::nfe::{
    ClienteNfe, Contingencia, Denegacao, ErroNfe, EventoCancelamento as EventoCancelamentoNfe,
    EventoCce as EventoCceNfe, Inutilizacao as InutilizacaoNfe, ResultadoAutorizacao,
    ResultadoEvento as ResultadoEventoNfe, ResultadoInutilizacao as ResultadoInutilizacaoNfe,
};
use crate::nfse::{
    CacheParametros, ChaveNfse, ClienteAdn, ClienteParametros, ClienteSefin, Dps, ErroFiscal,
    EventoCancelamento, Executor, IdDps, InscricaoFederal, LoteDistribuicao, NumeroDps,
    ParametrosConvenio, PerfilFiscalPedido, Rejeicao, ResultadoConsultaEvento, ResultadoEmissao,
    ResultadoEvento, ResultadoReconciliacaoEmissao, StatusDistribuicao, identidade_pedido,
    ler_pedido,
};
use crate::transport::SondaMtls;
use crate::types::{Ambiente, ChaveAcesso, Cnpj, ConfirmacaoProducao, ModeloDocumento, TpAmb};
use crate::vault::{Cofre, MetadadosCertificado};
use crate::xml::Documento;
use std::time::SystemTime;

/// Política do kill switch de produção.
pub trait KillSwitch: Send + Sync {
    /// `true` quando operações de produção são permitidas.
    fn producao_permitida(&self) -> bool;
}

/// Kill switch que lê `CARIMBAR_PRODUCAO` a cada operação.
///
/// Produção só é permitida quando a variável vale exatamente `1` depois de
/// `trim()`. Ausência, vazio e qualquer outro valor (`0`, `true`, `sim`, `2`,
/// `off`, lixo) bloqueiam. O CI usa `0`.
#[derive(Debug, Clone, Copy, Default)]
pub struct KillSwitchAmbiente;

impl KillSwitch for KillSwitchAmbiente {
    fn producao_permitida(&self) -> bool {
        producao_permitida_para(std::env::var("CARIMBAR_PRODUCAO").ok().as_deref())
    }
}

/// Decide se produção é permitida para o valor bruto de `CARIMBAR_PRODUCAO`.
///
/// Somente `1` (depois de `trim()`) libera; qualquer outro valor ou a ausência
/// bloqueiam. Isolada em função pura para ser testada sem tocar no ambiente.
fn producao_permitida_para(valor: Option<&str>) -> bool {
    valor.is_some_and(|valor| valor.trim() == "1")
}

/// Kill switch fixo, para testes e processos com política própria.
#[derive(Debug, Clone, Copy)]
pub struct KillSwitchFixo(pub bool);

impl KillSwitch for KillSwitchFixo {
    fn producao_permitida(&self) -> bool {
        self.0
    }
}

/// Operação preparada e persistida.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperacaoPreparada {
    /// Operação persistida.
    pub operacao: Operacao,
    /// `true` quando esta chamada criou a operação.
    pub nova: bool,
}

impl OperacaoPreparada {
    /// Identificador local.
    pub fn id(&self) -> i64 {
        self.operacao.id
    }

    /// Estado atual.
    pub fn estado(&self) -> EstadoOperacao {
        self.operacao.estado
    }

    /// Identificador da venda, quando a operação veio de um pedido.
    pub fn id_venda(&self) -> Option<&str> {
        self.operacao.id_venda.as_deref()
    }
}

/// Resultado de uma operação de NFS-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoNfse {
    /// NFS-e autorizada, com XML preservado para auditoria e DANFSe.
    Autorizada {
        /// Operação local.
        operacao: i64,
        /// Chave de acesso.
        chave: ChaveNfse,
        /// XML da NFS-e autorizada.
        xml_nfse: String,
    },
    /// Rejeição fiscal.
    Rejeitada {
        /// Operação local.
        operacao: i64,
        /// Erros fiscais, quando disponíveis.
        erros: Vec<ErroFiscal>,
        /// Diagnóstico textual.
        detalhe: String,
    },
    /// Resultado não lido; consulte antes de reenviar.
    Desconhecido {
        /// Operação local.
        operacao: i64,
        /// Diagnóstico.
        detalhe: String,
    },
    /// A reconciliação confirmou que a operação não foi processada.
    NaoEncontrada {
        /// Operação local.
        operacao: i64,
        /// Diagnóstico.
        detalhe: String,
    },
    /// Cancelamento registrado.
    Cancelada {
        /// Operação local.
        operacao: i64,
        /// XML do evento.
        xml_evento: String,
    },
}

/// Resultado de uma rodada de sincronização do ADN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoSincronizacao {
    /// Cursor no início da rodada.
    pub inicio_nsu: u64,
    /// Maior NSU persistido ao final.
    pub ultimo_nsu: u64,
    /// Documentos novos inseridos.
    pub documentos_novos: usize,
    /// Páginas consultadas.
    pub paginas: usize,
}

/// Resultado de uma operação de NF-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoNfe {
    /// NF-e autorizada.
    Autorizada {
        /// Operação local.
        operacao: i64,
        /// Chave.
        chave: ChaveAcesso,
        /// XML autorizado.
        xml: String,
    },
    /// Lote recebido; consultar recibo.
    Recibo {
        /// Operação local.
        operacao: i64,
        /// Recibo.
        recibo: String,
    },
    /// Rejeição fiscal.
    Rejeitada {
        /// Operação local.
        operacao: i64,
        /// Código.
        codigo: String,
        /// Motivo.
        motivo: String,
    },
    /// Resultado não lido.
    Desconhecida {
        /// Operação local.
        operacao: i64,
        /// Diagnóstico.
        detalhe: String,
    },
    /// Operação não encontrada na reconciliação.
    NaoEncontrada {
        /// Operação local.
        operacao: i64,
        /// Diagnóstico.
        detalhe: String,
    },
    /// Uso denegado pela SEFAZ; terminal e sem reenvio.
    Denegada {
        /// Operação local.
        operacao: i64,
        /// Chave.
        chave: ChaveAcesso,
        /// Protocolo de autorização, quando houver.
        protocolo: Option<String>,
        /// Código do protocolo.
        codigo: String,
        /// Motivo do protocolo.
        motivo: String,
    },
    /// NF-e cancelada.
    Cancelada {
        /// Operação local.
        operacao: i64,
        /// Protocolo.
        protocolo: Option<String>,
    },
    /// Evento de NF-e registrado pela SEFAZ.
    EventoRegistrado {
        /// Operação local.
        operacao: i64,
        /// Código de retorno do evento ou da inutilização.
        codigo: u16,
        /// Motivo correspondente ao código.
        motivo: String,
        /// Protocolo, quando houver.
        protocolo: Option<String>,
        /// XML de retorno recebido; vazio significa comprovante indisponível.
        xml: String,
    },
}

/// Fachada de emissão de NFS-e para uma empresa.
///
/// O `Emissor` possui o cofre, o journal e uma referência ao executor de
/// transporte. O executor é a única porta para a rede e pode ser substituído
/// por uma implementação simulada nos testes.
pub struct Emissor<'a> {
    empresa: Cnpj,
    cofre: Cofre,
    journal: Journal,
    executor: &'a dyn Executor,
    kill_switch: Box<dyn KillSwitch>,
    certificado_id: Option<String>,
    cache_parametros: CacheParametros,
    relogio: Option<SystemTime>,
    sonda: Option<&'a dyn SondaMtls>,
    urls_sonda: UrlsSonda,
    consulta: bool,
    #[cfg(feature = "nfe-sha1")]
    assinante: Option<&'a dyn crate::dsig::Signer>,
}

impl std::fmt::Debug for Emissor<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Emissor")
            .field("empresa", &self.empresa)
            .field("ambiente", &self.ambiente_persistido().ok())
            .field("certificado_id", &self.certificado_id)
            .finish_non_exhaustive()
    }
}

impl<'a> Emissor<'a> {
    /// Cria a fachada para a empresa, usando o kill switch do ambiente.
    pub fn novo(
        cofre: Cofre,
        journal: Journal,
        empresa: Cnpj,
        executor: &'a dyn Executor,
    ) -> Result<Self, ErroEmissor> {
        Self::com_kill_switch(
            cofre,
            journal,
            empresa,
            executor,
            Box::new(KillSwitchAmbiente),
        )
    }

    /// Cria a fachada com uma política de kill switch explícita.
    pub fn com_kill_switch(
        cofre: Cofre,
        journal: Journal,
        empresa: Cnpj,
        executor: &'a dyn Executor,
        kill_switch: Box<dyn KillSwitch>,
    ) -> Result<Self, ErroEmissor> {
        match journal.ambiente_empresa(&empresa) {
            Ok(_) => {}
            Err(ErroEmissor::EmpresaNaoEncontrada(_)) => {
                journal.garantir_empresa(&empresa)?;
            }
            Err(erro) => return Err(erro),
        }
        Ok(Self::montar(
            cofre,
            journal,
            empresa,
            executor,
            kill_switch,
            false,
        ))
    }

    /// Cria a fachada para consulta sem gravar a empresa no journal.
    #[must_use]
    pub fn para_consulta(
        cofre: Cofre,
        journal: Journal,
        empresa: Cnpj,
        executor: &'a dyn Executor,
    ) -> Self {
        Self::montar(
            cofre,
            journal,
            empresa,
            executor,
            Box::new(KillSwitchAmbiente),
            true,
        )
    }

    fn montar(
        cofre: Cofre,
        journal: Journal,
        empresa: Cnpj,
        executor: &'a dyn Executor,
        kill_switch: Box<dyn KillSwitch>,
        consulta: bool,
    ) -> Self {
        Self {
            empresa,
            cofre,
            journal,
            executor,
            kill_switch,
            certificado_id: None,
            cache_parametros: CacheParametros::padrao(),
            relogio: None,
            sonda: None,
            urls_sonda: UrlsSonda::default(),
            consulta,
            #[cfg(feature = "nfe-sha1")]
            assinante: None,
        }
    }

    /// Fixa o relógio usado nos pedidos (para testes determinísticos).
    pub fn com_relogio(mut self, instante: SystemTime) -> Self {
        self.relogio = Some(instante);
        self
    }

    /// Usa o assinante informado para assinar os documentos da fachada.
    #[cfg(feature = "nfe-sha1")]
    pub fn com_assinante(
        mut self,
        assinante: &'a dyn crate::dsig::Signer,
    ) -> Result<Self, ErroEmissor> {
        let cnpj = crate::cert::cnpj_do_der(assinante.certificado_der())
            .map_err(|_| ErroEmissor::CertificadoDeOutraEmpresa)?;
        if !cnpj.mesma_raiz(&self.empresa) {
            return Err(ErroEmissor::CertificadoDeOutraEmpresa);
        }
        self.assinante = Some(assinante);
        Ok(self)
    }

    /// Define a sonda mTLS usada por [`Emissor::diagnosticar`].
    ///
    /// Sem sonda, as verificações de Sefin e ADN falham com o motivo, e as
    /// demais continuam valendo.
    pub fn com_sonda(mut self, sonda: &'a dyn SondaMtls) -> Self {
        self.sonda = Some(sonda);
        self
    }

    /// Define as URLs de teste das sondas de diagnóstico.
    pub fn com_urls_sonda(mut self, urls: UrlsSonda) -> Self {
        self.urls_sonda = urls;
        self
    }

    /// Diagnostica cofre, perfil, certificado, ambiente, convênio, Sefin e ADN.
    ///
    /// Cada verificação roda de forma independente e o relatório sempre volta
    /// completo: a falha de um item nunca esconde os seguintes. A consulta de
    /// convênio e as sondas são de leitura, sem efeito fiscal.
    pub fn diagnosticar(&self) -> RelatorioDiagnostico {
        let (ambiente, falha_ambiente) = match self.ambiente_persistido() {
            Ok(ambiente) => (ambiente, None),
            Err(erro) => (TpAmb::Producao, Some(erro.to_string())),
        };
        let mut diagnostico = Diagnostico::novo(
            self.empresa,
            ambiente,
            self.kill_switch.as_ref(),
            self.relogio(),
        );
        diagnostico.falha_ambiente = falha_ambiente;
        diagnostico.certificado = self.certificado_id.as_deref();
        diagnostico.cofre = Some(&self.cofre);
        diagnostico.executor = Some(self.executor);
        diagnostico.sonda = self.sonda;
        diagnostico.urls = self.urls_sonda.clone();
        diagnostico.executar()
    }

    /// Identificador da venda persistido para a operação, se houver.
    ///
    /// Confere a empresa e o ambiente antes de devolver o dado.
    pub fn id_venda_da_operacao(&self, operacao: i64) -> Result<Option<String>, ErroEmissor> {
        Ok(self.operacao_conferida(operacao)?.id_venda)
    }

    /// Empresa emitente.
    pub fn empresa(&self) -> &Cnpj {
        &self.empresa
    }

    /// Ambiente persistido para a empresa, sem degradar para homologação.
    ///
    /// Na fachada de consulta, empresa ainda não cadastrada devolve
    /// homologação, o padrão definido por [`Journal::garantir_empresa`]. Fora
    /// dela, empresa sem linha, texto desconhecido e falha de leitura são
    /// erros.
    pub fn ambiente_persistido(&self) -> Result<TpAmb, ErroEmissor> {
        match self.journal.ambiente_empresa(&self.empresa) {
            Err(ErroEmissor::EmpresaNaoEncontrada(_)) if self.consulta => Ok(TpAmb::Homologacao),
            resultado => resultado,
        }
    }

    /// Ambiente atual, derivado do journal e da promoção explícita.
    ///
    /// Em falha de leitura devolve a opção mais restritiva, produção, que
    /// exige trava e confirmação, nunca homologação. Decisões do núcleo usam
    /// [`Emissor::ambiente_persistido`].
    pub fn ambiente(&self) -> Ambiente {
        match self.ambiente_persistido() {
            Ok(TpAmb::Homologacao) => Ambiente::Homologacao,
            Ok(TpAmb::Producao) | Err(_) => {
                Ambiente::producao(ConfirmacaoProducao::new(self.empresa))
            }
        }
    }

    /// Lê a operação pelo identificador local conferindo empresa e ambiente.
    ///
    /// Devolve [`ErroEmissor::OperacaoNaoEncontrada`] para id inexistente e
    /// [`ErroEmissor::OperacaoDeOutraEmpresa`] quando a empresa ou o ambiente
    /// não correspondem ao emissor. Falha ao ler o ambiente bloqueia a leitura.
    pub fn operacao_conferida(&self, id: i64) -> Result<Operacao, ErroEmissor> {
        self.carregar_operacao(id, |_| true)
    }

    /// Journal subjacente, para consulta de operações e auditoria.
    ///
    /// Não confere a empresa nem o ambiente do emissor; para ler uma operação
    /// vinculada use [`Emissor::operacao_conferida`].
    pub fn journal(&self) -> &Journal {
        &self.journal
    }

    /// Importa um certificado A1 para a empresa.
    pub fn importar_certificado(
        &mut self,
        id: &str,
        pfx: &[u8],
        senha: &str,
    ) -> Result<MetadadosCertificado, ErroEmissor> {
        self.journal.garantir_empresa(&self.empresa)?;
        Ok(self.cofre.importar(&self.empresa, id, pfx, senha)?)
    }

    /// Lista os certificados públicos da empresa.
    pub fn listar_certificados(&self) -> Result<Vec<MetadadosCertificado>, ErroEmissor> {
        Ok(self.cofre.listar(&self.empresa)?)
    }

    /// Seleciona o certificado que governa a operação.
    ///
    /// O mesmo ID passa a valer para o mTLS e para a assinatura. Chamadores que
    /// montam o executor de transporte antes da fachada compartilham o
    /// resultado de [`Emissor::resolver_certificado`] com este método.
    pub fn selecionar_certificado(&mut self, id: impl Into<String>) {
        self.certificado_id = Some(id.into());
    }

    /// Resolve o certificado único que governa mTLS e assinatura da operação.
    ///
    /// A ordem é: escolha explícita (`--certificado` na CLI, `certificado=` no
    /// Python, `CARIMBAR_CERTIFICADO` no MCP), certificado vinculado à produção
    /// no journal e único certificado da empresa. Com mais de um certificado e
    /// sem escolha aplicável, devolve [`ErroEmissor::CertificadoAmbiguo`] com os
    /// IDs disponíveis, sem assinar nem abrir conexão.
    pub fn resolver_certificado(
        cofre: &Cofre,
        journal: &Journal,
        empresa: &Cnpj,
        escolhido: Option<&str>,
    ) -> Result<String, ErroEmissor> {
        if let Some(id) = escolhido.map(str::trim).filter(|id| !id.is_empty()) {
            return Ok(id.to_owned());
        }
        if let Some(id) = journal.certificado_producao(empresa)? {
            return Ok(id);
        }
        let certificados = cofre.listar(empresa)?;
        match certificados.as_slice() {
            [] => Err(ErroEmissor::CertificadoAusente(*empresa)),
            [unico] => Ok(unico.id.clone()),
            varios => Err(ErroEmissor::CertificadoAmbiguo {
                empresa: *empresa,
                disponiveis: varios
                    .iter()
                    .map(|meta| meta.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
            }),
        }
    }

    /// Promove a empresa para produção, vinculando a confirmação ao CNPJ.
    ///
    /// Exige o kill switch liberado e um certificado pertencente à empresa.
    /// A promoção é uma ação administrativa explícita; não é feita pelo MCP.
    pub fn promover_producao(
        &mut self,
        confirmacao: ConfirmacaoProducao,
        certificado_id: &str,
    ) -> Result<(), ErroEmissor> {
        if confirmacao.cnpj() != &self.empresa {
            return Err(ErroEmissor::ConfirmacaoDivergente(*confirmacao.cnpj()));
        }
        if !self.kill_switch.producao_permitida() {
            return Err(ErroEmissor::ProducaoBloqueada);
        }
        let certificado = self.cofre.certificado(&self.empresa, certificado_id)?;
        if !certificado.cnpj().mesma_raiz(&self.empresa) {
            return Err(ErroEmissor::CertificadoDeOutraEmpresa);
        }
        self.journal
            .promover_empresa(&self.empresa, certificado_id)?;
        self.certificado_id = Some(certificado_id.to_owned());
        Ok(())
    }

    /// Devolve a empresa para homologação.
    pub fn rebaixar_homologacao(&mut self) -> Result<(), ErroEmissor> {
        self.journal.rebaixar_empresa(&self.empresa)?;
        self.certificado_id = None;
        Ok(())
    }

    /// Prepara uma DPS para emissão.
    ///
    /// Não assina nem envia. A operação fica persistida no estado
    /// `preparada`; repetir com o mesmo conteúdo devolve a operação existente.
    pub fn preparar_nfse(&mut self, dps: &Dps) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        if dps.ambiente != ambiente {
            return Err(ErroEmissor::Divergencia { campo: "dps.tpAmb" });
        }
        if dps.prestador.inscricao.cnpj() != Some(&self.empresa) {
            return Err(ErroEmissor::Divergencia {
                campo: "dps.prestador.inscricao",
            });
        }
        let xml = dps.para_xml()?;
        let chave = dps.id()?;
        let hash = hash_conteudo(&xml);
        let (operacao, nova) = self.journal.criar(
            &self.empresa,
            ambiente,
            TipoOperacao::EmitirNfse,
            chave.as_str(),
            &hash,
            &xml,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Prepara uma DPS já serializada em XML.
    ///
    /// Útil para CLI, MCP e Python, que recebem XML em vez de montar a struct.
    /// Aplica as regras de [`Dps::validar`] antes de registrar a operação, de
    /// modo que XML inválido não chega a assinar nem a enviar. Valida também
    /// raiz, Id, ambiente e CNPJ do prestador, mas não substitui a validação
    /// XSD do chamador. O XML pode estar assinado; nesse caso a assinatura é
    /// verificada no envio e precisa ser do certificado atual.
    pub fn preparar_nfse_xml(&mut self, xml: &str) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        let documento = Documento::parse(xml.as_bytes())?;
        if documento.raiz().nome().local() != "DPS" {
            return Err(ErroEmissor::Divergencia {
                campo: "raiz da DPS",
            });
        }
        let inf = documento
            .raiz()
            .primeiro_filho("infDPS")
            .ok_or(ErroEmissor::Divergencia { campo: "infDPS" })?;
        let id = inf.atributo("Id").ok_or(ErroEmissor::Divergencia {
            campo: "infDPS/@Id",
        })?;
        let id = IdDps::parse(id, ambiente)?;
        let tp_amb = inf
            .primeiro_filho("tpAmb")
            .map(|elemento| elemento.texto())
            .unwrap_or_default();
        if tp_amb != ambiente.codigo().to_string() {
            return Err(ErroEmissor::Divergencia {
                campo: "infDPS/tpAmb",
            });
        }
        let cnpj = inf
            .primeiro_filho("prest")
            .and_then(|prest| prest.primeiro_filho("CNPJ"))
            .map(|elemento| elemento.texto())
            .unwrap_or_default();
        if cnpj != self.empresa.as_str() {
            return Err(ErroEmissor::Divergencia {
                campo: "infDPS/prest/CNPJ",
            });
        }
        Dps::ler(&documento)?;
        let hash = hash_conteudo(xml);
        let (operacao, nova) = self.journal.criar(
            &self.empresa,
            ambiente,
            TipoOperacao::EmitirNfse,
            id.as_str(),
            &hash,
            xml,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Prepara um pedido simples, numerando a DPS automaticamente.
    ///
    /// A identidade canônica é calculada antes do número e do `dhEmi`. Se já
    /// existir operação ativa com o mesmo `id_venda` e a mesma identidade, ela
    /// é devolvida sem reservar número nem tocar a rede; identidade divergente
    /// retorna [`ErroEmissor::ConflitoIdempotencia`]. As regras fiscais são
    /// validadas antes de qualquer registro no journal.
    pub fn preparar_pedido(&mut self, pedido_json: &str) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        let (pedido, canonico) = ler_pedido(pedido_json)?;
        let identidade = identidade_pedido(&canonico, &self.empresa, ambiente);
        if let Some(existente) =
            self.journal
                .buscar_por_id_venda(&self.empresa, ambiente, &pedido.id_venda)?
        {
            if existente.identidade_pedido.as_deref() != Some(identidade.as_str()) {
                return Err(ErroEmissor::ConflitoIdempotencia {
                    chave: pedido.id_venda,
                });
            }
            return Ok(OperacaoPreparada {
                operacao: existente,
                nova: false,
            });
        }
        let perfil = self.perfil_fiscal()?;
        let relogio = self.relogio();
        let numero_validacao = NumeroDps::new(1)?;
        pedido.montar_dps(&self.empresa, &perfil, ambiente, numero_validacao, relogio)?;
        let serie = pedido.serie.unwrap_or(perfil.serie_padrao);
        let numero = self
            .journal
            .reservar_numero_dps(&self.empresa, ambiente, serie)?;
        let numero = NumeroDps::new(numero)?;
        let dps = pedido.montar_dps(&self.empresa, &perfil, ambiente, numero, relogio)?;
        let xml = dps.para_xml()?;
        let chave = dps.id()?;
        let hash = hash_conteudo(&xml);
        let (operacao, nova) = self.journal.criar_pedido_com_conteudo(
            &self.empresa,
            ambiente,
            TipoOperacao::EmitirNfse,
            chave.as_str(),
            &pedido.id_venda,
            &identidade,
            &hash,
            &xml,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Prepara e confirma um pedido simples com numeração automática e retry
    /// E0014.
    ///
    /// Quando o pedido já tem operação ativa com a mesma identidade, devolve o
    /// resultado existente sem nova emissão nem nova reserva de número.
    pub fn emitir_pedido(&mut self, pedido_json: &str) -> Result<ResultadoNfse, ErroEmissor> {
        let preparada = self.preparar_pedido(pedido_json)?;
        if preparada.nova {
            return self.confirmar_nfse(preparada.id());
        }
        let operacao = &preparada.operacao;
        if let Some(resultado) = self.resultado_terminal_nfse(operacao, "confirmar emissão")? {
            return Ok(resultado);
        }
        if matches!(
            operacao.estado,
            EstadoOperacao::Preparada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::NaoEncontrada
        ) {
            return self.confirmar_nfse(operacao.id);
        }
        Ok(ResultadoNfse::Desconhecido {
            operacao: operacao.id,
            detalhe: operacao
                .erro
                .clone()
                .unwrap_or_else(|| "operação já enviada".to_owned()),
        })
    }

    /// Confirma a operação, assinando e enviando no máximo uma vez.
    ///
    /// Estados terminais são devolvidos sem rede. Envios em curso são
    /// reconciliados somente pelo dono ou após a janela de 300 s.
    pub fn confirmar_nfse(&mut self, id: i64) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        if let Some(resultado) = self.resultado_terminal_nfse(&operacao, "confirmar emissão")? {
            return Ok(resultado);
        }
        if matches!(
            operacao.estado,
            EstadoOperacao::Enviada | EstadoOperacao::Desconhecida
        ) {
            return self.reconciliar_nfse(id);
        }
        self.exigir_producao_permitida(&operacao)?;
        let certificado = self.certificado_atual()?;
        let xml = match xml_enviado_retransmitivel(
            &operacao,
            PerfilAssinatura::Sha256,
            &operacao.chave_operacao,
            &certificado,
        ) {
            Some(xml) => xml,
            None => {
                let documento = Documento::parse(operacao.xml_preparado.as_bytes())?;
                if documento.caminhos_por_local("Signature").is_empty() {
                    assinar(&documento, &operacao.chave_operacao, &certificado)?.to_xml()?
                } else {
                    crate::dsig::exigir_formato_transmissao(&documento)?;
                    let verificacao = verificar(&documento)?;
                    if verificacao.id() != operacao.chave_operacao {
                        return Err(ErroEmissor::Divergencia {
                            campo: "assinatura da DPS",
                        });
                    }
                    if verificacao.certificado_der() != certificado.certificado_der() {
                        return Err(ErroEmissor::CertificadoDeOutraEmpresa);
                    }
                    operacao.xml_preparado.clone()
                }
            }
        };
        self.exigir_producao_permitida(&operacao)?;
        let reserva = if operacao.estado == EstadoOperacao::NaoEncontrada {
            Some(self.journal.reservar_reenvio_nao_encontrada_nfse(
                id,
                &xml,
                self.relogio_epoch(),
            )?)
        } else if operacao.estado == EstadoOperacao::FalhaAntesDoEnvio {
            match self
                .journal
                .reservar_reenvio_nao_encontrada_nfse(id, &xml, self.relogio_epoch())
            {
                Ok(reserva) => Some(reserva),
                Err(ErroEmissor::EstadoInvalido { .. }) => None,
                Err(erro) => return Err(erro),
            }
        } else {
            None
        };
        let reserva = match reserva {
            Some(reserva) => reserva,
            None => match self
                .journal
                .reservar_envio_nfse(id, &xml, self.relogio_epoch())
            {
                Ok(reserva) => reserva,
                Err(ErroEmissor::EstadoInvalido { .. }) => {
                    return self.resultado_ou_andamento_nfse(id);
                }
                Err(erro) => return Err(erro),
            },
        };
        let tentativa = match reserva {
            ReservaEnvioNfse::Reservada {
                operacao: _,
                tentativa,
            } => tentativa,
            ReservaEnvioNfse::Pendente { operacao: _ } => {
                return self.resultado_ou_andamento_nfse(id);
            }
            ReservaEnvioNfse::Reconciliacao {
                operacao: _,
                tentativa,
            } => return self.reconciliar_com_concessao(id, tentativa),
        };
        self.transmitir_nfse(id, operacao.ambiente, tentativa, xml, certificado)
    }

    fn resultado_ou_andamento_nfse(&mut self, id: i64) -> Result<ResultadoNfse, ErroEmissor> {
        let atual = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        self.resultado_terminal_nfse(&atual, "confirmar emissão")?
            .ok_or(ErroEmissor::EmAndamento(id))
    }

    fn transmitir_nfse(
        &mut self,
        id: i64,
        ambiente: TpAmb,
        mut tentativa: TentativaEnvio,
        mut xml: String,
        certificado: CertificadoA1,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        loop {
            let resposta = {
                let cliente = ClienteSefin::new(ambiente, self.executor);
                cliente.emitir_xml(&xml)
            };
            match resposta {
                Ok(ResultadoEmissao::Autorizada(autorizada)) => {
                    let desfecho = DesfechoTentativaNfse::Autorizada {
                        chave_nfse: autorizada.chave.as_str().to_owned(),
                        xml_retorno: autorizada.xml_nfse.clone(),
                        protocolo: autorizada.data_hora_processamento.clone(),
                    };
                    self.journal.concluir_tentativa_nfse(
                        tentativa.id,
                        desfecho,
                        self.relogio_epoch(),
                    )?;
                    return self.estado_persistido_nfse_por_id(id);
                }
                Ok(
                    ResultadoEmissao::Rejeitada(rejeicao) | ResultadoEmissao::Duplicidade(rejeicao),
                ) if rejeicao_e0014(&rejeicao) => {
                    match self.tratar_e0014(id, &tentativa, &rejeicao, &certificado)? {
                        DecisaoColisao::Reenviar {
                            tentativa: nova,
                            xml: novo,
                        } => {
                            tentativa = nova;
                            xml = novo;
                            continue;
                        }
                        DecisaoColisao::Devolver(resultado) => return Ok(resultado),
                    }
                }
                Ok(ResultadoEmissao::Rejeitada(rejeicao)) => {
                    let detalhe = formatar_rejeicao(&rejeicao);
                    if self.journal.concluir_tentativa_nfse(
                        tentativa.id,
                        DesfechoTentativaNfse::Rejeitada {
                            erro: detalhe.clone(),
                        },
                        self.relogio_epoch(),
                    )? {
                        return Ok(ResultadoNfse::Rejeitada {
                            operacao: id,
                            erros: rejeicao.erros,
                            detalhe,
                        });
                    }
                    return self.estado_persistido_nfse_por_id(id);
                }
                Ok(ResultadoEmissao::Duplicidade(rejeicao)) => {
                    let detalhe = format!("duplicidade: {}", formatar_rejeicao(&rejeicao));
                    if self.journal.concluir_tentativa_nfse(
                        tentativa.id,
                        DesfechoTentativaNfse::Desconhecida {
                            erro: detalhe.clone(),
                        },
                        self.relogio_epoch(),
                    )? {
                        return self.consultar_apos_incerteza(id, tentativa.id, &detalhe);
                    }
                    return self.estado_persistido_nfse_por_id(id);
                }
                Ok(ResultadoEmissao::Desconhecido { detalhe }) => {
                    if self.journal.concluir_tentativa_nfse(
                        tentativa.id,
                        DesfechoTentativaNfse::Desconhecida {
                            erro: detalhe.clone(),
                        },
                        self.relogio_epoch(),
                    )? {
                        return Ok(ResultadoNfse::Desconhecido {
                            operacao: id,
                            detalhe,
                        });
                    }
                    return self.estado_persistido_nfse_por_id(id);
                }
                Err(crate::nfse::ErroNfse::AntesDoEnvio(erro)) => {
                    let detalhe = erro.to_string();
                    if self.journal.concluir_tentativa_nfse(
                        tentativa.id,
                        DesfechoTentativaNfse::FalhaAntesDaTransmissao { erro: detalhe },
                        self.relogio_epoch(),
                    )? {
                        return Err(ErroEmissor::Nfse(crate::nfse::ErroNfse::AntesDoEnvio(erro)));
                    }
                    return self.estado_persistido_nfse_por_id(id);
                }
                Err(erro) => {
                    let detalhe = erro.to_string();
                    if self.journal.concluir_tentativa_nfse(
                        tentativa.id,
                        DesfechoTentativaNfse::Desconhecida { erro: detalhe },
                        self.relogio_epoch(),
                    )? {
                        return Err(ErroEmissor::Nfse(erro));
                    }
                    return self.estado_persistido_nfse_por_id(id);
                }
            }
        }
    }

    fn tratar_e0014(
        &mut self,
        id: i64,
        tentativa: &TentativaEnvio,
        rejeicao: &Rejeicao,
        certificado: &CertificadoA1,
    ) -> Result<DecisaoColisao, ErroEmissor> {
        let motivo = formatar_rejeicao(rejeicao);
        let pode_saltar = self.journal.pode_saltar_inicial_dps(id, tentativa.id)?;
        if pode_saltar {
            let saltos = self.journal.saltos_dps(id)?.len();
            if saltos >= LIMITE_SALTOS_DPS {
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::Rejeitada {
                        erro: motivo.clone(),
                    },
                    self.relogio_epoch(),
                )? {
                    return Ok(DecisaoColisao::Devolver(ResultadoNfse::Rejeitada {
                        operacao: id,
                        erros: rejeicao.erros.clone(),
                        detalhe: motivo,
                    }));
                }
                return self
                    .estado_persistido_nfse_por_id(id)
                    .map(DecisaoColisao::Devolver);
            }
            let renumerada = match self.renumerar_dps(id, certificado) {
                Ok(renumerada) => renumerada,
                Err(erro) => return self.rejeitar_falha_salto(id, tentativa, &motivo, erro),
            };
            let nova = match self.journal.registrar_salto_inicial_dps(
                id,
                tentativa.id,
                renumerada.numero_anterior,
                renumerada.numero_novo,
                &motivo,
                renumerada.chave.as_str(),
                &renumerada.xml_preparado,
                &renumerada.xml_enviado,
                self.relogio_epoch(),
            ) {
                Ok(Some(nova)) => nova,
                Ok(None) => {
                    let resultado = self.tratar_e0014_incerto(id, tentativa, &motivo)?;
                    return Ok(DecisaoColisao::Devolver(resultado));
                }
                Err(erro) => return self.rejeitar_falha_salto(id, tentativa, &motivo, erro),
            };
            let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
            if let Err(erro) = self.exigir_producao_permitida(&operacao) {
                if self.journal.concluir_tentativa_nfse(
                    nova.id,
                    DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                        erro: erro.to_string(),
                    },
                    self.relogio_epoch(),
                )? {
                    return Err(erro);
                }
                return self
                    .estado_persistido_nfse_por_id(id)
                    .map(DecisaoColisao::Devolver);
            }
            return Ok(DecisaoColisao::Reenviar {
                tentativa: nova,
                xml: renumerada.xml_enviado,
            });
        }
        let resultado = self.tratar_e0014_incerto(id, tentativa, &motivo)?;
        Ok(DecisaoColisao::Devolver(resultado))
    }

    fn rejeitar_falha_salto(
        &mut self,
        id: i64,
        tentativa: &TentativaEnvio,
        motivo: &str,
        erro: ErroEmissor,
    ) -> Result<DecisaoColisao, ErroEmissor> {
        let detalhe = format!("{motivo} (falha ao renumerar DPS: {erro})");
        if self.journal.concluir_tentativa_nfse(
            tentativa.id,
            DesfechoTentativaNfse::Rejeitada { erro: detalhe },
            self.relogio_epoch(),
        )? {
            return Err(erro);
        }
        self.estado_persistido_nfse_por_id(id)
            .map(DecisaoColisao::Devolver)
    }

    fn renumerar_dps(
        &mut self,
        id: i64,
        certificado: &CertificadoA1,
    ) -> Result<DpsRenumerada, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        let documento = Documento::parse(operacao.xml_preparado.as_bytes())?;
        let mut dps = Dps::ler(&documento)?;
        let numero_anterior = dps.numero.get();
        let serie = dps.serie.get();
        let numero_novo =
            self.journal
                .reservar_numero_dps(&self.empresa, operacao.ambiente, serie)?;
        dps.numero = NumeroDps::new(numero_novo)?;
        let xml_preparado = dps.para_xml()?;
        let chave = dps.id()?;
        let documento_novo = Documento::parse(xml_preparado.as_bytes())?;
        let xml_enviado = assinar(&documento_novo, chave.as_str(), certificado)?.to_xml()?;
        Ok(DpsRenumerada {
            numero_anterior,
            numero_novo,
            xml_preparado,
            chave: chave.as_str().to_owned(),
            xml_enviado,
        })
    }

    fn tratar_e0014_incerto(
        &mut self,
        id: i64,
        tentativa: &TentativaEnvio,
        motivo: &str,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        if self.journal.concluir_tentativa_nfse(
            tentativa.id,
            DesfechoTentativaNfse::Desconhecida {
                erro: motivo.to_owned(),
            },
            self.relogio_epoch(),
        )? {
            return self.consultar_apos_incerteza(id, tentativa.id, motivo);
        }
        self.estado_persistido_nfse_por_id(id)
    }

    fn consultar_apos_incerteza(
        &mut self,
        id: i64,
        tentativa_id: i64,
        detalhe: &str,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        if let Some(concedida) =
            self.journal
                .conceder_consulta_imediata_nfse(id, tentativa_id, self.relogio_epoch())?
        {
            return self.reconciliar_com_concessao(id, concedida);
        }
        let atual = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        if let Some(resultado) = self.resultado_terminal_nfse(&atual, "reconciliar")? {
            return Ok(resultado);
        }
        Ok(ResultadoNfse::Desconhecido {
            operacao: id,
            detalhe: detalhe.to_owned(),
        })
    }

    /// Consolida a emissão: prepara e confirma.
    pub fn executar_nfse(&mut self, dps: &Dps) -> Result<ResultadoNfse, ErroEmissor> {
        let preparada = self.preparar_nfse(dps)?;
        self.confirmar_nfse(preparada.id())
    }

    /// Reconcilia uma emissão enviada, desconhecida ou legada não encontrada.
    ///
    /// Consulta a DPS e, com correspondência comprovada, recupera a NFS-e e
    /// persiste o resultado. Sem prova conclusiva, mantém a operação pendente.
    pub fn reconciliar_nfse(&mut self, id: i64) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        if let Some(resultado) = self.resultado_terminal_nfse(&operacao, "reconciliar")? {
            return Ok(resultado);
        }
        if matches!(
            operacao.estado,
            EstadoOperacao::Preparada | EstadoOperacao::FalhaAntesDoEnvio
        ) {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: operacao.estado.as_str(),
                acao: "reconciliar",
            });
        }
        if let Some(tentativa) = self
            .journal
            .conceder_reconciliacao_nfse(id, self.relogio_epoch())?
        {
            return self.reconciliar_com_concessao(id, tentativa);
        }
        let atual = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        if let Some(resultado) = self.resultado_terminal_nfse(&atual, "reconciliar")? {
            return Ok(resultado);
        }
        Err(ErroEmissor::EmAndamento(id))
    }

    fn reconciliar_com_concessao(
        &mut self,
        id: i64,
        tentativa: TentativaEnvio,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        let cliente = ClienteSefin::new(operacao.ambiente, self.executor);
        match cliente.reconciliar_emissao_xml(&operacao.xml_preparado)? {
            ResultadoReconciliacaoEmissao::Correspondente(nfse) => {
                let desfecho = DesfechoTentativaNfse::Autorizada {
                    chave_nfse: nfse.chave.as_str().to_owned(),
                    xml_retorno: nfse.xml_nfse.clone(),
                    protocolo: None,
                };
                self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    desfecho,
                    self.relogio_epoch(),
                )?;
                self.estado_persistido_nfse_por_id(id)
            }
            ResultadoReconciliacaoEmissao::Divergente { campo, detalhe } => {
                let motivo = format!("divergência em {campo}: {detalhe}");
                self.manter_pendente(id, tentativa.id, &motivo)
            }
            ResultadoReconciliacaoEmissao::Inconclusivo { detalhe } => {
                self.manter_pendente(id, tentativa.id, &detalhe)
            }
        }
    }

    fn manter_pendente(
        &mut self,
        id: i64,
        tentativa_id: i64,
        motivo: &str,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        if self.journal.concluir_tentativa_nfse(
            tentativa_id,
            DesfechoTentativaNfse::Desconhecida {
                erro: motivo.to_owned(),
            },
            self.relogio_epoch(),
        )? {
            return Ok(ResultadoNfse::Desconhecido {
                operacao: id,
                detalhe: motivo.to_owned(),
            });
        }
        let atual = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        if atual.estado == EstadoOperacao::NaoEncontrada {
            return Ok(ResultadoNfse::Desconhecido {
                operacao: id,
                detalhe: motivo.to_owned(),
            });
        }
        self.resultado_persistido_nfse(&atual)
    }

    fn estado_persistido_nfse_por_id(&self, id: i64) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        self.resultado_persistido_nfse(&operacao)
    }

    fn resultado_terminal_nfse(
        &self,
        operacao: &Operacao,
        acao: &'static str,
    ) -> Result<Option<ResultadoNfse>, ErroEmissor> {
        match operacao.estado {
            EstadoOperacao::Autorizada => self.resultado_autorizada(operacao).map(Some),
            EstadoOperacao::Rejeitada => Ok(Some(self.resultado_rejeitada(operacao))),
            EstadoOperacao::Cancelada => {
                let xml_evento = if operacao.tipo == TipoOperacao::EmitirNfse {
                    let evento = match operacao.chave_nfse.as_deref() {
                        Some(chave) => self.journal.evento_cancelamento_nfse(
                            &self.empresa,
                            operacao.ambiente,
                            chave,
                        )?,
                        None => None,
                    };
                    evento
                        .or_else(|| operacao.xml_retorno.clone())
                        .unwrap_or_default()
                } else {
                    operacao.xml_retorno.clone().unwrap_or_default()
                };
                Ok(Some(ResultadoNfse::Cancelada {
                    operacao: operacao.id,
                    xml_evento,
                }))
            }
            EstadoOperacao::Denegada => Err(ErroEmissor::EstadoInvalido {
                id: operacao.id,
                estado: operacao.estado.as_str(),
                acao,
            }),
            EstadoOperacao::Preparada
            | EstadoOperacao::FalhaAntesDoEnvio
            | EstadoOperacao::Enviada
            | EstadoOperacao::Desconhecida
            | EstadoOperacao::NaoEncontrada => Ok(None),
        }
    }

    fn resultado_persistido_nfse(&self, operacao: &Operacao) -> Result<ResultadoNfse, ErroEmissor> {
        if let Some(resultado) = self.resultado_terminal_nfse(operacao, "confirmar emissão")? {
            return Ok(resultado);
        }
        if operacao.estado == EstadoOperacao::NaoEncontrada {
            return Ok(ResultadoNfse::NaoEncontrada {
                operacao: operacao.id,
                detalhe: operacao
                    .erro
                    .clone()
                    .unwrap_or_else(|| "operação não encontrada".to_owned()),
            });
        }
        Ok(ResultadoNfse::Desconhecido {
            operacao: operacao.id,
            detalhe: operacao
                .erro
                .clone()
                .unwrap_or_else(|| "operação pendente".to_owned()),
        })
    }

    /// Gera o DANFE de uma NF-e autorizada ou cancelada persistida no journal.
    pub fn gerar_danfe_nfe(&self, id: i64) -> Result<Vec<u8>, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfe)?;
        if !matches!(
            operacao.estado,
            EstadoOperacao::Autorizada | EstadoOperacao::Cancelada
        ) {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: operacao.estado.as_str(),
                acao: "gerar DANFE",
            });
        }
        let xml = operacao
            .xml_retorno
            .as_deref()
            .ok_or_else(|| ErroEmissor::Journal("NF-e sem XML".to_owned()))?;
        if operacao.estado == EstadoOperacao::Cancelada {
            return Ok(crate::danfe::gerar_danfe_com_opcoes(
                xml,
                &crate::danfe::OpcoesDanfeNfe { cancelada: true },
            )?);
        }
        Ok(crate::danfe::gerar_danfe(xml)?)
    }

    /// Gera o DANFSe de uma operação autorizada ou cancelada.
    ///
    /// O PDF é montado a partir do XML autorizado persistido no journal; não
    /// há nova chamada à Sefin nem recálculo de tributos.
    pub fn gerar_danfse(&self, id: i64) -> Result<Vec<u8>, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfse)?;
        if !matches!(
            operacao.estado,
            EstadoOperacao::Autorizada | EstadoOperacao::Cancelada
        ) {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: operacao.estado.as_str(),
                acao: "gerar DANFSe",
            });
        }
        let xml = operacao
            .xml_retorno
            .as_deref()
            .ok_or_else(|| ErroEmissor::Journal("operação sem XML".to_owned()))?;
        if operacao.estado == EstadoOperacao::Cancelada {
            return Ok(crate::danfe::gerar_danfse_com_opcoes(
                xml,
                &crate::danfe::OpcoesDanfse { cancelada: true },
            )?);
        }
        Ok(crate::danfe::gerar_danfse(xml)?)
    }

    /// Consulta uma NFS-e pela chave.
    pub fn consultar_nfse(&self, chave: &ChaveNfse) -> Result<String, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        let cliente = ClienteSefin::new(ambiente, self.executor);
        Ok(cliente.consultar(chave)?.xml_nfse)
    }

    /// Prepara o cancelamento de uma NFS-e.
    pub fn preparar_cancelamento(
        &mut self,
        evento: &EventoCancelamento,
    ) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        if evento.ambiente != ambiente {
            return Err(ErroEmissor::Divergencia {
                campo: "evento.tpAmb",
            });
        }
        if evento.autor.cnpj() != Some(&self.empresa) {
            return Err(ErroEmissor::Divergencia {
                campo: "evento.autor",
            });
        }
        let xml = evento.para_xml()?;
        let chave = evento.id();
        let hash = hash_conteudo(&xml);
        let instante = self.relogio_epoch();
        let (operacao, nova) = self.journal.preparar_cancelamento(
            &self.empresa,
            ambiente,
            TipoOperacao::CancelarNfse,
            &chave,
            &hash,
            &xml,
            instante,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Confirma o cancelamento, assinando e enviando no máximo uma vez.
    pub fn confirmar_cancelamento(&mut self, id: i64) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_cancelamento_nfse(id)?;
        if let Some(resultado) =
            self.resultado_terminal_nfse(&operacao, "confirmar cancelamento")?
        {
            return Ok(resultado);
        }
        let situacao = self.journal.situacao_envio_atual(id)?;
        if matches!(
            operacao.estado,
            EstadoOperacao::Enviada | EstadoOperacao::Desconhecida | EstadoOperacao::NaoEncontrada
        ) || situacao == SituacaoEnvio::PodeTerChegado
        {
            return self.reconciliar_cancelamento(id);
        }
        self.exigir_producao_permitida(&operacao)?;
        let certificado = self.certificado_atual()?;
        let xml = self.assinar_cancelamento_nfse(&operacao, &certificado)?;
        self.exigir_producao_permitida(&operacao)?;
        let reserva = match self
            .journal
            .reservar_envio_nfse(id, &xml, self.relogio_epoch())
        {
            Ok(reserva) => reserva,
            Err(ErroEmissor::EstadoInvalido { .. }) => {
                return self.resultado_ou_andamento_cancelamento_nfse(id);
            }
            Err(erro) => return Err(erro),
        };
        match reserva {
            ReservaEnvioNfse::Pendente { .. } => self.resultado_ou_andamento_cancelamento_nfse(id),
            ReservaEnvioNfse::Reconciliacao { tentativa, .. } => {
                self.consultar_evento_cancelamento_nfse(id, tentativa)
            }
            ReservaEnvioNfse::Reservada { tentativa, .. } => {
                self.transmitir_cancelamento_nfse(id, &operacao, tentativa, xml)
            }
        }
    }

    /// Reconcilia o cancelamento de NFS-e consultando o evento registrado.
    ///
    /// Só consulta, no máximo um GET, e nunca reserva um envio novo.
    pub fn reconciliar_cancelamento(&mut self, id: i64) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_cancelamento_nfse(id)?;
        if let Some(resultado) =
            self.resultado_terminal_nfse(&operacao, "reconciliar cancelamento")?
        {
            return Ok(resultado);
        }
        if operacao.estado == EstadoOperacao::Preparada
            || (operacao.estado == EstadoOperacao::FalhaAntesDoEnvio
                && self.journal.situacao_envio_atual(id)? != SituacaoEnvio::PodeTerChegado)
        {
            return Err(ErroEmissor::EstadoInvalido {
                id,
                estado: operacao.estado.as_str(),
                acao: "reconciliar cancelamento",
            });
        }
        if let Some(tentativa) = self
            .journal
            .conceder_reconciliacao_nfse(id, self.relogio_epoch())?
        {
            return self.consultar_evento_cancelamento_nfse(id, tentativa);
        }
        let atual = self.carregar_cancelamento_nfse(id)?;
        if let Some(resultado) = self.resultado_terminal_nfse(&atual, "reconciliar cancelamento")? {
            return Ok(resultado);
        }
        Err(ErroEmissor::EmAndamento(id))
    }

    fn resultado_ou_andamento_cancelamento_nfse(
        &mut self,
        id: i64,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        let atual = self.carregar_cancelamento_nfse(id)?;
        self.resultado_terminal_nfse(&atual, "confirmar cancelamento")?
            .ok_or(ErroEmissor::EmAndamento(id))
    }

    fn assinar_cancelamento_nfse(
        &self,
        operacao: &Operacao,
        certificado: &CertificadoA1,
    ) -> Result<String, ErroEmissor> {
        let documento = Documento::parse(operacao.xml_preparado.as_bytes())?;
        let id = id_pedido_evento_nfse(&documento)?;
        if documento.caminhos_por_local("Signature").is_empty() {
            Ok(assinar(&documento, &id, certificado)?.to_xml()?)
        } else {
            crate::dsig::exigir_formato_transmissao(&documento)?;
            let verificacao = verificar(&documento)?;
            if verificacao.id() != id {
                return Err(ErroEmissor::Divergencia {
                    campo: "assinatura do evento",
                });
            }
            if verificacao.certificado_der() != certificado.certificado_der() {
                return Err(ErroEmissor::CertificadoDeOutraEmpresa);
            }
            Ok(operacao.xml_preparado.clone())
        }
    }

    fn transmitir_cancelamento_nfse(
        &mut self,
        id: i64,
        operacao: &Operacao,
        tentativa: TentativaEnvio,
        xml: String,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        let cliente = ClienteSefin::new(operacao.ambiente, self.executor);
        match cliente.registrar_evento_xml(&xml) {
            Ok(ResultadoEvento::Registrado(registrado)) => {
                if let Err(detalhe) =
                    validar_evento_cancelamento_nfse(operacao, &registrado.xml_evento)
                {
                    return self.manter_pendente_cancelamento_nfse(id, tentativa.id, &detalhe);
                }
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::Cancelada {
                        xml_evento: registrado.xml_evento.clone(),
                    },
                    self.relogio_epoch(),
                )? {
                    return Ok(ResultadoNfse::Cancelada {
                        operacao: id,
                        xml_evento: registrado.xml_evento,
                    });
                }
                self.estado_persistido_cancelamento_nfse_por_id(id)
            }
            Ok(ResultadoEvento::Rejeitado(rejeicao)) => {
                let detalhe = formatar_rejeicao(&rejeicao);
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::Rejeitada {
                        erro: detalhe.clone(),
                    },
                    self.relogio_epoch(),
                )? {
                    return Ok(ResultadoNfse::Rejeitada {
                        operacao: id,
                        erros: rejeicao.erros,
                        detalhe,
                    });
                }
                self.estado_persistido_cancelamento_nfse_por_id(id)
            }
            Ok(ResultadoEvento::Desconhecido { detalhe }) => {
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::Desconhecida {
                        erro: detalhe.clone(),
                    },
                    self.relogio_epoch(),
                )? {
                    return Ok(ResultadoNfse::Desconhecido {
                        operacao: id,
                        detalhe,
                    });
                }
                self.estado_persistido_cancelamento_nfse_por_id(id)
            }
            Err(crate::nfse::ErroNfse::AntesDoEnvio(erro)) => {
                let detalhe = erro.to_string();
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::FalhaAntesDaTransmissao { erro: detalhe },
                    self.relogio_epoch(),
                )? {
                    return Err(ErroEmissor::Nfse(crate::nfse::ErroNfse::AntesDoEnvio(erro)));
                }
                self.estado_persistido_cancelamento_nfse_por_id(id)
            }
            Err(erro) => {
                let detalhe = erro.to_string();
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::Desconhecida { erro: detalhe },
                    self.relogio_epoch(),
                )? {
                    return Err(ErroEmissor::Nfse(erro));
                }
                self.estado_persistido_cancelamento_nfse_por_id(id)
            }
        }
    }

    fn consultar_evento_cancelamento_nfse(
        &mut self,
        id: i64,
        tentativa: TentativaEnvio,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_cancelamento_nfse(id)?;
        let (chave, autor) = dados_evento_nfse(&operacao)?;
        let cliente = ClienteSefin::new(operacao.ambiente, self.executor);
        match cliente.consultar_evento_cancelamento(&chave, &autor, SEQUENCIA_CANCELAMENTO) {
            Ok(ResultadoConsultaEvento::Correspondente(registrado)) => {
                if self.journal.concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::Cancelada {
                        xml_evento: registrado.xml_evento.clone(),
                    },
                    self.relogio_epoch(),
                )? {
                    return Ok(ResultadoNfse::Cancelada {
                        operacao: id,
                        xml_evento: registrado.xml_evento,
                    });
                }
                self.estado_persistido_cancelamento_nfse_por_id(id)
            }
            Ok(ResultadoConsultaEvento::Divergente { campo, detalhe }) => {
                let motivo = format!("divergência em {campo}: {detalhe}");
                self.manter_pendente_cancelamento_nfse(id, tentativa.id, &motivo)
            }
            Ok(ResultadoConsultaEvento::Inconclusivo { detalhe }) => {
                self.manter_pendente_cancelamento_nfse(id, tentativa.id, &detalhe)
            }
            Err(erro) => {
                let motivo = format!("consulta de evento falhou: {erro}");
                self.manter_pendente_cancelamento_nfse(id, tentativa.id, &motivo)
            }
        }
    }

    fn manter_pendente_cancelamento_nfse(
        &mut self,
        id: i64,
        tentativa_id: i64,
        motivo: &str,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        if self.journal.concluir_tentativa_nfse(
            tentativa_id,
            DesfechoTentativaNfse::Desconhecida {
                erro: motivo.to_owned(),
            },
            self.relogio_epoch(),
        )? {
            return Ok(ResultadoNfse::Desconhecido {
                operacao: id,
                detalhe: motivo.to_owned(),
            });
        }
        self.estado_persistido_cancelamento_nfse_por_id(id)
    }

    fn estado_persistido_cancelamento_nfse_por_id(
        &self,
        id: i64,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        let operacao = self.carregar_cancelamento_nfse(id)?;
        self.resultado_persistido_nfse(&operacao)
    }

    /// Executa o cancelamento: prepara e confirma.
    pub fn executar_cancelamento(
        &mut self,
        evento: &EventoCancelamento,
    ) -> Result<ResultadoNfse, ErroEmissor> {
        let preparada = self.preparar_cancelamento(evento)?;
        self.confirmar_cancelamento(preparada.id())
    }

    /// Consulta o convênio do município, com cache e atualização explícita.
    pub fn consultar_convenio(
        &self,
        codigo_municipio: &str,
        forcar_atualizacao: bool,
    ) -> Result<ParametrosConvenio, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        let cliente = ClienteParametros::new(ambiente, self.executor, Some(&self.cache_parametros));
        Ok(cliente.consultar_convenio(codigo_municipio, forcar_atualizacao)?)
    }

    /// Consulta a alíquota de um serviço, com cache e atualização explícita.
    pub fn consultar_aliquota(
        &self,
        codigo_municipio: &str,
        codigo_servico: &str,
        competencia: &str,
        forcar_atualizacao: bool,
    ) -> Result<crate::nfse::ConsultaAliquotas, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        let cliente = ClienteParametros::new(ambiente, self.executor, Some(&self.cache_parametros));
        Ok(cliente.consultar_aliquota(
            codigo_municipio,
            codigo_servico,
            competencia,
            forcar_atualizacao,
        )?)
    }

    /// Limpa o cache de parâmetros municipais.
    pub fn limpar_cache_parametros(&self) {
        self.cache_parametros.limpar();
    }

    /// Sincroniza documentos do ADN por NSU.
    ///
    /// Cada página é persistida junto com o novo cursor. Uma falha de
    /// transporte ou de escrita deixa o cursor anterior, e a próxima execução
    /// retoma do último NSU persistido. `limite_paginas` evita laço infinito.
    pub fn sincronizar_adn(
        &mut self,
        limite_paginas: u32,
    ) -> Result<ResultadoSincronizacao, ErroEmissor> {
        let empresa = self.empresa;
        let ambiente = self.ambiente_persistido()?;
        let inicio = self.journal.adn_cursor(&empresa, ambiente)?;
        let inicio_nsu = u64::try_from(inicio)
            .map_err(|_| ErroEmissor::Journal("cursor negativo".to_owned()))?;
        let cliente = ClienteAdn::new(ambiente, self.executor);
        let mut nsu = inicio_nsu;
        let mut ultimo_nsu = inicio_nsu;
        let mut documentos_novos = 0_usize;
        let mut paginas = 0_usize;
        for _ in 0..limite_paginas {
            let lote = cliente.consultar(nsu, None, None)?;
            validar_lote(&lote)?;
            if lote.documentos.is_empty() {
                break;
            }
            let proximo = lote.ultimo_nsu.max(nsu);
            documentos_novos +=
                self.journal
                    .adn_persistir_lote(&empresa, ambiente, &lote.documentos, proximo)?;
            paginas += 1;
            ultimo_nsu = proximo;
            if proximo <= nsu {
                break;
            }
            nsu = proximo;
        }
        Ok(ResultadoSincronizacao {
            inicio_nsu,
            ultimo_nsu,
            documentos_novos,
            paginas,
        })
    }

    /// Documentos do ADN persistidos para a empresa e o ambiente.
    pub fn documentos_adn(
        &self,
    ) -> Result<Vec<crate::journal::DocumentoAdnArmazenado>, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        self.journal.adn_documentos(&self.empresa, ambiente)
    }

    /// Reserva o próximo número da NF-e para a série informada.
    pub fn reservar_numero_nfe(&mut self, serie: u32) -> Result<u64, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        self.journal
            .reservar_numero_nfe(&self.empresa, ambiente, serie)
    }

    /// Prepara uma NF-e serializada em XML.
    pub fn preparar_nfe_xml(&mut self, xml: &str) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        let documento = Documento::parse(xml.as_bytes())?;
        if documento.raiz().nome().local() != "NFe" {
            return Err(ErroEmissor::Divergencia {
                campo: "raiz da NF-e",
            });
        }
        let inf = documento
            .raiz()
            .primeiro_filho("infNFe")
            .ok_or(ErroEmissor::Divergencia { campo: "infNFe" })?;
        let id = inf.atributo("Id").ok_or(ErroEmissor::Divergencia {
            campo: "infNFe/@Id",
        })?;
        let chave = id.strip_prefix("NFe").ok_or(ErroEmissor::Divergencia {
            campo: "infNFe/@Id",
        })?;
        let chave = ChaveAcesso::parse(chave).map_err(|erro| ErroEmissor::Nfe(erro.into()))?;
        if chave.modelo() != Some(ModeloDocumento::NFe) {
            return Err(ErroEmissor::Divergencia {
                campo: "modelo da NF-e",
            });
        }
        validar_serie_numero_nfe(&documento, &chave)?;
        let tp_amb = inf
            .primeiro_filho("ide")
            .and_then(|ide| ide.primeiro_filho("tpAmb"))
            .map(|elemento| elemento.texto())
            .unwrap_or_default();
        if tp_amb != ambiente.codigo().to_string() {
            return Err(ErroEmissor::Divergencia { campo: "ide/tpAmb" });
        }
        let cnpj = inf
            .primeiro_filho("emit")
            .and_then(|emit| emit.primeiro_filho("CNPJ"))
            .map(|elemento| elemento.texto())
            .unwrap_or_default();
        if cnpj != self.empresa.as_str() {
            return Err(ErroEmissor::Divergencia { campo: "emit/CNPJ" });
        }
        let hash = hash_conteudo(xml);
        let (operacao, nova) = self.journal.criar(
            &self.empresa,
            ambiente,
            TipoOperacao::EmitirNfe,
            chave.as_str(),
            &hash,
            xml,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Confirma a NF-e, assinando com o perfil SHA-1 e enviando uma vez.
    #[cfg(feature = "nfe-sha1")]
    pub fn confirmar_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| {
            matches!(
                tipo,
                TipoOperacao::EmitirNfe
                    | TipoOperacao::CancelarNfe
                    | TipoOperacao::CceNfe
                    | TipoOperacao::InutilizarNfe
            )
        })?;
        if matches!(
            operacao.tipo,
            TipoOperacao::CancelarNfe | TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe
        ) {
            return self.confirmar_evento_nfe_operacao(id);
        }
        match operacao.estado {
            EstadoOperacao::Autorizada => return self.resultado_autorizada_nfe(&operacao),
            EstadoOperacao::Rejeitada => return Ok(self.resultado_rejeitada_nfe(&operacao)),
            EstadoOperacao::Denegada => return self.resultado_denegada_nfe(&operacao),
            EstadoOperacao::Enviada => {
                if self.journal.envio_nfe_em_voo(id)? {
                    return Err(ErroEmissor::EmAndamento(id));
                }
                return self.reconciliar_nfe(id);
            }
            EstadoOperacao::Desconhecida => return self.reconciliar_nfe(id),
            EstadoOperacao::Preparada
            | EstadoOperacao::FalhaAntesDoEnvio
            | EstadoOperacao::NaoEncontrada => {}
            EstadoOperacao::Cancelada => {
                return Ok(ResultadoNfe::Cancelada {
                    operacao: id,
                    protocolo: operacao.protocolo,
                });
            }
        }
        self.exigir_producao_permitida(&operacao)?;
        let documento = Documento::parse(operacao.xml_preparado.as_bytes())?;
        let chave = ChaveAcesso::parse(&operacao.chave_operacao)
            .map_err(|erro| ErroEmissor::Nfe(erro.into()))?;
        let (serie, numero) = validar_serie_numero_nfe(&documento, &chave)?;
        let uf = uf_da_nfe(&operacao.xml_preparado)?;
        let contingencia = contingencia_da_nfe(&operacao.xml_preparado);
        let xml_retransmitido = if operacao.estado == EstadoOperacao::NaoEncontrada {
            let id_assinado = format!("NFe{}", operacao.chave_operacao);
            self.certificado_atual().ok().and_then(|certificado| {
                xml_enviado_retransmitivel(
                    &operacao,
                    PerfilAssinatura::NfeSha1,
                    &id_assinado,
                    &certificado,
                )
            })
        } else {
            None
        };
        let xml_externo = match xml_retransmitido {
            Some(xml) => Some(xml),
            None => {
                if documento.caminhos_por_local("Signature").is_empty() {
                    None
                } else {
                    crate::dsig::exigir_formato_transmissao(&documento)?;
                    let certificado = self.certificado_atual()?;
                    let verificacao = crate::nfe::verificar_xml(&operacao.xml_preparado)?;
                    if verificacao.certificado_der() != certificado.certificado_der() {
                        return Err(ErroEmissor::CertificadoDeOutraEmpresa);
                    }
                    Some(operacao.xml_preparado.clone())
                }
            }
        };
        let estado_anterior = operacao.estado;
        self.exigir_producao_permitida(&operacao)?;
        if !self
            .journal
            .reivindicar_nfe(id, &self.empresa, operacao.ambiente, serie, numero)?
        {
            let atual = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::EmitirNfe)?;
            return match atual.estado {
                EstadoOperacao::Autorizada => self.resultado_autorizada_nfe(&atual),
                EstadoOperacao::Rejeitada => Ok(self.resultado_rejeitada_nfe(&atual)),
                EstadoOperacao::Denegada => self.resultado_denegada_nfe(&atual),
                EstadoOperacao::Cancelada => Ok(ResultadoNfe::Cancelada {
                    operacao: id,
                    protocolo: atual.protocolo,
                }),
                EstadoOperacao::Preparada
                | EstadoOperacao::Enviada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::Desconhecida
                | EstadoOperacao::NaoEncontrada => Err(ErroEmissor::EmAndamento(id)),
            };
        }
        let xml = match xml_externo {
            Some(xml) => xml,
            None => {
                let preparo = (|| -> Result<String, ErroEmissor> {
                    let certificado = self.certificado_atual()?;
                    let assinante: &dyn crate::dsig::Signer =
                        self.assinante.unwrap_or(&certificado);
                    Ok(crate::nfe::assinar_xml(&operacao.xml_preparado, assinante)?)
                })();
                match preparo {
                    Ok(xml) => xml,
                    Err(erro) => {
                        let _ = self.journal.abortar_reivindicacao_nfe(id, estado_anterior);
                        return Err(erro);
                    }
                }
            }
        };
        if let Err(erro) = self.journal.registrar_xml_enviado_nfe(id, &xml) {
            let _ = self.journal.abortar_reivindicacao_nfe(id, estado_anterior);
            return Err(erro);
        }
        if let Err(erro) =
            self.journal
                .conferir_reserva_nfe(id, &self.empresa, operacao.ambiente, serie, numero)
        {
            let _ = self.journal.abortar_reivindicacao_nfe(id, estado_anterior);
            return Err(erro);
        }
        let cliente = ClienteNfe::novo(operacao.ambiente, uf, contingencia, self.executor);
        match cliente.autorizar_xml(&xml) {
            Ok(ResultadoAutorizacao::Autorizada(protocolo)) => {
                self.autorizar_por_protocolo_nfe(id, &operacao, protocolo)
            }
            Ok(ResultadoAutorizacao::Recibo(recibo)) => {
                let consulta = cliente.consultar_recibo(&recibo, &xml);
                match consulta {
                    Ok(ResultadoAutorizacao::Autorizada(protocolo)) => {
                        self.autorizar_por_protocolo_nfe(id, &operacao, protocolo)
                    }
                    Ok(ResultadoAutorizacao::Denegada(denegacao)) => {
                        self.denegar_nfe(id, &operacao, &denegacao)
                    }
                    Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo }) => {
                        self.concluir_rejeicao_autorizacao_nfe(id, codigo, motivo)
                    }
                    Ok(ResultadoAutorizacao::Recibo(pendente)) => {
                        let detalhe = format!("recibo {pendente} pendente");
                        self.journal
                            .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
                        Ok(ResultadoNfe::Recibo {
                            operacao: id,
                            recibo: pendente,
                        })
                    }
                    Ok(ResultadoAutorizacao::Desconhecida { codigo, motivo }) => {
                        let detalhe = format!("{codigo}: {motivo}");
                        self.journal
                            .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
                        Ok(ResultadoNfe::Desconhecida {
                            operacao: id,
                            detalhe,
                        })
                    }
                    Err(erro) => {
                        let retorna_recibo = matches!(
                            &erro,
                            crate::nfe::ErroNfe::AntesDoEnvio(_)
                                | crate::nfe::ErroNfe::ResultadoDesconhecido(_)
                        );
                        let detalhe = format!("recibo {recibo}: {erro}");
                        self.journal
                            .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
                        if retorna_recibo {
                            Ok(ResultadoNfe::Recibo {
                                operacao: id,
                                recibo,
                            })
                        } else {
                            Err(ErroEmissor::Nfe(erro))
                        }
                    }
                }
            }
            Ok(ResultadoAutorizacao::Denegada(denegacao)) => {
                self.denegar_nfe(id, &operacao, &denegacao)
            }
            Ok(ResultadoAutorizacao::Desconhecida { codigo, motivo }) => {
                let detalhe = format!("{codigo}: {motivo}");
                self.journal
                    .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
                Ok(ResultadoNfe::Desconhecida {
                    operacao: id,
                    detalhe,
                })
            }
            Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo }) => {
                self.concluir_rejeicao_autorizacao_nfe(id, codigo, motivo)
            }
            Err(crate::nfe::ErroNfe::AntesDoEnvio(erro)) => {
                let detalhe = erro.to_string();
                self.journal
                    .marcar_falha_antes_envio_em(id, &detalhe, self.relogio_epoch())?;
                Err(ErroEmissor::Nfe(crate::nfe::ErroNfe::AntesDoEnvio(erro)))
            }
            Err(crate::nfe::ErroNfe::ResultadoDesconhecido(erro)) => {
                let detalhe = erro.to_string();
                self.journal
                    .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
                Ok(ResultadoNfe::Desconhecida {
                    operacao: id,
                    detalhe,
                })
            }
            Err(erro) => {
                self.journal
                    .marcar_desconhecida_em(id, &erro.to_string(), self.relogio_epoch())?;
                Err(ErroEmissor::Nfe(erro))
            }
        }
    }

    /// Prepara o cancelamento de uma NF-e.
    ///
    /// Valida os campos e o kill switch antes de persistir a operação no
    /// estado `preparada`, sem assinar nem enviar.
    #[cfg(feature = "nfe-sha1")]
    pub fn preparar_cancelamento_nfe(
        &mut self,
        evento: &EventoCancelamentoNfe,
    ) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        if evento.ambiente != ambiente {
            return Err(ErroEmissor::Divergencia {
                campo: "evento.tpAmb",
            });
        }
        if evento.cnpj != self.empresa {
            return Err(ErroEmissor::Divergencia {
                campo: "evento.CNPJ",
            });
        }
        self.exigir_producao_liberada(ambiente)?;
        evento.validar().map_err(ErroEmissor::Nfe)?;
        let xml = evento.para_xml()?;
        let chave = evento.chave_operacao();
        let hash = hash_conteudo(&xml);
        let instante = self.relogio_epoch();
        let (operacao, nova) = self.journal.preparar_cancelamento(
            &self.empresa,
            ambiente,
            TipoOperacao::CancelarNfe,
            &chave,
            &hash,
            &xml,
            instante,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Prepara uma carta de correção eletrônica da NF-e.
    #[cfg(feature = "nfe-sha1")]
    pub fn preparar_cce_nfe(
        &mut self,
        evento: &EventoCceNfe,
    ) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        if evento.ambiente != ambiente {
            return Err(ErroEmissor::Divergencia {
                campo: "evento.tpAmb",
            });
        }
        if evento.cnpj != self.empresa {
            return Err(ErroEmissor::Divergencia {
                campo: "evento.CNPJ",
            });
        }
        self.exigir_producao_liberada(ambiente)?;
        evento.validar().map_err(ErroEmissor::Nfe)?;
        let xml = evento.para_xml()?;
        let chave = evento.chave_operacao();
        let hash = hash_conteudo(&xml);
        let (operacao, nova) = self.journal.criar(
            &self.empresa,
            ambiente,
            TipoOperacao::CceNfe,
            &chave,
            &hash,
            &xml,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Prepara uma carta de correção eletrônica da NF-e.
    #[cfg(feature = "nfe-sha1")]
    pub fn preparar_carta_correcao_nfe(
        &mut self,
        evento: &EventoCceNfe,
    ) -> Result<OperacaoPreparada, ErroEmissor> {
        self.preparar_cce_nfe(evento)
    }

    /// Prepara a inutilização de uma faixa de numeração da NF-e.
    #[cfg(feature = "nfe-sha1")]
    pub fn preparar_inutilizacao_nfe(
        &mut self,
        inutilizacao: &InutilizacaoNfe,
    ) -> Result<OperacaoPreparada, ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        if inutilizacao.ambiente != ambiente {
            return Err(ErroEmissor::Divergencia {
                campo: "inutilizacao.tpAmb",
            });
        }
        if inutilizacao.cnpj != self.empresa {
            return Err(ErroEmissor::Divergencia {
                campo: "inutilizacao.CNPJ",
            });
        }
        self.exigir_producao_liberada(ambiente)?;
        inutilizacao.validar().map_err(ErroEmissor::Nfe)?;
        let xml = inutilizacao.para_xml()?;
        let chave = inutilizacao.chave_operacao();
        let hash = hash_conteudo(&xml);
        let (operacao, nova) = self.journal.criar(
            &self.empresa,
            ambiente,
            TipoOperacao::InutilizarNfe,
            &chave,
            &hash,
            &xml,
        )?;
        Ok(OperacaoPreparada { operacao, nova })
    }

    /// Confirma o cancelamento de NF-e preparado, assinando e enviando uma vez.
    #[cfg(feature = "nfe-sha1")]
    pub fn confirmar_cancelamento_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let _ = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::CancelarNfe)?;
        self.confirmar_evento_nfe_operacao(id)
    }

    /// Confirma a carta de correção preparada, assinando e enviando uma vez.
    #[cfg(feature = "nfe-sha1")]
    pub fn confirmar_cce_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let _ = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::CceNfe)?;
        self.confirmar_evento_nfe_operacao(id)
    }

    /// Confirma a carta de correção preparada, assinando e enviando uma vez.
    #[cfg(feature = "nfe-sha1")]
    pub fn confirmar_carta_correcao_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        self.confirmar_cce_nfe(id)
    }

    /// Confirma a inutilização preparada, assinando e enviando uma vez.
    #[cfg(feature = "nfe-sha1")]
    pub fn confirmar_inutilizacao_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let _ = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::InutilizarNfe)?;
        self.confirmar_evento_nfe_operacao(id)
    }

    /// Confirma qualquer operação de evento de NF-e preparada.
    #[cfg(feature = "nfe-sha1")]
    pub fn confirmar_evento_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        self.confirmar_evento_nfe_operacao(id)
    }

    /// Executa o cancelamento de NF-e: prepara e confirma.
    #[cfg(feature = "nfe-sha1")]
    pub fn executar_cancelamento_nfe(
        &mut self,
        evento: &EventoCancelamentoNfe,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        let preparada = self.preparar_cancelamento_nfe(evento)?;
        self.confirmar_cancelamento_nfe(preparada.id())
    }

    /// Executa a carta de correção da NF-e: prepara e confirma.
    #[cfg(feature = "nfe-sha1")]
    pub fn executar_cce_nfe(&mut self, evento: &EventoCceNfe) -> Result<ResultadoNfe, ErroEmissor> {
        let preparada = self.preparar_cce_nfe(evento)?;
        self.confirmar_cce_nfe(preparada.id())
    }

    /// Executa a inutilização da NF-e: prepara e confirma.
    #[cfg(feature = "nfe-sha1")]
    pub fn executar_inutilizacao_nfe(
        &mut self,
        inutilizacao: &InutilizacaoNfe,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        let preparada = self.preparar_inutilizacao_nfe(inutilizacao)?;
        self.confirmar_inutilizacao_nfe(preparada.id())
    }

    /// Reconcilia o cancelamento de NF-e reenviando o XML assinado salvo.
    #[cfg(feature = "nfe-sha1")]
    pub fn reconciliar_cancelamento_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let _ = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::CancelarNfe)?;
        self.reconciliar_evento_nfe_operacao(id)
    }

    /// Reconcilia a carta de correção reenviando o XML assinado salvo.
    #[cfg(feature = "nfe-sha1")]
    pub fn reconciliar_cce_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let _ = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::CceNfe)?;
        self.reconciliar_evento_nfe_operacao(id)
    }

    /// Reconcilia a carta de correção reenviando o XML assinado salvo.
    #[cfg(feature = "nfe-sha1")]
    pub fn reconciliar_carta_correcao_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        self.reconciliar_cce_nfe(id)
    }

    /// Reconcilia a inutilização reenviando o XML assinado salvo.
    #[cfg(feature = "nfe-sha1")]
    pub fn reconciliar_inutilizacao_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let _ = self.carregar_operacao(id, |tipo| tipo == TipoOperacao::InutilizarNfe)?;
        self.reconciliar_evento_nfe_operacao(id)
    }

    /// Reconcilia qualquer operação de evento de NF-e enviada ou desconhecida.
    #[cfg(feature = "nfe-sha1")]
    pub fn reconciliar_evento_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        self.reconciliar_evento_nfe_operacao(id)
    }

    #[cfg(feature = "nfe-sha1")]
    fn confirmar_evento_nfe_operacao(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| {
            matches!(
                tipo,
                TipoOperacao::CancelarNfe | TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe
            )
        })?;
        match operacao.estado {
            EstadoOperacao::Autorizada => return self.resultado_evento_nfe(&operacao),
            EstadoOperacao::Rejeitada => return Ok(self.resultado_rejeitada_evento_nfe(&operacao)),
            EstadoOperacao::Enviada | EstadoOperacao::Desconhecida => {
                return self.reconciliar_evento_nfe_operacao(id);
            }
            EstadoOperacao::Preparada
            | EstadoOperacao::FalhaAntesDoEnvio
            | EstadoOperacao::NaoEncontrada => {}
            EstadoOperacao::Cancelada | EstadoOperacao::Denegada => {
                return Err(ErroEmissor::EstadoInvalido {
                    id,
                    estado: operacao.estado.as_str(),
                    acao: "confirmar evento de NF-e",
                });
            }
        }
        self.exigir_producao_permitida(&operacao)?;
        let certificado = self.certificado_atual()?;
        let xml_enviado = self.assinar_evento_nfe(&operacao, &certificado)?;
        self.exigir_producao_permitida(&operacao)?;
        let reivindicado =
            self.journal
                .reivindicar_envio_em(id, &xml_enviado, self.relogio_epoch())?;
        if !reivindicado {
            let atual = self.carregar_operacao(id, |tipo| {
                matches!(
                    tipo,
                    TipoOperacao::CancelarNfe | TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe
                )
            })?;
            return match atual.estado {
                EstadoOperacao::Autorizada => self.resultado_evento_nfe(&atual),
                EstadoOperacao::Rejeitada => Ok(self.resultado_rejeitada_evento_nfe(&atual)),
                EstadoOperacao::Preparada
                | EstadoOperacao::Enviada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::Desconhecida
                | EstadoOperacao::Denegada
                | EstadoOperacao::NaoEncontrada
                | EstadoOperacao::Cancelada => Err(ErroEmissor::EmAndamento(id)),
            };
        }
        let uf = uf_do_evento_nfe(&operacao.xml_preparado)?;
        let cliente = ClienteNfe::novo(operacao.ambiente, uf, Contingencia::Normal, self.executor);
        self.enviar_evento_nfe_operacao(id, &operacao, &cliente, &xml_enviado, false)
    }

    #[cfg(feature = "nfe-sha1")]
    fn reconciliar_evento_nfe_operacao(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| {
            matches!(
                tipo,
                TipoOperacao::CancelarNfe | TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe
            )
        })?;
        match operacao.estado {
            EstadoOperacao::Autorizada => return self.resultado_evento_nfe(&operacao),
            EstadoOperacao::Rejeitada => return Ok(self.resultado_rejeitada_evento_nfe(&operacao)),
            EstadoOperacao::Enviada | EstadoOperacao::Desconhecida => {}
            _ => {
                return Err(ErroEmissor::EstadoInvalido {
                    id,
                    estado: operacao.estado.as_str(),
                    acao: "reconciliar evento de NF-e",
                });
            }
        }
        self.exigir_producao_permitida(&operacao)?;
        let xml_enviado = operacao
            .xml_enviado
            .clone()
            .ok_or_else(|| ErroEmissor::Journal("operação sem XML assinado enviado".to_owned()))?;
        let uf = uf_do_evento_nfe(&operacao.xml_preparado)?;
        let cliente = ClienteNfe::novo(operacao.ambiente, uf, Contingencia::Normal, self.executor);
        self.exigir_producao_permitida(&operacao)?;
        self.enviar_evento_nfe_operacao(id, &operacao, &cliente, &xml_enviado, true)
    }

    #[cfg(feature = "nfe-sha1")]
    fn assinar_evento_nfe(
        &self,
        operacao: &Operacao,
        certificado: &CertificadoA1,
    ) -> Result<String, ErroEmissor> {
        let documento = Documento::parse(operacao.xml_preparado.as_bytes())?;
        let raiz = documento.raiz().nome().local();
        let id_assinatura = crate::journal::inf_evento_nfe(&documento)
            .or_else(|| documento.raiz().primeiro_filho("infInut"))
            .and_then(|inf| inf.atributo("Id"))
            .map(str::to_owned)
            .unwrap_or_else(|| operacao.chave_operacao.clone());
        let assinado = if documento.caminhos_por_local("Signature").is_empty() {
            crate::dsig::assinar_com_perfil(
                &documento,
                &id_assinatura,
                certificado,
                crate::dsig::PerfilAssinatura::NfeSha1,
            )?
            .to_xml()?
        } else {
            crate::dsig::exigir_formato_transmissao(&documento)?;
            let verificacao = crate::dsig::verificar_com_perfil(
                &documento,
                crate::dsig::PerfilAssinatura::NfeSha1,
            )?;
            if verificacao.certificado_der() != certificado.certificado_der() {
                return Err(ErroEmissor::CertificadoDeOutraEmpresa);
            }
            operacao.xml_preparado.clone()
        };
        if matches!(
            operacao.tipo,
            TipoOperacao::CancelarNfe | TipoOperacao::CceNfe
        ) && raiz != "envEvento"
        {
            return Ok(crate::nfe::envelopar_evento(&assinado)?);
        }
        Ok(assinado)
    }

    #[cfg(feature = "nfe-sha1")]
    fn enviar_evento_nfe_operacao(
        &mut self,
        id: i64,
        operacao: &Operacao,
        cliente: &ClienteNfe<'_>,
        xml_enviado: &str,
        reconciliacao: bool,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        if operacao.tipo == TipoOperacao::InutilizarNfe {
            return match cliente.enviar_inutilizacao(xml_enviado) {
                Ok(ResultadoInutilizacaoNfe::Homologada {
                    codigo,
                    motivo,
                    protocolo,
                    xml,
                }) => self.concluir_evento_nfe(
                    id,
                    operacao,
                    codigo,
                    motivo,
                    protocolo,
                    Some(xml),
                ),
                Ok(ResultadoInutilizacaoNfe::Rejeitada {
                    codigo,
                    motivo,
                    xml,
                }) => {
                    if reconciliacao && codigo == 563 {
                        let provado = identidade_inutilizacao_do_xml_nfe(&operacao.xml_preparado)
                            .zip(identidade_inutilizacao_do_xml_nfe(&xml))
                            .is_some_and(|(pedido, retorno)| {
                                vinculo_inutilizacao_nfe(&pedido, &retorno)
                            });
                        if provado {
                            return self
                                .concluir_evento_nfe(id, operacao, codigo, motivo, None, None);
                        }
                        let detalhe = format!("{codigo}: {motivo}");
                        return self.marcar_desconhecida_nfe(id, &detalhe);
                    }
                    self.tratar_rejeicao_evento_nfe(id, codigo, motivo)
                }
                Err(erro) => self.tratar_erro_evento_nfe(id, erro, reconciliacao),
            };
        }
        match cliente.enviar_evento(xml_enviado) {
            Ok(ResultadoEventoNfe::Registrado { codigo, xml }) => {
                let motivo = motivo_do_evento_nfe(&xml).unwrap_or_default();
                let provado = identidade_evento_do_pedido_nfe(&operacao.xml_preparado)
                    .zip(identidade_evento_do_retorno_nfe(&xml))
                    .is_some_and(|(pedido, retorno)| {
                        vinculo_evento_nfe(&pedido, &retorno, false)
                    });
                if !provado {
                    let detalhe = format!("{codigo}: {motivo}");
                    return self.marcar_desconhecida_nfe(id, &detalhe);
                }
                let protocolo = protocolo_do_evento_nfe(&xml);
                self.concluir_evento_nfe(id, operacao, codigo, motivo, protocolo, Some(xml))
            }
            Ok(ResultadoEventoNfe::Rejeitado {
                codigo,
                motivo,
                xml,
            }) => {
                if reconciliacao && codigo == 573 {
                    let sequencia_obrigatoria = operacao.tipo == TipoOperacao::CceNfe;
                    let provado = identidade_evento_do_pedido_nfe(&operacao.xml_preparado)
                        .zip(identidade_evento_do_retorno_nfe(&xml))
                        .is_some_and(|(pedido, retorno)| {
                            vinculo_evento_nfe(&pedido, &retorno, sequencia_obrigatoria)
                        });
                    if provado {
                        return self
                            .concluir_evento_nfe(id, operacao, codigo, motivo, None, None);
                    }
                    let detalhe = format!("{codigo}: {motivo}");
                    return self.marcar_desconhecida_nfe(id, &detalhe);
                }
                self.tratar_rejeicao_evento_nfe(id, codigo, motivo)
            }
            Err(erro) => self.tratar_erro_evento_nfe(id, erro, reconciliacao),
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn concluir_evento_nfe(
        &mut self,
        id: i64,
        operacao: &Operacao,
        codigo: u16,
        motivo: String,
        protocolo: Option<String>,
        xml: Option<String>,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        let detalhe = format!("{codigo}: {motivo}");
        let instante = self.relogio_epoch();
        match operacao.tipo {
            TipoOperacao::CancelarNfe => {
                let protocolo_resultado = match xml.as_deref() {
                    Some(xml) => {
                        self.journal.marcar_cancelamento_nfe_confirmado(
                            id,
                            Some(xml),
                            protocolo.as_deref(),
                            None,
                            instante,
                        )?;
                        protocolo
                    }
                    None => {
                        self.journal.marcar_cancelamento_nfe_confirmado(
                            id,
                            None,
                            None,
                            Some(&detalhe),
                            instante,
                        )?;
                        None
                    }
                };
                Ok(ResultadoNfe::Cancelada {
                    operacao: id,
                    protocolo: protocolo_resultado,
                })
            }
            TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe => match xml.as_deref() {
                Some(xml) => {
                    self.marcar_evento_autorizado_nfe(
                        id,
                        operacao,
                        xml,
                        protocolo.as_deref(),
                        instante,
                    )?;
                    Ok(ResultadoNfe::EventoRegistrado {
                        operacao: id,
                        codigo,
                        motivo,
                        protocolo,
                        xml: xml.to_owned(),
                    })
                }
                None => {
                    let id_evento = id_do_evento_nfe_xml(&operacao.xml_preparado)
                        .unwrap_or_else(|| operacao.chave_operacao.clone());
                    self.journal
                        .marcar_duplicidade_nfe_confirmada(id, &id_evento, &detalhe, instante)?;
                    Ok(ResultadoNfe::EventoRegistrado {
                        operacao: id,
                        codigo,
                        motivo,
                        protocolo: None,
                        xml: String::new(),
                    })
                }
            },
            TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse | TipoOperacao::EmitirNfe => {
                Err(ErroEmissor::OperacaoDeOutraEmpresa(id))
            }
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn tratar_rejeicao_evento_nfe(
        &mut self,
        id: i64,
        codigo: u16,
        motivo: String,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        let codigo_texto = codigo.to_string();
        let detalhe = format!("{codigo_texto}: {motivo}");
        let instante = self.relogio_epoch();
        if codigo_resultado_incerto_nfe(&codigo_texto) {
            self.journal
                .marcar_desconhecida_em(id, &detalhe, instante)?;
            Ok(ResultadoNfe::Desconhecida {
                operacao: id,
                detalhe,
            })
        } else {
            self.journal.marcar_rejeitada_em(id, &detalhe, instante)?;
            Ok(ResultadoNfe::Rejeitada {
                operacao: id,
                codigo: codigo_texto,
                motivo,
            })
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn marcar_evento_autorizado_nfe(
        &mut self,
        id: i64,
        operacao: &Operacao,
        xml: &str,
        protocolo: Option<&str>,
        instante: i64,
    ) -> Result<(), ErroEmissor> {
        let id_evento = id_do_evento_nfe_xml(&operacao.xml_preparado)
            .unwrap_or_else(|| operacao.chave_operacao.clone());
        self.journal
            .marcar_autorizada_em(id, &id_evento, xml, protocolo, instante)
    }

    #[cfg(feature = "nfe-sha1")]
    fn tratar_erro_evento_nfe(
        &mut self,
        id: i64,
        erro: ErroNfe,
        reconciliacao: bool,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        if let ErroNfe::AntesDoEnvio(transporte) = &erro {
            let detalhe = transporte.to_string();
            if reconciliacao {
                self.journal
                    .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
            } else {
                self.journal
                    .marcar_falha_antes_envio_em(id, &detalhe, self.relogio_epoch())?;
            }
            return Err(ErroEmissor::Nfe(erro));
        }
        let desconhecida = matches!(
            &erro,
            ErroNfe::ResultadoDesconhecido(_) | ErroNfe::Resposta(_)
        );
        let detalhe = erro.to_string();
        self.journal
            .marcar_desconhecida_em(id, &detalhe, self.relogio_epoch())?;
        if desconhecida {
            Ok(ResultadoNfe::Desconhecida {
                operacao: id,
                detalhe,
            })
        } else {
            Err(ErroEmissor::Nfe(erro))
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn resultado_evento_nfe(&self, operacao: &Operacao) -> Result<ResultadoNfe, ErroEmissor> {
        if let Some((codigo, motivo)) = comprovante_evento_indisponivel_nfe(operacao) {
            return match operacao.tipo {
                TipoOperacao::CancelarNfe => Ok(ResultadoNfe::Cancelada {
                    operacao: operacao.id,
                    protocolo: None,
                }),
                TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe => {
                    Ok(ResultadoNfe::EventoRegistrado {
                        operacao: operacao.id,
                        codigo,
                        motivo,
                        protocolo: None,
                        xml: String::new(),
                    })
                }
                TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse | TipoOperacao::EmitirNfe => {
                    Err(ErroEmissor::OperacaoDeOutraEmpresa(operacao.id))
                }
            };
        }
        match operacao.tipo {
            TipoOperacao::CancelarNfe => Ok(ResultadoNfe::Cancelada {
                operacao: operacao.id,
                protocolo: operacao.protocolo.clone(),
            }),
            TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe => {
                let xml = operacao
                    .xml_retorno
                    .clone()
                    .ok_or_else(|| ErroEmissor::Journal("evento autorizado sem XML".to_owned()))?;
                let (codigo, motivo) = codigo_e_motivo_evento_nfe(&xml);
                Ok(ResultadoNfe::EventoRegistrado {
                    operacao: operacao.id,
                    codigo,
                    motivo,
                    protocolo: operacao.protocolo.clone(),
                    xml,
                })
            }
            TipoOperacao::EmitirNfse | TipoOperacao::CancelarNfse | TipoOperacao::EmitirNfe => {
                Err(ErroEmissor::OperacaoDeOutraEmpresa(operacao.id))
            }
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn resultado_rejeitada_evento_nfe(&self, operacao: &Operacao) -> ResultadoNfe {
        let detalhe = operacao.erro.clone().unwrap_or_default();
        let (codigo, motivo) = match detalhe.split_once(": ") {
            Some((codigo, motivo)) => (codigo.to_owned(), motivo.to_owned()),
            None => (String::new(), detalhe),
        };
        ResultadoNfe::Rejeitada {
            operacao: operacao.id,
            codigo,
            motivo,
        }
    }

    /// Reconcilia uma NF-e enviada/desconhecida pela consulta de protocolo.
    ///
    /// Autorização (100/150) e denegação (110/301/302) só são gravadas quando o
    /// `protNFe` tem a chave da operação e o `infProt/cStat` pertence ao mesmo
    /// grupo do `cStat` externo. A consulta decide o cancelamento por 101, 135,
    /// 151 e 155, 217 marca não encontrada e libera reenvio, e os demais casos
    /// gravam desconhecida.
    #[cfg(feature = "nfe-sha1")]
    pub fn reconciliar_nfe(&mut self, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        let operacao = self.carregar_operacao(id, |tipo| {
            matches!(
                tipo,
                TipoOperacao::EmitirNfe
                    | TipoOperacao::CancelarNfe
                    | TipoOperacao::CceNfe
                    | TipoOperacao::InutilizarNfe
            )
        })?;
        if matches!(
            operacao.tipo,
            TipoOperacao::CancelarNfe | TipoOperacao::CceNfe | TipoOperacao::InutilizarNfe
        ) {
            return self.reconciliar_evento_nfe_operacao(id);
        }
        if !matches!(
            operacao.estado,
            EstadoOperacao::Enviada | EstadoOperacao::Desconhecida
        ) {
            return match operacao.estado {
                EstadoOperacao::Autorizada => self.resultado_autorizada_nfe(&operacao),
                EstadoOperacao::Rejeitada => Ok(self.resultado_rejeitada_nfe(&operacao)),
                EstadoOperacao::Denegada => self.resultado_denegada_nfe(&operacao),
                EstadoOperacao::Preparada
                | EstadoOperacao::Enviada
                | EstadoOperacao::FalhaAntesDoEnvio
                | EstadoOperacao::Desconhecida
                | EstadoOperacao::NaoEncontrada
                | EstadoOperacao::Cancelada => Err(ErroEmissor::EstadoInvalido {
                    id,
                    estado: operacao.estado.as_str(),
                    acao: "reconciliar NF-e",
                }),
            };
        }
        let uf = uf_da_nfe(&operacao.xml_preparado)?;
        let contingencia = contingencia_da_nfe(&operacao.xml_preparado);
        let cliente = ClienteNfe::novo(operacao.ambiente, uf, contingencia, self.executor);
        let consulta = cliente.consultar(&operacao.chave_operacao)?;
        let detalhe = format!("{}: {}", consulta.codigo, consulta.motivo);
        let enviada = operacao
            .xml_enviado
            .as_deref()
            .unwrap_or(&operacao.xml_preparado);
        match consulta.estado {
            crate::nfe::SituacaoConsulta::Autorizada => {
                let Some(protocolo) = consulta.protocolo.as_ref() else {
                    return self.marcar_desconhecida_nfe(id, &detalhe);
                };
                let chave = chave_da_operacao_nfe(&operacao)?;
                if protocolo.chave != chave.as_str() {
                    return self
                        .marcar_desconhecida_nfe(id, "protocolo com chave divergente da operação");
                }
                let (cstat_protocolo, _) = dados_inf_prot_nfe(protocolo.protnfe())?;
                if !matches!(cstat_protocolo.as_str(), "100" | "150") {
                    return self.marcar_desconhecida_nfe(id, &detalhe);
                }
                let xml = protocolo.nfe_proc(enviada)?;
                let numero = protocolo.numero.clone();
                self.journal.marcar_autorizada_em(
                    id,
                    chave.as_str(),
                    &xml,
                    Some(numero.as_str()),
                    self.relogio_epoch(),
                )?;
                if self.journal.operacao(id)?.estado == EstadoOperacao::Cancelada {
                    return Ok(ResultadoNfe::Cancelada {
                        operacao: id,
                        protocolo: Some(numero),
                    });
                }
                Ok(ResultadoNfe::Autorizada {
                    operacao: id,
                    chave,
                    xml,
                })
            }
            crate::nfe::SituacaoConsulta::Cancelada => {
                let numero = consulta
                    .protocolo
                    .as_ref()
                    .map(|protocolo| protocolo.numero.clone());
                self.journal
                    .marcar_cancelada_em(id, enviada, self.relogio_epoch())?;
                Ok(ResultadoNfe::Cancelada {
                    operacao: id,
                    protocolo: numero,
                })
            }
            crate::nfe::SituacaoConsulta::Denegada => {
                let Some(protocolo) = consulta.protocolo.as_ref() else {
                    return self.marcar_desconhecida_nfe(id, &detalhe);
                };
                let chave = chave_da_operacao_nfe(&operacao)?;
                if protocolo.chave != chave.as_str() {
                    return self
                        .marcar_desconhecida_nfe(id, "protocolo com chave divergente da operação");
                }
                let (codigo_protocolo, motivo_protocolo) = dados_inf_prot_nfe(protocolo.protnfe())?;
                if !matches!(codigo_protocolo.as_str(), "110" | "301" | "302") {
                    return self.marcar_desconhecida_nfe(id, &detalhe);
                }
                let denegacao = Denegacao {
                    chave: Some(chave.as_str().to_owned()),
                    numero: Some(protocolo.numero.clone()).filter(|numero| !numero.is_empty()),
                    codigo: codigo_protocolo,
                    motivo: motivo_protocolo,
                };
                self.denegar_nfe(id, &operacao, &denegacao)
            }
            crate::nfe::SituacaoConsulta::NaoEncontrada => {
                self.journal
                    .marcar_nao_encontrada_em(id, &detalhe, self.relogio_epoch())?;
                Ok(ResultadoNfe::NaoEncontrada {
                    operacao: id,
                    detalhe,
                })
            }
            crate::nfe::SituacaoConsulta::Desconhecida => {
                self.marcar_desconhecida_nfe(id, &detalhe)
            }
        }
    }

    /// Consulta a situação de uma NF-e pela chave.
    #[cfg(feature = "nfe-sha1")]
    pub fn consultar_nfe(
        &self,
        chave: &ChaveAcesso,
    ) -> Result<crate::nfe::ResultadoConsulta, ErroEmissor> {
        let uf = Uf::from_codigo(&chave.as_str()[0..2])
            .map_err(|erro| ErroEmissor::Nfe(crate::nfe::ErroNfe::Endpoint(erro)))?;
        let ambiente = self.ambiente_persistido()?;
        let cliente = ClienteNfe::novo(ambiente, uf, Contingencia::Normal, self.executor);
        Ok(cliente.consultar(chave.as_str())?)
    }

    #[cfg(feature = "nfe-sha1")]
    fn resultado_autorizada_nfe(&self, operacao: &Operacao) -> Result<ResultadoNfe, ErroEmissor> {
        let xml = operacao
            .xml_retorno
            .clone()
            .ok_or_else(|| ErroEmissor::Journal("NF-e autorizada sem XML".to_owned()))?;
        let chave = ChaveAcesso::parse(&operacao.chave_operacao)
            .map_err(|erro| ErroEmissor::Nfe(erro.into()))?;
        Ok(ResultadoNfe::Autorizada {
            operacao: operacao.id,
            chave,
            xml,
        })
    }

    #[cfg(feature = "nfe-sha1")]
    fn resultado_rejeitada_nfe(&self, operacao: &Operacao) -> ResultadoNfe {
        ResultadoNfe::Rejeitada {
            operacao: operacao.id,
            codigo: String::new(),
            motivo: operacao
                .erro
                .clone()
                .unwrap_or_else(|| "rejeição sem detalhe".to_owned()),
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn resultado_denegada_nfe(&self, operacao: &Operacao) -> Result<ResultadoNfe, ErroEmissor> {
        let chave = operacao
            .chave_nfse
            .as_deref()
            .unwrap_or(&operacao.chave_operacao);
        let chave = match ChaveAcesso::parse(chave) {
            Ok(chave) => chave,
            Err(erro) => return Err(ErroEmissor::Nfe(erro.into())),
        };
        let detalhe = operacao.erro.clone().unwrap_or_default();
        let (codigo, motivo) = match detalhe.split_once(": ") {
            Some((codigo, motivo)) => (codigo.to_owned(), motivo.to_owned()),
            None => (detalhe.clone(), String::new()),
        };
        Ok(ResultadoNfe::Denegada {
            operacao: operacao.id,
            chave,
            protocolo: operacao
                .protocolo
                .clone()
                .filter(|protocolo| !protocolo.is_empty()),
            codigo,
            motivo,
        })
    }

    #[cfg(feature = "nfe-sha1")]
    fn autorizar_por_protocolo_nfe(
        &mut self,
        id: i64,
        operacao: &Operacao,
        protocolo: crate::nfe::Protocolo,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        if protocolo.chave != operacao.chave_operacao {
            return self.marcar_desconhecida_nfe(id, "protocolo com chave divergente da operação");
        }
        let chave = chave_da_operacao_nfe(operacao)?;
        self.journal.marcar_autorizada_em(
            id,
            chave.as_str(),
            &protocolo.xml,
            Some(&protocolo.numero),
            self.relogio_epoch(),
        )?;
        if self.journal.operacao(id)?.estado == EstadoOperacao::Cancelada {
            return Ok(ResultadoNfe::Cancelada {
                operacao: id,
                protocolo: Some(protocolo.numero),
            });
        }
        Ok(ResultadoNfe::Autorizada {
            operacao: id,
            chave,
            xml: protocolo.xml,
        })
    }

    #[cfg(feature = "nfe-sha1")]
    fn concluir_rejeicao_autorizacao_nfe(
        &mut self,
        id: i64,
        codigo: String,
        motivo: String,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        let detalhe = format!("{codigo}: {motivo}");
        let instante = self.relogio_epoch();
        if codigo == "204" || codigo_resultado_incerto_nfe(&codigo) {
            self.journal
                .marcar_desconhecida_em(id, &detalhe, instante)?;
            Ok(ResultadoNfe::Desconhecida {
                operacao: id,
                detalhe,
            })
        } else {
            self.journal.marcar_rejeitada_em(id, &detalhe, instante)?;
            Ok(ResultadoNfe::Rejeitada {
                operacao: id,
                codigo,
                motivo,
            })
        }
    }

    #[cfg(feature = "nfe-sha1")]
    fn marcar_desconhecida_nfe(
        &mut self,
        id: i64,
        detalhe: &str,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        self.journal
            .marcar_desconhecida_em(id, detalhe, self.relogio_epoch())?;
        Ok(ResultadoNfe::Desconhecida {
            operacao: id,
            detalhe: detalhe.to_owned(),
        })
    }

    #[cfg(feature = "nfe-sha1")]
    fn denegar_nfe(
        &mut self,
        id: i64,
        operacao: &Operacao,
        denegacao: &Denegacao,
    ) -> Result<ResultadoNfe, ErroEmissor> {
        let chave = chave_da_operacao_nfe(operacao)?;
        let chave_protocolo = denegacao.chave.as_deref().filter(|chave| !chave.is_empty());
        if chave_protocolo != Some(chave.as_str()) {
            return self.marcar_desconhecida_nfe(id, "protocolo com chave divergente da operação");
        }
        let detalhe = format!("{}: {}", denegacao.codigo, denegacao.motivo);
        let numero = denegacao
            .numero
            .as_deref()
            .filter(|numero| !numero.is_empty());
        self.journal.marcar_denegada_em(
            id,
            chave.as_str(),
            numero,
            &detalhe,
            self.relogio_epoch(),
        )?;
        Ok(ResultadoNfe::Denegada {
            operacao: id,
            chave,
            protocolo: numero.map(str::to_owned),
            codigo: denegacao.codigo.clone(),
            motivo: denegacao.motivo.clone(),
        })
    }

    fn relogio(&self) -> SystemTime {
        self.relogio.unwrap_or_else(SystemTime::now)
    }

    fn relogio_epoch(&self) -> i64 {
        self.relogio()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duracao| i64::try_from(duracao.as_secs()).unwrap_or(i64::MAX))
            .unwrap_or_default()
    }

    fn perfil_fiscal(&self) -> Result<PerfilFiscalPedido, ErroEmissor> {
        let perfil = self
            .cofre
            .perfil(&self.empresa)?
            .ok_or(ErroEmissor::PerfilAusente(self.empresa))?;
        Ok(PerfilFiscalPedido::from(&perfil))
    }

    #[cfg(feature = "nfe-sha1")]
    fn exigir_producao_liberada(&self, ambiente: TpAmb) -> Result<(), ErroEmissor> {
        if ambiente == TpAmb::Producao && !self.kill_switch.producao_permitida() {
            return Err(ErroEmissor::ProducaoBloqueada);
        }
        Ok(())
    }

    fn exigir_producao_permitida(&self, operacao: &Operacao) -> Result<(), ErroEmissor> {
        let ambiente = self.ambiente_persistido()?;
        if operacao.ambiente != ambiente {
            return Err(ErroEmissor::OperacaoDeOutraEmpresa(operacao.id));
        }
        if ambiente == TpAmb::Producao && !self.kill_switch.producao_permitida() {
            return Err(ErroEmissor::ProducaoBloqueada);
        }
        Ok(())
    }

    fn certificado_atual(&self) -> Result<CertificadoA1, ErroEmissor> {
        let id = Self::resolver_certificado(
            &self.cofre,
            &self.journal,
            &self.empresa,
            self.certificado_id.as_deref(),
        )?;
        let certificado = self.cofre.certificado(&self.empresa, &id)?;
        if !certificado.cnpj().mesma_raiz(&self.empresa) {
            return Err(ErroEmissor::CertificadoDeOutraEmpresa);
        }
        Ok(certificado)
    }

    fn carregar_cancelamento_nfse(&self, id: i64) -> Result<Operacao, ErroEmissor> {
        self.carregar_operacao(id, |tipo| tipo == TipoOperacao::CancelarNfse)
    }

    fn carregar_operacao(
        &self,
        id: i64,
        aceita_tipo: impl FnOnce(TipoOperacao) -> bool,
    ) -> Result<Operacao, ErroEmissor> {
        let operacao = self.journal.operacao(id)?;
        if operacao.empresa != self.empresa {
            return Err(ErroEmissor::OperacaoDeOutraEmpresa(id));
        }
        let ambiente = self.journal.ambiente_empresa(&self.empresa)?;
        if operacao.ambiente != ambiente || !aceita_tipo(operacao.tipo) {
            return Err(ErroEmissor::OperacaoDeOutraEmpresa(id));
        }
        Ok(operacao)
    }

    fn resultado_autorizada(&self, operacao: &Operacao) -> Result<ResultadoNfse, ErroEmissor> {
        let chave = operacao
            .chave_nfse
            .as_deref()
            .ok_or_else(|| ErroEmissor::Journal("operação autorizada sem chave".to_owned()))?;
        let chave = ChaveNfse::parse(chave, operacao.ambiente)?;
        let xml_nfse = operacao
            .xml_retorno
            .clone()
            .ok_or_else(|| ErroEmissor::Journal("operação autorizada sem XML".to_owned()))?;
        Ok(ResultadoNfse::Autorizada {
            operacao: operacao.id,
            chave,
            xml_nfse,
        })
    }

    fn resultado_rejeitada(&self, operacao: &Operacao) -> ResultadoNfse {
        ResultadoNfse::Rejeitada {
            operacao: operacao.id,
            erros: Vec::new(),
            detalhe: operacao
                .erro
                .clone()
                .unwrap_or_else(|| "rejeição sem detalhe persistido".to_owned()),
        }
    }
}

fn id_pedido_evento_nfse(documento: &Documento) -> Result<String, ErroEmissor> {
    inf_ped_reg(documento)
        .and_then(|inf| inf.atributo("Id"))
        .map(str::to_owned)
        .filter(|id| !id.is_empty())
        .ok_or(ErroEmissor::Divergencia {
            campo: "evento.infPedReg/@Id",
        })
}

fn dados_evento_nfse(operacao: &Operacao) -> Result<(ChaveNfse, InscricaoFederal), ErroEmissor> {
    let documento = Documento::parse(operacao.xml_preparado.as_bytes())?;
    let (chave, autor) = dados_inf_ped_reg(&documento)?;
    let chave = ChaveNfse::parse(&chave, operacao.ambiente)?;
    Ok((chave, autor))
}

fn validar_evento_cancelamento_nfse(operacao: &Operacao, xml_evento: &str) -> Result<(), String> {
    let (chave, autor) = dados_evento_nfse(operacao).map_err(|erro| erro.to_string())?;
    let documento = Documento::parse(xml_evento.as_bytes())
        .map_err(|erro| format!("evento de cancelamento ilegível: {erro}"))?;
    crate::nfse::validar_evento_cancelamento(
        &documento,
        &chave,
        &autor,
        SEQUENCIA_CANCELAMENTO,
        operacao.ambiente,
    )
    .map_err(|(campo, detalhe)| format!("evento de cancelamento inválido em {campo}: {detalhe}"))
}

#[cfg(feature = "nfe-sha1")]
fn id_do_evento_nfe_xml(xml: &str) -> Option<String> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    crate::journal::inf_evento_nfe(&documento)
        .or_else(|| documento.raiz().primeiro_filho("infInut"))
        .and_then(|inf| inf.atributo("Id"))
        .map(str::to_owned)
        .filter(|id| !id.is_empty())
}

#[cfg(feature = "nfe-sha1")]
fn codigo_resultado_incerto_nfe(codigo: &str) -> bool {
    matches!(codigo, "108" | "109" | "656" | "999")
}

#[cfg(feature = "nfe-sha1")]
#[derive(Default)]
struct IdentidadeEventoNfe {
    chave: Option<String>,
    tp_evento: Option<String>,
    seq_evento: Option<String>,
    ambiente: Option<String>,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Default)]
struct IdentidadeInutilizacaoNfe {
    cnpj: Option<String>,
    serie: Option<String>,
    n_nf_ini: Option<String>,
    n_nf_fin: Option<String>,
    ano: Option<String>,
    modulo: Option<String>,
    c_uf: Option<String>,
    ambiente: Option<String>,
}

#[cfg(feature = "nfe-sha1")]
fn texto_nfe(elemento: &crate::xml::Elemento, local: &str) -> Option<String> {
    elemento
        .primeiro_filho(local)
        .map(crate::xml::Elemento::texto)
        .map(|valor| valor.trim().to_owned())
        .filter(|valor| !valor.is_empty())
}

#[cfg(feature = "nfe-sha1")]
fn identidade_evento_nfe(inf: &crate::xml::Elemento) -> IdentidadeEventoNfe {
    IdentidadeEventoNfe {
        chave: texto_nfe(inf, "chNFe"),
        tp_evento: texto_nfe(inf, "tpEvento"),
        seq_evento: texto_nfe(inf, "nSeqEvento"),
        ambiente: texto_nfe(inf, "tpAmb"),
    }
}

#[cfg(feature = "nfe-sha1")]
fn identidade_evento_do_pedido_nfe(xml: &str) -> Option<IdentidadeEventoNfe> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infEvento")?;
    Some(identidade_evento_nfe(inf))
}

#[cfg(feature = "nfe-sha1")]
fn identidade_evento_do_retorno_nfe(xml: &str) -> Option<IdentidadeEventoNfe> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let ret = documento
        .caminhos_por_local("retEvento")
        .first()
        .and_then(|caminho| documento.elemento_em(caminho))?;
    let inf = ret.primeiro_filho("infEvento")?;
    Some(identidade_evento_nfe(inf))
}

#[cfg(feature = "nfe-sha1")]
fn igual_obrigatorio(pedido: &Option<String>, retorno: &Option<String>) -> bool {
    matches!((pedido, retorno), (Some(pedido), Some(retorno)) if pedido == retorno)
}

#[cfg(feature = "nfe-sha1")]
fn igual_quando_vem(pedido: &Option<String>, retorno: &Option<String>) -> bool {
    retorno
        .as_ref()
        .is_none_or(|retorno| pedido.as_ref() == Some(retorno))
}

#[cfg(feature = "nfe-sha1")]
fn vinculo_evento_nfe(
    pedido: &IdentidadeEventoNfe,
    retorno: &IdentidadeEventoNfe,
    sequencia_obrigatoria: bool,
) -> bool {
    let chave_ok = igual_obrigatorio(&pedido.chave, &retorno.chave);
    let tipo_ok = igual_obrigatorio(&pedido.tp_evento, &retorno.tp_evento)
        || (pedido.tp_evento.as_deref() == Some("110110")
            && retorno.tp_evento.as_deref() == Some("110111")
            && retorno.seq_evento.is_none()
            && retorno.ambiente.is_none());
    let sequencia_ok = if sequencia_obrigatoria {
        igual_obrigatorio(&pedido.seq_evento, &retorno.seq_evento)
    } else {
        igual_quando_vem(&pedido.seq_evento, &retorno.seq_evento)
    };
    let ambiente_ok = igual_quando_vem(&pedido.ambiente, &retorno.ambiente);
    chave_ok && tipo_ok && sequencia_ok && ambiente_ok
}

#[cfg(feature = "nfe-sha1")]
fn identidade_inutilizacao_nfe(inf: &crate::xml::Elemento) -> IdentidadeInutilizacaoNfe {
    IdentidadeInutilizacaoNfe {
        cnpj: texto_nfe(inf, "CNPJ"),
        serie: texto_nfe(inf, "serie"),
        n_nf_ini: texto_nfe(inf, "nNFIni"),
        n_nf_fin: texto_nfe(inf, "nNFFin"),
        ano: texto_nfe(inf, "ano"),
        modulo: texto_nfe(inf, "mod"),
        c_uf: texto_nfe(inf, "cUF"),
        ambiente: texto_nfe(inf, "tpAmb"),
    }
}

#[cfg(feature = "nfe-sha1")]
fn identidade_inutilizacao_do_xml_nfe(xml: &str) -> Option<IdentidadeInutilizacaoNfe> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infInut").or_else(|| {
        documento
            .caminhos_por_local("infInut")
            .first()
            .and_then(|caminho| documento.elemento_em(caminho))
    })?;
    Some(identidade_inutilizacao_nfe(inf))
}

#[cfg(feature = "nfe-sha1")]
fn vinculo_inutilizacao_nfe(
    pedido: &IdentidadeInutilizacaoNfe,
    retorno: &IdentidadeInutilizacaoNfe,
) -> bool {
    let obrigatorios = igual_obrigatorio(&pedido.cnpj, &retorno.cnpj)
        && igual_obrigatorio(&pedido.serie, &retorno.serie)
        && igual_obrigatorio(&pedido.n_nf_ini, &retorno.n_nf_ini)
        && igual_obrigatorio(&pedido.n_nf_fin, &retorno.n_nf_fin);
    let opcionais = igual_quando_vem(&pedido.ano, &retorno.ano)
        && igual_quando_vem(&pedido.modulo, &retorno.modulo)
        && igual_quando_vem(&pedido.c_uf, &retorno.c_uf)
        && igual_quando_vem(&pedido.ambiente, &retorno.ambiente);
    obrigatorios && opcionais
}

#[cfg(feature = "nfe-sha1")]
fn codigo_e_motivo_erro_nfe(detalhe: &str) -> (u16, String) {
    match detalhe.split_once(": ") {
        Some((codigo, motivo)) => (codigo.trim().parse().unwrap_or(0), motivo.to_owned()),
        None => (0, detalhe.to_owned()),
    }
}

#[cfg(feature = "nfe-sha1")]
fn comprovante_evento_indisponivel_nfe(operacao: &Operacao) -> Option<(u16, String)> {
    if operacao.protocolo.as_deref() == Some("") {
        let xml = operacao.xml_retorno.as_deref()?;
        let (codigo, motivo) = codigo_e_motivo_evento_nfe(xml);
        return matches!(codigo, 563 | 573).then_some((codigo, motivo));
    }
    if operacao.protocolo.is_none() && operacao.xml_retorno.is_none() {
        let erro = operacao.erro.as_deref()?;
        let (codigo, motivo) = codigo_e_motivo_erro_nfe(erro);
        return matches!(codigo, 563 | 573).then_some((codigo, motivo));
    }
    None
}

struct DpsRenumerada {
    numero_anterior: u64,
    numero_novo: u64,
    xml_preparado: String,
    chave: String,
    xml_enviado: String,
}

enum DecisaoColisao {
    Reenviar {
        tentativa: TentativaEnvio,
        xml: String,
    },
    Devolver(ResultadoNfse),
}

fn rejeicao_e0014(rejeicao: &Rejeicao) -> bool {
    matches!(rejeicao.status, 400 | 409) && rejeicao.contem_codigo("E0014")
}

fn xml_enviado_retransmitivel(
    operacao: &Operacao,
    perfil: PerfilAssinatura,
    id_assinado: &str,
    certificado: &CertificadoA1,
) -> Option<String> {
    if operacao.estado != EstadoOperacao::NaoEncontrada {
        return None;
    }
    let xml_enviado = operacao.xml_enviado.as_deref()?;
    let documento = Documento::parse(xml_enviado.as_bytes()).ok()?;
    let verificacao = verificar_com_perfil(&documento, perfil).ok()?;
    if verificacao.id() != id_assinado {
        return None;
    }
    if verificacao.certificado_der() != certificado.certificado_der() {
        return None;
    }
    Some(xml_enviado.to_owned())
}

#[cfg(feature = "nfe-sha1")]
fn elemento_por_local<'a>(
    documento: &'a Documento,
    local: &str,
) -> Option<&'a crate::xml::Elemento> {
    documento
        .caminhos_por_local(local)
        .first()
        .and_then(|caminho| documento.elemento_em(caminho))
}

#[cfg(feature = "nfe-sha1")]
fn uf_do_evento_nfe(xml: &str) -> Result<Uf, ErroEmissor> {
    let documento = Documento::parse(xml.as_bytes())?;
    let inf = crate::journal::inf_evento_nfe(&documento)
        .or_else(|| elemento_por_local(&documento, "infInut"))
        .ok_or(ErroEmissor::Divergencia {
            campo: "evento de NF-e",
        })?;
    let codigo = inf
        .primeiro_filho("cOrgao")
        .or_else(|| inf.primeiro_filho("cUF"))
        .map(crate::xml::Elemento::texto)
        .ok_or(ErroEmissor::Divergencia { campo: "cUF" })?;
    Uf::from_codigo(&codigo).map_err(|erro| ErroEmissor::Nfe(ErroNfe::Endpoint(erro)))
}

#[cfg(feature = "nfe-sha1")]
fn protocolo_do_evento_nfe(xml: &str) -> Option<String> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = crate::journal::inf_evento_nfe(&documento)
        .or_else(|| elemento_por_local(&documento, "infInut"))?;
    inf.primeiro_filho("nProt")
        .map(crate::xml::Elemento::texto)
        .filter(|protocolo| !protocolo.is_empty())
}

#[cfg(feature = "nfe-sha1")]
fn motivo_do_evento_nfe(xml: &str) -> Option<String> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = crate::journal::inf_evento_nfe(&documento)
        .or_else(|| elemento_por_local(&documento, "infInut"));
    inf.and_then(|inf| inf.primeiro_filho("xMotivo"))
        .or_else(|| documento.raiz().primeiro_filho("xMotivo"))
        .map(crate::xml::Elemento::texto)
        .filter(|motivo| !motivo.is_empty())
}

#[cfg(feature = "nfe-sha1")]
fn codigo_e_motivo_evento_nfe(xml: &str) -> (u16, String) {
    let Ok(documento) = Documento::parse(xml.as_bytes()) else {
        return (0, String::new());
    };
    let inf = crate::journal::inf_evento_nfe(&documento)
        .or_else(|| elemento_por_local(&documento, "infInut"));
    let codigo = inf
        .and_then(|inf| inf.primeiro_filho("cStat"))
        .or_else(|| documento.raiz().primeiro_filho("cStat"))
        .map(crate::xml::Elemento::texto)
        .and_then(|valor| valor.trim().parse().ok())
        .unwrap_or(0);
    let motivo = motivo_do_evento_nfe(xml).unwrap_or_default();
    (codigo, motivo)
}

#[cfg(feature = "nfe-sha1")]
fn chave_da_operacao_nfe(operacao: &Operacao) -> Result<ChaveAcesso, ErroEmissor> {
    ChaveAcesso::parse(&operacao.chave_operacao).map_err(|erro| ErroEmissor::Nfe(erro.into()))
}

#[cfg(feature = "nfe-sha1")]
fn dados_inf_prot_nfe(protnfe: &str) -> Result<(String, String), ErroEmissor> {
    let documento = Documento::parse(protnfe.as_bytes())?;
    let inf = elemento_por_local(&documento, "infProt")
        .ok_or_else(|| ErroEmissor::Nfe(ErroNfe::Resposta("protNFe sem infProt".to_owned())))?;
    let codigo = inf
        .primeiro_filho("cStat")
        .map(crate::xml::Elemento::texto)
        .unwrap_or_default();
    let motivo = inf
        .primeiro_filho("xMotivo")
        .map(crate::xml::Elemento::texto)
        .unwrap_or_default();
    Ok((codigo, motivo))
}

#[cfg(feature = "nfe-sha1")]
fn uf_da_nfe(xml: &str) -> Result<Uf, ErroEmissor> {
    let documento = Documento::parse(xml.as_bytes())?;
    let cuf = documento
        .raiz()
        .primeiro_filho("infNFe")
        .and_then(|inf| inf.primeiro_filho("ide"))
        .and_then(|ide| ide.primeiro_filho("cUF"))
        .map(|elemento| elemento.texto())
        .ok_or(ErroEmissor::Divergencia { campo: "ide/cUF" })?;
    Uf::from_codigo(&cuf).map_err(|erro| ErroEmissor::Nfe(crate::nfe::ErroNfe::Endpoint(erro)))
}

#[cfg(feature = "nfe-sha1")]
fn contingencia_da_nfe(xml: &str) -> Contingencia {
    let Ok(documento) = Documento::parse(xml.as_bytes()) else {
        return Contingencia::Normal;
    };
    let tp_emis = documento
        .raiz()
        .primeiro_filho("infNFe")
        .and_then(|inf| inf.primeiro_filho("ide"))
        .and_then(|ide| ide.primeiro_filho("tpEmis"))
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    match tp_emis.as_str() {
        "6" => Contingencia::SvcAn,
        "7" => Contingencia::SvcRs,
        _ => Contingencia::Normal,
    }
}

fn serie_numero_do_xml_nfe(documento: &Documento) -> Result<(u32, u64), ErroEmissor> {
    let ide = documento
        .raiz()
        .primeiro_filho("infNFe")
        .and_then(|inf| inf.primeiro_filho("ide"))
        .ok_or(ErroEmissor::Divergencia {
            campo: "infNFe/ide",
        })?;
    let serie = ide
        .primeiro_filho("serie")
        .map(crate::xml::Elemento::texto)
        .unwrap_or_default();
    let serie = serie
        .trim()
        .parse::<u32>()
        .map_err(|_| ErroEmissor::Divergencia { campo: "ide/serie" })?;
    let numero = ide
        .primeiro_filho("nNF")
        .map(crate::xml::Elemento::texto)
        .unwrap_or_default();
    let numero = numero
        .trim()
        .parse::<u64>()
        .map_err(|_| ErroEmissor::Divergencia { campo: "ide/nNF" })?;
    Ok((serie, numero))
}

fn validar_serie_numero_nfe(
    documento: &Documento,
    chave: &ChaveAcesso,
) -> Result<(u32, u64), ErroEmissor> {
    let serie_chave = chave
        .serie()
        .parse::<u32>()
        .map_err(|_| ErroEmissor::Divergencia {
            campo: "chave/serie",
        })?;
    let numero_chave = chave
        .numero()
        .parse::<u64>()
        .map_err(|_| ErroEmissor::Divergencia { campo: "chave/nNF" })?;
    let (serie, numero) = serie_numero_do_xml_nfe(documento)?;
    if serie != serie_chave {
        return Err(ErroEmissor::Divergencia { campo: "ide/serie" });
    }
    if numero != numero_chave {
        return Err(ErroEmissor::Divergencia { campo: "ide/nNF" });
    }
    Ok((serie_chave, numero_chave))
}

fn validar_lote(lote: &LoteDistribuicao) -> Result<(), ErroEmissor> {
    if lote.status == StatusDistribuicao::Rejeicao {
        let detalhe = lote
            .erros
            .iter()
            .map(|erro| format!("{}: {}", erro.codigo, erro.descricao))
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ErroEmissor::Nfse(crate::nfse::ErroNfse::Distribuicao(
            if detalhe.is_empty() {
                "consulta do ADN rejeitada".to_owned()
            } else {
                detalhe
            },
        )));
    }
    Ok(())
}

fn formatar_rejeicao(rejeicao: &Rejeicao) -> String {
    if rejeicao.erros.is_empty() {
        return "rejeição sem erros informados".to_owned();
    }
    rejeicao
        .erros
        .iter()
        .map(|erro| {
            if erro.codigo.is_empty() {
                erro.descricao.clone()
            } else {
                format!("{}: {}", erro.codigo, erro.descricao)
            }
        })
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
mod testes {
    use super::producao_permitida_para;

    #[test]
    fn ausencia_bloqueia() {
        assert!(!producao_permitida_para(None));
    }

    #[test]
    fn zero_bloqueia() {
        assert!(!producao_permitida_para(Some("0")));
    }

    #[test]
    fn um_libera() {
        assert!(producao_permitida_para(Some("1")));
    }

    #[test]
    fn um_com_espacos_libera() {
        assert!(producao_permitida_para(Some(" 1 ")));
    }

    #[test]
    fn vazio_bloqueia() {
        assert!(!producao_permitida_para(Some("")));
    }

    #[test]
    fn true_bloqueia() {
        assert!(!producao_permitida_para(Some("true")));
    }

    #[test]
    fn sim_bloqueia() {
        assert!(!producao_permitida_para(Some("sim")));
    }

    #[test]
    fn dois_bloqueia() {
        assert!(!producao_permitida_para(Some("2")));
    }

    #[test]
    fn lixo_bloqueia() {
        assert!(!producao_permitida_para(Some("lixo")));
    }

    #[test]
    fn espacos_em_branco_bloqueiam() {
        assert!(!producao_permitida_para(Some("   ")));
    }
}
