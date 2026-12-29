//! Cliente das APIs JSON da Sefin Nacional (emissão, consulta e eventos).
//!
//! O cliente não abre conexão sozinho: ele recebe um [`Executor`], que em
//! produção é um `carimbar::transport::ClienteMtls`. Essa separação permite
//! testar todas as respostas sem rede e sem certificado.
//!
//! O envio de emissão nunca repete uma requisição. Uma falha depois do início
//! da escrita vira [`ResultadoEmissao::Desconhecido`] e o chamador deve
//! reconciliar com [`ClienteSefin::consultar_dps`] antes de tentar de novo.

use crate::dsig::Signer;
use crate::endpoints::{ConsultaNfse, ServicoNfse, resolver_nfse};
use crate::nfse::consulta::{
    Escopo, NfseCorrespondente, ResultadoConsultaDps, ResultadoConsultaEvento,
    ResultadoConsultaNfse, ResultadoReconciliacaoEmissao, comparar_dps, exigir_igual,
    validar_evento_cancelamento, validar_nfse,
};
use crate::nfse::dps::Dps;
use crate::nfse::erro::ErroNfse;
use crate::nfse::evento::{CODIGO_CANCELAMENTO, EventoCancelamento};
use crate::nfse::gzip::{comprimir_b64, descomprimir_b64};
use crate::nfse::identificadores::{ChaveNfse, IdDps, InscricaoFederal};
use crate::transport::{ClienteMtls, ErroEnvio, Requisicao, Resposta};
use crate::types::TpAmb;
use crate::xml::{Documento, Elemento};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Map, Value, json};
use std::collections::BTreeSet;

/// Executor de uma requisição HTTP já montada.
pub trait Executor {
    /// Executa uma única tentativa, preservando a classificação de falhas.
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio>;
}

impl Executor for ClienteMtls {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        ClienteMtls::executar(self, requisicao)
    }
}

/// Erro fiscal devolvido pela Sefin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ErroFiscal {
    /// Código do erro.
    pub codigo: String,
    /// Descrição.
    pub descricao: String,
    /// Complemento, quando houver.
    pub complemento: Option<String>,
}

/// Rejeição de um documento pela Sefin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejeicao {
    /// Id da DPS, quando a Sefin conseguiu extraí-lo.
    pub id_dps: Option<String>,
    /// Erros informados.
    pub erros: Vec<ErroFiscal>,
    /// Status HTTP da resposta que originou a rejeição.
    pub status: u16,
}

impl Rejeicao {
    /// `true` quando algum erro da rejeição tem o código informado.
    pub fn contem_codigo(&self, codigo: &str) -> bool {
        self.erros
            .iter()
            .any(|erro| erro.codigo.eq_ignore_ascii_case(codigo))
    }
}

/// NFS-e autorizada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmissaoAutorizada {
    /// Id da DPS enviada.
    pub id_dps: String,
    /// Chave de acesso da NFS-e.
    pub chave: ChaveNfse,
    /// XML da NFS-e autorizada, já descompactado.
    pub xml_nfse: String,
    /// Alertas informados pela Sefin.
    pub alertas: Vec<String>,
    /// Data e hora de processamento, como informada.
    pub data_hora_processamento: Option<String>,
    /// Versão do aplicativo da Sefin.
    pub versao_aplicativo: Option<String>,
}

/// Resultado de uma tentativa de emissão.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoEmissao {
    /// NFS-e gerada e retornada.
    Autorizada(EmissaoAutorizada),
    /// A Sefin rejeitou a DPS por regra de negócio.
    Rejeitada(Rejeicao),
    /// A DPS já havia sido processada.
    Duplicidade(Rejeicao),
    /// A requisição pode ter sido processada, mas o resultado não foi lido.
    /// Consulte pelo Id da DPS antes de reenviar.
    Desconhecido {
        /// Diagnóstico da falha.
        detalhe: String,
    },
}

/// NFS-e retornada por consulta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfseConsultada {
    /// Chave consultada.
    pub chave: ChaveNfse,
    /// XML da NFS-e.
    pub xml_nfse: String,
}

/// Resultado da consulta de uma DPS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DpsLocalizada {
    /// Id da DPS consultada.
    pub id_dps: String,
    /// Chave da NFS-e gerada a partir dela.
    pub chave: ChaveNfse,
}

/// Evento registrado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoRegistrado {
    /// XML do evento registrado.
    pub xml_evento: String,
}

/// Resultado de uma tentativa de registro de evento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoEvento {
    /// Evento registrado.
    Registrado(EventoRegistrado),
    /// A Sefin rejeitou o pedido.
    Rejeitado(Rejeicao),
    /// A requisição pode ter sido processada, mas o resultado não foi lido.
    Desconhecido {
        /// Diagnóstico da falha.
        detalhe: String,
    },
}

/// Cliente das APIs da Sefin Nacional para um ambiente.
pub struct ClienteSefin<'a> {
    ambiente: TpAmb,
    executor: &'a dyn Executor,
}

enum ConsultaNfseInterna {
    Correspondente {
        nfse: NfseConsultada,
        dps_embutida: Elemento,
        escopo_embutido: Escopo,
    },
    Divergente {
        campo: String,
        detalhe: String,
    },
    Inconclusivo {
        detalhe: String,
    },
}

enum RespostaXmlEvento {
    Xmls(Vec<String>),
    Inconclusivo { detalhe: String },
}

impl<'a> ClienteSefin<'a> {
    /// Cria o cliente para o ambiente e o executor informados.
    pub fn new(ambiente: TpAmb, executor: &'a dyn Executor) -> Self {
        Self { ambiente, executor }
    }

    /// Ambiente usado nas URLs e nas validações.
    pub fn ambiente(&self) -> TpAmb {
        self.ambiente
    }

    /// Assina a DPS, envia para `/nfse` e interpreta a resposta.
    ///
    /// A assinatura usa o perfil SHA-256 do XMLDSig. Uma falha de rede antes do
    /// envio retorna erro; uma falha depois do início da escrita retorna
    /// [`ResultadoEmissao::Desconhecido`].
    pub fn emitir(&self, dps: &Dps, assinante: &dyn Signer) -> Result<ResultadoEmissao, ErroNfse> {
        if dps.ambiente != self.ambiente {
            return Err(ErroNfse::campo(
                "dps.tpAmb",
                "a DPS não pertence ao ambiente do cliente",
            ));
        }
        let xml = dps.para_xml_assinado(assinante)?;
        self.emitir_xml(&xml)
    }

    /// Assina, valida a DPS assinada contra o XSD indicado e só então envia.
    ///
    /// O chamador informa o pacote correspondente ao ambiente: produção ou
    /// produção restrita. O XSD não é embutido no crate.
    #[cfg(feature = "xsd")]
    pub fn emitir_validando(
        &self,
        dps: &Dps,
        assinante: &dyn Signer,
        esquema: impl AsRef<std::path::Path>,
    ) -> Result<ResultadoEmissao, ErroNfse> {
        if dps.ambiente != self.ambiente {
            return Err(ErroNfse::campo(
                "dps.tpAmb",
                "a DPS não pertence ao ambiente do cliente",
            ));
        }
        let xml = dps.para_xml_assinado(assinante)?;
        crate::xml::xsd::validar(xml.as_bytes(), esquema)
            .map_err(|erro| ErroNfse::Xsd(erro.to_string()))?;
        self.emitir_xml(&xml)
    }

    /// Envia uma DPS já assinada. O XML não é modificado.
    pub fn emitir_xml(&self, dps_assinada: &str) -> Result<ResultadoEmissao, ErroNfse> {
        let url = resolver_nfse(&ConsultaNfse::new(ServicoNfse::EmitirDps, self.ambiente))?.url;
        let corpo = json!({ "dpsXmlGZipB64": comprimir_b64(dps_assinada)? });
        let requisicao = Requisicao::post_json(url, serde_json::to_vec(&corpo).map_err(json_erro)?);
        let resposta = match self.executor.executar(&requisicao) {
            Ok(resposta) => resposta,
            Err(ErroEnvio::AntesDoEnvio(erro)) => return Err(ErroNfse::AntesDoEnvio(erro)),
            Err(ErroEnvio::ResultadoDesconhecido(erro)) => {
                return Ok(ResultadoEmissao::Desconhecido {
                    detalhe: erro.to_string(),
                });
            }
        };
        self.interpretar_emissao(&resposta)
    }

    /// Consulta uma NFS-e pela chave.
    pub fn consultar(&self, chave: &ChaveNfse) -> Result<NfseConsultada, ErroNfse> {
        let endpoint = resolver_nfse(&ConsultaNfse::new(
            ServicoNfse::ConsultarNfse,
            self.ambiente,
        ))?;
        let url = endpoint.preencher(&[("chave", chave.as_str())])?;
        let resposta = self.executar_consulta(&url)?;
        if resposta.status == 404 {
            return Err(ErroNfse::NaoEncontrada);
        }
        if !resposta.sucesso() {
            return Err(ErroNfse::Http {
                status: resposta.status,
                corpo: corpo_texto(&resposta),
            });
        }
        let objeto = objeto(&resposta)?;
        let xml = texto(&objeto, "nfseXmlGZipB64")
            .ok_or_else(|| ErroNfse::Json("resposta de consulta sem nfseXmlGZipB64".to_owned()))?;
        Ok(NfseConsultada {
            chave: chave.clone(),
            xml_nfse: descomprimir_b64(&xml)?,
        })
    }

    /// Consulta se uma DPS gerou NFS-e. É a operação de reconciliação para
    /// [`ResultadoEmissao::Desconhecido`].
    pub fn consultar_dps(&self, id: &IdDps) -> Result<DpsLocalizada, ErroNfse> {
        let endpoint = resolver_nfse(&ConsultaNfse::new(ServicoNfse::ConsultarDps, self.ambiente))?;
        let url = endpoint.preencher(&[("idDps", id.as_str())])?;
        let resposta = self.executar_consulta(&url)?;
        if resposta.status == 404 {
            return Err(ErroNfse::NaoEncontrada);
        }
        if !resposta.sucesso() {
            return Err(ErroNfse::Http {
                status: resposta.status,
                corpo: corpo_texto(&resposta),
            });
        }
        let objeto = objeto(&resposta)?;
        let id_dps = texto(&objeto, "idDps")
            .ok_or_else(|| ErroNfse::Json("resposta sem idDps".to_owned()))?;
        let chave = texto(&objeto, "chaveAcesso")
            .ok_or_else(|| ErroNfse::Json("resposta sem chaveAcesso".to_owned()))?;
        Ok(DpsLocalizada {
            id_dps,
            chave: ChaveNfse::parse(&chave, self.ambiente)?,
        })
    }

    /// Consulta uma NFS-e pela chave exigindo correspondência de chave,
    /// ambiente e emissor.
    pub fn consultar_nfse_verificada(
        &self,
        chave: &ChaveNfse,
    ) -> Result<ResultadoConsultaNfse, ErroNfse> {
        match self.consultar_nfse_detalhada(chave)? {
            ConsultaNfseInterna::Correspondente { nfse, .. } => {
                Ok(ResultadoConsultaNfse::Correspondente(nfse))
            }
            ConsultaNfseInterna::Divergente { campo, detalhe } => {
                Ok(ResultadoConsultaNfse::Divergente { campo, detalhe })
            }
            ConsultaNfseInterna::Inconclusivo { detalhe } => {
                Ok(ResultadoConsultaNfse::Inconclusivo { detalhe })
            }
        }
    }

    /// Consulta uma DPS pelo identificador exigindo que o `idDps` devolvido
    /// seja o pedido e que a chave seja válida no ambiente.
    pub fn consultar_dps_verificado(&self, id: &IdDps) -> Result<ResultadoConsultaDps, ErroNfse> {
        let endpoint = resolver_nfse(&ConsultaNfse::new(ServicoNfse::ConsultarDps, self.ambiente))?;
        let url = endpoint.preencher(&[("idDps", id.as_str())])?;
        let objeto = match self.obter_objeto_consulta(&url) {
            Ok(objeto) => objeto,
            Err(detalhe) => return Ok(ResultadoConsultaDps::Inconclusivo { detalhe }),
        };
        if let Some((campo, detalhe)) = divergencia_ambiente_json(&objeto, self.ambiente) {
            return Ok(ResultadoConsultaDps::Divergente { campo, detalhe });
        }
        let Some(id_retornado) = texto(&objeto, "idDps") else {
            return Ok(ResultadoConsultaDps::Inconclusivo {
                detalhe: "resposta de consulta de DPS sem idDps".to_owned(),
            });
        };
        if let Err((campo, detalhe)) = exigir_igual(
            "idDps",
            &id_retornado,
            id.as_str(),
            "idDps retornado difere do pedido",
        ) {
            return Ok(ResultadoConsultaDps::Divergente { campo, detalhe });
        }
        let Some(chave_texto) = texto(&objeto, "chaveAcesso") else {
            return Ok(ResultadoConsultaDps::Inconclusivo {
                detalhe: "resposta de consulta de DPS sem chaveAcesso".to_owned(),
            });
        };
        let chave = match ChaveNfse::parse(&chave_texto, self.ambiente) {
            Ok(chave) => chave,
            Err(_) => {
                return Ok(ResultadoConsultaDps::Divergente {
                    campo: "chaveAcesso".to_owned(),
                    detalhe: "chaveAcesso inválida".to_owned(),
                });
            }
        };
        Ok(ResultadoConsultaDps::Correspondente(DpsLocalizada {
            id_dps: id_retornado,
            chave,
        }))
    }

    /// Reconcilia uma emissão: consulta a DPS uma vez e, somente com chave
    /// correspondente, recupera a NFS-e uma vez e confere o documento contra
    /// a DPS original.
    pub fn reconciliar_emissao(
        &self,
        dps: &Dps,
    ) -> Result<ResultadoReconciliacaoEmissao, ErroNfse> {
        if dps.ambiente != self.ambiente {
            return Err(ErroNfse::campo(
                "dps.tpAmb",
                "a DPS não pertence ao ambiente do cliente",
            ));
        }
        let original = dps.documento()?;
        let id = dps.id()?;
        self.reconciliar_emissao_documento(&id, &original)
    }

    /// Reconcilia uma emissão a partir do XML original da DPS.
    pub fn reconciliar_emissao_xml(
        &self,
        dps_original: &str,
    ) -> Result<ResultadoReconciliacaoEmissao, ErroNfse> {
        let original = Documento::parse(dps_original.as_bytes())?;
        let dps = Dps::ler(&original)?;
        if dps.ambiente != self.ambiente {
            return Err(ErroNfse::campo(
                "dps.tpAmb",
                "a DPS não pertence ao ambiente do cliente",
            ));
        }
        let id = dps.id()?;
        self.reconciliar_emissao_documento(&id, &original)
    }

    /// Consulta o evento de cancelamento `101101` de uma chave, validando
    /// ambiente, autor, vínculo à nota, sequência e registro efetivo.
    pub fn consultar_evento_cancelamento(
        &self,
        chave: &ChaveNfse,
        autor: &InscricaoFederal,
        numero_sequencial: u16,
    ) -> Result<ResultadoConsultaEvento, ErroNfse> {
        let chave = ChaveNfse::parse(chave.as_str(), self.ambiente)?;
        if !(1..=999).contains(&numero_sequencial) {
            return Err(ErroNfse::campo(
                "numeroSequencial",
                "esperado sequência de 1 a 999",
            ));
        }
        let endpoint = resolver_nfse(&ConsultaNfse::new(
            ServicoNfse::ConsultarEvento,
            self.ambiente,
        ))?;
        let sequencia = numero_sequencial.to_string();
        let url = endpoint.preencher(&[
            ("chave", chave.as_str()),
            ("tipoEvento", CODIGO_CANCELAMENTO),
            ("numeroSequencial", &sequencia),
        ])?;
        let objeto = match self.obter_objeto_consulta(&url) {
            Ok(objeto) => objeto,
            Err(detalhe) => return Ok(ResultadoConsultaEvento::Inconclusivo { detalhe }),
        };
        if let Some((campo, detalhe)) = divergencia_ambiente_json(&objeto, self.ambiente) {
            return Ok(ResultadoConsultaEvento::Divergente { campo, detalhe });
        }
        let xmls = match extrair_xml_evento(&objeto) {
            RespostaXmlEvento::Xmls(xmls) => xmls,
            RespostaXmlEvento::Inconclusivo { detalhe } => {
                return Ok(ResultadoConsultaEvento::Inconclusivo { detalhe });
            }
        };
        let mut primeira_divergencia: Option<(String, String)> = None;
        let mut primeiro_inconclusivo: Option<String> = None;
        for xml_evento in xmls {
            let documento = match Documento::parse(xml_evento.as_bytes()) {
                Ok(documento) => documento,
                Err(erro) => {
                    if primeiro_inconclusivo.is_none() {
                        primeiro_inconclusivo = Some(format!("XML de evento inválido: {erro}"));
                    }
                    continue;
                }
            };
            match validar_evento_cancelamento(
                &documento,
                &chave,
                autor,
                numero_sequencial,
                self.ambiente,
            ) {
                Ok(()) => {
                    return Ok(ResultadoConsultaEvento::Correspondente(EventoRegistrado {
                        xml_evento,
                    }));
                }
                Err((campo, detalhe)) => {
                    if primeira_divergencia.is_none() {
                        primeira_divergencia = Some((campo, detalhe));
                    }
                }
            }
        }
        if let Some((campo, detalhe)) = primeira_divergencia {
            return Ok(ResultadoConsultaEvento::Divergente { campo, detalhe });
        }
        Ok(ResultadoConsultaEvento::Inconclusivo {
            detalhe: primeiro_inconclusivo
                .unwrap_or_else(|| "nenhum evento válido na resposta".to_owned()),
        })
    }

    /// Assina e registra o evento de cancelamento.
    pub fn registrar_cancelamento(
        &self,
        evento: &EventoCancelamento,
        assinante: &dyn Signer,
    ) -> Result<ResultadoEvento, ErroNfse> {
        if evento.ambiente != self.ambiente {
            return Err(ErroNfse::campo(
                "evento.tpAmb",
                "o evento não pertence ao ambiente do cliente",
            ));
        }
        let xml = evento.para_xml_assinado(assinante)?;
        self.registrar_evento_xml(&xml)
    }

    /// Assina, valida o pedido contra o XSD indicado e só então envia.
    #[cfg(feature = "xsd")]
    pub fn registrar_cancelamento_validando(
        &self,
        evento: &EventoCancelamento,
        assinante: &dyn Signer,
        esquema: impl AsRef<std::path::Path>,
    ) -> Result<ResultadoEvento, ErroNfse> {
        if evento.ambiente != self.ambiente {
            return Err(ErroNfse::campo(
                "evento.tpAmb",
                "o evento não pertence ao ambiente do cliente",
            ));
        }
        let xml = evento.para_xml_assinado(assinante)?;
        crate::xml::xsd::validar(xml.as_bytes(), esquema)
            .map_err(|erro| ErroNfse::Xsd(erro.to_string()))?;
        self.registrar_evento_xml(&xml)
    }

    /// Registra um pedido de evento já assinado.
    pub fn registrar_evento_xml(&self, pedido_assinado: &str) -> Result<ResultadoEvento, ErroNfse> {
        let chave = chave_do_pedido(pedido_assinado)?;
        let endpoint = resolver_nfse(&ConsultaNfse::new(
            ServicoNfse::RegistrarEvento,
            self.ambiente,
        ))?;
        let url = endpoint.preencher(&[("chave", &chave)])?;
        let corpo = json!({
            "pedidoRegistroEventoXmlGZipB64": comprimir_b64(pedido_assinado)?
        });
        let requisicao = Requisicao::post_json(url, serde_json::to_vec(&corpo).map_err(json_erro)?);
        let resposta = match self.executor.executar(&requisicao) {
            Ok(resposta) => resposta,
            Err(ErroEnvio::AntesDoEnvio(erro)) => return Err(ErroNfse::AntesDoEnvio(erro)),
            Err(ErroEnvio::ResultadoDesconhecido(erro)) => {
                return Ok(ResultadoEvento::Desconhecido {
                    detalhe: erro.to_string(),
                });
            }
        };
        self.interpretar_evento(&resposta)
    }

    fn executar_consulta(&self, url: &str) -> Result<Resposta, ErroNfse> {
        let requisicao = Requisicao::get_json(url);
        self.executor
            .executar(&requisicao)
            .map_err(|erro| match erro {
                ErroEnvio::AntesDoEnvio(erro) | ErroEnvio::ResultadoDesconhecido(erro) => {
                    ErroNfse::ResultadoDesconhecido(erro)
                }
            })
    }

    fn obter_objeto_consulta(&self, url: &str) -> Result<Map<String, Value>, String> {
        let requisicao = Requisicao::get_json(url);
        let resposta = self
            .executor
            .executar(&requisicao)
            .map_err(|erro| match erro {
                ErroEnvio::AntesDoEnvio(erro) | ErroEnvio::ResultadoDesconhecido(erro) => {
                    format!("falha de transporte: {erro}")
                }
            })?;
        if !resposta.sucesso() {
            return Err(format!(
                "HTTP {}: {}",
                resposta.status,
                corpo_texto(&resposta)
            ));
        }
        objeto_consulta(&resposta)
    }

    fn consultar_nfse_detalhada(&self, chave: &ChaveNfse) -> Result<ConsultaNfseInterna, ErroNfse> {
        let endpoint = resolver_nfse(&ConsultaNfse::new(
            ServicoNfse::ConsultarNfse,
            self.ambiente,
        ))?;
        let url = endpoint.preencher(&[("chave", chave.as_str())])?;
        let objeto = match self.obter_objeto_consulta(&url) {
            Ok(objeto) => objeto,
            Err(detalhe) => return Ok(ConsultaNfseInterna::Inconclusivo { detalhe }),
        };
        if let Some((campo, detalhe)) = divergencia_ambiente_json(&objeto, self.ambiente) {
            return Ok(ConsultaNfseInterna::Divergente { campo, detalhe });
        }
        let chave_retorno =
            texto(&objeto, "chaveAcesso").unwrap_or_else(|| chave.as_str().to_owned());
        if let Err((campo, detalhe)) = exigir_igual(
            "chaveAcesso",
            &chave_retorno,
            chave.as_str(),
            "chave retornada difere da consultada",
        ) {
            return Ok(ConsultaNfseInterna::Divergente { campo, detalhe });
        }
        let Some(xml_b64) = texto(&objeto, "nfseXmlGZipB64") else {
            return Ok(ConsultaNfseInterna::Inconclusivo {
                detalhe: "resposta de consulta sem nfseXmlGZipB64".to_owned(),
            });
        };
        let xml = match descomprimir_b64(&xml_b64) {
            Ok(xml) => xml,
            Err(erro) => {
                return Ok(ConsultaNfseInterna::Inconclusivo {
                    detalhe: format!("XML recuperado ilegível: {erro}"),
                });
            }
        };
        let documento = match Documento::parse(xml.as_bytes()) {
            Ok(documento) => documento,
            Err(erro) => {
                return Ok(ConsultaNfseInterna::Inconclusivo {
                    detalhe: format!("XML recuperado inválido: {erro}"),
                });
            }
        };
        if documento.raiz().nome().local() != "NFSe" {
            return Ok(ConsultaNfseInterna::Inconclusivo {
                detalhe: "XML recuperado não tem raiz NFSe".to_owned(),
            });
        }
        let (dps_embutida, escopo_embutido) = match validar_nfse(&documento, chave, self.ambiente) {
            Ok(resultado) => resultado,
            Err((campo, detalhe)) => return Ok(ConsultaNfseInterna::Divergente { campo, detalhe }),
        };
        Ok(ConsultaNfseInterna::Correspondente {
            nfse: NfseConsultada {
                chave: chave.clone(),
                xml_nfse: xml,
            },
            dps_embutida,
            escopo_embutido,
        })
    }

    fn reconciliar_emissao_documento(
        &self,
        id: &IdDps,
        original: &Documento,
    ) -> Result<ResultadoReconciliacaoEmissao, ErroNfse> {
        let localizada = match self.consultar_dps_verificado(id)? {
            ResultadoConsultaDps::Correspondente(localizada) => localizada,
            ResultadoConsultaDps::Divergente { campo, detalhe } => {
                return Ok(ResultadoReconciliacaoEmissao::Divergente { campo, detalhe });
            }
            ResultadoConsultaDps::Inconclusivo { detalhe } => {
                return Ok(ResultadoReconciliacaoEmissao::Inconclusivo { detalhe });
            }
        };
        let (nfse, dps_embutida, escopo_embutido) =
            match self.consultar_nfse_detalhada(&localizada.chave)? {
                ConsultaNfseInterna::Correspondente {
                    nfse,
                    dps_embutida,
                    escopo_embutido,
                } => (nfse, dps_embutida, escopo_embutido),
                ConsultaNfseInterna::Divergente { campo, detalhe } => {
                    return Ok(ResultadoReconciliacaoEmissao::Divergente { campo, detalhe });
                }
                ConsultaNfseInterna::Inconclusivo { detalhe } => {
                    return Ok(ResultadoReconciliacaoEmissao::Inconclusivo { detalhe });
                }
            };
        if let Some((campo, detalhe)) =
            comparar_dps(original.raiz(), &dps_embutida, &escopo_embutido)
        {
            return Ok(ResultadoReconciliacaoEmissao::Divergente { campo, detalhe });
        }
        Ok(ResultadoReconciliacaoEmissao::Correspondente(
            NfseCorrespondente {
                id_dps: localizada.id_dps,
                chave: nfse.chave,
                xml_nfse: nfse.xml_nfse,
            },
        ))
    }

    fn interpretar_emissao(&self, resposta: &Resposta) -> Result<ResultadoEmissao, ErroNfse> {
        if resposta.status == 409 {
            return Ok(ResultadoEmissao::Duplicidade(rejeicao_fiscal(resposta)?));
        }
        if (500..600).contains(&resposta.status) {
            return Ok(ResultadoEmissao::Desconhecido {
                detalhe: format!("HTTP {}: {}", resposta.status, corpo_texto(resposta)),
            });
        }
        if !resposta.sucesso() {
            let fiscal =
                if (400..500).contains(&resposta.status) && !status_operacional(resposta.status) {
                    rejeicao_fiscal(resposta).ok()
                } else {
                    None
                };
            if let Some(rejeitada) = fiscal {
                return Ok(ResultadoEmissao::Rejeitada(rejeitada));
            }
            return Err(ErroNfse::Http {
                status: resposta.status,
                corpo: corpo_texto(resposta),
            });
        }
        let objeto = objeto(resposta)?;
        if let Some(xml) = texto(&objeto, "nfseXmlGZipB64") {
            let id_dps = texto(&objeto, "idDps")
                .ok_or_else(|| ErroNfse::Json("resposta de sucesso sem idDps".to_owned()))?;
            let chave = texto(&objeto, "chaveAcesso")
                .ok_or_else(|| ErroNfse::Json("resposta de sucesso sem chaveAcesso".to_owned()))?;
            return Ok(ResultadoEmissao::Autorizada(EmissaoAutorizada {
                id_dps,
                chave: ChaveNfse::parse(&chave, self.ambiente)?,
                xml_nfse: descomprimir_b64(&xml)?,
                alertas: alertas(&objeto),
                data_hora_processamento: texto(&objeto, "dataHoraProcessamento"),
                versao_aplicativo: texto(&objeto, "versaoAplicativo"),
            }));
        }
        if tem_erros(&objeto) {
            return Ok(ResultadoEmissao::Rejeitada(rejeicao_do_objeto(
                resposta.status,
                &objeto,
            )));
        }
        Err(ErroNfse::Json(
            "resposta de emissão sem nfseXmlGZipB64 nem erros".to_owned(),
        ))
    }

    fn interpretar_evento(&self, resposta: &Resposta) -> Result<ResultadoEvento, ErroNfse> {
        if (500..600).contains(&resposta.status) {
            return Ok(ResultadoEvento::Desconhecido {
                detalhe: format!("HTTP {}: {}", resposta.status, corpo_texto(resposta)),
            });
        }
        if resposta.status == 409 {
            return Ok(ResultadoEvento::Rejeitado(rejeicao_fiscal(resposta)?));
        }
        if (400..500).contains(&resposta.status) {
            let rejeitada = if status_operacional(resposta.status) {
                None
            } else {
                rejeicao_fiscal(resposta).ok()
            };
            if let Some(rejeitada) = rejeitada {
                return Ok(ResultadoEvento::Rejeitado(rejeitada));
            }
            return Err(erro_http(resposta));
        }
        if !resposta.sucesso() {
            return Err(ErroNfse::Http {
                status: resposta.status,
                corpo: corpo_texto(resposta),
            });
        }
        let objeto = objeto(resposta)?;
        if let Some(xml) = texto(&objeto, "eventoXmlGZipB64") {
            return Ok(ResultadoEvento::Registrado(EventoRegistrado {
                xml_evento: descomprimir_b64(&xml)?,
            }));
        }
        if tem_erros(&objeto) {
            return Ok(ResultadoEvento::Rejeitado(rejeicao_do_objeto(
                resposta.status,
                &objeto,
            )));
        }
        Err(ErroNfse::Json(
            "resposta de evento sem eventoXmlGZipB64 nem erros".to_owned(),
        ))
    }
}

fn chave_do_pedido(xml: &str) -> Result<String, ErroNfse> {
    let documento = crate::xml::Documento::parse(xml.as_bytes())?;
    let inf = documento
        .raiz()
        .primeiro_filho("infPedReg")
        .ok_or_else(|| ErroNfse::campo("pedRegEvento", "infPedReg ausente"))?;
    let chave = inf
        .primeiro_filho("chNFSe")
        .map(|elemento| elemento.texto())
        .filter(|texto| !texto.is_empty())
        .ok_or_else(|| ErroNfse::campo("pedRegEvento", "chNFSe ausente"))?;
    if chave.len() != 50 {
        return Err(ErroNfse::campo("chNFSe", "esperado 50 posições"));
    }
    Ok(chave)
}

fn objeto(resposta: &Resposta) -> Result<Map<String, Value>, ErroNfse> {
    let valor: Value = serde_json::from_slice(&resposta.corpo)
        .map_err(|erro| ErroNfse::Json(format!("JSON: {erro}")))?;
    valor
        .as_object()
        .cloned()
        .ok_or_else(|| ErroNfse::Json("corpo JSON não é um objeto".to_owned()))
}

fn status_operacional(status: u16) -> bool {
    matches!(status, 401 | 403 | 408 | 429)
}

fn rejeicao_fiscal(resposta: &Resposta) -> Result<Rejeicao, ErroNfse> {
    let objeto = objeto(resposta).map_err(|_| erro_http(resposta))?;
    let rejeicao = rejeicao_do_objeto_fiscal(resposta.status, &objeto);
    if !tem_codigo(&rejeicao) {
        return Err(erro_http(resposta));
    }
    Ok(rejeicao)
}

fn erro_http(resposta: &Resposta) -> ErroNfse {
    ErroNfse::Http {
        status: resposta.status,
        corpo: corpo_texto(resposta),
    }
}

fn rejeicao_do_objeto(status: u16, objeto: &Map<String, Value>) -> Rejeicao {
    Rejeicao {
        id_dps: texto(objeto, "idDps"),
        erros: erros_do_objeto(objeto),
        status,
    }
}

fn erros_do_objeto(objeto: &Map<String, Value>) -> Vec<ErroFiscal> {
    let mut vistos = BTreeSet::new();
    let mut erros = Vec::new();
    for campo in ["erros", "erro"] {
        let Some(valor) = objeto.get(campo) else {
            continue;
        };
        let mut adicionar = |erro: ErroFiscal| {
            let chave = (erro.codigo.clone(), erro.descricao.clone());
            if vistos.insert(chave) {
                erros.push(erro);
            }
        };
        match valor {
            Value::Array(lista) => {
                for item in lista {
                    if let Some(erro) = erro_fiscal(item) {
                        adicionar(erro);
                    }
                }
            }
            Value::Object(_) => {
                if let Some(erro) = erro_fiscal(valor) {
                    adicionar(erro);
                }
            }
            Value::String(mensagem) => adicionar(ErroFiscal {
                codigo: String::new(),
                descricao: mensagem.clone(),
                complemento: None,
            }),
            _ => {}
        }
    }
    erros
}

fn erro_fiscal(valor: &Value) -> Option<ErroFiscal> {
    let objeto = valor.as_object()?;
    let codigo = texto(objeto, "codigo")
        .or_else(|| texto(objeto, "code"))
        .unwrap_or_default();
    let descricao = texto(objeto, "descricao")
        .or_else(|| texto(objeto, "mensagem"))
        .or_else(|| texto(objeto, "message"))
        .unwrap_or_default();
    if codigo.is_empty() && descricao.is_empty() {
        return None;
    }
    Some(ErroFiscal {
        codigo,
        descricao,
        complemento: texto(objeto, "complemento"),
    })
}

fn tem_erros(objeto: &Map<String, Value>) -> bool {
    !erros_do_objeto(objeto).is_empty()
}

fn rejeicao_do_objeto_fiscal(status: u16, objeto: &Map<String, Value>) -> Rejeicao {
    Rejeicao {
        id_dps: texto(objeto, "idDps"),
        erros: erros_do_objeto_fiscais(objeto),
        status,
    }
}

fn erros_do_objeto_fiscais(objeto: &Map<String, Value>) -> Vec<ErroFiscal> {
    let mut vistos = BTreeSet::new();
    let mut erros = Vec::new();
    for campo in ["erros", "erro"] {
        let Some(valor) = objeto.get(campo) else {
            continue;
        };
        let mut adicionar = |erro: ErroFiscal| {
            let chave = (erro.codigo.clone(), erro.descricao.clone());
            if vistos.insert(chave) {
                erros.push(erro);
            }
        };
        match valor {
            Value::Array(lista) => {
                for item in lista {
                    if let Some(erro) = erro_fiscal_valido(item) {
                        adicionar(erro);
                    }
                }
            }
            Value::Object(_) => {
                if let Some(erro) = erro_fiscal_valido(valor) {
                    adicionar(erro);
                }
            }
            _ => {}
        }
    }
    erros
}

fn erro_fiscal_valido(valor: &Value) -> Option<ErroFiscal> {
    let objeto = valor.as_object()?;
    let codigo = codigo_valido(objeto)?;
    let descricao = texto(objeto, "descricao")
        .or_else(|| texto(objeto, "mensagem"))
        .or_else(|| texto(objeto, "message"))
        .unwrap_or_default();
    Some(ErroFiscal {
        codigo,
        descricao,
        complemento: texto(objeto, "complemento"),
    })
}

fn codigo_valido(objeto: &Map<String, Value>) -> Option<String> {
    ["codigo", "code"].iter().find_map(|campo| {
        objeto
            .get(*campo)
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|codigo| !codigo.is_empty())
            .map(str::to_owned)
    })
}

fn tem_codigo(rejeicao: &Rejeicao) -> bool {
    rejeicao.erros.iter().any(|erro| !erro.codigo.is_empty())
}

fn alertas(objeto: &Map<String, Value>) -> Vec<String> {
    objeto
        .get("alertas")
        .and_then(Value::as_array)
        .map(|lista| {
            lista
                .iter()
                .filter_map(|item| match item {
                    Value::String(texto) => Some(texto.clone()),
                    Value::Object(objeto) => {
                        texto(objeto, "descricao").or_else(|| texto(objeto, "mensagem"))
                    }
                    _ => None,
                })
                .collect()
        })
        .unwrap_or_default()
}

fn texto(objeto: &Map<String, Value>, campo: &str) -> Option<String> {
    match objeto.get(campo)? {
        Value::String(texto) => Some(texto.clone()),
        Value::Number(numero) => Some(numero.to_string()),
        _ => None,
    }
}

fn corpo_texto(resposta: &Resposta) -> String {
    let texto = String::from_utf8_lossy(&resposta.corpo);
    texto.chars().take(512).collect()
}

fn objeto_consulta(resposta: &Resposta) -> Result<Map<String, Value>, String> {
    let valor: Value = serde_json::from_slice(&resposta.corpo)
        .map_err(|erro| format!("corpo JSON inválido: {erro}"))?;
    let objeto = valor
        .as_object()
        .cloned()
        .ok_or_else(|| "corpo JSON não é um objeto".to_owned())?;
    if tem_erros(&objeto) {
        return Err("consulta negada pela Sefin".to_owned());
    }
    Ok(objeto)
}

fn divergencia_ambiente_json(
    objeto: &Map<String, Value>,
    ambiente: TpAmb,
) -> Option<(String, String)> {
    let valor = objeto.get("tipoAmbiente")?;
    let esperado = ambiente.codigo().to_string();
    let retornado = texto(objeto, "tipoAmbiente").unwrap_or_else(|| valor.to_string());
    if retornado.trim() == esperado.as_str() {
        None
    } else {
        Some((
            "ambiente".to_owned(),
            "ambiente retornado difere do cliente".to_owned(),
        ))
    }
}

fn extrair_xml_evento(objeto: &Map<String, Value>) -> RespostaXmlEvento {
    if let Some(eventos) = objeto.get("eventos") {
        let Some(lista) = eventos.as_array() else {
            return RespostaXmlEvento::Inconclusivo {
                detalhe: "campo eventos não é uma lista".to_owned(),
            };
        };
        if lista.is_empty() {
            return RespostaXmlEvento::Inconclusivo {
                detalhe: "resposta de eventos vazia".to_owned(),
            };
        }
        let mut xmls = Vec::with_capacity(lista.len());
        let mut primeiro_erro: Option<String> = None;
        for item in lista {
            let Some(item) = item.as_object() else {
                if primeiro_erro.is_none() {
                    primeiro_erro = Some("item de evento não é um objeto".to_owned());
                }
                continue;
            };
            let codificado = texto(item, "arquivoXml").or_else(|| texto(item, "eventoXmlGZipB64"));
            match codificado.and_then(|c| decodificar_xml_evento(&c)) {
                Some(xml) => xmls.push(xml),
                None => {
                    if primeiro_erro.is_none() {
                        primeiro_erro = Some("evento da lista sem XML recuperável".to_owned());
                    }
                }
            }
        }
        return if xmls.is_empty() {
            RespostaXmlEvento::Inconclusivo {
                detalhe: primeiro_erro.unwrap_or_else(|| "evento da lista sem XML".to_owned()),
            }
        } else {
            RespostaXmlEvento::Xmls(xmls)
        };
    }
    let codificado = texto(objeto, "eventoXmlGZipB64").or_else(|| texto(objeto, "arquivoXml"));
    match codificado {
        Some(codificado) => decodificar_xml_evento_resposta(&codificado),
        None => RespostaXmlEvento::Inconclusivo {
            detalhe: "resposta de consulta de evento sem XML".to_owned(),
        },
    }
}

fn decodificar_xml_evento_resposta(codificado: &str) -> RespostaXmlEvento {
    match decodificar_xml_evento(codificado) {
        Some(xml) => RespostaXmlEvento::Xmls(vec![xml]),
        None => RespostaXmlEvento::Inconclusivo {
            detalhe: "evento sem XML recuperável".to_owned(),
        },
    }
}

fn decodificar_xml_evento(codificado: &str) -> Option<String> {
    let texto = codificado.trim();
    if texto.is_empty() {
        return None;
    }
    if texto.starts_with('<') {
        return Some(texto.to_owned());
    }
    if let Ok(xml) = descomprimir_b64(texto)
        && let Some(xml) = xml_nao_vazio(xml)
    {
        return Some(xml);
    }
    let bytes = STANDARD.decode(texto).ok()?;
    let interno = String::from_utf8(bytes).ok()?;
    let interno = interno.trim();
    if interno.starts_with('<') {
        return Some(interno.to_owned());
    }
    xml_nao_vazio(descomprimir_b64(interno).ok()?)
}

fn xml_nao_vazio(xml: String) -> Option<String> {
    if xml.trim().is_empty() {
        None
    } else {
        Some(xml)
    }
}

fn json_erro(erro: serde_json::Error) -> ErroNfse {
    ErroNfse::Json(format!("serialização: {erro}"))
}
