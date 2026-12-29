//! Cliente SOAP 1.2 da NF-e: autorização, recibo e consulta.

#![deny(clippy::wildcard_enum_match_arm)]

use crate::endpoints::{ConsultaNfe, ServicoNfe, Uf, resolver_nfe};
use crate::nfe::erro::ErroNfe;
use crate::nfe::evento::{
    ResultadoEvento, ResultadoInutilizacao, interpretar_ret_evento, interpretar_ret_inut,
};
use crate::transport::{ErroEnvio, Requisicao, Resposta};
use crate::types::TpAmb;
use crate::xml::{Documento, Elemento, No, Nome};

/// Executor de uma requisição HTTP.
pub use crate::nfse::Executor;

const PROTOCOLO_DIVERGENTE: &str = "protocolo com chave divergente da operação";
const CONSULTA_INCOERENTE: &str = "protocolo incoerente com a consulta";
const CONSULTA_OUTRA_CHAVE: &str = "chave da consulta divergente da operação";
const CONSULTA_OUTRO_AMBIENTE: &str = "ambiente da consulta divergente da operação";
const CONSULTA_EVENTO_INCOERENTE: &str = "evento da consulta incoerente com a nota";

/// Contingência da NF-e.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contingencia {
    /// Emissão normal.
    Normal,
    /// SVC-AN.
    SvcAn,
    /// SVC-RS.
    SvcRs,
}

/// Protocolo de autorização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protocolo {
    /// Chave.
    pub chave: String,
    /// Número do protocolo.
    pub numero: String,
    /// XML autorizado (`nfeProc`).
    pub xml: String,
    /// XML do `protNFe` recebido.
    protnfe: String,
}

impl Protocolo {
    /// XML do `protNFe` recebido.
    #[must_use]
    pub fn protnfe(&self) -> &str {
        &self.protnfe
    }

    /// Monta o `nfeProc` com o XML assinado que foi enviado.
    #[allow(dead_code)]
    pub(crate) fn nfe_proc(&self, xml_assinado: &str) -> Result<String, ErroNfe> {
        let documento = Documento::parse(self.protnfe.as_bytes())?;
        montar_nfe_proc(xml_assinado, documento.raiz())
    }
}

/// Denegação de uso da NF-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denegacao {
    /// Chave informada pelo `infProt`, quando houver.
    pub chave: Option<String>,
    /// Número do protocolo, quando houver.
    pub numero: Option<String>,
    /// Código SEFAZ do `infProt`.
    pub codigo: String,
    /// Motivo do `infProt`.
    pub motivo: String,
}

/// Resultado da autorização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoAutorizacao {
    /// Autorizada pelo protocolo.
    Autorizada(Protocolo),
    /// Denegada pelo protocolo.
    Denegada(Denegacao),
    /// Lote recebido; consultar recibo.
    Recibo(String),
    /// Lote sem resultado conclusivo; reconciliar pela consulta de protocolo.
    Desconhecida {
        /// Código SEFAZ do lote.
        codigo: String,
        /// Motivo.
        motivo: String,
    },
    /// Rejeitada.
    Rejeitada {
        /// Código SEFAZ.
        codigo: String,
        /// Motivo.
        motivo: String,
    },
}

/// Situação devolvida pela consulta avulsa.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SituacaoConsulta {
    /// Autorização confirmada pelo protocolo.
    Autorizada,
    /// Denegação confirmada pelo protocolo.
    Denegada,
    /// Cancelamento confirmado.
    Cancelada,
    /// NF-e não encontrada.
    NaoEncontrada,
    /// Sem resultado conclusivo ou protocolo incoerente.
    Desconhecida,
}

impl SituacaoConsulta {
    /// Texto estável da situação.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Autorizada => "autorizada",
            Self::Denegada => "denegada",
            Self::Cancelada => "cancelada",
            Self::NaoEncontrada => "nao_encontrada",
            Self::Desconhecida => "desconhecida",
        }
    }
}

/// Resultado da consulta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoConsulta {
    /// Chave consultada.
    pub chave_pedida: String,
    /// Chave devolvida pelo `infProt`, quando presente e não vazia.
    ///
    /// Campo diagnóstico bruto: pode ser preenchido mesmo quando diverge de
    /// `chave_pedida`, caso em que `protocolo` fica `None` e `estado` fica
    /// `SituacaoConsulta::Desconhecida`.
    pub chave_recebida: Option<String>,
    /// Código cStat lido.
    pub codigo: String,
    /// Motivo.
    pub motivo: String,
    /// Protocolo somente quando coerente com a chave pedida e o cStat externo.
    pub protocolo: Option<Protocolo>,
    /// Situação resultante da leitura.
    pub estado: SituacaoConsulta,
    /// Indica se a resposta trouxe `protNFe`, mesmo incoerente.
    pub tem_prot_nfe: bool,
}

/// Cliente SOAP da NF-e.
pub struct ClienteNfe<'a> {
    ambiente: TpAmb,
    uf: Uf,
    contingencia: Contingencia,
    executor: &'a dyn Executor,
}

impl<'a> ClienteNfe<'a> {
    pub(crate) fn codigo_resultado_incerto_nfe(codigo: &str) -> bool {
        matches!(codigo, "108" | "109" | "656" | "999")
    }

    /// Cria o cliente.
    pub fn novo(
        ambiente: TpAmb,
        uf: Uf,
        contingencia: Contingencia,
        executor: &'a dyn Executor,
    ) -> Self {
        Self {
            ambiente,
            uf,
            contingencia,
            executor,
        }
    }

    /// Envia uma NF-e assinada com `indSinc=1`.
    pub fn autorizar_xml(&self, xml_assinado: &str) -> Result<ResultadoAutorizacao, ErroNfe> {
        let xml_assinado = sem_declaracao_xml(xml_assinado);
        let envelope = format!(
            "<enviNFe xmlns=\"{}\" versao=\"4.00\"><idLote>1</idLote><indSinc>1</indSinc>{}</enviNFe>",
            crate::nfe::modelo::NS_NFE,
            xml_assinado
        );
        let resposta = self.soap(ServicoNfe::Autorizacao, &envelope)?;
        let documento = Documento::parse(&resposta.corpo)?;
        let ret = procurar(&documento, "retEnviNFe")
            .ok_or_else(|| ErroNfe::Resposta("retEnviNFe ausente".to_owned()))?;
        let codigo = texto(ret, "cStat").unwrap_or_default();
        let motivo = texto(ret, "xMotivo").unwrap_or_default();
        if codigo == "104" {
            return resultado_do_protocolo(ret, xml_assinado, &codigo);
        }
        if let Some(resultado) = protocolo_incoerente_do_lote(ret, xml_assinado, &codigo)? {
            return Ok(resultado);
        }
        if Self::codigo_resultado_incerto_nfe(&codigo) {
            return Ok(ResultadoAutorizacao::Desconhecida { codigo, motivo });
        }
        match codigo.as_str() {
            "103" => {
                let recibo = ret
                    .primeiro_filho("infRec")
                    .and_then(|inf| texto(inf, "nRec"))
                    .unwrap_or_default();
                Ok(ResultadoAutorizacao::Recibo(recibo))
            }
            _ => Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo }),
        }
    }

    /// Consulta o resultado de um lote pelo recibo.
    ///
    /// Recebe a NF-e assinada que foi enviada para montar o `nfeProc`; sem ela
    /// uma autorização não é reportada.
    pub fn consultar_recibo(
        &self,
        recibo: &str,
        xml_assinado: &str,
    ) -> Result<ResultadoAutorizacao, ErroNfe> {
        let recibo = recibo.trim();
        if recibo.is_empty() || recibo.len() > 15 || !recibo.bytes().all(|b| b.is_ascii_digit()) {
            return Err(ErroNfe::campo(
                "recibo",
                format!("esperado de 1 a 15 dígitos numéricos: {recibo:?}"),
            ));
        }
        let consulta = format!(
            "<consReciNFe xmlns=\"{}\" versao=\"4.00\"><tpAmb>{}</tpAmb><nRec>{recibo}</nRec></consReciNFe>",
            crate::nfe::modelo::NS_NFE,
            self.ambiente.codigo()
        );
        let resposta = self.soap(ServicoNfe::RetAutorizacao, &consulta)?;
        let documento = Documento::parse(&resposta.corpo)?;
        let ret = procurar(&documento, "retConsReciNFe")
            .ok_or_else(|| ErroNfe::Resposta("retConsReciNFe ausente".to_owned()))?;
        let codigo = texto(ret, "cStat").unwrap_or_default();
        let motivo = texto(ret, "xMotivo").unwrap_or_default();
        if codigo == "104" {
            return resultado_do_protocolo(ret, xml_assinado, &codigo);
        }
        if let Some(resultado) = protocolo_incoerente_do_lote(ret, xml_assinado, &codigo)? {
            return Ok(resultado);
        }
        if matches!(codigo.as_str(), "105" | "106") {
            return Ok(ResultadoAutorizacao::Recibo(recibo.to_owned()));
        }
        Ok(ResultadoAutorizacao::Desconhecida { codigo, motivo })
    }

    /// Consulta a situação da NF-e pela chave.
    pub fn consultar(&self, chave: &str) -> Result<ResultadoConsulta, ErroNfe> {
        let chave = chave.trim();
        if chave.len() != 44
            || !chave
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_uppercase())
        {
            return Err(ErroNfe::campo(
                "chNFe",
                format!("esperado 44 posições alfanuméricas: {chave:?}"),
            ));
        }
        let consulta = format!(
            "<consSitNFe xmlns=\"{}\" versao=\"4.00\"><tpAmb>{}</tpAmb><xServ>CONSULTAR</xServ><chNFe>{chave}</chNFe></consSitNFe>",
            crate::nfe::modelo::NS_NFE,
            self.ambiente.codigo()
        );
        let resposta = self.soap(ServicoNfe::ConsultaProtocolo, &consulta)?;
        let documento = Documento::parse(&resposta.corpo)?;
        let ret = procurar(&documento, "retConsSitNFe")
            .ok_or_else(|| ErroNfe::Resposta("retConsSitNFe ausente".to_owned()))?;
        let codigo = texto(ret, "cStat").unwrap_or_default();
        let motivo_externo = texto(ret, "xMotivo").unwrap_or_default();
        let chave_externa = texto(ret, "chNFe");
        let ambiente_externo = texto(ret, "tpAmb");
        let ambiente_pedido = self.ambiente.codigo().to_string();
        let chave_externa_divergente = chave_externa.as_deref().is_some_and(|valor| valor != chave);
        let ambiente_externo_divergente = ambiente_externo
            .as_deref()
            .is_some_and(|valor| valor != ambiente_pedido);
        let prot = ret.primeiro_filho("protNFe");
        let tem_prot_nfe = prot.is_some();
        let inf = prot.and_then(|prot| prot.primeiro_filho("infProt"));
        let chave_recebida = inf.and_then(|inf| texto(inf, "chNFe"));
        let cstat_protocolo = inf.and_then(|inf| texto(inf, "cStat"));
        let chave_coerente = chave_recebida.as_deref() == Some(chave);
        let interno_ok = codigo_cancelamento(&codigo)
            || cstat_protocolo
                .as_deref()
                .is_some_and(|interno| protocolo_compativel(&codigo, interno));
        let protocolo_incoerente = tem_prot_nfe && !(chave_coerente && interno_ok);
        let evento_invalido = codigo_cancelamento(&codigo)
            && evento_consulta_invalido(&documento, chave, self.ambiente);
        let incoerente = protocolo_incoerente
            || chave_externa_divergente
            || ambiente_externo_divergente
            || evento_invalido;
        let protocolo = match (incoerente, prot, inf) {
            (false, Some(prot), Some(inf)) => {
                let numero = texto(inf, "nProt").unwrap_or_default();
                Some(Protocolo {
                    chave: chave_recebida.clone().unwrap_or_default(),
                    numero,
                    xml: String::new(),
                    protnfe: Documento::new(prot.clone()).to_xml()?,
                })
            }
            _ => None,
        };
        let motivo = if !incoerente {
            motivo_externo
        } else if protocolo_incoerente && !chave_coerente {
            PROTOCOLO_DIVERGENTE.to_owned()
        } else if chave_externa_divergente {
            CONSULTA_OUTRA_CHAVE.to_owned()
        } else if ambiente_externo_divergente {
            CONSULTA_OUTRO_AMBIENTE.to_owned()
        } else if evento_invalido {
            CONSULTA_EVENTO_INCOERENTE.to_owned()
        } else {
            CONSULTA_INCOERENTE.to_owned()
        };
        let estado = if incoerente {
            SituacaoConsulta::Desconhecida
        } else if tem_prot_nfe {
            estado_do_cstat(&codigo)
        } else {
            estado_sem_protocolo(&codigo)
        };
        Ok(ResultadoConsulta {
            chave_pedida: chave.to_owned(),
            chave_recebida,
            codigo,
            motivo,
            protocolo,
            estado,
            tem_prot_nfe,
        })
    }

    /// Envia um `envEvento` já montado e assinado.
    pub fn enviar_evento(&self, env_evento: &str) -> Result<ResultadoEvento, ErroNfe> {
        let resposta = self.soap(ServicoNfe::RecepcaoEvento, env_evento)?;
        interpretar_ret_evento(&resposta.corpo)
    }

    /// Envia uma inutilização já assinada.
    pub fn enviar_inutilizacao(&self, inut: &str) -> Result<ResultadoInutilizacao, ErroNfe> {
        let resposta = self.soap(ServicoNfe::Inutilizacao, inut)?;
        interpretar_ret_inut(&resposta.corpo)
    }

    fn soap(&self, servico: ServicoNfe, conteudo: &str) -> Result<Resposta, ErroNfe> {
        let (acao, namespace) = acao(servico);
        let mut consulta = ConsultaNfe::new(self.uf, servico, self.ambiente);
        if let Some(contingencia) = self.contingencia_endpoint() {
            consulta = consulta.em_contingencia(contingencia);
        }
        let url = resolver_nfe(&consulta)?.url;
        let conteudo = sem_declaracao_xml(conteudo);
        let corpo = format!("<nfeDadosMsg xmlns=\"{namespace}\">{conteudo}</nfeDadosMsg>");
        let requisicao = Requisicao::post_soap12(url, acao, &corpo)?;
        let resposta = match self.executor.executar(&requisicao) {
            Ok(resposta) => resposta,
            Err(ErroEnvio::AntesDoEnvio(erro)) => return Err(ErroNfe::AntesDoEnvio(erro)),
            Err(ErroEnvio::ResultadoDesconhecido(erro)) => {
                return Err(ErroNfe::ResultadoDesconhecido(erro));
            }
        };
        if resposta.status != 200 {
            return Err(ErroNfe::Http {
                status: resposta.status,
                corpo: String::from_utf8_lossy(&resposta.corpo)
                    .chars()
                    .take(512)
                    .collect(),
            });
        }
        Ok(resposta)
    }

    fn contingencia_endpoint(&self) -> Option<crate::endpoints::Contingencia> {
        match self.contingencia {
            Contingencia::Normal => None,
            Contingencia::SvcAn => Some(crate::endpoints::Contingencia::SvcAn),
            Contingencia::SvcRs => Some(crate::endpoints::Contingencia::SvcRs),
        }
    }
}

fn sem_bom_e_espacos_iniciais(xml: &str) -> &str {
    xml.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
}

fn sem_declaracao_xml(xml: &str) -> &str {
    let xml = sem_bom_e_espacos_iniciais(xml).trim_end();
    let Some(resto) = xml.strip_prefix("<?xml") else {
        return xml;
    };
    if !resto.starts_with(char::is_whitespace) {
        return xml;
    }
    let Some(fim) = resto.find("?>") else {
        return xml;
    };
    sem_bom_e_espacos_iniciais(&resto[fim + 2..])
}

fn acao(servico: ServicoNfe) -> (&'static str, &'static str) {
    match servico {
        ServicoNfe::Autorizacao => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeAutorizacao4/nfeAutorizacaoLote",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeAutorizacao4",
        ),
        ServicoNfe::RetAutorizacao => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRetAutorizacao4/nfeRetAutorizacaoLote",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRetAutorizacao4",
        ),
        ServicoNfe::ConsultaProtocolo => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4/nfeConsultaNF",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4",
        ),
        ServicoNfe::StatusServico => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeStatusServico4/nfeStatusServicoNF",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeStatusServico4",
        ),
        ServicoNfe::Inutilizacao => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeInutilizacao4/nfeInutilizacaoNF",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeInutilizacao4",
        ),
        ServicoNfe::RecepcaoEvento => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4/nfeRecepcaoEvento",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4",
        ),
        ServicoNfe::ConsultaCadastro => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/CadConsultaCadastro4/consultaCadastro",
            "http://www.portalfiscal.inf.br/nfe/wsdl/CadConsultaCadastro4",
        ),
        ServicoNfe::DistribuicaoDfe => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistribuicaoDFe",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe",
        ),
    }
}

fn procurar<'a>(documento: &'a Documento, local: &str) -> Option<&'a Elemento> {
    documento
        .caminhos_por_local(local)
        .first()
        .and_then(|caminho| documento.elemento_em(caminho))
}

fn texto(elemento: &Elemento, local: &str) -> Option<String> {
    elemento
        .primeiro_filho(local)
        .map(Elemento::texto)
        .filter(|valor| !valor.is_empty())
}

fn protocolo_incoerente_do_lote(
    ret: &Elemento,
    xml_assinado: &str,
    codigo_externo: &str,
) -> Result<Option<ResultadoAutorizacao>, ErroNfe> {
    let Some(prot) = ret.primeiro_filho("protNFe") else {
        return Ok(None);
    };
    let Some(inf) = prot.primeiro_filho("infProt") else {
        return Ok(Some(ResultadoAutorizacao::Desconhecida {
            codigo: codigo_externo.to_owned(),
            motivo: "protNFe sem infProt".to_owned(),
        }));
    };
    let chave = texto(inf, "chNFe").unwrap_or_default();
    let chave_xml = chave_do_xml_assinado(xml_assinado)?;
    if chave != chave_xml {
        return Ok(Some(ResultadoAutorizacao::Desconhecida {
            codigo: codigo_externo.to_owned(),
            motivo: PROTOCOLO_DIVERGENTE.to_owned(),
        }));
    }
    Ok(None)
}

fn resultado_do_protocolo(
    ret: &Elemento,
    xml_assinado: &str,
    codigo_externo: &str,
) -> Result<ResultadoAutorizacao, ErroNfe> {
    let Some(prot) = ret.primeiro_filho("protNFe") else {
        return Err(ErroNfe::Resposta("protNFe ausente".to_owned()));
    };
    let Some(inf) = prot.primeiro_filho("infProt") else {
        return Ok(ResultadoAutorizacao::Desconhecida {
            codigo: codigo_externo.to_owned(),
            motivo: "protNFe sem infProt".to_owned(),
        });
    };
    let chave = texto(inf, "chNFe").unwrap_or_default();
    if xml_assinado.trim().is_empty() {
        let codigo = texto(inf, "cStat");
        if matches!(codigo.as_deref(), Some("100" | "150")) {
            return Err(ErroNfe::Resposta(
                "NF-e autorizada sem XML assinado".to_owned(),
            ));
        }
    }
    let chave_xml = chave_do_xml_assinado(xml_assinado)?;
    if chave != chave_xml {
        return Ok(ResultadoAutorizacao::Desconhecida {
            codigo: codigo_externo.to_owned(),
            motivo: PROTOCOLO_DIVERGENTE.to_owned(),
        });
    }
    let Some(codigo) = texto(inf, "cStat") else {
        return Err(ErroNfe::Resposta("infProt sem cStat".to_owned()));
    };
    let motivo = texto(inf, "xMotivo").unwrap_or_default();
    let numero = texto(inf, "nProt").unwrap_or_default();
    match codigo.as_str() {
        "100" | "150" => {
            let xml = montar_nfe_proc(xml_assinado, prot)?;
            let protnfe = Documento::new(prot.clone()).to_xml()?;
            Ok(ResultadoAutorizacao::Autorizada(Protocolo {
                chave,
                numero,
                xml,
                protnfe,
            }))
        }
        "110" | "301" | "302" => Ok(ResultadoAutorizacao::Denegada(Denegacao {
            chave: Some(chave).filter(|valor| !valor.is_empty()),
            numero: Some(numero).filter(|valor| !valor.is_empty()),
            codigo,
            motivo,
        })),
        _ => Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo }),
    }
}

fn chave_do_xml_assinado(xml_assinado: &str) -> Result<String, ErroNfe> {
    let documento = Documento::parse(xml_assinado.as_bytes())?;
    let inf = procurar(&documento, "infNFe")
        .ok_or_else(|| ErroNfe::Resposta("infNFe ausente".to_owned()))?;
    let id = inf
        .atributo("Id")
        .ok_or_else(|| ErroNfe::Resposta("infNFe sem Id".to_owned()))?;
    Ok(id.strip_prefix("NFe").unwrap_or(id).to_owned())
}

fn protocolo_compativel(cstat_externo: &str, cstat_interno: &str) -> bool {
    match cstat_externo {
        "100" | "150" => matches!(cstat_interno, "100" | "150"),
        "110" | "301" | "302" => matches!(cstat_interno, "110" | "301" | "302"),
        "217" => false,
        _ => true,
    }
}

fn codigo_cancelamento(cstat: &str) -> bool {
    matches!(cstat, "101" | "135" | "151" | "155")
}

fn estado_do_cstat(cstat: &str) -> SituacaoConsulta {
    if codigo_cancelamento(cstat) {
        return SituacaoConsulta::Cancelada;
    }
    match cstat {
        "100" | "150" => SituacaoConsulta::Autorizada,
        "110" | "301" | "302" => SituacaoConsulta::Denegada,
        _ => SituacaoConsulta::Desconhecida,
    }
}

fn estado_sem_protocolo(cstat: &str) -> SituacaoConsulta {
    if codigo_cancelamento(cstat) {
        return SituacaoConsulta::Cancelada;
    }
    match cstat {
        "217" => SituacaoConsulta::NaoEncontrada,
        _ => SituacaoConsulta::Desconhecida,
    }
}

fn evento_consulta_invalido(documento: &Documento, chave: &str, ambiente: TpAmb) -> bool {
    let caminhos = documento.caminhos_por_local("procEventoNFe");
    if caminhos.is_empty() {
        return false;
    }
    !caminhos
        .into_iter()
        .filter_map(|caminho| documento.elemento_em(&caminho))
        .any(|proc| proc_evento_cancela_proprio(proc, chave, ambiente))
}

fn proc_evento_cancela_proprio(proc: &Elemento, chave: &str, ambiente: TpAmb) -> bool {
    let Some(ret) = proc.primeiro_filho("retEvento") else {
        return false;
    };
    let Some(inf_ret) = ret.primeiro_filho("infEvento") else {
        return false;
    };
    matches!(
        texto(inf_ret, "cStat").as_deref(),
        Some("135" | "136" | "155")
    ) && texto(inf_ret, "tpEvento").as_deref() == Some("110111")
        && texto(inf_ret, "chNFe").as_deref() == Some(chave)
        && !ambiente_evento_divergente(inf_ret, ambiente)
}

fn ambiente_evento_divergente(inf: &Elemento, ambiente: TpAmb) -> bool {
    texto(inf, "tpAmb").is_some_and(|valor| valor != ambiente.codigo().to_string())
}

fn montar_nfe_proc(xml_assinado: &str, prot: &Elemento) -> Result<String, ErroNfe> {
    let original = Documento::parse(xml_assinado.as_bytes())?;
    let raiz = Elemento::new(Nome::new("nfeProc"))
        .com_namespace(None, crate::nfe::modelo::NS_NFE)
        .com_atributo_texto("versao", "4.00")
        .com_filho(No::Elemento(original.raiz().clone()))
        .com_filho(No::Elemento(prot.clone()));
    Ok(Documento::new(raiz).to_xml()?)
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn acao_definida_para_os_oito_servicos() {
        for (servico, acao_esperada, namespace_esperado) in [
            (
                ServicoNfe::Autorizacao,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeAutorizacao4/nfeAutorizacaoLote",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeAutorizacao4",
            ),
            (
                ServicoNfe::RetAutorizacao,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRetAutorizacao4/nfeRetAutorizacaoLote",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRetAutorizacao4",
            ),
            (
                ServicoNfe::ConsultaProtocolo,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4/nfeConsultaNF",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeConsultaProtocolo4",
            ),
            (
                ServicoNfe::StatusServico,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeStatusServico4/nfeStatusServicoNF",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeStatusServico4",
            ),
            (
                ServicoNfe::Inutilizacao,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeInutilizacao4/nfeInutilizacaoNF",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeInutilizacao4",
            ),
            (
                ServicoNfe::RecepcaoEvento,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4/nfeRecepcaoEvento",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4",
            ),
            (
                ServicoNfe::ConsultaCadastro,
                "http://www.portalfiscal.inf.br/nfe/wsdl/CadConsultaCadastro4/consultaCadastro",
                "http://www.portalfiscal.inf.br/nfe/wsdl/CadConsultaCadastro4",
            ),
            (
                ServicoNfe::DistribuicaoDfe,
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe/nfeDistribuicaoDFe",
                "http://www.portalfiscal.inf.br/nfe/wsdl/NFeDistribuicaoDFe",
            ),
        ] {
            let (acao, namespace) = acao(servico);
            assert_eq!(acao, acao_esperada, "{servico:?}");
            assert_eq!(namespace, namespace_esperado, "{servico:?}");
        }
    }
}
