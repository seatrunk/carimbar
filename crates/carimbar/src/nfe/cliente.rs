//! Cliente SOAP 1.2 da NF-e: autorização, recibo e consulta.

use crate::endpoints::{ConsultaNfe, ServicoNfe, Uf, resolver_nfe};
use crate::nfe::erro::ErroNfe;
use crate::transport::{ErroEnvio, Requisicao, Resposta};
use crate::types::TpAmb;
use crate::xml::{Documento, Elemento, No, Nome};

/// Executor de uma requisição HTTP.
pub use crate::nfse::Executor;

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
}

/// Resultado da autorização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoAutorizacao {
    /// Autorizada.
    Autorizada(Protocolo),
    /// Denegada.
    Denegada {
        /// Chave.
        chave: String,
        /// Código SEFAZ.
        codigo: String,
        /// Motivo.
        motivo: String,
        /// Número do protocolo, quando houver.
        protocolo: Option<String>,
    },
    /// Lote recebido; consultar recibo.
    Recibo(String),
    /// Rejeitada.
    Rejeitada {
        /// Código SEFAZ.
        codigo: String,
        /// Motivo.
        motivo: String,
    },
}

/// Resultado da consulta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoConsulta {
    /// Código.
    pub codigo: String,
    /// Motivo.
    pub motivo: String,
    /// Protocolo, quando houver.
    pub protocolo: Option<Protocolo>,
    /// `protNFe` bruto da resposta, para montar o `nfeProc`.
    pub(crate) prot_nfe: Option<String>,
}

/// Resultado da inutilização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultadoInutilizacao {
    /// Código.
    pub codigo: String,
    /// Motivo.
    pub motivo: String,
    /// Protocolo.
    pub protocolo: Option<String>,
}

/// Cliente SOAP da NF-e.
pub struct ClienteNfe<'a> {
    ambiente: TpAmb,
    uf: Uf,
    contingencia: Contingencia,
    executor: &'a dyn Executor,
}

impl<'a> ClienteNfe<'a> {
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
        let envelope = format!(
            "<enviNFe xmlns=\"{}\" versao=\"4.00\"><idLote>1</idLote><indSinc>1</indSinc>{}</enviNFe>",
            crate::nfe::modelo::NS_NFE,
            xml_assinado.trim()
        );
        let resposta = self.soap(ServicoNfe::Autorizacao, &envelope)?;
        let documento = Documento::parse(&resposta.corpo)?;
        let ret = procurar(&documento, "retEnviNFe")
            .ok_or_else(|| ErroNfe::Resposta("retEnviNFe ausente".to_owned()))?;
        let codigo = texto(ret, "cStat").unwrap_or_default();
        let motivo = texto(ret, "xMotivo").unwrap_or_default();
        match codigo.as_str() {
            "103" => {
                let recibo = ret
                    .primeiro_filho("infRec")
                    .and_then(|inf| texto(inf, "nRec"))
                    .unwrap_or_default();
                Ok(ResultadoAutorizacao::Recibo(recibo))
            }
            "104" => interpretar_protocolo(xml_assinado, ret),
            _ => Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo }),
        }
    }

    /// Consulta o resultado de um lote pelo recibo, com a NF-e assinada enviada.
    pub fn consultar_recibo(
        &self,
        recibo: &str,
        xml_assinado: &str,
    ) -> Result<ResultadoAutorizacao, ErroNfe> {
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
            return interpretar_protocolo(xml_assinado, ret);
        }
        if matches!(codigo.as_str(), "105" | "106") {
            return Ok(ResultadoAutorizacao::Recibo(recibo.to_owned()));
        }
        Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo })
    }

    /// Consulta a situação da NF-e pela chave.
    pub fn consultar(&self, chave: &str) -> Result<ResultadoConsulta, ErroNfe> {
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
        let motivo = texto(ret, "xMotivo").unwrap_or_default();
        let protocolo = protocolo_da_consulta(ret)?;
        let prot_nfe = prot_nfe_de(ret)?;
        Ok(ResultadoConsulta {
            codigo,
            motivo,
            protocolo,
            prot_nfe,
        })
    }

    /// Envia um `envEvento` já montado e assinado.
    pub fn enviar_evento(
        &self,
        env_evento: &str,
    ) -> Result<crate::nfe::evento::ResultadoEvento, ErroNfe> {
        let resposta = self.soap(ServicoNfe::RecepcaoEvento, env_evento)?;
        crate::nfe::evento::interpretar_ret_evento(&resposta.corpo)
    }

    /// Envia uma inutilização já assinada.
    pub fn enviar_inutilizacao(&self, inut: &str) -> Result<ResultadoInutilizacao, ErroNfe> {
        let resposta = self.soap(ServicoNfe::Inutilizacao, inut)?;
        let documento = Documento::parse(&resposta.corpo)?;
        let ret = procurar(&documento, "retInutNFe")
            .ok_or_else(|| ErroNfe::Resposta("retInutNFe ausente".to_owned()))?;
        let inf = ret.primeiro_filho("infInut").unwrap_or(ret);
        let codigo = texto(inf, "cStat").unwrap_or_default();
        let motivo = texto(inf, "xMotivo").unwrap_or_default();
        let protocolo = texto(inf, "nProt");
        Ok(ResultadoInutilizacao {
            codigo,
            motivo,
            protocolo,
        })
    }

    fn soap(&self, servico: ServicoNfe, conteudo: &str) -> Result<Resposta, ErroNfe> {
        let (acao, namespace) = acao(servico);
        let mut consulta = ConsultaNfe::new(self.uf, servico, self.ambiente);
        if let Some(contingencia) = self.contingencia_endpoint() {
            consulta = consulta.em_contingencia(contingencia);
        }
        let url = resolver_nfe(&consulta)?.url;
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
        ServicoNfe::RecepcaoEvento => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4/nfeRecepcaoEvento",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeRecepcaoEvento4",
        ),
        ServicoNfe::Inutilizacao => (
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeInutilizacao4/nfeInutilizacaoNF",
            "http://www.portalfiscal.inf.br/nfe/wsdl/NFeInutilizacao4",
        ),
        _ => ("", ""),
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

fn protocolo_da_consulta(ret: &Elemento) -> Result<Option<Protocolo>, ErroNfe> {
    let Some(prot) = ret.primeiro_filho("protNFe") else {
        return Ok(None);
    };
    let inf = prot
        .primeiro_filho("infProt")
        .ok_or_else(|| ErroNfe::Resposta("protNFe sem infProt".to_owned()))?;
    Ok(Some(Protocolo {
        chave: texto(inf, "chNFe").unwrap_or_default(),
        numero: texto(inf, "nProt").unwrap_or_default(),
        xml: String::new(),
    }))
}

fn prot_nfe_de(ret: &Elemento) -> Result<Option<String>, ErroNfe> {
    ret.primeiro_filho("protNFe")
        .map(|prot| Documento::new(prot.clone()).to_xml().map_err(ErroNfe::from))
        .transpose()
}

fn interpretar_protocolo(
    xml_assinado: &str,
    ret: &Elemento,
) -> Result<ResultadoAutorizacao, ErroNfe> {
    let prot = ret
        .primeiro_filho("protNFe")
        .ok_or_else(|| ErroNfe::Resposta("protNFe ausente".to_owned()))?;
    let inf = prot
        .primeiro_filho("infProt")
        .ok_or_else(|| ErroNfe::Resposta("protNFe sem infProt".to_owned()))?;
    let codigo = texto(inf, "cStat")
        .ok_or_else(|| ErroNfe::Resposta("infProt sem cStat".to_owned()))?;
    let motivo = texto(inf, "xMotivo").unwrap_or_default();
    let chave = texto(inf, "chNFe").unwrap_or_default();
    let numero = texto(inf, "nProt");
    match codigo.as_str() {
        "100" | "150" => {
            let prot_xml = Documento::new(prot.clone()).to_xml()?;
            let xml = montar_nfe_proc(xml_assinado, &prot_xml)?;
            Ok(ResultadoAutorizacao::Autorizada(Protocolo {
                chave,
                numero: numero.unwrap_or_default(),
                xml,
            }))
        }
        "110" | "301" | "302" => Ok(ResultadoAutorizacao::Denegada {
            chave,
            codigo,
            motivo,
            protocolo: numero,
        }),
        _ => Ok(ResultadoAutorizacao::Rejeitada { codigo, motivo }),
    }
}

pub(crate) fn montar_nfe_proc(xml_assinado: &str, prot_nfe: &str) -> Result<String, ErroNfe> {
    if xml_assinado.trim().is_empty() {
        return Err(ErroNfe::Resposta("autorização sem XML assinado".to_owned()));
    }
    let original = Documento::parse(xml_assinado.as_bytes())?;
    let prot = Documento::parse(prot_nfe.as_bytes())?;
    let raiz = Elemento::new(Nome::new("nfeProc"))
        .com_namespace(None, crate::nfe::modelo::NS_NFE)
        .com_atributo_texto("versao", "4.00")
        .com_filho(No::Elemento(original.raiz().clone()))
        .com_filho(No::Elemento(prot.raiz().clone()));
    Ok(Documento::new(raiz).to_xml()?)
}
