//! Eventos de cancelamento/CC-e e inutilização da NF-e.

use crate::endpoints::Uf;
use crate::nfe::erro::ErroNfe;
use crate::types::{Cnpj, TpAmb};
use crate::xml::{Documento, Elemento};
#[cfg(feature = "nfe-sha1")]
use crate::xml::{No, Nome};

/// Código do evento de cancelamento.
#[cfg(feature = "nfe-sha1")]
const TP_EVENTO_CANCELAMENTO: u32 = 110111;

/// Código do evento de carta de correção.
#[cfg(feature = "nfe-sha1")]
const TP_EVENTO_CCE: u32 = 110110;

/// Modelo da NF-e usado no `Id` da inutilização.
#[cfg(feature = "nfe-sha1")]
const MODELO_NFE: u32 = 55;

/// Evento de cancelamento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoCancelamento {
    /// Ambiente.
    pub ambiente: TpAmb,
    /// UF.
    pub uf: Uf,
    /// CNPJ do autor.
    pub cnpj: Cnpj,
    /// Chave da NF-e.
    pub chave: String,
    /// Protocolo de autorização.
    pub protocolo: String,
    /// Data/hora do evento.
    pub dh_evento: String,
    /// Justificativa (15 a 255 caracteres).
    pub justificativa: String,
    /// Sequencial do evento.
    pub n_seq_evento: u8,
}

/// Evento de carta de correção.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventoCce {
    /// Ambiente.
    pub ambiente: TpAmb,
    /// UF.
    pub uf: Uf,
    /// CNPJ do autor.
    pub cnpj: Cnpj,
    /// Chave da NF-e.
    pub chave: String,
    /// Data/hora do evento.
    pub dh_evento: String,
    /// Correção.
    pub correcao: String,
    /// Sequencial do evento.
    pub n_seq_evento: u8,
}

/// Inutilização de numeração.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Inutilizacao {
    /// Ambiente.
    pub ambiente: TpAmb,
    /// UF.
    pub uf: Uf,
    /// CNPJ.
    pub cnpj: Cnpj,
    /// Ano (2 dígitos).
    pub ano: u8,
    /// Série.
    pub serie: u32,
    /// Número inicial.
    pub numero_inicial: u64,
    /// Número final.
    pub numero_final: u64,
    /// Justificativa (15 a 255 caracteres).
    pub justificativa: String,
}

#[cfg(feature = "nfe-sha1")]
impl EventoCancelamento {
    /// Valida os campos obrigatórios antes de persistir a operação.
    #[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
    pub(crate) fn validar(&self) -> Result<(), ErroNfe> {
        validar_chave(&self.chave, self.uf)?;
        if self.protocolo.trim().is_empty() {
            return Err(ErroNfe::campo("nProt", "obrigatório"));
        }
        if self.dh_evento.trim().is_empty() {
            return Err(ErroNfe::campo("dhEvento", "obrigatório"));
        }
        validar_texto(&self.justificativa, "xJust", 255)?;
        validar_seq_evento(self.n_seq_evento)?;
        Ok(())
    }

    /// Identificador estável do pedido de evento.
    pub(crate) fn chave_operacao(&self) -> String {
        id_evento(TP_EVENTO_CANCELAMENTO, &self.chave, self.n_seq_evento)
    }

    fn documento(&self) -> Documento {
        let id = self.chave_operacao();
        let inf = el("infEvento")
            .com_atributo_texto("Id", &id)
            .com_filho(No::Elemento(txt("cOrgao", self.uf.codigo())))
            .com_filho(No::Elemento(txt("tpAmb", self.ambiente.codigo())))
            .com_filho(No::Elemento(txt("CNPJ", self.cnpj.as_str())))
            .com_filho(No::Elemento(txt("chNFe", &self.chave)))
            .com_filho(No::Elemento(txt("dhEvento", &self.dh_evento)))
            .com_filho(No::Elemento(txt("tpEvento", TP_EVENTO_CANCELAMENTO)))
            .com_filho(No::Elemento(txt("nSeqEvento", self.n_seq_evento)))
            .com_filho(No::Elemento(txt("verEvento", "1.00")))
            .com_filho(No::Elemento(
                el("detEvento")
                    .com_atributo_texto("versao", "1.00")
                    .com_filho(No::Elemento(txt("descEvento", "Cancelamento")))
                    .com_filho(No::Elemento(txt("nProt", &self.protocolo)))
                    .com_filho(No::Elemento(txt("xJust", &self.justificativa))),
            ));
        let raiz = el("evento")
            .com_namespace(None, crate::nfe::modelo::NS_NFE)
            .com_atributo_texto("versao", "1.00")
            .com_filho(No::Elemento(inf));
        Documento::new(raiz)
    }

    /// Monta o `evento` sem assinatura.
    #[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
    pub(crate) fn para_xml(&self) -> Result<String, ErroNfe> {
        Ok(self.documento().to_xml()?)
    }

    /// Monta o `evento` assinado.
    pub fn assinar(&self, assinante: &dyn crate::dsig::Signer) -> Result<String, ErroNfe> {
        let id = self.chave_operacao();
        assinar_elemento(self.documento(), &id, assinante)
    }

    /// Monta o `envEvento` assinado.
    pub fn env_evento(&self, assinante: &dyn crate::dsig::Signer) -> Result<String, ErroNfe> {
        envelope_evento(&self.assinar(assinante)?)
    }
}

#[cfg(feature = "nfe-sha1")]
impl EventoCce {
    /// Valida os campos obrigatórios antes de persistir a operação.
    #[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
    pub(crate) fn validar(&self) -> Result<(), ErroNfe> {
        validar_chave(&self.chave, self.uf)?;
        if self.dh_evento.trim().is_empty() {
            return Err(ErroNfe::campo("dhEvento", "obrigatório"));
        }
        validar_texto(&self.correcao, "xCorrecao", 1000)?;
        validar_seq_evento(self.n_seq_evento)?;
        Ok(())
    }

    /// Identificador estável do pedido de evento.
    pub(crate) fn chave_operacao(&self) -> String {
        id_evento(TP_EVENTO_CCE, &self.chave, self.n_seq_evento)
    }

    fn documento(&self) -> Documento {
        let id = self.chave_operacao();
        let inf = el("infEvento")
            .com_atributo_texto("Id", &id)
            .com_filho(No::Elemento(txt("cOrgao", self.uf.codigo())))
            .com_filho(No::Elemento(txt("tpAmb", self.ambiente.codigo())))
            .com_filho(No::Elemento(txt("CNPJ", self.cnpj.as_str())))
            .com_filho(No::Elemento(txt("chNFe", &self.chave)))
            .com_filho(No::Elemento(txt("dhEvento", &self.dh_evento)))
            .com_filho(No::Elemento(txt("tpEvento", TP_EVENTO_CCE)))
            .com_filho(No::Elemento(txt("nSeqEvento", self.n_seq_evento)))
            .com_filho(No::Elemento(txt("verEvento", "1.00")))
            .com_filho(No::Elemento(
                el("detEvento")
                    .com_atributo_texto("versao", "1.00")
                    .com_filho(No::Elemento(txt(
                        "descEvento",
                        "Carta de Correcao",
                    )))
                    .com_filho(No::Elemento(txt("xCorrecao", &self.correcao)))
                    .com_filho(No::Elemento(txt(
                        "xCondUso",
                        "A Carta de Correcao e disciplinada pelo paragrafo 1o-A do art. 7o do Convenio S/N, de 15 de dezembro de 1970 e pode ser utilizada para regularizacao de erro ocorrido na emissao de documento fiscal, desde que o erro nao esteja relacionado com: I - as variaveis que determinam o valor do imposto tais como: base de calculo, aliquota, diferenca de preco, quantidade, valor da operacao ou da prestacao; II - a correcao de dados cadastrais que implique mudanca do remetente ou do destinatario; III - a data de emissao ou de saida.",
                    ))),
            ));
        let raiz = el("evento")
            .com_namespace(None, crate::nfe::modelo::NS_NFE)
            .com_atributo_texto("versao", "1.00")
            .com_filho(No::Elemento(inf));
        Documento::new(raiz)
    }

    /// Monta o `evento` sem assinatura.
    #[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
    pub(crate) fn para_xml(&self) -> Result<String, ErroNfe> {
        Ok(self.documento().to_xml()?)
    }

    /// Monta o `evento` assinado.
    pub fn assinar(&self, assinante: &dyn crate::dsig::Signer) -> Result<String, ErroNfe> {
        let id = self.chave_operacao();
        assinar_elemento(self.documento(), &id, assinante)
    }

    /// Monta o `envEvento` assinado.
    pub fn env_evento(&self, assinante: &dyn crate::dsig::Signer) -> Result<String, ErroNfe> {
        envelope_evento(&self.assinar(assinante)?)
    }
}

#[cfg(feature = "nfe-sha1")]
impl Inutilizacao {
    /// Valida os campos obrigatórios antes de persistir a operação.
    #[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
    pub(crate) fn validar(&self) -> Result<(), ErroNfe> {
        if self.ano > 99 {
            return Err(ErroNfe::campo("ano", "fora de 0..=99"));
        }
        if self.serie > 999 {
            return Err(ErroNfe::campo("serie", "fora de 0..=999"));
        }
        if self.numero_inicial == 0 || self.numero_inicial > 999_999_999 {
            return Err(ErroNfe::campo("nNFIni", "fora de 1..=999999999"));
        }
        if self.numero_final == 0 || self.numero_final > 999_999_999 {
            return Err(ErroNfe::campo("nNFFin", "fora de 1..=999999999"));
        }
        if self.numero_inicial > self.numero_final {
            return Err(ErroNfe::campo("nNFIni", "maior que nNFFin"));
        }
        validar_texto(&self.justificativa, "xJust", 255)?;
        Ok(())
    }

    /// Identificador estável do pedido de inutilização.
    pub(crate) fn chave_operacao(&self) -> String {
        id_inutilizacao(
            self.uf,
            self.ano,
            self.cnpj.as_str(),
            self.serie,
            self.numero_inicial,
            self.numero_final,
        )
    }

    fn documento(&self) -> Documento {
        let id = self.chave_operacao();
        let inf = el("infInut")
            .com_atributo_texto("Id", &id)
            .com_filho(No::Elemento(txt("tpAmb", self.ambiente.codigo())))
            .com_filho(No::Elemento(txt("xServ", "INUTILIZAR")))
            .com_filho(No::Elemento(txt("cUF", self.uf.codigo())))
            .com_filho(No::Elemento(txt("ano", format!("{:02}", self.ano))))
            .com_filho(No::Elemento(txt("CNPJ", self.cnpj.as_str())))
            .com_filho(No::Elemento(txt("mod", MODELO_NFE)))
            .com_filho(No::Elemento(txt("serie", self.serie)))
            .com_filho(No::Elemento(txt("nNFIni", self.numero_inicial)))
            .com_filho(No::Elemento(txt("nNFFin", self.numero_final)))
            .com_filho(No::Elemento(txt("xJust", &self.justificativa)));
        let raiz = el("inutNFe")
            .com_namespace(None, crate::nfe::modelo::NS_NFE)
            .com_atributo_texto("versao", "4.00")
            .com_filho(No::Elemento(inf));
        Documento::new(raiz)
    }

    /// Monta o `inutNFe` sem assinatura.
    #[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
    pub(crate) fn para_xml(&self) -> Result<String, ErroNfe> {
        Ok(self.documento().to_xml()?)
    }

    /// Monta o `inutNFe` assinado.
    pub fn assinar(&self, assinante: &dyn crate::dsig::Signer) -> Result<String, ErroNfe> {
        let id = self.chave_operacao();
        assinar_elemento(self.documento(), &id, assinante)
    }
}

#[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
fn validar_seq_evento(n_seq_evento: u8) -> Result<(), ErroNfe> {
    if !(1..=20).contains(&n_seq_evento) {
        return Err(ErroNfe::campo("nSeqEvento", "fora de 1..=20"));
    }
    Ok(())
}

#[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
fn validar_texto(texto: &str, campo: &'static str, maximo: usize) -> Result<(), ErroNfe> {
    let tamanho = texto.chars().count();
    if !(15..=maximo).contains(&tamanho) {
        return Err(ErroNfe::campo(
            campo,
            format!("tamanho {tamanho} fora de 15..={maximo}"),
        ));
    }
    Ok(())
}

#[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
fn validar_chave(chave: &str, uf: Uf) -> Result<(), ErroNfe> {
    if chave.len() != 44 {
        return Err(ErroNfe::campo("chNFe", "deve ter 44 posições"));
    }
    let chave = crate::types::ChaveAcesso::parse(chave)?;
    if chave.modelo() != Some(crate::types::ModeloDocumento::NFe) {
        return Err(ErroNfe::campo("chNFe", "modelo deve ser NF-e"));
    }
    if chave.c_uf() != uf.codigo() {
        return Err(ErroNfe::campo("cOrgao", "UF diverge da chave"));
    }
    Ok(())
}

/// Monta o `Id` de `infEvento`: `ID` + `tpEvento` + `chNFe` + `nSeqEvento`.
#[cfg(feature = "nfe-sha1")]
fn id_evento(tp_evento: u32, chave: &str, n_seq_evento: u8) -> String {
    format!("ID{tp_evento:06}{chave}{n_seq_evento:02}")
}

/// Monta o `Id` de `infInut`: `ID` + `cUF` + `ano` + `CNPJ` + `mod` + `serie` +
/// `nNFIni` + `nNFFin`.
#[cfg(feature = "nfe-sha1")]
fn id_inutilizacao(
    uf: Uf,
    ano: u8,
    cnpj: &str,
    serie: u32,
    numero_inicial: u64,
    numero_final: u64,
) -> String {
    format!(
        "ID{}{ano:02}{cnpj}{MODELO_NFE:02}{serie:03}{numero_inicial:09}{numero_final:09}",
        uf.codigo()
    )
}

/// Monta o `envEvento` com o `evento` já assinado como filho.
#[cfg(all(feature = "nfe-sha1", feature = "fachada"))]
pub(crate) fn envelopar_evento(evento: &str) -> Result<String, ErroNfe> {
    envelope_evento(evento)
}

/// Monta o `envEvento` com o `evento` já assinado como filho.
#[cfg(feature = "nfe-sha1")]
fn envelope_evento(evento: &str) -> Result<String, ErroNfe> {
    let assinado = Documento::parse(evento.as_bytes())?;
    let raiz = el("envEvento")
        .com_namespace(None, crate::nfe::modelo::NS_NFE)
        .com_atributo_texto("versao", "1.00")
        .com_filho(No::Elemento(txt("idLote", 1)))
        .com_filho(No::Elemento(assinado.raiz().clone()));
    Ok(Documento::new(raiz).to_xml()?)
}

#[cfg(feature = "nfe-sha1")]
fn assinar_elemento(
    documento: Documento,
    id: &str,
    assinante: &dyn crate::dsig::Signer,
) -> Result<String, ErroNfe> {
    let assinado = crate::dsig::assinar_com_perfil(
        &documento,
        id,
        assinante,
        crate::dsig::PerfilAssinatura::NfeSha1,
    )?;
    Ok(assinado.to_xml()?)
}

/// Resultado do envio de eventos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoEvento {
    /// Evento registrado pela SEFAZ (`cStat` 135, 136 ou 155).
    Registrado {
        /// `cStat` de `retEvento/infEvento`.
        codigo: u16,
        /// XML de retorno recebido.
        xml: String,
    },
    /// Evento rejeitado pela SEFAZ.
    Rejeitado {
        /// `cStat` de `retEvento/infEvento`, ou do lote quando ele não existe.
        codigo: u16,
        /// `xMotivo` correspondente ao código.
        motivo: String,
        /// XML de retorno recebido.
        xml: String,
    },
}

/// Interpreta `retEnvEvento` pelo `cStat` de `retEvento/infEvento`.
pub fn interpretar_ret_evento(corpo: &[u8]) -> Result<ResultadoEvento, ErroNfe> {
    let documento = Documento::parse(corpo)?;
    let ret = procurar(&documento, "retEnvEvento")
        .ok_or_else(|| ErroNfe::Resposta("retEnvEvento ausente".to_owned()))?;
    let xml = String::from_utf8_lossy(corpo).into_owned();
    let inf = ret
        .primeiro_filho("retEvento")
        .and_then(|ret_evento| ret_evento.primeiro_filho("infEvento"));
    let Some(inf) = inf else {
        let codigo = codigo_numerico(texto(ret, "cStat"), "retEnvEvento/cStat")?;
        if codigo == CSTAT_LOTE_PROCESSADO {
            return Err(ErroNfe::Resposta(
                "retEnvEvento processado sem retEvento/infEvento".to_owned(),
            ));
        }
        return Ok(ResultadoEvento::Rejeitado {
            codigo,
            motivo: texto(ret, "xMotivo").unwrap_or_default(),
            xml,
        });
    };
    let codigo = codigo_numerico(texto(inf, "cStat"), "retEvento/infEvento/cStat")?;
    let motivo = texto(inf, "xMotivo").unwrap_or_default();
    if matches!(codigo, 135 | 136 | 155) {
        return Ok(ResultadoEvento::Registrado { codigo, xml });
    }
    Ok(ResultadoEvento::Rejeitado {
        codigo,
        motivo,
        xml,
    })
}

/// Resultado da inutilização.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoInutilizacao {
    /// Numeração inutilizada (`cStat` 102).
    Homologada {
        /// `cStat` de `retInutNFe/infInut`.
        codigo: u16,
        /// `xMotivo` correspondente ao código.
        motivo: String,
        /// `nProt` de homologação, quando o retorno trouxer.
        protocolo: Option<String>,
        /// XML de retorno recebido.
        xml: String,
    },
    /// Inutilização rejeitada.
    Rejeitada {
        /// `cStat` de `retInutNFe/infInut`.
        codigo: u16,
        /// `xMotivo` correspondente ao código.
        motivo: String,
        /// XML de retorno recebido.
        xml: String,
    },
}

/// Interpreta `retInutNFe` pelo `cStat` de `infInut`.
pub fn interpretar_ret_inut(corpo: &[u8]) -> Result<ResultadoInutilizacao, ErroNfe> {
    let documento = Documento::parse(corpo)?;
    let ret = procurar(&documento, "retInutNFe")
        .ok_or_else(|| ErroNfe::Resposta("retInutNFe ausente".to_owned()))?;
    let inf = ret.primeiro_filho("infInut").unwrap_or(ret);
    let codigo = codigo_numerico(texto(inf, "cStat"), "retInutNFe/infInut/cStat")?;
    let motivo = texto(inf, "xMotivo").unwrap_or_default();
    let xml = String::from_utf8_lossy(corpo).into_owned();
    if codigo == CSTAT_INUTILIZACAO_HOMOLOGADA {
        return Ok(ResultadoInutilizacao::Homologada {
            codigo,
            motivo,
            protocolo: texto(inf, "nProt").or_else(|| texto(ret, "nProt")),
            xml,
        });
    }
    Ok(ResultadoInutilizacao::Rejeitada {
        codigo,
        motivo,
        xml,
    })
}

/// `cStat` do lote de eventos quando todos foram processados.
const CSTAT_LOTE_PROCESSADO: u16 = 128;

/// `cStat` da inutilização homologada.
const CSTAT_INUTILIZACAO_HOMOLOGADA: u16 = 102;

fn codigo_numerico(valor: Option<String>, campo: &'static str) -> Result<u16, ErroNfe> {
    let valor = valor.ok_or_else(|| ErroNfe::Resposta(format!("{campo} ausente")))?;
    valor
        .trim()
        .parse()
        .map_err(|_| ErroNfe::Resposta(format!("{campo} inválido: {valor}")))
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

#[cfg(feature = "nfe-sha1")]
fn el(local: &str) -> Elemento {
    Elemento::new(Nome::new(local))
}

#[cfg(feature = "nfe-sha1")]
fn txt(local: &str, valor: impl ToString) -> Elemento {
    el(local).com_texto(valor.to_string())
}

#[cfg(all(test, feature = "nfe-sha1"))]
mod testes {
    use super::*;
    use crate::dsig::{ErroDsig, Signer};
    use crate::types::Cnpj;

    const CHAVE: &str = "35261100000001000136550010000000001123456780";

    struct AssinanteFalso;

    impl Signer for AssinanteFalso {
        fn certificado_der(&self) -> &[u8] {
            &[0x30, 0x82, 0x01, 0x00]
        }
        fn assinar_rsa_sha256(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
            Ok(vec![0x30, 0x31, 0x32, 0x33])
        }
        fn assinar_rsa_sha1_nfe(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
            Ok(vec![0x30, 0x31, 0x32, 0x33])
        }
    }

    fn cnpj() -> Cnpj {
        Cnpj::parse("00000001000136").expect("CNPJ")
    }

    fn cancelamento(n_seq_evento: u8) -> EventoCancelamento {
        EventoCancelamento {
            ambiente: TpAmb::Homologacao,
            uf: Uf::SaoPaulo,
            cnpj: cnpj(),
            chave: CHAVE.to_owned(),
            protocolo: "135260000000001".to_owned(),
            dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
            justificativa: "Cancelamento sintetico de teste".to_owned(),
            n_seq_evento,
        }
    }

    fn cce(n_seq_evento: u8) -> EventoCce {
        EventoCce {
            ambiente: TpAmb::Homologacao,
            uf: Uf::SaoPaulo,
            cnpj: cnpj(),
            chave: CHAVE.to_owned(),
            dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
            correcao: "Correcao sintetica de teste".to_owned(),
            n_seq_evento,
        }
    }

    fn inutilizacao() -> Inutilizacao {
        Inutilizacao {
            ambiente: TpAmb::Homologacao,
            uf: Uf::SaoPaulo,
            cnpj: cnpj(),
            ano: 26,
            serie: 1,
            numero_inicial: 1,
            numero_final: 2,
            justificativa: "Inutilizacao sintetica de teste".to_owned(),
        }
    }

    fn id_do_xml(xml: &str, local: &str) -> String {
        let documento = Documento::parse(xml.as_bytes()).expect("XML assinado");
        procurar(&documento, local)
            .and_then(|elemento| elemento.atributo("Id"))
            .expect("atributo Id")
            .to_owned()
    }

    fn ret_evento(cstat_lote: u16, cstat_inf: u16) -> Vec<u8> {
        format!(
            "<retEnvEvento xmlns=\"http://www.portalfiscal.inf.br/nfe\" versao=\"1.00\"><idLote>1</idLote><cStat>{cstat_lote}</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao=\"1.00\"><infEvento><cStat>{cstat_inf}</cStat><xMotivo>Motivo {cstat_inf}</xMotivo><chNFe>{CHAVE}</chNFe><tpEvento>110111</tpEvento></infEvento></retEvento></retEnvEvento>"
        )
        .into_bytes()
    }

    fn ret_inut(cstat: u16) -> Vec<u8> {
        format!(
            "<retInutNFe xmlns=\"http://www.portalfiscal.inf.br/nfe\" versao=\"4.00\"><infInut><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo><nProt>135260000000001</nProt></infInut></retInutNFe>"
        )
        .into_bytes()
    }

    #[test]
    fn cancelamento_usa_id_oficial_de_54_caracteres() {
        let xml = cancelamento(1).assinar(&AssinanteFalso).expect("assina");
        let id = id_do_xml(&xml, "infEvento");
        assert_eq!(id.len(), 54, "Id infEvento: {id}");
        assert_eq!(id, format!("ID110111{CHAVE}01"));
        assert_eq!(&id[0..2], "ID");
        assert_eq!(&id[2..8], "110111");
        assert_eq!(&id[8..52], CHAVE);
        assert_eq!(&id[52..], "01");
    }

    #[test]
    fn carta_de_correcao_usa_id_oficial_de_54_caracteres() {
        let xml = cce(12).env_evento(&AssinanteFalso).expect("assina");
        let id = id_do_xml(&xml, "infEvento");
        assert_eq!(id.len(), 54, "Id infEvento: {id}");
        assert_eq!(id, format!("ID110110{CHAVE}12"));
        assert_eq!(&id[2..8], "110110");
        assert_eq!(&id[52..], "12");
    }

    #[test]
    fn inutilizacao_usa_id_oficial_de_43_caracteres() {
        let xml = inutilizacao().assinar(&AssinanteFalso).expect("assina");
        let id = id_do_xml(&xml, "infInut");
        assert_eq!(id.len(), 43, "Id infInut: {id}");
        assert_eq!(id, "ID35260000000100013655001000000001000000002");
        assert_eq!(&id[0..2], "ID");
        assert_eq!(&id[2..4], "35");
        assert_eq!(&id[4..6], "26");
        assert_eq!(&id[6..20], "00000001000136");
        assert_eq!(&id[20..22], "55");
        assert_eq!(&id[22..25], "001");
        assert_eq!(&id[25..34], "000000001");
        assert_eq!(&id[34..43], "000000002");
    }

    #[test]
    fn inutilizacao_completa_ano_serie_e_numeros_com_zero_a_esquerda() {
        let mut nota = inutilizacao();
        nota.ano = 5;
        nota.serie = 999;
        nota.numero_inicial = 12345;
        nota.numero_final = 999999999;
        let xml = nota.assinar(&AssinanteFalso).expect("assina");
        let id = id_do_xml(&xml, "infInut");
        assert_eq!(id.len(), 43, "Id infInut: {id}");
        assert_eq!(id, "ID35050000000100013655999000012345999999999");
    }

    #[test]
    fn lote_128_com_573_rejeita_por_duplicidade() {
        let resultado = interpretar_ret_evento(&ret_evento(128, 573)).expect("interpreta");
        let ResultadoEvento::Rejeitado { codigo, motivo, .. } = resultado else {
            panic!("573 nao registra: {resultado:?}");
        };
        assert_eq!(codigo, 573);
        assert_eq!(motivo, "Motivo 573");
    }

    #[test]
    fn lote_128_com_codigos_de_registro_registra() {
        for esperado in [135u16, 136, 155] {
            let resultado = interpretar_ret_evento(&ret_evento(128, esperado)).expect("interpreta");
            let ResultadoEvento::Registrado { codigo, xml } = resultado else {
                panic!("{esperado} deveria registrar: {resultado:?}");
            };
            assert_eq!(codigo, esperado);
            assert!(xml.contains("infEvento"));
        }
    }

    #[test]
    fn lote_rejeitado_sem_inf_evento_devolve_codigo_do_lote() {
        let corpo = "<retEnvEvento xmlns=\"http://www.portalfiscal.inf.br/nfe\" versao=\"1.00\"><cStat>252</cStat><xMotivo>Ambiente difere do cadastrado</xMotivo></retEnvEvento>";
        let esperado = ResultadoEvento::Rejeitado {
            codigo: 252,
            motivo: "Ambiente difere do cadastrado".to_owned(),
            xml: corpo.to_owned(),
        };
        assert_eq!(
            interpretar_ret_evento(corpo.as_bytes()).expect("interpreta"),
            esperado
        );
    }

    #[test]
    fn lote_128_sem_inf_evento_e_erro_de_resposta() {
        let corpo = "<retEnvEvento xmlns=\"http://www.portalfiscal.inf.br/nfe\" versao=\"1.00\"><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo></retEnvEvento>";
        let erro = interpretar_ret_evento(corpo.as_bytes()).expect_err("128 sem retEvento");
        assert!(matches!(erro, ErroNfe::Resposta(_)), "erro: {erro:?}");
    }

    #[test]
    fn inutilizacao_102_homologa() {
        let resultado = interpretar_ret_inut(&ret_inut(102)).expect("interpreta");
        let ResultadoInutilizacao::Homologada {
            codigo, protocolo, ..
        } = resultado
        else {
            panic!("102 homologa: {resultado:?}");
        };
        assert_eq!(codigo, 102);
        assert_eq!(protocolo.as_deref(), Some("135260000000001"));
    }

    #[test]
    fn inutilizacao_563_e_256_devolvem_codigo_estruturado() {
        for esperado in [563u16, 256] {
            let resultado = interpretar_ret_inut(&ret_inut(esperado)).expect("interpreta");
            let ResultadoInutilizacao::Rejeitada { codigo, motivo, .. } = resultado else {
                panic!("{esperado} rejeita: {resultado:?}");
            };
            assert_eq!(codigo, esperado);
            assert_eq!(motivo, format!("Motivo {esperado}"));
        }
    }
}
