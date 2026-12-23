//! Resultados tipados das consultas de reconciliação da NFS-e Nacional.
//!
//! As consultas distinguem resposta correspondente, divergência de campo e
//! resposta inconclusiva. Um 404 não é tratado como ausência definitiva.

use crate::nfse::api::{DpsLocalizada, EventoRegistrado, NfseConsultada};
use crate::nfse::identificadores::{ChaveNfse, InscricaoFederal};
use crate::types::TpAmb;
use crate::xml::{Documento, Elemento, No};
use std::collections::{BTreeMap, BTreeSet};

/// Resultado da consulta de uma NFS-e pela chave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoConsultaNfse {
    /// A resposta corresponde à chave pedida e devolve o XML.
    Correspondente(NfseConsultada),
    /// A resposta não corresponde à consulta; o campo identifica a divergência.
    Divergente {
        /// Campo divergente.
        campo: String,
        /// Detalhe da divergência.
        detalhe: String,
    },
    /// A resposta não permite concluir se existe documento correspondente.
    Inconclusivo {
        /// Diagnóstico da resposta.
        detalhe: String,
    },
}

/// Resultado da consulta de uma DPS pelo identificador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoConsultaDps {
    /// A resposta corresponde à DPS pedida e devolve a chave.
    Correspondente(DpsLocalizada),
    /// A resposta não corresponde à consulta; o campo identifica a divergência.
    Divergente {
        /// Campo divergente.
        campo: String,
        /// Detalhe da divergência.
        detalhe: String,
    },
    /// A resposta não permite concluir se existe documento correspondente.
    Inconclusivo {
        /// Diagnóstico da resposta.
        detalhe: String,
    },
}

/// NFS-e cuja correspondência com a DPS original foi comprovada.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfseCorrespondente {
    /// Id da DPS consultada.
    pub id_dps: String,
    /// Chave de acesso da NFS-e.
    pub chave: ChaveNfse,
    /// XML da NFS-e.
    pub xml_nfse: String,
}

/// Resultado da reconciliação de uma emissão de NFS-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoReconciliacaoEmissao {
    /// A NFS-e devolvida corresponde à DPS original.
    Correspondente(NfseCorrespondente),
    /// A resposta divergiu da DPS ou do documento pedido.
    Divergente {
        /// Campo divergente.
        campo: String,
        /// Detalhe da divergência.
        detalhe: String,
    },
    /// A resposta não permite concluir se a NFS-e foi gerada.
    Inconclusivo {
        /// Diagnóstico da resposta.
        detalhe: String,
    },
}

/// Resultado da consulta de um evento de cancelamento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultadoConsultaEvento {
    /// O evento devolvido corresponde à chave, ao autor e à sequência pedidos.
    Correspondente(EventoRegistrado),
    /// A resposta divergiu do evento pedido.
    Divergente {
        /// Campo divergente.
        campo: String,
        /// Detalhe da divergência.
        detalhe: String,
    },
    /// A resposta não permite concluir se o evento foi registrado.
    Inconclusivo {
        /// Diagnóstico da resposta.
        detalhe: String,
    },
}

/// Grupo XML do evento de cancelamento.
pub(super) const GRUPO_CANCELAMENTO: &str = "e101101";

type Divergencia = (String, String);

pub(super) fn divergencia(campo: impl Into<String>, detalhe: impl Into<String>) -> Divergencia {
    (campo.into(), detalhe.into())
}

pub(super) fn validar_nfse(
    documento: &Documento,
    chave: &ChaveNfse,
    ambiente: TpAmb,
    emissor_esperado: Option<&InscricaoFederal>,
) -> Result<Elemento, Divergencia> {
    let inf_nfse = documento
        .raiz()
        .primeiro_filho("infNFSe")
        .ok_or_else(|| divergencia("infNFSe", "NFS-e sem infNFSe"))?;
    let id_esperado = format!("NFS{}", chave.as_str());
    let id_nfse = inf_nfse.atributo("Id").map(str::trim);
    if id_nfse != Some(id_esperado.as_str()) {
        return Err(divergencia(
            "chaveAcesso",
            "chave do XML difere da consultada",
        ));
    }
    let dps = inf_nfse
        .primeiro_filho("DPS")
        .ok_or_else(|| divergencia("DPS", "NFS-e sem DPS embutida"))?;
    let inf_dps = dps
        .primeiro_filho("infDPS")
        .ok_or_else(|| divergencia("DPS/infDPS", "DPS embutida sem infDPS"))?;
    let tp_amb = inf_dps
        .primeiro_filho("tpAmb")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    let ambiente_esperado = ambiente.codigo().to_string();
    if tp_amb.trim() != ambiente_esperado.as_str() {
        return Err(divergencia(
            "ambiente",
            format!("tpAmb do XML difere do cliente: {:?}", tp_amb.trim()),
        ));
    }
    let emit = inf_nfse
        .primeiro_filho("emit")
        .ok_or_else(|| divergencia("emit", "NFS-e sem emitente"))?;
    let prest = inf_dps
        .primeiro_filho("prest")
        .ok_or_else(|| divergencia("DPS/infDPS/prest", "DPS sem prestador"))?;
    let emit_ident =
        identificacao(emit).ok_or_else(|| divergencia("emit", "emitente sem CNPJ ou CPF"))?;
    let prest_ident = identificacao(prest)
        .ok_or_else(|| divergencia("DPS/infDPS/prest", "prestador sem CNPJ ou CPF"))?;
    if emit_ident != prest_ident {
        return Err(divergencia(
            format!("emit/{}", prest_ident.0),
            "emitente difere do prestador da DPS",
        ));
    }
    if let Some(esperado) = emissor_esperado {
        let (tipo, valor) = identificacao_esperada(esperado);
        if emit_ident.0 != tipo || emit_ident.1.as_str() != valor {
            return Err(divergencia(
                format!("emit/{tipo}"),
                "emitente difere da DPS original",
            ));
        }
    }
    Ok(dps.clone())
}

fn identificacao_esperada(inscricao: &InscricaoFederal) -> (&'static str, &str) {
    match inscricao {
        InscricaoFederal::Cnpj(cnpj) => ("CNPJ", cnpj.as_str()),
        InscricaoFederal::Cpf(cpf) => ("CPF", cpf.as_str()),
    }
}

fn identificacao(elemento: &Elemento) -> Option<(&'static str, String)> {
    for nome in ["CNPJ", "CPF"] {
        let Some(filho) = elemento.primeiro_filho(nome) else {
            continue;
        };
        let texto = filho.texto();
        let valor = texto.trim();
        if !valor.is_empty() {
            return Some((nome, valor.to_owned()));
        }
    }
    None
}

pub(super) fn validar_evento_cancelamento(
    documento: &Documento,
    chave: &ChaveNfse,
    autor: &InscricaoFederal,
    sequencia: u16,
    ambiente: TpAmb,
) -> Result<(), Divergencia> {
    if documento.raiz().nome().local() != "evento" {
        return Err(divergencia("evento", "XML de evento sem raiz evento"));
    }
    let inf_evento = documento
        .raiz()
        .primeiro_filho("infEvento")
        .ok_or_else(|| divergencia("infEvento", "evento sem infEvento"))?;
    let id_evento = inf_evento
        .atributo("Id")
        .map(str::trim)
        .ok_or_else(|| divergencia("infEvento/@Id", "evento sem identificador gerado"))?;
    let bytes_id = id_evento.as_bytes();
    let chave_ok = bytes_id
        .get(3..53)
        .is_some_and(|parte| parte == chave.as_str().as_bytes());
    let tipo_ok = bytes_id.get(53..59).is_some_and(|parte| parte == b"101101");
    if !bytes_id.starts_with(b"EVT") || bytes_id.len() != 62 || !chave_ok || !tipo_ok {
        return Err(divergencia(
            "infEvento/@Id",
            "identificador de evento não corresponde à chave e ao tipo pedidos",
        ));
    }
    let dh_proc = inf_evento
        .primeiro_filho("dhProc")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    if dh_proc.trim().is_empty() {
        return Err(divergencia(
            "dhProc",
            "evento sem data e hora de processamento",
        ));
    }
    let ndfse = inf_evento
        .primeiro_filho("nDFSe")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    if ndfse.trim().is_empty() {
        return Err(divergencia("nDFSe", "evento sem número do DFSe"));
    }
    let sequencia_xml = inf_evento
        .primeiro_filho("nSeqEvento")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    let sequencia_valida = sequencia_xml
        .trim()
        .parse::<u16>()
        .is_ok_and(|valor| valor == sequencia);
    if !sequencia_valida {
        return Err(divergencia(
            "numeroSequencial",
            format!(
                "nSeqEvento do XML difere do pedido: {:?}",
                sequencia_xml.trim()
            ),
        ));
    }
    let ped_reg = inf_evento
        .primeiro_filho("pedRegEvento")
        .ok_or_else(|| divergencia("pedRegEvento", "evento sem pedRegEvento"))?;
    let inf_ped = ped_reg
        .primeiro_filho("infPedReg")
        .ok_or_else(|| divergencia("infPedReg", "evento sem infPedReg"))?;
    let tp_amb = inf_ped
        .primeiro_filho("tpAmb")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    let ambiente_esperado = ambiente.codigo().to_string();
    if tp_amb.trim() != ambiente_esperado.as_str() {
        return Err(divergencia(
            "ambiente",
            format!("tpAmb do evento difere do cliente: {:?}", tp_amb.trim()),
        ));
    }
    let (nome_autor, valor_autor) = identificacao_esperada(autor);
    let autor_xml = inf_ped
        .primeiro_filho(match autor {
            InscricaoFederal::Cnpj(_) => "CNPJAutor",
            InscricaoFederal::Cpf(_) => "CPFAutor",
        })
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    if autor_xml.trim() != valor_autor {
        return Err(divergencia(
            "autor",
            format!("{nome_autor} do evento difere do autor pedido"),
        ));
    }
    let chave_xml = inf_ped
        .primeiro_filho("chNFSe")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    if chave_xml.trim() != chave.as_str() {
        return Err(divergencia(
            "chave",
            "chNFSe do evento difere da chave pedida",
        ));
    }
    let mut grupo = None;
    for filho in inf_ped.filhos() {
        let No::Elemento(elemento) = filho else {
            continue;
        };
        if eh_grupo_evento(elemento.nome().local()) {
            if grupo.is_some() {
                return Err(divergencia(
                    "tipoEvento",
                    "evento com mais de um grupo de tipo",
                ));
            }
            grupo = Some(elemento.nome().local());
        }
    }
    match grupo {
        Some(GRUPO_CANCELAMENTO) => Ok(()),
        Some(outro) => Err(divergencia(
            "tipoEvento",
            format!("grupo de evento difere de {GRUPO_CANCELAMENTO}: {outro}"),
        )),
        None => Err(divergencia("tipoEvento", "evento sem grupo de tipo")),
    }
}

fn eh_grupo_evento(local: &str) -> bool {
    local.len() == 7
        && local.starts_with('e')
        && local.as_bytes()[1..].iter().all(u8::is_ascii_digit)
}

type Escopo = BTreeMap<String, String>;
type NomeExpandido = (String, String);

pub(super) fn comparar_dps(original: &Elemento, recuperada: &Elemento) -> Option<Divergencia> {
    let mut escopo = Escopo::new();
    escopo.insert("xml".to_owned(), crate::xml::URI_XML.to_owned());
    comparar_elementos(original, recuperada, &escopo, &escopo, "DPS")
}

fn comparar_elementos(
    original: &Elemento,
    recuperada: &Elemento,
    escopo_original: &Escopo,
    escopo_recuperado: &Escopo,
    caminho: &str,
) -> Option<Divergencia> {
    let escopo_original = escopo_com_filho(escopo_original, original);
    let escopo_recuperado = escopo_com_filho(escopo_recuperado, recuperada);
    let nome_original = nome_expandido(original, &escopo_original);
    let nome_recuperado = nome_expandido(recuperada, &escopo_recuperado);
    if nome_original != nome_recuperado {
        return Some(divergencia(
            caminho,
            format!(
                "nome expandido difere: esperado {:?}, obtido {:?}",
                nome_original, nome_recuperado
            ),
        ));
    }
    let atributos_original = atributos_relevantes(original, &escopo_original);
    let atributos_recuperado = atributos_relevantes(recuperada, &escopo_recuperado);
    let chaves: BTreeSet<&NomeExpandido> = atributos_original
        .keys()
        .chain(atributos_recuperado.keys())
        .collect();
    for chave in chaves {
        let valor_original = atributos_original.get(chave);
        let valor_recuperado = atributos_recuperado.get(chave);
        if valor_original != valor_recuperado {
            return Some(divergencia(
                format!("{caminho}/@{}", chave.1),
                format!(
                    "atributo difere: esperado {:?}, obtido {:?}",
                    valor_original, valor_recuperado
                ),
            ));
        }
    }
    let filhos_original = filhos_visiveis(original);
    let filhos_recuperado = filhos_visiveis(recuperada);
    for (indice, (filho_original, filho_recuperado)) in filhos_original
        .iter()
        .zip(filhos_recuperado.iter())
        .enumerate()
    {
        match (filho_original, filho_recuperado) {
            (
                FilhoVisto::Elemento(elemento_original),
                FilhoVisto::Elemento(elemento_recuperado),
            ) => {
                let local = elemento_original.nome().local();
                let caminho_filho = format!("{caminho}/{local}");
                if let Some(divergencia) = comparar_elementos(
                    elemento_original,
                    elemento_recuperado,
                    &escopo_original,
                    &escopo_recuperado,
                    &caminho_filho,
                ) {
                    return Some(divergencia);
                }
            }
            (FilhoVisto::Texto(texto_original), FilhoVisto::Texto(texto_recuperado)) => {
                if texto_original != texto_recuperado {
                    return Some(divergencia(
                        caminho,
                        format!(
                            "texto difere: esperado {:?}, obtido {:?}",
                            resumo(texto_original),
                            resumo(texto_recuperado)
                        ),
                    ));
                }
            }
            _ => {
                return Some(divergencia(
                    caminho,
                    format!("tipo de nó difere na posição {indice}"),
                ));
            }
        }
    }
    if filhos_original.len() != filhos_recuperado.len() {
        return Some(divergencia(
            caminho,
            format!(
                "estrutura difere: {} filhos no original e {} no recuperado",
                filhos_original.len(),
                filhos_recuperado.len()
            ),
        ));
    }
    None
}

fn escopo_com_filho(pai: &Escopo, elemento: &Elemento) -> Escopo {
    let mut escopo = pai.clone();
    for atributo in elemento.atributos() {
        let nome = atributo.nome();
        if nome.prefixo() == Some("xmlns") {
            escopo.insert(nome.local().to_owned(), atributo.valor().to_owned());
        } else if nome.prefixo().is_none() && nome.local() == "xmlns" {
            escopo.insert(String::new(), atributo.valor().to_owned());
        }
    }
    escopo
}

fn nome_expandido(elemento: &Elemento, escopo: &Escopo) -> NomeExpandido {
    let uri = elemento
        .nome()
        .prefixo()
        .and_then(|prefixo| escopo.get(prefixo))
        .cloned()
        .unwrap_or_default();
    (uri, elemento.nome().local().to_owned())
}

fn atributos_relevantes(elemento: &Elemento, escopo: &Escopo) -> BTreeMap<NomeExpandido, String> {
    let mut atributos = BTreeMap::new();
    for atributo in elemento.atributos() {
        let nome = atributo.nome();
        if nome.prefixo() == Some("xmlns") || (nome.prefixo().is_none() && nome.local() == "xmlns")
        {
            continue;
        }
        let uri = nome
            .prefixo()
            .and_then(|prefixo| escopo.get(prefixo))
            .cloned()
            .unwrap_or_default();
        atributos.insert((uri, nome.local().to_owned()), atributo.valor().to_owned());
    }
    atributos
}

enum FilhoVisto<'a> {
    Elemento(&'a Elemento),
    Texto(String),
}

fn filhos_visiveis(elemento: &Elemento) -> Vec<FilhoVisto<'_>> {
    let mut filhos = Vec::new();
    for filho in elemento.filhos() {
        match filho {
            No::Elemento(elemento) => {
                if elemento.nome().local() == "Signature" {
                    continue;
                }
                filhos.push(FilhoVisto::Elemento(elemento));
            }
            No::Texto(texto) => {
                if texto.trim().is_empty() {
                    continue;
                }
                if let Some(FilhoVisto::Texto(anterior)) = filhos.last_mut() {
                    anterior.push_str(texto);
                } else {
                    filhos.push(FilhoVisto::Texto(texto.clone()));
                }
            }
            No::Comentario(_) | No::InstrucaoProcessamento { .. } => {}
        }
    }
    filhos
}

fn resumo(texto: &str) -> String {
    texto.chars().take(80).collect()
}
