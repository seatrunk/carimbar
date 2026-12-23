//! Resultados tipados das consultas de reconciliação da NFS-e Nacional.
//!
//! As consultas distinguem resposta correspondente, divergência de campo e
//! resposta inconclusiva. Um 404 não é tratado como ausência definitiva.

use crate::nfse::api::{DpsLocalizada, EventoRegistrado, NfseConsultada};
use crate::nfse::evento::CODIGO_CANCELAMENTO;
use crate::nfse::identificadores::{ChaveNfse, InscricaoFederal};
use crate::types::TpAmb;
use crate::xml::{Atributo, Documento, Elemento, No};
use std::collections::BTreeMap;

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

pub(super) fn exigir_igual(
    campo: &str,
    atual: &str,
    esperado: &str,
    detalhe: impl Into<String>,
) -> Result<(), Divergencia> {
    if atual.trim() == esperado {
        Ok(())
    } else {
        Err(divergencia(campo, detalhe))
    }
}

fn declaracao_namespace(atributo: &Atributo) -> Option<Option<&str>> {
    let nome = atributo.nome();
    match (nome.prefixo(), nome.local()) {
        (Some("xmlns"), local) => Some(Some(local)),
        (None, "xmlns") => Some(None),
        _ => None,
    }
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
    exigir_igual(
        "chaveAcesso",
        inf_nfse.atributo("Id").unwrap_or_default(),
        &id_esperado,
        "chave do XML difere da consultada",
    )?;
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
    exigir_igual(
        "ambiente",
        &tp_amb,
        &ambiente_esperado,
        format!("tpAmb do XML difere do cliente: {:?}", tp_amb.trim()),
    )?;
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
    let esperado = match emissor_esperado {
        Some(inscricao) => identificacao_esperada(inscricao),
        None => (prest_ident.0, prest_ident.1.as_str()),
    };
    if (emit_ident.0, emit_ident.1.as_str()) != esperado {
        return Err(divergencia(
            format!("emit/{}", esperado.0),
            "emitente difere do emissor esperado",
        ));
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
    exigir_igual(
        "evento",
        documento.raiz().nome().local(),
        "evento",
        "XML de evento sem raiz evento",
    )?;
    let inf_evento = documento
        .raiz()
        .primeiro_filho("infEvento")
        .ok_or_else(|| divergencia("infEvento", "evento sem infEvento"))?;
    let id_evento = inf_evento
        .atributo("Id")
        .map(str::trim)
        .ok_or_else(|| divergencia("infEvento/@Id", "evento sem identificador gerado"))?;
    let prefixo_id = format!("EVT{}{CODIGO_CANCELAMENTO}", chave.as_str());
    let id_corresponde = id_evento.len() == 62 && id_evento.starts_with(&prefixo_id);
    if !id_corresponde {
        return Err(divergencia(
            "infEvento/@Id",
            "identificador de evento não corresponde à chave e ao tipo pedidos",
        ));
    }
    for (campo, valor) in [
        (
            "dhProc",
            inf_evento
                .primeiro_filho("dhProc")
                .map(|elemento| elemento.texto())
                .unwrap_or_default(),
        ),
        (
            "nDFSe",
            inf_evento
                .primeiro_filho("nDFSe")
                .map(|elemento| elemento.texto())
                .unwrap_or_default(),
        ),
    ] {
        if valor.trim().is_empty() {
            return Err(divergencia(
                campo,
                "evento sem campo obrigatório de registro",
            ));
        }
    }
    let sequencia_xml = inf_evento
        .primeiro_filho("nSeqEvento")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    let sequencia_esperada = sequencia.to_string();
    exigir_igual(
        "numeroSequencial",
        sequencia_xml.trim().trim_start_matches('0'),
        &sequencia_esperada,
        format!(
            "nSeqEvento do XML difere do pedido: {:?}",
            sequencia_xml.trim()
        ),
    )?;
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
    exigir_igual(
        "ambiente",
        &tp_amb,
        &ambiente_esperado,
        format!("tpAmb do evento difere do cliente: {:?}", tp_amb.trim()),
    )?;
    let (nome_autor, valor_autor) = identificacao_esperada(autor);
    let elemento_autor = format!("{nome_autor}Autor");
    let autor_xml = inf_ped
        .primeiro_filho(&elemento_autor)
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    exigir_igual(
        "autor",
        &autor_xml,
        valor_autor,
        format!("{nome_autor} do evento difere do autor pedido"),
    )?;
    let chave_xml = inf_ped
        .primeiro_filho("chNFSe")
        .map(|elemento| elemento.texto())
        .unwrap_or_default();
    exigir_igual(
        "chave",
        &chave_xml,
        chave.as_str(),
        "chNFSe do evento difere da chave pedida",
    )?;
    if inf_ped.primeiro_filho(GRUPO_CANCELAMENTO).is_none() {
        return Err(divergencia(
            "tipoEvento",
            format!("evento sem o grupo {GRUPO_CANCELAMENTO}"),
        ));
    }
    Ok(())
}

type Escopo = BTreeMap<String, String>;
type NomeExpandido = (String, String);

pub(super) fn comparar_dps(original: &Elemento, recuperada: &Elemento) -> Option<Divergencia> {
    let mut escopo = Escopo::new();
    escopo.insert("xml".to_owned(), crate::xml::URI_XML.to_owned());
    let mut registros_originais = Vec::new();
    let mut registros_recuperados = Vec::new();
    normalizar_elemento(original, &escopo, "DPS", &mut registros_originais);
    normalizar_elemento(recuperada, &escopo, "DPS", &mut registros_recuperados);
    if registros_originais == registros_recuperados {
        return None;
    }
    if let Some(indice) = registros_originais
        .iter()
        .zip(&registros_recuperados)
        .position(|(a, b)| a != b)
    {
        let (campo, conteudo_original) = &registros_originais[indice];
        let (_, conteudo_recuperado) = &registros_recuperados[indice];
        return Some(divergencia(
            campo.clone(),
            format!(
                "esperado {:?}, obtido {:?}",
                conteudo_original, conteudo_recuperado
            ),
        ));
    }
    if registros_originais.len() < registros_recuperados.len() {
        let (campo, conteudo) = &registros_recuperados[registros_originais.len()];
        Some(divergencia(
            campo.clone(),
            format!("inesperado {:?}", conteudo),
        ))
    } else {
        let (campo, conteudo) = &registros_originais[registros_recuperados.len()];
        Some(divergencia(
            campo.clone(),
            format!("ausente {:?}", conteudo),
        ))
    }
}

fn normalizar_elemento(
    elemento: &Elemento,
    escopo_pai: &Escopo,
    caminho: &str,
    registros: &mut Vec<(String, String)>,
) {
    let escopo = escopo_com_filho(escopo_pai, elemento);
    let nome = nome_expandido(elemento, &escopo);
    registros.push((caminho.to_owned(), format!("nome {nome:?}")));
    for (chave, valor) in atributos_relevantes(elemento, &escopo) {
        registros.push((
            format!("{caminho}/@{}", chave.1),
            format!("atributo {valor:?}"),
        ));
    }
    for filho in filhos_visiveis(elemento) {
        match filho {
            FilhoVisto::Elemento(elemento_filho) => {
                let caminho_filho = format!("{caminho}/{}", elemento_filho.nome().local());
                normalizar_elemento(elemento_filho, &escopo, &caminho_filho, registros);
            }
            FilhoVisto::Texto(texto) => {
                registros.push((caminho.to_owned(), format!("texto {texto:?}")));
            }
        }
    }
}

fn escopo_com_filho(pai: &Escopo, elemento: &Elemento) -> Escopo {
    let mut escopo = pai.clone();
    for atributo in elemento.atributos() {
        let Some(prefixo) = declaracao_namespace(atributo) else {
            continue;
        };
        escopo.insert(
            prefixo.unwrap_or_default().to_owned(),
            atributo.valor().to_owned(),
        );
    }
    escopo
}

fn nome_expandido(elemento: &Elemento, escopo: &Escopo) -> NomeExpandido {
    let chave = elemento.nome().prefixo().unwrap_or_default();
    let uri = escopo.get(chave).cloned().unwrap_or_default();
    (uri, elemento.nome().local().to_owned())
}

fn atributos_relevantes(elemento: &Elemento, escopo: &Escopo) -> BTreeMap<NomeExpandido, String> {
    let mut atributos = BTreeMap::new();
    for atributo in elemento.atributos() {
        if declaracao_namespace(atributo).is_some() {
            continue;
        }
        let nome = atributo.nome();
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
