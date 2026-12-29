//! Modelo mínimo da NF-e 4.00 e serialização na ordem do XSD.
//!
//! O modelo cobre os grupos obrigatórios de uma operação de venda simples e o
//! grupo IBS/CBS. Grupos opcionais de comércio exterior, combustíveis,
//! importação, exportação, transporte detalhado e agricultura ficam fora do MVP.

use crate::endpoints::Uf;
use crate::nfe::erro::ErroNfe;
use crate::types::{ChaveAcesso, Cnpj, Decimal, Dinheiro, TpAmb};
use crate::xml::{Documento, Elemento, No, Nome};

/// Namespace da NF-e.
pub const NS_NFE: &str = "http://www.portalfiscal.inf.br/nfe";
/// Versão do leiaute.
pub const VERSAO: &str = "4.00";

/// Endereço nacional.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endereco {
    /// Logradouro.
    pub logradouro: String,
    /// Número.
    pub numero: String,
    /// Complemento.
    pub complemento: Option<String>,
    /// Bairro.
    pub bairro: String,
    /// Código IBGE do município.
    pub codigo_municipio: String,
    /// Nome do município.
    pub municipio: String,
    /// UF.
    pub uf: Uf,
    /// CEP com 8 dígitos.
    pub cep: String,
}

/// Emitente.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Emitente {
    /// CNPJ.
    pub cnpj: Cnpj,
    /// Razão social.
    pub nome: String,
    /// Nome fantasia.
    pub fantasia: Option<String>,
    /// Endereço.
    pub endereco: Endereco,
    /// Inscrição estadual.
    pub ie: String,
    /// Código de regime tributário (1, 2, 3 ou 4).
    pub crt: u8,
}

/// Destinatário.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destinatario {
    /// CNPJ ou CPF, só dígitos.
    pub inscricao: String,
    /// Nome.
    pub nome: String,
    /// Endereço.
    pub endereco: Endereco,
    /// Indicador da IE (1, 2 ou 9).
    pub ind_ie_dest: u8,
    /// Inscrição estadual, quando contribuinte.
    pub ie: Option<String>,
}

/// Tributação de ICMS do item da NF-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Icms {
    /// CST `00` — Tributada integralmente (Regime Normal).
    Icms00 {
        /// Origem da mercadoria (`0..=8`).
        orig: u8,
        /// Modalidade de determinação da BC (`0..=3`).
        mod_bc: u8,
        /// Base de cálculo do ICMS.
        v_bc: Dinheiro,
        /// Alíquota do ICMS em percentual (`0..=100`).
        p_icms: Decimal,
        /// Valor do ICMS.
        v_icms: Dinheiro,
    },
    /// CST `40`, `41` ou `50` — Isenta, não tributada ou suspensão.
    Icms40 {
        /// Origem da mercadoria (`0..=8`).
        orig: u8,
        /// CST (`"40"`, `"41"` ou `"50"`).
        cst: String,
    },
    /// CSOSN `101` — Simples Nacional com permissão de crédito.
    IcmsSn101 {
        /// Origem da mercadoria (`0..=8`).
        orig: u8,
        /// Alíquota aplicável de cálculo do crédito (`0..=100`).
        p_cred_sn: Decimal,
        /// Valor de crédito do ICMS aproveitável.
        v_cred_icms_sn: Dinheiro,
    },
    /// CSOSN `102`, `103`, `300` ou `400` — Simples Nacional sem crédito.
    IcmsSn102 {
        /// Origem da mercadoria (`0..=8`).
        orig: u8,
        /// CSOSN (`"102"`, `"103"`, `"300"` ou `"400"`).
        csosn: String,
    },
}

/// Tributação de PIS do item da NF-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pis {
    /// `PISAliq` — CST `"01"` ou `"02"`.
    Aliq {
        /// CST (`"01"` ou `"02"`).
        cst: String,
        /// Base de cálculo do PIS.
        v_bc: Dinheiro,
        /// Alíquota do PIS em percentual (`0..=100`).
        p_pis: Decimal,
        /// Valor do PIS.
        v_pis: Dinheiro,
    },
    /// `PISNT` — CST `"04"` a `"09"`.
    NaoTributado {
        /// CST de PIS não tributado (`"04"`..=`"09"`).
        cst: String,
    },
    /// `PISOutr` — CST `"49"` a `"99"` por alíquota percentual.
    Outr {
        /// CST (`"49"`..`"99"` conforme XSD).
        cst: String,
        /// Base de cálculo do PIS.
        v_bc: Dinheiro,
        /// Alíquota do PIS em percentual (`0..=100`).
        p_pis: Decimal,
        /// Valor do PIS.
        v_pis: Dinheiro,
    },
}

/// Tributação de COFINS do item da NF-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Cofins {
    /// `COFINSAliq` — CST `"01"` ou `"02"`.
    Aliq {
        /// CST (`"01"` ou `"02"`).
        cst: String,
        /// Base de cálculo da COFINS.
        v_bc: Dinheiro,
        /// Alíquota da COFINS em percentual (`0..=100`).
        p_cofins: Decimal,
        /// Valor da COFINS.
        v_cofins: Dinheiro,
    },
    /// `COFINSNT` — CST `"04"` a `"09"`.
    NaoTributado {
        /// CST de COFINS não tributada (`"04"`..=`"09"`).
        cst: String,
    },
    /// `COFINSOutr` — CST `"49"` a `"99"` por alíquota percentual.
    Outr {
        /// CST (`"49"`..`"99"` conforme XSD).
        cst: String,
        /// Base de cálculo da COFINS.
        v_bc: Dinheiro,
        /// Alíquota da COFINS em percentual (`0..=100`).
        p_cofins: Decimal,
        /// Valor da COFINS.
        v_cofins: Dinheiro,
    },
}

/// Impostos clássicos (ICMS, PIS, COFINS e valor aproximado) de um item da NF-e.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImpostosItem {
    /// Valor aproximado total de tributos (opcional).
    pub v_tot_trib: Option<Dinheiro>,
    /// Grupo `<ICMS>`.
    pub icms: Option<Icms>,
    /// Grupo `<PIS>`.
    pub pis: Option<Pis>,
    /// Grupo `<COFINS>`.
    pub cofins: Option<Cofins>,
}

/// Grupo IBS/CBS do item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbsCbsItem {
    /// CST do IBS/CBS.
    pub cst: String,
    /// Classificação tributária.
    pub c_class_trib: String,
}

/// Item da NF-e.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Código do produto.
    pub codigo: String,
    /// GTIN ou `SEM GTIN`.
    pub ean: String,
    /// Descrição.
    pub descricao: String,
    /// NCM.
    pub ncm: String,
    /// CFOP.
    pub cfop: String,
    /// Unidade comercial.
    pub unidade: String,
    /// Quantidade.
    pub quantidade: Decimal,
    /// Valor unitário.
    pub valor_unitario: Decimal,
    /// Valor total.
    pub valor_total: Dinheiro,
    /// Impostos clássicos do item (ICMS, PIS, COFINS, `vTotTrib`).
    pub impostos: Option<ImpostosItem>,
    /// Grupo IBS/CBS.
    pub ibs_cbs: Option<IbsCbsItem>,
}

/// Total de IBS/CBS da nota.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TotalIbsCbs {
    /// Base de cálculo.
    pub v_bc: Dinheiro,
    /// Parcela estadual do IBS (`gIBSUF/vIBSUF`).
    pub v_ibs_uf: Dinheiro,
    /// Parcela municipal do IBS (`gIBSMun/vIBSMun`).
    pub v_ibs_mun: Dinheiro,
    /// Valor total do IBS (`v_ibs_uf + v_ibs_mun`).
    pub v_ibs: Dinheiro,
    /// Valor da CBS.
    pub v_cbs: Dinheiro,
}

/// Pagamento único.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pagamento {
    /// Código da forma de pagamento (2 dígitos).
    pub tipo: String,
    /// Valor pago.
    pub valor: Dinheiro,
}

/// Nota Fiscal Eletrônica modelo 55.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotaFiscal {
    /// Ambiente.
    pub ambiente: TpAmb,
    /// UF do emitente.
    pub uf: Uf,
    /// Série.
    pub serie: u32,
    /// Número.
    pub numero: u64,
    /// Código numérico de 8 dígitos.
    pub c_nf: String,
    /// Natureza da operação.
    pub nat_op: String,
    /// Data/hora de emissão.
    pub dh_emi: String,
    /// Tipo (0 entrada, 1 saída).
    pub tp_nf: u8,
    /// Destino (1 interna, 2 interestadual, 3 exterior).
    pub id_dest: u8,
    /// Município do fato gerador.
    pub c_mun_fg: String,
    /// Formato de impressão.
    pub tp_imp: u8,
    /// Forma de emissão (1 normal, 6 SVC-AN, 7 SVC-RS...).
    pub tp_emis: u8,
    /// Finalidade (1 normal...).
    pub fin_nfe: u8,
    /// Consumidor final (0/1).
    pub ind_final: u8,
    /// Presença (0,1,2,3,4,5,9).
    pub ind_pres: u8,
    /// Versão do aplicativo.
    pub ver_proc: String,
    /// Data/hora de contingência.
    pub dh_cont: Option<String>,
    /// Justificativa de contingência.
    pub x_just: Option<String>,
    /// Emitente.
    pub emitente: Emitente,
    /// Destinatário.
    pub destinatario: Option<Destinatario>,
    /// Itens.
    pub itens: Vec<Item>,
    /// Modalidade do frete.
    pub mod_frete: u8,
    /// Pagamento.
    pub pagamento: Pagamento,
    /// Informações complementares.
    pub inf_cpl: Option<String>,
    /// Totais de IBS/CBS.
    pub total_ibs_cbs: Option<TotalIbsCbs>,
}

impl NotaFiscal {
    /// Calcula a chave de acesso com cDV.
    pub fn chave(&self) -> Result<ChaveAcesso, ErroNfe> {
        let aamm = format!(
            "{}{}",
            self.dh_emi.get(2..4).unwrap_or("00"),
            self.dh_emi.get(5..7).unwrap_or("01")
        );
        let sem_dv = format!(
            "{}{}{}{:02}{:03}{:09}{}{}",
            self.uf.codigo(),
            aamm,
            self.emitente.cnpj.as_str(),
            55,
            self.serie,
            self.numero,
            self.tp_emis,
            self.c_nf
        );
        ChaveAcesso::com_dv(&sem_dv).map_err(ErroNfe::from)
    }

    /// Valida os campos que não são garantidos pelos tipos.
    pub fn validar(&self) -> Result<(), ErroNfe> {
        let chave = self.chave()?;
        if chave.tp_emis() != char::from(b'0' + self.tp_emis) {
            return Err(ErroNfe::campo("tpEmis", "divergente da chave"));
        }
        exigir_texto("natOp", &self.nat_op, 1, 60)?;
        exigir_texto("verProc", &self.ver_proc, 1, 20)?;
        exigir_digitos("cNF", &self.c_nf, 8)?;
        exigir_digitos("cMunFG", &self.c_mun_fg, 7)?;
        if !(0..=999).contains(&self.serie) {
            return Err(ErroNfe::campo("serie", "fora de 0..=999"));
        }
        if !(1..=999_999_999).contains(&self.numero) {
            return Err(ErroNfe::campo("nNF", "fora de 1..=999999999"));
        }
        if !matches!(self.tp_nf, 0 | 1) {
            return Err(ErroNfe::campo("tpNF", "esperado 0 ou 1"));
        }
        if !matches!(self.id_dest, 1..=3) {
            return Err(ErroNfe::campo("idDest", "esperado 1..=3"));
        }
        if !matches!(self.tp_emis, 1..=7 | 9) {
            return Err(ErroNfe::campo("tpEmis", "esperado 1..=7 ou 9"));
        }
        if self.tp_emis != 1 && (self.dh_cont.is_none() || self.x_just.is_none()) {
            return Err(ErroNfe::campo(
                "contingência",
                "dhCont e xJust são obrigatórios",
            ));
        }
        if let Some(justificativa) = &self.x_just {
            exigir_texto("xJust", justificativa, 15, 256)?;
        }
        validar_endereco("enderEmit", &self.emitente.endereco)?;
        exigir_texto("emit/xNome", &self.emitente.nome, 2, 60)?;
        exigir_texto("emit/IE", &self.emitente.ie, 2, 14)?;
        if !(1..=4).contains(&self.emitente.crt) {
            return Err(ErroNfe::campo("emit/CRT", "esperado 1..=4"));
        }
        if let Some(dest) = &self.destinatario {
            exigir_texto("dest/xNome", &dest.nome, 2, 60)?;
            validar_endereco("enderDest", &dest.endereco)?;
            if !matches!(dest.ind_ie_dest, 1 | 2 | 9) {
                return Err(ErroNfe::campo("dest/indIEDest", "esperado 1, 2 ou 9"));
            }
        }
        if self.itens.is_empty() {
            return Err(ErroNfe::campo("det", "ao menos um item"));
        }
        let mut total = Dinheiro::ZERO;
        for item in &self.itens {
            exigir_texto("det/prod/xProd", &item.descricao, 1, 120)?;
            exigir_digitos("det/prod/NCM", &item.ncm, 8)?;
            exigir_digitos("det/prod/CFOP", &item.cfop, 4)?;
            if item.quantidade <= Decimal::ZERO {
                return Err(ErroNfe::campo("det/prod/qCom", "precisa ser positiva"));
            }
            if item.valor_unitario.is_sign_negative() {
                return Err(ErroNfe::campo("det/prod/vUnCom", "não pode ser negativo"));
            }
            total = total
                .checked_add(item.valor_total)
                .ok_or_else(|| ErroNfe::campo("total", "soma excedida"))?;
            if let Some(impostos) = &item.impostos {
                validar_impostos(impostos)?;
            }
            if let Some(ibs) = &item.ibs_cbs {
                exigir_digitos("det/imposto/IBSCBS/CST", &ibs.cst, 3)?;
                exigir_digitos("det/imposto/IBSCBS/cClassTrib", &ibs.c_class_trib, 6)?;
            }
        }
        if self.pagamento.valor != total {
            return Err(ErroNfe::campo(
                "pag/detPag/vPag",
                "precisa ser igual à soma dos itens",
            ));
        }
        if let Some(ibs) = &self.total_ibs_cbs {
            if ibs.v_bc != total {
                return Err(ErroNfe::campo(
                    "total/IBSCBSTot/vBCIBSCBS",
                    "precisa ser igual à soma dos itens",
                ));
            }
            if ibs.v_ibs_uf.checked_add(ibs.v_ibs_mun) != Some(ibs.v_ibs) {
                return Err(ErroNfe::campo(
                    "total/IBSCBSTot/gIBS",
                    "vIBSUF + vIBSMun precisa ser igual a vIBS",
                ));
            }
        }
        Ok(())
    }

    /// Monta o documento XML sem assinatura.
    pub fn documento(&self) -> Result<Documento, ErroNfe> {
        self.validar()?;
        let chave = self.chave()?;
        let id = format!("NFe{}", chave.as_str());
        let c_dv = chave.as_str().chars().last().unwrap_or('0');
        let mut inf = el("infNFe")
            .com_atributo_texto("versao", VERSAO)
            .com_atributo_texto("Id", &id);

        inf = inf.com_filho(No::Elemento(montar_ide(self, c_dv)));
        inf = inf.com_filho(No::Elemento(montar_emitente(&self.emitente)));
        if let Some(dest) = &self.destinatario {
            inf = inf.com_filho(No::Elemento(montar_destinatario(dest)));
        }
        for (indice, item) in self.itens.iter().enumerate() {
            inf = inf.com_filho(No::Elemento(montar_item(indice + 1, item)));
        }
        inf = inf.com_filho(No::Elemento(montar_total(self)));
        inf = inf.com_filho(No::Elemento(
            el("transp").com_filho(No::Elemento(txt("modFrete", self.mod_frete))),
        ));
        inf = inf.com_filho(No::Elemento(
            el("pag").com_filho(No::Elemento(
                el("detPag")
                    .com_filho(No::Elemento(txt("tPag", &self.pagamento.tipo)))
                    .com_filho(No::Elemento(txt("vPag", self.pagamento.valor.para_xml()))),
            )),
        ));
        if let Some(inf_cpl) = &self.inf_cpl {
            inf = inf.com_filho(No::Elemento(
                el("infAdic").com_filho(No::Elemento(txt("infCpl", inf_cpl))),
            ));
        }

        let raiz = el("NFe")
            .com_namespace(None, NS_NFE)
            .com_filho(No::Elemento(inf));
        Ok(Documento::new(raiz))
    }

    /// Serializa sem assinatura.
    pub fn para_xml(&self) -> Result<String, ErroNfe> {
        Ok(self.documento()?.to_xml()?)
    }

    /// Assina com o perfil legado da NF-e (RSA-SHA1/SHA-1).
    #[cfg(feature = "nfe-sha1")]
    pub fn assinar(&self, assinante: &dyn crate::dsig::Signer) -> Result<Documento, ErroNfe> {
        let documento = self.documento()?;
        let chave = self.chave()?;
        Ok(crate::dsig::assinar_com_perfil(
            &documento,
            &format!("NFe{}", chave.as_str()),
            assinante,
            crate::dsig::PerfilAssinatura::NfeSha1,
        )?)
    }

    /// Serializa assinada.
    #[cfg(feature = "nfe-sha1")]
    pub fn para_xml_assinado(
        &self,
        assinante: &dyn crate::dsig::Signer,
    ) -> Result<String, ErroNfe> {
        Ok(self.assinar(assinante)?.to_xml()?)
    }

    /// Valida contra um XSD informado pelo chamador.
    #[cfg(feature = "xsd")]
    pub fn validar_xsd(&self, esquema: impl AsRef<std::path::Path>) -> Result<(), ErroNfe> {
        let xml = self.para_xml()?;
        crate::xml::xsd::validar(xml.as_bytes(), esquema)
            .map_err(|erro| ErroNfe::Xsd(erro.to_string()))
    }
}

fn montar_ide(nota: &NotaFiscal, c_dv: char) -> Elemento {
    let mut ide = el("ide")
        .com_filho(No::Elemento(txt("cUF", nota.uf.codigo())))
        .com_filho(No::Elemento(txt("cNF", &nota.c_nf)))
        .com_filho(No::Elemento(txt("natOp", &nota.nat_op)))
        .com_filho(No::Elemento(txt("mod", 55)))
        .com_filho(No::Elemento(txt("serie", nota.serie)))
        .com_filho(No::Elemento(txt("nNF", nota.numero)))
        .com_filho(No::Elemento(txt("dhEmi", &nota.dh_emi)))
        .com_filho(No::Elemento(txt("tpNF", nota.tp_nf)))
        .com_filho(No::Elemento(txt("idDest", nota.id_dest)))
        .com_filho(No::Elemento(txt("cMunFG", &nota.c_mun_fg)))
        .com_filho(No::Elemento(txt("tpImp", nota.tp_imp)))
        .com_filho(No::Elemento(txt("tpEmis", nota.tp_emis)))
        .com_filho(No::Elemento(txt("cDV", c_dv)))
        .com_filho(No::Elemento(txt("tpAmb", nota.ambiente.codigo())))
        .com_filho(No::Elemento(txt("finNFe", nota.fin_nfe)))
        .com_filho(No::Elemento(txt("indFinal", nota.ind_final)))
        .com_filho(No::Elemento(txt("indPres", nota.ind_pres)))
        .com_filho(No::Elemento(txt("procEmi", 0)))
        .com_filho(No::Elemento(txt("verProc", &nota.ver_proc)));
    if let Some(dh_cont) = &nota.dh_cont {
        ide = ide.com_filho(No::Elemento(txt("dhCont", dh_cont)));
    }
    if let Some(x_just) = &nota.x_just {
        ide = ide.com_filho(No::Elemento(txt("xJust", x_just)));
    }
    ide
}

fn montar_emitente(emitente: &Emitente) -> Elemento {
    let mut emit = el("emit")
        .com_filho(No::Elemento(txt("CNPJ", emitente.cnpj.as_str())))
        .com_filho(No::Elemento(txt("xNome", &emitente.nome)));
    if let Some(fantasia) = &emitente.fantasia {
        emit = emit.com_filho(No::Elemento(txt("xFant", fantasia)));
    }
    emit = emit
        .com_filho(No::Elemento(montar_endereco(
            "enderEmit",
            &emitente.endereco,
            true,
        )))
        .com_filho(No::Elemento(txt("IE", &emitente.ie)))
        .com_filho(No::Elemento(txt("CRT", emitente.crt)));
    emit
}

fn montar_destinatario(dest: &Destinatario) -> Elemento {
    let identificacao = if dest.inscricao.len() == 14 {
        txt("CNPJ", &dest.inscricao)
    } else {
        txt("CPF", &dest.inscricao)
    };
    let mut elemento = el("dest")
        .com_filho(No::Elemento(identificacao))
        .com_filho(No::Elemento(txt("xNome", &dest.nome)))
        .com_filho(No::Elemento(montar_endereco(
            "enderDest",
            &dest.endereco,
            false,
        )))
        .com_filho(No::Elemento(txt("indIEDest", dest.ind_ie_dest)));
    if let Some(ie) = &dest.ie {
        elemento = elemento.com_filho(No::Elemento(txt("IE", ie)));
    }
    elemento
}

fn montar_endereco(local: &str, endereco: &Endereco, emitente: bool) -> Elemento {
    let mut elemento = el(local)
        .com_filho(No::Elemento(txt("xLgr", &endereco.logradouro)))
        .com_filho(No::Elemento(txt("nro", &endereco.numero)));
    if let Some(complemento) = &endereco.complemento {
        elemento = elemento.com_filho(No::Elemento(txt("xCpl", complemento)));
    }
    elemento = elemento
        .com_filho(No::Elemento(txt("xBairro", &endereco.bairro)))
        .com_filho(No::Elemento(txt("cMun", &endereco.codigo_municipio)))
        .com_filho(No::Elemento(txt("xMun", &endereco.municipio)))
        .com_filho(No::Elemento(txt("UF", endereco.uf.sigla())))
        .com_filho(No::Elemento(txt("CEP", &endereco.cep)));
    if emitente {
        elemento = elemento
            .com_filho(No::Elemento(txt("cPais", "1058")))
            .com_filho(No::Elemento(txt("xPais", "Brasil")));
    }
    elemento
}

fn montar_item(numero: usize, item: &Item) -> Elemento {
    let prod = el("prod")
        .com_filho(No::Elemento(txt("cProd", &item.codigo)))
        .com_filho(No::Elemento(txt("cEAN", &item.ean)))
        .com_filho(No::Elemento(txt("xProd", &item.descricao)))
        .com_filho(No::Elemento(txt("NCM", &item.ncm)))
        .com_filho(No::Elemento(txt("CFOP", &item.cfop)))
        .com_filho(No::Elemento(txt("uCom", &item.unidade)))
        .com_filho(No::Elemento(txt(
            "qCom",
            formatar_decimal(item.quantidade, 4),
        )))
        .com_filho(No::Elemento(txt(
            "vUnCom",
            formatar_decimal(item.valor_unitario, 10),
        )))
        .com_filho(No::Elemento(txt("vProd", item.valor_total.para_xml())))
        .com_filho(No::Elemento(txt("cEANTrib", &item.ean)))
        .com_filho(No::Elemento(txt("uTrib", &item.unidade)))
        .com_filho(No::Elemento(txt(
            "qTrib",
            formatar_decimal(item.quantidade, 4),
        )))
        .com_filho(No::Elemento(txt(
            "vUnTrib",
            formatar_decimal(item.valor_unitario, 10),
        )))
        .com_filho(No::Elemento(txt("indTot", 1)));
    let mut imposto = el("imposto");
    if let Some(impostos) = &item.impostos {
        if let Some(v_tot_trib) = impostos.v_tot_trib {
            imposto = imposto.com_filho(No::Elemento(txt("vTotTrib", v_tot_trib.para_xml())));
        }
        if let Some(icms) = &impostos.icms {
            imposto = imposto.com_filho(No::Elemento(montar_icms(icms)));
        }
        if let Some(pis) = &impostos.pis {
            imposto = imposto.com_filho(No::Elemento(montar_pis(pis)));
        }
        if let Some(cofins) = &impostos.cofins {
            imposto = imposto.com_filho(No::Elemento(montar_cofins(cofins)));
        }
    }
    if let Some(ibs) = &item.ibs_cbs {
        imposto = imposto.com_filho(No::Elemento(
            el("IBSCBS")
                .com_filho(No::Elemento(txt("CST", &ibs.cst)))
                .com_filho(No::Elemento(txt("cClassTrib", &ibs.c_class_trib))),
        ));
    }
    el("det")
        .com_atributo_texto("nItem", numero.to_string())
        .com_filho(No::Elemento(prod))
        .com_filho(No::Elemento(imposto))
}

fn montar_icms(icms: &Icms) -> Elemento {
    let grupo = match icms {
        Icms::Icms00 {
            orig,
            mod_bc,
            v_bc,
            p_icms,
            v_icms,
        } => el("ICMS00")
            .com_filho(No::Elemento(txt("orig", orig)))
            .com_filho(No::Elemento(txt("CST", "00")))
            .com_filho(No::Elemento(txt("modBC", mod_bc)))
            .com_filho(No::Elemento(txt("vBC", v_bc.para_xml())))
            .com_filho(No::Elemento(txt("pICMS", formatar_decimal(*p_icms, 4))))
            .com_filho(No::Elemento(txt("vICMS", v_icms.para_xml()))),
        Icms::Icms40 { orig, cst } => el("ICMS40")
            .com_filho(No::Elemento(txt("orig", orig)))
            .com_filho(No::Elemento(txt("CST", cst))),
        Icms::IcmsSn101 {
            orig,
            p_cred_sn,
            v_cred_icms_sn,
        } => el("ICMSSN101")
            .com_filho(No::Elemento(txt("orig", orig)))
            .com_filho(No::Elemento(txt("CSOSN", "101")))
            .com_filho(No::Elemento(txt(
                "pCredSN",
                formatar_decimal(*p_cred_sn, 4),
            )))
            .com_filho(No::Elemento(txt("vCredICMSSN", v_cred_icms_sn.para_xml()))),
        Icms::IcmsSn102 { orig, csosn } => el("ICMSSN102")
            .com_filho(No::Elemento(txt("orig", orig)))
            .com_filho(No::Elemento(txt("CSOSN", csosn))),
    };
    el("ICMS").com_filho(No::Elemento(grupo))
}

fn montar_pis(pis: &Pis) -> Elemento {
    let grupo = match pis {
        Pis::Aliq {
            cst,
            v_bc,
            p_pis,
            v_pis,
        } => el("PISAliq")
            .com_filho(No::Elemento(txt("CST", cst)))
            .com_filho(No::Elemento(txt("vBC", v_bc.para_xml())))
            .com_filho(No::Elemento(txt("pPIS", formatar_decimal(*p_pis, 4))))
            .com_filho(No::Elemento(txt("vPIS", v_pis.para_xml()))),
        Pis::NaoTributado { cst } => el("PISNT").com_filho(No::Elemento(txt("CST", cst))),
        Pis::Outr {
            cst,
            v_bc,
            p_pis,
            v_pis,
        } => el("PISOutr")
            .com_filho(No::Elemento(txt("CST", cst)))
            .com_filho(No::Elemento(txt("vBC", v_bc.para_xml())))
            .com_filho(No::Elemento(txt("pPIS", formatar_decimal(*p_pis, 4))))
            .com_filho(No::Elemento(txt("vPIS", v_pis.para_xml()))),
    };
    el("PIS").com_filho(No::Elemento(grupo))
}

fn montar_cofins(cofins: &Cofins) -> Elemento {
    let grupo = match cofins {
        Cofins::Aliq {
            cst,
            v_bc,
            p_cofins,
            v_cofins,
        } => el("COFINSAliq")
            .com_filho(No::Elemento(txt("CST", cst)))
            .com_filho(No::Elemento(txt("vBC", v_bc.para_xml())))
            .com_filho(No::Elemento(txt("pCOFINS", formatar_decimal(*p_cofins, 4))))
            .com_filho(No::Elemento(txt("vCOFINS", v_cofins.para_xml()))),
        Cofins::NaoTributado { cst } => el("COFINSNT").com_filho(No::Elemento(txt("CST", cst))),
        Cofins::Outr {
            cst,
            v_bc,
            p_cofins,
            v_cofins,
        } => el("COFINSOutr")
            .com_filho(No::Elemento(txt("CST", cst)))
            .com_filho(No::Elemento(txt("vBC", v_bc.para_xml())))
            .com_filho(No::Elemento(txt("pCOFINS", formatar_decimal(*p_cofins, 4))))
            .com_filho(No::Elemento(txt("vCOFINS", v_cofins.para_xml()))),
    };
    el("COFINS").com_filho(No::Elemento(grupo))
}

fn montar_total(nota: &NotaFiscal) -> Elemento {
    let mut total_itens = Dinheiro::ZERO;
    let mut total_bc = Dinheiro::ZERO;
    let mut total_icms = Dinheiro::ZERO;
    let mut total_pis = Dinheiro::ZERO;
    let mut total_cofins = Dinheiro::ZERO;
    let mut total_trib: Option<Dinheiro> = None;

    for item in &nota.itens {
        total_itens = total_itens
            .checked_add(item.valor_total)
            .unwrap_or(total_itens);
        if let Some(impostos) = &item.impostos {
            if let Some(Icms::Icms00 { v_bc, v_icms, .. }) = &impostos.icms {
                total_bc = total_bc.checked_add(*v_bc).unwrap_or(total_bc);
                total_icms = total_icms.checked_add(*v_icms).unwrap_or(total_icms);
            }
            match &impostos.pis {
                Some(Pis::Aliq { v_pis, .. } | Pis::Outr { v_pis, .. }) => {
                    total_pis = total_pis.checked_add(*v_pis).unwrap_or(total_pis);
                }
                Some(Pis::NaoTributado { .. }) | None => {}
            }
            match &impostos.cofins {
                Some(Cofins::Aliq { v_cofins, .. } | Cofins::Outr { v_cofins, .. }) => {
                    total_cofins = total_cofins.checked_add(*v_cofins).unwrap_or(total_cofins);
                }
                Some(Cofins::NaoTributado { .. }) | None => {}
            }
            if let Some(v_tot_trib) = impostos.v_tot_trib {
                let acumulado = total_trib.unwrap_or(Dinheiro::ZERO);
                total_trib = Some(acumulado.checked_add(v_tot_trib).unwrap_or(acumulado));
            }
        }
    }

    let mut icms = el("ICMSTot")
        .com_filho(No::Elemento(txt("vBC", total_bc.para_xml())))
        .com_filho(No::Elemento(txt("vICMS", total_icms.para_xml())));
    for campo in ["vICMSDeson", "vFCP", "vBCST", "vST", "vFCPST", "vFCPSTRet"] {
        icms = icms.com_filho(No::Elemento(txt(campo, "0.00")));
    }
    icms = icms
        .com_filho(No::Elemento(txt("vProd", total_itens.para_xml())))
        .com_filho(No::Elemento(txt("vFrete", "0.00")))
        .com_filho(No::Elemento(txt("vSeg", "0.00")))
        .com_filho(No::Elemento(txt("vDesc", "0.00")))
        .com_filho(No::Elemento(txt("vII", "0.00")))
        .com_filho(No::Elemento(txt("vIPI", "0.00")))
        .com_filho(No::Elemento(txt("vIPIDevol", "0.00")))
        .com_filho(No::Elemento(txt("vPIS", total_pis.para_xml())))
        .com_filho(No::Elemento(txt("vCOFINS", total_cofins.para_xml())))
        .com_filho(No::Elemento(txt("vOutro", "0.00")))
        .com_filho(No::Elemento(txt("vNF", total_itens.para_xml())));
    if let Some(v_tot_trib) = total_trib {
        icms = icms.com_filho(No::Elemento(txt("vTotTrib", v_tot_trib.para_xml())));
    }
    let mut total = el("total").com_filho(No::Elemento(icms));
    if let Some(ibs) = &nota.total_ibs_cbs {
        let g_ibs = el("gIBS")
            .com_filho(No::Elemento(
                el("gIBSUF")
                    .com_filho(No::Elemento(txt("vDif", "0.00")))
                    .com_filho(No::Elemento(txt("vDevTrib", "0.00")))
                    .com_filho(No::Elemento(txt("vIBSUF", ibs.v_ibs_uf.para_xml()))),
            ))
            .com_filho(No::Elemento(
                el("gIBSMun")
                    .com_filho(No::Elemento(txt("vDif", "0.00")))
                    .com_filho(No::Elemento(txt("vDevTrib", "0.00")))
                    .com_filho(No::Elemento(txt("vIBSMun", ibs.v_ibs_mun.para_xml()))),
            ))
            .com_filho(No::Elemento(txt("vIBS", ibs.v_ibs.para_xml())))
            .com_filho(No::Elemento(txt("vCredPres", "0.00")))
            .com_filho(No::Elemento(txt("vCredPresCondSus", "0.00")));
        let g_cbs = el("gCBS")
            .com_filho(No::Elemento(txt("vDif", "0.00")))
            .com_filho(No::Elemento(txt("vDevTrib", "0.00")))
            .com_filho(No::Elemento(txt("vCBS", ibs.v_cbs.para_xml())))
            .com_filho(No::Elemento(txt("vCredPres", "0.00")))
            .com_filho(No::Elemento(txt("vCredPresCondSus", "0.00")));
        total = total.com_filho(No::Elemento(
            el("IBSCBSTot")
                .com_filho(No::Elemento(txt("vBCIBSCBS", ibs.v_bc.para_xml())))
                .com_filho(No::Elemento(g_ibs))
                .com_filho(No::Elemento(g_cbs)),
        ));
    }
    total
}

const CST_PIS_COFINS_ALIQ: &[&str] = &["01", "02"];
const CST_PIS_COFINS_NT: &[&str] = &["04", "05", "06", "07", "08", "09"];
const CST_PIS_COFINS_OUTR: &[&str] = &[
    "49", "50", "51", "52", "53", "54", "55", "56", "60", "61", "62", "63", "64", "65", "66", "67",
    "70", "71", "72", "73", "74", "75", "98", "99",
];

fn validar_impostos(impostos: &ImpostosItem) -> Result<(), ErroNfe> {
    if let Some(icms) = &impostos.icms {
        validar_icms(icms)?;
    }
    if let Some(pis) = &impostos.pis {
        validar_pis(pis)?;
    }
    if let Some(cofins) = &impostos.cofins {
        validar_cofins(cofins)?;
    }
    Ok(())
}

fn validar_origem(orig: u8) -> Result<(), ErroNfe> {
    if orig > 8 {
        return Err(ErroNfe::campo("det/imposto/ICMS/orig", "esperado 0..=8"));
    }
    Ok(())
}

fn validar_aliquota(campo: &'static str, valor: Decimal) -> Result<(), ErroNfe> {
    if valor.is_sign_negative() || valor > Decimal::ONE_HUNDRED {
        return Err(ErroNfe::campo(campo, "alíquota deve estar em 0..=100"));
    }
    Ok(())
}

fn exigir_codigo(campo: &'static str, valor: &str, permitidos: &[&str]) -> Result<(), ErroNfe> {
    if !permitidos.contains(&valor) {
        return Err(ErroNfe::campo(campo, format!("código inválido: {valor:?}")));
    }
    Ok(())
}

fn validar_icms(icms: &Icms) -> Result<(), ErroNfe> {
    match icms {
        Icms::Icms00 {
            orig,
            mod_bc,
            p_icms,
            ..
        } => {
            validar_origem(*orig)?;
            if *mod_bc > 3 {
                return Err(ErroNfe::campo(
                    "det/imposto/ICMS/ICMS00/modBC",
                    "esperado 0..=3",
                ));
            }
            validar_aliquota("det/imposto/ICMS/ICMS00/pICMS", *p_icms)
        }
        Icms::Icms40 { orig, cst } => {
            validar_origem(*orig)?;
            exigir_codigo("det/imposto/ICMS/ICMS40/CST", cst, &["40", "41", "50"])
        }
        Icms::IcmsSn101 {
            orig, p_cred_sn, ..
        } => {
            validar_origem(*orig)?;
            validar_aliquota("det/imposto/ICMS/ICMSSN101/pCredSN", *p_cred_sn)
        }
        Icms::IcmsSn102 { orig, csosn } => {
            validar_origem(*orig)?;
            exigir_codigo(
                "det/imposto/ICMS/ICMSSN102/CSOSN",
                csosn,
                &["102", "103", "300", "400"],
            )
        }
    }
}

fn validar_pis(pis: &Pis) -> Result<(), ErroNfe> {
    match pis {
        Pis::Aliq { cst, p_pis, .. } => {
            exigir_codigo("det/imposto/PIS/PISAliq/CST", cst, CST_PIS_COFINS_ALIQ)?;
            validar_aliquota("det/imposto/PIS/PISAliq/pPIS", *p_pis)
        }
        Pis::NaoTributado { cst } => {
            exigir_codigo("det/imposto/PIS/PISNT/CST", cst, CST_PIS_COFINS_NT)
        }
        Pis::Outr { cst, p_pis, .. } => {
            exigir_codigo("det/imposto/PIS/PISOutr/CST", cst, CST_PIS_COFINS_OUTR)?;
            validar_aliquota("det/imposto/PIS/PISOutr/pPIS", *p_pis)
        }
    }
}

fn validar_cofins(cofins: &Cofins) -> Result<(), ErroNfe> {
    match cofins {
        Cofins::Aliq { cst, p_cofins, .. } => {
            exigir_codigo(
                "det/imposto/COFINS/COFINSAliq/CST",
                cst,
                CST_PIS_COFINS_ALIQ,
            )?;
            validar_aliquota("det/imposto/COFINS/COFINSAliq/pCOFINS", *p_cofins)
        }
        Cofins::NaoTributado { cst } => {
            exigir_codigo("det/imposto/COFINS/COFINSNT/CST", cst, CST_PIS_COFINS_NT)
        }
        Cofins::Outr { cst, p_cofins, .. } => {
            exigir_codigo(
                "det/imposto/COFINS/COFINSOutr/CST",
                cst,
                CST_PIS_COFINS_OUTR,
            )?;
            validar_aliquota("det/imposto/COFINS/COFINSOutr/pCOFINS", *p_cofins)
        }
    }
}

fn validar_endereco(campo: &'static str, endereco: &Endereco) -> Result<(), ErroNfe> {
    exigir_texto(campo, &endereco.logradouro, 2, 60)?;
    exigir_texto(campo, &endereco.bairro, 2, 60)?;
    exigir_digitos(campo, &endereco.codigo_municipio, 7)?;
    exigir_digitos(campo, &endereco.cep, 8)?;
    Ok(())
}

fn el(local: &str) -> Elemento {
    Elemento::new(Nome::new(local))
}

fn txt(local: &str, valor: impl ToString) -> Elemento {
    el(local).com_texto(valor.to_string())
}

fn exigir_texto(campo: &'static str, valor: &str, min: usize, max: usize) -> Result<(), ErroNfe> {
    let tamanho = valor.chars().count();
    if tamanho < min || tamanho > max {
        return Err(ErroNfe::campo(
            campo,
            format!("esperado {min}..={max} caracteres, recebido {tamanho}"),
        ));
    }
    Ok(())
}

fn exigir_digitos(campo: &'static str, valor: &str, tamanho: usize) -> Result<(), ErroNfe> {
    if valor.len() != tamanho || !valor.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroNfe::campo(
            campo,
            format!("esperado {tamanho} dígitos: {valor:?}"),
        ));
    }
    Ok(())
}

fn formatar_decimal(valor: Decimal, casas: u32) -> String {
    format!("{valor:.precisao$}", precisao = casas as usize)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    fn dec(s: &str) -> Decimal {
        Decimal::from_str(s).expect("decimal")
    }

    fn din(centavos: u64) -> Dinheiro {
        Dinheiro::from_centavos(centavos)
    }

    fn nota_base(impostos: Option<ImpostosItem>) -> NotaFiscal {
        let endereco = Endereco {
            logradouro: "Rua A".to_owned(),
            numero: "1".to_owned(),
            complemento: None,
            bairro: "Centro".to_owned(),
            codigo_municipio: "3550308".to_owned(),
            municipio: "Sao Paulo".to_owned(),
            uf: Uf::SaoPaulo,
            cep: "01001000".to_owned(),
        };
        NotaFiscal {
            ambiente: TpAmb::Homologacao,
            uf: Uf::SaoPaulo,
            serie: 1,
            numero: 1,
            c_nf: "12345678".to_owned(),
            nat_op: "Venda".to_owned(),
            dh_emi: "2026-11-09T10:00:00-03:00".to_owned(),
            tp_nf: 1,
            id_dest: 1,
            c_mun_fg: "3550308".to_owned(),
            tp_imp: 1,
            tp_emis: 1,
            fin_nfe: 1,
            ind_final: 1,
            ind_pres: 1,
            ver_proc: "carimbar-0.1.1".to_owned(),
            dh_cont: None,
            x_just: None,
            emitente: Emitente {
                cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
                nome: "Empresa Sintetica".to_owned(),
                fantasia: None,
                endereco: endereco.clone(),
                ie: "123456789".to_owned(),
                crt: 3,
            },
            destinatario: Some(Destinatario {
                inscricao: "12345678000195".to_owned(),
                nome: "Cliente Sintetico".to_owned(),
                endereco,
                ind_ie_dest: 9,
                ie: None,
            }),
            itens: vec![Item {
                codigo: "1".to_owned(),
                ean: "SEM GTIN".to_owned(),
                descricao: "Produto".to_owned(),
                ncm: "00000000".to_owned(),
                cfop: "5102".to_owned(),
                unidade: "UN".to_owned(),
                quantidade: dec("1"),
                valor_unitario: dec("100.00"),
                valor_total: din(10_000),
                impostos,
                ibs_cbs: Some(IbsCbsItem {
                    cst: "000".to_owned(),
                    c_class_trib: "000001".to_owned(),
                }),
            }],
            mod_frete: 9,
            pagamento: Pagamento {
                tipo: "01".to_owned(),
                valor: din(10_000),
            },
            inf_cpl: None,
            total_ibs_cbs: Some(TotalIbsCbs {
                v_bc: din(10_000),
                v_ibs_uf: din(60),
                v_ibs_mun: din(40),
                v_ibs: din(100),
                v_cbs: din(90),
            }),
        }
    }

    #[test]
    fn impostos_regime_normal_serializam_e_somam_totais() {
        let nota = nota_base(Some(ImpostosItem {
            v_tot_trib: Some(din(2725)),
            icms: Some(Icms::Icms00 {
                orig: 0,
                mod_bc: 3,
                v_bc: din(10_000),
                p_icms: dec("18.00"),
                v_icms: din(1800),
            }),
            pis: Some(Pis::Aliq {
                cst: "01".to_owned(),
                v_bc: din(10_000),
                p_pis: dec("1.65"),
                v_pis: din(165),
            }),
            cofins: Some(Cofins::Aliq {
                cst: "01".to_owned(),
                v_bc: din(10_000),
                p_cofins: dec("7.60"),
                v_cofins: din(760),
            }),
        }));
        let xml = nota.para_xml().expect("xml válido");
        assert!(xml.contains("<vTotTrib>27.25</vTotTrib>"));
        assert!(xml.contains(
            "<ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>100.00</vBC><pICMS>18.0000</pICMS><vICMS>18.00</vICMS></ICMS00></ICMS>"
        ));
        assert!(xml.contains(
            "<PIS><PISAliq><CST>01</CST><vBC>100.00</vBC><pPIS>1.6500</pPIS><vPIS>1.65</vPIS></PISAliq></PIS>"
        ));
        assert!(xml.contains(
            "<COFINS><COFINSAliq><CST>01</CST><vBC>100.00</vBC><pCOFINS>7.6000</pCOFINS><vCOFINS>7.60</vCOFINS></COFINSAliq></COFINS>"
        ));
        assert!(xml.contains("<ICMSTot><vBC>100.00</vBC><vICMS>18.00</vICMS>"));
        assert!(xml.contains("<vPIS>1.65</vPIS><vCOFINS>7.60</vCOFINS>"));
        assert!(xml.contains("<vNF>100.00</vNF><vTotTrib>27.25</vTotTrib></ICMSTot>"));
        assert!(xml.contains("<vIBSUF>0.60</vIBSUF>"));
        assert!(xml.contains("<vIBSMun>0.40</vIBSMun>"));
        assert!(xml.contains("<vIBS>1.00</vIBS>"));
    }

    #[test]
    fn impostos_simples_isento_e_outras_operacoes_serializam_corretamente() {
        let mut nota = nota_base(Some(ImpostosItem {
            v_tot_trib: None,
            icms: Some(Icms::IcmsSn101 {
                orig: 8,
                p_cred_sn: dec("2.50"),
                v_cred_icms_sn: din(250),
            }),
            pis: Some(Pis::NaoTributado {
                cst: "07".to_owned(),
            }),
            cofins: Some(Cofins::NaoTributado {
                cst: "07".to_owned(),
            }),
        }));
        let xml = nota.para_xml().expect("sn101");
        assert!(xml.contains("<ICMSSN101><orig>8</orig><CSOSN>101</CSOSN><pCredSN>2.5000</pCredSN><vCredICMSSN>2.50</vCredICMSSN></ICMSSN101>"));
        assert!(xml.contains("<PIS><PISNT><CST>07</CST></PISNT></PIS>"));
        assert!(xml.contains("<COFINS><COFINSNT><CST>07</CST></COFINSNT></COFINS>"));
        assert!(!xml.contains("<vTotTrib>"));

        nota.itens[0].impostos = Some(ImpostosItem {
            v_tot_trib: None,
            icms: Some(Icms::IcmsSn102 {
                orig: 0,
                csosn: "102".to_owned(),
            }),
            pis: Some(Pis::Outr {
                cst: "99".to_owned(),
                v_bc: din(10_000),
                p_pis: dec("0.65"),
                v_pis: din(65),
            }),
            cofins: Some(Cofins::Outr {
                cst: "99".to_owned(),
                v_bc: din(10_000),
                p_cofins: dec("3.00"),
                v_cofins: din(300),
            }),
        });
        let xml2 = nota.para_xml().expect("sn102+outr");
        assert!(xml2.contains("<ICMSSN102><orig>0</orig><CSOSN>102</CSOSN></ICMSSN102>"));
        assert!(xml2.contains(
            "<PISOutr><CST>99</CST><vBC>100.00</vBC><pPIS>0.6500</pPIS><vPIS>0.65</vPIS></PISOutr>"
        ));
        assert!(xml2.contains("<COFINSOutr><CST>99</CST><vBC>100.00</vBC><pCOFINS>3.0000</pCOFINS><vCOFINS>3.00</vCOFINS></COFINSOutr>"));
        assert!(xml2.contains("<vPIS>0.65</vPIS><vCOFINS>3.00</vCOFINS>"));

        nota.itens[0].impostos = Some(ImpostosItem {
            v_tot_trib: None,
            icms: Some(Icms::Icms40 {
                orig: 0,
                cst: "40".to_owned(),
            }),
            pis: None,
            cofins: None,
        });
        let xml3 = nota.para_xml().expect("icms40");
        assert!(xml3.contains("<ICMS40><orig>0</orig><CST>40</CST></ICMS40>"));
    }

    #[test]
    fn valida_limites_de_impostos_e_partilha_ibs() {
        assert!(validar_origem(0).is_ok());
        assert!(validar_origem(8).is_ok());
        assert!(validar_origem(9).is_err());

        assert!(validar_aliquota("p", dec("0")).is_ok());
        assert!(validar_aliquota("p", dec("100")).is_ok());
        assert!(validar_aliquota("p", dec("-0.01")).is_err());
        assert!(validar_aliquota("p", dec("100.01")).is_err());

        let mut ruim = nota_base(Some(ImpostosItem {
            icms: Some(Icms::Icms00 {
                orig: 0,
                mod_bc: 4,
                v_bc: din(10_000),
                p_icms: dec("18"),
                v_icms: din(1800),
            }),
            ..ImpostosItem::default()
        }));
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            icms: Some(Icms::Icms00 {
                orig: 9,
                mod_bc: 3,
                v_bc: din(10_000),
                p_icms: dec("18"),
                v_icms: din(1800),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            icms: Some(Icms::Icms00 {
                orig: 0,
                mod_bc: 3,
                v_bc: din(10_000),
                p_icms: dec("101"),
                v_icms: din(1800),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            icms: Some(Icms::Icms40 {
                orig: 0,
                cst: "99".to_owned(),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            icms: Some(Icms::IcmsSn101 {
                orig: 0,
                p_cred_sn: dec("-1"),
                v_cred_icms_sn: din(0),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            icms: Some(Icms::IcmsSn102 {
                orig: 0,
                csosn: "500".to_owned(),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            pis: Some(Pis::Aliq {
                cst: "03".to_owned(),
                v_bc: din(100),
                p_pis: dec("1.65"),
                v_pis: din(2),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            pis: Some(Pis::NaoTributado {
                cst: "01".to_owned(),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            pis: Some(Pis::Outr {
                cst: "01".to_owned(),
                v_bc: din(100),
                p_pis: dec("1"),
                v_pis: din(1),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            cofins: Some(Cofins::Aliq {
                cst: "09".to_owned(),
                v_bc: din(100),
                p_cofins: dec("7.6"),
                v_cofins: din(8),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            cofins: Some(Cofins::NaoTributado {
                cst: "01".to_owned(),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        ruim.itens[0].impostos = Some(ImpostosItem {
            cofins: Some(Cofins::Outr {
                cst: "01".to_owned(),
                v_bc: din(100),
                p_cofins: dec("3"),
                v_cofins: din(3),
            }),
            ..ImpostosItem::default()
        });
        assert!(ruim.validar().is_err());

        let mut ibs_ruim = nota_base(None);
        ibs_ruim.total_ibs_cbs = Some(TotalIbsCbs {
            v_bc: din(10_000),
            v_ibs_uf: din(60),
            v_ibs_mun: din(30),
            v_ibs: din(100),
            v_cbs: din(90),
        });
        assert!(ibs_ruim.validar().is_err());
    }
}
