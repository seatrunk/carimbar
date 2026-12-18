//! Modelo da DPS v1.01, serialização na ordem do XSD oficial e assinatura.

use crate::dsig::{Signer, assinar};
use crate::nfse::erro::ErroNfse;
use crate::nfse::identificadores::{
    ChaveNfse, CodigoMunicipio, IdDps, InscricaoFederal, NumeroDps, SerieDps,
};
use crate::nfse::tempo::{DataFiscal, DataHoraFiscal};
use crate::types::Decimal;
use crate::types::{Dinheiro, TpAmb};
use crate::xml::{Documento, Elemento, No, Nome};
use std::fmt;

/// Namespace do leiaute NFS-e.
pub const NS_NFSE: &str = "http://www.sped.fazenda.gov.br/nfse";
/// Versão do leiaute suportada.
pub const VERSAO_LEIAUTE: &str = "1.01";

/// Emitente da DPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipoEmitente {
    /// `1` — prestador.
    Prestador,
    /// `2` — tomador.
    Tomador,
    /// `3` — intermediário.
    Intermediario,
}

impl TipoEmitente {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::Prestador => 1,
            Self::Tomador => 2,
            Self::Intermediario => 3,
        }
    }
}

/// Motivo da emissão pelo tomador ou intermediário.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MotivoEmissaoTi {
    /// `1` — importação de serviço.
    Importacao,
    /// `2` — obrigação por legislação municipal.
    LegislacaoMunicipal,
    /// `3` — recusa de emissão pelo prestador.
    RecusaPrestador,
    /// `4` — rejeição da NFS-e emitida pelo prestador.
    RejeicaoPrestador,
}

impl MotivoEmissaoTi {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::Importacao => 1,
            Self::LegislacaoMunicipal => 2,
            Self::RecusaPrestador => 3,
            Self::RejeicaoPrestador => 4,
        }
    }
}

/// Situação do contribuinte perante o Simples Nacional.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpSimplesNacional {
    /// `1` — não optante.
    NaoOptante,
    /// `2` — MEI.
    Mei,
    /// `3` — ME ou EPP.
    MeEpp,
}

impl OpSimplesNacional {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::NaoOptante => 1,
            Self::Mei => 2,
            Self::MeEpp => 3,
        }
    }
}

/// Regime de apuração do Simples Nacional para ME/EPP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegimeApuracaoSimples {
    /// `1` — tributos federais e municipal pelo Simples Nacional.
    SimplesNacional,
    /// `2` — federais pelo Simples Nacional e ISSQN fora.
    FederalSimplesIssFora,
    /// `3` — federais e municipal fora do Simples Nacional.
    ForaSimplesNacional,
}

impl RegimeApuracaoSimples {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::SimplesNacional => 1,
            Self::FederalSimplesIssFora => 2,
            Self::ForaSimplesNacional => 3,
        }
    }
}

/// Regime especial de tributação.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RegimeEspecialTributacao {
    /// `0` — nenhum.
    Nenhum,
    /// `1` — ato cooperado.
    AtoCooperado,
    /// `2` — estimativa.
    Estimativa,
    /// `3` — microempresa municipal.
    MicroempresaMunicipal,
    /// `4` — notário ou registrador.
    Notario,
    /// `5` — profissional autônomo.
    ProfissionalAutonomo,
    /// `6` — sociedade de profissionais.
    SociedadeProfissionais,
    /// `9` — outros.
    Outros,
}

impl RegimeEspecialTributacao {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::Nenhum => 0,
            Self::AtoCooperado => 1,
            Self::Estimativa => 2,
            Self::MicroempresaMunicipal => 3,
            Self::Notario => 4,
            Self::ProfissionalAutonomo => 5,
            Self::SociedadeProfissionais => 6,
            Self::Outros => 9,
        }
    }
}

/// Regimes de tributação do prestador.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegimeTributario {
    /// Situação perante o Simples Nacional.
    pub op_simples_nacional: OpSimplesNacional,
    /// Regime de apuração, quando ME/EPP.
    pub regime_apuracao: Option<RegimeApuracaoSimples>,
    /// Regime especial.
    pub regime_especial: RegimeEspecialTributacao,
}

impl RegimeTributario {
    /// Regime sem optância pelo Simples Nacional e sem regime especial.
    pub fn nao_optante() -> Self {
        Self {
            op_simples_nacional: OpSimplesNacional::NaoOptante,
            regime_apuracao: None,
            regime_especial: RegimeEspecialTributacao::Nenhum,
        }
    }

    /// Regime de MEI, sem regime de apuração e sem regime especial.
    pub fn mei() -> Self {
        Self {
            op_simples_nacional: OpSimplesNacional::Mei,
            regime_apuracao: None,
            regime_especial: RegimeEspecialTributacao::Nenhum,
        }
    }
}

/// Prestador de serviços.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Prestador {
    /// CNPJ ou CPF.
    pub inscricao: InscricaoFederal,
    /// Inscrição municipal.
    pub inscricao_municipal: Option<String>,
    /// Nome ou razão social.
    pub nome: Option<String>,
    /// E-mail.
    pub email: Option<String>,
    /// Regimes de tributação.
    pub regime: RegimeTributario,
}

/// Endereço nacional de uma pessoa, no grupo `end/endNac` do leiaute.
///
/// A ordem dos elementos no XML é a do XSD: `cMun` e `CEP` em `endNac`,
/// seguidos de `xLgr`, `nro`, `xCpl` e `xBairro` dentro de `end`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EnderecoNacional {
    /// Código do município do IBGE, com 7 dígitos.
    pub municipio: CodigoMunicipio,
    /// CEP com 8 dígitos, sem máscara.
    pub cep: String,
    /// Tipo e nome do logradouro.
    pub logradouro: String,
    /// Número do imóvel.
    pub numero: String,
    /// Complemento do endereço.
    pub complemento: Option<String>,
    /// Bairro.
    pub bairro: String,
}

/// Tomador ou intermediário.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pessoa {
    /// CNPJ ou CPF.
    pub inscricao: InscricaoFederal,
    /// Inscrição municipal.
    pub inscricao_municipal: Option<String>,
    /// Nome ou razão social.
    pub nome: Option<String>,
    /// Endereço nacional.
    pub endereco: Option<EnderecoNacional>,
    /// E-mail.
    pub email: Option<String>,
}

/// Local da prestação do serviço.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalPrestacao {
    /// Município brasileiro.
    Municipio(CodigoMunicipio),
    /// País no exterior, código ISO de duas letras.
    Pais(String),
}

/// Dados da NFS-e substituída.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Substituicao {
    /// Chave da NFS-e substituída.
    pub chave: ChaveNfse,
    /// Código de justificativa.
    pub motivo: MotivoSubstituicao,
    /// Descrição do motivo, obrigatória para o código `99`.
    pub descricao: Option<String>,
}

/// Código de justificativa de substituição.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MotivoSubstituicao {
    /// `01` — desenquadramento do Simples Nacional.
    DesenquadramentoSimples,
    /// `02` — enquadramento no Simples Nacional.
    EnquadramentoSimples,
    /// `03` — inclusão retroativa de imunidade/isenção.
    InclusaoRetroativaImunidade,
    /// `04` — exclusão retroativa de imunidade/isenção.
    ExclusaoRetroativaImunidade,
    /// `05` — rejeição pelo tomador ou intermediário.
    Rejeicao,
    /// `99` — outros.
    Outros,
}

impl MotivoSubstituicao {
    /// Código no XML.
    pub fn codigo(self) -> &'static str {
        match self {
            Self::DesenquadramentoSimples => "01",
            Self::EnquadramentoSimples => "02",
            Self::InclusaoRetroativaImunidade => "03",
            Self::ExclusaoRetroativaImunidade => "04",
            Self::Rejeicao => "05",
            Self::Outros => "99",
        }
    }
}

/// Serviço prestado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Servico {
    /// Local da prestação.
    pub local_prestacao: LocalPrestacao,
    /// Código de tributação nacional do ISSQN (6 dígitos).
    pub codigo_tributacao_nacional: String,
    /// Código de tributação municipal (3 dígitos).
    pub codigo_tributacao_municipal: Option<String>,
    /// Código NBS (9 dígitos).
    pub codigo_nbs: Option<String>,
    /// Código interno do contribuinte.
    pub codigo_interno: Option<String>,
    /// Descrição do serviço.
    pub descricao: String,
    /// Informações complementares.
    pub informacoes_complementares: Option<String>,
}

/// Tributação do ISSQN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TribIssqn {
    /// `1` — operação tributável.
    Tributavel,
    /// `2` — imunidade.
    Imunidade,
    /// `3` — exportação de serviço.
    Exportacao,
    /// `4` — não incidência.
    NaoIncidencia,
}

impl TribIssqn {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::Tributavel => 1,
            Self::Imunidade => 2,
            Self::Exportacao => 3,
            Self::NaoIncidencia => 4,
        }
    }
}

/// Tipo de retenção do ISSQN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TipoRetencaoIssqn {
    /// `1` — não retido.
    NaoRetido,
    /// `2` — retido pelo tomador.
    Tomador,
    /// `3` — retido pelo intermediário.
    Intermediario,
}

impl TipoRetencaoIssqn {
    /// Código no XML.
    pub fn codigo(self) -> u8 {
        match self {
            Self::NaoRetido => 1,
            Self::Tomador => 2,
            Self::Intermediario => 3,
        }
    }
}

/// Tributação municipal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TributoMunicipal {
    /// Tributação do ISSQN.
    pub trib_issqn: TribIssqn,
    /// Retenção do ISSQN.
    pub tipo_retencao: TipoRetencaoIssqn,
    /// Alíquota em percentual, quando o município não a parametriza.
    pub aliquota: Option<Decimal>,
}

/// Total aproximado de tributos em valor monetário, por esfera.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TotalTributosValor {
    /// Tributos federais.
    pub federal: Dinheiro,
    /// Tributos estaduais.
    pub estadual: Dinheiro,
    /// Tributos municipais.
    pub municipal: Dinheiro,
}

/// Total aproximado de tributos em percentual, por esfera.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TotalTributosPercentual {
    /// Tributos federais, em percentual.
    pub federal: Decimal,
    /// Tributos estaduais, em percentual.
    pub estadual: Decimal,
    /// Tributos municipais, em percentual.
    pub municipal: Decimal,
}

/// Total aproximado de tributos do grupo `totTrib`.
///
/// Cada variante corresponde a uma alternativa do `xs:choice` do XSD, e a
/// combinação com [`OpSimplesNacional`] segue as regras `E0710`, `E0712` e
/// `E0713` aplicadas por [`Dps::validar`]: `indTotTrib` vale para MEI,
/// `pTotTribSN` para ME/EPP e as aproximações por valor ou por percentual
/// para o não optante.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TotalTributos {
    /// `indTotTrib = 0`.
    IndicadorZero,
    /// `pTotTribSN` para optante do Simples Nacional ME/EPP.
    PercentualSimplesNacional(Decimal),
    /// `vTotTrib` com os valores aproximados por esfera.
    Valor(TotalTributosValor),
    /// `pTotTrib` com os percentuais aproximados por esfera.
    Percentual(TotalTributosPercentual),
}

/// Valores do serviço e tributação.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Valores {
    /// Valor recebido pelo intermediário.
    pub valor_recebido: Option<Dinheiro>,
    /// Valor do serviço.
    pub valor_servico: Dinheiro,
    /// Desconto incondicionado.
    pub desconto_incondicional: Option<Dinheiro>,
    /// Desconto condicionado.
    pub desconto_condicional: Option<Dinheiro>,
    /// Tributo municipal.
    pub tributo_municipal: TributoMunicipal,
    /// Total aproximado de tributos.
    pub total_tributos: TotalTributos,
}

/// Destinatário do serviço no grupo IBS/CBS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Destinatario {
    /// CNPJ ou CPF.
    pub inscricao: InscricaoFederal,
    /// Nome ou razão social.
    pub nome: String,
}

/// Grupo declarado de IBS/CBS.
///
/// O MVP cobre os campos obrigatórios (`indDest`, `valores/trib/CST` e
/// `cClassTrib`) e os indicadores opcionais mais usados. Grupos de crédito
/// presumido, diferimento, imóveis e bens móveis ficam para incremento.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IbsCbs {
    /// Indicador de uso ou consumo pessoal.
    pub ind_final: Option<bool>,
    /// Código indicador da operação (6 dígitos).
    pub c_ind_op: Option<String>,
    /// Tipo de operação com ente governamental ou imóvel.
    pub tp_oper: Option<u8>,
    /// `0` quando o destinatário é o tomador; `1` quando é outra pessoa.
    pub ind_dest: u8,
    /// Destinatário, obrigatório quando `ind_dest = 1` e houver identificação.
    pub destinatario: Option<Destinatario>,
    /// CST do IBS/CBS (3 dígitos).
    pub cst: String,
    /// Classificação tributária do IBS/CBS (6 dígitos).
    pub c_class_trib: String,
}

/// Declaração de Prestação de Serviços.
///
/// A ordem dos campos no XML segue o XSD oficial. O `Id` não é armazenado:
/// [`Dps::id`] o deriva de município, inscrição, série, número e ambiente, o
/// que impede um Id divergente dos demais campos.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dps {
    /// Ambiente do XML e do endpoint.
    pub ambiente: TpAmb,
    /// Data e hora da emissão.
    pub dh_emi: DataHoraFiscal,
    /// Versão do aplicativo emissor, até 20 posições.
    pub ver_aplic: String,
    /// Série.
    pub serie: SerieDps,
    /// Número.
    pub numero: NumeroDps,
    /// Data de início da prestação.
    pub d_compet: DataFiscal,
    /// Emitente da DPS.
    pub tp_emit: TipoEmitente,
    /// Motivo da emissão pelo tomador/intermediário.
    pub c_motivo_emis_ti: Option<MotivoEmissaoTi>,
    /// Chave da NFS-e rejeitada.
    pub ch_nfse_rej: Option<ChaveNfse>,
    /// Município emissor.
    pub c_loc_emi: CodigoMunicipio,
    /// Dados da NFS-e substituída.
    pub substituicao: Option<Substituicao>,
    /// Prestador.
    pub prestador: Prestador,
    /// Tomador.
    pub tomador: Option<Pessoa>,
    /// Intermediário.
    pub intermediario: Option<Pessoa>,
    /// Serviço.
    pub servico: Servico,
    /// Valores e tributos.
    pub valores: Valores,
    /// Grupo IBS/CBS.
    pub ibs_cbs: Option<IbsCbs>,
}

impl Dps {
    /// Deriva e valida o `Id` a partir dos campos da DPS.
    pub fn id(&self) -> Result<IdDps, ErroNfse> {
        IdDps::gerar(
            &self.c_loc_emi,
            &self.prestador.inscricao,
            self.serie,
            self.numero,
            self.ambiente,
        )
    }

    /// Valida os campos que não são garantidos pelos tipos.
    ///
    /// Aplica as regras oficiais antes de assinar, de registrar a operação no
    /// journal e de qualquer chamada de rede, sempre com o código do governo
    /// na mensagem: `E0010` para a série, `E0148`, `E0247` e `E0300` para o
    /// formato do e-mail de prestador, tomador e intermediário, e `E0710`,
    /// `E0712` e `E0713` para a combinação entre `opSimpNac` e `totTrib`.
    pub fn validar(&self) -> Result<(), ErroNfse> {
        self.validar_identificacao()?;
        validar_servico(&self.servico)?;
        validar_valores(&self.valores)?;
        validar_total_tributos(
            self.prestador.regime.op_simples_nacional,
            self.valores.total_tributos,
        )?;
        if let Some(ibs_cbs) = &self.ibs_cbs {
            validar_ibs_cbs(self.ambiente, ibs_cbs)?;
            exigir_destinatario_ibs_cbs(ibs_cbs)?;
        }
        Ok(())
    }

    fn validar_identificacao(&self) -> Result<(), ErroNfse> {
        SerieDps::new(self.serie.get())?;
        self.id()?;
        exigir_texto("verAplic", &self.ver_aplic, 1, 20)?;
        validar_prestador(&self.prestador)?;
        if let Some(tomador) = &self.tomador {
            validar_pessoa("toma", "E0247", tomador)?;
        }
        if let Some(intermediario) = &self.intermediario {
            validar_pessoa("interm", "E0300", intermediario)?;
        }
        if self.ambiente == TpAmb::Producao {
            for (campo, pessoa) in [
                ("prest", Some(&self.prestador.inscricao)),
                ("toma", self.tomador.as_ref().map(|p| &p.inscricao)),
                ("interm", self.intermediario.as_ref().map(|p| &p.inscricao)),
            ] {
                if pessoa.is_some_and(InscricaoFederal::alfanumerica) {
                    return Err(ErroNfse::campo(
                        campo,
                        "CNPJ alfanumérico não é aceito na produção",
                    ));
                }
            }
        }
        if let Some(chave) = &self.ch_nfse_rej {
            ChaveNfse::parse(chave.as_str(), self.ambiente)?;
        }
        if let Some(substituicao) = &self.substituicao {
            ChaveNfse::parse(substituicao.chave.as_str(), self.ambiente)?;
            if substituicao.motivo == MotivoSubstituicao::Outros && substituicao.descricao.is_none()
            {
                return Err(ErroNfse::campo(
                    "subst/xMotivo",
                    "obrigatório quando o motivo é 99",
                ));
            }
            if let Some(descricao) = &substituicao.descricao {
                exigir_texto("subst/xMotivo", descricao, 15, 255)?;
            }
        }
        if self.tp_emit != TipoEmitente::Prestador && self.c_motivo_emis_ti.is_none() {
            return Err(ErroNfse::campo(
                "cMotivoEmisTI",
                "obrigatório quando o emitente não é o prestador",
            ));
        }
        Ok(())
    }

    /// Lê uma DPS de um documento XML já interpretado e aplica as regras de
    /// [`Dps::validar`] aos grupos que o modelo representa.
    ///
    /// O `Id` do XML precisa coincidir com o derivado de `cLocEmi`, inscrição,
    /// `serie` e `nDPS` por [`Dps::id`]; divergência é erro de validação. O
    /// valor não é armazenado. Alternativas do XSD que o modelo
    /// não representa ficam de fora da leitura — tomador, intermediário ou
    /// destinatário identificado por `NIF` ou `cNaoNIF`, e endereço no exterior
    /// em `end/endExt` —, de modo que o XML recebido segue inalterado para
    /// envio. As quatro alternativas de `totTrib` são distinguidas, inclusive
    /// `vTotTrib` e `pTotTrib`. O grupo IBS/CBS exige `<dest>` quando
    /// `indDest = 1`, com o mesmo erro de campo de [`Dps::validar`]; `dest` sem
    /// `CNPJ`, `CPF`, `NIF` ou `cNaoNIF` é recusado.
    #[cfg_attr(not(feature = "fachada"), allow(dead_code))]
    pub(crate) fn ler(documento: &Documento) -> Result<Self, ErroNfse> {
        let inf = documento
            .raiz()
            .primeiro_filho("infDPS")
            .ok_or_else(|| ErroNfse::campo("infDPS", "obrigatório"))?;
        let ambiente = TpAmb::from_codigo(&texto_limpo(inf, "tpAmb")?)
            .map_err(|erro| ErroNfse::campo("tpAmb", erro.to_string()))?;
        let dps = Self {
            ambiente,
            dh_emi: DataHoraFiscal::parse(&texto_limpo(inf, "dhEmi")?)?,
            ver_aplic: texto_obrigatorio(inf, "verAplic")?,
            serie: SerieDps::new(inteiro("serie", &texto_limpo(inf, "serie")?)?)?,
            numero: NumeroDps::new(inteiro("nDPS", &texto_limpo(inf, "nDPS")?)?)?,
            d_compet: DataFiscal::parse(&texto_limpo(inf, "dCompet")?)?,
            tp_emit: tipo_emitente(&texto_limpo(inf, "tpEmit")?)?,
            c_motivo_emis_ti: match opcional_limpo(inf, "cMotivoEmisTI") {
                Some(valor) => Some(motivo_emissao_ti(&valor)?),
                None => None,
            },
            ch_nfse_rej: match opcional_limpo(inf, "chNFSeRej") {
                Some(valor) => Some(ChaveNfse::parse(&valor, ambiente)?),
                None => None,
            },
            c_loc_emi: CodigoMunicipio::new(texto_limpo(inf, "cLocEmi")?)?,
            substituicao: match inf.primeiro_filho("subst") {
                Some(subst) => Some(ler_substituicao(subst, ambiente)?),
                None => None,
            },
            prestador: ler_prestador(filho(inf, "prest")?)?,
            tomador: match inf.primeiro_filho("toma") {
                Some(toma) => ler_pessoa(toma, "toma/CNPJ")?,
                None => None,
            },
            intermediario: match inf.primeiro_filho("interm") {
                Some(interm) => ler_pessoa(interm, "interm/CNPJ")?,
                None => None,
            },
            servico: ler_servico(filho(inf, "serv")?)?,
            valores: ler_valores(filho(inf, "valores")?)?,
            ibs_cbs: match inf.primeiro_filho("IBSCBS") {
                Some(ibs_cbs) => Some(ler_ibs_cbs(ibs_cbs, ambiente)?),
                None => None,
            },
        };
        let id_calculado = dps.id()?;
        match inf.atributo("Id") {
            Some(id) if id == id_calculado.as_str() => {}
            Some(id) => {
                return Err(ErroNfse::campo(
                    "infDPS/@Id",
                    format!("difere do Id calculado ({id_calculado}): {id:?}"),
                ));
            }
            None => return Err(ErroNfse::campo("infDPS/@Id", "obrigatório")),
        }
        dps.validar_identificacao()?;
        validar_servico(&dps.servico)?;
        validar_valores(&dps.valores)?;
        validar_total_tributos(
            dps.prestador.regime.op_simples_nacional,
            dps.valores.total_tributos,
        )?;
        if let Some(ibs_cbs) = &dps.ibs_cbs {
            validar_ibs_cbs(dps.ambiente, ibs_cbs)?;
        }
        Ok(dps)
    }

    /// Monta o documento XML da DPS (sem assinatura).
    pub fn documento(&self) -> Result<Documento, ErroNfse> {
        self.validar()?;
        let id = self.id()?;
        let mut inf = el("infDPS").com_atributo_texto("Id", id.as_str());
        inf = inf
            .com_filho(No::Elemento(txt("tpAmb", self.ambiente.codigo())))
            .com_filho(No::Elemento(txt("dhEmi", self.dh_emi.to_string())))
            .com_filho(No::Elemento(txt("verAplic", &self.ver_aplic)))
            .com_filho(No::Elemento(txt("serie", self.serie.para_xml())))
            .com_filho(No::Elemento(txt("nDPS", self.numero.para_xml())))
            .com_filho(No::Elemento(txt("dCompet", self.d_compet.to_string())))
            .com_filho(No::Elemento(txt("tpEmit", self.tp_emit.codigo())));
        if let Some(motivo) = self.c_motivo_emis_ti {
            inf = inf.com_filho(No::Elemento(txt("cMotivoEmisTI", motivo.codigo())));
        }
        // `finNFSe` existe apenas no pacote de produção restrita e só aceita 0.
        if self.ambiente == TpAmb::Homologacao {
            inf = inf.com_filho(No::Elemento(txt("finNFSe", 0)));
        }
        if let Some(chave) = &self.ch_nfse_rej {
            inf = inf.com_filho(No::Elemento(txt("chNFSeRej", chave.as_str())));
        }
        inf = inf.com_filho(No::Elemento(txt("cLocEmi", self.c_loc_emi.as_str())));
        if let Some(substituicao) = &self.substituicao {
            inf = inf.com_filho(No::Elemento(montar_substituicao(substituicao)));
        }
        inf = inf.com_filho(No::Elemento(montar_prestador(&self.prestador)));
        if let Some(tomador) = &self.tomador {
            inf = inf.com_filho(No::Elemento(montar_pessoa("toma", tomador)));
        }
        if let Some(intermediario) = &self.intermediario {
            inf = inf.com_filho(No::Elemento(montar_pessoa("interm", intermediario)));
        }
        inf = inf
            .com_filho(No::Elemento(montar_servico(&self.servico)))
            .com_filho(No::Elemento(montar_valores(&self.valores)));
        if let Some(ibs_cbs) = &self.ibs_cbs {
            inf = inf.com_filho(No::Elemento(montar_ibs_cbs(ibs_cbs, self.ambiente)));
        }

        let raiz = el("DPS")
            .com_namespace(None, NS_NFSE)
            .com_atributo_texto("versao", VERSAO_LEIAUTE)
            .com_filho(No::Elemento(inf));
        Ok(Documento::new(raiz))
    }

    /// Serializa a DPS sem assinatura.
    pub fn para_xml(&self) -> Result<String, ErroNfse> {
        Ok(self.documento()?.to_xml()?)
    }

    /// Assina a DPS com XMLDSig sobre `infDPS`.
    pub fn assinar(&self, assinante: &dyn Signer) -> Result<Documento, ErroNfse> {
        let documento = self.documento()?;
        let id = self.id()?;
        Ok(assinar(&documento, id.as_str(), assinante)?)
    }

    /// Serializa a DPS assinada.
    pub fn para_xml_assinado(&self, assinante: &dyn Signer) -> Result<String, ErroNfse> {
        Ok(self.assinar(assinante)?.to_xml()?)
    }

    /// Valida a DPS contra um XSD informado pelo chamador.
    ///
    /// Os schemas oficiais não são embutidos no crate; veja `schemas/` no
    /// repositório e `docs/contratos-fiscais.md`.
    #[cfg(feature = "xsd")]
    pub fn validar_xsd(&self, esquema: impl AsRef<std::path::Path>) -> Result<(), ErroNfse> {
        let xml = self.para_xml()?;
        crate::xml::xsd::validar(xml.as_bytes(), esquema)
            .map_err(|erro| ErroNfse::Xsd(erro.to_string()))
    }
}

fn montar_substituicao(substituicao: &Substituicao) -> Elemento {
    let mut subst = el("subst")
        .com_filho(No::Elemento(txt("chSubstda", substituicao.chave.as_str())))
        .com_filho(No::Elemento(txt("cMotivo", substituicao.motivo.codigo())));
    if let Some(descricao) = &substituicao.descricao {
        subst = subst.com_filho(No::Elemento(txt("xMotivo", descricao)));
    }
    subst
}

fn montar_prestador(prestador: &Prestador) -> Elemento {
    let mut prest = el("prest").com_filho(No::Elemento(identificacao(&prestador.inscricao)));
    if let Some(im) = &prestador.inscricao_municipal {
        prest = prest.com_filho(No::Elemento(txt("IM", im)));
    }
    if let Some(nome) = &prestador.nome {
        prest = prest.com_filho(No::Elemento(txt("xNome", nome)));
    }
    if let Some(email) = &prestador.email {
        prest = prest.com_filho(No::Elemento(txt("email", email)));
    }
    let mut reg = el("regTrib").com_filho(No::Elemento(txt(
        "opSimpNac",
        prestador.regime.op_simples_nacional.codigo(),
    )));
    if let Some(regime) = prestador.regime.regime_apuracao {
        reg = reg.com_filho(No::Elemento(txt("regApTribSN", regime.codigo())));
    }
    reg = reg.com_filho(No::Elemento(txt(
        "regEspTrib",
        prestador.regime.regime_especial.codigo(),
    )));
    prest.com_filho(No::Elemento(reg))
}

fn montar_pessoa(local: &str, pessoa: &Pessoa) -> Elemento {
    let mut elemento = el(local).com_filho(No::Elemento(identificacao(&pessoa.inscricao)));
    if let Some(im) = &pessoa.inscricao_municipal {
        elemento = elemento.com_filho(No::Elemento(txt("IM", im)));
    }
    if let Some(nome) = &pessoa.nome {
        elemento = elemento.com_filho(No::Elemento(txt("xNome", nome)));
    }
    if let Some(endereco) = &pessoa.endereco {
        elemento = elemento.com_filho(No::Elemento(montar_endereco(endereco)));
    }
    if let Some(email) = &pessoa.email {
        elemento = elemento.com_filho(No::Elemento(txt("email", email)));
    }
    elemento
}

fn montar_endereco(endereco: &EnderecoNacional) -> Elemento {
    let end_nac = el("endNac")
        .com_filho(No::Elemento(txt("cMun", endereco.municipio.as_str())))
        .com_filho(No::Elemento(txt("CEP", &endereco.cep)));
    let mut end = el("end")
        .com_filho(No::Elemento(end_nac))
        .com_filho(No::Elemento(txt("xLgr", &endereco.logradouro)))
        .com_filho(No::Elemento(txt("nro", &endereco.numero)));
    if let Some(complemento) = &endereco.complemento {
        end = end.com_filho(No::Elemento(txt("xCpl", complemento)));
    }
    end.com_filho(No::Elemento(txt("xBairro", &endereco.bairro)))
}

fn identificacao(inscricao: &InscricaoFederal) -> Elemento {
    match inscricao {
        InscricaoFederal::Cnpj(cnpj) => txt("CNPJ", cnpj.as_str()),
        InscricaoFederal::Cpf(cpf) => txt("CPF", cpf),
    }
}

fn montar_servico(servico: &Servico) -> Elemento {
    let loc = match &servico.local_prestacao {
        LocalPrestacao::Municipio(municipio) => {
            el("locPrest").com_filho(No::Elemento(txt("cLocPrestacao", municipio.as_str())))
        }
        LocalPrestacao::Pais(pais) => {
            el("locPrest").com_filho(No::Elemento(txt("cPaisPrestacao", pais)))
        }
    };
    let mut c_serv = el("cServ").com_filho(No::Elemento(txt(
        "cTribNac",
        &servico.codigo_tributacao_nacional,
    )));
    if let Some(codigo) = &servico.codigo_tributacao_municipal {
        c_serv = c_serv.com_filho(No::Elemento(txt("cTribMun", codigo)));
    }
    if let Some(codigo) = &servico.codigo_nbs {
        c_serv = c_serv.com_filho(No::Elemento(txt("cNBS", codigo)));
    }
    if let Some(codigo) = &servico.codigo_interno {
        c_serv = c_serv.com_filho(No::Elemento(txt("cIntContrib", codigo)));
    }
    c_serv = c_serv.com_filho(No::Elemento(txt("xDescServ", &servico.descricao)));
    let mut serv = el("serv")
        .com_filho(No::Elemento(loc))
        .com_filho(No::Elemento(c_serv));
    if let Some(complementares) = &servico.informacoes_complementares {
        serv = serv.com_filho(No::Elemento(
            el("infoCompl").com_filho(No::Elemento(txt("xInfComp", complementares))),
        ));
    }
    serv
}

fn montar_valores(valores: &Valores) -> Elemento {
    let mut servico_prestado = el("vServPrest");
    if let Some(recebido) = valores.valor_recebido {
        servico_prestado =
            servico_prestado.com_filho(No::Elemento(txt("vReceb", recebido.para_xml())));
    }
    servico_prestado =
        servico_prestado.com_filho(No::Elemento(txt("vServ", valores.valor_servico.para_xml())));

    let mut raiz = el("valores").com_filho(No::Elemento(servico_prestado));
    if valores.desconto_incondicional.is_some() || valores.desconto_condicional.is_some() {
        let mut descontos = el("vDescCondIncond");
        if let Some(valor) = valores.desconto_incondicional {
            descontos = descontos.com_filho(No::Elemento(txt("vDescIncond", valor.para_xml())));
        }
        if let Some(valor) = valores.desconto_condicional {
            descontos = descontos.com_filho(No::Elemento(txt("vDescCond", valor.para_xml())));
        }
        raiz = raiz.com_filho(No::Elemento(descontos));
    }
    raiz = raiz.com_filho(No::Elemento(montar_tributos(valores)));
    raiz
}

fn montar_tributos(valores: &Valores) -> Elemento {
    let mut municipal = el("tribMun").com_filho(No::Elemento(txt(
        "tribISSQN",
        valores.tributo_municipal.trib_issqn.codigo(),
    )));
    municipal = municipal.com_filho(No::Elemento(txt(
        "tpRetISSQN",
        valores.tributo_municipal.tipo_retencao.codigo(),
    )));
    if let Some(aliquota) = valores.tributo_municipal.aliquota {
        municipal = municipal.com_filho(No::Elemento(txt("pAliq", formatar_decimal(aliquota))));
    }
    let total = match valores.total_tributos {
        TotalTributos::IndicadorZero => el("totTrib").com_filho(No::Elemento(txt("indTotTrib", 0))),
        TotalTributos::PercentualSimplesNacional(percentual) => el("totTrib").com_filho(
            No::Elemento(txt("pTotTribSN", formatar_decimal(percentual))),
        ),
        TotalTributos::Valor(valor) => el("totTrib").com_filho(No::Elemento(
            el("vTotTrib")
                .com_filho(No::Elemento(txt("vTotTribFed", valor.federal.para_xml())))
                .com_filho(No::Elemento(txt("vTotTribEst", valor.estadual.para_xml())))
                .com_filho(No::Elemento(txt("vTotTribMun", valor.municipal.para_xml()))),
        )),
        TotalTributos::Percentual(percentual) => el("totTrib").com_filho(No::Elemento(
            el("pTotTrib")
                .com_filho(No::Elemento(txt(
                    "pTotTribFed",
                    formatar_decimal(percentual.federal),
                )))
                .com_filho(No::Elemento(txt(
                    "pTotTribEst",
                    formatar_decimal(percentual.estadual),
                )))
                .com_filho(No::Elemento(txt(
                    "pTotTribMun",
                    formatar_decimal(percentual.municipal),
                ))),
        )),
    };
    el("trib")
        .com_filho(No::Elemento(municipal))
        .com_filho(No::Elemento(total))
}

fn montar_ibs_cbs(ibs_cbs: &IbsCbs, ambiente: TpAmb) -> Elemento {
    let mut raiz = el("IBSCBS");
    if ambiente == TpAmb::Producao {
        raiz = raiz.com_filho(No::Elemento(txt("finNFSe", 0)));
    }
    if let Some(ind_final) = ibs_cbs.ind_final {
        raiz = raiz.com_filho(No::Elemento(txt("indFinal", u8::from(ind_final))));
    }
    if let Some(c_ind_op) = &ibs_cbs.c_ind_op {
        raiz = raiz.com_filho(No::Elemento(txt("cIndOp", c_ind_op)));
    }
    if let Some(tp_oper) = ibs_cbs.tp_oper {
        raiz = raiz.com_filho(No::Elemento(txt("tpOper", tp_oper)));
    }
    raiz = raiz.com_filho(No::Elemento(txt("indDest", ibs_cbs.ind_dest)));
    if let Some(destinatario) = &ibs_cbs.destinatario {
        let mut dest = el("dest").com_filho(No::Elemento(identificacao(&destinatario.inscricao)));
        dest = dest.com_filho(No::Elemento(txt("xNome", &destinatario.nome)));
        raiz = raiz.com_filho(No::Elemento(dest));
    }
    let cst = txt("CST", &ibs_cbs.cst);
    let class_trib = txt("cClassTrib", &ibs_cbs.c_class_trib);
    let trib = if ambiente == TpAmb::Producao {
        let g_ibs_cbs = el("gIBSCBS")
            .com_filho(No::Elemento(cst))
            .com_filho(No::Elemento(class_trib));
        el("trib").com_filho(No::Elemento(g_ibs_cbs))
    } else {
        el("trib")
            .com_filho(No::Elemento(cst))
            .com_filho(No::Elemento(class_trib))
    };
    let valores = el("valores").com_filho(No::Elemento(trib));
    raiz.com_filho(No::Elemento(valores))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn filho<'a>(pai: &'a Elemento, local: &'static str) -> Result<&'a Elemento, ErroNfse> {
    pai.primeiro_filho(local)
        .ok_or_else(|| ErroNfse::campo(local, "obrigatório"))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn texto_obrigatorio(pai: &Elemento, local: &'static str) -> Result<String, ErroNfse> {
    Ok(filho(pai, local)?.texto())
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn texto_limpo(pai: &Elemento, local: &'static str) -> Result<String, ErroNfse> {
    Ok(texto_obrigatorio(pai, local)?.trim().to_owned())
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn opcional(pai: &Elemento, local: &str) -> Option<String> {
    pai.primeiro_filho(local).map(|elemento| elemento.texto())
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn opcional_limpo(pai: &Elemento, local: &str) -> Option<String> {
    opcional(pai, local).map(|valor| valor.trim().to_owned())
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn inteiro<T: std::str::FromStr>(campo: &'static str, valor: &str) -> Result<T, ErroNfse> {
    valor
        .trim()
        .parse::<T>()
        .map_err(|_| ErroNfse::campo(campo, format!("esperado número inteiro: {valor:?}")))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn decimal_de(campo: &'static str, valor: &str) -> Result<Decimal, ErroNfse> {
    valor
        .trim()
        .parse::<Decimal>()
        .map_err(|_| ErroNfse::campo(campo, format!("esperado número decimal: {valor:?}")))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn dinheiro_de(campo: &'static str, valor: &str) -> Result<Dinheiro, ErroNfse> {
    valor
        .trim()
        .parse::<Dinheiro>()
        .map_err(|erro| ErroNfse::campo(campo, erro.to_string()))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn inscricao(elemento: &Elemento) -> Result<Option<InscricaoFederal>, ErroNfse> {
    elemento
        .primeiro_filho("CNPJ")
        .or_else(|| elemento.primeiro_filho("CPF"))
        .map(|inscricao| InscricaoFederal::parse(&inscricao.texto()))
        .transpose()
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn inscricao_de(elemento: &Elemento, campo: &'static str) -> Result<InscricaoFederal, ErroNfse> {
    inscricao(elemento)?.ok_or_else(|| ErroNfse::campo(campo, "esperado CNPJ ou CPF"))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn tipo_emitente(valor: &str) -> Result<TipoEmitente, ErroNfse> {
    match inteiro::<u8>("tpEmit", valor)? {
        1 => Ok(TipoEmitente::Prestador),
        2 => Ok(TipoEmitente::Tomador),
        3 => Ok(TipoEmitente::Intermediario),
        _ => Err(ErroNfse::campo(
            "tpEmit",
            format!("esperado 1..=3: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn motivo_emissao_ti(valor: &str) -> Result<MotivoEmissaoTi, ErroNfse> {
    match inteiro::<u8>("cMotivoEmisTI", valor)? {
        1 => Ok(MotivoEmissaoTi::Importacao),
        2 => Ok(MotivoEmissaoTi::LegislacaoMunicipal),
        3 => Ok(MotivoEmissaoTi::RecusaPrestador),
        4 => Ok(MotivoEmissaoTi::RejeicaoPrestador),
        _ => Err(ErroNfse::campo(
            "cMotivoEmisTI",
            format!("esperado 1..=4: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn op_simples_nacional(valor: &str) -> Result<OpSimplesNacional, ErroNfse> {
    match inteiro::<u8>("prest/regTrib/opSimpNac", valor)? {
        1 => Ok(OpSimplesNacional::NaoOptante),
        2 => Ok(OpSimplesNacional::Mei),
        3 => Ok(OpSimplesNacional::MeEpp),
        _ => Err(ErroNfse::campo(
            "prest/regTrib/opSimpNac",
            format!("esperado 1..=3: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn regime_apuracao_simples(valor: &str) -> Result<RegimeApuracaoSimples, ErroNfse> {
    match inteiro::<u8>("prest/regTrib/regApTribSN", valor)? {
        1 => Ok(RegimeApuracaoSimples::SimplesNacional),
        2 => Ok(RegimeApuracaoSimples::FederalSimplesIssFora),
        3 => Ok(RegimeApuracaoSimples::ForaSimplesNacional),
        _ => Err(ErroNfse::campo(
            "prest/regTrib/regApTribSN",
            format!("esperado 1..=3: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn regime_especial(valor: &str) -> Result<RegimeEspecialTributacao, ErroNfse> {
    match inteiro::<u8>("prest/regTrib/regEspTrib", valor)? {
        0 => Ok(RegimeEspecialTributacao::Nenhum),
        1 => Ok(RegimeEspecialTributacao::AtoCooperado),
        2 => Ok(RegimeEspecialTributacao::Estimativa),
        3 => Ok(RegimeEspecialTributacao::MicroempresaMunicipal),
        4 => Ok(RegimeEspecialTributacao::Notario),
        5 => Ok(RegimeEspecialTributacao::ProfissionalAutonomo),
        6 => Ok(RegimeEspecialTributacao::SociedadeProfissionais),
        9 => Ok(RegimeEspecialTributacao::Outros),
        _ => Err(ErroNfse::campo(
            "prest/regTrib/regEspTrib",
            format!("esperado 0..=6 ou 9: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn motivo_substituicao(valor: &str) -> Result<MotivoSubstituicao, ErroNfse> {
    match valor {
        "01" => Ok(MotivoSubstituicao::DesenquadramentoSimples),
        "02" => Ok(MotivoSubstituicao::EnquadramentoSimples),
        "03" => Ok(MotivoSubstituicao::InclusaoRetroativaImunidade),
        "04" => Ok(MotivoSubstituicao::ExclusaoRetroativaImunidade),
        "05" => Ok(MotivoSubstituicao::Rejeicao),
        "99" => Ok(MotivoSubstituicao::Outros),
        _ => Err(ErroNfse::campo(
            "subst/cMotivo",
            format!("esperado 01..05 ou 99: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn trib_issqn(valor: &str) -> Result<TribIssqn, ErroNfse> {
    match inteiro::<u8>("valores/trib/tribMun/tribISSQN", valor)? {
        1 => Ok(TribIssqn::Tributavel),
        2 => Ok(TribIssqn::Imunidade),
        3 => Ok(TribIssqn::Exportacao),
        4 => Ok(TribIssqn::NaoIncidencia),
        _ => Err(ErroNfse::campo(
            "valores/trib/tribMun/tribISSQN",
            format!("esperado 1..=4: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn tipo_retencao(valor: &str) -> Result<TipoRetencaoIssqn, ErroNfse> {
    match inteiro::<u8>("valores/trib/tribMun/tpRetISSQN", valor)? {
        1 => Ok(TipoRetencaoIssqn::NaoRetido),
        2 => Ok(TipoRetencaoIssqn::Tomador),
        3 => Ok(TipoRetencaoIssqn::Intermediario),
        _ => Err(ErroNfse::campo(
            "valores/trib/tribMun/tpRetISSQN",
            format!("esperado 1..=3: {valor:?}"),
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_substituicao(subst: &Elemento, ambiente: TpAmb) -> Result<Substituicao, ErroNfse> {
    Ok(Substituicao {
        chave: ChaveNfse::parse(&texto_limpo(subst, "chSubstda")?, ambiente)?,
        motivo: motivo_substituicao(&texto_limpo(subst, "cMotivo")?)?,
        descricao: opcional(subst, "xMotivo"),
    })
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_prestador(prest: &Elemento) -> Result<Prestador, ErroNfse> {
    let regime = filho(prest, "regTrib")?;
    Ok(Prestador {
        inscricao: inscricao_de(prest, "prest/CNPJ")?,
        inscricao_municipal: opcional(prest, "IM"),
        nome: opcional(prest, "xNome"),
        email: opcional(prest, "email"),
        regime: RegimeTributario {
            op_simples_nacional: op_simples_nacional(&texto_limpo(regime, "opSimpNac")?)?,
            regime_apuracao: match opcional_limpo(regime, "regApTribSN") {
                Some(valor) => Some(regime_apuracao_simples(&valor)?),
                None => None,
            },
            regime_especial: regime_especial(&texto_limpo(regime, "regEspTrib")?)?,
        },
    })
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn identificacao_alternativa(pessoa: &Elemento) -> bool {
    pessoa.primeiro_filho("NIF").is_some() || pessoa.primeiro_filho("cNaoNIF").is_some()
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_pessoa(pessoa: &Elemento, campo: &'static str) -> Result<Option<Pessoa>, ErroNfse> {
    let Some(inscricao) = inscricao(pessoa)? else {
        if identificacao_alternativa(pessoa) {
            return Ok(None);
        }
        return Err(ErroNfse::campo(campo, "esperado CNPJ, CPF, NIF ou cNaoNIF"));
    };
    let endereco = match pessoa.primeiro_filho("end") {
        Some(end) => ler_endereco(end)?,
        None => None,
    };
    Ok(Some(Pessoa {
        inscricao,
        inscricao_municipal: opcional(pessoa, "IM"),
        nome: opcional(pessoa, "xNome"),
        endereco,
        email: opcional(pessoa, "email"),
    }))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_endereco(end: &Elemento) -> Result<Option<EnderecoNacional>, ErroNfse> {
    let Some(end_nac) = end.primeiro_filho("endNac") else {
        return Ok(None);
    };
    Ok(Some(EnderecoNacional {
        municipio: CodigoMunicipio::new(texto_limpo(end_nac, "cMun")?)?,
        cep: texto_limpo(end_nac, "CEP")?,
        logradouro: texto_limpo(end, "xLgr")?,
        numero: texto_limpo(end, "nro")?,
        complemento: opcional(end, "xCpl"),
        bairro: texto_limpo(end, "xBairro")?,
    }))
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_servico(servico: &Elemento) -> Result<Servico, ErroNfse> {
    let local = filho(servico, "locPrest")?;
    let local_prestacao = match (
        local.primeiro_filho("cLocPrestacao"),
        local.primeiro_filho("cPaisPrestacao"),
    ) {
        (Some(municipio), _) => {
            LocalPrestacao::Municipio(CodigoMunicipio::new(municipio.texto().trim())?)
        }
        (None, Some(pais)) => LocalPrestacao::Pais(pais.texto()),
        (None, None) => {
            return Err(ErroNfse::campo(
                "serv/locPrest",
                "esperado cLocPrestacao ou cPaisPrestacao",
            ));
        }
    };
    let c_serv = filho(servico, "cServ")?;
    Ok(Servico {
        local_prestacao,
        codigo_tributacao_nacional: texto_obrigatorio(c_serv, "cTribNac")?,
        codigo_tributacao_municipal: opcional(c_serv, "cTribMun"),
        codigo_nbs: opcional(c_serv, "cNBS"),
        codigo_interno: opcional(c_serv, "cIntContrib"),
        descricao: texto_obrigatorio(c_serv, "xDescServ")?,
        informacoes_complementares: servico
            .primeiro_filho("infoCompl")
            .and_then(|info| info.primeiro_filho("xInfComp"))
            .map(|complementares| complementares.texto()),
    })
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_valores(valores: &Elemento) -> Result<Valores, ErroNfse> {
    let servico_prestado = filho(valores, "vServPrest")?;
    let descontos = valores.primeiro_filho("vDescCondIncond");
    let trib = filho(valores, "trib")?;
    let municipal = filho(trib, "tribMun")?;
    let total = filho(trib, "totTrib")?;
    let valor_recebido = servico_prestado
        .primeiro_filho("vReceb")
        .map(|elemento| dinheiro_de("valores/vServPrest/vReceb", &elemento.texto()))
        .transpose()?;
    let valor_servico = dinheiro_de(
        "valores/vServPrest/vServ",
        &texto_limpo(servico_prestado, "vServ")?,
    )?;
    let desconto_incondicional = descontos
        .and_then(|elemento| elemento.primeiro_filho("vDescIncond"))
        .map(|elemento| dinheiro_de("valores/vDescCondIncond/vDescIncond", &elemento.texto()))
        .transpose()?;
    let desconto_condicional = descontos
        .and_then(|elemento| elemento.primeiro_filho("vDescCond"))
        .map(|elemento| dinheiro_de("valores/vDescCondIncond/vDescCond", &elemento.texto()))
        .transpose()?;
    let aliquota = municipal
        .primeiro_filho("pAliq")
        .map(|elemento| decimal_de("valores/trib/tribMun/pAliq", &elemento.texto()))
        .transpose()?;
    let total_tributos = ler_total_tributos(total)?;
    Ok(Valores {
        valor_recebido,
        valor_servico,
        desconto_incondicional,
        desconto_condicional,
        tributo_municipal: TributoMunicipal {
            trib_issqn: trib_issqn(&texto_limpo(municipal, "tribISSQN")?)?,
            tipo_retencao: tipo_retencao(&texto_limpo(municipal, "tpRetISSQN")?)?,
            aliquota,
        },
        total_tributos,
    })
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_total_tributos(total: &Elemento) -> Result<TotalTributos, ErroNfse> {
    if let Some(percentual) = total.primeiro_filho("pTotTribSN") {
        let valor = decimal_de("valores/trib/totTrib/pTotTribSN", &percentual.texto())?;
        return Ok(TotalTributos::PercentualSimplesNacional(valor));
    }
    if let Some(valor) = total.primeiro_filho("vTotTrib") {
        return Ok(TotalTributos::Valor(TotalTributosValor {
            federal: dinheiro_de(
                "valores/trib/totTrib/vTotTrib/vTotTribFed",
                &texto_limpo(valor, "vTotTribFed")?,
            )?,
            estadual: dinheiro_de(
                "valores/trib/totTrib/vTotTrib/vTotTribEst",
                &texto_limpo(valor, "vTotTribEst")?,
            )?,
            municipal: dinheiro_de(
                "valores/trib/totTrib/vTotTrib/vTotTribMun",
                &texto_limpo(valor, "vTotTribMun")?,
            )?,
        }));
    }
    if let Some(percentual) = total.primeiro_filho("pTotTrib") {
        return Ok(TotalTributos::Percentual(TotalTributosPercentual {
            federal: decimal_de(
                "valores/trib/totTrib/pTotTrib/pTotTribFed",
                &texto_limpo(percentual, "pTotTribFed")?,
            )?,
            estadual: decimal_de(
                "valores/trib/totTrib/pTotTrib/pTotTribEst",
                &texto_limpo(percentual, "pTotTribEst")?,
            )?,
            municipal: decimal_de(
                "valores/trib/totTrib/pTotTrib/pTotTribMun",
                &texto_limpo(percentual, "pTotTribMun")?,
            )?,
        }));
    }
    let indicador = inteiro::<u8>(
        "valores/trib/totTrib/indTotTrib",
        &texto_limpo(total, "indTotTrib")?,
    )?;
    match indicador {
        0 => Ok(TotalTributos::IndicadorZero),
        _ => Err(ErroNfse::campo(
            "valores/trib/totTrib/indTotTrib",
            "esperado 0",
        )),
    }
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn ler_ibs_cbs(raiz: &Elemento, ambiente: TpAmb) -> Result<IbsCbs, ErroNfse> {
    let trib = filho(filho(raiz, "valores")?, "trib")?;
    let tributos = if ambiente == TpAmb::Producao {
        filho(trib, "gIBSCBS")?
    } else if trib.primeiro_filho("CST").is_some() || trib.primeiro_filho("cClassTrib").is_some() {
        trib
    } else {
        trib.primeiro_filho("gIBSCBS").unwrap_or(trib)
    };
    let ind_dest = inteiro("IBSCBS/indDest", &texto_limpo(raiz, "indDest")?)?;
    let dest = raiz.primeiro_filho("dest");
    if ind_dest == 1 && dest.is_none() {
        return Err(ErroNfse::campo(
            "IBSCBS/dest",
            "obrigatório quando indDest = 1",
        ));
    }
    Ok(IbsCbs {
        ind_final: match raiz.primeiro_filho("indFinal") {
            Some(elemento) => Some(indicador_final(&elemento.texto())?),
            None => None,
        },
        c_ind_op: opcional(raiz, "cIndOp"),
        tp_oper: match raiz.primeiro_filho("tpOper") {
            Some(elemento) => Some(inteiro("IBSCBS/tpOper", &elemento.texto())?),
            None => None,
        },
        ind_dest,
        destinatario: match dest {
            Some(destinatario) => match inscricao(destinatario)? {
                Some(inscricao) => Some(Destinatario {
                    inscricao,
                    nome: texto_obrigatorio(destinatario, "xNome")?,
                }),
                None if identificacao_alternativa(destinatario) => None,
                None => {
                    return Err(ErroNfse::campo(
                        "IBSCBS/dest/CNPJ",
                        "esperado CNPJ, CPF, NIF ou cNaoNIF",
                    ));
                }
            },
            None => None,
        },
        cst: texto_obrigatorio(tributos, "CST")?,
        c_class_trib: texto_obrigatorio(tributos, "cClassTrib")?,
    })
}

#[cfg_attr(not(feature = "fachada"), allow(dead_code))]
fn indicador_final(valor: &str) -> Result<bool, ErroNfse> {
    match inteiro::<u8>("IBSCBS/indFinal", valor)? {
        0 => Ok(false),
        1 => Ok(true),
        _ => Err(ErroNfse::campo(
            "IBSCBS/indFinal",
            format!("esperado 0 ou 1: {valor:?}"),
        )),
    }
}

fn validar_prestador(prestador: &Prestador) -> Result<(), ErroNfse> {
    if let Some(im) = &prestador.inscricao_municipal {
        exigir_texto("prest/IM", im, 1, 15)?;
    }
    if let Some(nome) = &prestador.nome {
        exigir_texto("prest/xNome", nome, 1, 300)?;
    }
    if let Some(email) = &prestador.email {
        validar_email("prest/email", "E0148", email)?;
    }
    if prestador.regime.regime_apuracao.is_some()
        && prestador.regime.op_simples_nacional != OpSimplesNacional::MeEpp
    {
        return Err(ErroNfse::campo(
            "prest/regTrib/regApTribSN",
            "só é aceito para opSimpNac = 3 (ME/EPP)",
        ));
    }
    Ok(())
}

fn validar_pessoa(
    campo: &'static str,
    codigo_email: &'static str,
    pessoa: &Pessoa,
) -> Result<(), ErroNfse> {
    if let Some(im) = &pessoa.inscricao_municipal {
        exigir_texto("IM", im, 1, 15).map_err(|_| ErroNfse::campo(campo, "IM inválida"))?;
    }
    if let Some(nome) = &pessoa.nome {
        exigir_texto("xNome", nome, 1, 300)?;
    }
    if let Some(endereco) = &pessoa.endereco {
        validar_endereco(endereco)?;
    }
    if let Some(email) = &pessoa.email {
        validar_email("email", codigo_email, email)?;
    }
    Ok(())
}

fn validar_endereco(endereco: &EnderecoNacional) -> Result<(), ErroNfse> {
    exigir_digitos("end/endNac/cMun", endereco.municipio.as_str(), 7)?;
    exigir_digitos("end/endNac/CEP", &endereco.cep, 8)?;
    exigir_texto("end/xLgr", &endereco.logradouro, 1, 255)?;
    exigir_texto("end/nro", &endereco.numero, 1, 60)?;
    if let Some(complemento) = &endereco.complemento {
        exigir_texto("end/xCpl", complemento, 1, 156)?;
    }
    exigir_texto("end/xBairro", &endereco.bairro, 1, 60)?;
    Ok(())
}

fn validar_email(campo: &'static str, codigo: &'static str, valor: &str) -> Result<(), ErroNfse> {
    exigir_texto(campo, valor, 1, 80)?;
    if email_valido(valor) {
        return Ok(());
    }
    Err(ErroNfse::regra(
        codigo,
        campo,
        format!("formato de e-mail inválido: {valor:?}"),
    ))
}

fn email_valido(valor: &str) -> bool {
    if valor.chars().any(char::is_whitespace) {
        return false;
    }
    let Some((local, dominio)) = valor.split_once('@') else {
        return false;
    };
    if local.is_empty() || dominio.is_empty() || dominio.contains('@') {
        return false;
    }
    dominio.split('.').count() >= 2 && dominio.split('.').all(|rotulo| !rotulo.is_empty())
}

fn validar_total_tributos(
    op_simples_nacional: OpSimplesNacional,
    total_tributos: TotalTributos,
) -> Result<(), ErroNfse> {
    match (op_simples_nacional, total_tributos) {
        (OpSimplesNacional::Mei, TotalTributos::PercentualSimplesNacional(_)) => {
            Err(ErroNfse::regra(
                "E0710",
                "valores/trib/totTrib/pTotTribSN",
                "pTotTribSN não é aceito para opSimpNac = 2 (MEI)",
            ))
        }
        (OpSimplesNacional::MeEpp, TotalTributos::IndicadorZero) => Err(ErroNfse::regra(
            "E0712",
            "valores/trib/totTrib/indTotTrib",
            "indTotTrib não é aceito para opSimpNac = 3 (ME/EPP)",
        )),
        (OpSimplesNacional::NaoOptante, TotalTributos::IndicadorZero) => Err(ErroNfse::regra(
            "E0713",
            "valores/trib/totTrib/indTotTrib",
            "indTotTrib não é aceito para opSimpNac = 1 (não optante)",
        )),
        (OpSimplesNacional::NaoOptante, TotalTributos::PercentualSimplesNacional(_)) => {
            Err(ErroNfse::regra(
                "E0713",
                "valores/trib/totTrib/pTotTribSN",
                "pTotTribSN não é aceito para opSimpNac = 1 (não optante)",
            ))
        }
        _ => Ok(()),
    }
}

fn validar_servico(servico: &Servico) -> Result<(), ErroNfse> {
    if let LocalPrestacao::Pais(pais) = &servico.local_prestacao
        && (pais.len() != 2 || !pais.bytes().all(|b| b.is_ascii_uppercase()))
    {
        return Err(ErroNfse::campo(
            "serv/locPrest/cPaisPrestacao",
            "esperado código ISO de 2 letras maiúsculas",
        ));
    }
    exigir_digitos(
        "serv/cServ/cTribNac",
        &servico.codigo_tributacao_nacional,
        6,
    )?;
    if let Some(codigo) = &servico.codigo_tributacao_municipal {
        exigir_digitos("serv/cServ/cTribMun", codigo, 3)?;
    }
    if let Some(codigo) = &servico.codigo_nbs {
        exigir_digitos("serv/cServ/cNBS", codigo, 9)?;
    }
    if let Some(codigo) = &servico.codigo_interno {
        let valido =
            (1..=20).contains(&codigo.len()) && codigo.bytes().all(|b| b.is_ascii_alphanumeric());
        if !valido {
            return Err(ErroNfse::campo(
                "serv/cServ/cIntContrib",
                "esperado 1 a 20 letras ou dígitos",
            ));
        }
    }
    exigir_texto("serv/cServ/xDescServ", &servico.descricao, 1, 2000)?;
    if let Some(complementares) = &servico.informacoes_complementares {
        exigir_texto("serv/infoCompl/xInfComp", complementares, 1, 2000)?;
    }
    Ok(())
}

fn validar_valores(valores: &Valores) -> Result<(), ErroNfse> {
    validar_dinheiro("valores/vServPrest/vServ", valores.valor_servico)?;
    if let Some(valor) = valores.valor_recebido {
        validar_dinheiro("valores/vServPrest/vReceb", valor)?;
    }
    if let Some(valor) = valores.desconto_incondicional {
        validar_dinheiro("valores/vDescCondIncond/vDescIncond", valor)?;
    }
    if let Some(valor) = valores.desconto_condicional {
        validar_dinheiro("valores/vDescCondIncond/vDescCond", valor)?;
    }
    if let Some(aliquota) = valores.tributo_municipal.aliquota
        && (aliquota.is_sign_negative() || aliquota.scale() > 2 || aliquota > Decimal::new(999, 2))
    {
        return Err(ErroNfse::campo(
            "valores/trib/tribMun/pAliq",
            "percentual entre 0 e 9,99 com até 2 casas",
        ));
    }
    if let TotalTributos::PercentualSimplesNacional(percentual) = valores.total_tributos
        && (percentual.is_sign_negative()
            || percentual.scale() > 2
            || percentual > Decimal::new(9999, 2))
    {
        return Err(ErroNfse::campo(
            "valores/trib/totTrib/pTotTribSN",
            "percentual entre 0 e 99,99 com até 2 casas",
        ));
    }
    match valores.total_tributos {
        TotalTributos::Valor(valor) => {
            validar_dinheiro("valores/trib/totTrib/vTotTrib/vTotTribFed", valor.federal)?;
            validar_dinheiro("valores/trib/totTrib/vTotTrib/vTotTribEst", valor.estadual)?;
            validar_dinheiro("valores/trib/totTrib/vTotTrib/vTotTribMun", valor.municipal)?;
        }
        TotalTributos::Percentual(percentual) => {
            validar_percentual_aproximado(
                "valores/trib/totTrib/pTotTrib/pTotTribFed",
                percentual.federal,
            )?;
            validar_percentual_aproximado(
                "valores/trib/totTrib/pTotTrib/pTotTribEst",
                percentual.estadual,
            )?;
            validar_percentual_aproximado(
                "valores/trib/totTrib/pTotTrib/pTotTribMun",
                percentual.municipal,
            )?;
        }
        TotalTributos::IndicadorZero | TotalTributos::PercentualSimplesNacional(_) => {}
    }
    Ok(())
}

fn validar_percentual_aproximado(campo: &'static str, valor: Decimal) -> Result<(), ErroNfse> {
    if valor.is_sign_negative() || valor.scale() > 2 || valor > Decimal::new(99_999, 2) {
        return Err(ErroNfse::campo(
            campo,
            "percentual entre 0 e 999,99 com até 2 casas",
        ));
    }
    Ok(())
}

fn validar_dinheiro(campo: &'static str, valor: Dinheiro) -> Result<(), ErroNfse> {
    // TSDec15V2: até 15 dígitos inteiros, ponto e duas casas.
    if valor.para_xml().len() > 18 {
        return Err(ErroNfse::campo(campo, "valor acima de 15 dígitos inteiros"));
    }
    Ok(())
}

fn exigir_destinatario_ibs_cbs(ibs_cbs: &IbsCbs) -> Result<(), ErroNfse> {
    if ibs_cbs.ind_dest == 1 && ibs_cbs.destinatario.is_none() {
        return Err(ErroNfse::campo(
            "IBSCBS/dest",
            "obrigatório quando indDest = 1",
        ));
    }
    Ok(())
}

fn validar_ibs_cbs(ambiente: TpAmb, ibs_cbs: &IbsCbs) -> Result<(), ErroNfse> {
    if ibs_cbs.ind_dest > 1 {
        return Err(ErroNfse::campo("IBSCBS/indDest", "esperado 0 ou 1"));
    }
    if let Some(c_ind_op) = &ibs_cbs.c_ind_op {
        exigir_digitos("IBSCBS/cIndOp", c_ind_op, 6)?;
    } else if ambiente == TpAmb::Producao {
        return Err(ErroNfse::campo(
            "IBSCBS/cIndOp",
            "obrigatório no ambiente de produção",
        ));
    }
    if let Some(tp_oper) = ibs_cbs.tp_oper
        && !(1..=6).contains(&tp_oper)
    {
        return Err(ErroNfse::campo("IBSCBS/tpOper", "esperado 1..=6"));
    }
    if let Some(destinatario) = &ibs_cbs.destinatario {
        exigir_texto("IBSCBS/dest/xNome", &destinatario.nome, 1, 150)?;
    }
    exigir_digitos("IBSCBS/valores/trib/CST", &ibs_cbs.cst, 3)?;
    exigir_digitos("IBSCBS/valores/trib/cClassTrib", &ibs_cbs.c_class_trib, 6)?;
    Ok(())
}

pub(crate) fn el(local: &str) -> Elemento {
    Elemento::new(Nome::new(local))
}

pub(crate) fn txt(local: &str, valor: impl ToString) -> Elemento {
    el(local).com_texto(valor.to_string())
}

pub(crate) fn exigir_texto(
    campo: &'static str,
    valor: &str,
    minimo: usize,
    maximo: usize,
) -> Result<(), ErroNfse> {
    let tamanho = valor.chars().count();
    if tamanho < minimo || tamanho > maximo {
        return Err(ErroNfse::campo(
            campo,
            format!("esperado {minimo}..={maximo} caracteres, recebido {tamanho}"),
        ));
    }
    Ok(())
}

pub(crate) fn exigir_digitos(
    campo: &'static str,
    valor: &str,
    tamanho: usize,
) -> Result<(), ErroNfse> {
    if valor.len() != tamanho || !valor.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ErroNfse::campo(
            campo,
            format!("esperado {tamanho} dígitos: {valor:?}"),
        ));
    }
    Ok(())
}

pub(crate) fn formatar_decimal(valor: Decimal) -> String {
    format!("{valor:.2}")
}

impl fmt::Display for TipoEmitente {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.codigo())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dps_xml(op_simples_nacional: u8, total_tributos: &str) -> String {
        format!(
            r#"<DPS xmlns="{NS_NFSE}" versao="{VERSAO_LEIAUTE}"><infDPS Id="DPS355030810000000100013600001000000000000001"><tpAmb>2</tpAmb><dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.0.4</verAplic><serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi><prest><CNPJ>00000001000136</CNPJ><regTrib><opSimpNac>{op_simples_nacional}</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest><serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun><totTrib>{total_tributos}</totTrib></trib></valores></infDPS></DPS>"#
        )
    }

    fn ler(op_simples_nacional: u8, total_tributos: &str) -> Result<Dps, ErroNfse> {
        let xml = dps_xml(op_simples_nacional, total_tributos);
        let documento = Documento::parse(xml.as_bytes()).expect("XML sintético");
        Dps::ler(&documento)
    }

    #[test]
    fn le_total_de_tributos_em_valor_e_em_percentual() {
        let valor = ler(
            1,
            "<vTotTrib><vTotTribFed>1.00</vTotTribFed><vTotTribEst>0.50</vTotTribEst><vTotTribMun>0.25</vTotTribMun></vTotTrib>",
        )
        .expect("não optante com vTotTrib");
        assert_eq!(
            valor.valores.total_tributos,
            TotalTributos::Valor(TotalTributosValor {
                federal: "1.00".parse::<Dinheiro>().expect("federal"),
                estadual: "0.50".parse::<Dinheiro>().expect("estadual"),
                municipal: "0.25".parse::<Dinheiro>().expect("municipal"),
            })
        );

        let percentual = ler(
            1,
            "<pTotTrib><pTotTribFed>1.50</pTotTribFed><pTotTribEst>0.50</pTotTribEst><pTotTribMun>0.25</pTotTribMun></pTotTrib>",
        )
        .expect("não optante com pTotTrib");
        assert_eq!(
            percentual.valores.total_tributos,
            TotalTributos::Percentual(TotalTributosPercentual {
                federal: Decimal::new(150, 2),
                estadual: Decimal::new(50, 2),
                municipal: Decimal::new(25, 2),
            })
        );
    }

    #[test]
    fn le_total_de_tributos_do_simples_nacional() {
        let indicador = ler(2, "<indTotTrib>0</indTotTrib>").expect("MEI com indTotTrib");
        assert_eq!(
            indicador.valores.total_tributos,
            TotalTributos::IndicadorZero
        );

        let percentual = ler(3, "<pTotTribSN>1.50</pTotTribSN>").expect("ME/EPP com pTotTribSN");
        assert_eq!(
            percentual.valores.total_tributos,
            TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2))
        );
    }

    #[test]
    fn le_total_de_tributos_recusa_indicador_fora_do_dominio() {
        let erro = ler(2, "<indTotTrib>9</indTotTrib>").expect_err("indicador inválido");
        assert!(
            erro.to_string().contains("indTotTrib"),
            "mensagem sem o campo: {erro}"
        );
    }

    #[test]
    fn le_nao_optante_com_indicador_falha_com_e0713() {
        let erro = ler(1, "<indTotTrib>0</indTotTrib>").expect_err("não optante com indTotTrib");
        assert!(erro.to_string().contains("E0713"), "mensagem: {erro}");
    }

    fn dps_completa(ambiente: TpAmb) -> Dps {
        Dps {
            ambiente,
            dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
            ver_aplic: "carimbar-0.0.4".to_owned(),
            serie: SerieDps::new(3).expect("série"),
            numero: NumeroDps::new(42).expect("número"),
            d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
            tp_emit: TipoEmitente::Prestador,
            c_motivo_emis_ti: None,
            ch_nfse_rej: None,
            c_loc_emi: CodigoMunicipio::new("3550308").expect("município"),
            substituicao: None,
            prestador: Prestador {
                inscricao: InscricaoFederal::parse("00000001000136").expect("CNPJ"),
                inscricao_municipal: Some("12345".to_owned()),
                nome: Some("Empresa Sintetica".to_owned()),
                email: Some("fiscal@exemplo.com.br".to_owned()),
                regime: RegimeTributario::mei(),
            },
            tomador: Some(Pessoa {
                inscricao: InscricaoFederal::parse("52998224725").expect("CPF"),
                inscricao_municipal: None,
                nome: Some("Tomador Sintetico".to_owned()),
                endereco: Some(EnderecoNacional {
                    municipio: CodigoMunicipio::new("3550308").expect("município"),
                    cep: "01001000".to_owned(),
                    logradouro: "Rua A".to_owned(),
                    numero: "100".to_owned(),
                    complemento: Some("Sala 1".to_owned()),
                    bairro: "Centro".to_owned(),
                }),
                email: Some("tomador@exemplo.com.br".to_owned()),
            }),
            intermediario: None,
            servico: Servico {
                local_prestacao: LocalPrestacao::Municipio(
                    CodigoMunicipio::new("3550308").expect("município"),
                ),
                codigo_tributacao_nacional: "010101".to_owned(),
                codigo_tributacao_municipal: Some("001".to_owned()),
                codigo_nbs: Some("123456789".to_owned()),
                codigo_interno: Some("ABC123".to_owned()),
                descricao: "Servico sintetico de teste".to_owned(),
                informacoes_complementares: Some("Informacao complementar".to_owned()),
            },
            valores: Valores {
                valor_recebido: Some("9.00".parse::<Dinheiro>().expect("vReceb")),
                valor_servico: "10.00".parse::<Dinheiro>().expect("vServ"),
                desconto_incondicional: Some("0.50".parse::<Dinheiro>().expect("vDescIncond")),
                desconto_condicional: Some("0.25".parse::<Dinheiro>().expect("vDescCond")),
                tributo_municipal: TributoMunicipal {
                    trib_issqn: TribIssqn::Tributavel,
                    tipo_retencao: TipoRetencaoIssqn::NaoRetido,
                    aliquota: Some(Decimal::new(500, 2)),
                },
                total_tributos: TotalTributos::IndicadorZero,
            },
            ibs_cbs: Some(IbsCbs {
                ind_final: Some(false),
                c_ind_op: Some("100301".to_owned()),
                tp_oper: None,
                ind_dest: 1,
                destinatario: Some(Destinatario {
                    inscricao: InscricaoFederal::parse("12345678000195").expect("CNPJ"),
                    nome: "Destinatario Sintetico".to_owned(),
                }),
                cst: "000".to_owned(),
                c_class_trib: "000001".to_owned(),
            }),
        }
    }

    fn ler_fixture(nome: &str) -> Result<Dps, ErroNfse> {
        let caminho = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(nome);
        let xml = std::fs::read(caminho).expect("fixture");
        let documento = Documento::parse(&xml).expect("XML da fixture");
        Dps::ler(&documento)
    }

    #[test]
    fn ida_e_volta_da_dps_com_ibs_cbs_nos_dois_ambientes() {
        for ambiente in [TpAmb::Homologacao, TpAmb::Producao] {
            let dps = dps_completa(ambiente);
            let documento = dps.documento().expect("documento");
            let xml = documento.to_xml().expect("XML");
            if ambiente == TpAmb::Producao {
                assert!(
                    xml.contains("<IBSCBS><finNFSe>0</finNFSe>"),
                    "produção deve declarar finNFSe dentro de IBSCBS: {xml}"
                );
            } else {
                assert!(
                    xml.contains("<tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>"),
                    "produção restrita mantém finNFSe em infDPS: {xml}"
                );
                assert!(!xml.contains("<IBSCBS><finNFSe>"));
            }
            assert_eq!(Dps::ler(&documento).expect("leitura"), dps);
        }
    }

    #[test]
    fn le_fixtures_de_ibs_cbs_por_ambiente() {
        let producao = ler_fixture("dps_ibscbs_producao.xml").expect("produção");
        assert_eq!(producao.ambiente, TpAmb::Producao);
        let ibs = producao.ibs_cbs.expect("IBS/CBS de produção");
        assert_eq!(ibs.c_ind_op.as_deref(), Some("100301"));
        assert_eq!(ibs.cst, "000");
        assert_eq!(ibs.c_class_trib, "000001");
        assert_eq!(
            ibs.destinatario.expect("destinatário").inscricao.as_str(),
            "12345678000195"
        );

        let producao_cnaonif =
            ler_fixture("dps_ibscbs_producao_cnaonif.xml").expect("produção sem NIF");
        assert!(
            producao_cnaonif
                .ibs_cbs
                .expect("IBS/CBS")
                .destinatario
                .is_none()
        );

        let restrita = ler_fixture("dps_ibscbs_restrita.xml").expect("restrita");
        assert_eq!(restrita.ambiente, TpAmb::Homologacao);
        assert_eq!(
            restrita.ibs_cbs.expect("IBS/CBS").c_ind_op.as_deref(),
            Some("100301")
        );

        let sem_cindop =
            ler_fixture("dps_ibscbs_restrita_sem_cindop.xml").expect("restrita sem cIndOp");
        assert_eq!(sem_cindop.ibs_cbs.expect("IBS/CBS").c_ind_op, None);

        let com_gibscbs = ler_fixture("dps_ibscbs_restrita_gibscbs.xml")
            .expect("restrita com CST direto e gIBSCBS opcional");
        let ibs = com_gibscbs.ibs_cbs.expect("IBS/CBS restrita");
        assert_eq!(ibs.cst, "000");
        assert_eq!(ibs.c_class_trib, "000001");
        assert_eq!(
            ibs.destinatario.expect("destinatário").nome,
            "Destinatario Sintetico"
        );

        let cnaonif = ler_fixture("dps_ibscbs_restrita_gibscbs_cnaonif.xml")
            .expect("restrita com dest/cNaoNIF");
        assert!(cnaonif.ibs_cbs.expect("IBS/CBS").destinatario.is_none());
    }

    #[test]
    fn ler_recusa_cst_direto_parcial_com_gibscbs() {
        let xml = include_str!("../../tests/fixtures/dps_ibscbs_restrita_gibscbs.xml")
            .replace(
                "<trib><CST>000</CST><cClassTrib>000001</cClassTrib><gIBSCBS><cCredPres>01</cCredPres></gIBSCBS></trib>",
                "<trib><cClassTrib>000001</cClassTrib><gIBSCBS><CST>000</CST><cClassTrib>000001</cClassTrib><cCredPres>01</cCredPres></gIBSCBS></trib>",
            );
        let documento = Documento::parse(xml.as_bytes()).expect("XML sintético");
        let erro = Dps::ler(&documento).expect_err("CST direto parcial não deve cair no gIBSCBS");
        assert!(erro.to_string().contains("CST"), "{erro}");
    }

    #[test]
    fn le_endereco_nacional_do_tomador() {
        let xml = dps_xml(2, "<indTotTrib>0</indTotTrib>").replace(
            "<serv>",
            "<toma><CNPJ>00000001000136</CNPJ><xNome>Tomador</xNome><end><endNac><cMun>3550308</cMun><CEP>01001000</CEP></endNac><xLgr>Rua A</xLgr><nro>100</nro><xCpl>Sala 1</xCpl><xBairro>Centro</xBairro></end><email>tomador@exemplo.com.br</email></toma><serv>",
        );
        let documento = Documento::parse(xml.as_bytes()).expect("XML sintético");
        let dps = Dps::ler(&documento).expect("DPS com endereço");
        let tomador = dps.tomador.expect("tomador");
        assert_eq!(
            tomador.endereco,
            Some(EnderecoNacional {
                municipio: CodigoMunicipio::new("3550308").expect("município"),
                cep: "01001000".to_owned(),
                logradouro: "Rua A".to_owned(),
                numero: "100".to_owned(),
                complemento: Some("Sala 1".to_owned()),
                bairro: "Centro".to_owned(),
            })
        );
    }
}
