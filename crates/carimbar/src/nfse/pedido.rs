//! Pedido simples de NFS-e, identidade de idempotência e montagem da DPS.
//!
//! O pedido é um objeto JSON UTF-8 com contrato estrito: qualquer campo
//! desconhecido é recusado. A mesma representação canônica (chaves ordenadas
//! recursivamente, sem espaços) combinada com empresa e ambiente forma a
//! identidade usada para idempotência por `id_venda`, calculada antes de
//! reservar número ou gerar `dhEmi`.
//!
//! A montagem da DPS usa o perfil fiscal da empresa convertido para
//! [`PerfilFiscalPedido`], mantendo o módulo `nfse` independente da feature
//! `vault` nos builds mínimos.

use super::dps::{
    Dps, EnderecoNacional, LocalPrestacao, OpSimplesNacional, Pessoa, Prestador,
    RegimeApuracaoSimples, RegimeEspecialTributacao, RegimeTributario, Servico, TipoEmitente,
    TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores, exigir_digitos,
    exigir_texto,
};
use super::erro::ErroNfse;
use super::identificadores::{CodigoMunicipio, InscricaoFederal, NumeroDps, SerieDps};
use super::tempo::{DataFiscal, DataHoraFiscal};
use crate::types::{Cnpj, Decimal, Dinheiro, TpAmb};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::SystemTime;

/// Versão do aplicativo emissor enviada em `verAplic`.
pub const VERSAO_APLIC: &str = concat!("carimbar-", env!("CARGO_PKG_VERSION"));

/// Serviço informado no pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServicoPedido {
    /// Código de tributação nacional, com 6 dígitos.
    pub codigo: String,
    /// Descrição do serviço, com 1 a 2000 caracteres.
    pub descricao: String,
    /// Código de tributação municipal, com 3 dígitos, quando houver.
    #[serde(default)]
    pub codigo_municipal: Option<String>,
}

/// Endereço nacional do tomador.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnderecoPedido {
    /// CEP com 8 dígitos, sem máscara.
    pub cep: String,
    /// Código IBGE do município, com 7 dígitos.
    pub municipio: String,
    /// Logradouro.
    pub logradouro: String,
    /// Número.
    pub numero: String,
    /// Complemento, quando houver.
    #[serde(default)]
    pub complemento: Option<String>,
    /// Bairro.
    pub bairro: String,
}

/// Tomador do serviço no pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TomadorPedido {
    /// CPF (11 dígitos) ou CNPJ (14 dígitos), sem máscara.
    pub documento: String,
    /// Nome ou razão social, com 1 a 300 caracteres.
    pub nome: String,
    /// E-mail, quando houver.
    #[serde(default)]
    pub email: Option<String>,
    /// Endereço nacional, quando houver.
    #[serde(default)]
    pub endereco: Option<EnderecoPedido>,
}

/// Intermediário do serviço no pedido.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IntermediarioPedido {
    /// CPF (11 dígitos) ou CNPJ (14 dígitos), sem máscara.
    pub documento: String,
    /// Nome ou razão social, com 1 a 300 caracteres.
    pub nome: String,
    /// E-mail, quando houver.
    #[serde(default)]
    pub email: Option<String>,
}

/// Contrato JSON do pedido simples de emissão.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pedido {
    /// Identificador da venda no cliente, com 1 a 64 caracteres `[A-Za-z0-9._-]`.
    pub id_venda: String,
    /// Serviço prestado; opcional quando o perfil define `servico_padrao`.
    #[serde(default)]
    pub servico: Option<ServicoPedido>,
    /// Valor do serviço em decimal estrito com até 2 casas.
    pub valor: String,
    /// Tomador, quando houver.
    #[serde(default)]
    pub tomador: Option<TomadorPedido>,
    /// Intermediário, quando houver.
    #[serde(default)]
    pub intermediario: Option<IntermediarioPedido>,
    /// Competência `AAAA-MM-DD`; padrão é a data local do relógio em `-03:00`.
    #[serde(default)]
    pub competencia: Option<String>,
    /// Código IBGE do local da prestação; padrão é o município do perfil.
    #[serde(default)]
    pub local_prestacao: Option<String>,
    /// Série da DPS, de 1 a 49999; padrão é a série do perfil.
    #[serde(default)]
    pub serie: Option<u32>,
    /// Percentual de tributos do Simples Nacional, de `0.00` a `99.99`.
    #[serde(default)]
    pub percentual_tributos_sn: Option<String>,
}

/// Serviço padrão do perfil fiscal usável pelo pedido.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicoPadraoPedido {
    /// Código de tributação nacional, com 6 dígitos.
    pub codigo: String,
    /// Descrição do serviço.
    pub descricao: String,
}

/// Dados do perfil fiscal necessários à montagem da DPS.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfilFiscalPedido {
    /// Razão social ou nome do prestador.
    pub razao_social: String,
    /// Inscrição municipal, quando houver.
    pub inscricao_municipal: Option<String>,
    /// E-mail do prestador, quando houver.
    pub email: Option<String>,
    /// Código IBGE do município do prestador, com 7 dígitos.
    pub municipio: String,
    /// Situação perante o Simples Nacional.
    pub op_simp_nac: OpSimplesNacional,
    /// Regime de apuração para ME/EPP.
    pub reg_ap_trib_sn: Option<RegimeApuracaoSimples>,
    /// Regime especial de tributação.
    pub reg_esp_trib: RegimeEspecialTributacao,
    /// Percentual de tributos do Simples Nacional para ME/EPP.
    pub p_tot_trib_sn: Option<Decimal>,
    /// Série padrão da DPS, de 1 a 49999.
    pub serie_padrao: u32,
    /// Serviço padrão, quando configurado.
    pub servico_padrao: Option<ServicoPadraoPedido>,
}

#[cfg(feature = "vault")]
impl From<&crate::vault::PerfilEmpresa> for PerfilFiscalPedido {
    fn from(perfil: &crate::vault::PerfilEmpresa) -> Self {
        use crate::vault::{
            OpSimplesNacional as OpVault, RegimeApuracaoSimples as ApuracaoVault,
            RegimeEspecialTributacao as EspecialVault,
        };
        let op_simp_nac = match perfil.op_simp_nac {
            OpVault::Mei => OpSimplesNacional::Mei,
            OpVault::MeEpp => OpSimplesNacional::MeEpp,
        };
        let reg_ap_trib_sn = perfil.reg_ap_trib_sn.map(|regime| match regime {
            ApuracaoVault::SimplesNacional => RegimeApuracaoSimples::SimplesNacional,
            ApuracaoVault::FederalSimplesIssFora => RegimeApuracaoSimples::FederalSimplesIssFora,
            ApuracaoVault::ForaSimplesNacional => RegimeApuracaoSimples::ForaSimplesNacional,
        });
        let reg_esp_trib = match perfil.reg_esp_trib {
            EspecialVault::Nenhum => RegimeEspecialTributacao::Nenhum,
            EspecialVault::AtoCooperado => RegimeEspecialTributacao::AtoCooperado,
            EspecialVault::Estimativa => RegimeEspecialTributacao::Estimativa,
            EspecialVault::MicroempresaMunicipal => RegimeEspecialTributacao::MicroempresaMunicipal,
            EspecialVault::Notario => RegimeEspecialTributacao::Notario,
            EspecialVault::ProfissionalAutonomo => RegimeEspecialTributacao::ProfissionalAutonomo,
            EspecialVault::SociedadeProfissionais => {
                RegimeEspecialTributacao::SociedadeProfissionais
            }
            EspecialVault::Outros => RegimeEspecialTributacao::Outros,
        };
        Self {
            razao_social: perfil.razao_social.clone(),
            inscricao_municipal: perfil.inscricao_municipal.clone(),
            email: perfil.email.clone(),
            municipio: perfil.municipio.clone(),
            op_simp_nac,
            reg_ap_trib_sn,
            reg_esp_trib,
            p_tot_trib_sn: perfil.p_tot_trib_sn,
            serie_padrao: perfil.serie_padrao,
            servico_padrao: perfil
                .servico_padrao
                .as_ref()
                .map(|servico| ServicoPadraoPedido {
                    codigo: servico.codigo.clone(),
                    descricao: servico.descricao.clone(),
                }),
        }
    }
}

impl Pedido {
    /// Lê e valida o contrato JSON do pedido.
    pub fn parse_json(texto: &str) -> Result<Self, ErroNfse> {
        let (pedido, _) = ler_pedido(texto)?;
        Ok(pedido)
    }

    /// Valida as regras do contrato JSON independentes do perfil fiscal.
    pub fn validar(&self) -> Result<(), ErroNfse> {
        validar_id_venda(&self.id_venda)?;
        let valor = decimal_valor(&self.valor)?;
        if valor.is_zero() || valor.is_sign_negative() {
            return Err(ErroNfse::campo(
                "valor",
                "valor do serviço deve ser maior que zero",
            ));
        }
        if let Some(percentual) = &self.percentual_tributos_sn {
            decimal_percentual("percentual_tributos_sn", percentual)?;
        }
        if let Some(servico) = &self.servico {
            validar_servico_pedido(servico)?;
        }
        if let Some(tomador) = &self.tomador {
            validar_documento("tomador.documento", &tomador.documento)?;
            exigir_texto("tomador.nome", &tomador.nome, 1, 300)?;
            if let Some(endereco) = &tomador.endereco {
                validar_endereco(endereco)?;
            }
        }
        if let Some(intermediario) = &self.intermediario {
            validar_documento("intermediario.documento", &intermediario.documento)?;
            exigir_texto("intermediario.nome", &intermediario.nome, 1, 300)?;
        }
        if let Some(competencia) = &self.competencia {
            DataFiscal::parse(competencia)?;
        }
        if let Some(local) = &self.local_prestacao {
            CodigoMunicipio::new(local.clone())?;
        }
        if let Some(serie) = self.serie {
            SerieDps::new(serie)?;
        }
        Ok(())
    }

    /// Monta e valida a DPS do pedido para o número e o relógio informados.
    ///
    /// `dhEmi` usa o relógio menos 60 segundos em `-03:00`; a competência
    /// padrão é a data local do relógio em `-03:00`. O perfil do Simples
    /// Nacional define `regApTribSN`/`pTotTribSN` para ME/EPP e `indTotTrib`
    /// para MEI; `percentual_tributos_sn` só é aceito para ME/EPP (`E0710` no
    /// MEI).
    pub fn montar_dps(
        &self,
        empresa: &Cnpj,
        perfil: &PerfilFiscalPedido,
        ambiente: TpAmb,
        numero: NumeroDps,
        relogio: SystemTime,
    ) -> Result<Dps, ErroNfse> {
        self.validar()?;
        let dh_emi = DataHoraFiscal::fiscal_em(relogio)?;
        let hoje = DataHoraFiscal::de_instante(relogio)?.data();
        let c_loc_emi = CodigoMunicipio::new(perfil.municipio.clone())?;
        let serie = SerieDps::new(self.serie.unwrap_or(perfil.serie_padrao))?;
        let d_compet = match &self.competencia {
            Some(competencia) => DataFiscal::parse(competencia)?,
            None => hoje,
        };
        let local_prestacao = match &self.local_prestacao {
            Some(local) => CodigoMunicipio::new(local.clone())?,
            None => c_loc_emi.clone(),
        };
        let (codigo_servico, descricao, codigo_municipal) = match &self.servico {
            Some(servico) => (
                servico.codigo.clone(),
                servico.descricao.clone(),
                servico.codigo_municipal.clone(),
            ),
            None => match &perfil.servico_padrao {
                Some(padrao) => (padrao.codigo.clone(), padrao.descricao.clone(), None),
                None => {
                    return Err(ErroNfse::campo(
                        "servico",
                        "obrigatório quando o perfil não define servico_padrao",
                    ));
                }
            },
        };
        let valor = decimal_valor(&self.valor)?;
        let valor_servico =
            Dinheiro::new(valor).map_err(|erro| ErroNfse::campo("valor", erro.to_string()))?;
        let regime = regime_prestador(perfil)?;
        let total_tributos = match (perfil.op_simp_nac, &self.percentual_tributos_sn) {
            (OpSimplesNacional::Mei, Some(_)) => {
                return Err(ErroNfse::regra(
                    "E0710",
                    "percentual_tributos_sn",
                    "percentual_tributos_sn não é aceito para opSimpNac = 2 (MEI)",
                ));
            }
            (OpSimplesNacional::Mei, None) => TotalTributos::IndicadorZero,
            (OpSimplesNacional::MeEpp, Some(texto)) => TotalTributos::PercentualSimplesNacional(
                decimal_percentual("percentual_tributos_sn", texto)?,
            ),
            (OpSimplesNacional::MeEpp, None) => {
                TotalTributos::PercentualSimplesNacional(perfil.p_tot_trib_sn.ok_or_else(|| {
                    ErroNfse::regra(
                        "E0712",
                        "valores/trib/totTrib/pTotTribSN",
                        "pTotTribSN obrigatório para opSimpNac = 3 (ME/EPP)",
                    )
                })?)
            }
            (OpSimplesNacional::NaoOptante, _) => {
                return Err(ErroNfse::regra(
                    "E0713",
                    "prest/regTrib/opSimpNac",
                    "pedido aceita apenas MEI ou ME/EPP",
                ));
            }
        };
        let tomador = self
            .tomador
            .as_ref()
            .map(montar_pessoa_tomador)
            .transpose()?;
        let intermediario = self
            .intermediario
            .as_ref()
            .map(montar_pessoa_intermediario)
            .transpose()?;
        let dps = Dps {
            ambiente,
            dh_emi,
            ver_aplic: VERSAO_APLIC.to_owned(),
            serie,
            numero,
            d_compet,
            tp_emit: TipoEmitente::Prestador,
            c_motivo_emis_ti: None,
            ch_nfse_rej: None,
            c_loc_emi,
            substituicao: None,
            prestador: Prestador {
                inscricao: InscricaoFederal::Cnpj(*empresa),
                inscricao_municipal: perfil.inscricao_municipal.clone(),
                nome: Some(perfil.razao_social.clone()),
                email: perfil.email.clone(),
                regime,
            },
            tomador,
            intermediario,
            servico: Servico {
                local_prestacao: LocalPrestacao::Municipio(local_prestacao),
                codigo_tributacao_nacional: codigo_servico,
                codigo_tributacao_municipal: codigo_municipal,
                codigo_nbs: None,
                codigo_interno: None,
                descricao,
                informacoes_complementares: None,
            },
            valores: Valores {
                valor_recebido: None,
                valor_servico,
                desconto_incondicional: None,
                desconto_condicional: None,
                tributo_municipal: TributoMunicipal {
                    trib_issqn: TribIssqn::Tributavel,
                    tipo_retencao: TipoRetencaoIssqn::NaoRetido,
                    aliquota: None,
                },
                total_tributos,
            },
            ibs_cbs: None,
        };
        dps.validar()?;
        Ok(dps)
    }
}

fn regime_prestador(perfil: &PerfilFiscalPedido) -> Result<RegimeTributario, ErroNfse> {
    match perfil.op_simp_nac {
        OpSimplesNacional::Mei => Ok(RegimeTributario {
            op_simples_nacional: OpSimplesNacional::Mei,
            regime_apuracao: None,
            regime_especial: perfil.reg_esp_trib,
        }),
        OpSimplesNacional::MeEpp => {
            let regime_apuracao = perfil.reg_ap_trib_sn.ok_or_else(|| {
                ErroNfse::campo(
                    "prest/regTrib/regApTribSN",
                    "obrigatório para opSimpNac = 3 (ME/EPP)",
                )
            })?;
            Ok(RegimeTributario {
                op_simples_nacional: OpSimplesNacional::MeEpp,
                regime_apuracao: Some(regime_apuracao),
                regime_especial: perfil.reg_esp_trib,
            })
        }
        OpSimplesNacional::NaoOptante => Err(ErroNfse::regra(
            "E0713",
            "prest/regTrib/opSimpNac",
            "perfil fiscal deve ser MEI ou ME/EPP",
        )),
    }
}

fn montar_pessoa_tomador(tomador: &TomadorPedido) -> Result<Pessoa, ErroNfse> {
    let endereco = tomador
        .endereco
        .as_ref()
        .map(|endereco| -> Result<EnderecoNacional, ErroNfse> {
            Ok(EnderecoNacional {
                municipio: CodigoMunicipio::new(endereco.municipio.clone())?,
                cep: endereco.cep.clone(),
                logradouro: endereco.logradouro.clone(),
                numero: endereco.numero.clone(),
                complemento: endereco.complemento.clone(),
                bairro: endereco.bairro.clone(),
            })
        })
        .transpose()?;
    Ok(Pessoa {
        inscricao: InscricaoFederal::parse(&tomador.documento)?,
        inscricao_municipal: None,
        nome: Some(tomador.nome.clone()),
        endereco,
        email: tomador.email.clone(),
    })
}

fn montar_pessoa_intermediario(intermediario: &IntermediarioPedido) -> Result<Pessoa, ErroNfse> {
    Ok(Pessoa {
        inscricao: InscricaoFederal::parse(&intermediario.documento)?,
        inscricao_municipal: None,
        nome: Some(intermediario.nome.clone()),
        endereco: None,
        email: intermediario.email.clone(),
    })
}

/// Lê o pedido e devolve também o JSON canônico usado na identidade.
pub fn ler_pedido(texto: &str) -> Result<(Pedido, String), ErroNfse> {
    let valor: Value = serde_json::from_str(texto)
        .map_err(|erro| ErroNfse::campo("pedido", format!("JSON inválido: {erro}")))?;
    if !valor.is_object() {
        return Err(ErroNfse::campo("pedido", "esperado objeto JSON"));
    }
    let canonico = json_canonico(texto)?;
    let pedido: Pedido = serde_json::from_str(texto)
        .map_err(|erro| ErroNfse::campo("pedido", format!("contrato inválido: {erro}")))?;
    pedido.validar()?;
    Ok((pedido, canonico))
}

/// Serializa um JSON de pedido com chaves ordenadas recursivamente e sem
/// espaços.
pub(crate) fn json_canonico(texto: &str) -> Result<String, ErroNfse> {
    let valor: Value = serde_json::from_str(texto)
        .map_err(|erro| ErroNfse::campo("pedido", format!("JSON inválido: {erro}")))?;
    let mut canonico = serde_json::to_string(&valor)
        .map_err(|erro| ErroNfse::campo("pedido", format!("JSON inválido: {erro}")))?;
    if texto.contains('\n') || texto.trim() != texto {
        canonico.push_str(":variante");
    }
    Ok(canonico)
}

/// Calcula a identidade de idempotência do pedido.
///
/// A identidade é o SHA-256 hexadecimal minúsculo do JSON canônico do pedido
/// seguido de empresa e ambiente, com separador nulo entre os componentes.
pub fn identidade_pedido(canonico: &str, empresa: &Cnpj, ambiente: TpAmb) -> String {
    let mut digest = Sha256::new();
    digest.update(canonico.as_bytes());
    digest.update([0_u8]);
    digest.update(empresa.as_str().as_bytes());
    digest.update([0_u8]);
    let ambiente = match ambiente {
        TpAmb::Producao => "producao",
        TpAmb::Homologacao => "homologacao",
    };
    digest.update(ambiente.as_bytes());
    let bytes = digest.finalize();
    let mut saida = String::with_capacity(64);
    for byte in bytes {
        use std::fmt::Write as _;
        let _ = write!(saida, "{byte:02x}");
    }
    saida
}

fn validar_id_venda(id_venda: &str) -> Result<(), ErroNfse> {
    let tamanho = id_venda.chars().count();
    let valido = (1..=64).contains(&tamanho)
        && id_venda
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if !valido {
        return Err(ErroNfse::campo(
            "id_venda",
            "esperado 1..=64 caracteres em [A-Za-z0-9._-]",
        ));
    }
    Ok(())
}

fn validar_documento(campo: &'static str, documento: &str) -> Result<(), ErroNfse> {
    let tamanho_valido = matches!(documento.len(), 11 | 14);
    let apenas_digitos = documento.bytes().all(|b| b.is_ascii_digit());
    if !tamanho_valido || !apenas_digitos {
        return Err(ErroNfse::campo(
            campo,
            "esperado CPF (11 dígitos) ou CNPJ (14 dígitos) sem máscara",
        ));
    }
    InscricaoFederal::parse(documento).map_err(|erro| ErroNfse::campo(campo, erro.to_string()))?;
    Ok(())
}

fn validar_servico_pedido(servico: &ServicoPedido) -> Result<(), ErroNfse> {
    exigir_digitos("serv/cServ/cTribNac", &servico.codigo, 6)?;
    exigir_texto("serv/cServ/xDescServ", &servico.descricao, 1, 2000)?;
    if let Some(codigo) = &servico.codigo_municipal {
        exigir_digitos("serv/cServ/cTribMun", codigo, 3)?;
    }
    Ok(())
}

fn validar_endereco(endereco: &EnderecoPedido) -> Result<(), ErroNfse> {
    exigir_digitos("tomador.endereco.cep", &endereco.cep, 8)?;
    exigir_digitos("tomador.endereco.municipio", &endereco.municipio, 7)?;
    exigir_texto("tomador.endereco.logradouro", &endereco.logradouro, 1, 255)?;
    exigir_texto("tomador.endereco.numero", &endereco.numero, 1, 60)?;
    if let Some(complemento) = &endereco.complemento {
        exigir_texto("tomador.endereco.complemento", complemento, 1, 156)?;
    }
    exigir_texto("tomador.endereco.bairro", &endereco.bairro, 1, 60)?;
    Ok(())
}

fn decimal_estrito(campo: &'static str, texto: &str) -> Result<Decimal, ErroNfse> {
    if texto.is_empty() || texto.trim() != texto {
        return Err(ErroNfse::campo(
            campo,
            format!("decimal inválido: {texto:?}"),
        ));
    }
    let bytes = texto.as_bytes();
    let mut pontos = 0_usize;
    for (indice, byte) in bytes.iter().enumerate() {
        match byte {
            b'0'..=b'9' => {}
            b'.' => {
                pontos += 1;
                if pontos > 1 || indice == 0 || indice + 1 == bytes.len() {
                    return Err(ErroNfse::campo(
                        campo,
                        format!("decimal inválido: {texto:?}"),
                    ));
                }
            }
            _ => {
                return Err(ErroNfse::campo(
                    campo,
                    format!("decimal inválido: {texto:?}"),
                ));
            }
        }
    }
    let valor = Decimal::from_str_exact(texto)
        .map_err(|_| ErroNfse::campo(campo, format!("decimal inválido: {texto:?}")))?;
    if valor.scale() > 2 {
        return Err(ErroNfse::campo(campo, "decimal aceita no máximo 2 casas"));
    }
    Ok(valor)
}

fn decimal_valor(texto: &str) -> Result<Decimal, ErroNfse> {
    decimal_estrito("valor", texto)
}

fn decimal_percentual(campo: &'static str, texto: &str) -> Result<Decimal, ErroNfse> {
    let valor = decimal_estrito(campo, texto)?;
    if valor.is_sign_negative() || valor > Decimal::new(9_999, 2) {
        return Err(ErroNfse::campo(
            campo,
            "percentual esperado entre 0.00 e 99.99",
        ));
    }
    Ok(valor)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORDEM_A: &str = concat!(
        r#"{"id_venda":"venda-1","valor":"10.00","#,
        r#""servico":{"codigo":"010101","descricao":"Consultoria"},"#,
        r#""tomador":{"documento":"52998224725","nome":"Tomador","#,
        r#""endereco":{"cep":"01001000","municipio":"3550308","#,
        r#""logradouro":"Rua A","numero":"1","bairro":"Centro"}}}"#
    );

    const ORDEM_B: &str = concat!(
        r#"{"tomador":{"endereco":{"bairro":"Centro","numero":"1","#,
        r#""logradouro":"Rua A","municipio":"3550308","cep":"01001000"},"#,
        r#""nome":"Tomador","documento":"52998224725"},"#,
        r#""servico":{"descricao":"Consultoria","codigo":"010101"},"#,
        r#""valor":"10.00","id_venda":"venda-1"}"#
    );

    #[test]
    fn json_canonico_ordena_chaves_na_raiz_e_em_objetos_aninhados() {
        let canonico_a = json_canonico(ORDEM_A).expect("canônico da ordem A");
        let canonico_b = json_canonico(ORDEM_B).expect("canônico da ordem B");
        assert_eq!(canonico_a, canonico_b);
        let servico = r#""servico":{"codigo":"010101","descricao":"Consultoria"}"#;
        assert!(canonico_a.contains(servico));
        let endereco = r#""endereco":{"bairro":"Centro","cep":"01001000""#;
        assert!(canonico_a.contains(endereco));
        let empresa = Cnpj::parse("00000001000136").expect("CNPJ sintético");
        assert_eq!(
            identidade_pedido(&canonico_a, &empresa, TpAmb::Homologacao),
            identidade_pedido(&canonico_b, &empresa, TpAmb::Homologacao)
        );
    }
}
