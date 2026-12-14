//! Metadados públicos de certificados e perfil fiscal da empresa.

use std::time::SystemTime;

use crate::types::{Cnpj, Decimal};
use serde::{Deserialize, Serialize};

use crate::vault::erro::ErroCofre;

const TAMANHO_MAXIMO_RAZAO_SOCIAL: usize = 300;
const TAMANHO_MAXIMO_INSCRICAO_MUNICIPAL: usize = 15;
const TAMANHO_MAXIMO_EMAIL: usize = 80;
const TAMANHO_MAXIMO_DESCRICAO_SERVICO: usize = 2_000;
const PERCENTUAL_MAXIMO: Decimal = Decimal::from_parts(9_999, 0, 0, false, 2);

/// Metadados de um certificado importado.
///
/// Não há PFX, senha, DEK ou impressão digital da chave privada aqui: apenas o
/// necessário para listar e escolher o certificado. `sha256` é o hash do
/// certificado folha em DER, não do PKCS#12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetadadosCertificado {
    /// Empresa dona do certificado.
    pub empresa: Cnpj,
    /// Identificador escolhido na importação.
    pub id: String,
    /// CNPJ do titular extraído do certificado.
    pub titular: Cnpj,
    /// Início da validade da folha.
    pub valido_de: SystemTime,
    /// Fim da validade da folha.
    pub valido_ate: SystemTime,
    /// SHA-256 do certificado folha em DER, em hexadecimal minúsculo.
    pub sha256: String,
    /// Instante da importação.
    pub importado_em: SystemTime,
}

/// Situação do contribuinte perante o Simples Nacional aceita no perfil.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OpSimplesNacional {
    /// `2` — microempreendedor individual.
    Mei,
    /// `3` — microempresa ou empresa de pequeno porte.
    MeEpp,
}

impl OpSimplesNacional {
    /// Código numérico do regime.
    #[must_use]
    pub fn codigo(self) -> u8 {
        match self {
            Self::Mei => 2,
            Self::MeEpp => 3,
        }
    }

    /// Converte o código numérico, recusando qualquer valor fora de `2` e `3`.
    ///
    /// # Errors
    ///
    /// Retorna [`ErroCofre::Parametro`] para códigos não suportados.
    pub fn de_codigo(codigo: u8) -> Result<Self, ErroCofre> {
        match codigo {
            2 => Ok(Self::Mei),
            3 => Ok(Self::MeEpp),
            outro => Err(ErroCofre::Parametro(format!(
                "op_simp_nac deve ser 2 (MEI) ou 3 (ME/EPP), recebido {outro}"
            ))),
        }
    }
}

impl TryFrom<u8> for OpSimplesNacional {
    type Error = ErroCofre;

    fn try_from(valor: u8) -> Result<Self, Self::Error> {
        Self::de_codigo(valor)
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
    /// Código numérico do regime de apuração.
    #[must_use]
    pub fn codigo(self) -> u8 {
        match self {
            Self::SimplesNacional => 1,
            Self::FederalSimplesIssFora => 2,
            Self::ForaSimplesNacional => 3,
        }
    }

    /// Converte o código numérico, aceitando apenas `1`, `2` ou `3`.
    ///
    /// # Errors
    ///
    /// Retorna [`ErroCofre::Parametro`] para códigos não suportados.
    pub fn de_codigo(codigo: u8) -> Result<Self, ErroCofre> {
        match codigo {
            1 => Ok(Self::SimplesNacional),
            2 => Ok(Self::FederalSimplesIssFora),
            3 => Ok(Self::ForaSimplesNacional),
            outro => Err(ErroCofre::Parametro(format!(
                "reg_ap_trib_sn deve ser 1, 2 ou 3, recebido {outro}"
            ))),
        }
    }
}

impl TryFrom<u8> for RegimeApuracaoSimples {
    type Error = ErroCofre;

    fn try_from(valor: u8) -> Result<Self, Self::Error> {
        Self::de_codigo(valor)
    }
}

/// Regime especial de tributação compatível com a DPS.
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
    /// Código numérico do regime especial.
    #[must_use]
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

    /// Converte o código numérico, aceitando de `0` a `6` e também `9`.
    ///
    /// # Errors
    ///
    /// Retorna [`ErroCofre::Parametro`] para códigos fora de `0..=6` e de `9`.
    pub fn de_codigo(codigo: u8) -> Result<Self, ErroCofre> {
        match codigo {
            0 => Ok(Self::Nenhum),
            1 => Ok(Self::AtoCooperado),
            2 => Ok(Self::Estimativa),
            3 => Ok(Self::MicroempresaMunicipal),
            4 => Ok(Self::Notario),
            5 => Ok(Self::ProfissionalAutonomo),
            6 => Ok(Self::SociedadeProfissionais),
            9 => Ok(Self::Outros),
            outro => Err(ErroCofre::Parametro(format!(
                "reg_esp_trib deve ser 0 a 6 ou 9, recebido {outro}"
            ))),
        }
    }
}

impl TryFrom<u8> for RegimeEspecialTributacao {
    type Error = ErroCofre;

    fn try_from(valor: u8) -> Result<Self, Self::Error> {
        Self::de_codigo(valor)
    }
}

/// Serviço padrão associado ao perfil fiscal da empresa.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServicoPadrao {
    /// Código de tributação nacional com 6 dígitos ASCII.
    pub codigo: String,
    /// Descrição do serviço, de 1 a 2000 caracteres.
    pub descricao: String,
}

/// Perfil fiscal de uma empresa guardado no cofre.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PerfilEmpresa {
    /// Razão social ou nome, com 1 a 300 caracteres.
    pub razao_social: String,
    /// Inscrição municipal opcional; quando presente, não pode ser vazia e tem
    /// no máximo 15 caracteres.
    pub inscricao_municipal: Option<String>,
    /// E-mail opcional; quando presente, precisa ter formato válido.
    pub email: Option<String>,
    /// Código IBGE do município, exatamente 7 dígitos ASCII.
    pub municipio: String,
    /// Situação no Simples Nacional (`2` MEI ou `3` ME/EPP).
    pub op_simp_nac: OpSimplesNacional,
    /// Regime de apuração, obrigatório para ME/EPP e proibido para MEI.
    pub reg_ap_trib_sn: Option<RegimeApuracaoSimples>,
    /// Regime especial de tributação (`0` a `6` ou `9`).
    pub reg_esp_trib: RegimeEspecialTributacao,
    /// Percentual de tributos do Simples, obrigatório para ME/EPP e proibido
    /// para MEI; faixa de `0.00` a `99.99` com até 2 casas decimais.
    pub p_tot_trib_sn: Option<Decimal>,
    /// Série padrão da DPS, de `1` a `49999`.
    pub serie_padrao: u32,
    /// Serviço padrão opcional.
    pub servico_padrao: Option<ServicoPadrao>,
}

impl PerfilEmpresa {
    /// Valida todas as invariantes do perfil fiscal.
    ///
    /// # Errors
    ///
    /// Retorna [`ErroCofre::Parametro`] quando algum campo está ausente,
    /// fora do formato ou combina regimes incompatíveis.
    pub fn validar(&self) -> Result<(), ErroCofre> {
        validar_texto_obrigatorio(
            "razao_social",
            &self.razao_social,
            TAMANHO_MAXIMO_RAZAO_SOCIAL,
        )?;
        if let Some(inscricao) = &self.inscricao_municipal {
            if inscricao.trim().is_empty() {
                return Err(ErroCofre::Parametro(
                    "inscricao_municipal não pode ser vazia".to_owned(),
                ));
            }
            if inscricao.chars().count() > TAMANHO_MAXIMO_INSCRICAO_MUNICIPAL {
                return Err(ErroCofre::Parametro(format!(
                    "inscricao_municipal deve ter no máximo {TAMANHO_MAXIMO_INSCRICAO_MUNICIPAL} caracteres"
                )));
            }
        }
        if let Some(email) = &self.email {
            validar_email(email)?;
        }
        validar_digitos("municipio", &self.municipio, 7)?;
        match self.op_simp_nac {
            OpSimplesNacional::Mei => {
                if self.reg_ap_trib_sn.is_some() {
                    return Err(ErroCofre::Parametro(
                        "reg_ap_trib_sn não é permitido para op_simp_nac = 2 (MEI)".to_owned(),
                    ));
                }
                if self.p_tot_trib_sn.is_some() {
                    return Err(ErroCofre::Parametro(
                        "p_tot_trib_sn não é permitido para op_simp_nac = 2 (MEI)".to_owned(),
                    ));
                }
            }
            OpSimplesNacional::MeEpp => {
                if self.reg_ap_trib_sn.is_none() {
                    return Err(ErroCofre::Parametro(
                        "reg_ap_trib_sn é obrigatório para op_simp_nac = 3 (ME/EPP)".to_owned(),
                    ));
                }
                if self.p_tot_trib_sn.is_none() {
                    return Err(ErroCofre::Parametro(
                        "p_tot_trib_sn é obrigatório para op_simp_nac = 3 (ME/EPP)".to_owned(),
                    ));
                }
            }
        }
        if let Some(percentual) = self.p_tot_trib_sn {
            validar_percentual(percentual)?;
        }
        if !(1..=49_999).contains(&self.serie_padrao) {
            return Err(ErroCofre::Parametro(format!(
                "serie_padrao deve estar entre 1 e 49999, recebido {}",
                self.serie_padrao
            )));
        }
        if let Some(servico) = &self.servico_padrao {
            validar_digitos("servico_padrao.codigo", &servico.codigo, 6)?;
            validar_texto_obrigatorio(
                "servico_padrao.descricao",
                &servico.descricao,
                TAMANHO_MAXIMO_DESCRICAO_SERVICO,
            )?;
        }
        Ok(())
    }

    /// Texto decimal do percentual com duas casas, quando configurado.
    #[must_use]
    pub fn p_tot_trib_sn_texto(&self) -> Option<String> {
        self.p_tot_trib_sn.map(|valor| format!("{valor:.2}"))
    }
}

/// Converte texto decimal em `Decimal` sem passar por `f64`.
///
/// # Errors
///
/// Retorna [`ErroCofre::Parametro`] para texto vazio, com caracteres
/// inválidos ou fora da faixa de `0.00` a `99.99`.
pub fn percentual_de_texto(texto: &str) -> Result<Decimal, ErroCofre> {
    let limpo = texto.trim();
    let apenas_digitos_e_ponto = limpo
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.');
    let comeca_com_digito = limpo
        .as_bytes()
        .first()
        .is_some_and(|byte| byte.is_ascii_digit());
    if !apenas_digitos_e_ponto || !comeca_com_digito {
        return Err(ErroCofre::Parametro(format!(
            "p_tot_trib_sn inválido: {texto:?}"
        )));
    }
    let valor = Decimal::from_str_exact(limpo)
        .map_err(|_| ErroCofre::Parametro(format!("p_tot_trib_sn inválido: {texto:?}")))?;
    validar_percentual(valor)?;
    Ok(valor)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PerfilArmazenado {
    razao_social: String,
    inscricao_municipal: Option<String>,
    email: Option<String>,
    municipio: String,
    op_simp_nac: u8,
    reg_ap_trib_sn: Option<u8>,
    reg_esp_trib: u8,
    p_tot_trib_sn: Option<String>,
    serie_padrao: u32,
    servico_padrao: Option<ServicoArmazenado>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServicoArmazenado {
    codigo: String,
    descricao: String,
}

pub(crate) fn perfil_para_json(perfil: &PerfilEmpresa) -> Result<Vec<u8>, ErroCofre> {
    perfil.validar()?;
    let armazenado = PerfilArmazenado {
        razao_social: perfil.razao_social.clone(),
        inscricao_municipal: perfil.inscricao_municipal.clone(),
        email: perfil.email.clone(),
        municipio: perfil.municipio.clone(),
        op_simp_nac: perfil.op_simp_nac.codigo(),
        reg_ap_trib_sn: perfil.reg_ap_trib_sn.map(RegimeApuracaoSimples::codigo),
        reg_esp_trib: perfil.reg_esp_trib.codigo(),
        p_tot_trib_sn: perfil.p_tot_trib_sn_texto(),
        serie_padrao: perfil.serie_padrao,
        servico_padrao: perfil
            .servico_padrao
            .as_ref()
            .map(|servico| ServicoArmazenado {
                codigo: servico.codigo.clone(),
                descricao: servico.descricao.clone(),
            }),
    };
    serde_json::to_vec(&armazenado)
        .map_err(|_| ErroCofre::Formato("não foi possível serializar o perfil".to_owned()))
}

pub(crate) fn perfil_de_json(bytes: &[u8]) -> Result<PerfilEmpresa, ErroCofre> {
    let armazenado: PerfilArmazenado = serde_json::from_slice(bytes)
        .map_err(|_| ErroCofre::Formato("perfil armazenado inválido".to_owned()))?;
    let percentual = armazenado
        .p_tot_trib_sn
        .as_deref()
        .map(percentual_de_texto)
        .transpose()?;
    let perfil = PerfilEmpresa {
        razao_social: armazenado.razao_social,
        inscricao_municipal: armazenado.inscricao_municipal,
        email: armazenado.email,
        municipio: armazenado.municipio,
        op_simp_nac: OpSimplesNacional::de_codigo(armazenado.op_simp_nac)?,
        reg_ap_trib_sn: armazenado
            .reg_ap_trib_sn
            .map(RegimeApuracaoSimples::de_codigo)
            .transpose()?,
        reg_esp_trib: RegimeEspecialTributacao::de_codigo(armazenado.reg_esp_trib)?,
        p_tot_trib_sn: percentual,
        serie_padrao: armazenado.serie_padrao,
        servico_padrao: armazenado.servico_padrao.map(|servico| ServicoPadrao {
            codigo: servico.codigo,
            descricao: servico.descricao,
        }),
    };
    perfil.validar()?;
    Ok(perfil)
}

fn validar_texto_obrigatorio(
    campo: &'static str,
    valor: &str,
    maximo: usize,
) -> Result<(), ErroCofre> {
    let tamanho = valor.chars().count();
    if tamanho == 0 || tamanho > maximo || valor.trim().is_empty() {
        return Err(ErroCofre::Parametro(format!(
            "{campo} deve ter entre 1 e {maximo} caracteres não vazios"
        )));
    }
    Ok(())
}

fn validar_digitos(campo: &'static str, valor: &str, tamanho: usize) -> Result<(), ErroCofre> {
    if valor.len() != tamanho || !valor.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(ErroCofre::Parametro(format!(
            "{campo} deve ter exatamente {tamanho} dígitos ASCII"
        )));
    }
    Ok(())
}

fn validar_email(valor: &str) -> Result<(), ErroCofre> {
    let tamanho = valor.chars().count();
    if tamanho == 0 || tamanho > TAMANHO_MAXIMO_EMAIL || !email_valido(valor) {
        return Err(ErroCofre::Parametro(format!("email inválido: {valor:?}")));
    }
    Ok(())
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

fn validar_percentual(valor: Decimal) -> Result<(), ErroCofre> {
    if valor.is_sign_negative() && !valor.is_zero() {
        return Err(ErroCofre::Parametro(
            "p_tot_trib_sn não pode ser negativo".to_owned(),
        ));
    }
    if valor > PERCENTUAL_MAXIMO {
        return Err(ErroCofre::Parametro(
            "p_tot_trib_sn deve estar entre 0.00 e 99.99".to_owned(),
        ));
    }
    if valor.normalize().scale() > 2 {
        return Err(ErroCofre::Parametro(
            "p_tot_trib_sn aceita no máximo 2 casas decimais".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod testes {
    use std::path::{Path, PathBuf};

    use super::{
        ErroCofre, OpSimplesNacional, PerfilEmpresa, RegimeApuracaoSimples,
        RegimeEspecialTributacao, percentual_de_texto,
    };
    use crate::types::Decimal;

    const VERSOES_XSD: [&str; 2] = ["nfse_v1.01_20260209", "nfse_v1.01_20261020"];

    fn decimal(texto: &str) -> Decimal {
        texto.parse::<Decimal>().expect("decimal")
    }

    fn caminho_xsd(versao: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("schemas")
            .join(versao)
            .join("tiposSimples_v1.01.xsd")
    }

    fn enumeracoes_do_xsd(caminho: &Path, tipo: &str) -> Vec<u8> {
        let texto = std::fs::read_to_string(caminho).expect("lê o XSD vendorizado");
        let marcador = format!("name=\"{tipo}\"");
        let Some(inicio) = texto.find(&marcador) else {
            panic!("tipo {tipo} ausente em {}", caminho.display());
        };
        let bloco = &texto[inicio..];
        let Some(fim) = bloco.find("</xs:simpleType>") else {
            panic!("simpleType {tipo} sem fechamento");
        };
        let mut resto = &bloco[..fim];
        let mut valores = Vec::new();
        while let Some(posicao) = resto.find("enumeration value=\"") {
            let cauda = &resto[posicao + "enumeration value=\"".len()..];
            let Some(fim_valor) = cauda.find('"') else {
                panic!("atributo value sem fechamento em {tipo}");
            };
            valores.push(cauda[..fim_valor].parse::<u8>().expect("código ASCII"));
            resto = &cauda[fim_valor..];
        }
        valores
    }

    fn perfil_me_epp() -> PerfilEmpresa {
        PerfilEmpresa {
            razao_social: "Empresa Sintetica ME EPP".to_owned(),
            inscricao_municipal: Some("12345".to_owned()),
            email: Some("fiscal@exemplo.com.br".to_owned()),
            municipio: "3550308".to_owned(),
            op_simp_nac: OpSimplesNacional::MeEpp,
            reg_ap_trib_sn: Some(RegimeApuracaoSimples::SimplesNacional),
            reg_esp_trib: RegimeEspecialTributacao::Nenhum,
            p_tot_trib_sn: Some(decimal("12.50")),
            serie_padrao: 1,
            servico_padrao: None,
        }
    }

    #[test]
    fn regime_especial_aceita_de_zero_a_seis_e_nove() {
        for codigo in [0_u8, 1, 2, 3, 4, 5, 6, 9] {
            let regime = RegimeEspecialTributacao::de_codigo(codigo).expect("código aceito");
            assert_eq!(regime.codigo(), codigo);
        }
        assert_eq!(RegimeEspecialTributacao::Outros.codigo(), 9);
        for codigo in [7_u8, 8, 10, 255] {
            let erro = RegimeEspecialTributacao::de_codigo(codigo).expect_err("código recusado");
            assert!(matches!(erro, ErroCofre::Parametro(_)), "{erro}");
        }
    }

    #[test]
    fn regimes_casam_com_as_enumeracoes_do_xsd_vendorizado() {
        for versao in VERSOES_XSD {
            let caminho = caminho_xsd(versao);
            let especial = enumeracoes_do_xsd(&caminho, "TSRegEspTrib");
            assert_eq!(especial, vec![0, 1, 2, 3, 4, 5, 6, 9], "{versao}");
            let apuracao = enumeracoes_do_xsd(&caminho, "TSRegimeApuracaoSimpNac");
            assert_eq!(apuracao, vec![1, 2, 3], "{versao}");
            for codigo in 0..=u8::MAX {
                assert_eq!(
                    RegimeEspecialTributacao::de_codigo(codigo).is_ok(),
                    especial.contains(&codigo),
                    "reg_esp_trib {codigo} divergiu do XSD em {versao}"
                );
                assert_eq!(
                    RegimeApuracaoSimples::de_codigo(codigo).is_ok(),
                    apuracao.contains(&codigo),
                    "reg_ap_trib_sn {codigo} divergiu do XSD em {versao}"
                );
            }
        }
    }

    #[test]
    fn percentual_de_texto_recusa_textos_invalidos() {
        for texto in ["12.345", "1e3", "-1", "1,5", ".5", "", "   ", "0.5."] {
            let erro = percentual_de_texto(texto).expect_err("texto recusado");
            assert!(matches!(erro, ErroCofre::Parametro(_)), "{texto}: {erro}");
        }
        for texto in ["100.00", "99.991", "1.234"] {
            assert!(percentual_de_texto(texto).is_err(), "{texto}");
        }
    }

    #[test]
    fn percentual_de_texto_aceita_ate_duas_casas() {
        for (texto, esperado) in [("12.5", "12.50"), ("0", "0.00"), ("99.99", "99.99")] {
            let mut perfil = perfil_me_epp();
            perfil.p_tot_trib_sn = Some(percentual_de_texto(texto).expect("texto aceito"));
            perfil.validar().expect("perfil válido");
            assert_eq!(perfil.p_tot_trib_sn_texto().as_deref(), Some(esperado));
        }
    }

    #[test]
    fn perfil_recusa_percentual_com_mais_de_duas_casas() {
        let mut perfil = perfil_me_epp();
        perfil.p_tot_trib_sn = Some(decimal("12.345"));
        let erro = perfil.validar().expect_err("três casas decimais");
        assert!(matches!(erro, ErroCofre::Parametro(_)), "{erro}");
        assert!(erro.to_string().contains("2 casas decimais"), "{erro}");
    }

    #[test]
    fn perfil_valida_inscricao_municipal() {
        let mut perfil = perfil_me_epp();
        perfil.inscricao_municipal = Some("1".repeat(15));
        perfil.validar().expect("15 caracteres aceitos");

        perfil.inscricao_municipal = Some("1".repeat(16));
        let erro = perfil.validar().expect_err("16 caracteres recusados");
        assert!(matches!(erro, ErroCofre::Parametro(_)), "{erro}");

        perfil.inscricao_municipal = Some(String::new());
        assert!(perfil.validar().is_err());
        perfil.inscricao_municipal = Some("   ".to_owned());
        assert!(perfil.validar().is_err());
        perfil.inscricao_municipal = None;
        perfil.validar().expect("inscrição ausente é aceita");
    }

    #[test]
    fn perfil_aceita_regime_especial_outros() {
        let mut perfil = perfil_me_epp();
        perfil.reg_esp_trib = RegimeEspecialTributacao::Outros;
        perfil.validar().expect("regime especial 9 aceito");
    }
}
