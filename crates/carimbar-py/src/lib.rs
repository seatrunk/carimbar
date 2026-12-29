//! Binding Python (PyO3 + maturin, abi3-py39).
//!
//! API síncrona sobre `Cofre` e `Emissor`. Operações bloqueantes liberam o GIL.
//! Dinheiro entra e sai como texto (`Dinheiro`), nunca como `float`.

#[cfg(feature = "nfe-sha1")]
use carimbar::ResultadoNfe;
use carimbar::bootstrap::{self, AmbienteVars, Bootstrap, ErroBootstrap, Opcoes};
use carimbar::contexto_operacao::{ContextoOperacao, operacao_do_erro};
use carimbar::diagnostico::{
    Diagnostico, RelatorioDiagnostico, UrlsSonda, resolver_certificado_diagnostico,
};
#[cfg(feature = "nfe-sha1")]
use carimbar::endpoints::Uf;
use carimbar::nfe::ErroNfe as ErroNfeModelo;
#[cfg(feature = "nfe-sha1")]
use carimbar::nfe::{
    EventoCancelamento as EventoCancelamentoNfe, EventoCce as EventoCceNfe,
    Inutilizacao as InutilizacaoNfe,
};
use carimbar::nfse::{ChaveNfse, ErroNfse, EventoCancelamento, Executor, MotivoCancelamento};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{ChaveAcesso, Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional, PerfilEmpresa, RegimeApuracaoSimples,
    RegimeEspecialTributacao, ServicoPadrao, SystemChaveiro, percentual_de_texto,
};
use carimbar::xml::Documento;
use carimbar::{
    CodigoErro, Emissor, ErroEmissor, EstadoOperacao, Journal, KillSwitchAmbiente, ResultadoNfse,
    TipoOperacao, codigo_de_erro,
};
use pyo3::create_exception;
use pyo3::exceptions::PyException;
use pyo3::prelude::*;
use pyo3::types::{PyBool, PyBytes, PyDict, PyFloat, PyList};
use serde_json::Value;
use std::path::PathBuf;
use std::sync::Mutex;
use std::time::SystemTime;
#[cfg(feature = "replay")]
use std::time::{Duration, UNIX_EPOCH};

create_exception!(_carimbar, ErroCarimbar, PyException);
create_exception!(_carimbar, ErroValidacao, ErroCarimbar);
create_exception!(_carimbar, ErroFiscal, ErroCarimbar);
create_exception!(_carimbar, ErroTransporteCarimbar, ErroCarimbar);
create_exception!(_carimbar, ErroProducao, ErroCarimbar);
create_exception!(_carimbar, ErroConflito, ErroCarimbar);
create_exception!(_carimbar, ErroCofre, ErroCarimbar);

fn marcar_codigo(erro: PyErr, codigo: CodigoErro) -> PyErr {
    Python::attach(|py| {
        let _ = erro.value(py).setattr("codigo", codigo.as_str());
    });
    erro
}

fn erro_com_codigo(codigo: CodigoErro, erro: PyErr) -> PyErr {
    marcar_codigo(erro, codigo)
}

fn aplicar_contexto(dict: &Bound<'_, PyDict>, contexto: Option<&ContextoOperacao>) -> PyResult<()> {
    let Some(contexto) = contexto else {
        if !dict.contains("chave")? {
            dict.set_item("chave", dict.py().None())?;
        }
        dict.set_item("acao", dict.py().None())?;
        return Ok(());
    };
    if !dict.contains("operacao")? {
        dict.set_item("operacao", contexto.operacao)?;
    }
    if !dict.contains("estado")? {
        dict.set_item("estado", contexto.estado.as_str())?;
    }
    if !dict.contains("chave")? {
        dict.set_item("chave", contexto.chave.as_deref())?;
    }
    dict.set_item("acao", contexto.acao.as_str())?;
    Ok(())
}

fn marcar_contexto(
    erro: PyErr,
    operacao: Option<i64>,
    contexto: Option<&ContextoOperacao>,
) -> PyErr {
    let operacao = contexto.map_or(operacao, |contexto| Some(contexto.operacao));
    Python::attach(|py| {
        let valor = erro.value(py);
        let _ = valor.setattr("operacao", operacao);
        let _ = valor.setattr("estado", contexto.map(|contexto| contexto.estado.as_str()));
        let _ = valor.setattr(
            "chave",
            contexto.and_then(|contexto| contexto.chave.as_deref()),
        );
        let _ = valor.setattr("acao", contexto.map(|contexto| contexto.acao.as_str()));
    });
    erro
}

/// Erro da chamada ao núcleo, com o id da operação quando já conhecido.
struct FalhaNucleo {
    erro: Box<ErroEmissor>,
    operacao: Option<i64>,
    falha_local: bool,
}

impl FalhaNucleo {
    fn com_operacao(erro: ErroEmissor, operacao: i64) -> Self {
        Self {
            erro: Box::new(erro),
            operacao: Some(operacao),
            falha_local: false,
        }
    }

    fn recuperavel(erro: ErroEmissor, operacao: i64) -> Self {
        Self {
            erro: Box::new(erro),
            operacao: Some(operacao),
            falha_local: true,
        }
    }

    fn producao(operacao: Option<i64>) -> Self {
        Self {
            erro: Box::new(ErroEmissor::ProducaoBloqueada),
            operacao,
            falha_local: false,
        }
    }
}

impl From<ErroEmissor> for FalhaNucleo {
    fn from(erro: ErroEmissor) -> Self {
        Self {
            erro: Box::new(erro),
            operacao: None,
            falha_local: false,
        }
    }
}

/// Falha pronta para Python, já com o contexto montado a partir do journal.
struct Falha {
    erro: Box<ErroPy>,
    operacao: Option<i64>,
    contexto: Option<ContextoOperacao>,
}

impl Falha {
    fn sem_operacao(erro: ErroPy) -> Self {
        Self {
            erro: Box::new(erro),
            operacao: None,
            contexto: None,
        }
    }
}

fn erro_falha(falha: Falha) -> PyErr {
    let pyerr = erro_py(*falha.erro);
    marcar_contexto(pyerr, falha.operacao, falha.contexto.as_ref())
}

fn erro_cofre_de(erro: carimbar::vault::ErroCofre) -> PyErr {
    let codigo = codigo_de_erro(&erro);
    marcar_codigo(ErroCofre::new_err(erro.to_string()), codigo)
}

fn erro_py(erro: ErroPy) -> PyErr {
    let codigo = erro.codigo();
    let mensagem = erro.mensagem();
    let pyerr = match &erro {
        ErroPy::Emissor(erro) => match erro {
            ErroEmissor::ProducaoBloqueada => ErroProducao::new_err(mensagem),
            ErroEmissor::ConflitoIdempotencia { .. } => ErroConflito::new_err(mensagem),
            ErroEmissor::Cofre(_) => ErroCofre::new_err(mensagem),
            ErroEmissor::Nfse(erro) => erro_nfse_py(erro),
            ErroEmissor::Nfe(erro) => erro_nfe_py(erro),
            ErroEmissor::Divergencia { .. }
            | ErroEmissor::EstadoInvalido { .. }
            | ErroEmissor::OperacaoDeOutraEmpresa(_)
            | ErroEmissor::OperacaoNaoEncontrada(_)
            | ErroEmissor::EmpresaNaoEncontrada(_)
            | ErroEmissor::CertificadoAusente(_)
            | ErroEmissor::CertificadoAmbiguo { .. }
            | ErroEmissor::CertificadoDeOutraEmpresa => ErroValidacao::new_err(mensagem),
            _ => ErroCarimbar::new_err(mensagem),
        },
        ErroPy::Bootstrap(erro) => match erro {
            ErroBootstrap::Cofre(_) => ErroCofre::new_err(mensagem),
            _ => ErroCarimbar::new_err(mensagem),
        },
    };
    marcar_codigo(pyerr, codigo)
}

fn erro_nfse_py(erro: &ErroNfse) -> PyErr {
    match erro {
        ErroNfse::AntesDoEnvio(_)
        | ErroNfse::ResultadoDesconhecido(_)
        | ErroNfse::Transporte(_)
        | ErroNfse::Http { .. } => ErroTransporteCarimbar::new_err(erro.to_string()),
        ErroNfse::ParametroAusente(_) | ErroNfse::Campo { .. } => {
            ErroValidacao::new_err(erro.to_string())
        }
        _ => ErroCarimbar::new_err(erro.to_string()),
    }
}

fn erro_nfe_py(erro: &ErroNfeModelo) -> PyErr {
    match erro {
        ErroNfeModelo::AntesDoEnvio(_)
        | ErroNfeModelo::ResultadoDesconhecido(_)
        | ErroNfeModelo::Transporte(_)
        | ErroNfeModelo::Http { .. }
        | ErroNfeModelo::Resposta(_) => ErroTransporteCarimbar::new_err(erro.to_string()),
        ErroNfeModelo::Rejeitada { .. } => ErroFiscal::new_err(erro.to_string()),
        ErroNfeModelo::Pendente(_) => ErroTransporteCarimbar::new_err(erro.to_string()),
        _ => ErroValidacao::new_err(erro.to_string()),
    }
}

fn kek(texto: &str) -> PyResult<[u8; 32]> {
    bootstrap::kek_de_hex(texto)
        .map(|chave| *chave)
        .map_err(|erro| {
            let codigo = codigo_de_erro(&erro);
            marcar_codigo(ErroValidacao::new_err(erro.to_string()), codigo)
        })
}

fn cnpj(texto: &str) -> PyResult<Cnpj> {
    Cnpj::parse(texto).map_err(|erro| {
        let codigo = codigo_de_erro(&erro);
        marcar_codigo(ErroValidacao::new_err(erro.to_string()), codigo)
    })
}

fn py_para_json(valor: &Bound<'_, PyAny>) -> PyResult<Value> {
    if valor.is_none() {
        return Ok(Value::Null);
    }
    if valor.is_instance_of::<PyBool>() {
        let booleano: bool = valor
            .extract()
            .map_err(|_| erro_validacao("booleano inválido no pedido"))?;
        return Ok(Value::Bool(booleano));
    }
    if valor.is_instance_of::<PyFloat>() {
        return Err(erro_validacao(
            "use texto para valores decimais; float não é aceito em campo fiscal",
        ));
    }
    if let Ok(texto) = valor.extract::<String>() {
        return Ok(Value::String(texto));
    }
    if let Ok(numero) = valor.extract::<i64>() {
        return Ok(Value::from(numero));
    }
    if let Ok(dicionario) = valor.cast::<PyDict>() {
        let mut objeto = serde_json::Map::new();
        for (chave, item) in dicionario.iter() {
            let chave: String = chave
                .extract()
                .map_err(|_| erro_validacao("chaves do pedido devem ser texto"))?;
            objeto.insert(chave, py_para_json(&item)?);
        }
        return Ok(Value::Object(objeto));
    }
    if let Ok(lista) = valor.cast::<PyList>() {
        let mut itens = Vec::new();
        for item in lista.iter() {
            itens.push(py_para_json(&item)?);
        }
        return Ok(Value::Array(itens));
    }
    Err(erro_validacao(
        "tipo não suportado no pedido; use dict, list, texto, inteiro ou booleano",
    ))
}

fn pedido_json_de_py(pedido: &Bound<'_, PyAny>) -> PyResult<String> {
    if !pedido.is_instance_of::<PyDict>() {
        return Err(erro_validacao("pedido deve ser um dict"));
    }
    let valor = py_para_json(pedido)?;
    serde_json::to_string(&valor)
        .map_err(|erro| erro_validacao(format!("pedido não pôde ser serializado: {erro}")))
}

#[cfg(feature = "replay")]
fn instante_de_segundos(segundos: i64) -> PyResult<SystemTime> {
    let segundos = u64::try_from(segundos)
        .map_err(|_| erro_validacao("relogio deve ser inteiro não negativo"))?;
    UNIX_EPOCH
        .checked_add(Duration::from_secs(segundos))
        .ok_or_else(|| erro_validacao("relogio fora do intervalo"))
}

fn erro_bootstrap_cofre(erro: ErroBootstrap) -> PyErr {
    let codigo = codigo_de_erro(&erro);
    marcar_codigo(ErroCofre::new_err(erro.to_string()), codigo)
}

enum ErroPy {
    Emissor(ErroEmissor),
    Bootstrap(ErroBootstrap),
}

impl From<ErroEmissor> for ErroPy {
    fn from(erro: ErroEmissor) -> Self {
        Self::Emissor(erro)
    }
}

impl From<ErroBootstrap> for ErroPy {
    fn from(erro: ErroBootstrap) -> Self {
        Self::Bootstrap(erro)
    }
}

impl ErroPy {
    fn codigo(&self) -> CodigoErro {
        match self {
            Self::Emissor(erro) => codigo_de_erro(erro),
            Self::Bootstrap(erro) => codigo_de_erro(erro),
        }
    }

    fn mensagem(&self) -> String {
        match self {
            Self::Emissor(erro) => erro.to_string(),
            Self::Bootstrap(erro) => erro.to_string(),
        }
    }
}

fn opcoes_cofre(caminho: &str, chave: Option<[u8; 32]>) -> Opcoes {
    let mut opcoes = Opcoes {
        cofre: Some(PathBuf::from(caminho)),
        ..Opcoes::default()
    };
    if let Some(chave) = chave {
        opcoes = opcoes.com_kek(chave);
    }
    opcoes
}

const CAMPOS_PERFIL: [&str; 10] = [
    "razao_social",
    "inscricao_municipal",
    "email",
    "municipio",
    "op_simp_nac",
    "reg_ap_trib_sn",
    "reg_esp_trib",
    "p_tot_trib_sn",
    "serie_padrao",
    "servico_padrao",
];

fn erro_validacao(mensagem: impl Into<String>) -> PyErr {
    marcar_codigo(
        ErroValidacao::new_err(mensagem.into()),
        CodigoErro::Validacao,
    )
}

fn validar_chaves_dict(dict: &Bound<'_, PyDict>, permitidas: &[&str]) -> PyResult<()> {
    for (chave, _) in dict.iter() {
        let nome: String = chave
            .extract()
            .map_err(|_| erro_validacao("chave do perfil deve ser texto"))?;
        if !permitidas.contains(&nome.as_str()) {
            return Err(erro_validacao(format!(
                "campo desconhecido no perfil: {nome}"
            )));
        }
    }
    Ok(())
}

fn campo_texto(dict: &Bound<'_, PyDict>, chave: &str) -> PyResult<Option<String>> {
    let Some(valor) = dict.get_item(chave)? else {
        return Ok(None);
    };
    if valor.is_none() {
        return Ok(None);
    }
    valor
        .extract::<String>()
        .map(Some)
        .map_err(|_| erro_validacao(format!("campo {chave} deve ser texto")))
}

fn campo_texto_obrigatorio(dict: &Bound<'_, PyDict>, chave: &str) -> PyResult<String> {
    campo_texto(dict, chave)?.ok_or_else(|| erro_validacao(format!("campo {chave} é obrigatório")))
}

fn campo_inteiro(dict: &Bound<'_, PyDict>, chave: &str) -> PyResult<Option<u8>> {
    let Some(valor) = dict.get_item(chave)? else {
        return Ok(None);
    };
    if valor.is_none() {
        return Ok(None);
    }
    if valor.is_instance_of::<PyBool>() {
        return Err(erro_validacao(format!("campo {chave} deve ser inteiro")));
    }
    valor
        .extract::<u8>()
        .map(Some)
        .map_err(|_| erro_validacao(format!("campo {chave} deve ser inteiro entre 0 e 255")))
}

fn campo_inteiro_obrigatorio(dict: &Bound<'_, PyDict>, chave: &str) -> PyResult<u8> {
    campo_inteiro(dict, chave)?
        .ok_or_else(|| erro_validacao(format!("campo {chave} é obrigatório")))
}

fn campo_serie(dict: &Bound<'_, PyDict>) -> PyResult<u32> {
    let valor = dict
        .get_item("serie_padrao")?
        .ok_or_else(|| erro_validacao("campo serie_padrao é obrigatório"))?;
    if valor.is_none() || valor.is_instance_of::<PyBool>() {
        return Err(erro_validacao("campo serie_padrao deve ser inteiro"));
    }
    valor
        .extract::<u32>()
        .map_err(|_| erro_validacao("campo serie_padrao deve ser inteiro positivo"))
}

fn perfil_de_dict(dict: &Bound<'_, PyDict>) -> PyResult<PerfilEmpresa> {
    validar_chaves_dict(dict, &CAMPOS_PERFIL)?;
    let servico_padrao = match dict.get_item("servico_padrao")? {
        Some(valor) if !valor.is_none() => {
            let campos = valor
                .cast::<PyDict>()
                .map_err(|_| erro_validacao("servico_padrao deve ser um dict"))?;
            validar_chaves_dict(campos, &["codigo", "descricao"])?;
            Some(ServicoPadrao {
                codigo: campo_texto_obrigatorio(campos, "codigo")?,
                descricao: campo_texto_obrigatorio(campos, "descricao")?,
            })
        }
        _ => None,
    };
    let p_tot_trib_sn = campo_texto(dict, "p_tot_trib_sn")?
        .map(|texto| percentual_de_texto(&texto).map_err(erro_cofre_de))
        .transpose()?;
    let op_simp_nac = OpSimplesNacional::de_codigo(campo_inteiro_obrigatorio(dict, "op_simp_nac")?)
        .map_err(erro_cofre_de)?;
    let reg_ap_trib_sn = campo_inteiro(dict, "reg_ap_trib_sn")?
        .map(RegimeApuracaoSimples::de_codigo)
        .transpose()
        .map_err(erro_cofre_de)?;
    let reg_esp_trib =
        RegimeEspecialTributacao::de_codigo(campo_inteiro(dict, "reg_esp_trib")?.unwrap_or(0))
            .map_err(erro_cofre_de)?;
    Ok(PerfilEmpresa {
        razao_social: campo_texto_obrigatorio(dict, "razao_social")?,
        inscricao_municipal: campo_texto(dict, "inscricao_municipal")?,
        email: campo_texto(dict, "email")?,
        municipio: campo_texto_obrigatorio(dict, "municipio")?,
        op_simp_nac,
        reg_ap_trib_sn,
        reg_esp_trib,
        p_tot_trib_sn,
        serie_padrao: campo_serie(dict)?,
        servico_padrao,
    })
}

fn perfil_dict(py: Python<'_>, perfil: &PerfilEmpresa) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("razao_social", perfil.razao_social.as_str())?;
    dict.set_item("inscricao_municipal", perfil.inscricao_municipal.as_deref())?;
    dict.set_item("email", perfil.email.as_deref())?;
    dict.set_item("municipio", perfil.municipio.as_str())?;
    dict.set_item("op_simp_nac", perfil.op_simp_nac.codigo())?;
    dict.set_item(
        "reg_ap_trib_sn",
        perfil.reg_ap_trib_sn.map(RegimeApuracaoSimples::codigo),
    )?;
    dict.set_item("reg_esp_trib", perfil.reg_esp_trib.codigo())?;
    dict.set_item("p_tot_trib_sn", perfil.p_tot_trib_sn_texto())?;
    dict.set_item("serie_padrao", perfil.serie_padrao)?;
    let servico = match &perfil.servico_padrao {
        Some(servico) => {
            let item = PyDict::new(py);
            item.set_item("codigo", servico.codigo.as_str())?;
            item.set_item("descricao", servico.descricao.as_str())?;
            Some(item.unbind())
        }
        None => None,
    };
    dict.set_item("servico_padrao", servico)?;
    Ok(dict.unbind())
}

fn meta_dict(py: Python<'_>, meta: &carimbar::vault::MetadadosCertificado) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("empresa", meta.empresa.as_str())?;
    dict.set_item("id", &meta.id)?;
    dict.set_item("titular", meta.titular.as_str())?;
    dict.set_item("sha256", &meta.sha256)?;
    let valido_ate = carimbar::nfse::DataHoraFiscal::formatar_utc(meta.valido_ate)
        .unwrap_or_else(|_| format!("{:?}", meta.valido_ate));
    dict.set_item("valido_ate", valido_ate)?;
    Ok(dict.unbind())
}

/// Cofre multiempresa.
#[pyclass(name = "Cofre")]
struct CofrePy {
    cofre: Mutex<Cofre>,
}

fn travar_cofre<'a>(cofre: &'a Mutex<Cofre>) -> PyResult<std::sync::MutexGuard<'a, Cofre>> {
    cofre.lock().map_err(|_| {
        marcar_codigo(
            ErroCofre::new_err("mutex do cofre envenenado"),
            CodigoErro::Cofre,
        )
    })
}

#[pymethods]
impl CofrePy {
    #[new]
    #[pyo3(signature = (caminho, kek_hex=None))]
    fn new(py: Python<'_>, caminho: &str, kek_hex: Option<&str>) -> PyResult<Self> {
        let chave = kek_hex.map(kek).transpose()?;
        let opcoes = opcoes_cofre(caminho, chave);
        let cofre = py
            .detach(|| {
                let bootstrap =
                    Bootstrap::novo(opcoes, AmbienteVars::do_processo(), &SystemChaveiro);
                bootstrap.abrir_cofre()
            })
            .map_err(erro_bootstrap_cofre)?;
        Ok(Self {
            cofre: Mutex::new(cofre),
        })
    }

    fn importar(
        &self,
        py: Python<'_>,
        empresa: &str,
        id: &str,
        pfx: &[u8],
        senha: &str,
    ) -> PyResult<Py<PyDict>> {
        let empresa = cnpj(empresa)?;
        let id = id.to_owned();
        let pfx = pfx.to_vec();
        let senha = senha.to_owned();
        let meta = py.detach(|| {
            let mut cofre = travar_cofre(&self.cofre)?;
            cofre
                .importar(&empresa, &id, &pfx, &senha)
                .map_err(erro_cofre_de)
        })?;
        meta_dict(py, &meta)
    }

    fn _importar_para_diagnostico(
        &self,
        py: Python<'_>,
        empresa: &str,
        id: &str,
        pfx: &[u8],
        senha: &str,
    ) -> PyResult<Py<PyDict>> {
        let empresa = cnpj(empresa)?;
        let id = id.to_owned();
        let pfx = pfx.to_vec();
        let senha = senha.to_owned();
        let meta = py.detach(|| {
            let mut cofre = travar_cofre(&self.cofre)?;
            cofre
                .importar_para_diagnostico(&empresa, &id, &pfx, &senha)
                .map_err(erro_cofre_de)
        })?;
        meta_dict(py, &meta)
    }

    fn listar(&self, py: Python<'_>, empresa: &str) -> PyResult<Vec<Py<PyDict>>> {
        let empresa = cnpj(empresa)?;
        let metas = py.detach(|| {
            let cofre = travar_cofre(&self.cofre)?;
            cofre.listar(&empresa).map_err(erro_cofre_de)
        })?;
        metas.iter().map(|meta| meta_dict(py, meta)).collect()
    }

    fn configurar_empresa(
        &self,
        py: Python<'_>,
        empresa: &str,
        perfil: &Bound<'_, PyDict>,
    ) -> PyResult<()> {
        let empresa = cnpj(empresa)?;
        let perfil = perfil_de_dict(perfil)?;
        py.detach(|| {
            let mut cofre = travar_cofre(&self.cofre)?;
            cofre
                .configurar_empresa(&empresa, &perfil)
                .map_err(erro_cofre_de)
        })
    }

    fn perfil(&self, py: Python<'_>, empresa: &str) -> PyResult<Option<Py<PyDict>>> {
        let empresa = cnpj(empresa)?;
        let perfil = py.detach(|| {
            let cofre = travar_cofre(&self.cofre)?;
            cofre.perfil(&empresa).map_err(erro_cofre_de)
        })?;
        perfil
            .as_ref()
            .map(|perfil| perfil_dict(py, perfil))
            .transpose()
    }

    fn remover(&self, py: Python<'_>, empresa: &str, id: &str) -> PyResult<()> {
        let empresa = cnpj(empresa)?;
        let id = id.to_owned();
        py.detach(|| {
            let mut cofre = travar_cofre(&self.cofre)?;
            cofre.remover(&empresa, &id).map_err(erro_cofre_de)
        })
    }

    fn rotacionar_dek(&self, py: Python<'_>, empresa: &str) -> PyResult<u32> {
        let empresa = cnpj(empresa)?;
        py.detach(|| {
            let mut cofre = travar_cofre(&self.cofre)?;
            cofre.rotacionar_dek(&empresa).map_err(erro_cofre_de)
        })
    }

    fn rotacionar_kek(&self, py: Python<'_>, nova_kek_hex: &str) -> PyResult<()> {
        let chave = kek(nova_kek_hex)?;
        py.detach(|| {
            let mut cofre = travar_cofre(&self.cofre)?;
            cofre
                .rotacionar_kek(Box::new(ChaveMestra::de_bytes(chave)))
                .map_err(erro_cofre_de)
        })
    }

    fn verificar_auditoria(&self, py: Python<'_>) -> PyResult<()> {
        py.detach(|| {
            let cofre = travar_cofre(&self.cofre)?;
            cofre.verificar_auditoria().map_err(erro_cofre_de)
        })
    }

    #[cfg(feature = "replay")]
    fn _envenenar_mutex(&self) {
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guarda = match self.cofre.lock() {
                Ok(guarda) => guarda,
                Err(erro) => erro.into_inner(),
            };
            panic!("mutex do cofre envenenado para teste");
        }));
    }
}
#[derive(Clone)]
struct ConfigPy {
    cofre: PathBuf,
    journal: PathBuf,
    empresa: Cnpj,
    kek: Option<[u8; 32]>,
    certificado: Option<String>,
    raizes: Option<PathBuf>,
    #[cfg(feature = "replay")]
    replay: Option<PathBuf>,
    #[cfg(feature = "replay")]
    relogio: Option<SystemTime>,
}

impl ConfigPy {
    fn opcoes(&self) -> Opcoes {
        let mut opcoes = Opcoes {
            cofre: Some(self.cofre.clone()),
            journal: Some(self.journal.clone()),
            raizes: self.raizes.clone(),
            certificado: self.certificado.clone(),
            ..Opcoes::default()
        };
        #[cfg(feature = "replay")]
        {
            opcoes.replay = self.replay.clone();
        }
        if let Some(kek) = self.kek {
            opcoes = opcoes.com_kek(kek);
        }
        opcoes
    }
}

fn abrir_cofre_config(config: &ConfigPy) -> Result<Cofre, ErroPy> {
    let bootstrap = Bootstrap::novo(
        config.opcoes(),
        AmbienteVars::do_processo(),
        &SystemChaveiro,
    );
    bootstrap.abrir_cofre().map_err(ErroPy::from)
}

fn executar<T>(
    config: &ConfigPy,
    consulta: bool,
    f: impl FnOnce(&mut Emissor<'_>) -> Result<T, FalhaNucleo>,
) -> Result<T, Falha> {
    let bootstrap = Bootstrap::novo(
        config.opcoes(),
        AmbienteVars::do_processo(),
        &SystemChaveiro,
    );
    let cofre = bootstrap
        .abrir_cofre()
        .map_err(|erro| Falha::sem_operacao(ErroPy::from(erro)))?;
    let journal = bootstrap
        .abrir_journal()
        .map_err(|erro| Falha::sem_operacao(ErroPy::from(erro)))?;
    let certificado = Emissor::resolver_certificado(
        &cofre,
        &journal,
        &config.empresa,
        config.certificado.as_deref(),
    )
    .map_err(|erro| Falha::sem_operacao(ErroPy::from(erro)))?;
    let executor = bootstrap
        .criar_executor(&cofre, &config.empresa, &certificado)
        .map_err(|erro| Falha::sem_operacao(ErroPy::from(erro)))?;
    let mut emissor = if consulta {
        Emissor::para_consulta(cofre, journal, config.empresa, executor.as_ref())
    } else {
        Emissor::novo(cofre, journal, config.empresa, executor.as_ref())
            .map_err(|erro| Falha::sem_operacao(ErroPy::from(erro)))?
    };
    emissor.selecionar_certificado(certificado);
    #[cfg(feature = "replay")]
    if let Some(relogio) = config.relogio {
        emissor = emissor.com_relogio(relogio);
    }
    match f(&mut emissor) {
        Ok(valor) => Ok(valor),
        Err(falha) => {
            let erro = *falha.erro;
            let operacao = falha.operacao.and_then(|id| operacao_do_erro(id, &erro));
            let contexto = operacao.and_then(|id| emissor.contexto_do_erro(id, &erro));
            let contexto = if falha.falha_local {
                contexto.map(ContextoOperacao::com_falha_local)
            } else {
                contexto
            };
            Err(Falha {
                erro: Box::new(ErroPy::from(erro)),
                operacao,
                contexto,
            })
        }
    }
}

/// Contexto de melhor esforço de uma operação já concluída.
///
/// Depois de uma confirmação ou reconciliação o efeito fiscal já aconteceu: a
/// leitura do contexto não pode transformar um resultado conhecido em erro.
fn contexto_melhor_esforco(emissor: &Emissor<'_>, operacao: i64) -> Option<ContextoOperacao> {
    emissor.contexto_operacao(operacao).ok()
}

fn executar_com_config<T>(
    config: &ConfigPy,
    f: impl FnOnce(&mut Emissor<'_>) -> Result<T, FalhaNucleo>,
) -> Result<T, Falha> {
    executar(config, false, f)
}

fn executar_com_config_consulta<T>(
    config: &ConfigPy,
    f: impl FnOnce(&mut Emissor<'_>) -> Result<T, FalhaNucleo>,
) -> Result<T, Falha> {
    executar(config, true, f)
}

fn diagnosticar_config(config: &ConfigPy) -> Result<RelatorioDiagnostico, String> {
    #[cfg(feature = "replay")]
    let urls = if config.replay.is_some() {
        UrlsSonda::do_ambiente_teste()
    } else {
        UrlsSonda::do_ambiente()
    };
    #[cfg(not(feature = "replay"))]
    let urls = UrlsSonda::do_ambiente();
    let bootstrap = Bootstrap::novo(
        config.opcoes(),
        AmbienteVars::do_processo(),
        &SystemChaveiro,
    );
    let (cofre, falha_cofre) = match bootstrap.abrir_cofre() {
        Ok(cofre) => (Some(cofre), None),
        Err(erro) => (None, Some(erro.to_string())),
    };
    let resultado_journal = bootstrap.abrir_journal_leitura();
    let (ambiente, falha_ambiente) = match &resultado_journal {
        Ok(journal) => bootstrap.ambiente_para_diagnostico(Ok(journal), &config.empresa),
        Err(erro) => bootstrap.ambiente_para_diagnostico(Err(&erro.to_string()), &config.empresa),
    };
    let (journal, falha_journal) = match resultado_journal {
        Ok(journal) => (Some(journal), None),
        Err(erro) => (None, Some(erro.to_string())),
    };
    let resolucao = resolver_certificado_diagnostico(
        cofre.as_ref(),
        journal.as_ref(),
        &config.empresa,
        config.certificado.as_deref(),
    );
    let certificado = match &resolucao {
        Ok(id) => Some(id.clone()),
        Err(_) => None,
    };
    let mut falha_sonda = match &resolucao {
        Err(erro) => Some(erro.clone()),
        Ok(_) => None,
    };
    let (executor, falha_executor) = if falha_ambiente.is_some() {
        (None, None)
    } else {
        match bootstrap.criar_executor_diagnostico(
            cofre.as_ref(),
            &config.empresa,
            certificado.as_deref(),
        ) {
            Ok(executor) => (Some(executor), None),
            Err(erro) => (None, Some(erro.to_string())),
        }
    };
    let sonda = if falha_ambiente.is_some() {
        None
    } else {
        match bootstrap.criar_sonda_diagnostico(
            cofre.as_ref(),
            &config.empresa,
            certificado.as_deref(),
        ) {
            Ok(sonda) => Some(sonda),
            Err(erro) => {
                if certificado.is_some() || falha_sonda.is_none() {
                    falha_sonda = Some(erro.to_string());
                }
                None
            }
        }
    };
    if falha_ambiente.is_none() && sonda.is_none() && falha_sonda.is_none() {
        falha_sonda = Some("sonda mTLS exige certificado resolvido no cofre".to_owned());
    }
    let kill_switch = KillSwitchAmbiente;
    #[cfg(feature = "replay")]
    let relogio = config.relogio.unwrap_or_else(SystemTime::now);
    #[cfg(not(feature = "replay"))]
    let relogio = SystemTime::now();
    let mut diagnostico = Diagnostico::novo(config.empresa, ambiente, &kill_switch, relogio);
    diagnostico.falha_ambiente = falha_ambiente;
    diagnostico.certificado = certificado.as_deref();
    diagnostico.cofre = cofre.as_ref();
    diagnostico.falha_cofre = falha_cofre;
    diagnostico.falha_journal = falha_journal;
    diagnostico.executor = executor.as_deref();
    diagnostico.falha_executor = falha_executor;
    diagnostico.sonda = sonda.as_deref();
    diagnostico.falha_sonda = falha_sonda;
    diagnostico.urls = urls;
    Ok(diagnostico.executar())
}

fn relatorio_dict(py: Python<'_>, relatorio: &RelatorioDiagnostico) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    dict.set_item("ok", relatorio.ok)?;
    dict.set_item("empresa", relatorio.empresa.as_str())?;
    dict.set_item("ambiente", relatorio.ambiente.as_str())?;
    let mut verificacoes = Vec::with_capacity(relatorio.verificacoes.len());
    for verificacao in &relatorio.verificacoes {
        let item = PyDict::new(py);
        item.set_item("chave", verificacao.chave)?;
        item.set_item("status", verificacao.status.as_str())?;
        item.set_item("classificacao", verificacao.classificacao)?;
        item.set_item("detalhe", verificacao.detalhe.as_str())?;
        verificacoes.push(item.unbind());
    }
    dict.set_item("verificacoes", verificacoes)?;
    Ok(dict.unbind())
}

fn validar_config(config: &ConfigPy) -> PyResult<()> {
    let bootstrap = Bootstrap::novo(
        config.opcoes(),
        AmbienteVars::do_processo(),
        &SystemChaveiro,
    );
    bootstrap
        .abrir_cofre()
        .map(|_| ())
        .map_err(erro_bootstrap_cofre)
}

/// Emissor síncrono.
#[pyclass(name = "Emissor")]
struct EmissorPy {
    config: ConfigPy,
}

#[pymethods]
impl EmissorPy {
    #[new]
    #[pyo3(signature = (cofre, journal, empresa, kek_hex=None, certificado=None, raizes=None))]
    fn new(
        py: Python<'_>,
        cofre: &str,
        journal: &str,
        empresa: &str,
        kek_hex: Option<&str>,
        certificado: Option<String>,
        raizes: Option<String>,
    ) -> PyResult<Self> {
        let config = ConfigPy {
            cofre: PathBuf::from(cofre),
            journal: PathBuf::from(journal),
            empresa: cnpj(empresa)?,
            kek: kek_hex.map(kek).transpose()?,
            certificado,
            raizes: raizes.map(PathBuf::from),
            #[cfg(feature = "replay")]
            replay: None,
            #[cfg(feature = "replay")]
            relogio: None,
        };
        py.detach(|| validar_config(&config))?;
        Ok(Self { config })
    }

    /// Cria o emissor com um arquivo de respostas simuladas (somente testes).
    #[cfg(feature = "replay")]
    #[staticmethod]
    #[pyo3(signature = (cofre, journal, empresa, kek_hex, replay, relogio=None, raizes=None))]
    fn com_replay(
        cofre: &str,
        journal: &str,
        empresa: &str,
        kek_hex: Option<&str>,
        replay: &str,
        relogio: Option<i64>,
        raizes: Option<String>,
    ) -> PyResult<Self> {
        let config = ConfigPy {
            cofre: PathBuf::from(cofre),
            journal: PathBuf::from(journal),
            empresa: cnpj(empresa)?,
            kek: kek_hex.map(kek).transpose()?,
            certificado: None,
            raizes: raizes.map(PathBuf::from),
            replay: Some(PathBuf::from(replay)),
            relogio: relogio.map(instante_de_segundos).transpose()?,
        };
        validar_config(&config)?;
        Ok(Self { config })
    }

    fn ambiente(&self, py: Python<'_>) -> PyResult<String> {
        let config = self.config.clone();
        let ambiente = py
            .detach(move || executar_com_config(&config, |emissor| Ok(emissor.ambiente().tp_amb())))
            .map_err(erro_falha)?;
        Ok(match ambiente {
            TpAmb::Producao => "producao".to_owned(),
            TpAmb::Homologacao => "homologacao".to_owned(),
        })
    }

    fn promover_producao(
        &self,
        py: Python<'_>,
        certificado: &str,
        confirmar: &str,
    ) -> PyResult<()> {
        let config = self.config.clone();
        let certificado = certificado.to_owned();
        let confirmar = cnpj(confirmar)?;
        py.detach(move || {
            let cofre = abrir_cofre_config(&config)?;
            let journal = Journal::abrir(&config.journal)?;
            let executor = NoopExecutor;
            let mut emissor = Emissor::novo(cofre, journal, config.empresa, &executor)?;
            emissor
                .promover_producao(
                    carimbar::types::ConfirmacaoProducao::new(confirmar),
                    &certificado,
                )
                .map_err(ErroPy::from)
        })
        .map_err(erro_py)
    }

    fn rebaixar_homologacao(&self, py: Python<'_>) -> PyResult<()> {
        let config = self.config.clone();
        py.detach(move || {
            let cofre = abrir_cofre_config(&config)?;
            let journal = Journal::abrir(&config.journal)?;
            let executor = NoopExecutor;
            let mut emissor = Emissor::novo(cofre, journal, config.empresa, &executor)?;
            emissor.rebaixar_homologacao().map_err(ErroPy::from)
        })
        .map_err(erro_py)
    }

    fn preparar_emissao(&self, py: Python<'_>, dps_xml: &str) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let dps_xml = dps_xml.to_owned();
        let (operacao, estado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    let preparada = emissor.preparar_nfse_xml(&dps_xml)?;
                    let contexto = emissor.contexto_operacao(preparada.id())?;
                    Ok((preparada.id(), preparada.estado().as_str(), contexto))
                })
            })
            .map_err(erro_falha)?;
        let dict = PyDict::new(py);
        dict.set_item("operacao", operacao)?;
        dict.set_item("estado", estado)?;
        aplicar_contexto(&dict, Some(&contexto))?;
        Ok(dict.unbind())
    }

    fn preparar_pedido(&self, py: Python<'_>, pedido: &Bound<'_, PyAny>) -> PyResult<Py<PyDict>> {
        let pedido_json = pedido_json_de_py(pedido)?;
        let config = self.config.clone();
        let (operacao, estado, nova, chave, numero_dps, id_venda, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    let preparada = emissor.preparar_pedido(&pedido_json)?;
                    let numero_dps = numero_dps_do_xml(&preparada.operacao.xml_preparado)
                        .ok_or_else(|| {
                            ErroEmissor::Journal("operação sem número de DPS".to_owned())
                        })?;
                    let contexto = emissor.contexto_operacao(preparada.id())?;
                    Ok((
                        preparada.id(),
                        preparada.estado().as_str(),
                        preparada.nova,
                        preparada.operacao.chave_operacao.clone(),
                        numero_dps,
                        preparada.operacao.id_venda.clone(),
                        contexto,
                    ))
                })
            })
            .map_err(erro_falha)?;
        let dict = PyDict::new(py);
        dict.set_item("operacao", operacao)?;
        dict.set_item("estado", estado)?;
        dict.set_item("nova", nova)?;
        dict.set_item("chave", chave)?;
        dict.set_item("numero_dps", numero_dps)?;
        dict.set_item("id_venda", id_venda)?;
        aplicar_contexto(&dict, Some(&contexto))?;
        Ok(dict.unbind())
    }

    #[pyo3(signature = (pedido, confirmar_producao=false))]
    fn emitir_pedido(
        &self,
        py: Python<'_>,
        pedido: &Bound<'_, PyAny>,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let pedido_json = pedido_json_de_py(pedido)?;
        let config = self.config.clone();
        let (resultado, contexto, id_venda, numero_dps) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let preparada = emissor.preparar_pedido(&pedido_json)?;
                    let operacao = preparada.id();
                    let estado = preparada.estado();
                    let numero_dps = numero_dps_do_xml(&preparada.operacao.xml_preparado)
                        .ok_or_else(|| {
                            FalhaNucleo::com_operacao(
                                ErroEmissor::Journal("operação sem número de DPS".to_owned()),
                                operacao,
                            )
                        })?;
                    let id_venda = preparada.operacao.id_venda.clone();
                    let pendente =
                        estado == EstadoOperacao::Enviada || estado == EstadoOperacao::Desconhecida;
                    let resultado = if pendente {
                        ResultadoNfse::Desconhecido {
                            operacao,
                            detalhe: preparada
                                .operacao
                                .erro
                                .clone()
                                .unwrap_or_else(|| "operação já enviada".to_owned()),
                        }
                    } else {
                        emissor
                            .confirmar_nfse(operacao)
                            .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?
                    };
                    Ok((
                        resultado,
                        contexto_melhor_esforco(emissor, operacao),
                        id_venda,
                        numero_dps,
                    ))
                })
            })
            .map_err(erro_falha)?;
        let dict = resultado_nfse(py, resultado, contexto.as_ref())?;
        dict.bind(py).set_item("numero_dps", numero_dps)?;
        dict.bind(py).set_item("id_venda", id_venda)?;
        Ok(dict)
    }

    #[pyo3(signature = (dps_xml, confirmar_producao=false))]
    fn emitir(
        &self,
        py: Python<'_>,
        dps_xml: &str,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let dps_xml = dps_xml.to_owned();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let preparada = emissor.preparar_nfse_xml(&dps_xml)?;
                    let operacao = preparada.id();
                    let resultado = emissor
                        .confirmar_nfse(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfse(py, resultado, contexto.as_ref())
    }

    #[pyo3(signature = (operacao, confirmar_producao=false))]
    fn confirmar_emissao(
        &self,
        py: Python<'_>,
        operacao: i64,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    let conferida = emissor.operacao_conferida(operacao)?;
                    if conferida.tipo == TipoOperacao::EmitirNfse
                        && emissor.ambiente().eh_producao()
                        && !confirmar_producao
                    {
                        return Err(FalhaNucleo::producao(Some(operacao)));
                    }
                    let resultado = emissor
                        .confirmar_nfse(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfse(py, resultado, contexto.as_ref())
    }

    fn consultar(&self, py: Python<'_>, chave: &str) -> PyResult<String> {
        let config = self.config.clone();
        let chave = chave.to_owned();
        py.detach(move || {
            executar_com_config(&config, |emissor| {
                let chave = ChaveNfse::parse(&chave, emissor.ambiente().tp_amb())
                    .map_err(ErroEmissor::Nfse)?;
                Ok(emissor.consultar_nfse(&chave)?)
            })
        })
        .map_err(erro_falha)
    }

    #[pyo3(signature = (chave, descricao, motivo=1, confirmar_producao=false))]
    fn cancelar(
        &self,
        py: Python<'_>,
        chave: &str,
        descricao: &str,
        motivo: u8,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let motivo = motivo_cancelamento(motivo)?;
        let dh_evento = bootstrap::agora_fiscal().map_err(|erro| erro_py(ErroPy::from(erro)))?;
        let config = self.config.clone();
        let chave = chave.to_owned();
        let descricao = descricao.to_owned();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let ambiente = emissor.ambiente().tp_amb();
                    let evento = EventoCancelamento {
                        ambiente,
                        chave: ChaveNfse::parse(&chave, ambiente).map_err(ErroEmissor::Nfse)?,
                        autor: carimbar::nfse::InscricaoFederal::parse(config.empresa.as_str())
                            .map_err(ErroEmissor::Nfse)?,
                        ver_aplic: format!("carimbar-py-{}", env!("CARGO_PKG_VERSION")),
                        dh_evento,
                        motivo,
                        descricao,
                    };
                    let preparada = emissor.preparar_cancelamento(&evento)?;
                    let operacao = preparada.id();
                    let resultado = emissor
                        .confirmar_cancelamento(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfse(py, resultado, contexto.as_ref())
    }

    fn gerar_danfse(&self, py: Python<'_>, operacao: i64) -> PyResult<Py<PyBytes>> {
        let config = self.config.clone();
        let pdf = py
            .detach(move || {
                executar_com_config_consulta(&config, |emissor| {
                    emissor
                        .gerar_danfse(operacao)
                        .map_err(|erro| FalhaNucleo::recuperavel(erro, operacao))
                })
            })
            .map_err(erro_falha)?;
        Ok(PyBytes::new(py, &pdf).unbind())
    }

    #[pyo3(signature = (limite_paginas=10))]
    fn sincronizar_adn(&self, py: Python<'_>, limite_paginas: u32) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let resultado = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    Ok(emissor.sincronizar_adn(limite_paginas)?)
                })
            })
            .map_err(erro_falha)?;
        let dict = PyDict::new(py);
        dict.set_item("inicio_nsu", resultado.inicio_nsu)?;
        dict.set_item("ultimo_nsu", resultado.ultimo_nsu)?;
        dict.set_item("documentos_novos", resultado.documentos_novos)?;
        dict.set_item("paginas", resultado.paginas)?;
        Ok(dict.unbind())
    }

    #[pyo3(signature = (municipio, forcar=false))]
    fn consultar_convenio(
        &self,
        py: Python<'_>,
        municipio: &str,
        forcar: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let municipio = municipio.to_owned();
        let convenio = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    Ok(emissor.consultar_convenio(&municipio, forcar)?)
                })
            })
            .map_err(erro_falha)?;
        let dict = PyDict::new(py);
        dict.set_item("tipo_convenio", convenio.tipo_convenio)?;
        dict.set_item(
            "aderente_ambiente_nacional",
            convenio.aderente_ambiente_nacional,
        )?;
        dict.set_item(
            "aderente_emissor_nacional",
            convenio.aderente_emissor_nacional,
        )?;
        dict.set_item("situacao_emissao_padrao", convenio.situacao_emissao_padrao)?;
        dict.set_item("aderente_man", convenio.aderente_man)?;
        dict.set_item(
            "permite_aproveitamento_creditos",
            convenio.permite_aproveitamento_creditos,
        )?;
        Ok(dict.unbind())
    }

    #[pyo3(signature = (municipio, servico, competencia, forcar=false))]
    fn consultar_aliquota(
        &self,
        py: Python<'_>,
        municipio: &str,
        servico: &str,
        competencia: &str,
        forcar: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let municipio = municipio.to_owned();
        let servico = servico.to_owned();
        let competencia = competencia.to_owned();
        let consulta = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    Ok(emissor.consultar_aliquota(&municipio, &servico, &competencia, forcar)?)
                })
            })
            .map_err(erro_falha)?;
        let dict = PyDict::new(py);
        dict.set_item("mensagem", consulta.mensagem)?;
        let aliquotas = PyDict::new(py);
        for (codigo, lista) in &consulta.aliquotas {
            let itens = lista
                .iter()
                .map(|aliquota| {
                    let item = PyDict::new(py);
                    item.set_item("incidencia", aliquota.incidencia.clone())?;
                    item.set_item("aliquota", aliquota.aliquota.clone())?;
                    item.set_item("data_inicio", &aliquota.data_inicio)?;
                    item.set_item("data_fim", aliquota.data_fim.clone())?;
                    Ok(item.unbind())
                })
                .collect::<PyResult<Vec<_>>>()?;
            aliquotas.set_item(codigo, itens)?;
        }
        dict.set_item("aliquotas", aliquotas)?;
        Ok(dict.unbind())
    }

    /// Diagnostica o ambiente de emissão e devolve o relatório estruturado.
    fn diagnosticar(&self, py: Python<'_>) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let relatorio = py
            .detach(move || diagnosticar_config(&config))
            .map_err(|erro| erro_com_codigo(CodigoErro::Interno, ErroCarimbar::new_err(erro)))?;
        relatorio_dict(py, &relatorio)
    }

    fn estado_operacao(&self, py: Python<'_>, operacao: i64) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let (erro, contexto) = py
            .detach(move || {
                executar_com_config_consulta(&config, |emissor| {
                    let contexto = emissor.contexto_operacao(operacao)?;
                    let conferida = emissor.operacao_conferida(operacao)?;
                    Ok((conferida.erro, contexto))
                })
            })
            .map_err(erro_falha)?;
        let dict = PyDict::new(py);
        dict.set_item("operacao", contexto.operacao)?;
        dict.set_item("estado", contexto.estado.as_str())?;
        dict.set_item("chave", contexto.chave.as_deref())?;
        dict.set_item("erro", erro)?;
        dict.set_item("tipo", contexto.tipo.as_str())?;
        dict.set_item("acao", contexto.acao.as_str())?;
        Ok(dict.unbind())
    }

    /// Reconcilia uma operação de NFS-e consultando apenas o serviço.
    ///
    /// Não exige `CARIMBAR_PRODUCAO` nem confirmação: a reconciliação nunca
    /// transmite, só lê o estado da operação e atualiza o journal.
    fn reconciliar_nfse(&self, py: Python<'_>, operacao: i64) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config_consulta(&config, |emissor| {
                    let conferida = emissor.operacao_conferida(operacao)?;
                    let resultado = if conferida.tipo == TipoOperacao::CancelarNfse {
                        emissor.reconciliar_cancelamento(operacao)
                    } else {
                        emissor.reconciliar_nfse(operacao)
                    }
                    .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfse(py, resultado, contexto.as_ref())
    }

    #[cfg(feature = "nfe-sha1")]
    #[pyo3(signature = (nfe_xml, confirmar_producao=false))]
    fn emitir_nfe(
        &self,
        py: Python<'_>,
        nfe_xml: &str,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let nfe_xml = nfe_xml.to_owned();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let preparada = emissor.preparar_nfe_xml(&nfe_xml)?;
                    let operacao = preparada.id();
                    let resultado = emissor
                        .confirmar_nfe(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfe(py, resultado, contexto.as_ref())
    }

    #[cfg(feature = "nfe-sha1")]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (chave, protocolo, justificativa, seq_evento=1, confirmar_producao=false, n_seq_evento=None, dh_evento=None))]
    fn cancelar_nfe(
        &self,
        py: Python<'_>,
        chave: &str,
        protocolo: &str,
        justificativa: &str,
        seq_evento: u8,
        confirmar_producao: bool,
        n_seq_evento: Option<u8>,
        dh_evento: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let seq = n_seq_evento.unwrap_or(seq_evento);
        let dh_evento = match dh_evento {
            Some(valor) => valor,
            None => bootstrap::agora_fiscal()
                .map(|horario| horario.to_string())
                .map_err(|erro| erro_py(ErroPy::from(erro)))?,
        };
        let config = self.config.clone();
        let chave = chave.to_owned();
        let protocolo = protocolo.to_owned();
        let justificativa = justificativa.to_owned();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let chave = ChaveAcesso::parse(&chave)
                        .map_err(|erro| ErroEmissor::Nfe(ErroNfeModelo::from(erro)))?;
                    let uf = Uf::from_codigo(chave.c_uf())
                        .map_err(|erro| ErroEmissor::Nfe(ErroNfeModelo::Endpoint(erro)))?;
                    let ambiente = emissor.ambiente().tp_amb();
                    let evento = EventoCancelamentoNfe {
                        ambiente,
                        uf,
                        cnpj: config.empresa,
                        chave: chave.as_str().to_owned(),
                        protocolo,
                        dh_evento,
                        justificativa,
                        n_seq_evento: seq,
                    };
                    let preparada = emissor.preparar_cancelamento_nfe(&evento)?;
                    let operacao = preparada.id();
                    let resultado = emissor
                        .confirmar_cancelamento_nfe(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfe(py, resultado, contexto.as_ref())
    }

    #[cfg(feature = "nfe-sha1")]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (chave, correcao, seq_evento=1, confirmar_producao=false, n_seq_evento=None, dh_evento=None))]
    fn cce_nfe(
        &self,
        py: Python<'_>,
        chave: &str,
        correcao: &str,
        seq_evento: u8,
        confirmar_producao: bool,
        n_seq_evento: Option<u8>,
        dh_evento: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        let seq = n_seq_evento.unwrap_or(seq_evento);
        let dh_evento = match dh_evento {
            Some(valor) => valor,
            None => bootstrap::agora_fiscal()
                .map(|horario| horario.to_string())
                .map_err(|erro| erro_py(ErroPy::from(erro)))?,
        };
        let config = self.config.clone();
        let chave = chave.to_owned();
        let correcao = correcao.to_owned();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let chave = ChaveAcesso::parse(&chave)
                        .map_err(|erro| ErroEmissor::Nfe(ErroNfeModelo::from(erro)))?;
                    let uf = Uf::from_codigo(chave.c_uf())
                        .map_err(|erro| ErroEmissor::Nfe(ErroNfeModelo::Endpoint(erro)))?;
                    let ambiente = emissor.ambiente().tp_amb();
                    let evento = EventoCceNfe {
                        ambiente,
                        uf,
                        cnpj: config.empresa,
                        chave: chave.as_str().to_owned(),
                        dh_evento,
                        correcao,
                        n_seq_evento: seq,
                    };
                    let preparada = emissor.preparar_cce_nfe(&evento)?;
                    let operacao = preparada.id();
                    let resultado = emissor
                        .confirmar_cce_nfe(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfe(py, resultado, contexto.as_ref())
    }

    #[cfg(feature = "nfe-sha1")]
    #[allow(clippy::too_many_arguments)]
    #[pyo3(signature = (chave, correcao, seq_evento=1, confirmar_producao=false, n_seq_evento=None, dh_evento=None))]
    fn carta_correcao_nfe(
        &self,
        py: Python<'_>,
        chave: &str,
        correcao: &str,
        seq_evento: u8,
        confirmar_producao: bool,
        n_seq_evento: Option<u8>,
        dh_evento: Option<String>,
    ) -> PyResult<Py<PyDict>> {
        self.cce_nfe(
            py,
            chave,
            correcao,
            seq_evento,
            confirmar_producao,
            n_seq_evento,
            dh_evento,
        )
    }

    #[cfg(feature = "nfe-sha1")]
    #[pyo3(signature = (uf, ano, serie, numero_inicial, numero_final, justificativa, confirmar_producao=false))]
    #[allow(clippy::too_many_arguments)]
    fn inutilizar_nfe(
        &self,
        py: Python<'_>,
        uf: &str,
        ano: u8,
        serie: u32,
        numero_inicial: u64,
        numero_final: u64,
        justificativa: &str,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let uf = uf.to_owned();
        let justificativa = justificativa.to_owned();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config(&config, |emissor| {
                    if emissor.ambiente().eh_producao() && !confirmar_producao {
                        return Err(FalhaNucleo::producao(None));
                    }
                    let uf = Uf::from_sigla(&uf)
                        .or_else(|_| Uf::from_codigo(uf.trim()))
                        .map_err(|erro| ErroEmissor::Nfe(ErroNfeModelo::Endpoint(erro)))?;
                    let ambiente = emissor.ambiente().tp_amb();
                    let inutilizacao = InutilizacaoNfe {
                        ambiente,
                        uf,
                        cnpj: config.empresa,
                        ano,
                        serie,
                        numero_inicial,
                        numero_final,
                        justificativa,
                    };
                    let preparada = emissor.preparar_inutilizacao_nfe(&inutilizacao)?;
                    let operacao = preparada.id();
                    let resultado = emissor
                        .confirmar_inutilizacao_nfe(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfe(py, resultado, contexto.as_ref())
    }

    #[cfg(feature = "nfe-sha1")]
    #[pyo3(signature = (operacao, confirmar_producao=false))]
    fn reconciliar_nfe(
        &self,
        py: Python<'_>,
        operacao: i64,
        confirmar_producao: bool,
    ) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let (resultado, contexto) = py
            .detach(move || {
                executar_com_config_consulta(&config, |emissor| {
                    let conferida = emissor.operacao_conferida(operacao)?;
                    let evento = matches!(
                        conferida.tipo,
                        TipoOperacao::CancelarNfe
                            | TipoOperacao::CceNfe
                            | TipoOperacao::InutilizarNfe
                    );
                    let terminal = matches!(
                        conferida.estado,
                        carimbar::EstadoOperacao::Autorizada | carimbar::EstadoOperacao::Rejeitada
                    );
                    if evento
                        && !terminal
                        && conferida.ambiente == TpAmb::Producao
                        && !confirmar_producao
                    {
                        return Err(FalhaNucleo::producao(Some(operacao)));
                    }
                    let resultado = emissor
                        .reconciliar_nfe(operacao)
                        .map_err(|erro| FalhaNucleo::com_operacao(erro, operacao))?;
                    Ok((resultado, contexto_melhor_esforco(emissor, operacao)))
                })
            })
            .map_err(erro_falha)?;
        resultado_nfe(py, resultado, contexto.as_ref())
    }

    #[cfg(feature = "nfe-sha1")]
    fn consultar_nfe(&self, py: Python<'_>, chave: &str) -> PyResult<Py<PyDict>> {
        let config = self.config.clone();
        let chave = ChaveAcesso::parse(chave).map_err(|erro| {
            let codigo = codigo_de_erro(&erro);
            marcar_codigo(ErroValidacao::new_err(erro.to_string()), codigo)
        })?;
        let consulta = py
            .detach(move || {
                executar_com_config_consulta(&config, |emissor| Ok(emissor.consultar_nfe(&chave)?))
            })
            .map_err(erro_falha)?;
        let protocolo = consulta
            .protocolo
            .as_ref()
            .map(|protocolo| protocolo.numero.clone())
            .filter(|numero| !numero.is_empty());
        let dict = PyDict::new(py);
        dict.set_item("estado", consulta.estado.as_str())?;
        dict.set_item("chave_pedida", consulta.chave_pedida)?;
        dict.set_item("chave_recebida", consulta.chave_recebida)?;
        dict.set_item("protocolo", protocolo)?;
        dict.set_item("codigo", consulta.codigo)?;
        dict.set_item("motivo", consulta.motivo)?;
        Ok(dict.unbind())
    }

    #[cfg(feature = "nfe-sha1")]
    fn gerar_danfe_nfe(&self, py: Python<'_>, operacao: i64) -> PyResult<Py<PyBytes>> {
        let config = self.config.clone();
        let pdf = py
            .detach(move || {
                executar_com_config_consulta(&config, |emissor| {
                    emissor
                        .gerar_danfe_nfe(operacao)
                        .map_err(|erro| FalhaNucleo::recuperavel(erro, operacao))
                })
            })
            .map_err(erro_falha)?;
        Ok(PyBytes::new(py, &pdf).unbind())
    }
}

fn numero_dps_do_xml(xml: &str) -> Option<u64> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infDPS")?;
    inf.primeiro_filho("nDPS")?.texto().parse().ok()
}

fn resultado_nfse(
    py: Python<'_>,
    resultado: ResultadoNfse,
    contexto: Option<&ContextoOperacao>,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    match resultado {
        ResultadoNfse::Autorizada {
            operacao,
            chave,
            xml_nfse,
        } => {
            dict.set_item("estado", "autorizada")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("chave", chave.as_str())?;
            dict.set_item("xml_nfse", xml_nfse)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
        ResultadoNfse::Rejeitada {
            operacao, detalhe, ..
        } => Err(erro_fiscal_com_contexto(
            CodigoErro::Fiscal,
            detalhe,
            operacao,
            contexto,
        )),
        ResultadoNfse::Desconhecido {
            operacao, detalhe, ..
        } => Err(erro_transporte_com_contexto(detalhe, operacao, contexto)),
        ResultadoNfse::NaoEncontrada {
            operacao, detalhe, ..
        } => Err(erro_transporte_com_contexto(detalhe, operacao, contexto)),
        ResultadoNfse::Cancelada {
            operacao,
            xml_evento,
        } => {
            dict.set_item("estado", "cancelada")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("xml_evento", xml_evento)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
    }
}

fn erro_fiscal_com_contexto(
    codigo: CodigoErro,
    detalhe: String,
    operacao: i64,
    contexto: Option<&ContextoOperacao>,
) -> PyErr {
    let erro = erro_com_codigo(codigo, ErroFiscal::new_err(detalhe));
    marcar_contexto(erro, Some(operacao), contexto)
}

fn erro_transporte_com_contexto(
    detalhe: String,
    operacao: i64,
    contexto: Option<&ContextoOperacao>,
) -> PyErr {
    let erro = erro_com_codigo(
        CodigoErro::Transporte,
        ErroTransporteCarimbar::new_err(detalhe),
    );
    marcar_contexto(erro, Some(operacao), contexto)
}

#[cfg(feature = "nfe-sha1")]
fn resultado_nfe(
    py: Python<'_>,
    resultado: ResultadoNfe,
    contexto: Option<&ContextoOperacao>,
) -> PyResult<Py<PyDict>> {
    let dict = PyDict::new(py);
    match resultado {
        ResultadoNfe::Autorizada {
            operacao,
            chave,
            xml,
        } => {
            dict.set_item("estado", "autorizada")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("chave", chave.as_str())?;
            dict.set_item("xml", xml)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
        ResultadoNfe::Recibo { operacao, recibo } => {
            dict.set_item("estado", "recibo")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("recibo", recibo)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
        ResultadoNfe::Rejeitada {
            operacao,
            codigo,
            motivo,
        } => Err(erro_fiscal_com_contexto(
            CodigoErro::Fiscal,
            format!("{codigo}: {motivo}"),
            operacao,
            contexto,
        )),
        ResultadoNfe::Desconhecida {
            operacao, detalhe, ..
        } => Err(erro_transporte_com_contexto(detalhe, operacao, contexto)),
        ResultadoNfe::NaoEncontrada {
            operacao, detalhe, ..
        } => Err(erro_transporte_com_contexto(detalhe, operacao, contexto)),
        ResultadoNfe::Denegada {
            operacao,
            chave,
            protocolo,
            codigo,
            motivo,
        } => {
            dict.set_item("estado", "denegada")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("chave", chave.as_str())?;
            dict.set_item("protocolo", protocolo)?;
            dict.set_item("codigo", codigo)?;
            dict.set_item("motivo", motivo)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
        ResultadoNfe::Cancelada {
            operacao,
            protocolo,
        } => {
            dict.set_item("estado", "cancelada")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("comprovante_disponivel", protocolo.is_some())?;
            dict.set_item("protocolo", protocolo)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
        ResultadoNfe::EventoRegistrado {
            operacao,
            codigo,
            motivo,
            protocolo,
            xml,
        } => {
            dict.set_item("estado", "autorizada")?;
            dict.set_item("operacao", operacao)?;
            dict.set_item("codigo", codigo)?;
            dict.set_item("motivo", motivo)?;
            dict.set_item("protocolo", protocolo)?;
            dict.set_item("comprovante_disponivel", !xml.is_empty())?;
            dict.set_item("xml", xml)?;
            aplicar_contexto(&dict, contexto)?;
            Ok(dict.unbind())
        }
    }
}

fn motivo_cancelamento(codigo: u8) -> PyResult<MotivoCancelamento> {
    match codigo {
        1 => Ok(MotivoCancelamento::ErroEmissao),
        2 => Ok(MotivoCancelamento::ServicoNaoPrestado),
        9 => Ok(MotivoCancelamento::Outros),
        outro => Err(erro_com_codigo(
            CodigoErro::Uso,
            ErroValidacao::new_err(format!("motivo {outro} inválido; use 1, 2 ou 9")),
        )),
    }
}

/// Dinheiro em texto, sem `float`.
#[pyclass(name = "Dinheiro")]
struct DinheiroPy {
    valor: Dinheiro,
}

#[pymethods]
impl DinheiroPy {
    #[new]
    fn new(valor: &str) -> PyResult<Self> {
        let valor = valor.parse::<Dinheiro>().map_err(|erro| {
            let codigo = codigo_de_erro(&erro);
            marcar_codigo(ErroValidacao::new_err(erro.to_string()), codigo)
        })?;
        Ok(Self { valor })
    }

    fn texto(&self) -> String {
        self.valor.para_xml()
    }

    fn somar(&self, outro: &DinheiroPy) -> PyResult<Self> {
        let valor = self
            .valor
            .checked_add(outro.valor)
            .ok_or_else(|| erro_validacao("soma excedida"))?;
        Ok(Self { valor })
    }

    fn __str__(&self) -> String {
        self.valor.para_xml()
    }
}

struct NoopExecutor;

impl Executor for NoopExecutor {
    fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Configuracao(
            "transporte não configurado".to_owned(),
        )))
    }
}

/// Retorna `True` se o CNPJ tem DV válido.
#[pyfunction]
fn validar_cnpj(cnpj: &str) -> bool {
    Cnpj::parse(cnpj).is_ok()
}

/// Retorna `True` se a chave de acesso de 44 posições tem DV válido.
#[pyfunction]
fn validar_chave_acesso(chave: &str) -> bool {
    ChaveAcesso::parse(chave).is_ok()
}

/// Inicializa diretório de dados, cofre e journal de forma idempotente.
#[pyfunction]
#[pyo3(signature = (cofre=None, journal=None))]
fn inicializar(py: Python<'_>, cofre: Option<&str>, journal: Option<&str>) -> PyResult<()> {
    let opcoes = Opcoes {
        cofre: cofre.map(PathBuf::from),
        journal: journal.map(PathBuf::from),
        ..Opcoes::default()
    };
    py.detach(|| {
        let bootstrap = Bootstrap::novo(opcoes, AmbienteVars::do_processo(), &SystemChaveiro);
        bootstrap.inicializar().map(|_| ())
    })
    .map_err(erro_bootstrap_cofre)
}

#[pymodule]
fn _carimbar(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add_function(wrap_pyfunction!(validar_cnpj, m)?)?;
    m.add_function(wrap_pyfunction!(validar_chave_acesso, m)?)?;
    m.add_function(wrap_pyfunction!(inicializar, m)?)?;
    m.add_class::<CofrePy>()?;
    m.add_class::<EmissorPy>()?;
    m.add_class::<DinheiroPy>()?;
    let base = m.py().get_type::<ErroCarimbar>();
    for nome in ["operacao", "estado", "chave", "acao"] {
        base.setattr(nome, m.py().None())?;
    }
    m.add("ErroCarimbar", base)?;
    m.add("ErroValidacao", m.py().get_type::<ErroValidacao>())?;
    m.add("ErroFiscal", m.py().get_type::<ErroFiscal>())?;
    m.add(
        "ErroTransporteCarimbar",
        m.py().get_type::<ErroTransporteCarimbar>(),
    )?;
    m.add(
        "ErroTransporte",
        m.py().get_type::<ErroTransporteCarimbar>(),
    )?;
    m.add("ErroProducao", m.py().get_type::<ErroProducao>())?;
    m.add("ErroConflito", m.py().get_type::<ErroConflito>())?;
    m.add("ErroCofre", m.py().get_type::<ErroCofre>())?;
    Ok(())
}
