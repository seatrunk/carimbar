#![cfg(feature = "fachada")]
#![allow(missing_docs)]

use carimbar::nfse::{
    ChaveNfse, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, EventoCancelamento,
    InscricaoFederal, MotivoCancelamento, NumeroDps, Prestador, RegimeTributario, SerieDps,
    Servico, TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional as OpSimplesVault, PerfilEmpresa,
    RegimeApuracaoSimples as RegimeApuracaoVault, RegimeEspecialTributacao as RegimeEspecialVault,
};
use carimbar::xml::Documento;
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, Journal, Operacao, ResultadoNfse, SaltoDps, TipoOperacao,
    hash_conteudo,
};
use proptest::prelude::*;
use proptest::test_runner::FileFailurePersistence;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::process::{Command as ProcessCommand, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime};

#[cfg(feature = "nfe-sha1")]
use carimbar::ResultadoNfe;
#[cfg(feature = "nfe-sha1")]
use carimbar::endpoints::Uf;
#[cfg(feature = "nfe-sha1")]
use carimbar::nfe::{
    ClienteNfe, Contingencia, Destinatario, Emitente, Endereco, ErroNfe,
    EventoCancelamento as EventoCancelamentoNfe, IbsCbsItem, Item, NotaFiscal, Pagamento,
    ResultadoAutorizacao, TotalIbsCbs,
};

const CNPJ: &str = "00000001000136";
const MUNICIPIO: &str = "3550308";
const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [9; 32];
const INSTANTE_PEDIDO: u64 = 1_794_142_800;

static SEQUENCIA: AtomicU64 = AtomicU64::new(1);
static PFX: OnceLock<Vec<u8>> = OnceLock::new();
static COFRE_TEMPLATE: OnceLock<PathBuf> = OnceLock::new();

fn config_proptest() -> ProptestConfig {
    ProptestConfig {
        cases: 32,
        failure_persistence: Some(Box::new(FileFailurePersistence::Direct(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/proptest-regressions/journal_propriedades.txt"
        )))),
        ..ProptestConfig::default()
    }
}

fn caminho_unico(nome: &str) -> PathBuf {
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    std::env::temp_dir().join(format!(
        "carimbar-propriedades-{}-{sequencia}-{nome}.db",
        std::process::id()
    ))
}

fn executar_openssl(args: &[&str]) {
    let saida = ProcessCommand::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .output()
        .expect("openssl disponível");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn pfx_sintetico() -> &'static [u8] {
    PFX.get_or_init(|| {
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("propriedades-pki");
        std::fs::create_dir_all(&dir).expect("diretório da PKI");
        let chave = dir.join("chave.pem");
        let cert = dir.join("cert.pem");
        let pfx = dir.join("a1.p12");
        let _ = std::fs::remove_file(&pfx);
        executar_openssl(&[
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            cert.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA PROPRIEDADES",
            "-addext",
            &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
        ]);
        executar_openssl(&[
            "pkcs12",
            "-export",
            "-in",
            cert.to_str().expect("utf-8"),
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-out",
            pfx.to_str().expect("utf-8"),
            "-passout",
            "env:CARIMBAR_SENHA_TESTE",
        ]);
        std::fs::read(pfx).expect("lê pfx")
    })
}

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new(MUNICIPIO).expect("município")
}

fn perfil_empresa() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica ME EPP".to_owned(),
        inscricao_municipal: Some("12345".to_owned()),
        email: Some("fiscal@exemplo.com.br".to_owned()),
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesVault::MeEpp,
        reg_ap_trib_sn: Some(RegimeApuracaoVault::SimplesNacional),
        reg_esp_trib: RegimeEspecialVault::Nenhum,
        p_tot_trib_sn: Some(
            "12.50"
                .parse::<carimbar::types::Decimal>()
                .expect("decimal"),
        ),
        serie_padrao: 1,
        servico_padrao: None,
    }
}

fn cofre_template() -> PathBuf {
    COFRE_TEMPLATE
        .get_or_init(|| {
            let caminho = caminho_unico("cofre-template");
            let _ = std::fs::remove_file(&caminho);
            let empresa = empresa();
            let mut cofre =
                Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes(KEK))).expect("cria cofre");
            cofre
                .importar(&empresa, "a1", pfx_sintetico(), SENHA)
                .expect("importa A1");
            cofre
                .configurar_empresa(&empresa, &perfil_empresa())
                .expect("configura perfil");
            drop(cofre);
            caminho
        })
        .clone()
}

fn copiar_cofre() -> PathBuf {
    let destino = caminho_unico("cofre");
    std::fs::copy(cofre_template(), &destino).expect("copia cofre");
    destino
}

fn abrir_cofre(caminho: &Path) -> Cofre {
    Cofre::abrir(caminho, Box::new(ChaveMestra::de_bytes(KEK))).expect("abre cofre")
}

fn relogio_pedido() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(INSTANTE_PEDIDO)
}

fn criar_emissor<'a>(
    executor: &'a ExecutorFalso,
    cofre_path: &Path,
    journal_path: &Path,
    empresa: Cnpj,
) -> Emissor<'a> {
    criar_emissor_em(
        executor,
        cofre_path,
        journal_path,
        empresa,
        relogio_pedido(),
    )
}

fn criar_emissor_em<'a>(
    executor: &'a ExecutorFalso,
    cofre_path: &Path,
    journal_path: &Path,
    empresa: Cnpj,
    instante: SystemTime,
) -> Emissor<'a> {
    let cofre = abrir_cofre(cofre_path);
    let journal = Journal::abrir(journal_path).expect("abre journal");
    Emissor::novo(cofre, journal, empresa, executor)
        .expect("emissor")
        .com_relogio(instante)
}

fn chave_nfse_sintetica() -> String {
    format!(
        "{}{}{}{}{}",
        MUNICIPIO,
        TpAmb::Homologacao.codigo(),
        "1",
        CNPJ,
        "0".repeat(27)
    )
}

fn dps_nfse(ambiente: TpAmb, numero: u64, valor: &str) -> Dps {
    Dps {
        ambiente,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-0.0.4".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(numero).expect("número"),
        d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
        tp_emit: TipoEmitente::Prestador,
        c_motivo_emis_ti: None,
        ch_nfse_rej: None,
        c_loc_emi: municipio(),
        substituicao: None,
        prestador: Prestador {
            inscricao: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
            inscricao_municipal: None,
            nome: Some("Empresa Sintetica".to_owned()),
            email: None,
            regime: RegimeTributario::mei(),
        },
        tomador: None,
        intermediario: None,
        servico: Servico {
            local_prestacao: carimbar::nfse::LocalPrestacao::Municipio(municipio()),
            codigo_tributacao_nacional: "010101".to_owned(),
            codigo_tributacao_municipal: None,
            codigo_nbs: None,
            codigo_interno: None,
            descricao: "Servico sintetico de teste".to_owned(),
            informacoes_complementares: None,
        },
        valores: Valores {
            valor_recebido: None,
            valor_servico: valor.parse::<Dinheiro>().expect("valor"),
            desconto_incondicional: None,
            desconto_condicional: None,
            tributo_municipal: TributoMunicipal {
                trib_issqn: TribIssqn::Tributavel,
                tipo_retencao: TipoRetencaoIssqn::NaoRetido,
                aliquota: None,
            },
            total_tributos: TotalTributos::IndicadorZero,
        },
        ibs_cbs: None,
    }
}

fn pedido_json(id_venda: &str, valor: &str) -> String {
    serde_json::json!({
        "id_venda": id_venda,
        "servico": {
            "codigo": "010101",
            "descricao": "Consultoria sintetica"
        },
        "valor": valor,
        "tomador": {
            "documento": "52998224725",
            "nome": "Tomador Sintetico",
            "email": "tomador@exemplo.com.br"
        }
    })
    .to_string()
}

fn pedido_json_pretty(texto: &str) -> String {
    let valor: serde_json::Value = serde_json::from_str(texto).expect("JSON do pedido");
    serde_json::to_string_pretty(&valor).expect("JSON pretty")
}

fn evento_cancelamento_nfse(empresa: Cnpj, chave: ChaveNfse) -> EventoCancelamento {
    EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        chave,
        autor: InscricaoFederal::Cnpj(empresa),
        ver_aplic: "carimbar-0.0.4".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-09T10:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Cancelamento sintetico de teste".to_owned(),
    }
}

fn xml_da_emissao(requisicao: &Requisicao) -> Option<String> {
    let valor: serde_json::Value = serde_json::from_slice(&requisicao.corpo).ok()?;
    let b64 = valor.get("dpsXmlGZipB64")?.as_str()?;
    carimbar::nfse::descomprimir_b64(b64).ok()
}

fn id_dps_do_xml(xml: &str) -> Option<String> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infDPS")?;
    inf.atributo("Id").map(str::to_owned)
}

fn numero_dps_do_xml(xml: &str) -> Option<u64> {
    let documento = Documento::parse(xml.as_bytes()).ok()?;
    let inf = documento.raiz().primeiro_filho("infDPS")?;
    let n_dps = inf.primeiro_filho("nDPS")?;
    n_dps.texto().parse().ok()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AcaoNfse {
    Autorizada,
    RejeicaoE0014,
    DuplicidadeE0014,
    OutraRejeicao,
    FalhaAntes,
    Desconhecida,
    NaoEncontrada,
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum VariacaoProtocolo {
    Igual,
    Ausente,
    ChaveAusente,
    ChaveVazia,
    ChaveOutra,
    Interno(String),
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum AcaoNfe {
    Lote {
        cstat: String,
        protocolo: Option<String>,
    },
    LoteChave {
        cstat: String,
        protocolo: Option<String>,
        chave: Option<String>,
    },
    Recibo {
        cstat: String,
        protocolo: Option<String>,
        chave: Option<String>,
    },
    Consulta {
        cstat: String,
        variacao: VariacaoProtocolo,
    },
    Evento {
        cstat: u16,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Acao {
    Nfse(AcaoNfse),
    #[cfg(feature = "nfe-sha1")]
    Nfe(AcaoNfe),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Registro {
    requisicao: Requisicao,
    acao: Acao,
}

#[derive(Default)]
struct ExecutorFalso {
    respostas: Mutex<VecDeque<Acao>>,
    registros: Mutex<Vec<Registro>>,
    chaves_por_dps: Mutex<BTreeMap<String, String>>,
    nfse_por_chave: Mutex<BTreeMap<String, String>>,
    proxima_chave: Mutex<u64>,
}

impl ExecutorFalso {
    fn novo() -> Self {
        Self::default()
    }

    fn enfileirar(&self, acoes: Vec<Acao>) {
        self.respostas.lock().expect("respostas").extend(acoes);
    }

    fn limpar_respostas(&self) {
        self.respostas.lock().expect("respostas").clear();
    }

    fn registros_desde(&self, inicio: usize) -> Vec<Registro> {
        let registros = self.registros.lock().expect("registros");
        registros.get(inicio..).unwrap_or_default().to_vec()
    }

    fn total_registros(&self) -> usize {
        self.registros.lock().expect("registros").len()
    }

    fn proxima_chave_nfse(&self) -> String {
        let mut proximo = self.proxima_chave.lock().expect("chave");
        *proximo += 1;
        format!(
            "{}{}{}{}{:027}",
            MUNICIPIO,
            TpAmb::Homologacao.codigo(),
            "2",
            CNPJ,
            *proximo
        )
    }

    fn executar_nfse(
        &self,
        requisicao: &Requisicao,
        acao: AcaoNfse,
    ) -> Result<Resposta, ErroEnvio> {
        match acao {
            AcaoNfse::FalhaAntes => Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
                "https://exemplo.invalid".to_owned(),
            ))),
            AcaoNfse::Desconhecida => {
                if requisicao.url.ends_with("/nfse") {
                    let _ = self.autorizar_envio(requisicao)?;
                    Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                        "leitura",
                    )))
                } else {
                    Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                        "leitura",
                    )))
                }
            }
            AcaoNfse::NaoEncontrada => Ok(resposta_json(404, b"{}".to_vec())),
            AcaoNfse::RejeicaoE0014 => Ok(resposta_json(400, corpo_rejeicao("E0014"))),
            AcaoNfse::DuplicidadeE0014 => Ok(resposta_json(409, corpo_rejeicao("E0014"))),
            AcaoNfse::OutraRejeicao => Ok(resposta_json(400, corpo_rejeicao("E0001"))),
            AcaoNfse::Autorizada => {
                if requisicao.url.ends_with("/nfse") {
                    let corpo = self.autorizar_envio(requisicao)?;
                    Ok(resposta_json(201, corpo))
                } else if requisicao.url.contains("/eventos") {
                    Ok(resposta_json(200, corpo_evento_nfse(requisicao)))
                } else if requisicao.url.contains("/dps/") {
                    let id_dps = requisicao.url.rsplit('/').next().unwrap_or_default();
                    let chave = self
                        .chaves_por_dps
                        .lock()
                        .expect("chaves")
                        .get(id_dps)
                        .cloned();
                    match chave {
                        Some(chave) => Ok(resposta_json(200, corpo_dps(id_dps, &chave))),
                        None => Ok(resposta_json(404, b"{}".to_vec())),
                    }
                } else if requisicao.url.contains("/nfse/") {
                    let chave = requisicao.url.rsplit('/').next().unwrap_or_default();
                    let xml = self
                        .nfse_por_chave
                        .lock()
                        .expect("notas")
                        .get(chave)
                        .cloned();
                    match xml {
                        Some(xml) => Ok(resposta_json(200, corpo_nfse(chave, &xml))),
                        None => Ok(resposta_json(404, b"{}".to_vec())),
                    }
                } else {
                    Ok(resposta_json(200, b"{}".to_vec()))
                }
            }
        }
    }

    fn autorizar_envio(&self, requisicao: &Requisicao) -> Result<Vec<u8>, ErroEnvio> {
        let xml = xml_da_emissao(requisicao).expect("DPS no corpo do envio");
        let id_dps = id_dps_do_xml(&xml).expect("Id da DPS submetida");
        let chave = self.proxima_chave_nfse();
        let nfse_xml = nfse_com_dps(&xml, &chave);
        self.chaves_por_dps
            .lock()
            .expect("chaves")
            .insert(id_dps.clone(), chave.clone());
        self.nfse_por_chave
            .lock()
            .expect("notas")
            .insert(chave.clone(), nfse_xml.clone());
        Ok(corpo_autorizacao_nfse(&id_dps, &chave, &nfse_xml))
    }
}

fn acao_nfse_de(acao: &Acao) -> AcaoNfse {
    match acao {
        Acao::Nfse(acao) => *acao,
        #[cfg(feature = "nfe-sha1")]
        Acao::Nfe(_) => panic!("ação de NF-e em cenário de NFS-e"),
    }
}

fn resposta_json(status: u16, corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: corpo.into(),
    }
}

#[cfg(feature = "nfe-sha1")]
fn resposta_xml(status: u16, corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into(),
    }
}

fn corpo_rejeicao(codigo: &str) -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS-sintetica",
        "erros": [{
            "codigo": codigo,
            "descricao": format!("rejeicao {codigo}"),
            "complemento": "teste sintetico"
        }]
    })
    .to_string()
    .into_bytes()
}

fn corpo_autorizacao_nfse(id_dps: &str, chave: &str, xml: &str) -> Vec<u8> {
    serde_json::json!({
        "idDps": id_dps,
        "chaveAcesso": chave,
        "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(xml).expect("comprime"),
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "alertas": []
    })
    .to_string()
    .into_bytes()
}

fn nfse_com_dps(xml_dps: &str, chave: &str) -> String {
    let sem_assinatura = match (
        xml_dps
            .find("<Signature")
            .or_else(|| xml_dps.find("<ds:Signature")),
        xml_dps
            .find("</Signature>")
            .map(|fim| fim + "</Signature>".len())
            .or_else(|| {
                xml_dps
                    .find("</ds:Signature>")
                    .map(|fim| fim + "</ds:Signature>".len())
            }),
    ) {
        (Some(inicio), Some(fim)) if inicio < fim => {
            format!("{}{}", &xml_dps[..inicio], &xml_dps[fim..])
        }
        _ => xml_dps.to_owned(),
    };
    let corpo = sem_assinatura
        .split_once("?>")
        .map(|(_, resto)| resto.trim())
        .unwrap_or(sem_assinatura.trim());
    format!(
        "<NFSe xmlns=\"http://www.sped.fazenda.gov.br/nfse\" versao=\"1.01\"><infNFSe Id=\"NFS{chave}\"><nNFSe>1</nNFSe><cStat>100</cStat><dhProc>2026-11-08T10:00:01-03:00</dhProc><emit><CNPJ>{CNPJ}</CNPJ></emit>{corpo}</infNFSe></NFSe>"
    )
}

fn corpo_dps(id_dps: &str, chave: &str) -> Vec<u8> {
    serde_json::json!({
        "idDps": id_dps,
        "chaveAcesso": chave
    })
    .to_string()
    .into_bytes()
}

fn corpo_nfse(chave: &str, xml: &str) -> Vec<u8> {
    serde_json::json!({
        "chaveAcesso": chave,
        "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(xml).expect("comprime")
    })
    .to_string()
    .into_bytes()
}

fn corpo_evento_nfse(requisicao: &Requisicao) -> Vec<u8> {
    let chave = requisicao
        .url
        .split("/nfse/")
        .nth(1)
        .and_then(|resto| resto.split("/eventos").next())
        .unwrap_or_default();
    let xml = format!(
        "<evento xmlns=\"http://www.sped.fazenda.gov.br/nfse\" versao=\"1.01\"><infEvento Id=\"EVT{chave}101101001\"><verAplic>teste</verAplic><ambGer>2</ambGer><nSeqEvento>1</nSeqEvento><dhProc>2026-11-08T11:00:01-03:00</dhProc><nDFSe>1</nDFSe><pedRegEvento versao=\"1.01\"><infPedReg Id=\"PRE{chave}101101\"><tpAmb>2</tpAmb><verAplic>carimbar-0.0.4</verAplic><dhEvento>2026-11-09T10:00:00-03:00</dhEvento><CNPJAutor>{CNPJ}</CNPJAutor><chNFSe>{chave}</chNFSe><e101101><xDesc>Cancelamento de NFS-e</xDesc><cMotivo>1</cMotivo><xMotivo>Cancelamento sintetico de teste</xMotivo></e101101></infPedReg></pedRegEvento></infEvento></evento>"
    );
    serde_json::json!({
        "eventoXmlGZipB64": carimbar::nfse::comprimir_b64(&xml).expect("comprime")
    })
    .to_string()
    .into_bytes()
}

#[cfg(feature = "nfe-sha1")]
fn chave_nfe_padrao() -> &'static str {
    static CHAVE: OnceLock<String> = OnceLock::new();
    CHAVE
        .get_or_init(|| {
            let nota = nota_nfe(1);
            nota.chave().expect("chave NF-e").as_str().to_owned()
        })
        .as_str()
}

#[cfg(feature = "nfe-sha1")]
fn chave_nfe_da_requisicao(requisicao: &Requisicao) -> String {
    let texto = String::from_utf8_lossy(&requisicao.corpo);
    if let Some(posicao) = texto.find("Id=\"NFe") {
        let inicio = posicao + "Id=\"NFe".len();
        if let Some(chave) = texto.get(inicio..inicio.saturating_add(44))
            && chave.len() == 44
            && chave.bytes().all(|byte| byte.is_ascii_digit())
        {
            return chave.to_owned();
        }
    }
    if let Some(posicao) = texto.find("<chNFe>") {
        let inicio = posicao + "<chNFe>".len();
        if let Some(fim) = texto[inicio..].find("</chNFe>") {
            let chave = &texto[inicio..inicio + fim];
            if chave.len() == 44 && chave.bytes().all(|byte| byte.is_ascii_digit()) {
                return chave.to_owned();
            }
        }
    }
    chave_nfe_padrao().to_owned()
}

#[cfg(feature = "nfe-sha1")]
fn protocolo_nfe(chave: &str, cstat: &str) -> String {
    protocolo_nfe_com_chave(Some(chave), cstat)
}

#[cfg(feature = "nfe-sha1")]
fn protocolo_nfe_com_chave(chave: Option<&str>, cstat: &str) -> String {
    let chnfe = match chave {
        Some(chave) => format!("<chNFe>{chave}</chNFe>"),
        None => String::new(),
    };
    format!(
        r#"<protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><verAplic>teste</verAplic>{chnfe}<dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><nProt>135260000000001</nProt><digVal>AAAA</digVal><cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo></infProt></protNFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn corpo_lote_nfe(requisicao: &Requisicao, cstat: &str, protocolo: Option<&str>) -> Vec<u8> {
    let chave = chave_nfe_da_requisicao(requisicao);
    let prot = protocolo
        .map(|protocolo| protocolo_nfe(&chave, protocolo))
        .unwrap_or_default();
    let inf_rec = if cstat == "103" {
        "<infRec><nRec>351000000000001</nRec><tMed>1</tMed></infRec>"
    } else {
        ""
    };
    format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Lote {cstat}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{inf_rec}{prot}</retEnviNFe>"#
    )
    .into_bytes()
}

#[cfg(feature = "nfe-sha1")]
fn corpo_lote_nfe_com_chave(
    _requisicao: &Requisicao,
    cstat: &str,
    protocolo: Option<&str>,
    chave: Option<&str>,
) -> Vec<u8> {
    let prot = protocolo
        .map(|protocolo| protocolo_nfe_com_chave(chave, protocolo))
        .unwrap_or_default();
    let inf_rec = if cstat == "103" {
        "<infRec><nRec>351000000000001</nRec><tMed>1</tMed></infRec>"
    } else {
        ""
    };
    format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Lote {cstat}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{inf_rec}{prot}</retEnviNFe>"#
    )
    .into_bytes()
}

#[cfg(feature = "nfe-sha1")]
fn corpo_recibo_nfe(
    requisicao: &Requisicao,
    cstat: &str,
    protocolo: Option<&str>,
    chave: Option<&str>,
) -> Vec<u8> {
    let chave = chave
        .map(str::to_owned)
        .unwrap_or_else(|| chave_nfe_da_requisicao(requisicao));
    let prot = protocolo
        .map(|protocolo| protocolo_nfe(&chave, protocolo))
        .unwrap_or_default();
    format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>351000000000001</nRec><cStat>{cstat}</cStat><xMotivo>Recibo {cstat}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{prot}</retConsReciNFe>"#
    )
    .into_bytes()
}

#[cfg(feature = "nfe-sha1")]
fn corpo_consulta_nfe(
    requisicao: &Requisicao,
    cstat: &str,
    variacao: &VariacaoProtocolo,
) -> Vec<u8> {
    let chave = chave_nfe_da_requisicao(requisicao);
    let prot = match variacao {
        VariacaoProtocolo::Igual => protocolo_nfe(&chave, cstat),
        VariacaoProtocolo::Ausente => String::new(),
        VariacaoProtocolo::ChaveAusente => protocolo_nfe_com_chave(None, cstat),
        VariacaoProtocolo::ChaveVazia => protocolo_nfe_com_chave(Some(""), cstat),
        VariacaoProtocolo::ChaveOutra => {
            let outra = nota_nfe(999_999_999).chave().expect("chave da outra nota");
            protocolo_nfe(outra.as_str(), cstat)
        }
        VariacaoProtocolo::Interno(interno) => protocolo_nfe(&chave, interno),
    };
    format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Situacao {cstat}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{prot}</retConsSitNFe>"#
    )
    .into_bytes()
}

#[cfg(feature = "nfe-sha1")]
fn corpo_evento_nfe(requisicao: &Requisicao, cstat: u16) -> Vec<u8> {
    let chave = chave_nfe_da_requisicao(requisicao);
    let prot = if matches!(cstat, 135 | 136 | 155) {
        "<nProt>135260000000001</nProt>"
    } else {
        ""
    };
    format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo><chNFe>{chave}</chNFe><tpEvento>110111</tpEvento>{prot}</infEvento></retEvento></retEnvEvento>"#
    )
    .into_bytes()
}

#[cfg(feature = "nfe-sha1")]
fn executar_nfe(requisicao: &Requisicao, acao: &AcaoNfe) -> Result<Resposta, ErroEnvio> {
    let url = requisicao.url.to_ascii_lowercase();
    let corpo = if url.contains("nfeautorizacao4") {
        match acao {
            AcaoNfe::Lote { cstat, protocolo } => {
                corpo_lote_nfe(requisicao, cstat, protocolo.as_deref())
            }
            AcaoNfe::LoteChave {
                cstat,
                protocolo,
                chave,
            } => {
                corpo_lote_nfe_com_chave(requisicao, cstat, protocolo.as_deref(), chave.as_deref())
            }
            _ => corpo_lote_nfe(requisicao, "999", None),
        }
    } else if url.contains("nferetautorizacao4") {
        match acao {
            AcaoNfe::Recibo {
                cstat,
                protocolo,
                chave,
            } => corpo_recibo_nfe(requisicao, cstat, protocolo.as_deref(), chave.as_deref()),
            _ => corpo_recibo_nfe(requisicao, "999", None, None),
        }
    } else if url.contains("nfeconsultaprotocolo4") {
        match acao {
            AcaoNfe::Consulta { cstat, variacao } => {
                corpo_consulta_nfe(requisicao, cstat, variacao)
            }
            _ => corpo_consulta_nfe(requisicao, "999", &VariacaoProtocolo::Ausente),
        }
    } else if url.contains("nferecepcaoevento4") {
        match acao {
            AcaoNfe::Evento { cstat } => corpo_evento_nfe(requisicao, *cstat),
            _ => corpo_evento_nfe(requisicao, 252),
        }
    } else {
        corpo_lote_nfe(requisicao, "999", None)
    };
    Ok(resposta_xml(200, corpo))
}

impl carimbar::nfse::Executor for ExecutorFalso {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        let acao = self
            .respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .unwrap_or(Acao::Nfse(AcaoNfse::OutraRejeicao));
        self.registros.lock().expect("registros").push(Registro {
            requisicao: requisicao.clone(),
            acao: acao.clone(),
        });
        match &acao {
            Acao::Nfse(acao) => self.executar_nfse(requisicao, *acao),
            #[cfg(feature = "nfe-sha1")]
            Acao::Nfe(acao) => executar_nfe(requisicao, acao),
        }
    }
}

fn acao_nfse_estrategia() -> impl Strategy<Value = AcaoNfse> {
    prop_oneof![
        Just(AcaoNfse::Autorizada),
        Just(AcaoNfse::RejeicaoE0014),
        Just(AcaoNfse::DuplicidadeE0014),
        Just(AcaoNfse::OutraRejeicao),
        Just(AcaoNfse::FalhaAntes),
        Just(AcaoNfse::Desconhecida),
        Just(AcaoNfse::NaoEncontrada),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Comando {
    Preparar { alvo: usize, variante: bool },
    Confirmar { alvo: usize },
    Reconciliar { alvo: usize },
    Cancelar { alvo: usize },
    Reabrir,
}

fn comando_nfse_estrategia() -> impl Strategy<Value = Comando> {
    prop_oneof![
        3 => (0usize..2, any::<bool>())
            .prop_map(|(alvo, variante)| Comando::Preparar { alvo, variante }),
        5 => (0usize..2).prop_map(|alvo| Comando::Confirmar { alvo }),
        3 => (0usize..2).prop_map(|alvo| Comando::Reconciliar { alvo }),
        2 => (0usize..2).prop_map(|alvo| Comando::Cancelar { alvo }),
        1 => Just(Comando::Reabrir),
    ]
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct SnapshotOp {
    tipo: TipoOperacao,
    estado: EstadoOperacao,
    chave_operacao: String,
    hash_conteudo: String,
    xml_preparado: String,
    xml_enviado: Option<String>,
    xml_retorno: Option<String>,
    chave_nfse: Option<String>,
    protocolo: Option<String>,
    erro: Option<String>,
    id_venda: Option<String>,
    identidade_pedido: Option<String>,
}

fn resumir_operacao(operacao: &Operacao) -> SnapshotOp {
    SnapshotOp {
        tipo: operacao.tipo,
        estado: operacao.estado,
        chave_operacao: operacao.chave_operacao.clone(),
        hash_conteudo: operacao.hash_conteudo.clone(),
        xml_preparado: operacao.xml_preparado.clone(),
        xml_enviado: operacao.xml_enviado.clone(),
        xml_retorno: operacao.xml_retorno.clone(),
        chave_nfse: operacao.chave_nfse.clone(),
        protocolo: operacao.protocolo.clone(),
        erro: operacao.erro.clone(),
        id_venda: operacao.id_venda.clone(),
        identidade_pedido: operacao.identidade_pedido.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct SaltoResumo {
    operacao: i64,
    tentativa: u32,
    numero_anterior: u64,
    numero_novo: u64,
    motivo: String,
}

fn resumir_salto(salto: &SaltoDps) -> SaltoResumo {
    SaltoResumo {
        operacao: salto.operacao,
        tentativa: salto.tentativa,
        numero_anterior: salto.numero_anterior,
        numero_novo: salto.numero_novo,
        motivo: salto.motivo.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(dead_code)]
struct ResumoRequisicao {
    metodo: String,
    url: String,
    corpo_hash: String,
    acao: Acao,
}

fn resumir_requisicao(registro: &Registro) -> ResumoRequisicao {
    let corpo = String::from_utf8_lossy(&registro.requisicao.corpo);
    ResumoRequisicao {
        metodo: format!("{:?}", registro.requisicao.metodo),
        url: registro.requisicao.url.clone(),
        corpo_hash: hash_conteudo(&corpo),
        acao: registro.acao.clone(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PassoTrace {
    resultado: String,
    requisicoes: Vec<ResumoRequisicao>,
    estados: Vec<(i64, SnapshotOp)>,
    saltos: Vec<(i64, Vec<SaltoResumo>)>,
}

#[derive(Debug, Clone)]
struct Contato {
    requisicao: Requisicao,
    acao: AcaoNfse,
}

struct OpRastreada {
    eh_cancelamento: bool,
    estados: Vec<EstadoOperacao>,
    contatos: Vec<Contato>,
}

struct Cenario<'a> {
    empresa: Cnpj,
    executora: &'a ExecutorFalso,
    cofre_path: PathBuf,
    journal_path: PathBuf,
    usar_pedido: bool,
    instante: u64,
    emissor: Option<Emissor<'a>>,
    slots: Vec<Option<i64>>,
    ops: BTreeMap<i64, OpRastreada>,
    ultimos: BTreeMap<i64, SnapshotOp>,
    trace: Option<Vec<PassoTrace>>,
}

impl<'a> Cenario<'a> {
    fn novo(executor: &'a ExecutorFalso, usar_pedido: bool, com_trace: bool) -> Self {
        let empresa = empresa();
        let cofre_path = copiar_cofre();
        let journal_path = caminho_unico("journal");
        let _ = std::fs::remove_file(&journal_path);
        let mut cenario = Self {
            empresa,
            executora: executor,
            cofre_path,
            journal_path,
            usar_pedido,
            instante: INSTANTE_PEDIDO,
            emissor: None,
            slots: vec![None, None],
            ops: BTreeMap::new(),
            ultimos: BTreeMap::new(),
            trace: com_trace.then(Vec::new),
        };
        let emissor = criar_emissor_em(
            cenario.executora,
            &cenario.cofre_path,
            &cenario.journal_path,
            cenario.empresa,
            SystemTime::UNIX_EPOCH + Duration::from_secs(cenario.instante),
        );
        cenario.emissor = Some(emissor);
        cenario
    }

    fn abrir_emissor(&self) -> Emissor<'a> {
        criar_emissor_em(
            self.executora,
            &self.cofre_path,
            &self.journal_path,
            self.empresa,
            SystemTime::UNIX_EPOCH + Duration::from_secs(self.instante),
        )
    }

    fn avancar(&mut self, segundos: u64) {
        self.instante = self.instante.saturating_add(segundos);
        let reaberto = self.abrir_emissor();
        self.emissor = Some(reaberto);
    }

    fn registrar_operacao(&mut self, id: i64, eh_cancelamento: bool) {
        if self.ops.contains_key(&id) {
            return;
        }
        let operacao = self
            .emissor
            .as_ref()
            .expect("emissor")
            .journal()
            .operacao(id)
            .expect("operação rastreada");
        let snapshot = resumir_operacao(&operacao);
        let estado = snapshot.estado;
        self.ultimos.insert(id, snapshot);
        self.ops.insert(
            id,
            OpRastreada {
                eh_cancelamento,
                estados: vec![estado],
                contatos: Vec::new(),
            },
        );
    }

    fn ler_snapshots(&self) -> BTreeMap<i64, SnapshotOp> {
        let journal = self.emissor.as_ref().expect("emissor").journal();
        self.ops
            .keys()
            .map(|&id| {
                let operacao = journal.operacao(id).expect("operação");
                (id, resumir_operacao(&operacao))
            })
            .collect()
    }

    fn ler_saltos(&self) -> Vec<(i64, Vec<SaltoResumo>)> {
        let journal = self.emissor.as_ref().expect("emissor").journal();
        self.ops
            .keys()
            .map(|&id| {
                let saltos = journal
                    .saltos_dps(id)
                    .expect("saltos")
                    .iter()
                    .map(resumir_salto)
                    .collect();
                (id, saltos)
            })
            .collect()
    }

    fn sincronizar(&mut self) {
        let atuais = self.ler_snapshots();
        for (id, snapshot) in &atuais {
            if let Some(info) = self.ops.get_mut(id)
                && info.estados.last() != Some(&snapshot.estado)
            {
                info.estados.push(snapshot.estado);
            }
        }
        self.ultimos = atuais;
    }

    fn reabrir(&mut self) {
        let antes = self.ler_snapshots();
        let saltos_antes = self.ler_saltos();
        self.emissor = None;
        let reaberto = self.abrir_emissor();
        self.emissor = Some(reaberto);
        let depois = self.ler_snapshots();
        let saltos_depois = self.ler_saltos();
        assert_eq!(depois, antes, "P6: reabertura alterou estado das operações");
        assert_eq!(
            saltos_depois, saltos_antes,
            "P6: reabertura alterou saltos persistidos"
        );
        self.ultimos = depois;
    }

    fn id_slot(&self, alvo: usize) -> Option<i64> {
        self.slots.get(alvo).copied().flatten()
    }

    fn snapshot(&self, id: i64) -> SnapshotOp {
        self.ultimos.get(&id).expect("snapshot").clone()
    }

    fn estado(&self, id: i64) -> EstadoOperacao {
        self.snapshot(id).estado
    }

    fn saltos(&self, id: i64) -> Vec<SaltoDps> {
        self.emissor
            .as_ref()
            .expect("emissor")
            .journal()
            .saltos_dps(id)
            .expect("saltos")
    }

    fn executar_comando(&mut self, comando: &Comando) -> String {
        self.avancar(300);
        let req_antes = self.executora.total_registros();
        let mut alvo_contato = None;
        let resultado = match comando {
            Comando::Preparar { alvo, variante } => {
                let slot = *alvo;
                let res = if self.usar_pedido {
                    let json = pedido_json(&format!("venda-{slot}"), "10.00");
                    let texto = if *variante {
                        pedido_json_pretty(&json)
                    } else {
                        json
                    };
                    self.emissor
                        .as_mut()
                        .expect("emissor")
                        .preparar_pedido(&texto)
                } else {
                    let dps = dps_nfse(
                        TpAmb::Homologacao,
                        u64::try_from(slot + 1).expect("slot"),
                        "10.00",
                    );
                    self.emissor.as_mut().expect("emissor").preparar_nfse(&dps)
                };
                let preparada = res.expect("preparação");
                let id = preparada.id();
                match self.slots[slot] {
                    Some(anterior) => {
                        let estado_anterior = self.ultimos.get(&anterior).map(|snap| snap.estado);
                        if self.usar_pedido && estado_anterior == Some(EstadoOperacao::Rejeitada) {
                            assert!(
                                preparada.nova,
                                "pedido rejeitado deveria abrir operação nova"
                            );
                            assert_ne!(id, anterior, "pedido rejeitado deveria ter novo id");
                            self.registrar_operacao(id, false);
                            self.slots[slot] = Some(id);
                        } else {
                            assert!(
                                !preparada.nova,
                                "repreparação deveria devolver operação existente"
                            );
                            assert_eq!(id, anterior, "repreparação não pode mudar o id");
                        }
                    }
                    None => {
                        assert!(preparada.nova, "primeira preparação deveria criar operação");
                        self.registrar_operacao(id, false);
                        self.slots[slot] = Some(id);
                    }
                }
                format!("ok:{id}:{}", preparada.nova)
            }
            Comando::Confirmar { alvo } => {
                if let Some(id) = self.id_slot(*alvo) {
                    alvo_contato = Some(id);
                    let resultado = self.emissor.as_mut().expect("emissor").confirmar_nfse(id);
                    format!("{resultado:?}")
                } else {
                    "sem_operacao".to_owned()
                }
            }
            Comando::Reconciliar { alvo } => {
                if let Some(id) = self.id_slot(*alvo) {
                    alvo_contato = Some(id);
                    let resultado = self.emissor.as_mut().expect("emissor").reconciliar_nfse(id);
                    format!("{resultado:?}")
                } else {
                    "sem_operacao".to_owned()
                }
            }
            Comando::Cancelar { alvo } => {
                if let Some(id) = self.id_slot(*alvo) {
                    let chave_texto = self
                        .emissor
                        .as_ref()
                        .expect("emissor")
                        .journal()
                        .operacao(id)
                        .expect("operação")
                        .chave_nfse
                        .unwrap_or_else(chave_nfse_sintetica);
                    let chave = ChaveNfse::parse(&chave_texto, TpAmb::Homologacao).expect("chave");
                    let evento = evento_cancelamento_nfse(self.empresa, chave);
                    let preparada = self
                        .emissor
                        .as_mut()
                        .expect("emissor")
                        .preparar_cancelamento(&evento)
                        .expect("prepara cancelamento");
                    let cancel_id = preparada.id();
                    self.registrar_operacao(cancel_id, true);
                    alvo_contato = Some(cancel_id);
                    let resultado = self
                        .emissor
                        .as_mut()
                        .expect("emissor")
                        .confirmar_cancelamento(cancel_id);
                    format!("{resultado:?}")
                } else {
                    "sem_operacao".to_owned()
                }
            }
            Comando::Reabrir => {
                self.reabrir();
                "reaberto".to_owned()
            }
        };
        let novos = self.executora.registros_desde(req_antes);
        if let Some(op_id) = alvo_contato {
            if !novos.is_empty() {
                let info = self.ops.get_mut(&op_id).expect("operação rastreada");
                for registro in &novos {
                    info.contatos.push(Contato {
                        requisicao: registro.requisicao.clone(),
                        acao: acao_nfse_de(&registro.acao),
                    });
                }
            }
        } else {
            assert!(
                novos.is_empty(),
                "comando sem operação alvo gerou requisição inesperada"
            );
        }
        self.sincronizar();
        if self.trace.is_some() {
            let estados = self
                .ultimos
                .iter()
                .map(|(&id, snapshot)| (id, snapshot.clone()))
                .collect();
            let saltos = self.ler_saltos();
            let requisicoes = novos.iter().map(resumir_requisicao).collect();
            if let Some(trace) = self.trace.as_mut() {
                trace.push(PassoTrace {
                    resultado: resultado.clone(),
                    requisicoes,
                    estados,
                    saltos,
                });
            }
        }
        resultado
    }

    fn finalizar_trace(mut self) -> Vec<PassoTrace> {
        self.trace.take().unwrap_or_default()
    }

    fn verificar_p1(&self) {
        for (&id, info) in &self.ops {
            if info.eh_cancelamento {
                let mut envios = 0_usize;
                let mut falhou_antes = false;
                let mut incerto = false;
                for contato in &info.contatos {
                    let tipo = classificar_contato(&contato.requisicao);
                    assert!(
                        matches!(tipo, TipoContato::Evento),
                        "P1: contato inesperado para cancelamento {id}: {tipo:?}"
                    );
                    if contato.requisicao.metodo == carimbar::transport::Metodo::Get {
                        assert!(
                            incerto,
                            "P1: consulta de evento sem resultado incerto na operação {id}"
                        );
                        if contato.acao == AcaoNfse::Autorizada {
                            incerto = false;
                        }
                        continue;
                    }
                    let permitido = envios == 0 || falhou_antes;
                    assert!(
                        permitido,
                        "P1: reenvio de evento sem base permitida na operação {id}"
                    );
                    envios += 1;
                    falhou_antes = matches!(contato.acao, AcaoNfse::FalhaAntes);
                    incerto = matches!(
                        contato.acao,
                        AcaoNfse::Desconhecida | AcaoNfse::NaoEncontrada
                    );
                }
                continue;
            }
            let snapshot = self.ultimos.get(&id).expect("snapshot");
            let eh_pedido = snapshot.id_venda.is_some();
            let mut anterior: Option<(TipoContato, AcaoNfse)> = None;
            for contato in &info.contatos {
                let tipo = classificar_contato(&contato.requisicao);
                match &tipo {
                    TipoContato::Envio { numero } => {
                        let permitido = match &anterior {
                            None => true,
                            Some((tipo_anterior, acao_anterior)) => match acao_anterior {
                                AcaoNfse::FalhaAntes => {
                                    matches!(tipo_anterior, TipoContato::Envio { .. })
                                }
                                AcaoNfse::RejeicaoE0014 | AcaoNfse::DuplicidadeE0014 => {
                                    eh_pedido
                                        && matches!(
                                            tipo_anterior,
                                            TipoContato::Envio { numero: anterior_num }
                                                if anterior_num != numero
                                        )
                                }
                                _ => false,
                            },
                        };
                        assert!(
                            permitido,
                            "P1: envio sem base permitida na operação {id}, número {numero}, anterior {anterior:?}"
                        );
                    }
                    TipoContato::ConsultaDps | TipoContato::ConsultaNfse => {}
                    TipoContato::Evento | TipoContato::Outro => {
                        panic!("P1: contato inesperado para emissão {id}: {tipo:?}");
                    }
                }
                anterior = Some((tipo, contato.acao));
            }
        }
    }

    fn verificar_p2_nfse(&self) {
        let journal = self.emissor.as_ref().expect("emissor").journal();
        for (&id, info) in &self.ops {
            for par in info.estados.windows(2) {
                let de = par[0];
                let para = par[1];
                if de == para {
                    continue;
                }
                assert!(
                    !(para == EstadoOperacao::Enviada
                        && matches!(
                            de,
                            EstadoOperacao::Autorizada
                                | EstadoOperacao::Denegada
                                | EstadoOperacao::Rejeitada
                        )),
                    "P2: terminal {de:?} voltou a enviada na operação {id}"
                );
                match de {
                    EstadoOperacao::Autorizada if !info.eh_cancelamento => {
                        assert!(
                            matches!(para, EstadoOperacao::Autorizada | EstadoOperacao::Cancelada),
                            "P2: autorizada só pode virar cancelada na emissão NFS-e {id}: {para:?}"
                        );
                        if para == EstadoOperacao::Cancelada {
                            let chave = journal
                                .operacao(id)
                                .expect("emissão cancelada")
                                .chave_nfse
                                .expect("emissão cancelada sem chave");
                            let prefixo = format!("PRE{chave}101101");
                            let confirmado = self.ops.iter().any(|(&outro_id, outro)| {
                                outro.eh_cancelamento && {
                                    let operacao =
                                        journal.operacao(outro_id).expect("cancelamento");
                                    operacao.estado == EstadoOperacao::Cancelada
                                        && operacao.chave_operacao.starts_with(&prefixo)
                                }
                            });
                            assert!(
                                confirmado,
                                "P2: emissão {id} cancelada sem cancelamento confirmado da chave {chave}"
                            );
                        }
                    }
                    EstadoOperacao::Denegada => assert_eq!(
                        para,
                        EstadoOperacao::Denegada,
                        "P2: denegada deixou de ser terminal na operação {id}"
                    ),
                    EstadoOperacao::Rejeitada => assert_eq!(
                        para,
                        EstadoOperacao::Rejeitada,
                        "P2: rejeitada mudou na mesma operação {id}"
                    ),
                    _ => {}
                }
            }
        }
        for (&cancel_id, info_cancel) in &self.ops {
            if !info_cancel.eh_cancelamento {
                continue;
            }
            let cancelamento = journal.operacao(cancel_id).expect("operação");
            for (&emissao_id, info) in &self.ops {
                if info.eh_cancelamento {
                    continue;
                }
                let emissao = journal.operacao(emissao_id).expect("operação");
                assert_ne!(
                    cancelamento.chave_operacao, emissao.chave_operacao,
                    "P2: cancelamento não pode compartilhar chave de operação de emissão"
                );
            }
        }
    }

    fn verificar_p3(&self) {
        let journal = self.emissor.as_ref().expect("emissor").journal();
        let mut dono_numero: BTreeMap<u64, i64> = BTreeMap::new();
        for (&id, info) in &self.ops {
            if info.eh_cancelamento {
                continue;
            }
            let snapshot = self.ultimos.get(&id).expect("snapshot");
            let saltos = journal.saltos_dps(id).expect("saltos");
            assert!(
                saltos.len() <= 5,
                "P3: operação {id} teve {} saltos",
                saltos.len()
            );
            if snapshot.id_venda.is_none() {
                assert!(
                    saltos.is_empty(),
                    "P3: DPS crua {id} não pode ter salto de numeração"
                );
            }
            for (indice, salto) in saltos.iter().enumerate() {
                assert_eq!(salto.operacao, id, "P3: salto de outra operação");
                assert_eq!(
                    salto.tentativa,
                    u32::try_from(indice + 1).expect("tentativa"),
                    "P3: tentativa fora de sequência na operação {id}"
                );
                if indice > 0 {
                    assert_eq!(
                        salto.numero_anterior,
                        saltos[indice - 1].numero_novo,
                        "P3: cadeia de saltos quebrada na operação {id}"
                    );
                }
                for numero in [salto.numero_anterior, salto.numero_novo] {
                    if let Some(outro) = dono_numero.insert(numero, id) {
                        assert_eq!(
                            outro, id,
                            "P3: número {numero} usado por operações {outro} e {id}"
                        );
                    }
                }
            }
            let numero_atual = numero_dps_do_xml(&snapshot.xml_preparado)
                .expect("nDPS no XML preparado da operação rastreada");
            if let Some(ultimo) = saltos.last() {
                assert_eq!(
                    numero_atual, ultimo.numero_novo,
                    "P3: número atual diverge do último salto na operação {id}"
                );
            }
            if let Some(outro) = dono_numero.insert(numero_atual, id) {
                assert_eq!(
                    outro, id,
                    "P3: número {numero_atual} usado por operações {outro} e {id}"
                );
            }
            let saltos_por_anterior: BTreeMap<u64, u64> = saltos
                .iter()
                .map(|salto| (salto.numero_anterior, salto.numero_novo))
                .collect();
            let mut abandonados: BTreeSet<u64> = BTreeSet::new();
            let mut vistos: BTreeSet<u64> = BTreeSet::new();
            let mut ultimo_envio: Option<u64> = None;
            let mut contato_anterior: Option<(TipoContato, AcaoNfse)> = None;
            for contato in &info.contatos {
                let tipo = classificar_contato(&contato.requisicao);
                if let TipoContato::Envio { numero } = tipo {
                    assert!(
                        !abandonados.contains(&numero),
                        "P3: número abandonado {numero} reenviado na operação {id}"
                    );
                    if let Some(anterior_numero) = ultimo_envio {
                        if numero == anterior_numero {
                            let permitido = matches!(
                                &contato_anterior,
                                Some((TipoContato::Envio { .. }, AcaoNfse::FalhaAntes))
                            );
                            assert!(
                                permitido,
                                "P3: reenvio do número {numero} fora dos casos permitidos na operação {id}"
                            );
                        } else {
                            assert!(
                                !vistos.contains(&numero),
                                "P3: número antigo {numero} reutilizado na operação {id}"
                            );
                        }
                    }
                    vistos.insert(numero);
                    ultimo_envio = Some(numero);
                    if matches!(
                        contato.acao,
                        AcaoNfse::RejeicaoE0014 | AcaoNfse::DuplicidadeE0014
                    ) && saltos_por_anterior.contains_key(&numero)
                    {
                        abandonados.insert(numero);
                    }
                }
                contato_anterior = Some((tipo, contato.acao));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TipoContato {
    Envio { numero: u64 },
    ConsultaDps,
    ConsultaNfse,
    Evento,
    Outro,
}

fn classificar_contato(requisicao: &Requisicao) -> TipoContato {
    if requisicao.url.ends_with("/nfse") {
        let xml = xml_da_emissao(requisicao).expect("DPS no corpo do envio");
        let numero = numero_dps_do_xml(&xml).expect("nDPS no XML do envio");
        TipoContato::Envio { numero }
    } else if requisicao.url.contains("/eventos") {
        TipoContato::Evento
    } else if requisicao.url.contains("/dps/") {
        TipoContato::ConsultaDps
    } else if requisicao.url.contains("/nfse/") {
        TipoContato::ConsultaNfse
    } else {
        TipoContato::Outro
    }
}

fn comparar_traces(esperado: &[PassoTrace], obtido: &[PassoTrace]) {
    assert_eq!(
        obtido.len(),
        esperado.len(),
        "P6: quantidade de passos difere"
    );
    for (indice, (passo_esperado, passo_obtido)) in esperado.iter().zip(obtido).enumerate() {
        assert_eq!(
            passo_obtido.resultado, passo_esperado.resultado,
            "P6: resultado difere no passo {indice}"
        );
        assert_eq!(
            passo_obtido.requisicoes, passo_esperado.requisicoes,
            "P6: requisições diferem no passo {indice}"
        );
        assert_eq!(
            passo_obtido.estados, passo_esperado.estados,
            "P6: estados diferem no passo {indice}"
        );
        assert_eq!(
            passo_obtido.saltos, passo_esperado.saltos,
            "P6: saltos diferem no passo {indice}"
        );
    }
}

fn ultimo_dps(journal_path: &Path) -> Option<u64> {
    let journal = Journal::abrir_leitura(journal_path).expect("abre journal para consulta");
    journal
        .ultimo_numero_dps(&empresa(), TpAmb::Homologacao, 1)
        .expect("lê numeração")
}

fn contar_ativas(journal_path: &Path, id_venda: &str) -> i64 {
    let journal = Journal::abrir_leitura(journal_path).expect("abre journal para consulta");
    journal
        .contar_operacoes_ativas_por_id_venda(&empresa(), TpAmb::Homologacao, id_venda)
        .expect("conta operações ativas")
}

fn verificar_p4_dps(numero: u64, reabrir: bool) {
    let empresa = empresa();
    let cofre_path = copiar_cofre();
    let journal_path = caminho_unico("journal");
    let _ = std::fs::remove_file(&journal_path);
    let executor = ExecutorFalso::novo();
    let mut emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);

    let dps = dps_nfse(TpAmb::Homologacao, numero, "10.00");
    let id_esperado = dps.id().expect("id da DPS").as_str().to_owned();
    let xml = dps.para_xml().expect("XML da DPS");
    let primeira = emissor.preparar_nfse(&dps).expect("prepara DPS");
    assert!(primeira.nova, "P4: primeira preparação deveria criar");
    let id = primeira.id();
    assert_eq!(
        ultimo_dps(&journal_path),
        None,
        "P4: DPS crua não reserva número"
    );

    let segunda = emissor.preparar_nfse(&dps).expect("repete DPS");
    assert!(!segunda.nova, "P4: DPS repetida deveria devolver existente");
    assert_eq!(segunda.id(), id, "P4: DPS repetida mudou o id");

    let pela_xml = emissor.preparar_nfse_xml(&xml).expect("repete DPS por XML");
    assert!(
        !pela_xml.nova,
        "P4: XML repetido deveria devolver existente"
    );
    assert_eq!(pela_xml.id(), id, "P4: XML repetido mudou o id");
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1,
        "P4: DPS repetida não pode criar operação"
    );
    let antes = resumir_operacao(&emissor.journal().operacao(id).expect("operação"));

    if reabrir {
        drop(emissor);
        emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
    }

    let mut diferente = dps.clone();
    diferente.valores.valor_servico = "99.99".parse::<Dinheiro>().expect("valor");
    let erro = emissor
        .preparar_nfse(&diferente)
        .expect_err("P4: mesmo Id com XML diferente deveria conflitar");
    assert!(
        matches!(&erro, ErroEmissor::ConflitoIdempotencia { chave } if chave == &id_esperado),
        "P4: conflito inesperado para DPS: {erro:?}"
    );
    let erro_xml = emissor
        .preparar_nfse_xml(&diferente.para_xml().expect("XML diferente"))
        .expect_err("P4: XML diferente com mesmo Id deveria conflitar");
    assert!(
        matches!(&erro_xml, ErroEmissor::ConflitoIdempotencia { chave } if chave == &id_esperado),
        "P4: conflito inesperado para XML de DPS: {erro_xml:?}"
    );
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1,
        "P4: conflito não pode criar operação"
    );
    let depois = resumir_operacao(&emissor.journal().operacao(id).expect("operação"));
    assert_eq!(depois, antes, "P4: conflito alterou a operação existente");
    assert_eq!(
        ultimo_dps(&journal_path),
        None,
        "P4: conflito não reserva número"
    );
}

fn verificar_p4_pedido(id_seed: u32, valor: &str, ciclos: u8, reabrir: bool) {
    let empresa = empresa();
    let cofre_path = copiar_cofre();
    let journal_path = caminho_unico("journal");
    let _ = std::fs::remove_file(&journal_path);
    let executor = ExecutorFalso::novo();
    executor.enfileirar(vec![
        Acao::Nfse(AcaoNfse::OutraRejeicao);
        usize::from(ciclos)
    ]);
    let mut emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
    let id_venda = format!("venda-prop-{id_seed}");
    let json_base = pedido_json(&id_venda, valor);
    let json_same = pedido_json_pretty(&json_base);
    let outro_valor = if valor == "10.00" { "99.99" } else { "10.00" };
    let json_diff = pedido_json(&id_venda, outro_valor);
    let mut rejeitadas: Vec<(i64, SnapshotOp)> = Vec::new();

    for ciclo in 0..ciclos {
        if reabrir {
            drop(emissor);
            emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
        }
        let numero_esperado = u64::from(ciclo) + 1;
        let preparada = emissor
            .preparar_pedido(&json_base)
            .expect("P4: prepara pedido");
        assert!(
            preparada.nova,
            "P4: ciclo {ciclo} deveria criar nova operação de pedido"
        );
        let id = preparada.id();
        assert_eq!(
            preparada.id_venda(),
            Some(id_venda.as_str()),
            "P4: id_venda não persistido"
        );
        let snapshot = resumir_operacao(&emissor.journal().operacao(id).expect("operação"));
        assert_eq!(
            numero_dps_do_xml(&snapshot.xml_preparado).expect("nDPS"),
            numero_esperado,
            "P4: pedido deveria reservar número novo"
        );
        assert_eq!(
            ultimo_dps(&journal_path),
            Some(numero_esperado),
            "P4: contador de numeração inesperado"
        );
        assert_eq!(
            contar_ativas(&journal_path, &id_venda),
            1,
            "P4: deve existir uma única operação ativa por id_venda"
        );
        assert_eq!(
            emissor
                .journal()
                .buscar_por_id_venda(&empresa, TpAmb::Homologacao, &id_venda)
                .expect("busca por id_venda")
                .map(|operacao| operacao.id),
            Some(id)
        );

        let repetida = emissor
            .preparar_pedido(&json_same)
            .expect("P4: repete pedido canônico");
        assert!(
            !repetida.nova,
            "P4: pedido canônico repetido deveria devolver existente"
        );
        assert_eq!(repetida.id(), id, "P4: pedido repetido mudou o id");
        assert_eq!(
            ultimo_dps(&journal_path),
            Some(numero_esperado),
            "P4: pedido repetido não pode reservar número"
        );
        assert_eq!(
            resumir_operacao(&emissor.journal().operacao(id).expect("operação")),
            snapshot,
            "P4: pedido repetido alterou operação"
        );
        assert_eq!(
            contar_ativas(&journal_path, &id_venda),
            1,
            "P4: repetição não pode criar segunda operação ativa"
        );

        let erro = emissor
            .preparar_pedido(&json_diff)
            .expect_err("P4: pedido divergente deveria conflitar");
        assert!(
            matches!(&erro, ErroEmissor::ConflitoIdempotencia { chave } if chave == &id_venda),
            "P4: conflito inesperado para pedido: {erro:?}"
        );
        assert_eq!(
            ultimo_dps(&journal_path),
            Some(numero_esperado),
            "P4: conflito de pedido não pode reservar número"
        );
        assert_eq!(
            resumir_operacao(&emissor.journal().operacao(id).expect("operação")),
            snapshot,
            "P4: conflito de pedido alterou operação ativa"
        );
        assert_eq!(
            contar_ativas(&journal_path, &id_venda),
            1,
            "P4: conflito não pode criar segunda operação ativa"
        );
        for (rejeitada_id, rejeitada_snapshot) in &rejeitadas {
            assert_eq!(
                resumir_operacao(
                    &emissor
                        .journal()
                        .operacao(*rejeitada_id)
                        .expect("operação rejeitada")
                ),
                *rejeitada_snapshot,
                "P4: operação rejeitada anterior foi alterada"
            );
        }

        if reabrir {
            drop(emissor);
            emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
        }
        let resultado = emissor
            .confirmar_nfse(id)
            .expect("P4: confirma pedido para rejeição");
        match resultado {
            ResultadoNfse::Rejeitada {
                operacao, detalhe, ..
            } => {
                assert_eq!(operacao, id);
                assert!(detalhe.contains("E0001"), "detalhe inesperado: {detalhe}");
            }
            outro => panic!("P4: esperava rejeição do pedido: {outro:?}"),
        }
        let rejeitada = resumir_operacao(&emissor.journal().operacao(id).expect("operação"));
        assert_eq!(rejeitada.estado, EstadoOperacao::Rejeitada);
        assert_eq!(
            ultimo_dps(&journal_path),
            Some(numero_esperado),
            "P4: rejeição não deveria reservar número"
        );
        assert_eq!(
            contar_ativas(&journal_path, &id_venda),
            0,
            "P4: pedido rejeitado não bloqueia id_venda"
        );
        assert_eq!(
            emissor
                .journal()
                .buscar_por_id_venda(&empresa, TpAmb::Homologacao, &id_venda)
                .expect("busca por id_venda"),
            None
        );
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            i64::from(ciclo) + 1,
            "P4: total de operações inesperado"
        );
        rejeitadas.push((id, rejeitada));
    }
}

#[test]
fn confirmar_nfse_rejeitada_libera_id_venda_e_mantem_numeracao() {
    let empresa = empresa();
    let cofre_path = copiar_cofre();
    let journal_path = caminho_unico("journal-confirmar-rejeitada");
    let _ = std::fs::remove_file(&journal_path);
    let executor = ExecutorFalso::novo();
    executor.enfileirar(vec![Acao::Nfse(AcaoNfse::OutraRejeicao)]);
    let mut emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
    let id_venda = "venda-confirmar-rejeitada";
    let json = pedido_json(id_venda, "10.00");
    let preparada = emissor.preparar_pedido(&json).expect("prepara pedido");
    let id = preparada.id();
    assert_eq!(contar_ativas(&journal_path, id_venda), 1);
    assert_eq!(ultimo_dps(&journal_path), Some(1));
    let resultado = emissor
        .confirmar_nfse(id)
        .expect("confirma pedido rejeitado");
    assert!(
        matches!(resultado, ResultadoNfse::Rejeitada { .. }),
        "esperava rejeição: {resultado:?}"
    );
    assert_eq!(contar_ativas(&journal_path, id_venda), 0);
    assert_eq!(ultimo_dps(&journal_path), Some(1));
}

#[cfg(feature = "nfe-sha1")]
fn endereco_nfe() -> Endereco {
    Endereco {
        logradouro: "Rua A".to_owned(),
        numero: "1".to_owned(),
        complemento: None,
        bairro: "Centro".to_owned(),
        codigo_municipio: MUNICIPIO.to_owned(),
        municipio: "Sao Paulo".to_owned(),
        uf: Uf::SaoPaulo,
        cep: "01001000".to_owned(),
    }
}

#[cfg(feature = "nfe-sha1")]
fn nota_nfe(numero: u64) -> NotaFiscal {
    use std::str::FromStr;

    NotaFiscal {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        serie: 1,
        numero,
        c_nf: "12345678".to_owned(),
        nat_op: "Venda".to_owned(),
        dh_emi: "2026-11-09T10:00:00-03:00".to_owned(),
        tp_nf: 1,
        id_dest: 1,
        c_mun_fg: MUNICIPIO.to_owned(),
        tp_imp: 1,
        tp_emis: 1,
        fin_nfe: 1,
        ind_final: 1,
        ind_pres: 1,
        ver_proc: "carimbar-0.0.4".to_owned(),
        dh_cont: None,
        x_just: None,
        emitente: Emitente {
            cnpj: empresa(),
            nome: "Empresa Sintetica".to_owned(),
            fantasia: None,
            endereco: endereco_nfe(),
            ie: "123456789".to_owned(),
            crt: 3,
        },
        destinatario: Some(Destinatario {
            inscricao: "12345678000195".to_owned(),
            nome: "Cliente Sintetico".to_owned(),
            endereco: endereco_nfe(),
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
            quantidade: carimbar::types::Decimal::from_str("1").expect("qtd"),
            valor_unitario: carimbar::types::Decimal::from_str("10.00").expect("valor"),
            valor_total: Dinheiro::from_centavos(1000),
            impostos: None,
            ibs_cbs: Some(IbsCbsItem {
                cst: "000".to_owned(),
                c_class_trib: "000001".to_owned(),
            }),
        }],
        mod_frete: 9,
        pagamento: Pagamento {
            tipo: "01".to_owned(),
            valor: Dinheiro::from_centavos(1000),
        },
        inf_cpl: None,
        total_ibs_cbs: Some(TotalIbsCbs {
            v_bc: Dinheiro::from_centavos(1000),
            v_ibs_uf: Dinheiro::ZERO,
            v_ibs_mun: Dinheiro::ZERO,
            v_ibs: Dinheiro::ZERO,
            v_cbs: Dinheiro::ZERO,
        }),
    }
}

#[cfg(feature = "nfe-sha1")]
fn evento_cancelamento_nfe(
    empresa: Cnpj,
    chave: &str,
    protocolo: &str,
    seq: u8,
) -> EventoCancelamentoNfe {
    EventoCancelamentoNfe {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: empresa,
        chave: chave.to_owned(),
        protocolo: protocolo.to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: seq,
    }
}

#[cfg(feature = "nfe-sha1")]
fn cstat_categorias() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => Just("100".to_owned()),
        3 => Just("150".to_owned()),
        3 => Just("110".to_owned()),
        3 => Just("301".to_owned()),
        3 => Just("302".to_owned()),
        1 => Just("204".to_owned()),
        1 => (0u16..=999).prop_map(|numero| {
            let texto = numero.to_string();
            if matches!(
                texto.as_str(),
                "100" | "150" | "110" | "301" | "302" | "204"
            ) {
                "999".to_owned()
            } else {
                texto
            }
        }),
        1 => any::<u16>().prop_map(|numero| format!("x{numero}")),
    ]
}

#[cfg(feature = "nfe-sha1")]
fn cstat_generico() -> impl Strategy<Value = String> {
    (0u16..=999).prop_map(|numero| {
        let texto = numero.to_string();
        if matches!(
            texto.as_str(),
            "100" | "150" | "101" | "135" | "151" | "155" | "110" | "301" | "302" | "204" | "217"
        ) {
            "999".to_owned()
        } else {
            texto
        }
    })
}

#[cfg(feature = "nfe-sha1")]
fn cstat_recibo_outro() -> impl Strategy<Value = String> {
    cstat_generico().prop_map(|texto| {
        if matches!(texto.as_str(), "104" | "105" | "106") {
            "999".to_owned()
        } else {
            texto
        }
    })
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Clone)]
enum CasoLote {
    Protocolo(String),
    SemProtocolo,
    ReciboProtocolo(String),
    Recibo105,
    Recibo106,
    ReciboOutro(String),
    Outro(String),
}

#[cfg(feature = "nfe-sha1")]
fn caso_lote_estrategia() -> impl Strategy<Value = CasoLote> {
    prop_oneof![
        cstat_generico().prop_map(CasoLote::Protocolo),
        Just(CasoLote::SemProtocolo),
        cstat_categorias().prop_map(CasoLote::ReciboProtocolo),
        Just(CasoLote::Recibo105),
        Just(CasoLote::Recibo106),
        cstat_recibo_outro().prop_map(CasoLote::ReciboOutro),
        cstat_generico().prop_map(|texto| {
            let texto = if matches!(texto.as_str(), "103" | "104") {
                "999".to_owned()
            } else {
                texto
            };
            CasoLote::Outro(texto)
        }),
    ]
}

#[cfg(feature = "nfe-sha1")]
fn variacao_protocolo_estrategia() -> impl Strategy<Value = VariacaoProtocolo> {
    prop_oneof![
        3 => Just(VariacaoProtocolo::Igual),
        1 => Just(VariacaoProtocolo::Ausente),
        1 => Just(VariacaoProtocolo::ChaveAusente),
        1 => Just(VariacaoProtocolo::ChaveVazia),
        1 => Just(VariacaoProtocolo::ChaveOutra),
        1 => cstat_categorias().prop_map(VariacaoProtocolo::Interno),
    ]
}

#[cfg(feature = "nfe-sha1")]
#[derive(Debug, Clone)]
struct CasoP5 {
    caso_lote: CasoLote,
    cstat_protocolo: String,
    cstat_consulta: String,
    cstat_outro: String,
    variacao_consulta: VariacaoProtocolo,
}

#[cfg(feature = "nfe-sha1")]
fn caso_p5_estrategia() -> impl Strategy<Value = CasoP5> {
    (
        caso_lote_estrategia(),
        cstat_categorias(),
        cstat_generico(),
        cstat_generico(),
        variacao_protocolo_estrategia(),
    )
        .prop_map(
            |(caso_lote, cstat_protocolo, cstat_consulta, cstat_outro, variacao_consulta)| CasoP5 {
                caso_lote,
                cstat_protocolo,
                cstat_consulta,
                cstat_outro,
                variacao_consulta,
            },
        )
}

#[cfg(feature = "nfe-sha1")]
fn cstat_interno_esperado(cstat_externo: &str, variacao: &VariacaoProtocolo) -> Option<String> {
    match variacao {
        VariacaoProtocolo::Igual => Some(cstat_externo.to_owned()),
        VariacaoProtocolo::Interno(interno) => Some(interno.clone()),
        VariacaoProtocolo::Ausente
        | VariacaoProtocolo::ChaveAusente
        | VariacaoProtocolo::ChaveVazia
        | VariacaoProtocolo::ChaveOutra => None,
    }
}

#[cfg(feature = "nfe-sha1")]
fn esperado_protocolo(cstat: &str) -> EstadoOperacao {
    match cstat {
        "100" | "150" => EstadoOperacao::Autorizada,
        "110" | "301" | "302" => EstadoOperacao::Denegada,
        _ => EstadoOperacao::Rejeitada,
    }
}

#[cfg(feature = "nfe-sha1")]
fn esperado_protocolo_fachada(cstat: &str) -> EstadoOperacao {
    if cstat == "204" {
        EstadoOperacao::Desconhecida
    } else {
        esperado_protocolo(cstat)
    }
}

#[cfg(feature = "nfe-sha1")]
fn preparar_e_confirmar_nfe(
    emissor: &mut Emissor<'_>,
    executor: &ExecutorFalso,
    numero: u64,
    acao: AcaoNfe,
) -> (i64, Result<ResultadoNfe, ErroEmissor>) {
    let xml = nota_nfe(numero).para_xml().expect("XML da NF-e");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara NF-e");
    let id = preparada.id();
    executor.limpar_respostas();
    executor.enfileirar(vec![Acao::Nfe(acao)]);
    let resultado = emissor.confirmar_nfe(id);
    (id, resultado)
}

#[cfg(feature = "nfe-sha1")]
fn verificar_p5(caso: &CasoP5, numero_base: u64) {
    let empresa = empresa();
    let cofre_path = copiar_cofre();
    let journal_path = caminho_unico("journal-p5");
    let _ = std::fs::remove_file(&journal_path);
    let executor = ExecutorFalso::novo();
    let mut emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
    let xml_cliente = nota_nfe(1).para_xml().expect("XML da NF-e");
    let cliente = ClienteNfe::novo(
        TpAmb::Homologacao,
        Uf::SaoPaulo,
        Contingencia::Normal,
        &executor,
    );
    let especiais = ["100", "150", "110", "301", "302", "204", "999"];
    for cstat in especiais
        .into_iter()
        .map(str::to_owned)
        .chain([caso.cstat_protocolo.clone(), caso.cstat_consulta.clone()])
    {
        executor.limpar_respostas();
        executor.enfileirar(vec![Acao::Nfe(AcaoNfe::Lote {
            cstat: "104".to_owned(),
            protocolo: Some(cstat.clone()),
        })]);
        let resultado = cliente
            .autorizar_xml(&xml_cliente)
            .expect("interpreta protocolo");
        match esperado_protocolo(&cstat) {
            EstadoOperacao::Autorizada => {
                assert!(matches!(resultado, ResultadoAutorizacao::Autorizada(_)));
            }
            EstadoOperacao::Denegada => {
                assert!(matches!(resultado, ResultadoAutorizacao::Denegada(_)));
            }
            EstadoOperacao::Rejeitada => match resultado {
                ResultadoAutorizacao::Rejeitada { codigo, .. } => assert_eq!(codigo, cstat),
                outro => panic!("P5: protocolo {cstat} deveria rejeitar: {outro:?}"),
            },
            outro => panic!("P5: estado esperado inesperado: {outro:?}"),
        }
    }
    executor.limpar_respostas();
    executor.enfileirar(vec![Acao::Nfe(AcaoNfe::Lote {
        cstat: "104".to_owned(),
        protocolo: None,
    })]);
    let erro = cliente
        .autorizar_xml(&xml_cliente)
        .expect_err("P5: lote 104 sem protNFe deve falhar");
    assert!(matches!(&erro, ErroNfe::Resposta(_)), "{erro:?}");

    let mut numero = numero_base;
    let (id, resultado) = preparar_e_confirmar_nfe(
        &mut emissor,
        &executor,
        numero,
        AcaoNfe::Lote {
            cstat: "104".to_owned(),
            protocolo: Some(caso.cstat_protocolo.clone()),
        },
    );
    numero += 1;
    let esperado = esperado_protocolo_fachada(&caso.cstat_protocolo);
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        esperado,
        "P5: estado do protocolo {} inesperado",
        caso.cstat_protocolo
    );
    match (esperado, resultado) {
        (EstadoOperacao::Autorizada, Ok(ResultadoNfe::Autorizada { .. })) => {}
        (EstadoOperacao::Denegada, Ok(ResultadoNfe::Denegada { .. })) => {}
        (EstadoOperacao::Rejeitada, Ok(ResultadoNfe::Rejeitada { .. })) => {}
        (EstadoOperacao::Desconhecida, Ok(ResultadoNfe::Desconhecida { .. })) => {}
        (_, outro) => panic!(
            "P5: resultado inesperado para protocolo {}: {outro:?}",
            caso.cstat_protocolo
        ),
    }

    let (id, resultado) = preparar_e_confirmar_nfe(
        &mut emissor,
        &executor,
        numero,
        AcaoNfe::Lote {
            cstat: "104".to_owned(),
            protocolo: None,
        },
    );
    numero += 1;
    assert!(
        resultado.is_err(),
        "P5: lote 104 sem protNFe deveria retornar erro"
    );
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Desconhecida,
        "P5: lote 104 sem protNFe deveria deixar desconhecida"
    );

    match &caso.caso_lote {
        CasoLote::Protocolo(cstat) => {
            let (id, resultado) = preparar_e_confirmar_nfe(
                &mut emissor,
                &executor,
                numero,
                AcaoNfe::Lote {
                    cstat: "104".to_owned(),
                    protocolo: Some(cstat.clone()),
                },
            );
            numero += 1;
            let esperado = esperado_protocolo_fachada(cstat);
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                esperado,
                "P5: protocolo {cstat} inesperado"
            );
            match (esperado, resultado) {
                (EstadoOperacao::Autorizada, Ok(ResultadoNfe::Autorizada { .. })) => {}
                (EstadoOperacao::Denegada, Ok(ResultadoNfe::Denegada { .. })) => {}
                (EstadoOperacao::Rejeitada, Ok(ResultadoNfe::Rejeitada { .. })) => {}
                (EstadoOperacao::Desconhecida, Ok(ResultadoNfe::Desconhecida { .. })) => {}
                (_, outro) => panic!("P5: resultado inesperado para protocolo {cstat}: {outro:?}"),
            }
        }
        CasoLote::SemProtocolo => {
            let (id, resultado) = preparar_e_confirmar_nfe(
                &mut emissor,
                &executor,
                numero,
                AcaoNfe::Lote {
                    cstat: "104".to_owned(),
                    protocolo: None,
                },
            );
            numero += 1;
            assert!(resultado.is_err());
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida
            );
        }
        CasoLote::ReciboProtocolo(cstat) => {
            let nota = nota_nfe(numero);
            let chave = nota.chave().expect("chave");
            let xml = nota.para_xml().expect("XML da NF-e");
            let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara NF-e");
            let id = preparada.id();
            executor.limpar_respostas();
            executor.enfileirar(vec![
                Acao::Nfe(AcaoNfe::Lote {
                    cstat: "103".to_owned(),
                    protocolo: None,
                }),
                Acao::Nfe(AcaoNfe::Recibo {
                    cstat: "104".to_owned(),
                    protocolo: Some(cstat.clone()),
                    chave: Some(chave.as_str().to_owned()),
                }),
            ]);
            let resultado = emissor.confirmar_nfe(id);
            numero += 1;
            let esperado = esperado_protocolo_fachada(cstat);
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                esperado,
                "P5: recibo com protocolo {cstat} inesperado"
            );
            match (esperado, resultado) {
                (EstadoOperacao::Autorizada, Ok(ResultadoNfe::Autorizada { .. })) => {}
                (EstadoOperacao::Denegada, Ok(ResultadoNfe::Denegada { .. })) => {}
                (EstadoOperacao::Rejeitada, Ok(ResultadoNfe::Rejeitada { .. })) => {}
                (EstadoOperacao::Desconhecida, Ok(ResultadoNfe::Desconhecida { .. })) => {}
                (_, outro) => panic!("P5: resultado inesperado no recibo {cstat}: {outro:?}"),
            }
        }
        CasoLote::Recibo105 | CasoLote::Recibo106 | CasoLote::ReciboOutro(_) => {
            let (cstat_recibo, espera_recibo) = match &caso.caso_lote {
                CasoLote::Recibo105 => ("105".to_owned(), true),
                CasoLote::Recibo106 => ("106".to_owned(), true),
                CasoLote::ReciboOutro(texto) => (texto.clone(), false),
                _ => unreachable!(),
            };
            let xml = nota_nfe(numero).para_xml().expect("XML da NF-e");
            let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara NF-e");
            let id = preparada.id();
            executor.limpar_respostas();
            executor.enfileirar(vec![
                Acao::Nfe(AcaoNfe::Lote {
                    cstat: "103".to_owned(),
                    protocolo: None,
                }),
                Acao::Nfe(AcaoNfe::Recibo {
                    cstat: cstat_recibo,
                    protocolo: None,
                    chave: None,
                }),
            ]);
            let resultado = emissor.confirmar_nfe(id);
            numero += 1;
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida,
                "P5: recibo pendente/outro deveria deixar desconhecida"
            );
            if espera_recibo {
                assert!(
                    matches!(&resultado, Ok(ResultadoNfe::Recibo { .. })),
                    "P5: recibo pendente inesperado: {resultado:?}"
                );
            } else {
                assert!(
                    matches!(&resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                    "P5: recibo outro inesperado: {resultado:?}"
                );
            }
        }
        CasoLote::Outro(cstat) => {
            let (id, resultado) = preparar_e_confirmar_nfe(
                &mut emissor,
                &executor,
                numero,
                AcaoNfe::Lote {
                    cstat: cstat.clone(),
                    protocolo: None,
                },
            );
            numero += 1;
            let esperado = if matches!(cstat.as_str(), "108" | "109" | "656" | "999" | "204") {
                EstadoOperacao::Desconhecida
            } else {
                EstadoOperacao::Rejeitada
            };
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, esperado, "P5: lote {cstat} inesperado");
            if esperado == EstadoOperacao::Desconhecida {
                assert!(
                    matches!(resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                    "P5: lote {cstat} deveria desconhecer: {resultado:?}"
                );
                let detalhe = format!("{cstat}: Lote {cstat}");
                assert_eq!(
                    operacao.erro.as_deref(),
                    Some(detalhe.as_str()),
                    "P5: lote {cstat} sem código e motivo gravados"
                );
            } else {
                assert!(matches!(resultado, Ok(ResultadoNfe::Rejeitada { .. })));
            }
        }
    }

    for cstat in ["108", "109", "656", "999", "204", "225"] {
        let (id, resultado) = preparar_e_confirmar_nfe(
            &mut emissor,
            &executor,
            numero,
            AcaoNfe::Lote {
                cstat: cstat.to_owned(),
                protocolo: None,
            },
        );
        numero += 1;
        let operacao = emissor.journal().operacao(id).expect("op");
        if cstat == "225" {
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Rejeitada,
                "P5: lote 225 deveria rejeitar"
            );
            assert!(matches!(resultado, Ok(ResultadoNfe::Rejeitada { .. })));
        } else {
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "P5: lote {cstat} deveria desconhecer"
            );
            assert!(
                matches!(resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                "P5: lote {cstat}: {resultado:?}"
            );
            let detalhe = format!("{cstat}: Lote {cstat}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some(detalhe.as_str()),
                "P5: lote {cstat} sem código e motivo"
            );
        }
    }

    let outra_chave = nota_nfe(999_999_999).chave().expect("chave de outra nota");
    for chave in [
        None,
        Some(String::new()),
        Some(outra_chave.as_str().to_owned()),
    ] {
        for cstat in ["100", "110", "225"] {
            let (id, resultado) = preparar_e_confirmar_nfe(
                &mut emissor,
                &executor,
                numero,
                AcaoNfe::LoteChave {
                    cstat: "104".to_owned(),
                    protocolo: Some(cstat.to_owned()),
                    chave: chave.clone(),
                },
            );
            numero += 1;
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "P5: lote 104 com chave incoerente deveria desconhecer"
            );
            assert!(
                matches!(resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                "P5: lote 104 incoerente: {resultado:?}"
            );
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            let erro = operacao.erro.unwrap_or_default();
            assert!(!erro.contains(outra_chave.as_str()));
        }
    }

    let mut journal = Journal::em_memoria().expect("journal de reconciliação");
    journal.garantir_empresa(&empresa).expect("empresa");
    let mut cenarios_consulta: Vec<(i64, String, VariacaoProtocolo)> = Vec::new();
    let mut criar_operacao = |journal: &mut Journal,
                              cstat: &str,
                              variacao: VariacaoProtocolo,
                              iniciar_desconhecida: bool| {
        let nota = nota_nfe(numero);
        numero += 1;
        let chave = nota.chave().expect("chave");
        let xml = nota.para_xml().expect("XML da NF-e");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfe,
                chave.as_str(),
                &hash_conteudo(&xml),
                &xml,
            )
            .expect("cria operação NF-e");
        assert!(
            journal
                .reivindicar_envio(operacao.id, &xml)
                .expect("reivindica")
        );
        if iniciar_desconhecida {
            journal
                .marcar_desconhecida(operacao.id, "resultado incerto")
                .expect("marca desconhecida");
        }
        cenarios_consulta.push((operacao.id, cstat.to_owned(), variacao));
        operacao.id
    };
    for cstat in ["100", "150"] {
        criar_operacao(&mut journal, cstat, VariacaoProtocolo::Igual, false);
        criar_operacao(&mut journal, cstat, VariacaoProtocolo::Ausente, false);
        criar_operacao(&mut journal, cstat, VariacaoProtocolo::Ausente, true);
    }
    for cstat in ["110", "301", "302"] {
        criar_operacao(&mut journal, cstat, VariacaoProtocolo::Igual, false);
        criar_operacao(&mut journal, cstat, VariacaoProtocolo::Ausente, false);
    }
    criar_operacao(&mut journal, "100", caso.variacao_consulta.clone(), false);
    criar_operacao(&mut journal, "302", caso.variacao_consulta.clone(), false);
    criar_operacao(&mut journal, "110", caso.variacao_consulta.clone(), false);
    for cstat in ["101", "135", "151", "155"] {
        criar_operacao(&mut journal, cstat, caso.variacao_consulta.clone(), false);
    }
    criar_operacao(&mut journal, "217", caso.variacao_consulta.clone(), false);
    criar_operacao(
        &mut journal,
        &caso.cstat_consulta,
        caso.variacao_consulta.clone(),
        false,
    );
    criar_operacao(
        &mut journal,
        &caso.cstat_outro,
        caso.variacao_consulta.clone(),
        false,
    );
    drop(criar_operacao);
    let cofre_vazio = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let mut emissor_consulta =
        Emissor::novo(cofre_vazio, journal, empresa, &executor).expect("emissor");
    for (id, cstat, variacao) in cenarios_consulta {
        let antes = resumir_operacao(&emissor_consulta.journal().operacao(id).expect("op"));
        executor.limpar_respostas();
        executor.enfileirar(vec![Acao::Nfe(AcaoNfe::Consulta {
            cstat: cstat.clone(),
            variacao: variacao.clone(),
        })]);
        let resultado = emissor_consulta.reconciliar_nfe(id);
        let depois = resumir_operacao(&emissor_consulta.journal().operacao(id).expect("op"));
        let interno = cstat_interno_esperado(&cstat, &variacao);
        let chave_coerente = matches!(
            variacao,
            VariacaoProtocolo::Igual | VariacaoProtocolo::Interno(_)
        );
        let protocolo_ausente = matches!(variacao, VariacaoProtocolo::Ausente);
        if !protocolo_ausente && !chave_coerente {
            assert_eq!(
                depois.estado,
                EstadoOperacao::Desconhecida,
                "P5: {cstat} chave incoerente deveria desconhecer"
            );
            assert!(
                matches!(resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                "P5: {cstat} chave incoerente: {resultado:?}"
            );
            assert!(depois.chave_nfse.is_none(), "P5: {cstat} gravou chave");
            assert!(depois.protocolo.is_none(), "P5: {cstat} gravou protocolo");
            assert!(depois.xml_retorno.is_none(), "P5: {cstat} gravou XML");
            continue;
        }
        match (cstat.as_str(), protocolo_ausente, interno.as_deref()) {
            ("100" | "150", false, Some("100" | "150")) => {
                assert_eq!(depois.estado, EstadoOperacao::Autorizada, "P5: {cstat}");
                assert_eq!(
                    depois.chave_nfse.as_deref(),
                    Some(antes.chave_operacao.as_str()),
                    "P5: {cstat} chave da autorização"
                );
                assert!(matches!(resultado, Ok(ResultadoNfe::Autorizada { .. })));
            }
            ("110" | "301" | "302", false, Some(interno @ ("110" | "301" | "302"))) => {
                let detalhe_esperado = format!("{interno}: Motivo {interno}");
                assert_eq!(depois.estado, EstadoOperacao::Denegada, "P5: {cstat}");
                assert_eq!(
                    depois.chave_nfse.as_deref(),
                    Some(antes.chave_operacao.as_str()),
                    "P5: {cstat} chave da denegação"
                );
                assert_eq!(
                    depois.erro.as_deref(),
                    Some(detalhe_esperado.as_str()),
                    "P5: {cstat} motivo do protocolo interno"
                );
                match resultado {
                    Ok(ResultadoNfe::Denegada { codigo, motivo, .. }) => {
                        assert_eq!(codigo, interno, "P5: {cstat} código interno");
                        assert_eq!(motivo, format!("Motivo {interno}"), "P5: {cstat}");
                    }
                    outro => panic!("P5: {cstat} deveria denegar: {outro:?}"),
                }
            }
            ("101" | "135" | "151" | "155", _, _) => {
                assert_eq!(depois.estado, EstadoOperacao::Cancelada, "P5: {cstat}");
                assert!(matches!(resultado, Ok(ResultadoNfe::Cancelada { .. })));
            }
            ("217", true, _) => {
                assert_eq!(depois.estado, EstadoOperacao::NaoEncontrada, "P5: {cstat}");
                assert!(matches!(resultado, Ok(ResultadoNfe::NaoEncontrada { .. })));
            }
            _ => {
                assert_eq!(depois.estado, EstadoOperacao::Desconhecida, "P5: {cstat}");
                assert!(
                    matches!(resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                    "P5: {cstat} deveria desconhecer: {resultado:?}"
                );
                assert!(depois.chave_nfse.is_none(), "P5: {cstat} gravou chave");
                assert!(depois.protocolo.is_none(), "P5: {cstat} gravou protocolo");
                assert!(depois.xml_retorno.is_none(), "P5: {cstat} gravou XML");
            }
        }
    }
}
proptest! {
    #![proptest_config(config_proptest())]

    #[test]
    fn p1_nada_de_reenvio_as_cegas(
        usar_pedido in any::<bool>(),
        corpo in prop::collection::vec(comando_nfse_estrategia(), 1..=8),
        respostas in prop::collection::vec(acao_nfse_estrategia(), 1..=48),
    ) {
        let executor = ExecutorFalso::novo();
        let mut acoes = vec![
            Acao::Nfse(AcaoNfse::Desconhecida),
            Acao::Nfse(AcaoNfse::NaoEncontrada),
            Acao::Nfse(AcaoNfse::Autorizada),
            Acao::Nfse(AcaoNfse::Autorizada),
        ];
        acoes.extend(respostas.into_iter().map(Acao::Nfse));
        executor.enfileirar(acoes);
        let mut cenario = Cenario::novo(&executor, usar_pedido, false);
        cenario.executar_comando(&Comando::Preparar { alvo: 0, variante: false });
        let primeiro = cenario.executar_comando(&Comando::Confirmar { alvo: 0 });
        assert!(primeiro.contains("Desconhecido"), "P1: {primeiro}");
        let reconciliado = cenario.executar_comando(&Comando::Confirmar { alvo: 0 });
        assert!(reconciliado.contains("Desconhecido"), "P1: {reconciliado}");
        let reenviado = cenario.executar_comando(&Comando::Confirmar { alvo: 0 });
        assert!(reenviado.contains("Autorizada"), "P1: {reenviado}");
        for comando in &corpo {
            cenario.executar_comando(comando);
        }
        cenario.verificar_p1();
    }

    #[test]
    fn p2_terminais(
        usar_pedido in any::<bool>(),
        corpo in prop::collection::vec(comando_nfse_estrategia(), 1..=8),
        respostas in prop::collection::vec(acao_nfse_estrategia(), 1..=48),
    ) {
        let executor = ExecutorFalso::novo();
        let mut acoes = vec![Acao::Nfse(AcaoNfse::Autorizada)];
        acoes.extend(respostas.into_iter().map(Acao::Nfse));
        executor.enfileirar(acoes);
        let mut cenario = Cenario::novo(&executor, usar_pedido, false);
        let mut comandos = vec![
            Comando::Preparar { alvo: 0, variante: false },
            Comando::Confirmar { alvo: 0 },
            Comando::Cancelar { alvo: 0 },
            Comando::Confirmar { alvo: 0 },
        ];
        comandos.extend(corpo);
        for comando in &comandos {
            cenario.executar_comando(comando);
        }
        cenario.verificar_p2_nfse();
        cenario.verificar_p1();
    }

    #[test]
    fn p3_e0014_saltos_e_numeros(
        usar_pedido in any::<bool>(),
        corpo in prop::collection::vec(comando_nfse_estrategia(), 1..=6),
        respostas in prop::collection::vec(acao_nfse_estrategia(), 1..=32),
    ) {
        let executor = ExecutorFalso::novo();
        executor.enfileirar(respostas.into_iter().map(Acao::Nfse).collect());
        let mut cenario = Cenario::novo(&executor, usar_pedido, false);
        let mut comandos = vec![
            Comando::Preparar { alvo: 0, variante: false },
            Comando::Confirmar { alvo: 0 },
        ];
        comandos.extend(corpo);
        for comando in &comandos {
            cenario.executar_comando(comando);
        }
        cenario.verificar_p1();
        cenario.verificar_p3();

        let executor_stress = ExecutorFalso::novo();
        let mut stress = Cenario::novo(&executor_stress, true, false);
        executor_stress.enfileirar(vec![
            Acao::Nfse(AcaoNfse::RejeicaoE0014),
            Acao::Nfse(AcaoNfse::RejeicaoE0014),
            Acao::Nfse(AcaoNfse::FalhaAntes),
        ]);
        stress.executar_comando(&Comando::Preparar { alvo: 0, variante: false });
        stress.executar_comando(&Comando::Confirmar { alvo: 0 });
        let op_id = stress.id_slot(0).expect("operação de stress");
        assert_eq!(stress.estado(op_id), EstadoOperacao::FalhaAntesDoEnvio);
        assert_eq!(stress.saltos(op_id).len(), 2);
        stress.executar_comando(&Comando::Reabrir);
        assert_eq!(stress.estado(op_id), EstadoOperacao::FalhaAntesDoEnvio);
        assert_eq!(stress.saltos(op_id).len(), 2);
        executor_stress.limpar_respostas();
        executor_stress.enfileirar(vec![
            Acao::Nfse(AcaoNfse::RejeicaoE0014),
            Acao::Nfse(AcaoNfse::RejeicaoE0014),
            Acao::Nfse(AcaoNfse::RejeicaoE0014),
            Acao::Nfse(AcaoNfse::RejeicaoE0014),
        ]);
        stress.executar_comando(&Comando::Confirmar { alvo: 0 });
        assert_eq!(stress.estado(op_id), EstadoOperacao::Rejeitada);
        assert_eq!(stress.saltos(op_id).len(), 5);
        stress.executar_comando(&Comando::Reabrir);
        assert_eq!(stress.estado(op_id), EstadoOperacao::Rejeitada);
        assert_eq!(stress.saltos(op_id).len(), 5);
        let antes_confirmacao = executor_stress.total_registros();
        stress.executar_comando(&Comando::Confirmar { alvo: 0 });
        assert_eq!(
            executor_stress.total_registros(),
            antes_confirmacao,
            "P3: operação rejeitada não pode contatar o transporte"
        );
        stress.executar_comando(&Comando::Preparar { alvo: 0, variante: false });
        let novo_id = stress.id_slot(0).expect("nova operação");
        assert_ne!(novo_id, op_id, "P3: pedido rejeitado deveria abrir operação nova");
        let ultimo_salto = stress.saltos(op_id).last().expect("último salto").numero_novo;
        let numero_novo = numero_dps_do_xml(&stress.snapshot(novo_id).xml_preparado)
            .expect("nDPS da nova operação");
        assert!(
            numero_novo > ultimo_salto,
            "P3: nova operação deveria receber número novo"
        );
        stress.verificar_p1();
        stress.verificar_p3();
    }

    #[test]
    fn p4_idempotencia(
        numero in 1u64..=20,
        id_seed in 0u32..100_000,
        valor in prop_oneof![Just("10.00"), Just("25.50"), Just("0.01")],
        ciclos in 1u8..=3,
        reabrir in any::<bool>(),
    ) {
        verificar_p4_dps(numero, reabrir);
        verificar_p4_pedido(id_seed, valor, ciclos, reabrir);
    }

    #[cfg(feature = "nfe-sha1")]
    #[test]
    fn p5_cstat_nfe(
        caso in caso_p5_estrategia(),
        numero_base in 1u64..=10_000,
    ) {
        verificar_p5(&caso, numero_base * 100);
    }

    #[test]
    fn p6_durabilidade(
        usar_pedido in any::<bool>(),
        corpo in prop::collection::vec(comando_nfse_estrategia(), 1..=6),
        respostas in prop::collection::vec(acao_nfse_estrategia(), 1..=32),
    ) {
        let comandos = {
            let mut comandos = vec![
                Comando::Preparar { alvo: 0, variante: false },
                Comando::Confirmar { alvo: 0 },
            ];
            comandos.extend(corpo);
            comandos
        };
        let acoes: Vec<Acao> = respostas.into_iter().map(Acao::Nfse).collect();

        let executor_sem = ExecutorFalso::novo();
        executor_sem.enfileirar(acoes.clone());
        let mut cenario_sem = Cenario::novo(&executor_sem, usar_pedido, true);
        for comando in &comandos {
            cenario_sem.executar_comando(comando);
        }
        cenario_sem.verificar_p1();
        cenario_sem.verificar_p2_nfse();
        cenario_sem.verificar_p3();
        let trace_sem = cenario_sem.finalizar_trace();

        let executor_com = ExecutorFalso::novo();
        executor_com.enfileirar(acoes);
        let mut cenario_com = Cenario::novo(&executor_com, usar_pedido, true);
        for comando in &comandos {
            cenario_com.reabrir();
            cenario_com.executar_comando(comando);
        }
        cenario_com.verificar_p1();
        cenario_com.verificar_p2_nfse();
        cenario_com.verificar_p3();
        let trace_com = cenario_com.finalizar_trace();

        comparar_traces(&trace_sem, &trace_com);
    }

    #[test]
    fn p7_colisao_de_numero(
        k in 1u64..=4,
        seed in 0u32..10_000,
        raw_primeiro in any::<bool>(),
        via_xml in any::<bool>(),
    ) {
        let empresa = empresa();
        let cofre_path = copiar_cofre();
        let journal_path = caminho_unico("journal-p7");
        let _ = std::fs::remove_file(&journal_path);
        let executor = ExecutorFalso::novo();
        let mut emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
        let dps = dps_nfse(TpAmb::Homologacao, k, "77.00");
        let id_esperado = dps.id().expect("id da DPS").as_str().to_owned();

        if raw_primeiro {
            let preparada = if via_xml {
                emissor
                    .preparar_nfse_xml(&dps.para_xml().expect("XML da DPS"))
                    .expect("prepara DPS crua")
            } else {
                emissor.preparar_nfse(&dps).expect("prepara DPS crua")
            };
            assert!(preparada.nova);
            let mut ids = vec![preparada.id()];
            for indice in 0..k.saturating_sub(1) {
                let json = pedido_json(&format!("p7-pre-{seed}-{indice}"), "10.00");
                let pedido = emissor.preparar_pedido(&json).expect("prepara pedido");
                assert!(pedido.nova);
                ids.push(pedido.id());
            }
            let total_antes = emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total");
            let mut antes = BTreeMap::new();
            for id in &ids {
                antes.insert(
                    *id,
                    resumir_operacao(&emissor.journal().operacao(*id).expect("operação")),
                );
            }
            let id_venda_colisao = format!("p7-col-{seed}");
            let json_colisao = pedido_json(&id_venda_colisao, "10.00");
            let erro = emissor
                .preparar_pedido(&json_colisao)
                .expect_err("P7: colisão de número deveria retornar erro");
            assert!(
                matches!(&erro, ErroEmissor::Journal(_)),
                "P7: colisão deveria retornar erro tipado de journal: {erro:?}"
            );
            assert_eq!(
                emissor
                    .journal()
                    .total_operacoes(&empresa, TpAmb::Homologacao)
                    .expect("total"),
                total_antes,
                "P7: colisão não pode criar operação"
            );
            for (id, snapshot) in &antes {
                assert_eq!(
                    &resumir_operacao(&emissor.journal().operacao(*id).expect("operação")),
                    snapshot,
                    "P7: colisão alterou operação {id}"
                );
            }
            assert_eq!(
                ultimo_dps(&journal_path),
                Some(k),
                "P7: contador de numeração deveria avançar até a colisão"
            );
            assert_eq!(
                emissor
                    .journal()
                    .buscar_por_id_venda(&empresa, TpAmb::Homologacao, &id_venda_colisao)
                    .expect("busca por id_venda"),
                None
            );
        } else {
            let mut ids = Vec::new();
            for indice in 0..k {
                let json = pedido_json(&format!("p7-ped-{seed}-{indice}"), "10.00");
                let pedido = emissor.preparar_pedido(&json).expect("prepara pedido");
                assert!(pedido.nova);
                ids.push(pedido.id());
            }
            let total_antes = emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total");
            let mut antes = BTreeMap::new();
            for id in &ids {
                antes.insert(
                    *id,
                    resumir_operacao(&emissor.journal().operacao(*id).expect("operação")),
                );
            }
            let erro = if via_xml {
                emissor
                    .preparar_nfse_xml(&dps.para_xml().expect("XML da DPS"))
                    .expect_err("P7: colisão de número deveria retornar erro")
            } else {
                emissor
                    .preparar_nfse(&dps)
                    .expect_err("P7: colisão de número deveria retornar erro")
            };
            assert!(
                matches!(&erro, ErroEmissor::ConflitoIdempotencia { chave } if chave == &id_esperado),
                "P7: colisão deveria retornar conflito de idempotência: {erro:?}"
            );
            assert_eq!(
                emissor
                    .journal()
                    .total_operacoes(&empresa, TpAmb::Homologacao)
                    .expect("total"),
                total_antes,
                "P7: colisão não pode criar operação"
            );
            for (id, snapshot) in &antes {
                assert_eq!(
                    &resumir_operacao(&emissor.journal().operacao(*id).expect("operação")),
                    snapshot,
                    "P7: colisão alterou operação {id}"
                );
            }
            assert_eq!(
                ultimo_dps(&journal_path),
                Some(k),
                "P7: colisão de DPS crua não pode reservar número"
            );
        }
    }
}

#[cfg(feature = "nfe-sha1")]
proptest! {
    #![proptest_config(config_proptest())]

    #[test]
    fn p2_terminais_nfe(
        cstat in prop_oneof![
            Just("100".to_owned()),
            Just("150".to_owned()),
            Just("110".to_owned()),
            Just("301".to_owned()),
            Just("302".to_owned()),
            Just("539".to_owned()),
        ],
        cancelar in any::<bool>(),
        reabrir in any::<bool>(),
    ) {
        let empresa = empresa();
        let cofre_path = copiar_cofre();
        let journal_path = caminho_unico("journal-p2-nfe");
        let _ = std::fs::remove_file(&journal_path);
        let executor = ExecutorFalso::novo();
        let mut emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
        let nota = nota_nfe(1);
        let chave = nota.chave().expect("chave NF-e");
        let xml = nota.para_xml().expect("XML da NF-e");
        let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara NF-e");
        let id = preparada.id();
        if reabrir {
            drop(emissor);
            emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
        }
        executor.enfileirar(vec![Acao::Nfe(AcaoNfe::Lote {
            cstat: "104".to_owned(),
            protocolo: Some(cstat.clone()),
        })]);
        let resultado = emissor.confirmar_nfe(id).expect("confirma NF-e");
        let esperado = match cstat.as_str() {
            "100" | "150" => EstadoOperacao::Autorizada,
            "110" | "301" | "302" => EstadoOperacao::Denegada,
            _ => EstadoOperacao::Rejeitada,
        };
        assert_eq!(emissor.journal().operacao(id).expect("op").estado, esperado);
        match esperado {
            EstadoOperacao::Autorizada => {
                assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
            }
            EstadoOperacao::Denegada => {
                assert!(matches!(resultado, ResultadoNfe::Denegada { .. }));
            }
            EstadoOperacao::Rejeitada => {
                assert!(matches!(resultado, ResultadoNfe::Rejeitada { .. }));
            }
            _ => unreachable!(),
        }
        let antes = executor.total_registros();
        let repetido = emissor.confirmar_nfe(id).expect("repete terminal");
        assert!(
            matches!(&repetido, ResultadoNfe::Autorizada { .. })
                || matches!(&repetido, ResultadoNfe::Denegada { .. })
                || matches!(&repetido, ResultadoNfe::Rejeitada { .. })
        );
        let reconciliado = emissor.reconciliar_nfe(id).expect("reconcilia terminal");
        assert!(
            matches!(&reconciliado, ResultadoNfe::Autorizada { .. })
                || matches!(&reconciliado, ResultadoNfe::Denegada { .. })
                || matches!(&reconciliado, ResultadoNfe::Rejeitada { .. })
        );
        assert_eq!(
            executor.total_registros(),
            antes,
            "P2: estado terminal de NF-e não pode contatar o transporte"
        );
        assert_eq!(emissor.journal().operacao(id).expect("op").estado, esperado);
        assert_ne!(esperado, EstadoOperacao::Enviada);

        if esperado == EstadoOperacao::Autorizada && cancelar {
            let evento = evento_cancelamento_nfe(empresa, chave.as_str(), "135260000000001", 1);
            let cancelamento = emissor
                .preparar_cancelamento_nfe(&evento)
                .expect("prepara cancelamento NF-e");
            let cancel_id = cancelamento.id();
            assert_ne!(cancel_id, id);
            if reabrir {
                drop(emissor);
                emissor = criar_emissor(&executor, &cofre_path, &journal_path, empresa);
            }
            executor.limpar_respostas();
            executor.enfileirar(vec![Acao::Nfe(AcaoNfe::Evento { cstat: 135 })]);
            let resultado_cancelamento = emissor
                .confirmar_cancelamento_nfe(cancel_id)
                .expect("confirma cancelamento NF-e");
            assert!(
                matches!(&resultado_cancelamento, ResultadoNfe::Cancelada { .. }),
                "P2: cancelamento NF-e deveria cancelar: {resultado_cancelamento:?}"
            );
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Cancelada,
                "P2: autorizada de NF-e só sai para cancelada via cancelamento"
            );
            let confirmada = emissor.confirmar_nfe(id).expect("confirma cancelada");
            assert!(matches!(confirmada, ResultadoNfe::Cancelada { .. }));
            let reconciliada = emissor.reconciliar_nfe(id).expect("reconcilia cancelada");
            assert_eq!(
                reconciliada, confirmada,
                "P2: reconciliação de emissão cancelada devolve o cancelamento persistido"
            );
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Cancelada,
                "P2: cancelada de NF-e não volta a enviada"
            );
        }
    }
}
