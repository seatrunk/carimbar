#![allow(dead_code)]

use carimbar::nfse::{Executor, descomprimir_b64};
use carimbar::transport::{ErroEnvio, ErroTransporte, Metodo, Requisicao, Resposta};
use carimbar::types::TpAmb;
use carimbar::xml::Documento;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Barrier, Mutex};

const NS_NFSE: &str = "http://www.sped.fazenda.gov.br/nfse";
const CNPJ_OUTRO: &str = "00000002000180";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Divergencia {
    IdDps,
    Chave,
    Cnpj,
    Ambiente,
    Conteudo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistroEnvio {
    pub id_dps: String,
    pub serie: u32,
    pub numero: u64,
    pub chave: Option<String>,
    pub aceita: bool,
    pub e0014: bool,
    pub resposta_perdida: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegistroConsulta {
    pub tipo: String,
    pub alvo: String,
    pub resultado: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DocumentoSim {
    pub id_dps: String,
    pub chave: String,
    pub xml: String,
    pub ambiente: TpAmb,
}

#[derive(Debug, Clone)]
struct AutorizacaoSim {
    id_dps: String,
    chave: String,
    xml: String,
}

#[derive(Clone)]
struct PausaInterna {
    iniciou: Arc<Barrier>,
    liberar: Arc<Barrier>,
}

#[derive(Clone)]
pub struct PausaEnvio {
    iniciou: Arc<Barrier>,
    liberar: Arc<Barrier>,
}

impl PausaEnvio {
    pub fn aguardar_inicio(&self) {
        self.iniciou.wait();
    }

    pub fn liberar(&self) {
        self.liberar.wait();
    }
}

#[derive(Default)]
struct EstadoSimulador {
    proxima_chave: u64,
    submissoes: Vec<RegistroEnvio>,
    consultas: Vec<RegistroConsulta>,
    autorizacoes: Vec<AutorizacaoSim>,
    documentos: BTreeMap<String, DocumentoSim>,
    chaves_por_dps: BTreeMap<String, String>,
    alias_chave: BTreeMap<String, String>,
    numeros_usados: BTreeSet<(u32, u64)>,
    numeros_ocupados: BTreeSet<(u32, u64)>,
    vendas: BTreeMap<String, Vec<String>>,
    perder_resposta: u32,
    atraso_visibilidade: u32,
    consultas_visibilidade: BTreeMap<String, u32>,
    divergencia: Option<Divergencia>,
    falhar_consultas: u32,
    status_e0014: u16,
    codigo_rejeicao: String,
    corpo_404: Vec<u8>,
    falhar_antes_proximo_envio: bool,
    falhar_antes_no_post: Option<u32>,
    tentativas_post: u32,
    pausas: VecDeque<PausaInterna>,
    pausas_depois: VecDeque<PausaInterna>,
}

#[derive(Clone, Default)]
pub struct Simulador {
    estado: Arc<Mutex<EstadoSimulador>>,
}

impl Simulador {
    pub fn novo() -> Self {
        let estado = EstadoSimulador {
            status_e0014: 409,
            codigo_rejeicao: "E0014".to_owned(),
            corpo_404: b"{}".to_vec(),
            ..EstadoSimulador::default()
        };
        Self {
            estado: Arc::new(Mutex::new(estado)),
        }
    }

    pub fn definir_status_e0014(&self, status: u16) {
        self.estado.lock().expect("estado").status_e0014 = status;
    }

    pub fn definir_codigo_rejeicao(&self, codigo: &str) {
        self.estado.lock().expect("estado").codigo_rejeicao = codigo.to_owned();
    }

    pub fn definir_corpo_404(&self, corpo: impl Into<Vec<u8>>) {
        self.estado.lock().expect("estado").corpo_404 = corpo.into();
    }

    pub fn falhar_proximo_envio_antes(&self) {
        self.estado
            .lock()
            .expect("estado")
            .falhar_antes_proximo_envio = true;
    }

    pub fn falhar_envio_antes_no(&self, indice: u32) {
        self.estado.lock().expect("estado").falhar_antes_no_post = Some(indice);
    }

    pub fn perder_proxima_resposta(&self) {
        self.estado.lock().expect("estado").perder_resposta += 1;
    }

    pub fn atrasar_visibilidade(&self, consultas: u32) {
        self.estado.lock().expect("estado").atraso_visibilidade = consultas;
    }

    pub fn divergir_consulta(&self, divergencia: Divergencia) {
        self.estado.lock().expect("estado").divergencia = Some(divergencia);
    }

    pub fn falhar_proximas_consultas(&self, vezes: u32) {
        self.estado.lock().expect("estado").falhar_consultas += vezes;
    }

    pub fn ocupar_numero(&self, serie: u32, numero: u64) {
        self.estado
            .lock()
            .expect("estado")
            .numeros_ocupados
            .insert((serie, numero));
    }

    pub fn pausar_proximo_envio(&self) -> PausaEnvio {
        let iniciou = Arc::new(Barrier::new(2));
        let liberar = Arc::new(Barrier::new(2));
        self.estado
            .lock()
            .expect("estado")
            .pausas
            .push_back(PausaInterna {
                iniciou: Arc::clone(&iniciou),
                liberar: Arc::clone(&liberar),
            });
        PausaEnvio { iniciou, liberar }
    }

    pub fn pausar_proximo_envio_depois_de_autorizar(&self) -> PausaEnvio {
        let iniciou = Arc::new(Barrier::new(2));
        let liberar = Arc::new(Barrier::new(2));
        self.estado
            .lock()
            .expect("estado")
            .pausas_depois
            .push_back(PausaInterna {
                iniciou: Arc::clone(&iniciou),
                liberar: Arc::clone(&liberar),
            });
        PausaEnvio { iniciou, liberar }
    }

    pub fn vincular_venda(&self, id_venda: &str, id_dps: &str) {
        let mut estado = self.estado.lock().expect("estado");
        let lista = estado.vendas.entry(id_venda.to_owned()).or_default();
        if !lista.iter().any(|existente| existente == id_dps) {
            lista.push(id_dps.to_owned());
        }
    }

    pub fn submissoes(&self) -> Vec<RegistroEnvio> {
        self.estado.lock().expect("estado").submissoes.clone()
    }

    pub fn consultas(&self) -> Vec<RegistroConsulta> {
        self.estado.lock().expect("estado").consultas.clone()
    }

    pub fn autorizacoes(&self) -> usize {
        self.estado.lock().expect("estado").autorizacoes.len()
    }

    pub fn documentos(&self) -> Vec<DocumentoSim> {
        self.estado
            .lock()
            .expect("estado")
            .documentos
            .values()
            .cloned()
            .collect()
    }

    pub fn submissoes_da_venda(&self, id_venda: &str) -> Vec<RegistroEnvio> {
        let estado = self.estado.lock().expect("estado");
        let ids = estado.vendas.get(id_venda).cloned().unwrap_or_default();
        estado
            .submissoes
            .iter()
            .filter(|envio| ids.iter().any(|id| id == &envio.id_dps))
            .cloned()
            .collect()
    }

    pub fn autorizacoes_da_venda(&self, id_venda: &str) -> usize {
        let estado = self.estado.lock().expect("estado");
        let ids = estado.vendas.get(id_venda).cloned().unwrap_or_default();
        estado
            .autorizacoes
            .iter()
            .filter(|autorizacao| ids.iter().any(|id| id == &autorizacao.id_dps))
            .count()
    }

    pub fn documentos_da_venda(&self, id_venda: &str) -> Vec<DocumentoSim> {
        let estado = self.estado.lock().expect("estado");
        let ids = estado.vendas.get(id_venda).cloned().unwrap_or_default();
        estado
            .documentos
            .values()
            .filter(|documento| ids.iter().any(|id| id == &documento.id_dps))
            .cloned()
            .collect()
    }

    pub fn contar_post_numero(&self, numero: u64) -> usize {
        self.estado
            .lock()
            .expect("estado")
            .submissoes
            .iter()
            .filter(|envio| envio.numero == numero)
            .count()
    }

    pub fn contar_consultas_dps(&self) -> usize {
        self.estado
            .lock()
            .expect("estado")
            .consultas
            .iter()
            .filter(|consulta| consulta.tipo == "dps")
            .count()
    }

    fn tratar_envio(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        let corpo: serde_json::Value = serde_json::from_slice(&requisicao.corpo)
            .map_err(|erro| ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(erro.to_string())))?;
        let b64 = corpo
            .get("dpsXmlGZipB64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(
                    "dpsXmlGZipB64 ausente".to_owned(),
                ))
            })?;
        let xml = descomprimir_b64(b64)
            .map_err(|erro| ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(erro.to_string())))?;
        let dados = dados_dps(&xml)?;
        let pausa = {
            let mut estado = self.estado.lock().expect("estado");
            estado.tentativas_post += 1;
            let tentativa = estado.tentativas_post;
            if estado.falhar_antes_proximo_envio {
                estado.falhar_antes_proximo_envio = false;
                return Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
                    "https://exemplo.invalid".to_owned(),
                )));
            }
            if estado.falhar_antes_no_post == Some(tentativa) {
                estado.falhar_antes_no_post = None;
                return Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
                    "https://exemplo.invalid".to_owned(),
                )));
            }
            estado.pausas.pop_front()
        };
        if let Some(pausa) = pausa {
            pausa.iniciou.wait();
            pausa.liberar.wait();
        }
        let mut estado = self.estado.lock().expect("estado");
        let numero = (dados.serie, dados.numero);
        let ocupado =
            estado.numeros_usados.contains(&numero) || estado.numeros_ocupados.contains(&numero);
        if ocupado {
            estado.submissoes.push(RegistroEnvio {
                id_dps: dados.id.clone(),
                serie: dados.serie,
                numero: dados.numero,
                chave: None,
                aceita: false,
                e0014: true,
                resposta_perdida: false,
            });
            let status = estado.status_e0014;
            let codigo = estado.codigo_rejeicao.clone();
            let corpo = serde_json::json!({
                "tipoAmbiente": dados.ambiente.codigo(),
                "idDps": dados.id,
                "erros": [{
                    "codigo": codigo,
                    "descricao": "Numero da DPS ja utilizado",
                    "complemento": "numero ocupado"
                }]
            })
            .to_string()
            .into_bytes();
            return Ok(resposta(status, corpo));
        }
        estado.proxima_chave += 1;
        let sufixo = format!("{:027}", estado.proxima_chave);
        let chave = format!(
            "{}{}{}{}{}",
            dados.municipio,
            dados.ambiente.codigo(),
            dados.tipo,
            dados.inscricao,
            sufixo
        );
        let nfse_xml = nfse_com_dps(&dados.xml_sem_assinatura, &chave, &dados.id);
        estado.numeros_usados.insert(numero);
        estado
            .chaves_por_dps
            .insert(dados.id.clone(), chave.clone());
        estado.documentos.insert(
            chave.clone(),
            DocumentoSim {
                id_dps: dados.id.clone(),
                chave: chave.clone(),
                xml: nfse_xml.clone(),
                ambiente: dados.ambiente,
            },
        );
        estado.autorizacoes.push(AutorizacaoSim {
            id_dps: dados.id.clone(),
            chave: chave.clone(),
            xml: nfse_xml.clone(),
        });
        let perder = if estado.perder_resposta > 0 {
            estado.perder_resposta -= 1;
            true
        } else {
            false
        };
        estado.submissoes.push(RegistroEnvio {
            id_dps: dados.id.clone(),
            serie: dados.serie,
            numero: dados.numero,
            chave: Some(chave.clone()),
            aceita: true,
            e0014: false,
            resposta_perdida: perder,
        });
        let corpo = serde_json::json!({
            "idDps": dados.id,
            "chaveAcesso": chave,
            "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(&nfse_xml).expect("comprime"),
            "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
            "alertas": []
        })
        .to_string()
        .into_bytes();
        let pausa_depois = estado.pausas_depois.pop_front();
        drop(estado);
        if let Some(pausa) = pausa_depois {
            pausa.iniciou.wait();
            pausa.liberar.wait();
        }
        if perder {
            return Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "resposta perdida",
            )));
        }
        Ok(resposta(201, corpo))
    }

    fn tratar_consulta(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        let dps = requisicao.url.contains("/dps/");
        let alvo = requisicao
            .url
            .rsplit('/')
            .next()
            .unwrap_or_default()
            .to_owned();
        let mut estado = self.estado.lock().expect("estado");
        if estado.falhar_consultas > 0 {
            estado.falhar_consultas -= 1;
            estado.consultas.push(RegistroConsulta {
                tipo: if dps { "dps" } else { "nfse" }.to_owned(),
                alvo,
                resultado: "transporte".to_owned(),
            });
            return Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "consulta",
            )));
        }
        if dps {
            let chave = estado.chaves_por_dps.get(&alvo).cloned();
            let Some(chave_real) = chave else {
                let corpo = estado.corpo_404.clone();
                estado.consultas.push(RegistroConsulta {
                    tipo: "dps".to_owned(),
                    alvo,
                    resultado: "404".to_owned(),
                });
                return Ok(resposta(404, corpo));
            };
            let atraso = estado.atraso_visibilidade;
            let contador = estado
                .consultas_visibilidade
                .entry(alvo.clone())
                .or_insert(0);
            *contador += 1;
            let visivel = *contador > atraso;
            if !visivel {
                let corpo = estado.corpo_404.clone();
                estado.consultas.push(RegistroConsulta {
                    tipo: "dps".to_owned(),
                    alvo,
                    resultado: "404".to_owned(),
                });
                return Ok(resposta(404, corpo));
            }
            let divergencia = estado.divergencia;
            let (id_retorno, chave_retorno) = match divergencia {
                Some(Divergencia::IdDps) => {
                    let mut id = alvo.clone();
                    let ultimo = id.pop().unwrap_or('0');
                    id.push(if ultimo == '9' { '8' } else { '9' });
                    (id, chave_real)
                }
                Some(Divergencia::Chave) => {
                    let alternativa = chave_alternativa(&chave_real);
                    estado.alias_chave.insert(alternativa.clone(), chave_real);
                    (alvo.clone(), alternativa)
                }
                Some(Divergencia::Cnpj)
                | Some(Divergencia::Ambiente)
                | Some(Divergencia::Conteudo)
                | None => (alvo.clone(), chave_real),
            };
            estado.consultas.push(RegistroConsulta {
                tipo: "dps".to_owned(),
                alvo,
                resultado: "200".to_owned(),
            });
            let corpo = serde_json::json!({
                "tipoAmbiente": 2,
                "idDps": id_retorno,
                "chaveAcesso": chave_retorno
            })
            .to_string()
            .into_bytes();
            return Ok(resposta(200, corpo));
        }
        let real = estado.alias_chave.get(&alvo).cloned().or_else(|| {
            if estado.documentos.contains_key(&alvo) {
                Some(alvo.clone())
            } else {
                None
            }
        });
        let Some(real) = real else {
            let corpo = estado.corpo_404.clone();
            estado.consultas.push(RegistroConsulta {
                tipo: "nfse".to_owned(),
                alvo,
                resultado: "404".to_owned(),
            });
            return Ok(resposta(404, corpo));
        };
        let documento = estado.documentos.get(&real).cloned().expect("documento");
        let divergencia = estado.divergencia;
        let mut xml = documento.xml.clone();
        match divergencia {
            Some(Divergencia::Cnpj) => {
                let trecho = format!("<emit><CNPJ>{}</CNPJ></emit>", documento_cnpj(&documento));
                let outro = format!("<emit><CNPJ>{CNPJ_OUTRO}</CNPJ></emit>");
                xml = xml.replacen(&trecho, &outro, 1);
            }
            Some(Divergencia::Ambiente) => {
                let atual = documento.ambiente.codigo();
                let outro = if documento.ambiente == TpAmb::Homologacao {
                    TpAmb::Producao
                } else {
                    TpAmb::Homologacao
                };
                xml = xml.replacen(
                    &format!("<tpAmb>{atual}</tpAmb>"),
                    &format!("<tpAmb>{}</tpAmb>", outro.codigo()),
                    1,
                );
            }
            Some(Divergencia::Conteudo) => {
                xml = trocar_conteudo_tag(&xml, "vServ", "11.00");
            }
            Some(Divergencia::IdDps) | Some(Divergencia::Chave) | None => {}
        }
        estado.consultas.push(RegistroConsulta {
            tipo: "nfse".to_owned(),
            alvo: alvo.clone(),
            resultado: "200".to_owned(),
        });
        let corpo = serde_json::json!({
            "tipoAmbiente": 2,
            "chaveAcesso": alvo,
            "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(&xml).expect("comprime")
        })
        .to_string()
        .into_bytes();
        Ok(resposta(200, corpo))
    }
}

impl Executor for Simulador {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        if requisicao.metodo == Metodo::Post && requisicao.url.ends_with("/nfse") {
            return self.tratar_envio(requisicao);
        }
        if requisicao.metodo == Metodo::Get
            && (requisicao.url.contains("/dps/") || requisicao.url.contains("/nfse/"))
        {
            return self.tratar_consulta(requisicao);
        }
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(
            "rota fora do simulador".to_owned(),
        )))
    }
}

fn resposta(status: u16, corpo: Vec<u8>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo,
    }
}

struct DadosDps {
    id: String,
    municipio: String,
    tipo: String,
    inscricao: String,
    serie: u32,
    numero: u64,
    ambiente: TpAmb,
    xml_sem_assinatura: String,
}

fn dados_dps(xml: &str) -> Result<DadosDps, ErroEnvio> {
    let documento = Documento::parse(xml.as_bytes()).map_err(|erro| {
        ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(format!("DPS inválida: {erro}")))
    })?;
    let inf = documento.raiz().primeiro_filho("infDPS").ok_or_else(|| {
        ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("infDPS ausente".to_owned()))
    })?;
    let id = inf.atributo("Id").unwrap_or_default().to_owned();
    if id.len() != 45 {
        return Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(
            "Id da DPS inválido".to_owned(),
        )));
    }
    let municipio = id[3..10].to_owned();
    let tipo = id[10..11].to_owned();
    let inscricao = id[11..25].to_owned();
    let serie = inf
        .primeiro_filho("serie")
        .and_then(|el| el.texto().trim().parse::<u32>().ok())
        .ok_or_else(|| {
            ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("serie ausente".to_owned()))
        })?;
    let numero = inf
        .primeiro_filho("nDPS")
        .and_then(|el| el.texto().trim().parse::<u64>().ok())
        .ok_or_else(|| {
            ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("nDPS ausente".to_owned()))
        })?;
    let ambiente = match inf
        .primeiro_filho("tpAmb")
        .map(|el| el.texto())
        .unwrap_or_default()
        .trim()
    {
        "1" => TpAmb::Producao,
        _ => TpAmb::Homologacao,
    };
    Ok(DadosDps {
        id,
        municipio,
        tipo,
        inscricao,
        serie,
        numero,
        ambiente,
        xml_sem_assinatura: sem_assinatura(xml),
    })
}

fn sem_assinatura(xml: &str) -> String {
    let inicio = xml.find("<Signature").or_else(|| xml.find("<ds:Signature"));
    let fim = xml
        .find("</Signature>")
        .map(|posicao| posicao + "</Signature>".len())
        .or_else(|| {
            xml.find("</ds:Signature>")
                .map(|posicao| posicao + "</ds:Signature>".len())
        });
    match (inicio, fim) {
        (Some(inicio), Some(fim)) if inicio < fim => {
            format!("{}{}", &xml[..inicio], &xml[fim..])
        }
        _ => xml.to_owned(),
    }
}

fn nfse_com_dps(xml_dps: &str, chave: &str, id_dps: &str) -> String {
    let corpo = xml_dps
        .split_once("?>")
        .map(|(_, resto)| resto.trim())
        .unwrap_or(xml_dps.trim());
    format!(
        "<NFSe xmlns=\"{NS_NFSE}\" versao=\"1.01\"><infNFSe Id=\"NFS{chave}\"><nNFSe>1</nNFSe><cStat>100</cStat><dhProc>2026-11-08T10:00:01-03:00</dhProc><emit><CNPJ>{}</CNPJ></emit>{corpo}</infNFSe></NFSe>",
        cnpj_do_id(id_dps)
    )
}

fn cnpj_do_id(id_dps: &str) -> String {
    if id_dps.len() == 45 {
        id_dps[11..25].to_owned()
    } else {
        "00000001000136".to_owned()
    }
}

fn documento_cnpj(documento: &DocumentoSim) -> String {
    if documento.xml.contains("<CNPJ>") {
        let inicio = documento.xml.find("<CNPJ>").expect("CNPJ") + "<CNPJ>".len();
        let fim = documento.xml[inicio..]
            .find("</CNPJ>")
            .map(|posicao| inicio + posicao)
            .expect("fim CNPJ");
        return documento.xml[inicio..fim].to_owned();
    }
    cnpj_do_id(&documento.id_dps)
}

fn chave_alternativa(chave: &str) -> String {
    let mut nova = chave.to_owned();
    let ultimo = nova.pop().unwrap_or('0');
    nova.push(if ultimo == '9' { '8' } else { '9' });
    nova
}

fn trocar_conteudo_tag(xml: &str, tag: &str, valor: &str) -> String {
    let abertura = format!("<{tag}>");
    let fechamento = format!("</{tag}>");
    let Some(inicio) = xml.find(&abertura) else {
        return xml.to_owned();
    };
    let corpo_inicio = inicio + abertura.len();
    let Some(fim_relativo) = xml[corpo_inicio..].find(&fechamento) else {
        return xml.to_owned();
    };
    let fim = corpo_inicio + fim_relativo;
    format!("{}{}{}", &xml[..corpo_inicio], valor, &xml[fim..])
}
