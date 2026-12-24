#![allow(dead_code)]

use carimbar::nfse::{Executor, descomprimir_b64};
use carimbar::transport::{ErroEnvio, ErroTransporte, Metodo, Requisicao, Resposta};
use carimbar::types::TpAmb;
use carimbar::xml::Documento;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const PRAZO_PAUSA: Duration = Duration::from_secs(10);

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrocaEvento {
    OutraChave,
    OutroAutor,
    OutroAmbiente,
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

#[derive(Default)]
struct EstadoBarreira {
    chegadas: usize,
    liberada: bool,
    falha: bool,
}

struct BarreiraPausa {
    estado: Mutex<EstadoBarreira>,
    condvar: Condvar,
}

impl BarreiraPausa {
    fn new() -> Self {
        Self {
            estado: Mutex::new(EstadoBarreira::default()),
            condvar: Condvar::new(),
        }
    }

    fn aguardar(&self, contexto: &str) {
        let prazo = Instant::now() + PRAZO_PAUSA;
        let mut estado = self.estado.lock().expect("pausa");
        if estado.liberada {
            return;
        }
        if estado.falha {
            let mensagem = format!("{contexto}: tempo limite de 10 s esgotado na pausa");
            drop(estado);
            panic!("{mensagem}");
        }
        estado.chegadas += 1;
        if estado.chegadas >= 2 {
            estado.liberada = true;
            self.condvar.notify_all();
            return;
        }
        loop {
            let restante = prazo.saturating_duration_since(Instant::now());
            if restante.is_zero() {
                estado.falha = true;
                self.condvar.notify_all();
                let mensagem = format!("{contexto}: tempo limite de 10 s esgotado na pausa");
                drop(estado);
                panic!("{mensagem}");
            }
            let (novo, resultado) = self.condvar.wait_timeout(estado, restante).expect("pausa");
            estado = novo;
            if estado.liberada {
                return;
            }
            if estado.falha || resultado.timed_out() {
                estado.falha = true;
                self.condvar.notify_all();
                let mensagem = format!("{contexto}: tempo limite de 10 s esgotado na pausa");
                drop(estado);
                panic!("{mensagem}");
            }
        }
    }
}

#[derive(Clone)]
struct PausaInterna {
    iniciou: Arc<BarreiraPausa>,
    liberar: Arc<BarreiraPausa>,
}

#[derive(Clone)]
pub struct PausaEnvio {
    iniciou: Arc<BarreiraPausa>,
    liberar: Arc<BarreiraPausa>,
}

impl PausaEnvio {
    pub fn aguardar_inicio(&self) {
        self.iniciou.aguardar("aguardar_inicio");
    }

    pub fn liberar(&self) {
        self.liberar.aguardar("liberar");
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
    eventos: BTreeMap<String, Vec<String>>,
    pedidos_evento: u32,
    eventos_registrados: u32,
    perder_resposta_evento: u32,
    perder_resposta_evento_sem_registrar: u32,
    atraso_visibilidade_evento: u32,
    consultas_evento_visibilidade: BTreeMap<String, u32>,
    troca_evento: Option<TrocaEvento>,
    falhar_antes_evento: bool,
    rejeitar_proximo_evento: bool,
    pausas_evento: VecDeque<PausaInterna>,
    pausas_evento_post: VecDeque<(PausaInterna, bool)>,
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
        let iniciou = Arc::new(BarreiraPausa::new());
        let liberar = Arc::new(BarreiraPausa::new());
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

    pub fn perder_proxima_resposta_evento(&self) {
        self.estado.lock().expect("estado").perder_resposta_evento += 1;
    }

    pub fn perder_proxima_resposta_evento_sem_registrar(&self) {
        self.estado
            .lock()
            .expect("estado")
            .perder_resposta_evento_sem_registrar += 1;
    }

    pub fn atrasar_visibilidade_evento(&self, consultas: u32) {
        self.estado
            .lock()
            .expect("estado")
            .atraso_visibilidade_evento = consultas;
    }

    pub fn devolver_evento_trocado(&self, troca: TrocaEvento) {
        self.estado.lock().expect("estado").troca_evento = Some(troca);
    }

    pub fn limpar_evento_trocado(&self) {
        self.estado.lock().expect("estado").troca_evento = None;
    }

    pub fn pausar_proxima_consulta_evento(&self) -> PausaEnvio {
        let iniciou = Arc::new(BarreiraPausa::new());
        let liberar = Arc::new(BarreiraPausa::new());
        self.estado
            .lock()
            .expect("estado")
            .pausas_evento
            .push_back(PausaInterna {
                iniciou: Arc::clone(&iniciou),
                liberar: Arc::clone(&liberar),
            });
        PausaEnvio { iniciou, liberar }
    }

    pub fn pausar_proximo_registro_evento(&self) -> PausaEnvio {
        self.agendar_pausa_registro_evento(false)
    }

    pub fn pausar_proximo_registro_evento_com_rejeicao(&self) -> PausaEnvio {
        self.agendar_pausa_registro_evento(true)
    }

    fn agendar_pausa_registro_evento(&self, rejeitar: bool) -> PausaEnvio {
        let iniciou = Arc::new(BarreiraPausa::new());
        let liberar = Arc::new(BarreiraPausa::new());
        self.estado
            .lock()
            .expect("estado")
            .pausas_evento_post
            .push_back((
                PausaInterna {
                    iniciou: Arc::clone(&iniciou),
                    liberar: Arc::clone(&liberar),
                },
                rejeitar,
            ));
        PausaEnvio { iniciou, liberar }
    }

    pub fn falhar_proximo_evento_antes(&self) {
        self.estado.lock().expect("estado").falhar_antes_evento = true;
    }

    pub fn rejeitar_proximo_evento(&self) {
        self.estado.lock().expect("estado").rejeitar_proximo_evento = true;
    }

    pub fn pedidos_evento(&self) -> u32 {
        self.estado.lock().expect("estado").pedidos_evento
    }

    pub fn eventos_registrados(&self) -> u32 {
        self.estado.lock().expect("estado").eventos_registrados
    }

    pub fn eventos_da_chave(&self, chave: &str) -> Vec<String> {
        self.estado
            .lock()
            .expect("estado")
            .eventos
            .get(chave)
            .cloned()
            .unwrap_or_default()
    }

    pub fn consultas_evento(&self) -> usize {
        self.estado
            .lock()
            .expect("estado")
            .consultas
            .iter()
            .filter(|consulta| consulta.tipo == "evento")
            .count()
    }

    pub fn pausar_proximo_envio_depois_de_autorizar(&self) -> PausaEnvio {
        let iniciou = Arc::new(BarreiraPausa::new());
        let liberar = Arc::new(BarreiraPausa::new());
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

    fn tratar_registrar_evento(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        let corpo: serde_json::Value = serde_json::from_slice(&requisicao.corpo)
            .map_err(|erro| ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(erro.to_string())))?;
        let b64 = corpo
            .get("pedidoRegistroEventoXmlGZipB64")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(
                    "pedidoRegistroEventoXmlGZipB64 ausente".to_owned(),
                ))
            })?;
        let pedido = descomprimir_b64(b64)
            .map_err(|erro| ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(erro.to_string())))?;
        let chave = chave_do_pedido_evento(&pedido)?;
        let evento = montar_evento(&pedido, &chave)?;
        let mut estado = self.estado.lock().expect("estado");
        estado.pedidos_evento += 1;
        if estado.falhar_antes_evento {
            estado.falhar_antes_evento = false;
            return Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
                "https://exemplo.invalid".to_owned(),
            )));
        }
        if estado.rejeitar_proximo_evento {
            estado.rejeitar_proximo_evento = false;
            let corpo = serde_json::json!({
                "tipoAmbiente": 2,
                "erros": [{
                    "codigo": "E0001",
                    "descricao": "evento rejeitado sinteticamente",
                    "complemento": null
                }]
            })
            .to_string()
            .into_bytes();
            return Ok(resposta(422, corpo));
        }
        if estado.perder_resposta_evento_sem_registrar > 0 {
            estado.perder_resposta_evento_sem_registrar -= 1;
            return Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "resposta de evento perdida sem registro",
            )));
        }
        estado.eventos_registrados += 1;
        estado
            .eventos
            .entry(chave.clone())
            .or_default()
            .push(evento.clone());
        let perder = if estado.perder_resposta_evento > 0 {
            estado.perder_resposta_evento -= 1;
            true
        } else {
            false
        };
        let pausa = estado.pausas_evento_post.pop_front();
        let troca = estado.troca_evento;
        drop(estado);
        if let Some((pausa, rejeitar)) = pausa {
            pausa.iniciou.aguardar("registro de evento");
            pausa.liberar.aguardar("registro de evento");
            if rejeitar {
                let corpo = serde_json::json!({
                    "tipoAmbiente": 2,
                    "erros": [{
                        "codigo": "E0001",
                        "descricao": "evento rejeitado sinteticamente",
                        "complemento": null
                    }]
                })
                .to_string()
                .into_bytes();
                return Ok(resposta(422, corpo));
            }
        }
        if perder {
            return Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "resposta de evento perdida",
            )));
        }
        let resposta_evento = trocar_evento(evento, &chave, troca);
        let corpo = serde_json::json!({
            "tipoAmbiente": 2,
            "eventoXmlGZipB64": carimbar::nfse::comprimir_b64(&resposta_evento).expect("comprime")
        })
        .to_string()
        .into_bytes();
        Ok(resposta(201, corpo))
    }

    fn tratar_consulta_evento(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        let chave = requisicao
            .url
            .split("/nfse/")
            .nth(1)
            .and_then(|resto| resto.split("/eventos").next())
            .unwrap_or_default()
            .to_owned();
        let pausa = self
            .estado
            .lock()
            .expect("estado")
            .pausas_evento
            .pop_front();
        if let Some(pausa) = pausa {
            pausa.iniciou.aguardar("consulta de evento");
            pausa.liberar.aguardar("consulta de evento");
        }
        let mut estado = self.estado.lock().expect("estado");
        let atraso = estado.atraso_visibilidade_evento;
        let contador = estado
            .consultas_evento_visibilidade
            .entry(chave.clone())
            .or_insert(0);
        *contador += 1;
        let visivel = *contador > atraso;
        let evento = if visivel {
            estado
                .eventos
                .get(&chave)
                .and_then(|lista| lista.last())
                .cloned()
        } else {
            None
        };
        let Some(evento) = evento else {
            let corpo = estado.corpo_404.clone();
            estado.consultas.push(RegistroConsulta {
                tipo: "evento".to_owned(),
                alvo: chave,
                resultado: "404".to_owned(),
            });
            return Ok(resposta(404, corpo));
        };
        let evento = trocar_evento(evento, &chave, estado.troca_evento);
        estado.consultas.push(RegistroConsulta {
            tipo: "evento".to_owned(),
            alvo: chave.clone(),
            resultado: "200".to_owned(),
        });
        let corpo = serde_json::json!({
            "tipoAmbiente": 2,
            "eventos": [{
                "chaveAcesso": chave,
                "tipoEvento": 101101,
                "numeroSequencial": 1,
                "arquivoXml": evento
            }]
        })
        .to_string()
        .into_bytes();
        Ok(resposta(200, corpo))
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
            pausa.iniciou.aguardar("envio de NFS-e");
            pausa.liberar.aguardar("envio de NFS-e");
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
            pausa.iniciou.aguardar("resposta de NFS-e");
            pausa.liberar.aguardar("resposta de NFS-e");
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
        if requisicao.metodo == Metodo::Post && requisicao.url.contains("/eventos") {
            return self.tratar_registrar_evento(requisicao);
        }
        if requisicao.metodo == Metodo::Post && requisicao.url.ends_with("/nfse") {
            return self.tratar_envio(requisicao);
        }
        if requisicao.metodo == Metodo::Get && requisicao.url.contains("/eventos/") {
            return self.tratar_consulta_evento(requisicao);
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

fn chave_do_pedido_evento(xml: &str) -> Result<String, ErroEnvio> {
    let documento = Documento::parse(xml.as_bytes()).map_err(|erro| {
        ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(format!(
            "evento inválido: {erro}"
        )))
    })?;
    let inf = documento
        .raiz()
        .primeiro_filho("infPedReg")
        .ok_or_else(|| {
            ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("infPedReg ausente".to_owned()))
        })?;
    inf.primeiro_filho("chNFSe")
        .map(|elemento| elemento.texto().trim().to_owned())
        .filter(|chave| !chave.is_empty())
        .ok_or_else(|| {
            ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("chNFSe ausente".to_owned()))
        })
}

fn trocar_evento(evento: String, chave: &str, troca: Option<TrocaEvento>) -> String {
    match troca {
        None => evento,
        Some(TrocaEvento::OutraChave) => {
            let alternativa = chave_alternativa(chave);
            evento
                .replacen(
                    &format!("EVT{chave}101101"),
                    &format!("EVT{alternativa}101101"),
                    1,
                )
                .replacen(
                    &format!("<chNFSe>{chave}</chNFSe>"),
                    &format!("<chNFSe>{alternativa}</chNFSe>"),
                    1,
                )
        }
        Some(TrocaEvento::OutroAutor) => {
            if evento.contains("<CNPJAutor>") {
                trocar_conteudo_tag(&evento, "CNPJAutor", CNPJ_OUTRO)
            } else {
                trocar_conteudo_tag(&evento, "CPFAutor", CNPJ_OUTRO)
            }
        }
        Some(TrocaEvento::OutroAmbiente) => {
            let atual = if evento.contains("<tpAmb>2</tpAmb>") {
                "2"
            } else {
                "1"
            };
            let outro = if atual == "2" { "1" } else { "2" };
            trocar_conteudo_tag(&evento, "tpAmb", outro)
        }
    }
}

fn montar_evento(pedido: &str, chave: &str) -> Result<String, ErroEnvio> {
    let documento = Documento::parse(pedido.as_bytes()).map_err(|erro| {
        ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(format!(
            "evento inválido: {erro}"
        )))
    })?;
    let inf = documento
        .raiz()
        .primeiro_filho("infPedReg")
        .ok_or_else(|| {
            ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("infPedReg ausente".to_owned()))
        })?;
    let tp_amb = inf
        .primeiro_filho("tpAmb")
        .map(|elemento| elemento.texto().trim().to_owned())
        .filter(|texto| !texto.is_empty())
        .unwrap_or_else(|| "2".to_owned());
    let inicio = pedido.find("<infPedReg").ok_or_else(|| {
        ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo("infPedReg ilegível".to_owned()))
    })?;
    let fim = pedido[inicio..]
        .find("</infPedReg>")
        .map(|posicao| inicio + posicao + "</infPedReg>".len())
        .ok_or_else(|| {
            ErroEnvio::AntesDoEnvio(ErroTransporte::Protocolo(
                "fim de infPedReg ausente".to_owned(),
            ))
        })?;
    let inf_xml = &pedido[inicio..fim];
    Ok(format!(
        "<evento xmlns=\"{NS_NFSE}\" versao=\"1.01\"><infEvento Id=\"EVT{chave}101101001\"><verAplic>simulador</verAplic><ambGer>{tp_amb}</ambGer><nSeqEvento>1</nSeqEvento><dhProc>2026-11-08T11:00:01-03:00</dhProc><nDFSe>1</nDFSe><pedRegEvento versao=\"1.01\">{inf_xml}</pedRegEvento></infEvento></evento>"
    ))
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
