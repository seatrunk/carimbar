//! Testes da fachada NF-e com PKI sintética e transporte replay.

#![cfg(feature = "nfe-sha1")]

use carimbar::cert::CertificadoA1;
use carimbar::dsig::{ErroDsig, NS_DSIG, PerfilAssinatura, Signer, verificar_com_perfil};
use carimbar::endpoints::Uf;
use carimbar::nfe::{
    Destinatario, Emitente, Endereco, EventoCancelamento, EventoCce, IbsCbsItem, Inutilizacao,
    Item, NotaFiscal, Pagamento, TotalIbsCbs,
};
use carimbar::nfse::Executor;
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::xml::{Documento, No};
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, Journal, KillSwitch, KillSwitchFixo, ResultadoNfe,
};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Condvar, Mutex};

const CNPJ: &str = "00000001000136";
const CHAVE_EVENTO: &str = "35261100000001000136550010000000001123456780";
const RECIBO: &str = "351000000000001";
const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [5; 32];

fn diretorio() -> PathBuf {
    static SEQUENCIA: AtomicUsize = AtomicUsize::new(0);
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let dir = std::env::temp_dir().join(format!(
        "carimbar-nfe-{}-{sequencia}-{unico}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("diretório");
    dir
}

fn openssl(args: &[&str]) {
    let saida = Command::new("openssl")
        .args(args)
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn pfx(dir: &Path) -> Vec<u8> {
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx = dir.join("a1.p12");
    openssl(&[
        "req",
        "-x509",
        "-nodes",
        "-sha256",
        "-days",
        "3650",
        "-newkey",
        "rsa:2048",
        "-keyout",
        chave.to_str().expect("utf8"),
        "-out",
        cert.to_str().expect("utf8"),
        "-subj",
        "/CN=EMPRESA SINTETICA NFE",
        "-addext",
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
    ]);
    openssl(&[
        "pkcs12",
        "-export",
        "-in",
        cert.to_str().expect("utf8"),
        "-inkey",
        chave.to_str().expect("utf8"),
        "-out",
        pfx.to_str().expect("utf8"),
        "-passout",
        "env:CARIMBAR_SENHA_TESTE",
    ]);
    std::fs::read(pfx).expect("pfx")
}

fn cofre_com_a1(dir: &Path, empresa: &Cnpj) -> Cofre {
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let a1 = pfx(dir);
    cofre.importar(empresa, "a1", &a1, SENHA).expect("A1");
    cofre
}

fn endereco() -> Endereco {
    Endereco {
        logradouro: "Rua A".to_owned(),
        numero: "1".to_owned(),
        complemento: None,
        bairro: "Centro".to_owned(),
        codigo_municipio: "3550308".to_owned(),
        municipio: "Sao Paulo".to_owned(),
        uf: Uf::SaoPaulo,
        cep: "01001000".to_owned(),
    }
}

fn nota() -> NotaFiscal {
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
        ver_proc: "carimbar-0.0.2".to_owned(),
        dh_cont: None,
        x_just: None,
        emitente: Emitente {
            cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
            nome: "Empresa Sintetica".to_owned(),
            fantasia: None,
            endereco: endereco(),
            ie: "123456789".to_owned(),
            crt: 3,
        },
        destinatario: Some(Destinatario {
            inscricao: "12345678000195".to_owned(),
            nome: "Cliente Sintetico".to_owned(),
            endereco: endereco(),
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

struct ExecutorFalso {
    respostas: Mutex<VecDeque<Result<Resposta, ErroEnvio>>>,
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorFalso {
    fn com(respostas: Vec<Resposta>) -> Self {
        Self::com_resultados(respostas.into_iter().map(Ok).collect())
    }
    fn com_resultados(respostas: Vec<Result<Resposta, ErroEnvio>>) -> Self {
        Self {
            respostas: Mutex::new(respostas.into()),
            pedidos: Mutex::new(Vec::new()),
        }
    }
    fn pedidos(&self) -> Vec<Requisicao> {
        self.pedidos.lock().expect("pedidos").clone()
    }
}

impl Executor for ExecutorFalso {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos
            .lock()
            .expect("pedidos")
            .push(requisicao.clone());
        self.respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .expect("resposta")
    }
}

fn motivo_protocolo(cstat: &str) -> &'static str {
    match cstat {
        "100" => "Autorizado o uso da NF-e",
        "150" => "Autorizado o uso da NF-e fora de prazo",
        "110" => "Uso Denegado",
        "301" => "Uso Denegado: irregularidade fiscal do emitente",
        "302" => "Uso Denegado: irregularidade fiscal do destinatario",
        _ => "Rejeicao do protocolo",
    }
}

fn protocolo_teste_xml_com(
    chave: Option<&str>,
    cstat: Option<&str>,
    numero: &str,
    motivo: &str,
) -> String {
    let chnfe = match chave {
        Some(chave) => format!("<chNFe>{chave}</chNFe>"),
        None => String::new(),
    };
    let cstat = match cstat {
        Some(cstat) => format!("<cStat>{cstat}</cStat>"),
        None => String::new(),
    };
    format!(
        r#"<protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><verAplic>teste</verAplic>{chnfe}<dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><nProt>{numero}</nProt><digVal>AAAA</digVal>{cstat}<xMotivo>{motivo}</xMotivo></infProt></protNFe>"#
    )
}

fn protocolo_teste_xml(protocolo: (Option<&str>, &str, &str)) -> String {
    let (chave, cstat, numero) = protocolo;
    protocolo_teste_xml_com(chave, Some(cstat), numero, motivo_protocolo(cstat))
}

fn resposta_lote_com_protocolo(
    cstat_externo: &str,
    motivo_externo: &str,
    protocolo: &str,
) -> Resposta {
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat_externo}</cStat><xMotivo>{motivo_externo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retEnviNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_recibo_com_protocolo(
    cstat_externo: &str,
    motivo_externo: &str,
    protocolo: &str,
) -> Resposta {
    let corpo = format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>{RECIBO}</nRec><cStat>{cstat_externo}</cStat><xMotivo>{motivo_externo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsReciNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_consulta_com_protocolo(
    cstat_externo: &str,
    motivo_externo: &str,
    protocolo: &str,
) -> Resposta {
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat_externo}</cStat><xMotivo>{motivo_externo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsSitNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_autorizacao_com(protocolo: Option<(Option<&str>, &str, &str)>) -> Resposta {
    let protocolo = protocolo.map(protocolo_teste_xml).unwrap_or_default();
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>104</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retEnviNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_autorizacao(chave: &str, cstat_protocolo: &str) -> Resposta {
    resposta_autorizacao_com(Some((Some(chave), cstat_protocolo, "135260000000001")))
}

fn resposta_lote_cstat(cstat: &str, motivo: &str) -> Resposta {
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto></retEnviNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn motivo_consulta(cstat: &str) -> &'static str {
    match cstat {
        "100" => "Autorizado o uso da NF-e",
        "108" => "Servico Paralisado Momentaneamente",
        "110" => "Uso Denegado",
        "217" => "NF-e nao consta na base de dados da SEFAZ",
        "302" => "Uso Denegado: irregularidade fiscal do destinatario",
        _ => "Situacao da NF-e consultada",
    }
}

fn resposta_consulta_campos(
    cstat: &str,
    motivo: &str,
    ambiente: &str,
    chave_externa: Option<&str>,
    protocolo: &str,
    extras: &str,
) -> Resposta {
    let chave_externa = chave_externa
        .map(|chave| format!("<chNFe>{chave}</chNFe>"))
        .unwrap_or_default();
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>{ambiente}</tpAmb><verAplic>teste</verAplic>{chave_externa}<cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}{extras}</retConsSitNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_consulta_com(cstat: &str, protocolo: Option<(Option<&str>, &str, &str)>) -> Resposta {
    let protocolo = protocolo.map(protocolo_teste_xml).unwrap_or_default();
    let motivo = motivo_consulta(cstat);
    resposta_consulta_campos(cstat, motivo, "2", None, &protocolo, "")
}

fn resposta_consulta(cstat: &str, chave: &str, cstat_protocolo: Option<&str>) -> Resposta {
    resposta_consulta_com(
        cstat,
        cstat_protocolo.map(|cstat_protocolo| (Some(chave), cstat_protocolo, "135260000000001")),
    )
}

fn resposta_consulta_prot_sem_inf_prot(cstat: &str) -> Resposta {
    let motivo = motivo_consulta(cstat);
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"/></retConsSitNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_consulta_prot_sem_cstat(cstat: &str, chave: &str, numero: &str) -> Resposta {
    let motivo = motivo_consulta(cstat);
    let protocolo = protocolo_teste_xml_com(Some(chave), None, numero, "Cancelamento da NF-e");
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsSitNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_lote_recibo() -> Resposta {
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>103</cStat><xMotivo>Lote recebido com sucesso</xMotivo><cUF>35</cUF><infRec><nRec>{}</nRec><tMed>1</tMed></infRec></retEnviNFe>"#,
        RECIBO
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_consulta_recibo(cstat: &str) -> Resposta {
    let corpo = format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>{}</nRec><cStat>{cstat}</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto></retConsReciNFe>"#,
        RECIBO
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_recibo_com(protocolo: Option<(Option<&str>, &str, &str)>) -> Resposta {
    let protocolo = protocolo.map(protocolo_teste_xml).unwrap_or_default();
    let corpo = format!(
        r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><nRec>{RECIBO}</nRec><cStat>104</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsReciNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_recibo_autorizado(chave: &str) -> Resposta {
    resposta_recibo_com(Some((Some(chave), "100", "135260000000001")))
}

fn operacao_enviada(journal: &mut Journal, chave: &str, xml: &str) -> i64 {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    journal.garantir_empresa(&empresa).expect("empresa");
    let hash = carimbar::hash_conteudo(xml);
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave,
            &hash,
            xml,
        )
        .expect("operação");
    let reivindicado = journal.reivindicar_envio(operacao.id, xml);
    assert!(reivindicado.expect("reivindica"));
    operacao.id
}

#[test]
fn fluxo_nfe_prepara_assina_envia_e_persiste() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let resposta = resposta_autorizacao(chave.as_str(), "100");
    let executor = ExecutorFalso::com(vec![resposta]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let preparada = emissor
        .preparar_nfe_xml(&nota.para_xml().expect("XML"))
        .expect("prepara");
    let resultado = emissor.confirmar_nfe(preparada.id()).expect("confirma");
    let ResultadoNfe::Autorizada {
        chave: retorno,
        xml,
        ..
    } = resultado
    else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(retorno.as_str(), chave.as_str());
    assert!(xml.contains("<nfeProc"));
    assert!(xml.contains("<protNFe"));
    let pedido = &executor.pedidos()[0];
    assert!(pedido.url.to_ascii_lowercase().contains("nfeautorizacao4"));
    let corpo = String::from_utf8_lossy(&pedido.corpo);
    assert!(corpo.contains("Signature"));
    let estado = emissor.journal().operacao(preparada.id()).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Autorizada);
}

#[test]
fn numeracao_reserva_de_forma_atomica() {
    let journal = Journal::em_memoria().expect("journal");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    journal.garantir_empresa(&empresa).expect("empresa");
    assert_eq!(
        journal
            .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 1)
            .expect("1"),
        1
    );
    assert_eq!(
        journal
            .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 1)
            .expect("2"),
        2
    );
    assert_eq!(
        journal
            .reservar_numero_nfe(&empresa, TpAmb::Homologacao, 2)
            .expect("série 2"),
        1
    );
}

#[test]
fn lote_104_com_protocolo_denegado_grava_denegada() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let resposta = resposta_autorizacao(chave.as_str(), "110");
    let executor = ExecutorFalso::com(vec![resposta]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();
    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    let (operacao, retorno, protocolo, codigo, motivo) = match &resultado {
        ResultadoNfe::Denegada {
            operacao,
            chave,
            protocolo,
            codigo,
            motivo,
        } => (operacao, chave, protocolo, codigo, motivo),
        outro => panic!("esperava denegação: {outro:?}"),
    };
    assert_eq!(*operacao, id);
    assert_eq!(retorno.as_str(), chave.as_str());
    assert_eq!(protocolo.as_deref(), Some("135260000000001"));
    assert_eq!(codigo, "110");
    assert_eq!(motivo, motivo_protocolo("110"));
    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Denegada);
    assert_eq!(estado.estado.as_str(), "denegada");
    assert_eq!(estado.chave_nfse.as_deref(), Some(chave.as_str()));
    assert_eq!(estado.protocolo.as_deref(), Some("135260000000001"));
}

#[test]
fn lote_denegada_bloqueia_confirmar_e_reconciliar() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let resposta = resposta_autorizacao(chave.as_str(), "110");
    let executor = ExecutorFalso::com(vec![resposta]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();
    let denegada = emissor.confirmar_nfe(id).expect("confirma");
    assert!(matches!(denegada, ResultadoNfe::Denegada { .. }));

    let repetida = emissor.confirmar_nfe(id).expect("confirma de novo");
    let (codigo, motivo) = match &repetida {
        ResultadoNfe::Denegada { codigo, motivo, .. } => (codigo, motivo),
        outro => panic!("denegada é terminal: {outro:?}"),
    };
    assert_eq!(codigo, "110");
    assert_eq!(motivo, motivo_protocolo("110"));

    let reconciliada = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(reconciliada, ResultadoNfe::Denegada { .. }));
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::Denegada);
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn lote_reconciliar_217_libera_reenvio() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![
        resposta_consulta("217", chave.as_str(), None),
        resposta_autorizacao(chave.as_str(), "100"),
    ];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::NaoEncontrada { .. }));
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::NaoEncontrada);

    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 2);
    let url = pedidos[1].url.to_ascii_lowercase();
    assert!(url.contains("nfeautorizacao4"));
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::Autorizada);
}

#[test]
fn lote_reconciliar_108_nao_libera_reenvio() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![
        resposta_consulta("108", chave.as_str(), None),
        resposta_consulta("108", chave.as_str(), None),
    ];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let detalhe = match &resultado {
        ResultadoNfe::Desconhecida { detalhe, .. } => detalhe,
        outro => panic!("108 grava desconhecida: {outro:?}"),
    };
    assert!(detalhe.contains("108"));
    assert!(detalhe.contains("Servico Paralisado"));
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::Desconhecida);

    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::Desconhecida);

    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 2);
    let mut urls = Vec::new();
    for pedido in &pedidos {
        urls.push(pedido.url.to_ascii_lowercase());
    }
    assert!(!urls.iter().any(|url| url.contains("nfeautorizacao4")));
}

#[test]
fn lote_reconciliar_100_grava_nfeproc() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![resposta_consulta("100", chave.as_str(), Some("100"))];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let (retorno, autorizado) = match &resultado {
        ResultadoNfe::Autorizada { chave, xml, .. } => (chave, xml),
        outro => panic!("100 autoriza: {outro:?}"),
    };
    assert_eq!(retorno.as_str(), chave.as_str());
    assert!(autorizado.contains("<nfeProc"));
    assert!(autorizado.contains("<NFe"));
    assert!(autorizado.contains("<protNFe"));

    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Autorizada);
    assert_eq!(estado.chave_nfse.as_deref(), Some(chave.as_str()));
    assert_eq!(estado.protocolo.as_deref(), Some("135260000000001"));
    let persistido = estado.xml_retorno.expect("XML autorizado");
    assert!(persistido.contains("<nfeProc"));
    assert!(persistido.contains("<protNFe"));
}

fn nfe_proc_autorizado() -> String {
    let chave = carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000000112345678")
        .expect("chave");
    format!(
        r#"<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe versao="4.00" Id="NFe{}"><ide><cUF>35</cUF><natOp>Venda</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><enderEmit><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF><CEP>01001000</CEP></enderEmit><IE>123456789</IE></emit><det nItem="1"><prod><cProd>1</cProd><xProd>Produto</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom><vUnCom>10.0000000000</vUnCom><vProd>10.00</vProd></prod><imposto></imposto></det><total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc><vIPI>0.00</vIPI><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS><vNF>10.00</vNF></ICMSTot></total><transp><modFrete>9</modFrete></transp><pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag></infNFe></NFe><protNFe versao="4.00"><infProt><chNFe>{}</chNFe><nProt>135</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></nfeProc>"#,
        chave, chave
    )
}

#[test]
fn gera_danfe_de_operacao_autorizada_no_journal() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let xml = nfe_proc_autorizado();
    let chave = carimbar::types::ChaveAcesso::com_dv("3526110000000100013655001000000000112345678")
        .expect("chave");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave.as_str(),
            &carimbar::hash_conteudo(&xml),
            &xml,
        )
        .expect("operação");
    journal
        .marcar_autorizada(operacao.id, chave.as_str(), &xml, Some("135"))
        .expect("autorizada");
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let executor = ExecutorFalso::com(vec![]);
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let pdf = emissor.gerar_danfe_nfe(operacao.id).expect("DANFE");
    assert!(pdf.starts_with(b"%PDF"));
}

#[test]
fn recibo_com_lote_656_grava_desconhecida() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let respostas = vec![
        resposta_lote_recibo(),
        resposta_consulta_recibo("656"),
        resposta_consulta("108", chave.as_str(), None),
    ];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();

    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    let detalhe = match &resultado {
        ResultadoNfe::Desconhecida { detalhe, .. } => detalhe,
        outro => panic!("656 não é rejeição terminal: {outro:?}"),
    };
    assert!(detalhe.contains("656"));
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::Desconhecida);

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 3);
    assert!(
        pedidos[2]
            .url
            .to_ascii_lowercase()
            .contains("nfeconsultaprotocolo4")
    );
    let estado = emissor.journal().operacao(id).expect("op").estado;
    assert_eq!(estado, EstadoOperacao::Desconhecida);
}

#[test]
fn recibo_com_erro_de_transporte_preserva_o_numero() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let respostas = vec![
        Ok(resposta_lote_recibo()),
        Err(ErroEnvio::ResultadoDesconhecido(
            carimbar::transport::ErroTransporte::Timeout("leitura"),
        )),
        Ok(resposta_consulta("108", chave.as_str(), None)),
    ];
    let executor = ExecutorFalso::com_resultados(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();

    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    let recibo = match &resultado {
        ResultadoNfe::Recibo { recibo, .. } => recibo,
        outro => panic!("falha de transporte preserva o recibo: {outro:?}"),
    };
    assert_eq!(recibo, RECIBO);
    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Desconhecida);
    assert!(
        estado.erro.as_deref().unwrap_or_default().contains(RECIBO),
        "detalhe sem recibo: {:?}",
        estado.erro
    );

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
    assert_eq!(executor.pedidos().len(), 3);
}

#[test]
fn reconciliar_150_grava_nfeproc() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![resposta_consulta("150", chave.as_str(), Some("150"))];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let autorizado = match &resultado {
        ResultadoNfe::Autorizada { xml, .. } => xml,
        outro => panic!("150 autoriza: {outro:?}"),
    };
    assert!(autorizado.contains("<nfeProc"));
    assert!(autorizado.contains("<protNFe"));
    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Autorizada);
    assert_eq!(estado.protocolo.as_deref(), Some("135260000000001"));
}

#[test]
fn reconciliar_135_grava_cancelada() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![resposta_consulta("135", chave.as_str(), None)];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let operacao = match &resultado {
        ResultadoNfe::Cancelada { operacao, .. } => operacao,
        outro => panic!("135 cancela: {outro:?}"),
    };
    assert_eq!(*operacao, id);
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Cancelada
    );
}

#[test]
fn reconciliar_155_grava_cancelada() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![resposta_consulta("155", chave.as_str(), None)];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let operacao = match &resultado {
        ResultadoNfe::Cancelada { operacao, .. } => operacao,
        outro => panic!("155 cancela: {outro:?}"),
    };
    assert_eq!(*operacao, id);
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Cancelada
    );
}

#[test]
fn reconciliar_302_grava_denegada() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let respostas = vec![resposta_consulta("302", chave.as_str(), Some("302"))];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let (retorno, codigo, motivo) = match &resultado {
        ResultadoNfe::Denegada {
            chave,
            codigo,
            motivo,
            ..
        } => (chave, codigo, motivo),
        outro => panic!("302 denega: {outro:?}"),
    };
    assert_eq!(retorno.as_str(), chave.as_str());
    assert_eq!(codigo, "302");
    assert_eq!(motivo, motivo_protocolo("302"));
    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Denegada);
    assert_eq!(estado.chave_nfse.as_deref(), Some(chave.as_str()));
    assert_eq!(estado.protocolo.as_deref(), Some("135260000000001"));
}

#[test]
fn consulta_302_devolve_denegada() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let respostas = vec![resposta_consulta("302", chave.as_str(), Some("302"))];
    let executor = ExecutorFalso::com(respostas);
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let consulta = emissor.consultar_nfe(&chave).expect("consulta devolve Ok");
    assert_eq!(consulta.chave_pedida, chave.as_str());
    assert_eq!(consulta.chave_recebida.as_deref(), Some(chave.as_str()));
    assert_eq!(consulta.codigo, "302");
    assert_eq!(consulta.motivo, motivo_protocolo("302"));
    assert_eq!(consulta.estado.as_str(), "denegada");
    let protocolo = consulta.protocolo.expect("protocolo da denegação");
    assert_eq!(protocolo.chave, chave.as_str());
    assert_eq!(protocolo.numero, "135260000000001");
    assert!(
        executor.pedidos()[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeconsultaprotocolo4")
    );
}

#[test]
fn emissor_recibo_104_autoriza() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let respostas = vec![
        resposta_lote_recibo(),
        resposta_recibo_autorizado(chave.as_str()),
    ];
    let executor = ExecutorFalso::com(respostas);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();

    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    let autorizado = match &resultado {
        ResultadoNfe::Autorizada {
            chave: retorno,
            xml,
            ..
        } => {
            assert_eq!(retorno.as_str(), chave.as_str());
            xml
        }
        outro => panic!("recibo com lote 104 autoriza: {outro:?}"),
    };
    assert!(autorizado.contains("<nfeProc"));
    assert!(autorizado.contains("<protNFe"));

    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Autorizada);
    assert_eq!(estado.chave_nfse.as_deref(), Some(chave.as_str()));
    assert_eq!(estado.protocolo.as_deref(), Some("135260000000001"));
    let persistido = estado.xml_retorno.expect("XML autorizado");
    assert!(persistido.contains("<nfeProc"));
    assert!(persistido.contains("<NFe"));
    assert!(persistido.contains("<protNFe"));

    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 2);
    assert!(
        pedidos[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeautorizacao4")
    );
    assert!(
        pedidos[1]
            .url
            .to_ascii_lowercase()
            .contains("retautorizacao")
    );
}

#[test]
fn confirmar_nfe_recusa_assinatura_de_outro_certificado() {
    let dir_emissor = diretorio();
    let dir_outro = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir_emissor, &empresa);
    let pfx_outro = pfx(&dir_outro);
    let certificado = CertificadoA1::abrir(&pfx_outro, SENHA, &empresa).expect("A1 de outro");
    let xml = nota().para_xml_assinado(&certificado).expect("assina NF-e");
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara NF-e");
    let erro = emissor
        .confirmar_nfe(preparada.id())
        .expect_err("certificado de outro A1 deve ser recusado");
    assert!(matches!(
        erro,
        carimbar::ErroEmissor::CertificadoDeOutraEmpresa
    ));
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("op")
            .estado,
        EstadoOperacao::Preparada
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn confirmar_nfe_recupera_estado_apos_corrida_na_reivindicacao() {
    for (nome, estado, erro) in [
        ("autorizada", "autorizada", None),
        ("rejeitada", "rejeitada", Some("539: rejeitada")),
    ] {
        let dir = diretorio();
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        let cofre = cofre_com_a1(&dir, &empresa);
        let caminho = dir.join(format!("journal-{nome}.db"));
        let _ = std::fs::remove_file(&caminho);
        let journal = Journal::abrir(&caminho).expect("journal");
        let executor = ExecutorFalso::com(vec![]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_nfe_xml(&nota().para_xml().expect("XML da NF-e"))
            .expect("prepara NF-e");
        let id = preparada.id();
        let atualizacao = match erro {
            Some(erro) => format!("estado = '{estado}', erro = '{erro}'"),
            None => format!("estado = '{estado}', xml_retorno = '<nfeProc/>'"),
        };
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(&format!(
            "CREATE TRIGGER corrida BEFORE UPDATE OF estado ON operacoes
             WHEN NEW.estado = 'enviada'
             BEGIN
               UPDATE operacoes SET {atualizacao} WHERE id = OLD.id;
               SELECT RAISE(IGNORE);
             END;"
        ))
        .expect("trigger de corrida");
        drop(conn);
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        match erro {
            Some(erro) => match resultado {
                ResultadoNfe::Rejeitada {
                    operacao, motivo, ..
                } => {
                    assert_eq!(operacao, id);
                    assert_eq!(motivo, erro);
                }
                outro => panic!("esperava rejeição recuperada: {outro:?}"),
            },
            None => match resultado {
                ResultadoNfe::Autorizada { operacao, xml, .. } => {
                    assert_eq!(operacao, id);
                    assert_eq!(xml, "<nfeProc/>");
                }
                outro => panic!("esperava autorização recuperada: {outro:?}"),
            },
        }
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado.as_str(),
            estado
        );
        assert!(executor.pedidos().is_empty());
    }
}

#[test]
fn lote_e_recibo_104_exigem_identidade_de_chave_e_seguem_tabela_do_protocolo() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let original = nota();
    let chave = original.chave().expect("chave");
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_protocolo = "135260000000001";
    let numero_protocolo_b = "999999999999999";
    for via_recibo in [false, true] {
        for (cstat_protocolo, esperado) in [
            ("100", EstadoOperacao::Autorizada),
            ("150", EstadoOperacao::Autorizada),
            ("110", EstadoOperacao::Denegada),
            ("301", EstadoOperacao::Denegada),
            ("302", EstadoOperacao::Denegada),
            ("225", EstadoOperacao::Rejeitada),
        ] {
            let mut cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            cofre
                .importar(&empresa, "a1", &pfx_bytes, SENHA)
                .expect("A1");
            let journal = Journal::em_memoria().expect("journal");
            let nota = nota();
            let chave = nota.chave().expect("chave");
            let xml = nota.para_xml().expect("XML");
            let protocolo = Some((Some(chave.as_str()), cstat_protocolo, numero_protocolo));
            let respostas = if via_recibo {
                vec![resposta_lote_recibo(), resposta_recibo_com(protocolo)]
            } else {
                vec![resposta_autorizacao_com(protocolo)]
            };
            let executor = ExecutorFalso::com(respostas);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
            let id = preparada.id();
            let resultado = emissor.confirmar_nfe(id).expect("confirma");
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado, esperado,
                "via_recibo={via_recibo} cStat={cstat_protocolo}"
            );
            match esperado {
                EstadoOperacao::Autorizada => {
                    let ResultadoNfe::Autorizada {
                        chave: retorno,
                        xml: retorno_xml,
                        ..
                    } = resultado
                    else {
                        panic!("esperava autorização: {resultado:?}");
                    };
                    assert_eq!(retorno.as_str(), chave.as_str());
                    assert!(retorno_xml.contains(numero_protocolo));
                    assert_eq!(operacao.chave_nfse.as_deref(), Some(chave.as_str()));
                    assert_eq!(operacao.protocolo.as_deref(), Some(numero_protocolo));
                }
                EstadoOperacao::Denegada => {
                    let ResultadoNfe::Denegada {
                        chave: retorno,
                        codigo,
                        motivo,
                        ..
                    } = resultado
                    else {
                        panic!("esperava denegação: {resultado:?}");
                    };
                    assert_eq!(retorno.as_str(), chave.as_str());
                    assert_eq!(codigo, cstat_protocolo);
                    assert_eq!(motivo, motivo_protocolo(cstat_protocolo));
                    assert_eq!(operacao.chave_nfse.as_deref(), Some(chave.as_str()));
                    assert_eq!(operacao.protocolo.as_deref(), Some(numero_protocolo));
                }
                EstadoOperacao::Rejeitada => {
                    let ResultadoNfe::Rejeitada { codigo, motivo, .. } = resultado else {
                        panic!("esperava rejeição: {resultado:?}");
                    };
                    assert_eq!(codigo, cstat_protocolo);
                    assert_eq!(motivo, motivo_protocolo(cstat_protocolo));
                }
                outro => panic!("estado inesperado: {outro:?}"),
            }
        }
    }
    for via_recibo in [false, true] {
        for (rotulo, protocolo) in [
            ("sem_protocolo", None),
            ("sem_chave", Some((None, "100", numero_protocolo))),
            ("chave_vazia", Some((Some(""), "100", numero_protocolo))),
            (
                "chave_outra_autorizacao",
                Some((Some(chave_b.as_str()), "100", numero_protocolo_b)),
            ),
            ("sem_chave_denegacao", Some((None, "302", numero_protocolo))),
            (
                "chave_vazia_denegacao",
                Some((Some(""), "302", numero_protocolo)),
            ),
            (
                "chave_outra_denegacao",
                Some((Some(chave_b.as_str()), "302", numero_protocolo_b)),
            ),
            ("sem_chave_rejeicao", Some((None, "225", numero_protocolo))),
            (
                "chave_vazia_rejeicao",
                Some((Some(""), "225", numero_protocolo)),
            ),
            (
                "chave_outra_rejeicao",
                Some((Some(chave_b.as_str()), "225", numero_protocolo_b)),
            ),
        ] {
            let mut cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            cofre
                .importar(&empresa, "a1", &pfx_bytes, SENHA)
                .expect("A1");
            let journal = Journal::em_memoria().expect("journal");
            let respostas = if via_recibo {
                vec![resposta_lote_recibo(), resposta_recibo_com(protocolo)]
            } else {
                vec![resposta_autorizacao_com(protocolo)]
            };
            let executor = ExecutorFalso::com(respostas);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
            let id = preparada.id();
            let resultado = emissor.confirmar_nfe(id);
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "via_recibo={via_recibo} {rotulo}"
            );
            if protocolo.is_none() {
                assert!(
                    resultado.is_err(),
                    "via_recibo={via_recibo} {rotulo} deveria falhar"
                );
            } else {
                assert!(
                    matches!(resultado, Ok(ResultadoNfe::Desconhecida { .. })),
                    "via_recibo={via_recibo} {rotulo}: {resultado:?}"
                );
            }
            assert_eq!(operacao.chave_operacao.as_str(), chave.as_str());
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            let colunas = [
                operacao.chave_operacao.as_str(),
                operacao.xml_preparado.as_str(),
                operacao.xml_enviado.as_deref().unwrap_or_default(),
                operacao.xml_retorno.as_deref().unwrap_or_default(),
                operacao.chave_nfse.as_deref().unwrap_or_default(),
                operacao.protocolo.as_deref().unwrap_or_default(),
                operacao.erro.as_deref().unwrap_or_default(),
            ];
            for coluna in colunas {
                assert!(
                    !coluna.contains(chave_b.as_str()),
                    "via_recibo={via_recibo} {rotulo}: coluna contém chave B"
                );
                assert!(
                    !coluna.contains(numero_protocolo),
                    "via_recibo={via_recibo} {rotulo}: coluna contém protocolo B"
                );
                assert!(
                    !coluna.contains(numero_protocolo_b),
                    "via_recibo={via_recibo} {rotulo}: coluna contém protocolo B"
                );
            }
        }
    }
}

#[test]
fn lote_e_recibo_com_225_externo_e_protocolo_de_outra_nota_gravam_desconhecida() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let original = nota();
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_b = "999999999999999";
    let motivo_b = format!("Protocolo {numero_b} da NF-e {chave_b}");
    for via_recibo in [false, true] {
        for (rotulo, chave_protocolo) in [
            ("ausente", None),
            ("vazia", Some("")),
            ("outra", Some(chave_b.as_str())),
        ] {
            let mut cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            cofre
                .importar(&empresa, "a1", &pfx_bytes, SENHA)
                .expect("A1");
            let journal = Journal::em_memoria().expect("journal");
            let protocolo =
                protocolo_teste_xml_com(chave_protocolo, Some("100"), numero_b, &motivo_b);
            let respostas = if via_recibo {
                vec![
                    resposta_lote_recibo(),
                    resposta_recibo_com_protocolo("225", "Lote rejeitado", &protocolo),
                ]
            } else {
                vec![resposta_lote_com_protocolo(
                    "225",
                    "Lote rejeitado",
                    &protocolo,
                )]
            };
            let executor = ExecutorFalso::com(respostas);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
            let id = preparada.id();
            let resultado = emissor.confirmar_nfe(id).expect("confirma");
            let ResultadoNfe::Desconhecida { detalhe, .. } = &resultado else {
                panic!("via_recibo={via_recibo} {rotulo}: {resultado:?}");
            };
            assert_eq!(
                detalhe, "225: protocolo com chave divergente da operação",
                "via_recibo={via_recibo} {rotulo}"
            );
            assert!(!detalhe.contains(chave_b.as_str()));
            assert!(!detalhe.contains(numero_b));
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "via_recibo={via_recibo} {rotulo}"
            );
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            for coluna in [
                operacao.chave_operacao.as_str(),
                operacao.xml_preparado.as_str(),
                operacao.xml_enviado.as_deref().unwrap_or_default(),
                operacao.xml_retorno.as_deref().unwrap_or_default(),
                operacao.chave_nfse.as_deref().unwrap_or_default(),
                operacao.protocolo.as_deref().unwrap_or_default(),
                operacao.erro.as_deref().unwrap_or_default(),
            ] {
                assert!(
                    !coluna.contains(chave_b.as_str()),
                    "via_recibo={via_recibo} {rotulo}: coluna contém chave B"
                );
                assert!(
                    !coluna.contains(numero_b),
                    "via_recibo={via_recibo} {rotulo}: coluna contém protocolo B"
                );
            }
        }
    }
}

#[test]
fn lote_e_recibo_104_com_protocolo_de_outra_nota_nao_vazam_dados_no_journal() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let original = nota();
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_b = "999999999999999";
    let motivo_b = format!("Protocolo {numero_b} da NF-e {chave_b}");
    for via_recibo in [false, true] {
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
        cofre
            .importar(&empresa, "a1", &pfx_bytes, SENHA)
            .expect("A1");
        let journal = Journal::em_memoria().expect("journal");
        let protocolo =
            protocolo_teste_xml_com(Some(chave_b.as_str()), Some("100"), numero_b, &motivo_b);
        let respostas = if via_recibo {
            vec![
                resposta_lote_recibo(),
                resposta_recibo_com_protocolo("104", "Lote processado", &protocolo),
            ]
        } else {
            vec![resposta_lote_com_protocolo(
                "104",
                "Lote processado",
                &protocolo,
            )]
        };
        let executor = ExecutorFalso::com(respostas);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
        let id = preparada.id();
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        let ResultadoNfe::Desconhecida { detalhe, .. } = &resultado else {
            panic!("via_recibo={via_recibo}: {resultado:?}");
        };
        assert_eq!(
            detalhe, "104: protocolo com chave divergente da operação",
            "via_recibo={via_recibo}"
        );
        let depuracao = format!("{resultado:?}");
        assert!(!detalhe.contains(chave_b.as_str()));
        assert!(!detalhe.contains(numero_b));
        assert!(!detalhe.contains(motivo_b.as_str()));
        assert!(!depuracao.contains(chave_b.as_str()));
        assert!(!depuracao.contains(numero_b));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
        assert!(operacao.chave_nfse.is_none());
        assert!(operacao.protocolo.is_none());
        assert!(operacao.xml_retorno.is_none());
        for coluna in [
            operacao.chave_operacao.as_str(),
            operacao.xml_preparado.as_str(),
            operacao.xml_enviado.as_deref().unwrap_or_default(),
            operacao.xml_retorno.as_deref().unwrap_or_default(),
            operacao.chave_nfse.as_deref().unwrap_or_default(),
            operacao.protocolo.as_deref().unwrap_or_default(),
            operacao.erro.as_deref().unwrap_or_default(),
        ] {
            assert!(
                !coluna.contains(chave_b.as_str()),
                "via_recibo={via_recibo}: coluna contém chave B"
            );
            assert!(
                !coluna.contains(numero_b),
                "via_recibo={via_recibo}: coluna contém protocolo B"
            );
            assert!(
                !coluna.contains(motivo_b.as_str()),
                "via_recibo={via_recibo}: coluna contém motivo B"
            );
        }
    }
}

#[test]
fn consulta_nfe_com_protocolo_de_outra_nota_nao_devolve_motivo_externo() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let journal = Journal::em_memoria().expect("journal");
    let original = nota();
    let chave = original.chave().expect("chave");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_b = "999999999999999";
    let motivo_externo = format!("Situacao da NF-e {chave_b} protocolo {numero_b}");
    let protocolo = protocolo_teste_xml_com(
        Some(chave_b.as_str()),
        Some("100"),
        numero_b,
        "Autorizado o uso da NF-e",
    );
    let executor = ExecutorFalso::com(vec![resposta_consulta_com_protocolo(
        "100",
        &motivo_externo,
        &protocolo,
    )]);
    let emissor = Emissor::para_consulta(cofre, journal, empresa, &executor);
    let consulta = emissor.consultar_nfe(&chave).expect("consulta");
    assert_eq!(consulta.chave_pedida, chave.as_str());
    assert_eq!(consulta.chave_recebida.as_deref(), Some(chave_b.as_str()));
    assert_eq!(consulta.estado.as_str(), "desconhecida");
    assert_eq!(
        consulta.motivo,
        "protocolo com chave divergente da operação"
    );
    assert!(!consulta.motivo.contains(chave_b.as_str()));
    assert!(!consulta.motivo.contains(numero_b));
    assert!(consulta.protocolo.is_none());
}

#[test]
fn reconciliar_nfe_exige_chave_e_grupo_do_protocolo() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let original = nota();
    let chave = original.chave().expect("chave");
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_protocolo = "135260000000001";
    let numero_protocolo_b = "999999999999999";

    for externo in ["100", "150"] {
        for interno in ["100", "150"] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_com(
                externo,
                Some((Some(chave.as_str()), interno, numero_protocolo)),
            )]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            let ResultadoNfe::Autorizada {
                chave: retorno,
                xml: retorno_xml,
                ..
            } = resultado
            else {
                panic!("{externo}/{interno} deveria autorizar: {resultado:?}");
            };
            assert_eq!(retorno.as_str(), chave.as_str());
            assert!(retorno_xml.contains("<nfeProc"));
            assert!(retorno_xml.contains(numero_protocolo));
            let cstat_interno = format!("<cStat>{interno}</cStat>");
            assert!(retorno_xml.contains(cstat_interno.as_str()));
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
            assert_eq!(operacao.chave_nfse.as_deref(), Some(chave.as_str()));
            assert_eq!(operacao.protocolo.as_deref(), Some(numero_protocolo));
        }
    }

    for externo in ["110", "301", "302"] {
        for interno in ["110", "301", "302"] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_com(
                externo,
                Some((Some(chave.as_str()), interno, numero_protocolo)),
            )]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            let ResultadoNfe::Denegada {
                chave: retorno,
                codigo,
                motivo,
                ..
            } = resultado
            else {
                panic!("{externo}/{interno} deveria denegar: {resultado:?}");
            };
            assert_eq!(retorno.as_str(), chave.as_str());
            assert_eq!(codigo, interno);
            assert_eq!(motivo, motivo_protocolo(interno));
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Denegada);
            assert_eq!(operacao.chave_nfse.as_deref(), Some(chave.as_str()));
            assert_eq!(operacao.protocolo.as_deref(), Some(numero_protocolo));
            let detalhe = format!("{interno}: {}", motivo_protocolo(interno));
            assert_eq!(operacao.erro.as_deref(), Some(detalhe.as_str()));
            assert!(operacao.xml_retorno.is_none());
        }
    }

    for externo in ["100", "150", "110", "301", "302"] {
        let interno_valido = if matches!(externo, "100" | "150") {
            "100"
        } else {
            "302"
        };
        let interno_fora = if matches!(externo, "100" | "150") {
            "302"
        } else {
            "100"
        };
        for (rotulo, protocolo) in [
            ("sem_protocolo", None),
            ("sem_chave", Some((None, interno_valido, numero_protocolo))),
            (
                "chave_vazia",
                Some((Some(""), interno_valido, numero_protocolo)),
            ),
            (
                "chave_outra",
                Some((Some(chave_b.as_str()), interno_valido, numero_protocolo_b)),
            ),
            (
                "grupo_divergente",
                Some((Some(chave.as_str()), interno_fora, numero_protocolo)),
            ),
        ] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_com(externo, protocolo)]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                "{externo} {rotulo}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "{externo} {rotulo}"
            );
            assert_eq!(operacao.chave_operacao.as_str(), chave.as_str());
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            let colunas = [
                operacao.chave_operacao.as_str(),
                operacao.xml_preparado.as_str(),
                operacao.xml_enviado.as_deref().unwrap_or_default(),
                operacao.xml_retorno.as_deref().unwrap_or_default(),
                operacao.chave_nfse.as_deref().unwrap_or_default(),
                operacao.protocolo.as_deref().unwrap_or_default(),
                operacao.erro.as_deref().unwrap_or_default(),
            ];
            for coluna in colunas {
                assert!(
                    !coluna.contains(chave_b.as_str()),
                    "{externo} {rotulo}: coluna contém chave B"
                );
                assert!(
                    !coluna.contains(numero_protocolo),
                    "{externo} {rotulo}: coluna contém protocolo"
                );
                assert!(
                    !coluna.contains(numero_protocolo_b),
                    "{externo} {rotulo}: coluna contém protocolo B"
                );
            }
        }
    }

    for externo in ["100", "150"] {
        for (rotulo, iniciar_desconhecida) in [("enviada", false), ("desconhecida", true)] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            if iniciar_desconhecida {
                journal
                    .marcar_desconhecida(id, "resultado incerto")
                    .expect("marca desconhecida");
            }
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_com(externo, None)]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                "{externo} partindo de {rotulo}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "{externo} partindo de {rotulo}"
            );
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
        }
    }

    for externo in ["101", "135", "155"] {
        for (rotulo, protocolo) in [
            ("sem_protocolo", None),
            (
                "protocolo_a",
                Some((Some(chave.as_str()), "100", numero_protocolo)),
            ),
        ] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_com(externo, protocolo)]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfe::Cancelada { .. }),
                "{externo} {rotulo}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Cancelada,
                "{externo} {rotulo}"
            );
        }
        {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_prot_sem_cstat(
                externo,
                chave.as_str(),
                numero_protocolo,
            )]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfe::Cancelada { .. }),
                "{externo} protocolo_a_sem_cstat: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Cancelada,
                "{externo} protocolo_a_sem_cstat"
            );
        }
        for (rotulo, protocolo) in [
            ("sem_chave", Some((None, "100", numero_protocolo))),
            ("chave_vazia", Some((Some(""), "100", numero_protocolo))),
            (
                "chave_outra",
                Some((Some(chave_b.as_str()), "100", numero_protocolo_b)),
            ),
        ] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let cofre =
                Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
            let executor = ExecutorFalso::com(vec![resposta_consulta_com(externo, protocolo)]);
            let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                "{externo} {rotulo}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "{externo} {rotulo}"
            );
            for coluna in [
                operacao.chave_operacao.as_str(),
                operacao.xml_preparado.as_str(),
                operacao.xml_enviado.as_deref().unwrap_or_default(),
                operacao.xml_retorno.as_deref().unwrap_or_default(),
                operacao.chave_nfse.as_deref().unwrap_or_default(),
                operacao.protocolo.as_deref().unwrap_or_default(),
                operacao.erro.as_deref().unwrap_or_default(),
            ] {
                assert!(!coluna.contains(chave_b.as_str()));
                assert!(!coluna.contains(numero_protocolo_b));
            }
        }
    }

    for externo in ["100", "150", "110", "301", "302"] {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
        let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
        let executor = ExecutorFalso::com(vec![resposta_consulta_prot_sem_inf_prot(externo)]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
        assert!(
            matches!(resultado, ResultadoNfe::Desconhecida { .. }),
            "{externo} sem infProt: {resultado:?}"
        );
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(
            operacao.estado,
            EstadoOperacao::Desconhecida,
            "{externo} sem infProt"
        );
        assert!(operacao.chave_nfse.is_none());
        assert!(operacao.protocolo.is_none());
        assert!(operacao.xml_retorno.is_none());
        assert_eq!(operacao.chave_operacao.as_str(), chave.as_str());
    }

    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let executor = ExecutorFalso::com(vec![resposta_consulta_com("217", None)]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::NaoEncontrada { .. }));
    let operacao = emissor.journal().operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::NaoEncontrada);

    for (rotulo, protocolo) in [
        (
            "autorizacao_a",
            Some((Some(chave.as_str()), "100", numero_protocolo)),
        ),
        (
            "denegacao_a",
            Some((Some(chave.as_str()), "302", numero_protocolo)),
        ),
        ("sem_chave", Some((None, "100", numero_protocolo))),
        ("chave_vazia", Some((Some(""), "100", numero_protocolo))),
        (
            "autorizacao_b",
            Some((Some(chave_b.as_str()), "100", numero_protocolo_b)),
        ),
        (
            "denegacao_b",
            Some((Some(chave_b.as_str()), "302", numero_protocolo_b)),
        ),
    ] {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
        let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
        let executor = ExecutorFalso::com(vec![resposta_consulta_com("217", protocolo)]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
        assert!(
            matches!(resultado, ResultadoNfe::Desconhecida { .. }),
            "217 {rotulo}: {resultado:?}"
        );
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(
            operacao.estado,
            EstadoOperacao::Desconhecida,
            "217 {rotulo}"
        );
        assert!(operacao.chave_nfse.is_none());
        assert!(operacao.protocolo.is_none());
        assert!(operacao.xml_retorno.is_none());
        for coluna in [
            operacao.chave_operacao.as_str(),
            operacao.xml_preparado.as_str(),
            operacao.xml_enviado.as_deref().unwrap_or_default(),
            operacao.xml_retorno.as_deref().unwrap_or_default(),
            operacao.chave_nfse.as_deref().unwrap_or_default(),
            operacao.protocolo.as_deref().unwrap_or_default(),
            operacao.erro.as_deref().unwrap_or_default(),
        ] {
            assert!(!coluna.contains(chave_b.as_str()));
            assert!(!coluna.contains(numero_protocolo_b));
        }
    }

    let dir = diretorio();
    let cofre = cofre_com_a1(&dir, &empresa);
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let executor = ExecutorFalso::com(vec![
        resposta_consulta_com("217", None),
        resposta_autorizacao_com(Some((Some(chave.as_str()), "100", numero_protocolo))),
    ]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::NaoEncontrada { .. }));
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::NaoEncontrada
    );
    let resultado = emissor.confirmar_nfe(id).expect("reenvia");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 2);
    assert!(
        pedidos[1]
            .url
            .to_ascii_lowercase()
            .contains("nfeautorizacao4")
    );
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Autorizada
    );
}

#[test]
fn consultar_nfe_devolve_resultado_lido_sem_alterar_journal() {
    let dir = diretorio();
    let caminho = dir.join("journal-consulta.db");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let original = nota();
    let chave = original.chave().expect("chave");
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_protocolo = "135260000000001";
    let numero_protocolo_b = "999999999999999";
    let mut journal = Journal::abrir(&caminho).expect("journal");
    let _id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let respostas = vec![
        resposta_consulta_com(
            "302",
            Some((Some(chave_b.as_str()), "302", numero_protocolo_b)),
        ),
        resposta_consulta_com("100", Some((Some(chave.as_str()), "302", numero_protocolo))),
        resposta_consulta_com("100", None),
        resposta_consulta_com("100", Some((None, "100", numero_protocolo))),
        resposta_consulta_com("100", Some((Some(""), "100", numero_protocolo))),
        resposta_consulta_com(
            "100",
            Some((Some(chave_b.as_str()), "100", numero_protocolo_b)),
        ),
        resposta_consulta_com("110", Some((Some(chave.as_str()), "301", numero_protocolo))),
        resposta_consulta_com("110", Some((Some(chave.as_str()), "302", numero_protocolo))),
        resposta_consulta_com("135", Some((Some(chave.as_str()), "135", numero_protocolo))),
        resposta_consulta_com(
            "135",
            Some((Some(chave_b.as_str()), "135", numero_protocolo_b)),
        ),
        resposta_consulta_com("217", None),
        resposta_consulta_com("217", Some((Some(chave.as_str()), "100", numero_protocolo))),
        resposta_consulta_com(
            "217",
            Some((Some(chave_b.as_str()), "302", numero_protocolo_b)),
        ),
        resposta_consulta_com("100", Some((Some(chave.as_str()), "150", numero_protocolo))),
        resposta_consulta_com("110", Some((Some(chave.as_str()), "100", numero_protocolo))),
        resposta_consulta_com("135", None),
        resposta_consulta_com("101", Some((Some(chave.as_str()), "101", numero_protocolo))),
        resposta_consulta_com(
            "101",
            Some((Some(chave_b.as_str()), "101", numero_protocolo_b)),
        ),
        resposta_consulta_com("101", None),
        resposta_consulta_com("155", Some((Some(chave.as_str()), "155", numero_protocolo))),
        resposta_consulta_com(
            "155",
            Some((Some(chave_b.as_str()), "155", numero_protocolo_b)),
        ),
        resposta_consulta_com("155", None),
    ];
    const INCOERENTE: &str = "protocolo incoerente com a consulta";
    const DIVERGENTE: &str = "protocolo com chave divergente da operação";
    type Expectativa<'a> = (
        &'a str,
        &'a str,
        Option<&'a str>,
        &'a str,
        Option<(&'a str, &'a str, &'a str)>,
        &'a str,
    );
    let expectativas: Vec<Expectativa<'_>> = vec![
        (
            "302 com B",
            "302",
            Some(chave_b.as_str()),
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "100 com interno 302",
            "100",
            Some(chave.as_str()),
            "desconhecida",
            None,
            INCOERENTE,
        ),
        (
            "100 sem protocolo",
            "100",
            None,
            "desconhecida",
            None,
            motivo_consulta("100"),
        ),
        (
            "100 sem chave",
            "100",
            None,
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "100 chave vazia",
            "100",
            None,
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "100 com B",
            "100",
            Some(chave_b.as_str()),
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "110 com 301",
            "110",
            Some(chave.as_str()),
            "denegada",
            Some((chave.as_str(), numero_protocolo, "301")),
            motivo_consulta("110"),
        ),
        (
            "110 com 302",
            "110",
            Some(chave.as_str()),
            "denegada",
            Some((chave.as_str(), numero_protocolo, "302")),
            motivo_consulta("110"),
        ),
        (
            "135 com protocolo A",
            "135",
            Some(chave.as_str()),
            "cancelada",
            Some((chave.as_str(), numero_protocolo, "135")),
            motivo_consulta("135"),
        ),
        (
            "135 com B",
            "135",
            Some(chave_b.as_str()),
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "217 sem protocolo",
            "217",
            None,
            "nao_encontrada",
            None,
            motivo_consulta("217"),
        ),
        (
            "217 com A",
            "217",
            Some(chave.as_str()),
            "desconhecida",
            None,
            INCOERENTE,
        ),
        (
            "217 com B",
            "217",
            Some(chave_b.as_str()),
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "100 com protocolo 150",
            "100",
            Some(chave.as_str()),
            "autorizada",
            Some((chave.as_str(), numero_protocolo, "150")),
            motivo_consulta("100"),
        ),
        (
            "110 com interno 100",
            "110",
            Some(chave.as_str()),
            "desconhecida",
            None,
            INCOERENTE,
        ),
        (
            "135 sem protocolo",
            "135",
            None,
            "cancelada",
            None,
            motivo_consulta("135"),
        ),
        (
            "101 com protocolo A",
            "101",
            Some(chave.as_str()),
            "cancelada",
            Some((chave.as_str(), numero_protocolo, "101")),
            motivo_consulta("101"),
        ),
        (
            "101 com B",
            "101",
            Some(chave_b.as_str()),
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "101 sem protocolo",
            "101",
            None,
            "cancelada",
            None,
            motivo_consulta("101"),
        ),
        (
            "155 com protocolo A",
            "155",
            Some(chave.as_str()),
            "cancelada",
            Some((chave.as_str(), numero_protocolo, "155")),
            motivo_consulta("155"),
        ),
        (
            "155 com B",
            "155",
            Some(chave_b.as_str()),
            "desconhecida",
            None,
            DIVERGENTE,
        ),
        (
            "155 sem protocolo",
            "155",
            None,
            "cancelada",
            None,
            motivo_consulta("155"),
        ),
    ];
    let executor = ExecutorFalso::com(respostas);
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let antes = snapshot_journal(&caminho);

    for (rotulo, codigo, chave_recebida, estado, protocolo_esperado, motivo_esperado) in
        expectativas
    {
        let consulta = emissor
            .consultar_nfe(&chave)
            .unwrap_or_else(|erro| panic!("{rotulo}: {erro}"));
        assert_eq!(consulta.chave_pedida, chave.as_str(), "{rotulo}");
        assert_eq!(
            consulta.chave_recebida.as_deref(),
            chave_recebida,
            "{rotulo}"
        );
        assert_eq!(consulta.codigo, codigo, "{rotulo}");
        assert_eq!(consulta.motivo, motivo_esperado, "{rotulo}");
        assert_eq!(consulta.estado.as_str(), estado, "{rotulo}");
        match protocolo_esperado {
            Some((chave_esperada, numero_esperado, cstat_interno)) => {
                assert!(consulta.tem_prot_nfe, "{rotulo}");
                let protocolo = consulta
                    .protocolo
                    .unwrap_or_else(|| panic!("{rotulo}: protocolo ausente"));
                assert_eq!(protocolo.chave.as_str(), chave_esperada, "{rotulo}");
                assert_eq!(protocolo.numero.as_str(), numero_esperado, "{rotulo}");
                assert!(
                    protocolo
                        .protnfe()
                        .contains(&format!("<cStat>{cstat_interno}</cStat>")),
                    "{rotulo}: {}",
                    protocolo.protnfe()
                );
            }
            None => {
                assert!(consulta.protocolo.is_none(), "{rotulo}");
                let depuracao = format!("{consulta:?}");
                assert!(
                    !depuracao.contains(numero_protocolo_b),
                    "{rotulo}: {depuracao}"
                );
                assert!(
                    !depuracao.contains(numero_protocolo),
                    "{rotulo}: {depuracao}"
                );
            }
        }
    }

    assert_eq!(
        snapshot_journal(&caminho),
        antes,
        "consulta avulsa alterou o journal"
    );
}

fn snapshot_journal(caminho: &Path) -> (i64, String) {
    let conn = rusqlite::Connection::open(caminho).expect("sqlite");
    let mut stmt = conn
        .prepare(
            "SELECT quote(id) || '|' || quote(empresa) || '|' || quote(ambiente)
                    || '|' || quote(tipo) || '|' || quote(chave_operacao)
                    || '|' || quote(hash_conteudo) || '|' || quote(estado)
                    || '|' || quote(xml_preparado) || '|' || quote(xml_enviado)
                    || '|' || quote(xml_retorno) || '|' || quote(chave_nfse)
                    || '|' || quote(protocolo) || '|' || quote(erro)
                    || '|' || quote(criado_em) || '|' || quote(atualizado_em)
                    || '|' || quote(id_venda) || '|' || quote(identidade_pedido)
             FROM operacoes ORDER BY id",
        )
        .expect("prepara consulta");
    let linhas: Vec<String> = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .expect("consulta linhas")
        .collect::<Result<Vec<_>, _>>()
        .expect("lê linhas");
    let quantidade = i64::try_from(linhas.len()).expect("quantidade");
    (quantidade, carimbar::hash_conteudo(&linhas.join("\n")))
}

#[test]
fn lote_cstat_108_109_656_999_grava_desconhecida_sem_reenvio() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    for cstat in ["108", "109", "656", "999"] {
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
        cofre
            .importar(&empresa, "a1", &pfx_bytes, SENHA)
            .expect("A1");
        let journal = Journal::em_memoria().expect("journal");
        let nota = nota();
        let chave = nota.chave().expect("chave");
        let xml = nota.para_xml().expect("XML");
        let motivo = format!("Lote {cstat}");
        let executor = ExecutorFalso::com(vec![
            resposta_lote_cstat(cstat, &motivo),
            resposta_consulta("108", chave.as_str(), None),
        ]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
        let id = preparada.id();
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        let detalhe_esperado = format!("{cstat}: {motivo}");
        match &resultado {
            ResultadoNfe::Desconhecida { operacao, detalhe } => {
                assert_eq!(*operacao, id);
                assert_eq!(detalhe, &detalhe_esperado);
            }
            outro => panic!("{cstat} deveria desconhecer: {outro:?}"),
        }
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
        assert_eq!(operacao.erro.as_deref(), Some(detalhe_esperado.as_str()));
        assert!(operacao.xml_retorno.is_none());

        let resultado = emissor.confirmar_nfe(id).expect("confirma de novo");
        assert!(
            matches!(resultado, ResultadoNfe::Desconhecida { .. }),
            "{cstat}: {resultado:?}"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2);
        assert!(
            pedidos[0]
                .url
                .to_ascii_lowercase()
                .contains("nfeautorizacao4")
        );
        assert!(
            pedidos[1]
                .url
                .to_ascii_lowercase()
                .contains("nfeconsultaprotocolo4")
        );
    }

    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx_bytes, SENHA)
        .expect("A1");
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let xml = nota.para_xml().expect("XML");
    let executor = ExecutorFalso::com(vec![resposta_lote_cstat("225", "Lote 225")]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();
    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    let ResultadoNfe::Rejeitada { codigo, motivo, .. } = resultado else {
        panic!("225 deveria rejeitar: {resultado:?}");
    };
    assert_eq!(codigo, "225");
    assert_eq!(motivo, "Lote 225");
    let operacao = emissor.journal().operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Rejeitada);
    assert_eq!(operacao.erro.as_deref(), Some("225: Lote 225"));
}

#[test]
fn evento_nfe_com_falha_antes_do_envio_preserva_detalhe_do_transporte() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com_resultados(vec![Err(ErroEnvio::AntesDoEnvio(
        ErroTransporte::Timeout("escrita"),
    ))]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
        .expect("prepara cancelamento");
    let erro = emissor
        .confirmar_cancelamento_nfe(preparada.id())
        .expect_err("falha antes do envio");
    assert!(matches!(
        erro,
        carimbar::ErroEmissor::Nfe(carimbar::nfe::ErroNfe::AntesDoEnvio(_))
    ));
    let operacao = emissor.journal().operacao(preparada.id()).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
    assert_eq!(
        operacao.erro.as_deref(),
        Some("tempo limite esgotado em escrita")
    );

    let dir = diretorio();
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com_resultados(vec![
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Timeout(
            "reconciliacao",
        ))),
    ]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(2))
        .expect("prepara cancelamento");
    let inicial = emissor
        .confirmar_cancelamento_nfe(preparada.id())
        .expect("resultado desconhecido");
    assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
    let erro = emissor
        .reconciliar_cancelamento_nfe(preparada.id())
        .expect_err("falha antes do envio na reconciliação");
    assert!(matches!(
        erro,
        carimbar::ErroEmissor::Nfe(carimbar::nfe::ErroNfe::AntesDoEnvio(_))
    ));
    let operacao = emissor.journal().operacao(preparada.id()).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
    assert_eq!(
        operacao.erro.as_deref(),
        Some("tempo limite esgotado em reconciliacao")
    );
}

#[test]
fn confirmar_depois_de_desconhecida_reconcilia_sem_novo_envio() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let original = nota();
    let chave = original.chave().expect("chave");
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_b = outra.chave().expect("chave B");
    let numero_protocolo = "135260000000001";
    let numero_protocolo_b = "999999999999999";

    let executor = ExecutorFalso::com(vec![
        resposta_autorizacao_com(Some((Some(chave_b.as_str()), "100", numero_protocolo_b))),
        resposta_consulta_com("100", Some((Some(chave.as_str()), "100", numero_protocolo))),
    ]);
    let mut emissor = Emissor::novo(
        cofre,
        Journal::em_memoria().expect("journal"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara");
    let id = preparada.id();
    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Desconhecida
    );
    let resultado = emissor.confirmar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 2);
    assert!(
        pedidos[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeautorizacao4")
    );
    assert!(
        pedidos[1]
            .url
            .to_ascii_lowercase()
            .contains("nfeconsultaprotocolo4")
    );

    for (rotulo, primeira_consulta) in [
        (
            "reconciliacao_b",
            resposta_consulta_com(
                "100",
                Some((Some(chave_b.as_str()), "100", numero_protocolo_b)),
            ),
        ),
        (
            "217_com_protocolo",
            resposta_consulta_com("217", Some((Some(chave.as_str()), "100", numero_protocolo))),
        ),
    ] {
        let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
        let mut journal = Journal::em_memoria().expect("journal");
        let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
        let executor = ExecutorFalso::com(vec![
            primeira_consulta,
            resposta_consulta_com("100", Some((Some(chave.as_str()), "100", numero_protocolo))),
        ]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
        assert!(
            matches!(resultado, ResultadoNfe::Desconhecida { .. }),
            "{rotulo}"
        );
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida,
            "{rotulo}"
        );
        let resultado = emissor.confirmar_nfe(id).expect("reconcilia de novo");
        assert!(
            matches!(resultado, ResultadoNfe::Autorizada { .. }),
            "{rotulo}"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2, "{rotulo}");
        for pedido in &pedidos {
            let url = pedido.url.to_ascii_lowercase();
            assert!(url.contains("nfeconsultaprotocolo4"), "{rotulo}: {url}");
            assert!(!url.contains("nfeautorizacao4"), "{rotulo}: {url}");
        }
    }
}

#[test]
fn reconciliar_nfe_denegada_com_chave_de_outra_nota_nao_grava() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let original = nota();
    let chave = original.chave().expect("chave");
    let xml = original.para_xml().expect("XML");
    let mut outra = nota();
    outra.numero = 2;
    let chave_protocolo = outra.chave().expect("outra chave");
    let numero_protocolo_b = "999999999999999";
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let executor = ExecutorFalso::com(vec![resposta_consulta_com(
        "302",
        Some((Some(chave_protocolo.as_str()), "302", numero_protocolo_b)),
    )]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
    let estado = emissor.journal().operacao(id).expect("op");
    assert_eq!(estado.estado, EstadoOperacao::Desconhecida);
    assert_eq!(estado.chave_operacao.as_str(), chave.as_str());
    assert!(estado.chave_nfse.is_none());
    assert!(estado.protocolo.is_none());
    assert!(estado.xml_retorno.is_none());
    for coluna in [
        estado.chave_operacao.as_str(),
        estado.xml_preparado.as_str(),
        estado.xml_enviado.as_deref().unwrap_or_default(),
        estado.xml_retorno.as_deref().unwrap_or_default(),
        estado.chave_nfse.as_deref().unwrap_or_default(),
        estado.protocolo.as_deref().unwrap_or_default(),
        estado.erro.as_deref().unwrap_or_default(),
    ] {
        assert!(!coluna.contains(chave_protocolo.as_str()));
        assert!(!coluna.contains(numero_protocolo_b));
    }
}

struct AssinanteFalso;

impl Signer for AssinanteFalso {
    fn certificado_der(&self) -> &[u8] {
        &[0x30, 0x82, 0x01, 0x00]
    }
    fn assinar_rsa_sha256(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        Ok(vec![0x30, 0x31, 0x32, 0x33])
    }
    fn assinar_rsa_sha1_nfe(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        Ok(vec![0x30, 0x31, 0x32, 0x33])
    }
}

fn id_do_elemento(xml: &str, local: &str) -> String {
    let documento = Documento::parse(xml.as_bytes()).expect("XML assinado");
    let raiz = documento.raiz();
    let pai = raiz.primeiro_filho("evento").unwrap_or(raiz);
    pai.primeiro_filho(local)
        .and_then(|elemento| elemento.atributo("Id"))
        .expect("atributo Id")
        .to_owned()
}

#[test]
fn cancelamento_monta_id_oficial_de_54_caracteres() {
    let evento = EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        chave: CHAVE_EVENTO.to_owned(),
        protocolo: "135260000000001".to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: 1,
    };
    let xml = evento.assinar(&AssinanteFalso).expect("assina");
    let id = id_do_elemento(&xml, "infEvento");
    assert_eq!(id.len(), 54, "Id infEvento: {id}");
    assert_eq!(id, format!("ID110111{CHAVE_EVENTO}01"));
    assert!(xml.contains("<tpEvento>110111</tpEvento>"));
    assert!(xml.contains("<nSeqEvento>1</nSeqEvento>"));
}

#[test]
fn carta_de_correcao_monta_id_oficial_de_54_caracteres() {
    let evento = EventoCce {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        chave: CHAVE_EVENTO.to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        correcao: "Correcao sintetica de teste".to_owned(),
        n_seq_evento: 3,
    };
    let xml = evento.env_evento(&AssinanteFalso).expect("assina");
    let id = id_do_elemento(&xml, "infEvento");
    assert_eq!(id.len(), 54, "Id infEvento: {id}");
    assert_eq!(id, format!("ID110110{CHAVE_EVENTO}03"));
}

#[test]
fn inutilizacao_monta_id_oficial_de_43_caracteres() {
    let inutilizacao = Inutilizacao {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        ano: 26,
        serie: 1,
        numero_inicial: 1,
        numero_final: 2,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    };
    let xml = inutilizacao.assinar(&AssinanteFalso).expect("assina");
    let id = id_do_elemento(&xml, "infInut");
    assert_eq!(id.len(), 43, "Id infInut: {id}");
    assert_eq!(id, format!("ID3526{CNPJ}55001000000001000000002"));
    assert_eq!(&id[0..2], "ID");
    assert_eq!(&id[2..4], "35");
    assert_eq!(&id[6..20], CNPJ);
    assert_eq!(&id[20..22], "55");
    assert_eq!(&id[22..25], "001");
    assert_eq!(&id[34..43], "000000002");
}

#[test]
fn inutilizacao_completa_ano_serie_e_numeros_com_zero_a_esquerda() {
    let inutilizacao = Inutilizacao {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        ano: 5,
        serie: 12,
        numero_inicial: 7,
        numero_final: 12345,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    };
    let xml = inutilizacao.assinar(&AssinanteFalso).expect("assina");
    let id = id_do_elemento(&xml, "infInut");
    assert_eq!(id.len(), 43, "Id infInut: {id}");
    assert_eq!(&id[4..6], "05");
    assert_eq!(&id[22..25], "012");
    assert_eq!(&id[25..34], "000000007");
    assert_eq!(&id[34..43], "000012345");
}

fn validar_assinatura_do_evento(env_evento: &str) {
    let documento = Documento::parse(env_evento.as_bytes()).expect("envEvento");
    let evento = documento
        .raiz()
        .primeiro_filho("evento")
        .expect("filho evento")
        .clone();
    verificar_com_perfil(&Documento::new(evento), PerfilAssinatura::NfeSha1)
        .expect("assinatura XMLDSig válida após envelope");
}

#[test]
fn envelope_de_evento_preserva_assinatura_xmldsig() {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("nfe-envelope-assinatura");
    std::fs::create_dir_all(&dir).expect("diretório");
    let cnpj = Cnpj::parse(CNPJ).expect("CNPJ");
    let certificado = CertificadoA1::abrir(&pfx(&dir), SENHA, &cnpj).expect("A1");

    let evento = EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj,
        chave: CHAVE_EVENTO.to_owned(),
        protocolo: "135260000000001".to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: 1,
    };
    let cancelamento = evento
        .env_evento(&certificado)
        .expect("envEvento cancelamento");
    validar_assinatura_do_evento(&cancelamento);

    let evento_cce = EventoCce {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj,
        chave: CHAVE_EVENTO.to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        correcao: "Correcao sintetica de teste".to_owned(),
        n_seq_evento: 1,
    };
    let cce = evento_cce.env_evento(&certificado).expect("envEvento CC-e");
    validar_assinatura_do_evento(&cce);
}

fn conferir_namespaces_da_assinatura_nfe(documento: &Documento, caminho: &[usize]) {
    assert_eq!(
        documento.namespace_do_elemento(caminho).as_deref(),
        Some(NS_DSIG)
    );
    let elemento = documento.elemento_em(caminho).expect("elemento");
    assert_eq!(
        elemento.nome().prefixo(),
        None,
        "elemento XMLDSig com prefixo: {}",
        elemento.nome().qualificado()
    );
    for (indice, filho) in elemento.filhos().iter().enumerate() {
        if matches!(filho, No::Elemento(_)) {
            let mut filho_caminho = caminho.to_vec();
            filho_caminho.push(indice);
            conferir_namespaces_da_assinatura_nfe(documento, &filho_caminho);
        }
    }
}

fn conferir_assinatura_padrao_nfe(xml: &str, local_raiz: &str, local_assinado: &str) -> Documento {
    assert!(!xml.contains("ds:"));
    let documento = Documento::parse(xml.as_bytes()).expect("XML válido");
    assert_eq!(documento.raiz().nome().local(), local_raiz);
    assert_eq!(
        documento.namespace_do_elemento(&[]).as_deref(),
        Some("http://www.portalfiscal.inf.br/nfe")
    );
    let filhos = documento.raiz().filhos();
    let ultimo = filhos.last().expect("filhos da raiz");
    let No::Elemento(assinatura) = ultimo else {
        panic!("último filho da raiz não é a Signature");
    };
    assert_eq!(assinatura.nome().local(), "Signature");
    assert_eq!(assinatura.nome().prefixo(), None);
    assert_eq!(assinatura.atributo("xmlns"), Some(NS_DSIG));
    conferir_namespaces_da_assinatura_nfe(&documento, &[filhos.len() - 1]);
    assert!(
        filhos.len() >= 2,
        "elemento assinado deve anteceder a Signature"
    );
    let No::Elemento(assinado) = &filhos[filhos.len() - 2] else {
        panic!("elemento assinado não antecede a Signature");
    };
    assert_eq!(assinado.nome().local(), local_assinado);
    assert_eq!(
        documento
            .namespace_do_elemento(&[filhos.len() - 2])
            .as_deref(),
        Some("http://www.portalfiscal.inf.br/nfe")
    );
    let id = assinado.atributo("Id").expect("Id do elemento assinado");
    let signed_info = documento
        .elemento_em(&[filhos.len() - 1, 0])
        .expect("SignedInfo");
    let signed_info_canonico = documento
        .canonicalizar_subarvore(&[filhos.len() - 1, 0])
        .expect("C14N do SignedInfo");
    assert!(
        signed_info_canonico
            .starts_with("<SignedInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">"),
        "SignedInfo canônico sem namespace padrão: {signed_info_canonico}"
    );
    let locais: Vec<&str> = assinatura
        .filhos()
        .iter()
        .filter_map(|no| match no {
            No::Elemento(elemento) => Some(elemento.nome().local()),
            _ => None,
        })
        .collect();
    assert_eq!(locais, vec!["SignedInfo", "SignatureValue", "KeyInfo"]);
    let locais_info: Vec<&str> = signed_info
        .filhos()
        .iter()
        .filter_map(|no| match no {
            No::Elemento(elemento) => Some(elemento.nome().local()),
            _ => None,
        })
        .collect();
    assert_eq!(
        locais_info,
        vec!["CanonicalizationMethod", "SignatureMethod", "Reference"]
    );
    let referencia = signed_info.primeiro_filho("Reference").expect("Reference");
    let uri = format!("#{id}");
    assert_eq!(referencia.atributo("URI"), Some(uri.as_str()));
    documento
}

fn xmlsec1_verifica(xml: &str, cert_pem: &Path, id_attr: &str) {
    let dir = diretorio();
    let arquivo = dir.join("assinado.xml");
    std::fs::write(&arquivo, xml).expect("grava XML");
    let saida = Command::new("xmlsec1")
        .args([
            "--verify",
            "--id-attr:Id",
            id_attr,
            "--trusted-pem",
            cert_pem.to_str().expect("utf8"),
            arquivo.to_str().expect("utf8"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("xmlsec1 disponível no PATH");
    assert!(
        saida.status.success(),
        "xmlsec1: {}{}",
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn remover_signature_nova(xml: &str) -> String {
    let inicio = xml.find("<Signature xmlns=").expect("Signature nova");
    let fim = xml.find("</Signature>").expect("fim da Signature") + "</Signature>".len();
    let sem = format!("{}{}", &xml[..inicio], &xml[fim..]);
    assert_ne!(xml, sem);
    sem
}

fn id_do_primeiro_filho_com_id(xml: &str) -> String {
    let documento = Documento::parse(xml.as_bytes()).expect("XML sintético");
    for filho in documento.raiz().filhos() {
        let No::Elemento(elemento) = filho else {
            continue;
        };
        if let Some(id) = elemento.atributo("Id") {
            return id.to_owned();
        }
    }
    panic!("XML sem filho direto com Id");
}

fn assinar_xmlsec_legado(
    xml: &str,
    fechamento_raiz: &str,
    dir: &Path,
    id_attr: &str,
    algoritmo_assinatura: &str,
    algoritmo_digest: &str,
) -> String {
    let id = id_do_primeiro_filho_com_id(xml);
    let assinatura = format!(
        "<ds:Signature xmlns:ds=\"http://www.w3.org/2000/09/xmldsig#\"><ds:SignedInfo><ds:CanonicalizationMethod Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/><ds:SignatureMethod Algorithm=\"{algoritmo_assinatura}\"/><ds:Reference URI=\"#{id}\"><ds:Transforms><ds:Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/><ds:Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/></ds:Transforms><ds:DigestMethod Algorithm=\"{algoritmo_digest}\"/><ds:DigestValue/></ds:Reference></ds:SignedInfo><ds:SignatureValue/><ds:KeyInfo><ds:X509Data><ds:X509Certificate/></ds:X509Data></ds:KeyInfo></ds:Signature>"
    );
    let modelo = xml.replacen(
        fechamento_raiz,
        &format!("{assinatura}{fechamento_raiz}"),
        1,
    );
    assert_ne!(xml, modelo);
    let modelo_path = dir.join(format!("modelo-legado-{id}.xml"));
    let assinado_path = dir.join(format!("assinado-legado-{id}.xml"));
    std::fs::write(&modelo_path, modelo).expect("grava modelo legado");
    let saida = Command::new("xmlsec1")
        .args([
            "--sign",
            "--lax-key-search",
            "--id-attr:Id",
            id_attr,
            "--privkey-pem",
            &format!(
                "{},{}",
                dir.join("chave.pem").display(),
                dir.join("cert.pem").display()
            ),
            "--output",
            assinado_path.to_str().expect("utf8"),
            modelo_path.to_str().expect("utf8"),
        ])
        .stdin(Stdio::null())
        .output()
        .expect("xmlsec1 disponível no PATH");
    assert!(
        saida.status.success(),
        "xmlsec1 não assinou: {}{}",
        String::from_utf8_lossy(&saida.stdout),
        String::from_utf8_lossy(&saida.stderr)
    );
    let legado = std::fs::read_to_string(&assinado_path).expect("lê XML legado");
    assert!(legado.contains("<ds:Signature"));
    legado
}

fn sem_declaracao_xml(xml: &str) -> String {
    let texto = xml.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let corpo = match texto.strip_prefix("<?xml") {
        Some(resto) if resto.starts_with(char::is_whitespace) => match resto.find("?>") {
            Some(fim) => {
                resto[fim + 2..].trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}')
            }
            None => texto,
        },
        _ => texto,
    };
    corpo.trim_end().to_owned()
}

fn legado_com_marcador(legado: String) -> String {
    let marcado = legado.replacen("<ds:Signature", "<!-- legado --><ds:Signature", 1);
    assert_ne!(legado, marcado);
    marcado
}

fn xml_nfe_do_corpo(requisicao: &Requisicao) -> String {
    let corpo = String::from_utf8(requisicao.corpo.clone()).expect("corpo UTF-8");
    let inicio = corpo.find("<NFe").expect("NFe no corpo");
    let fim = corpo[inicio..].find("</NFe>").expect("fim da NFe") + inicio + "</NFe>".len();
    corpo[inicio..fim].to_owned()
}

fn preparar_nao_encontrada_nfe(
    caminho: &Path,
    empresa: &Cnpj,
    chave: &str,
    xml_preparado: &str,
    xml_enviado: Option<&str>,
) -> i64 {
    let mut journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave,
            &carimbar::hash_conteudo(xml_preparado),
            xml_preparado,
        )
        .expect("cria operação");
    let id = operacao.id;
    let enviado = xml_enviado.unwrap_or(xml_preparado);
    assert!(
        journal
            .reivindicar_envio(id, enviado)
            .expect("reivindica envio")
    );
    journal
        .marcar_nao_encontrada(id, "NF-e não encontrada")
        .expect("marca não encontrada");
    drop(journal);
    if xml_enviado.is_none() {
        let conn = rusqlite::Connection::open(caminho).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET xml_enviado = NULL WHERE id = ?1",
            [id],
        )
        .expect("limpa xml enviado");
    }
    id
}

fn preparar_evento_legado<'a>(
    dir: &Path,
    empresa: &Cnpj,
    pfx_bytes: &[u8],
    executor: &'a ExecutorFalso,
    tipo: carimbar::TipoOperacao,
    nome: &str,
) -> (Emissor<'a>, i64, String) {
    let (fechamento, id_attr) = match tipo {
        carimbar::TipoOperacao::CancelarNfe | carimbar::TipoOperacao::CceNfe => {
            ("</evento>", "infEvento")
        }
        carimbar::TipoOperacao::InutilizarNfe => ("</inutNFe>", "infInut"),
        _ => panic!("tipo de evento inesperado"),
    };
    let caminho = dir.join(format!("journal-legado-{nome}.db"));
    let _ = std::fs::remove_file(&caminho);
    let cofre = cofre_para(pfx_bytes, empresa);
    let journal = Journal::abrir(&caminho).expect("journal legado");
    let mut emissor = Emissor::novo(cofre, journal, *empresa, executor).expect("emissor legado");
    let preparada = match tipo {
        carimbar::TipoOperacao::CancelarNfe => {
            emissor.preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
        }
        carimbar::TipoOperacao::CceNfe => emissor.preparar_cce_nfe(&evento_cce_nf(1)),
        carimbar::TipoOperacao::InutilizarNfe => {
            emissor.preparar_inutilizacao_nfe(&inutilizacao_nf())
        }
        _ => panic!("tipo de evento inesperado"),
    }
    .expect("prepara evento legado");
    let id = preparada.id();
    let operacao = emissor.journal().operacao(id).expect("operação legada");
    let legado = assinar_xmlsec_legado(
        &operacao.xml_preparado,
        fechamento,
        dir,
        id_attr,
        carimbar::dsig::ALG_RSA_SHA1,
        carimbar::dsig::ALG_SHA1,
    );
    assert_ne!(operacao.xml_preparado, legado);
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite legado");
    conn.execute(
        "UPDATE operacoes SET xml_preparado = ?1, hash_conteudo = ?2 WHERE id = ?3",
        rusqlite::params![&legado, carimbar::hash_conteudo(&legado), id],
    )
    .expect("atualiza XML preparado legado");
    drop(conn);
    (emissor, id, legado)
}

fn confirmar_evento_legado(
    emissor: &mut Emissor<'_>,
    tipo: carimbar::TipoOperacao,
    id: i64,
) -> Result<ResultadoNfe, ErroEmissor> {
    match tipo {
        carimbar::TipoOperacao::CancelarNfe => emissor.confirmar_cancelamento_nfe(id),
        carimbar::TipoOperacao::CceNfe => emissor.confirmar_cce_nfe(id),
        carimbar::TipoOperacao::InutilizarNfe => emissor.confirmar_inutilizacao_nfe(id),
        _ => panic!("tipo de evento inesperado"),
    }
}

#[test]
fn nfe_assinada_usa_namespace_padrao_sem_prefixo() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
    let xml = nota().para_xml_assinado(&certificado).expect("assina NF-e");
    let documento = conferir_assinatura_padrao_nfe(&xml, "NFe", "infNFe");
    let verificacao = verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1)
        .expect("verifica NF-e no padrão");
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    xmlsec1_verifica(
        &xml,
        &dir.join("cert.pem"),
        "http://www.portalfiscal.inf.br/nfe:infNFe",
    );
}

#[test]
fn eventos_e_inutilizacao_assinados_usam_namespace_padrao() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
    let cert_pem = dir.join("cert.pem");

    let cancelamento = evento_cancelamento_nf(1)
        .assinar(&certificado)
        .expect("assina cancelamento");
    let documento = conferir_assinatura_padrao_nfe(&cancelamento, "evento", "infEvento");
    let verificacao =
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("verifica cancelamento");
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    xmlsec1_verifica(
        &cancelamento,
        &cert_pem,
        "http://www.portalfiscal.inf.br/nfe:infEvento",
    );

    let cce = evento_cce_nf(1).assinar(&certificado).expect("assina CC-e");
    let documento = conferir_assinatura_padrao_nfe(&cce, "evento", "infEvento");
    let verificacao =
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("verifica CC-e");
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    xmlsec1_verifica(
        &cce,
        &cert_pem,
        "http://www.portalfiscal.inf.br/nfe:infEvento",
    );

    let inutilizacao = inutilizacao_nf()
        .assinar(&certificado)
        .expect("assina inutilização");
    let documento = conferir_assinatura_padrao_nfe(&inutilizacao, "inutNFe", "infInut");
    let verificacao =
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("verifica inutilização");
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
    xmlsec1_verifica(
        &inutilizacao,
        &cert_pem,
        "http://www.portalfiscal.inf.br/nfe:infInut",
    );
}

#[test]
fn xml_externo_com_prefixo_nao_transmite_nfe() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
    let nova = nota().para_xml_assinado(&certificado).expect("assina NF-e");
    let sem = remover_signature_nova(&nova);
    let legado = assinar_xmlsec_legado(
        &sem,
        "</NFe>",
        &dir,
        "infNFe",
        carimbar::dsig::ALG_RSA_SHA1,
        carimbar::dsig::ALG_SHA1,
    );
    let documento = Documento::parse(legado.as_bytes()).expect("XML legado");
    verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("legado válido");
    let chave = nota().chave().expect("chave");
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        Journal::em_memoria().expect("journal"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let preparada = emissor.preparar_nfe_xml(&legado).expect("prepara legado");
    let id = preparada.id();
    let erro = emissor
        .confirmar_nfe(id)
        .expect_err("prefixo deve ser recusado antes da rede");
    assert!(matches!(
        erro,
        ErroEmissor::Assinatura(ErroDsig::FormatoNamespaceNaoPadrao)
    ));
    let operacao = emissor.journal().operacao(id).expect("operação");
    assert_eq!(operacao.estado, EstadoOperacao::Preparada);
    assert!(operacao.xml_enviado.is_none());
    assert_eq!(operacao.xml_preparado, legado);
    assert!(!emissor.journal().envio_nfe_em_voo(id).expect("sem reserva"));
    assert!(executor.pedidos().is_empty());
}

#[test]
fn xml_externo_com_prefixo_nao_transmite_nfe_em_falha_antes_envio() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let xml_sem_assinatura = nota().para_xml().expect("XML");
    let chave = nota().chave().expect("chave");
    let legado = assinar_xmlsec_legado(
        &xml_sem_assinatura,
        "</NFe>",
        &dir,
        "infNFe",
        carimbar::dsig::ALG_RSA_SHA1,
        carimbar::dsig::ALG_SHA1,
    );
    let documento = Documento::parse(legado.as_bytes()).expect("XML legado");
    verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("legado válido");
    let caminho = dir.join("journal-falha-antes-envio.db");
    let mut journal = Journal::abrir(&caminho).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave.as_str(),
            &carimbar::hash_conteudo(&legado),
            &legado,
        )
        .expect("cria operação");
    let id = operacao.id;
    assert!(
        journal
            .reivindicar_envio(id, &legado)
            .expect("reivindica envio")
    );
    journal
        .marcar_falha_antes_envio(id, "timeout")
        .expect("falha antes do envio");
    drop(journal);
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let erro = emissor
        .confirmar_nfe(id)
        .expect_err("prefixo deve ser recusado antes da rede");
    assert!(matches!(
        erro,
        ErroEmissor::Assinatura(ErroDsig::FormatoNamespaceNaoPadrao)
    ));
    let operacao = emissor.journal().operacao(id).expect("operação");
    assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
    assert_eq!(operacao.xml_preparado, legado);
    assert_eq!(operacao.xml_enviado.as_deref(), Some(legado.as_str()));
    assert!(!emissor.journal().envio_nfe_em_voo(id).expect("sem reserva"));
    assert!(executor.pedidos().is_empty());
}

#[test]
fn confirmar_nfe_recusa_xml_externo_novo_de_outro_certificado_sem_reserva() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let dir_outro = diretorio();
    let pfx_outro = pfx(&dir_outro);
    let certificado_outro = CertificadoA1::abrir(&pfx_outro, SENHA, &empresa).expect("A1 outro");
    let xml = nota()
        .para_xml_assinado(&certificado_outro)
        .expect("assina NF-e");
    conferir_assinatura_padrao_nfe(&xml, "NFe", "infNFe");
    let chave = nota().chave().expect("chave");
    let caminho = dir.join("journal-xml-externo-outro-certificado.db");
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let preparada = emissor.preparar_nfe_xml(&xml).expect("prepara XML externo");
    let id = preparada.id();
    let erro = emissor
        .confirmar_nfe(id)
        .expect_err("certificado de outra empresa deve ser recusado");
    assert!(matches!(erro, ErroEmissor::CertificadoDeOutraEmpresa));
    let operacao = emissor.journal().operacao(id).expect("operação");
    assert_eq!(operacao.estado, EstadoOperacao::Preparada);
    assert!(operacao.xml_enviado.is_none());
    assert!(
        !emissor
            .journal()
            .envio_nfe_em_voo(id)
            .expect("sem envio em voo")
    );
    drop(emissor);
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
    let reservas: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM reservas_nfe WHERE operacao = ?1",
            [id],
            |row| row.get(0),
        )
        .expect("reservas");
    assert_eq!(reservas, 0);
    assert!(executor.pedidos().is_empty());
}

#[test]
fn nao_encontrada_retransmite_xml_enviado_legado_nfe() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (nome, externo) in [("preparado", false), ("externo", true)] {
        let dir = diretorio();
        let pfx_bytes = pfx(&dir);
        let xml_sem_assinatura = nota().para_xml().expect("XML");
        let chave = nota().chave().expect("chave");
        let legado = sem_declaracao_xml(&assinar_xmlsec_legado(
            &xml_sem_assinatura,
            "</NFe>",
            &dir,
            "infNFe",
            carimbar::dsig::ALG_RSA_SHA1,
            carimbar::dsig::ALG_SHA1,
        ));
        let legado = legado_com_marcador(legado);
        let xml_preparado = if externo {
            legado.clone()
        } else {
            xml_sem_assinatura
        };
        let caminho = dir.join("journal-nao-encontrada.db");
        let id = preparar_nao_encontrada_nfe(
            &caminho,
            &empresa,
            chave.as_str(),
            &xml_preparado,
            Some(&legado),
        );
        let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        assert!(
            matches!(resultado, ResultadoNfe::Autorizada { .. }),
            "{nome}: {resultado:?}"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 1, "{nome}");
        assert_eq!(xml_nfe_do_corpo(&pedidos[0]), legado, "{nome}");
        let operacao = emissor.journal().operacao(id).expect("operação");
        assert_eq!(
            operacao.xml_enviado.as_deref(),
            Some(legado.as_str()),
            "{nome}"
        );
    }
}

#[test]
fn nao_encontrada_com_xml_enviado_de_outro_certificado_reassina_nfe() {
    let dir = diretorio();
    let dir_outro = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let pfx_outro = pfx(&dir_outro);
    let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
    let certificado_outro = CertificadoA1::abrir(&pfx_outro, SENHA, &empresa).expect("A1 outro");
    let xml_sem_assinatura = nota().para_xml().expect("XML");
    let chave = nota().chave().expect("chave");
    let legado = sem_declaracao_xml(&assinar_xmlsec_legado(
        &xml_sem_assinatura,
        "</NFe>",
        &dir_outro,
        "infNFe",
        carimbar::dsig::ALG_RSA_SHA1,
        carimbar::dsig::ALG_SHA1,
    ));
    let documento = Documento::parse(legado.as_bytes()).expect("XML legado");
    let verificacao =
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("legado válido");
    assert_eq!(
        verificacao.certificado_der(),
        certificado_outro.certificado_der()
    );
    let caminho = dir.join("journal-nao-encontrada.db");
    let id = preparar_nao_encontrada_nfe(
        &caminho,
        &empresa,
        chave.as_str(),
        &xml_sem_assinatura,
        Some(&legado),
    );
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    let enviado = xml_nfe_do_corpo(&pedidos[0]);
    assert_ne!(enviado, legado);
    let documento = conferir_assinatura_padrao_nfe(&enviado, "NFe", "infNFe");
    let verificacao =
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("verifica");
    let id_esperado = format!("NFe{}", chave.as_str());
    assert_eq!(verificacao.id(), id_esperado.as_str());
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
}

#[test]
fn nao_encontrada_com_xml_enviado_de_outro_id_reassina_nfe() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
    let xml_sem_assinatura = nota().para_xml().expect("XML");
    let chave = nota().chave().expect("chave");
    let mut outra = nota();
    outra.numero = 2;
    let xml_outra = outra.para_xml().expect("XML outra");
    assert_ne!(xml_outra, xml_sem_assinatura);
    let legado = sem_declaracao_xml(&assinar_xmlsec_legado(
        &xml_outra,
        "</NFe>",
        &dir,
        "infNFe",
        carimbar::dsig::ALG_RSA_SHA1,
        carimbar::dsig::ALG_SHA1,
    ));
    let caminho = dir.join("journal-nao-encontrada.db");
    let id = preparar_nao_encontrada_nfe(
        &caminho,
        &empresa,
        chave.as_str(),
        &xml_sem_assinatura,
        Some(&legado),
    );
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let resultado = emissor.confirmar_nfe(id).expect("confirma");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    let enviado = xml_nfe_do_corpo(&pedidos[0]);
    assert_ne!(enviado, legado);
    let documento = conferir_assinatura_padrao_nfe(&enviado, "NFe", "infNFe");
    let verificacao =
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("verifica");
    let id_esperado = format!("NFe{}", chave.as_str());
    assert_eq!(verificacao.id(), id_esperado.as_str());
    assert_eq!(verificacao.certificado_der(), certificado.certificado_der());
}

#[test]
fn nao_encontrada_sem_xml_enviado_assinado_reassina_nfe() {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (nome, ausente) in [("ausente", true), ("sem-assinatura", false)] {
        let dir = diretorio();
        let pfx_bytes = pfx(&dir);
        let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
        let xml_sem_assinatura = nota().para_xml().expect("XML");
        let chave = nota().chave().expect("chave");
        let caminho = dir.join("journal-nao-encontrada.db");
        let xml_enviado = if ausente {
            None
        } else {
            Some(xml_sem_assinatura.as_str())
        };
        let id = preparar_nao_encontrada_nfe(
            &caminho,
            &empresa,
            chave.as_str(),
            &xml_sem_assinatura,
            xml_enviado,
        );
        let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        assert!(
            matches!(resultado, ResultadoNfe::Autorizada { .. }),
            "{nome}: {resultado:?}"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 1, "{nome}");
        let enviado = xml_nfe_do_corpo(&pedidos[0]);
        assert_ne!(enviado, xml_sem_assinatura, "{nome}");
        let documento = conferir_assinatura_padrao_nfe(&enviado, "NFe", "infNFe");
        let verificacao =
            verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("verifica");
        let id_esperado = format!("NFe{}", chave.as_str());
        assert_eq!(verificacao.id(), id_esperado.as_str(), "{nome}");
        assert_eq!(
            verificacao.certificado_der(),
            certificado.certificado_der(),
            "{nome}"
        );
    }
}

#[test]
fn xml_externo_com_prefixo_nao_transmite_eventos_nfe() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let executor = ExecutorFalso::com(vec![
        resposta_evento_nf(128, 135, CHAVE_EVENTO),
        resposta_evento_nf(128, 135, CHAVE_EVENTO),
        resposta_inutilizacao_nf(102),
    ]);
    for (tipo, nome) in [
        (carimbar::TipoOperacao::CancelarNfe, "cancelamento"),
        (carimbar::TipoOperacao::CceNfe, "cce"),
        (carimbar::TipoOperacao::InutilizarNfe, "inutilizacao"),
    ] {
        let (mut emissor, id, legado) =
            preparar_evento_legado(&dir, &empresa, &pfx_bytes, &executor, tipo, nome);
        let documento = Documento::parse(legado.as_bytes()).expect("XML legado");
        verificar_com_perfil(&documento, PerfilAssinatura::NfeSha1).expect("legado válido");
        let erro = confirmar_evento_legado(&mut emissor, tipo, id)
            .expect_err("prefixo deve ser recusado antes da rede");
        assert!(
            matches!(
                erro,
                ErroEmissor::Assinatura(ErroDsig::FormatoNamespaceNaoPadrao)
            ),
            "{nome}: {erro:?}"
        );
        let operacao = emissor.journal().operacao(id).expect("operação");
        assert_eq!(operacao.estado, EstadoOperacao::Preparada, "{nome}");
        assert!(operacao.xml_enviado.is_none(), "{nome}");
        assert_eq!(operacao.xml_preparado, legado, "{nome}");
    }
    assert!(executor.pedidos().is_empty());
}

#[test]
fn nfe_transmitida_legada_continua_consultavel_sem_reescrita() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let certificado = CertificadoA1::abrir(&pfx_bytes, SENHA, &empresa).expect("A1");
    let nova = nota().para_xml_assinado(&certificado).expect("assina NF-e");
    conferir_assinatura_padrao_nfe(&nova, "NFe", "infNFe");
    let sem = remover_signature_nova(&nova);
    let legado = assinar_xmlsec_legado(
        &sem,
        "</NFe>",
        &dir,
        "infNFe",
        carimbar::dsig::ALG_RSA_SHA1,
        carimbar::dsig::ALG_SHA1,
    );
    let chave = nota().chave().expect("chave");
    let mut journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave.as_str(),
            &carimbar::hash_conteudo(&legado),
            &legado,
        )
        .expect("cria operação legada");
    assert!(
        journal
            .reivindicar_envio(operacao.id, &legado)
            .expect("enviada")
    );
    let executor = ExecutorFalso::com(vec![resposta_consulta("100", chave.as_str(), Some("100"))]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor");
    let resultado = emissor
        .confirmar_nfe(operacao.id)
        .expect("reconcilia operação legada");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    let atual = emissor.journal().operacao(operacao.id).expect("operação");
    assert_eq!(atual.estado, EstadoOperacao::Autorizada);
    assert_eq!(atual.xml_preparado, legado);
    assert_eq!(atual.xml_enviado.as_deref(), Some(legado.as_str()));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    assert!(
        pedidos[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeconsultaprotocolo4")
    );
    assert!(
        atual
            .xml_retorno
            .as_deref()
            .unwrap_or_default()
            .contains("<ds:Signature")
    );
}

fn evento_cancelamento_nf(seq: u8) -> EventoCancelamento {
    EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        chave: CHAVE_EVENTO.to_owned(),
        protocolo: "135260000000001".to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        justificativa: "Cancelamento sintetico de teste".to_owned(),
        n_seq_evento: seq,
    }
}

fn evento_cce_nf(seq: u8) -> EventoCce {
    EventoCce {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        chave: CHAVE_EVENTO.to_owned(),
        dh_evento: "2026-11-09T10:00:00-03:00".to_owned(),
        correcao: "Correcao sintetica de teste".to_owned(),
        n_seq_evento: seq,
    }
}

fn inutilizacao_nf() -> Inutilizacao {
    Inutilizacao {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: Cnpj::parse(CNPJ).expect("CNPJ"),
        ano: 26,
        serie: 1,
        numero_inicial: 1,
        numero_final: 2,
        justificativa: "Inutilizacao sintetica de teste".to_owned(),
    }
}

fn resposta_evento_nf_com(
    cstat_lote: u16,
    cstat_inf: u16,
    chave: Option<&str>,
    tp_evento: Option<&str>,
    n_seq_evento: Option<u8>,
    tp_amb: Option<&str>,
) -> Resposta {
    let protocolo = if matches!(cstat_inf, 135 | 136 | 155) {
        "<nProt>135260000000001</nProt>"
    } else {
        ""
    };
    let chave = chave
        .map(|chave| format!("<chNFe>{chave}</chNFe>"))
        .unwrap_or_default();
    let tp_evento = tp_evento
        .map(|tp_evento| format!("<tpEvento>{tp_evento}</tpEvento>"))
        .unwrap_or_default();
    let n_seq_evento = n_seq_evento
        .map(|seq| format!("<nSeqEvento>{seq}</nSeqEvento>"))
        .unwrap_or_default();
    let tp_amb = tp_amb
        .map(|tp_amb| format!("<tpAmb>{tp_amb}</tpAmb>"))
        .unwrap_or_default();
    let corpo = format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>{cstat_lote}</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>{cstat_inf}</cStat><xMotivo>Motivo {cstat_inf}</xMotivo>{chave}{tp_evento}{n_seq_evento}{tp_amb}{protocolo}</infEvento></retEvento></retEnvEvento>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_evento_nf(cstat_lote: u16, cstat_inf: u16, chave: &str) -> Resposta {
    resposta_evento_nf_com(
        cstat_lote,
        cstat_inf,
        Some(chave),
        Some("110111"),
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn resposta_inutilizacao_nf_com(
    cstat: u16,
    cnpj: Option<&str>,
    serie: Option<&str>,
    n_nf_ini: Option<&str>,
    n_nf_fin: Option<&str>,
    ano: Option<&str>,
    modulo: Option<&str>,
    c_uf: Option<&str>,
    tp_amb: Option<&str>,
) -> Resposta {
    let protocolo = if cstat == 102 {
        "<nProt>135260000000001</nProt>"
    } else {
        ""
    };
    let campo = |nome: &str, valor: Option<&str>| {
        valor
            .map(|valor| format!("<{nome}>{valor}</{nome}>"))
            .unwrap_or_default()
    };
    let cnpj = campo("CNPJ", cnpj);
    let serie = campo("serie", serie);
    let n_nf_ini = campo("nNFIni", n_nf_ini);
    let n_nf_fin = campo("nNFFin", n_nf_fin);
    let ano = campo("ano", ano);
    let modulo = campo("mod", modulo);
    let c_uf = campo("cUF", c_uf);
    let tp_amb = campo("tpAmb", tp_amb);
    let corpo = format!(
        r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut>{tp_amb}{c_uf}{ano}{cnpj}{modulo}{serie}{n_nf_ini}{n_nf_fin}<cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo>{protocolo}</infInut></retInutNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_inutilizacao_nf(cstat: u16) -> Resposta {
    resposta_inutilizacao_nf_com(
        cstat,
        Some(CNPJ),
        Some("1"),
        Some("1"),
        Some("2"),
        Some("26"),
        Some("55"),
        Some("35"),
        Some("2"),
    )
}

fn criar_emissao_local_nfe(journal: &mut Journal, chave: &str, estado: EstadoOperacao) -> i64 {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    journal.garantir_empresa(&empresa).expect("empresa");
    let xml = "<NFe/>";
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave,
            &carimbar::hash_conteudo(xml),
            xml,
        )
        .expect("emissão local");
    assert!(
        journal
            .reivindicar_envio(operacao.id, xml)
            .expect("reivindica")
    );
    match estado {
        EstadoOperacao::Autorizada => {
            journal
                .marcar_autorizada(operacao.id, chave, "<nfeProc/>", Some("135"))
                .expect("autoriza");
        }
        EstadoOperacao::Cancelada => {
            journal
                .marcar_autorizada(operacao.id, chave, "<nfeProc/>", Some("135"))
                .expect("autoriza");
            journal
                .marcar_cancelada(operacao.id, "<evento/>")
                .expect("cancela");
        }
        _ => {}
    }
    operacao.id
}

#[test]
fn cancelamento_135_136_155_autoriza_operacao_e_cancela_emissao_local() {
    for codigo in [135_u16, 136, 155] {
        let dir = diretorio();
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        let cofre = cofre_com_a1(&dir, &empresa);
        let mut journal = Journal::em_memoria().expect("journal");
        let emissao_id =
            criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
        let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, codigo, CHAVE_EVENTO)]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
            .expect("prepara");
        let resultado = emissor
            .confirmar_cancelamento_nfe(preparada.id())
            .expect("confirma");
        assert!(
            matches!(resultado, ResultadoNfe::Cancelada { .. }),
            "{codigo}: {resultado:?}"
        );
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert!(
            operacao
                .xml_retorno
                .as_deref()
                .unwrap_or_default()
                .contains("<retEnvEvento")
        );
        assert_eq!(operacao.protocolo.as_deref(), Some("135260000000001"));
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
    }
}

#[test]
fn cancelamento_sem_emissao_local_ou_ja_cancelada_nao_devolve_erro() {
    for criar in [false, true] {
        let dir = diretorio();
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        let cofre = cofre_com_a1(&dir, &empresa);
        let mut journal = Journal::em_memoria().expect("journal");
        let emissao_id = if criar {
            Some(criar_emissao_local_nfe(
                &mut journal,
                CHAVE_EVENTO,
                EstadoOperacao::Cancelada,
            ))
        } else {
            None
        };
        let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 135, CHAVE_EVENTO)]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
            .expect("prepara");
        emissor
            .confirmar_cancelamento_nfe(preparada.id())
            .expect("confirma");
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        if let Some(id) = emissao_id {
            let emissao = emissor.journal().operacao(id).expect("emissão");
            assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        }
    }
}

#[test]
fn cancelamento_com_lote_128_e_573_rejeita_no_envio_inicial() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let mut journal = Journal::em_memoria().expect("journal");
    let emissao_id =
        criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
    let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 573, CHAVE_EVENTO)]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
        .expect("prepara");
    let resultado = emissor
        .confirmar_cancelamento_nfe(preparada.id())
        .expect("confirma");
    let ResultadoNfe::Rejeitada { codigo, .. } = resultado else {
        panic!("573 rejeita no envio inicial: {resultado:?}");
    };
    assert_eq!(codigo, "573");
    let operacao = emissor.journal().operacao(preparada.id()).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Rejeitada);
    let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
    assert_eq!(emissao.estado, EstadoOperacao::Autorizada);
}

#[test]
fn cce_135_autoriza_operacao_de_evento() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![resposta_evento_nf_com(
        128,
        135,
        Some(CHAVE_EVENTO),
        Some("110110"),
        None,
        None,
    )]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_cce_nfe(&evento_cce_nf(3))
        .expect("prepara CC-e");
    let resultado = emissor
        .confirmar_cce_nfe(preparada.id())
        .expect("confirma CC-e");
    let ResultadoNfe::EventoRegistrado {
        codigo,
        motivo,
        protocolo,
        ..
    } = resultado
    else {
        panic!("CC-e autorizada: {resultado:?}");
    };
    assert_eq!(codigo, 135);
    assert_eq!(motivo, "Motivo 135");
    assert_eq!(protocolo.as_deref(), Some("135260000000001"));
    let operacao = emissor.journal().operacao(preparada.id()).expect("op");
    assert_eq!(operacao.tipo, carimbar::TipoOperacao::CceNfe);
    assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
    assert!(
        operacao
            .xml_retorno
            .as_deref()
            .unwrap_or_default()
            .contains("<retEnvEvento")
    );
    let repetida = emissor
        .confirmar_cce_nfe(preparada.id())
        .expect("repete CC-e");
    let ResultadoNfe::EventoRegistrado { codigo, motivo, .. } = repetida else {
        panic!("CC-e repetida: {repetida:?}");
    };
    assert_eq!(codigo, 135);
    assert_eq!(motivo, "Motivo 135");
    let erro = emissor
        .reconciliar_cancelamento(preparada.id())
        .expect_err("reconciliação de NFS-e recusa CC-e");
    assert!(matches!(
        erro,
        ErroEmissor::OperacaoDeOutraEmpresa(alvo) if alvo == preparada.id()
    ));

    let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 135, CHAVE_EVENTO)]);
    let mut emissor = Emissor::novo(
        cofre_com_a1(&dir, &empresa),
        Journal::em_memoria().expect("journal"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let preparada = emissor
        .preparar_cce_nfe(&evento_cce_nf(3))
        .expect("prepara CC-e");
    let resultado = emissor
        .confirmar_cce_nfe(preparada.id())
        .expect("confirma CC-e com tipo divergente");
    assert!(
        matches!(resultado, ResultadoNfe::Desconhecida { .. }),
        "{resultado:?}"
    );
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("op")
            .estado,
        EstadoOperacao::Desconhecida
    );
}

#[test]
fn inutilizacao_envio_inicial_102_563_e_256() {
    for codigo in [102_u16, 563, 256] {
        let dir = diretorio();
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        let cofre = cofre_com_a1(&dir, &empresa);
        let journal = Journal::em_memoria().expect("journal");
        let executor = ExecutorFalso::com(vec![resposta_inutilizacao_nf(codigo)]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_inutilizacao_nfe(&inutilizacao_nf())
            .expect("prepara inutilização");
        let resultado = emissor
            .confirmar_inutilizacao_nfe(preparada.id())
            .expect("confirma inutilização");
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        if codigo == 102 {
            let ResultadoNfe::EventoRegistrado {
                codigo: retorno,
                protocolo,
                ..
            } = resultado
            else {
                panic!("102 homologa: {resultado:?}");
            };
            assert_eq!(retorno, 102);
            assert_eq!(protocolo.as_deref(), Some("135260000000001"));
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
            assert!(
                operacao
                    .xml_retorno
                    .as_deref()
                    .unwrap_or_default()
                    .contains("<retInutNFe")
            );
        } else {
            let ResultadoNfe::Rejeitada {
                codigo: retorno, ..
            } = resultado
            else {
                panic!("{codigo} rejeita: {resultado:?}");
            };
            assert_eq!(retorno, codigo.to_string());
            assert_eq!(operacao.estado, EstadoOperacao::Rejeitada);
        }
    }
}

#[test]
fn reconciliacao_evento_573_reenvia_mesmo_xml_e_marca_comprovante_indisponivel() {
    for criar in [false, true] {
        let dir = diretorio();
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        let cofre = cofre_com_a1(&dir, &empresa);
        let mut journal = Journal::em_memoria().expect("journal");
        let emissao_id = if criar {
            Some(criar_emissao_local_nfe(
                &mut journal,
                CHAVE_EVENTO,
                EstadoOperacao::Autorizada,
            ))
        } else {
            None
        };
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "leitura",
            ))),
            Ok(resposta_evento_nf(128, 573, CHAVE_EVENTO)),
        ]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_cancelamento_nfe(&evento_cancelamento_nf(2))
            .expect("prepara");
        let inicial = emissor
            .confirmar_cancelamento_nfe(preparada.id())
            .expect("envio incerto");
        assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
        let desconhecida = emissor.journal().operacao(preparada.id()).expect("op");
        assert_eq!(desconhecida.estado, EstadoOperacao::Desconhecida);
        let xml_salvo = desconhecida.xml_enviado.expect("XML assinado salvo");
        assert!(xml_salvo.contains("Signature"));
        assert!(xml_salvo.contains("<nSeqEvento>2</nSeqEvento>"));

        let resultado = emissor
            .reconciliar_cancelamento_nfe(preparada.id())
            .expect("reconcilia");
        assert!(matches!(
            &resultado,
            ResultadoNfe::Cancelada {
                protocolo: None,
                ..
            }
        ));
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert!(operacao.protocolo.is_none());
        assert!(operacao.xml_retorno.is_none());
        assert_eq!(operacao.erro.as_deref(), Some("573: Motivo 573"));
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2);
        assert_eq!(pedidos[0].corpo, pedidos[1].corpo);
        assert!(String::from_utf8_lossy(&pedidos[1].corpo).contains("<nSeqEvento>2</nSeqEvento>"));
        let repetido = emissor
            .confirmar_cancelamento_nfe(preparada.id())
            .expect("releitura");
        assert_eq!(repetido, resultado);
        let reconciliado = emissor
            .reconciliar_cancelamento_nfe(preparada.id())
            .expect("releitura reconciliação");
        assert_eq!(reconciliado, resultado);
        assert_eq!(executor.pedidos().len(), 2);
        if let Some(id) = emissao_id {
            let emissao = emissor.journal().operacao(id).expect("emissão");
            assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        }
    }
}

#[test]
fn reconciliacao_inutilizacao_563_marca_comprovante_indisponivel_e_256_rejeita() {
    for (codigo, autorizada) in [(563_u16, true), (256, false)] {
        let dir = diretorio();
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        let cofre = cofre_com_a1(&dir, &empresa);
        let journal = Journal::em_memoria().expect("journal");
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "leitura",
            ))),
            Ok(resposta_inutilizacao_nf(codigo)),
        ]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let preparada = emissor
            .preparar_inutilizacao_nfe(&inutilizacao_nf())
            .expect("prepara");
        let inicial = emissor
            .confirmar_inutilizacao_nfe(preparada.id())
            .expect("envio incerto");
        assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
        let resultado = emissor
            .reconciliar_inutilizacao_nfe(preparada.id())
            .expect("reconcilia");
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        if autorizada {
            let ResultadoNfe::EventoRegistrado {
                protocolo,
                codigo: retorno,
                motivo,
                xml,
                ..
            } = &resultado
            else {
                panic!("563 autoriza na reconciliação: {resultado:?}");
            };
            assert_eq!(*retorno, 563);
            assert_eq!(motivo, "Motivo 563");
            assert_eq!(protocolo.as_deref(), None);
            assert!(xml.is_empty());
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            assert_eq!(operacao.erro.as_deref(), Some("563: Motivo 563"));
        } else {
            let ResultadoNfe::Rejeitada {
                codigo: retorno, ..
            } = resultado
            else {
                panic!("256 rejeita: {resultado:?}");
            };
            assert_eq!(retorno, "256");
            assert_eq!(operacao.estado, EstadoOperacao::Rejeitada);
        }
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2);
        assert_eq!(pedidos[0].corpo, pedidos[1].corpo);
    }
}

#[test]
fn eventos_validam_entrada_e_kill_switch_antes_de_criar_operacao() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let cofre = cofre_com_a1(&dir, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let mut cancelamento = evento_cancelamento_nf(0);
    assert!(emissor.preparar_cancelamento_nfe(&cancelamento).is_err());
    cancelamento = evento_cancelamento_nf(21);
    assert!(emissor.preparar_cancelamento_nfe(&cancelamento).is_err());
    cancelamento = evento_cancelamento_nf(1);
    cancelamento.chave = "123".to_owned();
    assert!(emissor.preparar_cancelamento_nfe(&cancelamento).is_err());
    cancelamento = evento_cancelamento_nf(1);
    cancelamento.justificativa = "curta".to_owned();
    assert!(emissor.preparar_cancelamento_nfe(&cancelamento).is_err());

    let mut cce = evento_cce_nf(0);
    assert!(emissor.preparar_cce_nfe(&cce).is_err());
    cce = evento_cce_nf(1);
    cce.correcao = "curta".to_owned();
    assert!(emissor.preparar_cce_nfe(&cce).is_err());

    let mut inutilizacao = inutilizacao_nf();
    inutilizacao.ano = 100;
    assert!(emissor.preparar_inutilizacao_nfe(&inutilizacao).is_err());
    inutilizacao = inutilizacao_nf();
    inutilizacao.serie = 1000;
    assert!(emissor.preparar_inutilizacao_nfe(&inutilizacao).is_err());
    inutilizacao = inutilizacao_nf();
    inutilizacao.numero_inicial = 0;
    assert!(emissor.preparar_inutilizacao_nfe(&inutilizacao).is_err());
    inutilizacao = inutilizacao_nf();
    inutilizacao.numero_inicial = 5;
    inutilizacao.numero_final = 2;
    assert!(emissor.preparar_inutilizacao_nfe(&inutilizacao).is_err());
    inutilizacao = inutilizacao_nf();
    inutilizacao.justificativa = "curta".to_owned();
    assert!(emissor.preparar_inutilizacao_nfe(&inutilizacao).is_err());

    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        0
    );

    let journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    journal.promover_empresa(&empresa, "a1").expect("produção");
    let cofre = cofre_com_a1(&dir, &empresa);
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchFixo(false)),
    )
    .expect("emissor");
    let mut evento = evento_cancelamento_nf(1);
    evento.ambiente = TpAmb::Producao;
    assert!(matches!(
        emissor.preparar_cancelamento_nfe(&evento),
        Err(carimbar::ErroEmissor::ProducaoBloqueada)
    ));
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Producao)
            .expect("total"),
        0
    );
}

fn pfx_para(dir: &Path, cnpj: &str) -> Vec<u8> {
    let dir = dir.join(format!("pki-{cnpj}"));
    std::fs::create_dir_all(&dir).expect("diretório da PKI");
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx = dir.join("a1.p12");
    openssl(&[
        "req",
        "-x509",
        "-nodes",
        "-sha256",
        "-days",
        "3650",
        "-newkey",
        "rsa:2048",
        "-keyout",
        chave.to_str().expect("utf8"),
        "-out",
        cert.to_str().expect("utf8"),
        "-subj",
        "/CN=EMPRESA SINTETICA NFE",
        "-addext",
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj}"),
    ]);
    openssl(&[
        "pkcs12",
        "-export",
        "-in",
        cert.to_str().expect("utf8"),
        "-inkey",
        chave.to_str().expect("utf8"),
        "-out",
        pfx.to_str().expect("utf8"),
        "-passout",
        "env:CARIMBAR_SENHA_TESTE",
    ]);
    std::fs::read(pfx).expect("pfx")
}

fn cofre_para(pfx_bytes: &[u8], empresa: &Cnpj) -> Cofre {
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre.importar(empresa, "a1", pfx_bytes, SENHA).expect("A1");
    cofre
}

fn abrir_emissor<'a>(
    caminho: &Path,
    pfx_bytes: &[u8],
    empresa: &Cnpj,
    executor: &'a dyn Executor,
) -> Emissor<'a> {
    let cofre = cofre_para(pfx_bytes, empresa);
    let journal = Journal::abrir(caminho).expect("conexão do journal");
    Emissor::novo(cofre, journal, *empresa, executor).expect("emissor")
}

fn abrir_emissor_em<'a>(
    caminho: &Path,
    pfx_bytes: &[u8],
    empresa: &Cnpj,
    executor: &'a dyn Executor,
    instante: std::time::SystemTime,
) -> Emissor<'a> {
    let cofre = cofre_para(pfx_bytes, empresa);
    let journal = Journal::abrir(caminho).expect("conexão do journal");
    Emissor::novo(cofre, journal, *empresa, executor)
        .expect("emissor")
        .com_relogio(instante)
}

fn abrir_emissor_com_assinante<'a>(
    caminho: &Path,
    pfx_bytes: &[u8],
    empresa: &Cnpj,
    executor: &'a dyn Executor,
    assinante: &'a dyn Signer,
) -> Emissor<'a> {
    let cofre = cofre_para(pfx_bytes, empresa);
    let journal = Journal::abrir(caminho).expect("conexão do journal");
    Emissor::novo(cofre, journal, *empresa, executor)
        .expect("emissor")
        .com_assinante(assinante)
        .expect("assinante")
}

fn preparar_operacao_arquivo(
    caminho: &Path,
    empresa: &Cnpj,
    ambiente: TpAmb,
    nota: &NotaFiscal,
) -> (i64, String) {
    let mut journal = Journal::abrir(caminho).expect("journal de preparação");
    journal.garantir_empresa(empresa).expect("empresa");
    let xml = nota.para_xml().expect("XML da NF-e");
    let chave = nota.chave().expect("chave da NF-e");
    let (operacao, nova) = journal
        .criar(
            empresa,
            ambiente,
            carimbar::TipoOperacao::EmitirNfe,
            chave.as_str(),
            &carimbar::hash_conteudo(&xml),
            &xml,
        )
        .expect("cria operação NF-e");
    assert!(nova);
    (operacao.id, chave.as_str().to_owned())
}

struct AssinanteEspiao {
    certificado: CertificadoA1,
    assinaturas: Arc<AtomicUsize>,
}

impl AssinanteEspiao {
    fn novo(pfx_bytes: &[u8], empresa: &Cnpj, assinaturas: Arc<AtomicUsize>) -> Self {
        Self {
            certificado: CertificadoA1::abrir(pfx_bytes, SENHA, empresa)
                .expect("certificado do assinante"),
            assinaturas,
        }
    }
}

impl Signer for AssinanteEspiao {
    fn certificado_der(&self) -> &[u8] {
        self.certificado.certificado_der()
    }

    fn assinar_rsa_sha256(&self, dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        self.assinaturas.fetch_add(1, Ordering::SeqCst);
        self.certificado
            .assinar_rsa_sha256(dados)
            .map_err(|erro| ErroDsig::Assinante(erro.to_string()))
    }

    fn assinar_rsa_sha1_nfe(&self, dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        self.assinaturas.fetch_add(1, Ordering::SeqCst);
        self.certificado
            .assinar_rsa_sha1_nfe(dados)
            .map_err(|erro| ErroDsig::Assinante(erro.to_string()))
    }
}

struct EstadoBloqueio {
    bloquear: bool,
    entrou: bool,
    liberado: bool,
}

struct ExecutorBloqueante {
    respostas: Mutex<VecDeque<Result<Resposta, ErroEnvio>>>,
    pedidos: Mutex<Vec<Requisicao>>,
    estado: Mutex<EstadoBloqueio>,
    condicao: Condvar,
}

impl ExecutorBloqueante {
    fn com_respostas(respostas: Vec<Resposta>) -> Self {
        Self {
            respostas: Mutex::new(respostas.into_iter().map(Ok).collect()),
            pedidos: Mutex::new(Vec::new()),
            estado: Mutex::new(EstadoBloqueio {
                bloquear: true,
                entrou: false,
                liberado: false,
            }),
            condicao: Condvar::new(),
        }
    }

    fn esperar_entrada(&self) -> bool {
        let limite = std::time::Instant::now() + std::time::Duration::from_secs(15);
        let mut estado = self.estado.lock().expect("estado do bloqueio");
        while !estado.entrou {
            let restante = limite.saturating_duration_since(std::time::Instant::now());
            if restante.is_zero() {
                return false;
            }
            let (novo, _) = self
                .condicao
                .wait_timeout(estado, restante)
                .expect("espera do bloqueio");
            estado = novo;
        }
        true
    }

    fn liberar(&self) {
        let mut estado = self.estado.lock().expect("estado do bloqueio");
        estado.liberado = true;
        self.condicao.notify_all();
    }

    fn pedidos(&self) -> usize {
        self.pedidos.lock().expect("pedidos").len()
    }
}

impl Executor for ExecutorBloqueante {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos
            .lock()
            .expect("pedidos")
            .push(requisicao.clone());
        let mut estado = self.estado.lock().expect("estado do bloqueio");
        if estado.bloquear {
            estado.bloquear = false;
            estado.entrou = true;
            self.condicao.notify_all();
            while !estado.liberado {
                estado = self.condicao.wait(estado).expect("espera da liberação");
            }
        }
        drop(estado);
        self.respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .expect("resposta")
    }
}

struct LiberarNoDrop<'a>(&'a ExecutorBloqueante);

impl Drop for LiberarNoDrop<'_> {
    fn drop(&mut self) {
        self.0.liberar();
    }
}

fn cenario_conflito_terminal(
    dir: &Path,
    pfx_bytes: &[u8],
    nome: &str,
    empresa: &Cnpj,
    cstat_setup: &str,
    cancelar: bool,
) {
    let caminho = dir.join(format!("journal-{nome}.db"));
    let _ = std::fs::remove_file(&caminho);
    let nota_a = nota();
    let mut nota_b = nota();
    nota_b.c_nf = "87654321".to_owned();
    let (id_a, chave_a) = preparar_operacao_arquivo(&caminho, empresa, TpAmb::Homologacao, &nota_a);
    let (id_b, chave_b) = preparar_operacao_arquivo(&caminho, empresa, TpAmb::Homologacao, &nota_b);
    let executor = ExecutorFalso::com(vec![
        resposta_autorizacao(&chave_a, cstat_setup),
        resposta_autorizacao(&chave_b, "100"),
    ]);
    {
        let mut emissor = abrir_emissor(&caminho, pfx_bytes, empresa, &executor);
        let resultado = emissor.confirmar_nfe(id_a).expect("confirma A terminal");
        assert!(
            matches!(
                resultado,
                ResultadoNfe::Autorizada { .. }
                    | ResultadoNfe::Denegada { .. }
                    | ResultadoNfe::Rejeitada { .. }
            ),
            "{nome}: resultado de A inesperado: {resultado:?}"
        );
        if cancelar {
            let mut aux = Journal::abrir(&caminho).expect("journal auxiliar");
            assert!(
                aux.cancelar_emissao_nfe(empresa, TpAmb::Homologacao, &chave_a)
                    .expect("cancelar A")
            );
        }
        let esperado = if cancelar {
            EstadoOperacao::Cancelada
        } else if cstat_setup == "110" {
            EstadoOperacao::Denegada
        } else {
            EstadoOperacao::Autorizada
        };
        assert_eq!(
            emissor.journal().operacao(id_a).expect("op A").estado,
            esperado,
            "{nome}"
        );
    }
    let pedidos_antes = executor.pedidos().len();
    let barreira = Barrier::new(2);
    let abertura = Mutex::new(());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|escopo| {
        for papel in 0..2_usize {
            let caminho = &caminho;
            let empresa = *empresa;
            let executor = &executor;
            let barreira = &barreira;
            let abertura = &abertura;
            let tx = tx.clone();
            let id = if papel == 0 { id_a } else { id_b };
            escopo.spawn(move || {
                let contador = Arc::new(AtomicUsize::new(0));
                let assinante = AssinanteEspiao::novo(pfx_bytes, &empresa, Arc::clone(&contador));
                let mut emissor = {
                    let _abertura = abertura.lock().expect("serializa abertura");
                    abrir_emissor_com_assinante(caminho, pfx_bytes, &empresa, executor, &assinante)
                };
                barreira.wait();
                let resultado = emissor.confirmar_nfe(id);
                tx.send((papel, resultado, contador.load(Ordering::SeqCst)))
                    .expect("envia resultado");
            });
        }
        drop(tx);
        let mut resultados: Vec<Option<(Result<ResultadoNfe, ErroEmissor>, usize)>> =
            vec![None, None];
        for _ in 0..2 {
            let (papel, resultado, assinaturas) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("resultado do cenário");
            resultados[papel] = Some((resultado, assinaturas));
        }
        let (resultado_a, assinaturas_a) = resultados[0].take().expect("resultado A");
        let (resultado_b, assinaturas_b) = resultados[1].take().expect("resultado B");
        assert_eq!(assinaturas_a, 0, "{nome}: A terminal não pode assinar");
        assert_eq!(assinaturas_b, 0, "{nome}: B em conflito não pode assinar");
        assert!(
            resultado_a.is_ok(),
            "{nome}: A terminal deve devolver resultado salvo: {resultado_a:?}"
        );
        assert!(
            matches!(resultado_b, Err(ErroEmissor::ConflitoIdempotencia { .. })),
            "{nome}: B deve receber conflito: {resultado_b:?}"
        );
        assert_eq!(
            executor.pedidos().len(),
            pedidos_antes,
            "{nome}: conflito não pode gerar pedido"
        );
    });
}

#[test]
fn r2a_mesma_operacao_confirmada_duas_vezes() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let nota = nota();
    let xml = nota.para_xml().expect("XML");
    let chave = nota.chave().expect("chave");

    let caminho = dir.join("journal-r2a-denegada.db");
    let _ = std::fs::remove_file(&caminho);
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfe,
                chave.as_str(),
                &carimbar::hash_conteudo(&xml),
                &xml,
            )
            .expect("cria operação");
        let id = operacao.id;
        drop(journal);
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(&format!(
            "CREATE TRIGGER corrida_denegada BEFORE UPDATE OF estado ON operacoes
             WHEN NEW.estado = 'enviada'
             BEGIN
               UPDATE operacoes
                  SET estado = 'denegada', chave_nfse = '{chave}',
                      protocolo = '135260000000001', erro = '110: Uso Denegado'
                WHERE id = OLD.id;
               SELECT RAISE(IGNORE);
             END;"
        ))
        .expect("trigger de corrida");
        let executor = ExecutorFalso::com(vec![]);
        let barreira = Barrier::new(2);
        let abertura = Mutex::new(());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|escopo| {
            for _ in 0..2 {
                let caminho = &caminho;
                let pfx_bytes = &pfx_bytes;
                let executor = &executor;
                let barreira = &barreira;
                let abertura = &abertura;
                let tx = tx.clone();
                escopo.spawn(move || {
                    let cofre = cofre_para(pfx_bytes, &empresa);
                    let journal = Journal::abrir(caminho).expect("conexão");
                    let contador = Arc::new(AtomicUsize::new(0));
                    let assinante =
                        AssinanteEspiao::novo(pfx_bytes, &empresa, Arc::clone(&contador));
                    let mut emissor = {
                        let _abertura = abertura.lock().expect("serializa abertura");
                        Emissor::novo(cofre, journal, empresa, executor)
                            .expect("emissor")
                            .com_assinante(&assinante)
                            .expect("assinante")
                    };
                    barreira.wait();
                    let resultado = emissor.confirmar_nfe(id);
                    tx.send((resultado, contador.load(Ordering::SeqCst)))
                        .expect("envia resultado");
                });
            }
            drop(tx);
            for _ in 0..2 {
                let (resultado, assinaturas) = rx
                    .recv_timeout(std::time::Duration::from_secs(30))
                    .expect("resultado da corrida denegada");
                assert_eq!(assinaturas, 0, "perdedor não pode assinar");
                match resultado {
                    Ok(ResultadoNfe::Denegada {
                        operacao,
                        chave: retorno,
                        protocolo,
                        codigo,
                        motivo,
                    }) => {
                        assert_eq!(operacao, id);
                        assert_eq!(retorno.as_str(), chave.as_str());
                        assert_eq!(protocolo.as_deref(), Some("135260000000001"));
                        assert_eq!(codigo, "110");
                        assert_eq!(motivo, "Uso Denegado");
                    }
                    outro => panic!("esperava denegada salva: {outro:?}"),
                }
            }
        });
        assert!(executor.pedidos().is_empty());
        let journal = Journal::abrir(&caminho).expect("journal final");
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::Denegada
        );
    }

    let caminho = dir.join("journal-r2a-em-voo.db");
    let _ = std::fs::remove_file(&caminho);
    let (id, chave_txt) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota);
    let executor = ExecutorBloqueante::com_respostas(vec![
        resposta_autorizacao(&chave_txt, "100"),
        resposta_autorizacao(&chave_txt, "100"),
    ]);
    let barreira = Barrier::new(2);
    let abertura = Mutex::new(());
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::scope(|escopo| {
        let liberar = LiberarNoDrop(&executor);
        {
            let caminho = &caminho;
            let pfx_bytes = &pfx_bytes;
            let executor = &executor;
            let barreira = &barreira;
            let abertura = &abertura;
            let tx = tx.clone();
            escopo.spawn(move || {
                let cofre = cofre_para(pfx_bytes, &empresa);
                let journal = Journal::abrir(caminho).expect("conexão");
                let contador = Arc::new(AtomicUsize::new(0));
                let assinante = AssinanteEspiao::novo(pfx_bytes, &empresa, Arc::clone(&contador));
                let mut emissor = {
                    let _abertura = abertura.lock().expect("serializa abertura");
                    Emissor::novo(cofre, journal, empresa, executor)
                        .expect("emissor")
                        .com_assinante(&assinante)
                        .expect("assinante")
                };
                barreira.wait();
                let resultado = emissor.confirmar_nfe(id);
                tx.send((0_usize, resultado, contador.load(Ordering::SeqCst)))
                    .expect("envia resultado vencedor");
            });
        }
        {
            let caminho = &caminho;
            let pfx_bytes = &pfx_bytes;
            let executor = &executor;
            let barreira = &barreira;
            let abertura = &abertura;
            let tx = tx.clone();
            escopo.spawn(move || {
                let cofre = cofre_para(pfx_bytes, &empresa);
                let journal = Journal::abrir(caminho).expect("conexão");
                let contador = Arc::new(AtomicUsize::new(0));
                let assinante = AssinanteEspiao::novo(pfx_bytes, &empresa, Arc::clone(&contador));
                let mut emissor = {
                    let _abertura = abertura.lock().expect("serializa abertura");
                    Emissor::novo(cofre, journal, empresa, executor)
                        .expect("emissor")
                        .com_assinante(&assinante)
                        .expect("assinante")
                };
                barreira.wait();
                assert!(
                    executor.esperar_entrada(),
                    "vencedor deveria estar em voo no transporte"
                );
                let resultado = emissor.confirmar_nfe(id);
                tx.send((1_usize, resultado, contador.load(Ordering::SeqCst)))
                    .expect("envia resultado perdedor");
            });
        }
        drop(tx);
        let (papel_perdedor, perdedor, assinaturas_perdedor) = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("resultado do perdedor em voo");
        let pedidos_em_voo = executor.pedidos();
        liberar.0.liberar();
        let (papel_vencedor, vencedor, assinaturas_vencedor) = rx
            .recv_timeout(std::time::Duration::from_secs(30))
            .expect("resultado do vencedor");
        assert_eq!(papel_perdedor, 1);
        assert_eq!(papel_vencedor, 0);
        assert_eq!(assinaturas_perdedor, 0, "perdedor em voo não pode assinar");
        assert!(
            matches!(perdedor, Err(ErroEmissor::EmAndamento(_))),
            "perdedor em voo deveria receber EmAndamento: {perdedor:?}"
        );
        assert_eq!(pedidos_em_voo, 1);
        assert_eq!(assinaturas_vencedor, 1);
        assert!(
            matches!(vencedor, Ok(ResultadoNfe::Autorizada { .. })),
            "vencedor deveria autorizar: {vencedor:?}"
        );
    });
    assert_eq!(executor.pedidos(), 1);

    let caminho = dir.join("journal-r2a-enviada-sem-reserva.db");
    let _ = std::fs::remove_file(&caminho);
    let (id, chave_txt) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota);
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let xml = nota.para_xml().expect("XML");
        assert!(
            journal
                .reivindicar_envio(id, &xml)
                .expect("marca enviada sem reserva em voo")
        );
    }
    let executor = ExecutorFalso::com(vec![resposta_consulta("100", &chave_txt, Some("100"))]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let resultado = emissor
        .confirmar_nfe(id)
        .expect("Enviada sem reserva em voo deve reconciliar");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn r2b_reivindicacao_vencida_reconcilia() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let nota = nota();
    let chave = nota.chave().expect("chave").as_str().to_owned();
    let caminho = dir.join("journal-reivindicacao-vencida.db");
    let _ = std::fs::remove_file(&caminho);
    let (id, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota);
    let xml = nota.para_xml().expect("XML");
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        assert!(journal.reivindicar_envio(id, &xml).expect("marca enviada"));
    }
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS reservas_nfe (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             serie INTEGER NOT NULL,
             numero INTEGER NOT NULL,
             operacao INTEGER NOT NULL,
             em_voo INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (empresa, ambiente, serie, numero)
         );",
    )
    .expect("tabela de reservas");
    conn.execute(
        "INSERT INTO reservas_nfe (empresa, ambiente, serie, numero, operacao, em_voo)
         VALUES (?1, 'homologacao', 1, 1, ?2, ?3)",
        rusqlite::params![empresa.as_str(), id, i64::MAX],
    )
    .expect("reserva ativa");
    let executor = ExecutorFalso::com(vec![resposta_consulta("100", &chave, Some("100"))]);
    let contador = Arc::new(AtomicUsize::new(0));
    let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::clone(&contador));
    let mut emissor =
        abrir_emissor_com_assinante(&caminho, &pfx_bytes, &empresa, &executor, &assinante);
    let ativa = emissor
        .confirmar_nfe(id)
        .expect_err("reivindicação ativa deve devolver EmAndamento");
    assert!(matches!(ativa, ErroEmissor::EmAndamento(outro) if outro == id));
    assert!(executor.pedidos().is_empty());
    assert_eq!(contador.load(Ordering::SeqCst), 0);
    conn.execute(
        "UPDATE reservas_nfe SET em_voo = 1 WHERE operacao = ?1",
        [id],
    )
    .expect("vence a reivindicação");
    let resultado = emissor
        .confirmar_nfe(id)
        .expect("reivindicação vencida deve reconciliar");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
    assert_eq!(contador.load(Ordering::SeqCst), 0);
}

#[test]
fn r2b_prazo_da_reivindicacao_excede_timeout_do_transporte() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let caminho = dir.join("journal-prazo-reivindicacao.db");
    let _ = std::fs::remove_file(&caminho);
    let (id, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota);
    let agora = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("relógio")
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    let mut journal = Journal::abrir(&caminho).expect("journal");
    assert!(
        journal
            .reivindicar_nfe(id, &empresa, TpAmb::Homologacao, 1, 1)
            .expect("reivindica")
    );
    drop(journal);
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
    let prazo: i64 = conn
        .query_row(
            "SELECT em_voo FROM reservas_nfe WHERE operacao = ?1",
            [id],
            |row| row.get(0),
        )
        .expect("prazo");
    assert!(
        prazo > agora + 30,
        "prazo {prazo} deve exceder o timeout padrão do transporte"
    );
}

#[test]
fn com_assinante_recusa_certificado_de_outra_empresa() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let outra = Cnpj::parse("00000002000180").expect("CNPJ outro");
    let pfx_bytes = pfx(&dir);
    let pfx_outro = pfx_para(&dir, "00000002000180");
    let executor = ExecutorFalso::com(vec![]);
    let assinante_outro = AssinanteEspiao::novo(&pfx_outro, &outra, Arc::new(AtomicUsize::new(0)));
    let cofre = cofre_para(&pfx_bytes, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let erro = emissor
        .com_assinante(&assinante_outro)
        .expect_err("assinante de outra empresa deve ser recusado");
    assert!(matches!(erro, ErroEmissor::CertificadoDeOutraEmpresa));
    let cofre = cofre_para(&pfx_bytes, &empresa);
    let journal = Journal::em_memoria().expect("journal");
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::new(AtomicUsize::new(0)));
    emissor
        .com_assinante(&assinante)
        .expect("assinante da própria empresa deve ser aceito");
}

#[test]
fn r2b_operacao_antiga_em_voo_sem_reserva_bloqueia_outra() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let nota_a = nota();
    let mut nota_b = nota();
    nota_b.c_nf = "87654321".to_owned();
    let chave_b = nota_b.chave().expect("chave B").as_str().to_owned();
    let caminho = dir.join("journal-operacao-antiga-em-voo.db");
    let _ = std::fs::remove_file(&caminho);
    let (id_a, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
    let (id_b, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
    let xml_a = nota_a.para_xml().expect("XML A");
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        assert!(
            journal
                .reivindicar_envio(id_a, &xml_a)
                .expect("marca operação antiga em voo")
        );
    }
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
    let reservas: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM reservas_nfe WHERE operacao = ?1",
            [id_a],
            |row| row.get(0),
        )
        .expect("reservas");
    assert_eq!(reservas, 0);
    drop(conn);
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(&chave_b, "100")]);
    let contador = Arc::new(AtomicUsize::new(0));
    let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::clone(&contador));
    let mut emissor =
        abrir_emissor_com_assinante(&caminho, &pfx_bytes, &empresa, &executor, &assinante);
    let erro = emissor
        .confirmar_nfe(id_b)
        .expect_err("operação antiga em voo sem reserva deve bloquear a mesma série e número");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(contador.load(Ordering::SeqCst), 0);
    assert_eq!(executor.pedidos().len(), 0);
    assert_eq!(
        emissor.journal().operacao(id_b).expect("op B").estado,
        EstadoOperacao::Preparada
    );
}

#[test]
fn r2b_operacoes_diferentes_mesma_serie_numero() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let nota_a = nota();
    let mut nota_b = nota();
    nota_b.c_nf = "87654321".to_owned();
    let chave_b = nota_b.chave().expect("chave B").as_str().to_owned();

    cenario_conflito_terminal(&dir, &pfx_bytes, "denegada", &empresa, "110", false);
    cenario_conflito_terminal(&dir, &pfx_bytes, "autorizada", &empresa, "100", false);
    cenario_conflito_terminal(&dir, &pfx_bytes, "cancelada", &empresa, "100", true);

    {
        let caminho = dir.join("journal-em-voo-conflito.db");
        let _ = std::fs::remove_file(&caminho);
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let (id_b, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
        let executor = ExecutorBloqueante::com_respostas(vec![
            resposta_autorizacao(&chave_a, "100"),
            resposta_autorizacao(&chave_b, "100"),
        ]);
        let barreira = Barrier::new(2);
        let abertura = Mutex::new(());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|escopo| {
            let liberar = LiberarNoDrop(&executor);
            {
                let caminho = &caminho;
                let pfx_bytes = &pfx_bytes;
                let executor = &executor;
                let barreira = &barreira;
                let abertura = &abertura;
                let tx = tx.clone();
                escopo.spawn(move || {
                    let mut emissor = {
                        let _abertura = abertura.lock().expect("serializa abertura");
                        abrir_emissor(caminho, pfx_bytes, &empresa, executor)
                    };
                    barreira.wait();
                    let resultado = emissor.confirmar_nfe(id_a);
                    tx.send((0_usize, resultado, 0_usize))
                        .expect("envia resultado A");
                });
            }
            {
                let caminho = &caminho;
                let pfx_bytes = &pfx_bytes;
                let executor = &executor;
                let barreira = &barreira;
                let abertura = &abertura;
                let tx = tx.clone();
                escopo.spawn(move || {
                    let contador = Arc::new(AtomicUsize::new(0));
                    let assinante =
                        AssinanteEspiao::novo(pfx_bytes, &empresa, Arc::clone(&contador));
                    let mut emissor = {
                        let _abertura = abertura.lock().expect("serializa abertura");
                        abrir_emissor_com_assinante(
                            caminho, pfx_bytes, &empresa, executor, &assinante,
                        )
                    };
                    barreira.wait();
                    assert!(
                        executor.esperar_entrada(),
                        "A deveria estar em voo antes de B"
                    );
                    let resultado = emissor.confirmar_nfe(id_b);
                    tx.send((1_usize, resultado, contador.load(Ordering::SeqCst)))
                        .expect("envia resultado B");
                });
            }
            drop(tx);
            let (papel_b, resultado_b, assinaturas_b) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("resultado de B com A em voo");
            let pedidos_em_voo = executor.pedidos();
            liberar.0.liberar();
            let (papel_a, resultado_a, _) = rx
                .recv_timeout(std::time::Duration::from_secs(30))
                .expect("resultado de A após liberação");
            assert_eq!(papel_b, 1);
            assert_eq!(assinaturas_b, 0, "B em conflito não pode assinar");
            assert!(
                matches!(resultado_b, Err(ErroEmissor::ConflitoIdempotencia { .. })),
                "B com A em voo deveria conflitar: {resultado_b:?}"
            );
            assert_eq!(pedidos_em_voo, 1);
            assert_eq!(papel_a, 0);
            assert!(
                matches!(resultado_a, Ok(ResultadoNfe::Autorizada { .. })),
                "A em voo deveria autorizar: {resultado_a:?}"
            );
            assert_eq!(executor.pedidos(), 1);
        });
    }

    {
        let caminho = dir.join("journal-rejeitada-controle.db");
        let _ = std::fs::remove_file(&caminho);
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let (id_b, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
        let executor = ExecutorFalso::com(vec![
            resposta_autorizacao(&chave_a, "225"),
            resposta_autorizacao(&chave_b, "100"),
        ]);
        {
            let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
            let resultado = emissor.confirmar_nfe(id_a).expect("A rejeitada");
            assert!(matches!(resultado, ResultadoNfe::Rejeitada { .. }));
            assert_eq!(
                emissor.journal().operacao(id_a).expect("op A").estado,
                EstadoOperacao::Rejeitada
            );
        }
        let contador = Arc::new(AtomicUsize::new(0));
        let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::clone(&contador));
        let mut emissor =
            abrir_emissor_com_assinante(&caminho, &pfx_bytes, &empresa, &executor, &assinante);
        let resultado = emissor.confirmar_nfe(id_b).expect("B após rejeitada");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        assert_eq!(contador.load(Ordering::SeqCst), 1);
        assert_eq!(
            emissor.journal().operacao(id_b).expect("op B").estado,
            EstadoOperacao::Autorizada
        );
        assert_eq!(executor.pedidos().len(), 2);
    }

    {
        let caminho = dir.join("journal-nao-encontrada-controle.db");
        let _ = std::fs::remove_file(&caminho);
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let (id_b, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
        let executor = ExecutorFalso::com(vec![
            resposta_lote_cstat("108", "Servico Paralisado Momentaneamente"),
            resposta_consulta("217", &chave_a, None),
            resposta_autorizacao(&chave_b, "100"),
        ]);
        {
            let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
            let resultado = emissor.confirmar_nfe(id_a).expect("A desconhecida");
            assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
            let reconciliada = emissor.reconciliar_nfe(id_a).expect("A não encontrada");
            assert!(matches!(reconciliada, ResultadoNfe::NaoEncontrada { .. }));
            assert_eq!(
                emissor.journal().operacao(id_a).expect("op A").estado,
                EstadoOperacao::NaoEncontrada
            );
        }
        let contador = Arc::new(AtomicUsize::new(0));
        let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::clone(&contador));
        let mut emissor =
            abrir_emissor_com_assinante(&caminho, &pfx_bytes, &empresa, &executor, &assinante);
        let resultado = emissor.confirmar_nfe(id_b).expect("B após não encontrada");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        assert_eq!(contador.load(Ordering::SeqCst), 1);
        assert_eq!(
            emissor.journal().operacao(id_b).expect("op B").estado,
            EstadoOperacao::Autorizada
        );
        assert_eq!(executor.pedidos().len(), 3);
    }

    {
        let caminho = dir.join("journal-falha-antes-do-envio.db");
        let _ = std::fs::remove_file(&caminho);
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Timeout("escrita"))),
            Ok(resposta_autorizacao(&chave_a, "100")),
        ]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let erro = emissor
            .confirmar_nfe(id_a)
            .expect_err("falha antes do envio");
        assert!(matches!(erro, ErroEmissor::Nfe(_)));
        assert_eq!(
            emissor.journal().operacao(id_a).expect("op A").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
        let resultado = emissor
            .confirmar_nfe(id_a)
            .expect("mesma operação retoma a própria reserva");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        assert_eq!(executor.pedidos().len(), 2);
    }

    {
        let caminho = dir.join("journal-aborta-reserva.db");
        let _ = std::fs::remove_file(&caminho);
        let pfx_outro = pfx_para(&dir, CNPJ);
        let certificado_outro =
            CertificadoA1::abrir(&pfx_outro, SENHA, &empresa).expect("certificado outro");
        let xml_assinado = nota_a
            .para_xml_assinado(&certificado_outro)
            .expect("XML assinado por outro certificado");
        let chave_a = nota_a.chave().expect("chave A");
        let (id_b, chave_b) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
        let id_a = {
            let mut journal = Journal::abrir(&caminho).expect("journal de preparação");
            journal.garantir_empresa(&empresa).expect("empresa");
            let (operacao, nova) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    carimbar::TipoOperacao::EmitirNfe,
                    chave_a.as_str(),
                    &carimbar::hash_conteudo(&xml_assinado),
                    &xml_assinado,
                )
                .expect("cria operação A");
            assert!(nova);
            operacao.id
        };
        let executor = ExecutorFalso::com(vec![resposta_autorizacao(&chave_b, "100")]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let erro = emissor
            .confirmar_nfe(id_a)
            .expect_err("assinatura de outro certificado");
        assert!(matches!(erro, ErroEmissor::CertificadoDeOutraEmpresa));
        assert_eq!(
            emissor.journal().operacao(id_a).expect("op A").estado,
            EstadoOperacao::Preparada
        );
        let resultado = emissor
            .confirmar_nfe(id_b)
            .expect("B passa após A abortar a reserva");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        assert_eq!(executor.pedidos().len(), 1);
    }

    {
        let caminho = dir.join("journal-outra-serie.db");
        let _ = std::fs::remove_file(&caminho);
        let mut nota_outra_serie = nota_a.clone();
        nota_outra_serie.serie = 2;
        let chave_outra = nota_outra_serie
            .chave()
            .expect("chave outra série")
            .as_str()
            .to_owned();
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let (id_b, _) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_outra_serie);
        let executor = ExecutorFalso::com(vec![
            resposta_autorizacao(&chave_a, "100"),
            resposta_autorizacao(&chave_outra, "100"),
        ]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let resultado_a = emissor.confirmar_nfe(id_a).expect("A série 1");
        assert!(matches!(resultado_a, ResultadoNfe::Autorizada { .. }));
        let resultado_b = emissor.confirmar_nfe(id_b).expect("B série 2");
        assert!(matches!(resultado_b, ResultadoNfe::Autorizada { .. }));
        assert_eq!(executor.pedidos().len(), 2);
    }

    {
        let caminho = dir.join("journal-outra-empresa.db");
        let _ = std::fs::remove_file(&caminho);
        let empresa_outra = Cnpj::parse("00000002000180").expect("CNPJ outro");
        let pfx_outro = pfx_para(&dir, "00000002000180");
        let mut nota_outra_empresa = nota_a.clone();
        nota_outra_empresa.emitente.cnpj = empresa_outra;
        let chave_outra = nota_outra_empresa
            .chave()
            .expect("chave outra empresa")
            .as_str()
            .to_owned();
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let (id_b, _) = preparar_operacao_arquivo(
            &caminho,
            &empresa_outra,
            TpAmb::Homologacao,
            &nota_outra_empresa,
        );
        let executor = ExecutorFalso::com(vec![
            resposta_autorizacao(&chave_a, "100"),
            resposta_autorizacao(&chave_outra, "100"),
        ]);
        {
            let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
            let resultado = emissor.confirmar_nfe(id_a).expect("A empresa 1");
            assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        }
        {
            let mut emissor = abrir_emissor(&caminho, &pfx_outro, &empresa_outra, &executor);
            let resultado = emissor.confirmar_nfe(id_b).expect("B outra empresa");
            assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        }
        assert_eq!(executor.pedidos().len(), 2);
    }

    {
        let caminho = dir.join("journal-outro-ambiente.db");
        let _ = std::fs::remove_file(&caminho);
        let mut nota_producao = nota_a.clone();
        nota_producao.ambiente = TpAmb::Producao;
        let chave_producao = nota_producao
            .chave()
            .expect("chave produção")
            .as_str()
            .to_owned();
        let (id_a, chave_a) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let executor = ExecutorFalso::com(vec![
            resposta_autorizacao(&chave_a, "100"),
            resposta_autorizacao(&chave_producao, "100"),
        ]);
        {
            let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
            let resultado = emissor.confirmar_nfe(id_a).expect("A homologação");
            assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        }
        {
            let aux = Journal::abrir(&caminho).expect("journal auxiliar");
            aux.garantir_empresa(&empresa).expect("empresa");
            aux.promover_empresa(&empresa, "a1").expect("produção");
        }
        let (id_b, _) =
            preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Producao, &nota_producao);
        {
            let cofre = cofre_para(&pfx_bytes, &empresa);
            let journal = Journal::abrir(&caminho).expect("conexão produção");
            let mut emissor = Emissor::com_kill_switch(
                cofre,
                journal,
                empresa,
                &executor,
                Box::new(KillSwitchFixo(true)),
            )
            .expect("emissor produção");
            let resultado = emissor.confirmar_nfe(id_b).expect("B produção");
            assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        }
        assert_eq!(executor.pedidos().len(), 2);
    }

    {
        let caminho = dir.join("journal-falha-antes-envio-outra.db");
        let _ = std::fs::remove_file(&caminho);
        let (id_a, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_a);
        let (id_b, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Timeout("escrita"))),
            Ok(resposta_autorizacao(&chave_b, "100")),
        ]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let erro = emissor
            .confirmar_nfe(id_a)
            .expect_err("A falha antes do envio");
        assert!(matches!(erro, ErroEmissor::Nfe(_)));
        assert_eq!(
            emissor.journal().operacao(id_a).expect("op A").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
        let resultado = emissor
            .confirmar_nfe(id_b)
            .expect("B passa com A em falha antes do envio");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        assert_eq!(
            emissor.journal().operacao(id_a).expect("op A").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
        assert_eq!(executor.pedidos().len(), 2);
    }

    {
        let caminho = dir.join("journal-cuf-invalido.db");
        let _ = std::fs::remove_file(&caminho);
        let chave_a = nota_a.chave().expect("chave A");
        let xml_a = nota_a.para_xml().expect("XML A");
        let xml_invalido = xml_a.replace("<cUF>35</cUF>", "<cUF>99</cUF>");
        assert_ne!(xml_invalido, xml_a);
        let id_a = {
            let mut aux = Journal::abrir(&caminho).expect("journal auxiliar");
            aux.garantir_empresa(&empresa).expect("empresa");
            let (operacao, nova) = aux
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    carimbar::TipoOperacao::EmitirNfe,
                    chave_a.as_str(),
                    &carimbar::hash_conteudo(&xml_invalido),
                    &xml_invalido,
                )
                .expect("cria operação A");
            assert!(nova);
            operacao.id
        };
        let (id_b, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota_b);
        let executor = ExecutorFalso::com(vec![resposta_autorizacao(&chave_b, "100")]);
        let contador = Arc::new(AtomicUsize::new(0));
        let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::clone(&contador));
        let mut emissor =
            abrir_emissor_com_assinante(&caminho, &pfx_bytes, &empresa, &executor, &assinante);
        let erro = emissor
            .confirmar_nfe(id_a)
            .expect_err("cUF inválido deve falhar sem reivindicar");
        assert!(matches!(erro, ErroEmissor::Nfe(_)));
        assert_eq!(
            emissor.journal().operacao(id_a).expect("op A").estado,
            EstadoOperacao::Preparada
        );
        assert_eq!(contador.load(Ordering::SeqCst), 0);
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        let reservas: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM reservas_nfe WHERE operacao = ?1",
                [id_a],
                |row| row.get(0),
            )
            .expect("reservas");
        assert_eq!(reservas, 0);
        drop(conn);
        let resultado = emissor
            .confirmar_nfe(id_b)
            .expect("B passa sem número preso por cUF inválido");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        assert_eq!(contador.load(Ordering::SeqCst), 1);
        assert_eq!(executor.pedidos().len(), 1);
    }
}

#[test]
fn r2b_reserva_conferida_de_novo_antes_do_envio() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let nota = nota();
    let chave = nota.chave().expect("chave").as_str().to_owned();
    let caminho = dir.join("journal-recheck.db");
    let _ = std::fs::remove_file(&caminho);
    let (id, _) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota);
    let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
    conn.execute_batch(
        "CREATE TRIGGER troca_reserva BEFORE UPDATE OF xml_enviado ON operacoes
         WHEN NEW.xml_enviado IS NOT NULL
         BEGIN
           UPDATE reservas_nfe SET operacao = -1 WHERE operacao = OLD.id;
         END;",
    )
    .expect("trigger de reserva");
    drop(conn);
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(&chave, "100")]);
    let contador = Arc::new(AtomicUsize::new(0));
    let assinante = AssinanteEspiao::novo(&pfx_bytes, &empresa, Arc::clone(&contador));
    let mut emissor =
        abrir_emissor_com_assinante(&caminho, &pfx_bytes, &empresa, &executor, &assinante);
    let erro = emissor
        .confirmar_nfe(id)
        .expect_err("reserva trocada antes do envio deve conflitar");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert!(executor.pedidos().is_empty());
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Preparada
    );
}

#[test]
fn r2b_xml_cru_valida_serie_e_numero_antes_do_veto() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let caminho = dir.join("journal-validacao.db");
    let _ = std::fs::remove_file(&caminho);
    let (id_a, chave_a) = preparar_operacao_arquivo(&caminho, &empresa, TpAmb::Homologacao, &nota);
    let executor = ExecutorFalso::com(vec![
        resposta_autorizacao(&chave_a, "110"),
        resposta_autorizacao(CHAVE_EVENTO, "100"),
    ]);
    {
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let resultado = emissor.confirmar_nfe(id_a).expect("A denegada");
        assert!(matches!(resultado, ResultadoNfe::Denegada { .. }));
    }
    let total_antes = {
        let journal = Journal::abrir(&caminho).expect("journal");
        journal
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total")
    };
    let xml = nota.para_xml().expect("XML");
    for (rotulo, alterado) in [
        ("serie", xml.replace("<serie>1</serie>", "<serie>2</serie>")),
        ("numero", xml.replace("<nNF>1</nNF>", "<nNF>2</nNF>")),
        (
            "serie_invalida",
            xml.replace("<serie>1</serie>", "<serie>x</serie>"),
        ),
        (
            "numero_invalido",
            xml.replace("<nNF>1</nNF>", "<nNF>x</nNF>"),
        ),
        (
            "numero_zero_na_chave",
            xml.replace(chave.as_str(), CHAVE_EVENTO),
        ),
    ] {
        assert_ne!(alterado, xml, "{rotulo}");
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let erro = emissor
            .preparar_nfe_xml(&alterado)
            .expect_err("XML com série ou número incoerente deve falhar");
        assert!(
            matches!(erro, ErroEmissor::Divergencia { .. }),
            "{rotulo}: erro de validação esperado: {erro:?}"
        );
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            total_antes,
            "{rotulo}: validação não pode criar operação"
        );
    }
    let mut nota_b = nota.clone();
    nota_b.c_nf = "87654321".to_owned();
    let chave_b = nota_b.chave().expect("chave B");
    let xml_b = nota_b
        .para_xml()
        .expect("XML B")
        .replace("<nNF>1</nNF>", "<nNF>2</nNF>");
    let mut aux = Journal::abrir(&caminho).expect("journal auxiliar");
    let (operacao_b, nova) = aux
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave_b.as_str(),
            &carimbar::hash_conteudo(&xml_b),
            &xml_b,
        )
        .expect("cria operação B");
    assert!(nova);
    drop(aux);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let erro = emissor
        .confirmar_nfe(operacao_b.id)
        .expect_err("XML incoerente deve falhar antes do veto de número");
    assert!(
        matches!(erro, ErroEmissor::Divergencia { .. }),
        "erro de validação esperado antes do veto: {erro:?}"
    );
    assert_eq!(
        emissor
            .journal()
            .operacao(operacao_b.id)
            .expect("op B")
            .estado,
        EstadoOperacao::Preparada
    );
    assert_eq!(executor.pedidos().len(), 1);
    assert_eq!(chave.as_str(), nota.chave().expect("chave").as_str());

    let base_outro_zero = format!("{}87654321", &CHAVE_EVENTO[..35]);
    let chave_outro_zero =
        carimbar::types::ChaveAcesso::com_dv(&base_outro_zero).expect("chave outra com nNF zero");
    let xml_zero = xml.replace(chave.as_str(), CHAVE_EVENTO);
    let (operacao_zero, operacao_veto) = {
        let mut aux = Journal::abrir(&caminho).expect("journal auxiliar");
        let (operacao_veto, nova) = aux
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfe,
                chave_outro_zero.as_str(),
                &carimbar::hash_conteudo("<NFe/>"),
                "<NFe/>",
            )
            .expect("cria operação veto");
        assert!(nova);
        assert!(
            aux.reivindicar_envio(operacao_veto.id, "<NFe/>")
                .expect("marca veto em voo")
        );
        let (operacao_zero, nova) = aux
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfe,
                CHAVE_EVENTO,
                &carimbar::hash_conteudo(&xml_zero),
                &xml_zero,
            )
            .expect("cria operação zero");
        assert!(nova);
        (operacao_zero, operacao_veto)
    };
    let pedidos_antes = executor.pedidos().len();
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let erro = emissor
        .confirmar_nfe(operacao_zero.id)
        .expect_err("chave com nNF zero e XML com nNF 1 deve falhar na validação");
    assert!(
        matches!(erro, ErroEmissor::Divergencia { .. }),
        "erro de validação esperado antes do veto: {erro:?}"
    );
    assert_eq!(
        emissor
            .journal()
            .operacao(operacao_zero.id)
            .expect("op zero")
            .estado,
        EstadoOperacao::Preparada
    );
    assert_eq!(
        emissor
            .journal()
            .operacao(operacao_veto.id)
            .expect("op veto")
            .estado,
        EstadoOperacao::Enviada
    );
    assert_eq!(executor.pedidos().len(), pedidos_antes);
}

#[derive(Debug, Clone, Copy)]
enum CorrupcaoAmbienteNfe {
    TextoDesconhecido,
    LinhaApagada,
    TabelaIlegivel,
}

macro_rules! sql_corrupcao_nfe {
    ($corrupcao:expr) => {
        match $corrupcao {
            CorrupcaoAmbienteNfe::TextoDesconhecido => {
                "PRAGMA ignore_check_constraints = ON; UPDATE empresas SET ambiente = 'ambiente-invalido'"
            }
            CorrupcaoAmbienteNfe::LinhaApagada => "DELETE FROM empresas",
            CorrupcaoAmbienteNfe::TabelaIlegivel => "DROP TABLE empresas",
        }
    };
}

impl CorrupcaoAmbienteNfe {
    fn sql(self) -> &'static str {
        sql_corrupcao_nfe!(self)
    }
}

struct KillSwitchAdulteraNfe {
    caminho: PathBuf,
    corrupcao: CorrupcaoAmbienteNfe,
    consultas: Arc<AtomicUsize>,
}

impl KillSwitch for KillSwitchAdulteraNfe {
    fn producao_permitida(&self) -> bool {
        let consulta = self.consultas.fetch_add(1, Ordering::SeqCst);
        if consulta == 0 {
            let sql = self.corrupcao.sql();
            let conn = rusqlite::Connection::open(&self.caminho).expect("segunda conexão");
            conn.execute_batch(sql).expect("corrompe ambiente");
        }
        true
    }
}

struct KillSwitchRebaixaNfe {
    caminho: PathBuf,
    liberado: bool,
    consultas: Arc<AtomicUsize>,
}

impl KillSwitch for KillSwitchRebaixaNfe {
    fn producao_permitida(&self) -> bool {
        let consulta = self.consultas.fetch_add(1, Ordering::SeqCst);
        if consulta == 0 {
            let conn = rusqlite::Connection::open(&self.caminho).expect("segunda conexão");
            conn.execute_batch(
                "UPDATE empresas SET ambiente = 'homologacao', certificado_id = NULL",
            )
            .expect("rebaixa empresa");
        }
        self.liberado
    }
}

#[derive(Default)]
struct ExecutorRegistraNfe {
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorRegistraNfe {
    fn pedidos(&self) -> Vec<Requisicao> {
        self.pedidos.lock().expect("pedidos").clone()
    }
}

impl Executor for ExecutorRegistraNfe {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos
            .lock()
            .expect("pedidos")
            .push(requisicao.clone());
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
            "https://exemplo.invalid".to_owned(),
        )))
    }
}

fn snapshot_banco_nfe(caminho: &Path, incluir_empresas: bool) -> String {
    let conn = rusqlite::Connection::open(caminho).expect("snapshot sqlite");
    let tabelas: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .expect("prepara tabelas");
        stmt.query_map([], |row| row.get::<_, String>(0))
            .expect("consulta tabelas")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê tabelas")
    };
    let mut conteudo = Vec::new();
    for tabela in tabelas {
        if !incluir_empresas && tabela == "empresas" {
            continue;
        }
        conteudo.push(format!("T:{tabela}"));
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{tabela}\""))
            .expect("prepara conteúdo");
        let colunas = stmt.column_count();
        let linhas = stmt
            .query_map([], |row| {
                let mut campos = Vec::new();
                for indice in 0..colunas {
                    let valor: rusqlite::types::Value = row.get(indice)?;
                    campos.push(format!("{valor:?}"));
                }
                Ok(campos.join("|"))
            })
            .expect("consulta conteúdo")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê conteúdo");
        conteudo.extend(linhas);
    }
    carimbar::hash_conteudo(&conteudo.join("\n"))
}

fn preparar_journal_producao_nfe(caminho: &Path, empresa: &Cnpj) {
    let _ = std::fs::remove_file(caminho);
    let journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(empresa).expect("empresa");
    journal
        .promover_empresa(empresa, "a1")
        .expect("promove produção");
}

fn preparar_nfe_producao_para_teste(
    caminho: &Path,
    empresa: &Cnpj,
    pfx_bytes: &[u8],
    executor: &dyn Executor,
) -> i64 {
    let mut nota_producao = nota();
    nota_producao.ambiente = TpAmb::Producao;
    let xml = nota_producao.para_xml().expect("XML de produção");
    let mut emissor = Emissor::com_kill_switch(
        cofre_para(pfx_bytes, empresa),
        Journal::abrir(caminho).expect("journal preparação"),
        *empresa,
        executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor preparação");
    emissor
        .preparar_nfe_xml(&xml)
        .expect("prepara NF-e produção")
        .id()
}

fn preparar_evento_producao_para_teste(
    caminho: &Path,
    empresa: &Cnpj,
    pfx_bytes: &[u8],
    executor: &dyn Executor,
) -> i64 {
    let mut evento = evento_cancelamento_nf(1);
    evento.ambiente = TpAmb::Producao;
    let mut emissor = Emissor::com_kill_switch(
        cofre_para(pfx_bytes, empresa),
        Journal::abrir(caminho).expect("journal preparação"),
        *empresa,
        executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor preparação");
    emissor
        .preparar_cancelamento_nfe(&evento)
        .expect("prepara evento produção")
        .id()
}

#[test]
fn confirmar_nfe_nao_transmite_quando_ambiente_falha_apos_validacao() {
    let dir_pki = diretorio();
    let pfx_bytes = pfx(&dir_pki);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let corrupcoes = [
        CorrupcaoAmbienteNfe::TextoDesconhecido,
        CorrupcaoAmbienteNfe::LinhaApagada,
        CorrupcaoAmbienteNfe::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let caminho = dir_pki.join(format!("journal-confirmar-nfe-{indice}.db"));
        preparar_journal_producao_nfe(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::com(vec![]);
        let id =
            preparar_nfe_producao_para_teste(&caminho, &empresa, &pfx_bytes, &executor_preparo);
        let antes = snapshot_banco_nfe(&caminho, false);
        let consultas = Arc::new(AtomicUsize::new(0));
        let executor = ExecutorRegistraNfe::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_para(&pfx_bytes, &empresa),
            Journal::abrir(&caminho).expect("journal confirmação"),
            empresa,
            &executor,
            Box::new(KillSwitchAdulteraNfe {
                caminho: caminho.clone(),
                corrupcao,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor.confirmar_nfe(id).expect_err("ambiente ilegível");
        assert!(
            matches!(
                erro,
                ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
            ),
            "{corrupcao:?}: {erro:?}"
        );
        assert_eq!(consultas.load(Ordering::SeqCst), 1, "{corrupcao:?}");
        assert!(executor.pedidos().is_empty(), "{corrupcao:?}");
        assert_eq!(snapshot_banco_nfe(&caminho, false), antes, "{corrupcao:?}");
    }
}

#[test]
fn confirmar_evento_nfe_nao_transmite_quando_ambiente_falha_apos_validacao() {
    let dir_pki = diretorio();
    let pfx_bytes = pfx(&dir_pki);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let corrupcoes = [
        CorrupcaoAmbienteNfe::TextoDesconhecido,
        CorrupcaoAmbienteNfe::LinhaApagada,
        CorrupcaoAmbienteNfe::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let caminho = dir_pki.join(format!("journal-confirmar-evento-{indice}.db"));
        preparar_journal_producao_nfe(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::com(vec![]);
        let id =
            preparar_evento_producao_para_teste(&caminho, &empresa, &pfx_bytes, &executor_preparo);
        let antes = snapshot_banco_nfe(&caminho, false);
        let consultas = Arc::new(AtomicUsize::new(0));
        let executor = ExecutorRegistraNfe::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_para(&pfx_bytes, &empresa),
            Journal::abrir(&caminho).expect("journal confirmação"),
            empresa,
            &executor,
            Box::new(KillSwitchAdulteraNfe {
                caminho: caminho.clone(),
                corrupcao,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor
            .confirmar_cancelamento_nfe(id)
            .expect_err("ambiente ilegível");
        assert!(
            matches!(
                erro,
                ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
            ),
            "{corrupcao:?}: {erro:?}"
        );
        assert_eq!(consultas.load(Ordering::SeqCst), 1, "{corrupcao:?}");
        assert!(executor.pedidos().is_empty(), "{corrupcao:?}");
        assert_eq!(snapshot_banco_nfe(&caminho, false), antes, "{corrupcao:?}");
    }
}

#[test]
fn reconciliar_evento_nfe_nao_retransmite_quando_ambiente_falha_apos_validacao() {
    let dir_pki = diretorio();
    let pfx_bytes = pfx(&dir_pki);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let corrupcoes = [
        CorrupcaoAmbienteNfe::TextoDesconhecido,
        CorrupcaoAmbienteNfe::LinhaApagada,
        CorrupcaoAmbienteNfe::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let caminho = dir_pki.join(format!("journal-reconciliar-evento-{indice}.db"));
        preparar_journal_producao_nfe(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::com(vec![]);
        let id =
            preparar_evento_producao_para_teste(&caminho, &empresa, &pfx_bytes, &executor_preparo);
        {
            let mut journal = Journal::abrir(&caminho).expect("journal estado");
            assert!(
                journal
                    .reivindicar_envio(id, "<evento/>")
                    .expect("reivindica")
            );
            journal
                .marcar_desconhecida(id, "timeout")
                .expect("marca desconhecida");
        }
        let antes = snapshot_banco_nfe(&caminho, false);
        let consultas = Arc::new(AtomicUsize::new(0));
        let executor = ExecutorRegistraNfe::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_para(&pfx_bytes, &empresa),
            Journal::abrir(&caminho).expect("journal reconciliação"),
            empresa,
            &executor,
            Box::new(KillSwitchAdulteraNfe {
                caminho: caminho.clone(),
                corrupcao,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor
            .reconciliar_evento_nfe(id)
            .expect_err("ambiente ilegível");
        assert!(
            matches!(
                erro,
                ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
            ),
            "{corrupcao:?}: {erro:?}"
        );
        assert_eq!(consultas.load(Ordering::SeqCst), 1, "{corrupcao:?}");
        assert!(executor.pedidos().is_empty(), "{corrupcao:?}");
        assert_eq!(snapshot_banco_nfe(&caminho, false), antes, "{corrupcao:?}");
    }
}

#[test]
fn rebaixamento_concorrente_bloqueia_producao_nfe() {
    let dir_pki = diretorio();
    let pfx_bytes = pfx(&dir_pki);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (indice, liberado) in [false, true].into_iter().enumerate() {
        let caminho = dir_pki.join(format!("journal-rebaixamento-nfe-{indice}.db"));
        preparar_journal_producao_nfe(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::com(vec![]);
        let id =
            preparar_nfe_producao_para_teste(&caminho, &empresa, &pfx_bytes, &executor_preparo);
        let antes = snapshot_banco_nfe(&caminho, false);
        let consultas = Arc::new(AtomicUsize::new(0));
        let executor = ExecutorRegistraNfe::default();
        let mut emissor = Emissor::com_kill_switch(
            cofre_para(&pfx_bytes, &empresa),
            Journal::abrir(&caminho).expect("journal confirmação"),
            empresa,
            &executor,
            Box::new(KillSwitchRebaixaNfe {
                caminho: caminho.clone(),
                liberado,
                consultas: Arc::clone(&consultas),
            }),
        )
        .expect("emissor");
        let erro = emissor
            .confirmar_nfe(id)
            .expect_err("rebaixamento bloqueia");
        if liberado {
            assert!(
                matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id_erro) if id_erro == id),
                "{erro:?}"
            );
        } else {
            assert!(matches!(erro, ErroEmissor::ProducaoBloqueada), "{erro:?}");
        }
        assert_eq!(consultas.load(Ordering::SeqCst), 1);
        assert!(executor.pedidos().is_empty());
        assert_eq!(snapshot_banco_nfe(&caminho, false), antes);
    }
}

#[test]
fn ambiente_ilegivel_bloqueia_nfe_sem_rede_nem_gravacao() {
    let dir_pki = diretorio();
    let pfx_bytes = pfx(&dir_pki);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let corrupcoes = [
        CorrupcaoAmbienteNfe::TextoDesconhecido,
        CorrupcaoAmbienteNfe::LinhaApagada,
        CorrupcaoAmbienteNfe::TabelaIlegivel,
    ];
    for (indice, corrupcao) in corrupcoes.into_iter().enumerate() {
        let caminho = dir_pki.join(format!("journal-ambiente-ilegivel-nfe-{indice}.db"));
        let _ = std::fs::remove_file(&caminho);
        let executor = ExecutorRegistraNfe::default();
        let cofre = cofre_para(&pfx_bytes, &empresa);
        let journal = Journal::abrir(&caminho).expect("journal");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
        let nota_teste = nota();
        let chave = nota_teste.chave().expect("chave");
        let xml = nota_teste.para_xml().expect("XML");
        let id_emitir = emissor
            .preparar_nfe_xml(&xml)
            .expect("operação de emissão")
            .id();
        let id_evento = emissor
            .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
            .expect("operação de evento")
            .id();
        let conn = rusqlite::Connection::open(&caminho).expect("segunda conexão");
        conn.execute_batch(sql_corrupcao_nfe!(corrupcao))
            .expect("corrompe ambiente");
        drop(conn);
        let antes = snapshot_banco_nfe(&caminho, true);
        let erros = [
            emissor
                .preparar_nfe_xml(&xml)
                .expect_err("preparar_nfe_xml"),
            emissor
                .reservar_numero_nfe(1)
                .expect_err("reservar_numero_nfe"),
            emissor.consultar_nfe(&chave).expect_err("consultar_nfe"),
            emissor
                .preparar_cancelamento_nfe(&evento_cancelamento_nf(2))
                .expect_err("preparar_cancelamento_nfe"),
            emissor
                .preparar_cce_nfe(&evento_cce_nf(1))
                .expect_err("preparar_cce_nfe"),
            emissor
                .preparar_inutilizacao_nfe(&inutilizacao_nf())
                .expect_err("preparar_inutilizacao_nfe"),
            emissor.confirmar_nfe(id_emitir).expect_err("confirmar_nfe"),
            emissor
                .reconciliar_nfe(id_emitir)
                .expect_err("reconciliar_nfe"),
            emissor
                .gerar_danfe_nfe(id_emitir)
                .expect_err("gerar_danfe_nfe"),
            emissor
                .confirmar_cancelamento_nfe(id_evento)
                .expect_err("confirmar_cancelamento_nfe"),
            emissor
                .reconciliar_evento_nfe(id_evento)
                .expect_err("reconciliar_evento_nfe"),
            emissor
                .id_venda_da_operacao(id_emitir)
                .expect_err("id_venda_da_operacao"),
            emissor
                .operacao_conferida(id_emitir)
                .expect_err("operacao_conferida"),
        ];
        for erro in erros {
            assert!(
                matches!(
                    erro,
                    ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
                ),
                "{corrupcao:?}: {erro:?}"
            );
        }
        assert!(executor.pedidos().is_empty());
        assert_eq!(snapshot_banco_nfe(&caminho, true), antes);
    }
}

#[test]
fn producao_promovida_com_trava_liberada_confirma_nfe() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-happy-producao-nfe.db");
    let _ = std::fs::remove_file(&caminho);
    let mut nota_producao = nota();
    nota_producao.ambiente = TpAmb::Producao;
    let chave = nota_producao.chave().expect("chave");
    let xml = nota_producao.para_xml().expect("XML");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        journal
            .promover_empresa(&empresa, "a1")
            .expect("promove produção");
        let (operacao, nova) = journal
            .criar(
                &empresa,
                TpAmb::Producao,
                carimbar::TipoOperacao::EmitirNfe,
                chave.as_str(),
                &carimbar::hash_conteudo(&xml),
                &xml,
            )
            .expect("cria operação");
        assert!(nova);
        operacao.id
    };
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
    let mut emissor = Emissor::com_kill_switch(
        cofre_para(&pfx_bytes, &empresa),
        Journal::abrir(&caminho).expect("journal confirmação"),
        empresa,
        &executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor");
    assert!(emissor.ambiente().eh_producao());
    assert_eq!(
        emissor.ambiente_persistido().expect("ambiente persistido"),
        TpAmb::Producao
    );
    let resultado = emissor.confirmar_nfe(id).expect("confirma produção");
    assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}

fn evento_nfe_para_chave(seq: u8, chave: &str) -> EventoCancelamento {
    let mut evento = evento_cancelamento_nf(seq);
    evento.chave = chave.to_owned();
    evento
}

fn texto_pdf_cancelamento(bytes: &[u8]) -> String {
    let mut avisos = Vec::new();
    let documento =
        printpdf::PdfDocument::parse(bytes, &printpdf::PdfParseOptions::default(), &mut avisos)
            .expect("lê PDF");
    documento
        .extract_text()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("\n")
}

#[test]
fn cancelamento_nfe_preparacao_idempotente_reabre_e_confirma_uma_vez() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-idempotente.db");
    let _ = std::fs::remove_file(&caminho);
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let executor = ExecutorFalso::com(vec![
        resposta_autorizacao(chave.as_str(), "100"),
        resposta_evento_nf(128, 135, chave.as_str()),
    ]);
    let emissao_id = {
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara NF-e").id();
        let resultado = emissor.confirmar_nfe(id).expect("confirma NF-e");
        assert!(matches!(resultado, ResultadoNfe::Autorizada { .. }));
        id
    };
    let evento = evento_nfe_para_chave(1, chave.as_str());
    let id = {
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let primeira = emissor
            .preparar_cancelamento_nfe(&evento)
            .expect("prepara cancelamento");
        assert!(primeira.nova);
        let id = primeira.id();
        let mut outra_hora = evento.clone();
        outra_hora.dh_evento = "2026-11-10T10:00:00-03:00".to_owned();
        let segunda = emissor
            .preparar_cancelamento_nfe(&outra_hora)
            .expect("repete intenção");
        assert!(!segunda.nova);
        assert_eq!(segunda.id(), id);
        assert_eq!(executor.pedidos().len(), 1);
        id
    };
    {
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let repetida = emissor
            .preparar_cancelamento_nfe(&evento)
            .expect("repete após reabrir");
        assert!(!repetida.nova);
        assert_eq!(repetida.id(), id);
        let emissao_xml = emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .xml_retorno
            .expect("XML da emissão");
        let emissao_protocolo = emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .protocolo;
        let resultado = emissor
            .confirmar_cancelamento_nfe(id)
            .expect("confirma cancelamento");
        assert!(matches!(resultado, ResultadoNfe::Cancelada { .. }));
        assert_eq!(executor.pedidos().len(), 2);
        let cancelamento = emissor.journal().operacao(id).expect("cancelamento");
        assert_eq!(cancelamento.estado, EstadoOperacao::Autorizada);
        assert_eq!(
            emissor
                .journal()
                .tentativa_atual(id)
                .expect("atual")
                .expect("tentativa")
                .estado,
            carimbar::EstadoTentativa::PodeTerChegado
        );
        assert!(
            cancelamento
                .xml_retorno
                .as_deref()
                .unwrap_or_default()
                .contains("<retEnvEvento")
        );
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        assert_eq!(emissao.xml_retorno.as_deref(), Some(emissao_xml.as_str()));
        assert_eq!(emissao.chave_operacao, chave.as_str());
        assert_eq!(emissao.protocolo, emissao_protocolo);

        let repetida = emissor
            .confirmar_cancelamento_nfe(id)
            .expect("repete cancelamento");
        assert!(matches!(repetida, ResultadoNfe::Cancelada { .. }));
        let confirmada = emissor.confirmar_nfe(emissao_id).expect("confirma emissão");
        assert!(matches!(confirmada, ResultadoNfe::Cancelada { .. }));
        assert_eq!(executor.pedidos().len(), 2);

        let pdf = emissor
            .gerar_danfe_nfe(emissao_id)
            .expect("DANFE cancelada");
        assert!(texto_pdf_cancelamento(&pdf).contains("CANCELADA"));
    }
}

#[test]
fn cancelamento_nfe_falha_antes_do_envio_permite_nova_preparacao() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-falha-antes.db");
    let _ = std::fs::remove_file(&caminho);
    let evento = evento_cancelamento_nf(1);
    let executor = ExecutorFalso::com_resultados(vec![
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Timeout("escrita"))),
        Ok(resposta_evento_nf(128, 135, CHAVE_EVENTO)),
    ]);
    let id = {
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let id = emissor
            .preparar_cancelamento_nfe(&evento)
            .expect("prepara")
            .id();
        let erro = emissor
            .confirmar_cancelamento_nfe(id)
            .expect_err("falha antes de transmitir");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::AntesDoEnvio(_))
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
        assert_eq!(
            emissor
                .journal()
                .tentativa_atual(id)
                .expect("atual")
                .expect("tentativa")
                .estado,
            carimbar::EstadoTentativa::FalhaAntesDaTransmissao
        );
        assert_eq!(executor.pedidos().len(), 1);
        id
    };
    {
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let mut outra_hora = evento.clone();
        outra_hora.dh_evento = "2026-11-10T10:00:00-03:00".to_owned();
        let repetida = emissor
            .preparar_cancelamento_nfe(&outra_hora)
            .expect("nova preparação");
        assert!(!repetida.nova);
        assert_eq!(repetida.id(), id);
        let resultado = emissor
            .confirmar_cancelamento_nfe(id)
            .expect("confirma após falha");
        assert!(matches!(resultado, ResultadoNfe::Cancelada { .. }));
        assert_eq!(executor.pedidos().len(), 2);
    }
}

#[test]
fn cancelamento_nfe_rejeicao_permite_corrigida_e_mesma_intencao_nao_reenvia() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-rejeicao.db");
    let _ = std::fs::remove_file(&caminho);
    let evento = evento_cancelamento_nf(1);
    let executor = ExecutorFalso::com(vec![
        resposta_evento_nf(128, 539, CHAVE_EVENTO),
        resposta_evento_nf(128, 135, CHAVE_EVENTO),
    ]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let id_original = emissor
        .preparar_cancelamento_nfe(&evento)
        .expect("prepara original")
        .id();
    let resultado = emissor
        .confirmar_cancelamento_nfe(id_original)
        .expect("confirma rejeitado");
    assert!(matches!(resultado, ResultadoNfe::Rejeitada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
    let original = emissor.journal().operacao(id_original).expect("original");
    assert_eq!(original.estado, EstadoOperacao::Rejeitada);
    assert_eq!(
        emissor
            .journal()
            .tentativa_atual(id_original)
            .expect("atual")
            .expect("tentativa")
            .estado,
        carimbar::EstadoTentativa::PodeTerChegado
    );

    let repetida = emissor
        .preparar_cancelamento_nfe(&evento)
        .expect("mesma intenção após rejeição");
    assert!(!repetida.nova);
    assert_eq!(repetida.id(), id_original);
    let repetida_resultado = emissor
        .confirmar_cancelamento_nfe(id_original)
        .expect("repete rejeitada");
    assert!(matches!(repetida_resultado, ResultadoNfe::Rejeitada { .. }));
    assert_eq!(executor.pedidos().len(), 1);

    let mut corrigido = evento.clone();
    corrigido.justificativa = "Cancelamento corrigido sintetico".to_owned();
    let nova = emissor
        .preparar_cancelamento_nfe(&corrigido)
        .expect("prepara corrigido");
    assert!(nova.nova);
    let id_corrigido = nova.id();
    assert_ne!(id_corrigido, id_original);
    let original_depois = emissor.journal().operacao(id_original).expect("original");
    assert_eq!(original_depois.estado, EstadoOperacao::Rejeitada);
    assert_eq!(original_depois.xml_preparado, original.xml_preparado);
    let resultado = emissor
        .confirmar_cancelamento_nfe(id_corrigido)
        .expect("confirma corrigido");
    assert!(matches!(resultado, ResultadoNfe::Cancelada { .. }));
    assert_eq!(executor.pedidos().len(), 2);
    assert_eq!(
        emissor
            .journal()
            .operacao(id_original)
            .expect("original intacta")
            .estado,
        EstadoOperacao::Rejeitada
    );
    let repetida_corrigida = emissor
        .preparar_cancelamento_nfe(&corrigido)
        .expect("mesma intenção confirmada");
    assert!(!repetida_corrigida.nova);
    assert_eq!(repetida_corrigida.id(), id_corrigido);
    let mut outra = evento.clone();
    outra.justificativa = "Outra justificativa sintetica de cancelamento".to_owned();
    let erro = emissor
        .preparar_cancelamento_nfe(&outra)
        .expect_err("intenção divergente após confirmado");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(executor.pedidos().len(), 2);
}

#[test]
fn cancelamento_nfe_sequencia_e_outra_intencao_conflitam_e_abandonada_nao_transmite() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-intencao.db");
    let _ = std::fs::remove_file(&caminho);
    let seq1 = evento_cancelamento_nf(1);
    let seq2 = evento_cancelamento_nf(2);
    let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 135, CHAVE_EVENTO)]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let id_seq1 = emissor
        .preparar_cancelamento_nfe(&seq1)
        .expect("prepara seq 1")
        .id();
    let preparada = emissor
        .preparar_cancelamento_nfe(&seq2)
        .expect("sequência diferente é outra intenção");
    assert!(preparada.nova);
    let id_seq2 = preparada.id();
    assert_ne!(id_seq1, id_seq2);
    let erro = emissor
        .confirmar_cancelamento_nfe(id_seq1)
        .expect_err("antiga abandonada não transmite");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert!(executor.pedidos().is_empty());
    assert_eq!(
        emissor.journal().operacao(id_seq1).expect("seq1").estado,
        EstadoOperacao::Preparada
    );
    let resultado = emissor
        .confirmar_cancelamento_nfe(id_seq2)
        .expect("confirma seq 2");
    assert!(matches!(resultado, ResultadoNfe::Cancelada { .. }));
    assert_eq!(executor.pedidos().len(), 1);

    let mut outra = seq2.clone();
    outra.justificativa = "Outra justificativa sintetica de cancelamento".to_owned();
    let erro = emissor
        .preparar_cancelamento_nfe(&outra)
        .expect_err("intenção divergente após confirmado");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn cancelamento_nfe_legado_sequencias_escolhe_operacao_de_referencia() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let casos = [
        (
            "confirmada-rejeitada",
            EstadoOperacao::Autorizada,
            EstadoOperacao::Rejeitada,
        ),
        (
            "desconhecida-rejeitada",
            EstadoOperacao::Desconhecida,
            EstadoOperacao::Rejeitada,
        ),
        (
            "desconhecida-preparada",
            EstadoOperacao::Desconhecida,
            EstadoOperacao::Preparada,
        ),
    ];
    for (nome, estado_seq1, estado_seq2) in casos {
        let caminho = dir.join(format!("journal-cancelamento-legado-{nome}.db"));
        let _ = std::fs::remove_file(&caminho);
        let evento_seq1 = evento_cancelamento_nf(1);
        let evento_seq2 = evento_cancelamento_nf(2);
        let executor = ExecutorFalso::com(vec![]);
        let (id_seq1, id_seq2) = {
            let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
            let id1 = emissor
                .preparar_cancelamento_nfe(&evento_seq1)
                .expect("prepara sequência 1")
                .id();
            let segunda = emissor
                .preparar_cancelamento_nfe(&evento_seq2)
                .expect("prepara sequência 2");
            assert!(segunda.nova, "{nome}");
            (id1, segunda.id())
        };
        {
            let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
            conn.execute(
                "UPDATE operacoes SET estado = ?1 WHERE id = ?2",
                rusqlite::params![estado_seq1.as_str(), id_seq1],
            )
            .expect("estado sequência 1");
            conn.execute(
                "UPDATE operacoes SET estado = ?1 WHERE id = ?2",
                rusqlite::params![estado_seq2.as_str(), id_seq2],
            )
            .expect("estado sequência 2");
        }
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let repetida = emissor
            .preparar_cancelamento_nfe(&evento_seq1)
            .expect("repete sequência 1");
        assert_eq!(repetida.id(), id_seq1, "{nome}");
        assert!(!repetida.nova, "{nome}");
        assert_eq!(executor.pedidos().len(), 0, "{nome}");
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            2,
            "{nome}"
        );
        let erro = emissor
            .preparar_cancelamento_nfe(&evento_seq2)
            .expect_err("intenção 2 conflita");
        assert!(
            matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }),
            "{nome}: {erro:?}"
        );
        assert_eq!(executor.pedidos().len(), 0, "{nome}");
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            2,
            "{nome}"
        );
    }
}

#[test]
fn cancelamento_nfe_repeticao_com_relogio_preserva_operacao() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-relogio.db");
    let _ = std::fs::remove_file(&caminho);
    let executor = ExecutorFalso::com(vec![]);
    let primeiro_instante = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_794_142_800);
    let evento = evento_cancelamento_nf(1);
    let id = {
        let mut emissor =
            abrir_emissor_em(&caminho, &pfx_bytes, &empresa, &executor, primeiro_instante);
        let preparada = emissor
            .preparar_cancelamento_nfe(&evento)
            .expect("prepara em t");
        assert!(preparada.nova);
        assert_eq!(preparada.operacao.criado_em, 1_794_142_800);
        preparada.id()
    };
    let mut outro_evento = evento.clone();
    outro_evento.dh_evento = "2026-11-10T10:00:00-03:00".to_owned();
    let mut emissor = abrir_emissor_em(
        &caminho,
        &pfx_bytes,
        &empresa,
        &executor,
        primeiro_instante + std::time::Duration::from_secs(86_400),
    );
    let repetida = emissor
        .preparar_cancelamento_nfe(&outro_evento)
        .expect("repete em t + 1 dia");
    assert_eq!(repetida.id(), id);
    assert!(!repetida.nova);
    assert_eq!(repetida.operacao.criado_em, 1_794_142_800);
    assert_eq!(executor.pedidos().len(), 0);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    let caminho_perdida = dir.join("journal-cancelamento-resposta-perdida.db");
    let _ = std::fs::remove_file(&caminho_perdida);
    let executor_perdida = ExecutorFalso::com_resultados(vec![Err(
        ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout("leitura")),
    )]);
    let id_perdida = {
        let mut emissor = abrir_emissor_em(
            &caminho_perdida,
            &pfx_bytes,
            &empresa,
            &executor_perdida,
            primeiro_instante,
        );
        let id = emissor
            .preparar_cancelamento_nfe(&evento)
            .expect("prepara")
            .id();
        let resultado = emissor
            .confirmar_cancelamento_nfe(id)
            .expect("envio incerto");
        assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
        assert_eq!(
            emissor.journal().operacao(id).expect("operação").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor_perdida.pedidos().len(), 1);
        id
    };
    let mut emissor = abrir_emissor_em(
        &caminho_perdida,
        &pfx_bytes,
        &empresa,
        &executor_perdida,
        primeiro_instante + std::time::Duration::from_secs(86_400),
    );
    let repetida = emissor
        .preparar_cancelamento_nfe(&evento)
        .expect("repete após resposta perdida");
    assert_eq!(repetida.id(), id_perdida);
    assert!(!repetida.nova);
    assert_eq!(executor_perdida.pedidos().len(), 1);
    assert_eq!(
        emissor
            .journal()
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
}

#[test]
fn cancelamento_nfe_intencao_divergente_com_envio_pendente_conflita_sem_rede() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-pendente.db");
    let _ = std::fs::remove_file(&caminho);
    let executor = ExecutorFalso::com_resultados(vec![Err(ErroEnvio::ResultadoDesconhecido(
        ErroTransporte::Timeout("leitura"),
    ))]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let id = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
        .expect("prepara")
        .id();
    let resultado = emissor
        .confirmar_cancelamento_nfe(id)
        .expect("envio incerto");
    assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
    assert_eq!(executor.pedidos().len(), 1);
    let mut outra = evento_cancelamento_nf(2);
    outra.justificativa = "Outra justificativa sintetica de cancelamento".to_owned();
    let erro = emissor
        .preparar_cancelamento_nfe(&outra)
        .expect_err("intenção divergente pendente");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn cancelamento_nfe_falha_na_segunda_gravacao_desfaz_evento_e_emissao() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-gatilho.db");
    let _ = std::fs::remove_file(&caminho);
    let emissao_id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada)
    };
    let emissao_antes = {
        let journal = Journal::abrir(&caminho).expect("journal");
        journal.operacao(emissao_id).expect("emissão")
    };
    let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 135, CHAVE_EVENTO)]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let id = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
        .expect("prepara")
        .id();
    {
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER falha_cancelamento_nfe_emissao
             BEFORE UPDATE OF estado ON operacoes
             FOR EACH ROW WHEN NEW.tipo = 'nfe:emitir' AND NEW.estado = 'cancelada'
             BEGIN SELECT RAISE(ABORT, 'falha sintetica'); END;",
        )
        .expect("cria gatilho");
    }
    let erro = emissor
        .confirmar_cancelamento_nfe(id)
        .expect_err("falha de persistência");
    assert!(matches!(erro, ErroEmissor::Journal(_)), "{erro:?}");
    assert_eq!(executor.pedidos().len(), 1);
    let cancelamento = emissor.journal().operacao(id).expect("cancelamento");
    assert_eq!(cancelamento.estado, EstadoOperacao::Enviada);
    assert!(cancelamento.xml_retorno.is_none());
    let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
    assert_eq!(emissao, emissao_antes);
}

fn evento_nfe_autoriza_cancelamento(chave: &str, cstat: &str, tipo: &str) -> String {
    format!(
        "<retEnvEvento xmlns=\"http://www.portalfiscal.inf.br/nfe\" versao=\"1.00\"><idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao=\"1.00\"><infEvento><cStat>{cstat}</cStat><xMotivo>Motivo</xMotivo><chNFe>{chave}</chNFe><tpEvento>{tipo}</tpEvento></infEvento></retEvento></retEnvEvento>"
    )
}

fn proc_evento_cancela_nfe(chave: &str) -> String {
    format!(
        "<procEventoNFe xmlns=\"http://www.portalfiscal.inf.br/nfe\" versao=\"1.00\"><evento versao=\"1.00\"><infEvento Id=\"ID110111{chave}01\"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>{CNPJ}</CNPJ><chNFe>{chave}</chNFe><tpEvento>110111</tpEvento></infEvento></evento><retEvento versao=\"1.00\"><infEvento><cStat>135</cStat><xMotivo>Evento registrado e vinculado a NF-e</xMotivo><chNFe>{chave}</chNFe><tpEvento>110111</tpEvento><nProt>135260000000001</nProt></infEvento></retEvento></procEventoNFe>",
        chave = chave
    )
}

#[test]
fn cancelamento_nfe_autorizacao_tardia_respeita_evento_confirmado() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let base = nota();
    let chave = base.chave().expect("chave");
    let chave_texto = chave.as_str().to_owned();
    let xml_nfe = base.para_xml().expect("XML");
    let outra_chave = {
        let mut texto = chave_texto.clone();
        let ultimo = texto.pop().unwrap_or('0');
        texto.push(if ultimo == '9' { '8' } else { '9' });
        texto
    };
    enum Evento {
        Valido,
        Confirmado,
        OutraChave,
        OutroCStat,
        OutroTipo,
        Ilegivel,
    }
    let casos = [
        (Evento::Valido, true),
        (Evento::Confirmado, true),
        (Evento::OutraChave, false),
        (Evento::OutroCStat, false),
        (Evento::OutroTipo, false),
        (Evento::Ilegivel, false),
    ];
    for (indice, (caso, deve_cancelar)) in casos.into_iter().enumerate() {
        let caminho = dir.join(format!("journal-late-auth-{indice}.db"));
        let _ = std::fs::remove_file(&caminho);
        let evento_xml = match caso {
            Evento::Valido => evento_nfe_autoriza_cancelamento(&chave_texto, "135", "110111"),
            Evento::Confirmado => proc_evento_cancela_nfe(&chave_texto),
            Evento::OutraChave => evento_nfe_autoriza_cancelamento(&outra_chave, "135", "110111"),
            Evento::OutroCStat => evento_nfe_autoriza_cancelamento(&chave_texto, "573", "110111"),
            Evento::OutroTipo => evento_nfe_autoriza_cancelamento(&chave_texto, "135", "110110"),
            Evento::Ilegivel => "<evento/>".to_owned(),
        };
        let emissao_id = {
            let mut journal = Journal::abrir(&caminho).expect("journal");
            journal.garantir_empresa(&empresa).expect("empresa");
            let (emissao, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    carimbar::TipoOperacao::EmitirNfe,
                    chave_texto.as_str(),
                    &carimbar::hash_conteudo(&xml_nfe),
                    &xml_nfe,
                )
                .expect("emissão");
            let id_evento = format!("ID110111{chave_texto}01");
            let (cancelamento, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    carimbar::TipoOperacao::CancelarNfe,
                    &id_evento,
                    &carimbar::hash_conteudo("<evento/>"),
                    "<evento/>",
                )
                .expect("cancelamento");
            assert!(
                journal
                    .reivindicar_envio(cancelamento.id, "<envio/>")
                    .expect("reivindica")
            );
            journal
                .marcar_autorizada(cancelamento.id, &id_evento, &evento_xml, Some("135"))
                .expect("evento confirmado");
            emissao.id
        };
        let executor = ExecutorFalso::com(vec![resposta_autorizacao(&chave_texto, "100")]);
        let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
        let resultado = emissor.confirmar_nfe(emissao_id).expect("confirma emissão");
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        if deve_cancelar {
            assert!(
                matches!(resultado, ResultadoNfe::Cancelada { .. }),
                "caso {indice}: {resultado:?}"
            );
            assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        } else {
            assert!(
                matches!(resultado, ResultadoNfe::Autorizada { .. }),
                "caso {indice}: {resultado:?}"
            );
            assert_eq!(emissao.estado, EstadoOperacao::Autorizada);
        }
    }
}

#[test]
fn cancelamento_nfe_573_em_operacao_com_sufixo_grava_id_natural_do_xml() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_bytes = pfx(&dir);
    let caminho = dir.join("journal-cancelamento-sufixo-573.db");
    let _ = std::fs::remove_file(&caminho);
    let evento = evento_cancelamento_nf(1);
    let executor = ExecutorFalso::com_resultados(vec![
        Ok(resposta_evento_nf(128, 539, CHAVE_EVENTO)),
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Ok(resposta_evento_nf(128, 573, CHAVE_EVENTO)),
    ]);
    let mut emissor = abrir_emissor(&caminho, &pfx_bytes, &empresa, &executor);
    let id_original = emissor
        .preparar_cancelamento_nfe(&evento)
        .expect("prepara original")
        .id();
    let rejeitado = emissor
        .confirmar_cancelamento_nfe(id_original)
        .expect("rejeita original");
    assert!(matches!(rejeitado, ResultadoNfe::Rejeitada { .. }));
    let mut corrigido = evento.clone();
    corrigido.justificativa = "Cancelamento corrigido sintetico".to_owned();
    let nova = emissor
        .preparar_cancelamento_nfe(&corrigido)
        .expect("prepara corrigido");
    assert!(nova.nova);
    let id_sufixo = nova.id();
    assert_ne!(id_sufixo, id_original);
    let desconhecido = emissor
        .confirmar_cancelamento_nfe(id_sufixo)
        .expect("envio incerto");
    assert!(matches!(desconhecido, ResultadoNfe::Desconhecida { .. }));
    let resultado = emissor
        .reconciliar_cancelamento_nfe(id_sufixo)
        .expect("reconcilia 573");
    assert!(matches!(
        &resultado,
        ResultadoNfe::Cancelada {
            protocolo: None,
            ..
        }
    ));
    let operacao = emissor.journal().operacao(id_sufixo).expect("operação");
    let id_natural = format!("ID110111{CHAVE_EVENTO}01");
    assert_ne!(operacao.chave_operacao, id_natural);
    assert_eq!(operacao.chave_nfse.as_deref(), Some(id_natural.as_str()));
    assert!(operacao.protocolo.is_none());
    assert!(operacao.xml_retorno.is_none());
    assert_eq!(operacao.erro.as_deref(), Some("573: Motivo 573"));
}

const OUTRA_CHAVE_EVENTO: &str = "35261100000001000136550010000000002123456789";

fn resposta_http(status: u16) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("retry-after".to_owned(), "1".to_owned())],
        corpo: b"limite".to_vec(),
    }
}

fn proc_evento_consulta(
    chave: &str,
    tp_evento: &str,
    tp_amb_retorno: Option<&str>,
    cstat: &str,
) -> String {
    let amb_retorno = tp_amb_retorno
        .map(|valor| format!("<tpAmb>{valor}</tpAmb>"))
        .unwrap_or_default();
    format!(
        r#"<procEventoNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><evento versao="1.00"><infEvento Id="ID{tp_evento}{chave}01"><cOrgao>35</cOrgao><CNPJ>{CNPJ}</CNPJ><chNFe>{chave}</chNFe><tpEvento>{tp_evento}</tpEvento></infEvento></evento><retEvento versao="1.00"><infEvento>{amb_retorno}<cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo><chNFe>{chave}</chNFe><tpEvento>{tp_evento}</tpEvento><nProt>135260000000001</nProt></infEvento></retEvento></procEventoNFe>"#
    )
}

#[test]
fn cstat_204_no_lote_inf_prot_e_recibo_fica_desconhecido_sem_consulta() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    for (rotulo, respostas, detalhe_esperado, total_pedidos) in [
        (
            "lote",
            vec![resposta_lote_cstat("204", "Lote 204")],
            "204: Lote 204".to_owned(),
            1,
        ),
        (
            "inf_prot",
            vec![resposta_autorizacao_com(Some((
                Some(chave.as_str()),
                "204",
                "135260000000001",
            )))],
            "204: Rejeicao do protocolo".to_owned(),
            1,
        ),
        (
            "recibo_inf_prot",
            vec![
                resposta_lote_recibo(),
                resposta_recibo_com(Some((Some(chave.as_str()), "204", "135260000000001"))),
            ],
            "204: Rejeicao do protocolo".to_owned(),
            2,
        ),
        (
            "recibo_lote",
            vec![resposta_lote_recibo(), resposta_consulta_recibo("204")],
            "204: Lote processado".to_owned(),
            2,
        ),
    ] {
        let executor = ExecutorFalso::com(respostas);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara").id();
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        let ResultadoNfe::Desconhecida { operacao, detalhe } = resultado else {
            panic!("{rotulo}: 204 deveria desconhecer: {resultado:?}");
        };
        assert_eq!(operacao, id, "{rotulo}");
        assert_eq!(detalhe, detalhe_esperado, "{rotulo}");
        let persistida = emissor.journal().operacao(id).expect("op");
        assert_eq!(persistida.estado, EstadoOperacao::Desconhecida, "{rotulo}");
        assert_eq!(
            persistida.erro.as_deref(),
            Some(detalhe_esperado.as_str()),
            "{rotulo}"
        );
        assert_eq!(persistida.chave_operacao, chave.as_str(), "{rotulo}");
        assert!(persistida.chave_nfse.is_none(), "{rotulo}");
        assert!(persistida.protocolo.is_none(), "{rotulo}");
        assert!(persistida.xml_retorno.is_none(), "{rotulo}");
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), total_pedidos, "{rotulo}");
        assert!(
            !pedidos.iter().any(|pedido| pedido
                .url
                .to_ascii_lowercase()
                .contains("nfeconsultaprotocolo4")),
            "{rotulo}: 204 não pode consultar automaticamente"
        );
    }
}

#[test]
fn cstat_204_reconciliacao_consulta_pela_chave_original() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let numero = "135260000000001";
    let numero_b = "999999999999999";
    for caso in [
        "100",
        "150",
        "151",
        "110",
        "217_sem",
        "217_com",
        "outra_chave",
        "transitoria",
    ] {
        let resposta = match caso {
            "100" => resposta_consulta("100", chave.as_str(), Some("100")),
            "150" => resposta_consulta("150", chave.as_str(), Some("150")),
            "151" => resposta_consulta("151", chave.as_str(), None),
            "110" => resposta_consulta("110", chave.as_str(), Some("110")),
            "217_sem" => resposta_consulta("217", chave.as_str(), None),
            "217_com" => resposta_consulta_com("217", Some((Some(chave.as_str()), "100", numero))),
            "outra_chave" => {
                resposta_consulta_com("100", Some((Some(OUTRA_CHAVE_EVENTO), "100", numero_b)))
            }
            "transitoria" => resposta_consulta("108", chave.as_str(), None),
            _ => unreachable!(),
        };
        let mut respostas = vec![resposta_lote_cstat("204", "Lote 204"), resposta];
        if caso == "217_sem" {
            respostas.push(resposta_autorizacao(chave.as_str(), "100"));
        }
        let executor = ExecutorFalso::com(respostas);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara").id();
        let inicial = emissor.confirmar_nfe(id).expect("confirma 204");
        assert!(
            matches!(inicial, ResultadoNfe::Desconhecida { .. }),
            "{caso}: {inicial:?}"
        );
        assert_eq!(executor.pedidos().len(), 1, "{caso}");

        let resultado = emissor.confirmar_nfe(id).expect("reconcilia");
        let pedidos = executor.pedidos();
        assert!(
            pedidos[1]
                .url
                .to_ascii_lowercase()
                .contains("nfeconsultaprotocolo4"),
            "{caso}: segundo pedido deve consultar"
        );
        assert!(
            String::from_utf8_lossy(&pedidos[1].corpo)
                .contains(&format!("<chNFe>{}</chNFe>", chave.as_str())),
            "{caso}: consulta deve usar a chave original"
        );
        let mut envios_autorizacao = pedidos
            .iter()
            .filter(|pedido| pedido.url.to_ascii_lowercase().contains("nfeautorizacao4"))
            .count();
        let operacao = emissor.journal().operacao(id).expect("op");
        match caso {
            "100" | "150" => {
                let ResultadoNfe::Autorizada {
                    chave: retorno,
                    xml: retorno_xml,
                    ..
                } = &resultado
                else {
                    panic!("{caso}: deveria autorizar: {resultado:?}");
                };
                assert_eq!(retorno.as_str(), chave.as_str(), "{caso}");
                assert!(retorno_xml.contains("<nfeProc"), "{caso}");
                assert_eq!(operacao.estado, EstadoOperacao::Autorizada, "{caso}");
                assert_eq!(operacao.chave_nfse.as_deref(), Some(chave.as_str()));
                assert_eq!(pedidos.len(), 2, "{caso}");
            }
            "151" => {
                assert!(
                    matches!(resultado, ResultadoNfe::Cancelada { .. }),
                    "{caso}: {resultado:?}"
                );
                assert_eq!(operacao.estado, EstadoOperacao::Cancelada, "{caso}");
                assert_eq!(pedidos.len(), 2, "{caso}");
            }
            "110" => {
                assert!(
                    matches!(resultado, ResultadoNfe::Denegada { .. }),
                    "{caso}: {resultado:?}"
                );
                assert_eq!(operacao.estado, EstadoOperacao::Denegada, "{caso}");
                assert_eq!(pedidos.len(), 2, "{caso}");
            }
            "217_sem" => {
                assert!(
                    matches!(resultado, ResultadoNfe::NaoEncontrada { .. }),
                    "{caso}: {resultado:?}"
                );
                assert_eq!(operacao.estado, EstadoOperacao::NaoEncontrada, "{caso}");
                let resultado = emissor.confirmar_nfe(id).expect("reenvia mesma chave");
                assert!(
                    matches!(resultado, ResultadoNfe::Autorizada { .. }),
                    "{caso}: {resultado:?}"
                );
                let pedidos = executor.pedidos();
                assert_eq!(pedidos.len(), 3, "{caso}");
                assert_eq!(pedidos[0].corpo, pedidos[2].corpo, "{caso}");
                envios_autorizacao = pedidos
                    .iter()
                    .filter(|pedido| pedido.url.to_ascii_lowercase().contains("nfeautorizacao4"))
                    .count();
                assert_eq!(envios_autorizacao, 2, "{caso}");
                assert_eq!(
                    emissor.journal().operacao(id).expect("op").estado,
                    EstadoOperacao::Autorizada,
                    "{caso}"
                );
            }
            "217_com" | "outra_chave" | "transitoria" => {
                let ResultadoNfe::Desconhecida { detalhe, .. } = &resultado else {
                    panic!("{caso}: deveria desconhecer: {resultado:?}");
                };
                assert_eq!(operacao.estado, EstadoOperacao::Desconhecida, "{caso}");
                assert_eq!(pedidos.len(), 2, "{caso}");
                if caso == "transitoria" {
                    assert!(detalhe.contains("108"), "{caso}: {detalhe}");
                }
                if caso == "outra_chave" {
                    assert!(!detalhe.contains(OUTRA_CHAVE_EVENTO), "{caso}");
                    assert!(!detalhe.contains(numero_b), "{caso}");
                }
                assert!(operacao.chave_nfse.is_none(), "{caso}");
                assert!(operacao.protocolo.is_none(), "{caso}");
                assert!(operacao.xml_retorno.is_none(), "{caso}");
            }
            _ => unreachable!(),
        }
        assert_eq!(
            envios_autorizacao,
            if caso == "217_sem" { 2 } else { 1 },
            "{caso}: envios de autorização"
        );
        assert_eq!(operacao.chave_operacao, chave.as_str(), "{caso}");
    }
}

#[test]
fn reconciliar_nfe_de_emissao_ja_cancelada_devolve_o_cancelamento_persistido() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let mut journal = Journal::em_memoria().expect("journal");
    let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
    journal
        .marcar_autorizada(id, chave.as_str(), &xml, Some("135260000000001"))
        .expect("autoriza");
    journal.marcar_cancelada(id, &xml).expect("cancela");
    assert_eq!(
        journal.operacao(id).expect("op").estado,
        EstadoOperacao::Cancelada
    );

    let executor = ExecutorFalso::com(Vec::new());
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor");
    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia cancelada");
    assert_eq!(
        resultado,
        ResultadoNfe::Cancelada {
            operacao: id,
            protocolo: Some("135260000000001".to_owned()),
        }
    );
    assert!(
        executor.pedidos().is_empty(),
        "cancelada devolve o estado persistido sem consulta"
    );
}

#[test]
fn consulta_151_cancela_com_e_sem_protocolo_e_nao_cancela_em_outras_etapas() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    for protocolo in [None, Some("151")] {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
        let executor =
            ExecutorFalso::com(vec![resposta_consulta("151", chave.as_str(), protocolo)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let resultado = emissor.reconciliar_nfe(id).expect("reconcilia 151");
        assert!(
            matches!(resultado, ResultadoNfe::Cancelada { .. }),
            "{protocolo:?}: {resultado:?}"
        );
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Cancelada,
            "{protocolo:?}"
        );
    }

    for via_recibo in [false, true] {
        let respostas = if via_recibo {
            vec![
                resposta_lote_recibo(),
                resposta_recibo_com(Some((Some(chave.as_str()), "151", "135260000000001"))),
            ]
        } else {
            vec![resposta_autorizacao_com(Some((
                Some(chave.as_str()),
                "151",
                "135260000000001",
            )))]
        };
        let executor = ExecutorFalso::com(respostas);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara").id();
        let resultado = emissor.confirmar_nfe(id).expect("confirma");
        let ResultadoNfe::Rejeitada { codigo, .. } = resultado else {
            panic!("via_recibo={via_recibo}: 151 não cancela: {resultado:?}");
        };
        assert_eq!(codigo, "151");
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Rejeitada
        );
    }

    let mut journal = Journal::em_memoria().expect("journal");
    let emissao_id =
        criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
    let executor = ExecutorFalso::com(vec![resposta_evento_nf_com(
        128,
        151,
        Some(CHAVE_EVENTO),
        Some("110111"),
        None,
        None,
    )]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor");
    let preparada = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
        .expect("prepara");
    let resultado = emissor
        .confirmar_cancelamento_nfe(preparada.id())
        .expect("confirma");
    let ResultadoNfe::Rejeitada { codigo, .. } = resultado else {
        panic!("151 em evento não cancela: {resultado:?}");
    };
    assert_eq!(codigo, "151");
    assert_eq!(
        emissor
            .journal()
            .operacao(preparada.id())
            .expect("op")
            .estado,
        EstadoOperacao::Rejeitada
    );
    assert_eq!(
        emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .estado,
        EstadoOperacao::Autorizada
    );
}

#[test]
fn consulta_com_chave_ou_ambiente_externo_divergente_e_inconclusiva() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let numero = "135260000000001";
    let numero_b = "999999999999999";
    for cstat in ["100", "101", "217"] {
        for divergencia in ["chave", "ambiente"] {
            let protocolo = if cstat == "100" {
                protocolo_teste_xml((Some(chave.as_str()), "100", numero))
            } else {
                String::new()
            };
            let resposta = match divergencia {
                "chave" => resposta_consulta_campos(
                    cstat,
                    motivo_consulta(cstat),
                    "2",
                    Some(OUTRA_CHAVE_EVENTO),
                    &protocolo,
                    "",
                ),
                "ambiente" => resposta_consulta_campos(
                    cstat,
                    motivo_consulta(cstat),
                    "1",
                    Some(chave.as_str()),
                    &protocolo,
                    "",
                ),
                _ => unreachable!(),
            };
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let executor = ExecutorFalso::com(vec![resposta]);
            let mut emissor = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                journal,
                empresa,
                &executor,
            )
            .expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                "{cstat} {divergencia}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(
                operacao.estado,
                EstadoOperacao::Desconhecida,
                "{cstat} {divergencia}"
            );
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            for coluna in [
                operacao.chave_operacao.as_str(),
                operacao.xml_preparado.as_str(),
                operacao.xml_enviado.as_deref().unwrap_or_default(),
                operacao.xml_retorno.as_deref().unwrap_or_default(),
                operacao.chave_nfse.as_deref().unwrap_or_default(),
                operacao.protocolo.as_deref().unwrap_or_default(),
                operacao.erro.as_deref().unwrap_or_default(),
            ] {
                assert!(!coluna.contains(OUTRA_CHAVE_EVENTO));
                assert!(!coluna.contains(numero_b));
            }
            assert_eq!(executor.pedidos().len(), 1);
        }
    }
}

#[test]
fn consulta_135_e_155_com_proc_evento_exige_cancelamento_proprio() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    for cstat in ["135", "155"] {
        for (rotulo, extras, cancela) in [
            (
                "cancelamento_proprio",
                proc_evento_consulta(chave.as_str(), "110111", None, "135"),
                true,
            ),
            (
                "cce",
                proc_evento_consulta(chave.as_str(), "110110", None, "135"),
                false,
            ),
            (
                "outra_chave",
                proc_evento_consulta(OUTRA_CHAVE_EVENTO, "110111", None, "135"),
                false,
            ),
            (
                "outro_ambiente_retorno",
                proc_evento_consulta(chave.as_str(), "110111", Some("1"), "135"),
                false,
            ),
            (
                "retorno_rejeitado",
                proc_evento_consulta(chave.as_str(), "110111", None, "573"),
                false,
            ),
        ] {
            let mut journal = Journal::em_memoria().expect("journal");
            let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
            let executor = ExecutorFalso::com(vec![resposta_consulta_campos(
                cstat,
                motivo_consulta(cstat),
                "2",
                None,
                "",
                &extras,
            )]);
            let mut emissor = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                journal,
                empresa,
                &executor,
            )
            .expect("emissor");
            let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
            let operacao = emissor.journal().operacao(id).expect("op");
            if cancela {
                assert!(
                    matches!(resultado, ResultadoNfe::Cancelada { .. }),
                    "{cstat} {rotulo}: {resultado:?}"
                );
                assert_eq!(
                    operacao.estado,
                    EstadoOperacao::Cancelada,
                    "{cstat} {rotulo}"
                );
            } else {
                assert!(
                    matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                    "{cstat} {rotulo}: {resultado:?}"
                );
                assert_eq!(
                    operacao.estado,
                    EstadoOperacao::Desconhecida,
                    "{cstat} {rotulo}"
                );
                assert!(operacao.chave_nfse.is_none());
                assert!(operacao.protocolo.is_none());
                assert!(operacao.xml_retorno.is_none());
            }
            assert_eq!(executor.pedidos().len(), 1);
        }
    }
}

#[test]
fn retorno_135_com_identidade_divergente_fica_desconhecido_sem_mudar_emissao() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (rotulo, chave, tp_evento, n_seq, tp_amb, cancela) in [
        (
            "valido",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(1),
            Some("2"),
            true,
        ),
        (
            "outra_chave",
            Some(OUTRA_CHAVE_EVENTO),
            Some("110111"),
            Some(1),
            Some("2"),
            false,
        ),
        (
            "outro_tipo",
            Some(CHAVE_EVENTO),
            Some("110110"),
            Some(1),
            Some("2"),
            false,
        ),
        (
            "outra_sequencia",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(2),
            Some("2"),
            false,
        ),
        (
            "outro_ambiente",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(1),
            Some("1"),
            false,
        ),
        ("sem_chave", None, Some("110111"), Some(1), Some("2"), false),
        (
            "sem_tipo",
            Some(CHAVE_EVENTO),
            None,
            Some(1),
            Some("2"),
            false,
        ),
    ] {
        let mut journal = Journal::em_memoria().expect("journal");
        let emissao_id =
            criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
        let executor = ExecutorFalso::com(vec![resposta_evento_nf_com(
            128, 135, chave, tp_evento, n_seq, tp_amb,
        )]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let preparada = emissor
            .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
            .expect("prepara");
        let resultado = emissor
            .confirmar_cancelamento_nfe(preparada.id())
            .expect("confirma");
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        if cancela {
            assert!(
                matches!(resultado, ResultadoNfe::Cancelada { .. }),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
            assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        } else {
            assert!(
                matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida, "{rotulo}");
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.protocolo.is_none());
            assert!(operacao.xml_retorno.is_none());
            assert_eq!(
                operacao.erro.as_deref(),
                Some("135: retorno diverge do evento enviado")
            );
            assert_eq!(
                emissao.estado,
                EstadoOperacao::Autorizada,
                "{rotulo}: emissão intacta"
            );
        }
        assert_eq!(executor.pedidos().len(), 1, "{rotulo}");
    }
}

#[test]
fn reconciliacao_cancelamento_573_valida_vinculo_e_releitura_sem_rede() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let evento = evento_cancelamento_nf(2);
    let casos = [
        (
            "vinculo_completo",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(2),
            Some("2"),
            true,
        ),
        (
            "sem_sequencia",
            Some(CHAVE_EVENTO),
            Some("110111"),
            None,
            Some("2"),
            true,
        ),
        (
            "sem_ambiente",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(2),
            None,
            true,
        ),
        ("sem_chave", None, Some("110111"), Some(2), Some("2"), false),
        (
            "outra_chave",
            Some(OUTRA_CHAVE_EVENTO),
            Some("110111"),
            Some(2),
            Some("2"),
            false,
        ),
        (
            "sem_tipo",
            Some(CHAVE_EVENTO),
            None,
            Some(2),
            Some("2"),
            false,
        ),
        (
            "outro_tipo",
            Some(CHAVE_EVENTO),
            Some("110110"),
            Some(2),
            Some("2"),
            false,
        ),
        (
            "outra_sequencia",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(3),
            Some("2"),
            false,
        ),
        (
            "outro_ambiente",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(2),
            Some("1"),
            false,
        ),
    ];
    for (indice, (rotulo, chave, tp_evento, n_seq, tp_amb, provado)) in
        casos.into_iter().enumerate()
    {
        let caminho = dir.join(format!("journal-573-cancel-{indice}.db"));
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let emissao_id =
            criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "leitura",
            ))),
            Ok(resposta_evento_nf_com(
                128, 573, chave, tp_evento, n_seq, tp_amb,
            )),
        ]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let preparada = emissor.preparar_cancelamento_nfe(&evento).expect("prepara");
        let id = preparada.id();
        let inicial = emissor
            .confirmar_cancelamento_nfe(id)
            .expect("envio incerto");
        assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
        let resultado = emissor
            .reconciliar_cancelamento_nfe(id)
            .expect("reconcilia");
        let operacao = emissor.journal().operacao(id).expect("operação");
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        if provado {
            assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::Cancelada {
                        protocolo: None,
                        ..
                    }
                ),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada, "{rotulo}");
            assert!(operacao.protocolo.is_none(), "{rotulo}");
            assert!(operacao.xml_retorno.is_none(), "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("573: Motivo 573"),
                "{rotulo}"
            );
            assert_eq!(emissao.estado, EstadoOperacao::Cancelada, "{rotulo}");
        } else {
            assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::Desconhecida { detalhe, .. } if detalhe == "573: Motivo 573"
                ),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida, "{rotulo}");
            assert!(operacao.protocolo.is_none(), "{rotulo}");
            assert!(operacao.xml_retorno.is_none(), "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("573: Motivo 573"),
                "{rotulo}"
            );
            assert_eq!(emissao.estado, EstadoOperacao::Autorizada, "{rotulo}");
        }
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2, "{rotulo}");
        assert_eq!(pedidos[0].corpo, pedidos[1].corpo, "{rotulo}");
        drop(emissor);
        if provado {
            let executor_releitura = ExecutorFalso::com(vec![]);
            let mut reaberto = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::abrir(&caminho).expect("journal reaberto"),
                empresa,
                &executor_releitura,
            )
            .expect("emissor reaberto");
            let repetido = reaberto.confirmar_cancelamento_nfe(id).expect("releitura");
            assert_eq!(repetido, resultado, "{rotulo}");
            let reconciliado = reaberto
                .reconciliar_cancelamento_nfe(id)
                .expect("releitura reconciliação");
            assert_eq!(reconciliado, resultado, "{rotulo}");
            assert!(executor_releitura.pedidos().is_empty(), "{rotulo}");
        }
    }
}

#[test]
fn reconciliacao_cce_573_valida_vinculo_e_nao_muda_emissao() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let mut journal = Journal::em_memoria().expect("journal");
        let emissao_id =
            criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
        let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 573, CHAVE_EVENTO)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor
            .preparar_cce_nfe(&evento_cce_nf(3))
            .expect("prepara CC-e")
            .id();
        let resultado = emissor.confirmar_cce_nfe(id).expect("confirma CC-e");
        let ResultadoNfe::Rejeitada { codigo, .. } = resultado else {
            panic!("573 inicial rejeita: {resultado:?}");
        };
        assert_eq!(codigo, "573");
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Rejeitada
        );
        assert_eq!(
            emissor
                .journal()
                .operacao(emissao_id)
                .expect("emissão")
                .estado,
            EstadoOperacao::Autorizada
        );
    }
    let evento = evento_cce_nf(3);
    let casos = [
        (
            "vinculo_completo",
            Some(CHAVE_EVENTO),
            Some("110110"),
            Some(3),
            Some("2"),
            true,
        ),
        (
            "sem_ambiente",
            Some(CHAVE_EVENTO),
            Some("110110"),
            Some(3),
            None,
            true,
        ),
        (
            "sem_sequencia",
            Some(CHAVE_EVENTO),
            Some("110110"),
            None,
            Some("2"),
            false,
        ),
        ("sem_chave", None, Some("110110"), Some(3), Some("2"), false),
        (
            "outra_chave",
            Some(OUTRA_CHAVE_EVENTO),
            Some("110110"),
            Some(3),
            Some("2"),
            false,
        ),
        (
            "sem_tipo",
            Some(CHAVE_EVENTO),
            None,
            Some(3),
            Some("2"),
            false,
        ),
        (
            "outro_tipo",
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(3),
            Some("2"),
            false,
        ),
        (
            "outra_sequencia",
            Some(CHAVE_EVENTO),
            Some("110110"),
            Some(4),
            Some("2"),
            false,
        ),
        (
            "outro_ambiente",
            Some(CHAVE_EVENTO),
            Some("110110"),
            Some(3),
            Some("1"),
            false,
        ),
    ];
    for (indice, (rotulo, chave, tp_evento, n_seq, tp_amb, provado)) in
        casos.into_iter().enumerate()
    {
        let caminho = dir.join(format!("journal-573-cce-{indice}.db"));
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let emissao_id =
            criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "leitura",
            ))),
            Ok(resposta_evento_nf_com(
                128, 573, chave, tp_evento, n_seq, tp_amb,
            )),
        ]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let preparada = emissor.preparar_cce_nfe(&evento).expect("prepara CC-e");
        let id = preparada.id();
        let inicial = emissor.confirmar_cce_nfe(id).expect("envio incerto");
        assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
        let resultado = emissor.reconciliar_cce_nfe(id).expect("reconcilia");
        let operacao = emissor.journal().operacao(id).expect("operação");
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        if provado {
            let ResultadoNfe::EventoRegistrado {
                codigo,
                motivo,
                protocolo,
                xml,
                ..
            } = &resultado
            else {
                panic!("{rotulo}: {resultado:?}");
            };
            assert_eq!(*codigo, 573, "{rotulo}");
            assert_eq!(motivo, "Motivo 573", "{rotulo}");
            assert!(protocolo.is_none(), "{rotulo}");
            assert!(xml.is_empty(), "{rotulo}");
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada, "{rotulo}");
            assert!(operacao.protocolo.is_none(), "{rotulo}");
            assert!(operacao.xml_retorno.is_none(), "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("573: Motivo 573"),
                "{rotulo}"
            );
        } else {
            assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::Desconhecida { detalhe, .. } if detalhe == "573: Motivo 573"
                ),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida, "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("573: Motivo 573"),
                "{rotulo}"
            );
        }
        assert_eq!(
            emissao.estado,
            EstadoOperacao::Autorizada,
            "{rotulo}: CC-e nunca muda a emissão"
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2, "{rotulo}");
        assert_eq!(pedidos[0].corpo, pedidos[1].corpo, "{rotulo}");
        drop(emissor);
        if provado {
            let executor_releitura = ExecutorFalso::com(vec![]);
            let mut reaberto = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::abrir(&caminho).expect("journal reaberto"),
                empresa,
                &executor_releitura,
            )
            .expect("emissor reaberto");
            let repetido = reaberto.confirmar_cce_nfe(id).expect("releitura");
            assert_eq!(repetido, resultado, "{rotulo}");
            assert!(executor_releitura.pedidos().is_empty(), "{rotulo}");
        }
    }
}

#[test]
fn reconciliacao_inutilizacao_563_valida_vinculo_e_campos() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let inutilizacao = inutilizacao_nf();
    let casos = [
        (
            "vinculo_completo",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("2"),
            Some("26"),
            Some("55"),
            Some("35"),
            Some("2"),
            true,
        ),
        (
            "sem_opcionais",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("2"),
            None,
            None,
            None,
            None,
            true,
        ),
        (
            "sem_cnpj",
            None,
            Some("1"),
            Some("1"),
            Some("2"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "outro_cnpj",
            Some("00000002000180"),
            Some("1"),
            Some("1"),
            Some("2"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "sem_serie",
            Some(CNPJ),
            None,
            Some("1"),
            Some("2"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "outra_serie",
            Some(CNPJ),
            Some("2"),
            Some("1"),
            Some("2"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "sem_n_nf_ini",
            Some(CNPJ),
            Some("1"),
            None,
            Some("2"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "outro_n_nf_ini",
            Some(CNPJ),
            Some("1"),
            Some("3"),
            Some("2"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "sem_n_nf_fin",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            None,
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "outro_n_nf_fin",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("4"),
            None,
            None,
            None,
            None,
            false,
        ),
        (
            "outro_ano",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("2"),
            Some("27"),
            None,
            None,
            None,
            false,
        ),
        (
            "outro_mod",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("2"),
            None,
            Some("65"),
            None,
            None,
            false,
        ),
        (
            "outra_cuf",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("2"),
            None,
            None,
            Some("34"),
            None,
            false,
        ),
        (
            "outro_ambiente",
            Some(CNPJ),
            Some("1"),
            Some("1"),
            Some("2"),
            None,
            None,
            None,
            Some("1"),
            false,
        ),
    ];
    for (indice, (rotulo, cnpj, serie, n_nf_ini, n_nf_fin, ano, modulo, c_uf, tp_amb, provado)) in
        casos.into_iter().enumerate()
    {
        let caminho = dir.join(format!("journal-563-{indice}.db"));
        let journal = Journal::abrir(&caminho).expect("journal");
        let executor = ExecutorFalso::com_resultados(vec![
            Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                "leitura",
            ))),
            Ok(resposta_inutilizacao_nf_com(
                563, cnpj, serie, n_nf_ini, n_nf_fin, ano, modulo, c_uf, tp_amb,
            )),
        ]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let preparada = emissor
            .preparar_inutilizacao_nfe(&inutilizacao)
            .expect("prepara");
        let id = preparada.id();
        let inicial = emissor
            .confirmar_inutilizacao_nfe(id)
            .expect("envio incerto");
        assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
        let resultado = emissor
            .reconciliar_inutilizacao_nfe(id)
            .expect("reconcilia");
        let operacao = emissor.journal().operacao(id).expect("operação");
        if provado {
            let ResultadoNfe::EventoRegistrado {
                codigo,
                motivo,
                protocolo,
                xml,
                ..
            } = &resultado
            else {
                panic!("{rotulo}: {resultado:?}");
            };
            assert_eq!(*codigo, 563, "{rotulo}");
            assert_eq!(motivo, "Motivo 563", "{rotulo}");
            assert!(protocolo.is_none(), "{rotulo}");
            assert!(xml.is_empty(), "{rotulo}");
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada, "{rotulo}");
            assert!(operacao.protocolo.is_none(), "{rotulo}");
            assert!(operacao.xml_retorno.is_none(), "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("563: Motivo 563"),
                "{rotulo}"
            );
        } else {
            assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::Desconhecida { detalhe, .. } if detalhe == "563: Motivo 563"
                ),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida, "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("563: Motivo 563"),
                "{rotulo}"
            );
        }
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2, "{rotulo}");
        assert_eq!(pedidos[0].corpo, pedidos[1].corpo, "{rotulo}");
        drop(emissor);
        if provado {
            let executor_releitura = ExecutorFalso::com(vec![]);
            let mut reaberto = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::abrir(&caminho).expect("journal reaberto"),
                empresa,
                &executor_releitura,
            )
            .expect("emissor reaberto");
            let repetido = reaberto.confirmar_inutilizacao_nfe(id).expect("releitura");
            assert_eq!(repetido, resultado, "{rotulo}");
            assert!(executor_releitura.pedidos().is_empty(), "{rotulo}");
        }
    }
}

#[test]
fn duplicidade_573_falha_na_segunda_gravacao_desfaz_operacao_e_emissao() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let caminho = dir.join("journal-duplicidade-gatilho.db");
    let mut journal = Journal::abrir(&caminho).expect("journal");
    let emissao_id =
        criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
    let executor = ExecutorFalso::com_resultados(vec![
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Ok(resposta_evento_nf_com(
            128,
            573,
            Some(CHAVE_EVENTO),
            Some("110111"),
            Some(2),
            Some("2"),
        )),
    ]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        journal,
        empresa,
        &executor,
    )
    .expect("emissor");
    let id = emissor
        .preparar_cancelamento_nfe(&evento_cancelamento_nf(2))
        .expect("prepara")
        .id();
    let inicial = emissor
        .confirmar_cancelamento_nfe(id)
        .expect("envio incerto");
    assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
    let operacao_antes = emissor.journal().operacao(id).expect("operação antes");
    let emissao_antes = emissor
        .journal()
        .operacao(emissao_id)
        .expect("emissão antes");
    let antes = snapshot_banco_nfe(&caminho, false);
    {
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER falha_duplicidade_nfe_emissao
             BEFORE UPDATE OF estado ON operacoes
             FOR EACH ROW WHEN NEW.tipo = 'nfe:emitir' AND NEW.estado = 'cancelada'
             BEGIN SELECT RAISE(ABORT, 'falha sintetica'); END;",
        )
        .expect("cria gatilho");
    }
    let erro = emissor
        .reconciliar_cancelamento_nfe(id)
        .expect_err("falha de persistência");
    assert!(matches!(erro, ErroEmissor::Journal(_)), "{erro:?}");
    let operacao = emissor.journal().operacao(id).expect("operação");
    let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
    assert_eq!(operacao, operacao_antes);
    assert_eq!(emissao, emissao_antes);
    assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
    assert!(operacao.xml_retorno.is_none());
    assert!(operacao.protocolo.is_none());
    assert_eq!(snapshot_banco_nfe(&caminho, false), antes);
    assert_eq!(executor.pedidos().len(), 2);
}

#[test]
fn linha_legada_com_protocolo_vazio_le_comprovante_indisponivel() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (indice, tipo) in [
        carimbar::TipoOperacao::CancelarNfe,
        carimbar::TipoOperacao::CceNfe,
        carimbar::TipoOperacao::InutilizarNfe,
    ]
    .into_iter()
    .enumerate()
    {
        let caminho = dir.join(format!("journal-legado-nfe-{indice}.db"));
        let retorno = match tipo {
            carimbar::TipoOperacao::InutilizarNfe => {
                String::from_utf8(resposta_inutilizacao_nf(563).corpo).expect("XML")
            }
            _ => String::from_utf8(resposta_evento_nf(128, 573, CHAVE_EVENTO).corpo).expect("XML"),
        };
        let id = {
            let mut journal = Journal::abrir(&caminho).expect("journal");
            journal.garantir_empresa(&empresa).expect("empresa");
            let chave = match tipo {
                carimbar::TipoOperacao::InutilizarNfe => {
                    "ID35260000000100013655001000000001000000002".to_owned()
                }
                _ => format!("ID110111{CHAVE_EVENTO}01"),
            };
            let (operacao, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    tipo,
                    &chave,
                    &carimbar::hash_conteudo("<evento/>"),
                    "<evento/>",
                )
                .expect("operação legada");
            assert!(
                journal
                    .reivindicar_envio(operacao.id, "<enviado/>")
                    .expect("reivindica")
            );
            journal
                .marcar_autorizada(operacao.id, &chave, &retorno, Some(""))
                .expect("legado autorizado");
            operacao.id
        };
        let antes = snapshot_banco_nfe(&caminho, false);
        let executor = ExecutorFalso::com(vec![]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::abrir(&caminho).expect("journal leitura"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let resultado = match tipo {
            carimbar::TipoOperacao::CancelarNfe => emissor
                .confirmar_cancelamento_nfe(id)
                .expect("releitura cancelamento"),
            carimbar::TipoOperacao::CceNfe => {
                emissor.confirmar_cce_nfe(id).expect("releitura CC-e")
            }
            carimbar::TipoOperacao::InutilizarNfe => emissor
                .confirmar_inutilizacao_nfe(id)
                .expect("releitura inutilização"),
            _ => unreachable!(),
        };
        match tipo {
            carimbar::TipoOperacao::CancelarNfe => assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::Cancelada {
                        protocolo: None,
                        ..
                    }
                ),
                "{resultado:?}"
            ),
            carimbar::TipoOperacao::CceNfe => assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::EventoRegistrado {
                        codigo: 573,
                        motivo,
                        protocolo: None,
                        xml,
                        ..
                    } if motivo == "Motivo 573" && xml.is_empty()
                ),
                "{resultado:?}"
            ),
            carimbar::TipoOperacao::InutilizarNfe => assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::EventoRegistrado {
                        codigo: 563,
                        motivo,
                        protocolo: None,
                        xml,
                        ..
                    } if motivo == "Motivo 563" && xml.is_empty()
                ),
                "{resultado:?}"
            ),
            _ => unreachable!(),
        }
        let reconciliado = match tipo {
            carimbar::TipoOperacao::CancelarNfe => emissor
                .reconciliar_cancelamento_nfe(id)
                .expect("reconciliação cancelamento"),
            carimbar::TipoOperacao::CceNfe => {
                emissor.reconciliar_cce_nfe(id).expect("reconciliação CC-e")
            }
            carimbar::TipoOperacao::InutilizarNfe => emissor
                .reconciliar_inutilizacao_nfe(id)
                .expect("reconciliação inutilização"),
            _ => unreachable!(),
        };
        assert_eq!(reconciliado, resultado);
        assert!(executor.pedidos().is_empty());
        drop(emissor);
        assert_eq!(snapshot_banco_nfe(&caminho, false), antes);
        if tipo == carimbar::TipoOperacao::CancelarNfe {
            let mut journal = Journal::abrir(&caminho).expect("journal emissão tardia");
            let xml_nfe = "<NFe/>";
            let (emissao, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    carimbar::TipoOperacao::EmitirNfe,
                    CHAVE_EVENTO,
                    &carimbar::hash_conteudo(xml_nfe),
                    xml_nfe,
                )
                .expect("emissão tardia");
            assert!(
                journal
                    .reivindicar_envio(emissao.id, xml_nfe)
                    .expect("reivindica emissão tardia")
            );
            journal
                .marcar_autorizada(emissao.id, CHAVE_EVENTO, "<nfeProc/>", Some("135"))
                .expect("autoriza emissão tardia");
            assert_eq!(
                journal.operacao(emissao.id).expect("emissão").estado,
                EstadoOperacao::Cancelada
            );
        }
    }
    let caminho = dir.join("journal-legado-protocolo-preenchido-sem-xml.db");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let chave = format!("ID110111{CHAVE_EVENTO}01");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::CancelarNfe,
                &chave,
                &carimbar::hash_conteudo("<evento/>"),
                "<evento/>",
            )
            .expect("operação legada sem XML");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<enviado/>")
                .expect("reivindica")
        );
        journal
            .marcar_autorizada(operacao.id, &chave, "<evento/>", Some("135"))
            .expect("legado autorizado");
        operacao.id
    };
    {
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET xml_retorno = NULL, erro = ?2 WHERE id = ?1",
            rusqlite::params![id, "573: Motivo 573"],
        )
        .expect("remove XML legado");
    }
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        Journal::abrir(&caminho).expect("journal leitura"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let resultado = emissor
        .confirmar_cancelamento_nfe(id)
        .expect("releitura cancelamento sem XML");
    assert!(
        matches!(
            resultado,
            ResultadoNfe::Cancelada {
                protocolo: Some(ref protocolo),
                ..
            } if protocolo == "135"
        ),
        "{resultado:?}"
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn linha_legada_573_com_cstat_na_raiz_le_comprovante_indisponivel() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let caminho = dir.join("journal-legado-573-raiz.db");
    let retorno = r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><cStat>573</cStat><xMotivo>Motivo 573</xMotivo></retEnvEvento>"#.to_owned();
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let chave = format!("ID110111{CHAVE_EVENTO}01");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::CancelarNfe,
                &chave,
                &carimbar::hash_conteudo("<evento/>"),
                "<evento/>",
            )
            .expect("operação legada");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<enviado/>")
                .expect("reivindica")
        );
        journal
            .marcar_autorizada(operacao.id, &chave, &retorno, Some(""))
            .expect("legado autorizado");
        operacao.id
    };
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        Journal::abrir(&caminho).expect("journal leitura"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let resultado = emissor
        .confirmar_cancelamento_nfe(id)
        .expect("releitura cancelamento");
    assert!(
        matches!(
            resultado,
            ResultadoNfe::Cancelada {
                protocolo: None,
                ..
            }
        ),
        "{resultado:?}"
    );
    drop(emissor);
    let mut journal = Journal::abrir(&caminho).expect("journal emissão");
    let (emissao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            CHAVE_EVENTO,
            &carimbar::hash_conteudo("<NFe/>"),
            "<NFe/>",
        )
        .expect("emissão");
    assert!(
        journal
            .reivindicar_envio(emissao.id, "<NFe/>")
            .expect("reivindica")
    );
    journal
        .marcar_autorizada(emissao.id, CHAVE_EVENTO, "<nfeProc/>", Some("135"))
        .expect("autoriza");
    assert_eq!(
        journal.operacao(emissao.id).expect("emissão").estado,
        EstadoOperacao::Autorizada
    );
    assert!(executor.pedidos().is_empty());
}

#[test]
fn cancelamento_nfe_legado_avalia_evento_valido_e_duplicidade_com_tipo_e_chave() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let evento_valido = evento_nfe_autoriza_cancelamento(CHAVE_EVENTO, "135", "110111");
    let duplicidade_valida = String::from_utf8(resposta_evento_nf(128, 573, CHAVE_EVENTO).corpo)
        .expect("XML de duplicidade valida");
    let duplicidade_outra_chave =
        String::from_utf8(resposta_evento_nf(128, 573, OUTRA_CHAVE_EVENTO).corpo)
            .expect("XML de outra chave");
    let duplicidade_sem_chave = r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><cStat>128</cStat><xMotivo>Lote processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>573</cStat><xMotivo>Motivo 573</xMotivo><tpEvento>110111</tpEvento></infEvento></retEvento></retEnvEvento>"#.to_owned();
    let duplicidade_sem_tipo = format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><cStat>128</cStat><xMotivo>Lote processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>573</cStat><xMotivo>Motivo 573</xMotivo><chNFe>{CHAVE_EVENTO}</chNFe></infEvento></retEvento></retEnvEvento>"#
    );
    let duplicidade_cstat_nao_registrado = format!(
        r#"<procEventoNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><evento versao="1.00"><infEvento><cStat>573</cStat><chNFe>{CHAVE_EVENTO}</chNFe><tpEvento>110111</tpEvento></infEvento></evento><retEvento versao="1.00"><infEvento><cStat>539</cStat><xMotivo>Motivo 539</xMotivo><chNFe>{CHAVE_EVENTO}</chNFe><tpEvento>110111</tpEvento></infEvento></retEvento></procEventoNFe>"#
    );
    let duplicidade_cstat_539 = String::from_utf8(resposta_evento_nf(128, 539, CHAVE_EVENTO).corpo)
        .expect("XML de cStat 539");
    for (indice, (rotulo, retorno, cancela)) in [
        ("evento_valido", evento_valido, true),
        ("duplicidade_valida", duplicidade_valida, true),
        ("duplicidade_outra_chave", duplicidade_outra_chave, false),
        ("duplicidade_sem_chave", duplicidade_sem_chave, false),
        ("duplicidade_sem_tipo", duplicidade_sem_tipo, false),
        (
            "duplicidade_cstat_nao_registrado",
            duplicidade_cstat_nao_registrado,
            false,
        ),
        ("duplicidade_cstat_539", duplicidade_cstat_539, false),
    ]
    .into_iter()
    .enumerate()
    {
        let caminho = dir.join(format!("journal-legado-cancelamento-{indice}.db"));
        {
            let mut journal = Journal::abrir(&caminho).expect("journal legado");
            journal.garantir_empresa(&empresa).expect("empresa");
            let chave_evento = format!("ID110111{CHAVE_EVENTO}01");
            let (operacao, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    carimbar::TipoOperacao::CancelarNfe,
                    &chave_evento,
                    &carimbar::hash_conteudo("<evento/>"),
                    "<evento/>",
                )
                .expect("cancelamento legado");
            assert!(
                journal
                    .reivindicar_envio(operacao.id, "<enviado/>")
                    .expect("reivindica cancelamento")
            );
            journal
                .marcar_autorizada(operacao.id, &chave_evento, &retorno, Some(""))
                .expect("autoriza legado");
        }
        let mut journal = Journal::abrir(&caminho).expect("journal emissão");
        let (emissao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfe,
                CHAVE_EVENTO,
                &carimbar::hash_conteudo("<NFe/>"),
                "<NFe/>",
            )
            .expect("emissão");
        assert!(
            journal
                .reivindicar_envio(emissao.id, "<NFe/>")
                .expect("reivindica emissão")
        );
        journal
            .marcar_autorizada(emissao.id, CHAVE_EVENTO, "<nfeProc/>", Some("135"))
            .expect("autoriza emissão");
        let esperado = if cancela {
            EstadoOperacao::Cancelada
        } else {
            EstadoOperacao::Autorizada
        };
        assert_eq!(
            journal.operacao(emissao.id).expect("emissão").estado,
            esperado,
            "{rotulo}"
        );
    }
    let caminho = dir.join("journal-legado-cancelamento-protocolo-sem-xml.db");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal legado sem xml");
        journal.garantir_empresa(&empresa).expect("empresa");
        let chave_evento = format!("ID110111{CHAVE_EVENTO}01");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::CancelarNfe,
                &chave_evento,
                &carimbar::hash_conteudo("<evento/>"),
                "<evento/>",
            )
            .expect("cancelamento legado sem xml");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<enviado/>")
                .expect("reivindica cancelamento sem xml")
        );
        journal
            .marcar_autorizada(operacao.id, &chave_evento, "<evento/>", Some("135"))
            .expect("autoriza legado sem xml");
        operacao.id
    };
    {
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite legado sem xml");
        conn.execute(
            "UPDATE operacoes SET xml_retorno = NULL WHERE id = ?1",
            rusqlite::params![id],
        )
        .expect("remove xml legado");
    }
    let mut journal = Journal::abrir(&caminho).expect("journal emissão sem xml");
    let (emissao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            CHAVE_EVENTO,
            &carimbar::hash_conteudo("<NFe/>"),
            "<NFe/>",
        )
        .expect("emissão sem xml");
    assert!(
        journal
            .reivindicar_envio(emissao.id, "<NFe/>")
            .expect("reivindica emissão sem xml")
    );
    journal
        .marcar_autorizada(emissao.id, CHAVE_EVENTO, "<nfeProc/>", Some("135"))
        .expect("autoriza emissão sem xml");
    assert_eq!(
        journal.operacao(emissao.id).expect("emissão").estado,
        EstadoOperacao::Autorizada
    );

    let caminho = dir.join("journal-legado-cancelamento-protocolo-nulo-erro-nao-573.db");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal legado nulo");
        journal.garantir_empresa(&empresa).expect("empresa");
        let chave_evento = format!("ID110111{CHAVE_EVENTO}01");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::CancelarNfe,
                &chave_evento,
                &carimbar::hash_conteudo("<evento/>"),
                "<evento/>",
            )
            .expect("cancelamento legado nulo");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<enviado/>")
                .expect("reivindica cancelamento nulo")
        );
        journal
            .marcar_autorizada(operacao.id, &chave_evento, "<evento/>", Some("135"))
            .expect("autoriza legado nulo");
        operacao.id
    };
    {
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite legado nulo");
        conn.execute(
            "UPDATE operacoes SET xml_retorno = NULL, protocolo = NULL, erro = ?2 WHERE id = ?1",
            rusqlite::params![id, "539: Motivo 539"],
        )
        .expect("remove xml e protocolo legado");
    }
    let mut journal = Journal::abrir(&caminho).expect("journal emissão nulo");
    let (emissao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            CHAVE_EVENTO,
            &carimbar::hash_conteudo("<NFe/>"),
            "<NFe/>",
        )
        .expect("emissão nula");
    assert!(
        journal
            .reivindicar_envio(emissao.id, "<NFe/>")
            .expect("reivindica emissão nula")
    );
    journal
        .marcar_autorizada(emissao.id, CHAVE_EVENTO, "<nfeProc/>", Some("135"))
        .expect("autoriza emissão nula");
    assert_eq!(
        journal.operacao(emissao.id).expect("emissão").estado,
        EstadoOperacao::Autorizada
    );
}

#[test]
fn reconciliacao_563_le_identidade_dentro_do_corpo_soap() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let retorno = String::from_utf8(resposta_inutilizacao_nf(563).corpo).expect("XML");
    let corpo = format!(
        r#"<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope"><soap:Body>{retorno}</soap:Body></soap:Envelope>"#
    )
    .into_bytes();
    let executor = ExecutorFalso::com_resultados(vec![
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Ok(Resposta {
            status: 200,
            cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
            corpo,
        }),
    ]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        Journal::em_memoria().expect("journal"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let id = emissor
        .preparar_inutilizacao_nfe(&inutilizacao_nf())
        .expect("prepara inutilização")
        .id();
    let inicial = emissor
        .confirmar_inutilizacao_nfe(id)
        .expect("envio incerto");
    assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
    let resultado = emissor
        .reconciliar_inutilizacao_nfe(id)
        .expect("reconcilia inutilização");
    assert!(
        matches!(
            &resultado,
            ResultadoNfe::EventoRegistrado {
                codigo: 563,
                protocolo: None,
                xml,
                ..
            } if xml.is_empty()
        ),
        "{resultado:?}"
    );
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Autorizada
    );
}

#[derive(Clone, Copy)]
enum EventoNfeProducao {
    Cancelamento,
    Cce,
    Inutilizacao,
}

const EVENTOS_NFE_PRODUCAO: [EventoNfeProducao; 3] = [
    EventoNfeProducao::Cancelamento,
    EventoNfeProducao::Cce,
    EventoNfeProducao::Inutilizacao,
];

impl EventoNfeProducao {
    fn preparar(
        self,
        caminho: &Path,
        empresa: &Cnpj,
        pfx_bytes: &[u8],
        executor: &dyn Executor,
    ) -> i64 {
        let mut emissor = Emissor::com_kill_switch(
            cofre_para(pfx_bytes, empresa),
            Journal::abrir(caminho).expect("journal preparação"),
            *empresa,
            executor,
            Box::new(KillSwitchFixo(true)),
        )
        .expect("emissor preparação");
        match self {
            Self::Cancelamento => {
                let mut evento = evento_cancelamento_nf(1);
                evento.ambiente = TpAmb::Producao;
                emissor
                    .preparar_cancelamento_nfe(&evento)
                    .expect("prepara cancelamento")
                    .id()
            }
            Self::Cce => {
                let mut evento = evento_cce_nf(1);
                evento.ambiente = TpAmb::Producao;
                emissor
                    .preparar_cce_nfe(&evento)
                    .expect("prepara CC-e")
                    .id()
            }
            Self::Inutilizacao => {
                let mut inutilizacao = inutilizacao_nf();
                inutilizacao.ambiente = TpAmb::Producao;
                emissor
                    .preparar_inutilizacao_nfe(&inutilizacao)
                    .expect("prepara inutilização")
                    .id()
            }
        }
    }

    fn reconciliar(self, emissor: &mut Emissor<'_>, id: i64) -> Result<ResultadoNfe, ErroEmissor> {
        match self {
            Self::Cancelamento => emissor.reconciliar_cancelamento_nfe(id),
            Self::Cce => emissor.reconciliar_cce_nfe(id),
            Self::Inutilizacao => emissor.reconciliar_inutilizacao_nfe(id),
        }
    }

    fn resposta(self) -> Resposta {
        match self {
            Self::Cancelamento => resposta_evento_nf_com(
                128,
                573,
                Some(CHAVE_EVENTO),
                Some("110111"),
                Some(1),
                Some("1"),
            ),
            Self::Cce => resposta_evento_nf_com(
                128,
                573,
                Some(CHAVE_EVENTO),
                Some("110110"),
                Some(1),
                Some("1"),
            ),
            Self::Inutilizacao => resposta_inutilizacao_nf_com(
                563,
                Some(CNPJ),
                Some("1"),
                Some("1"),
                Some("2"),
                Some("26"),
                Some("55"),
                Some("35"),
                Some("1"),
            ),
        }
    }
}

fn marcar_evento_producao_desconhecido(caminho: &Path, id: i64) {
    let mut journal = Journal::abrir(caminho).expect("journal estado");
    assert!(
        journal
            .reivindicar_envio(id, "<evento/>")
            .expect("reivindica")
    );
    journal
        .marcar_desconhecida(id, "timeout")
        .expect("marca desconhecida");
}

#[test]
fn reconciliacao_evento_producao_exige_trava_sem_consumir_tentativa() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (indice, tipo) in EVENTOS_NFE_PRODUCAO.into_iter().enumerate() {
        let caminho = dir.join(format!("journal-trava-evento-{indice}.db"));
        preparar_journal_producao_nfe(&caminho, &empresa);
        let executor_preparo = ExecutorFalso::com(vec![]);
        let id = tipo.preparar(&caminho, &empresa, &pfx_bytes, &executor_preparo);
        marcar_evento_producao_desconhecido(&caminho, id);
        let antes = snapshot_banco_nfe(&caminho, false);
        let executor = ExecutorFalso::com(vec![]);
        {
            let mut emissor = Emissor::com_kill_switch(
                cofre_para(&pfx_bytes, &empresa),
                Journal::abrir(&caminho).expect("journal bloqueado"),
                empresa,
                &executor,
                Box::new(KillSwitchFixo(false)),
            )
            .expect("emissor bloqueado");
            let erro = tipo
                .reconciliar(&mut emissor, id)
                .expect_err("trava desligada bloqueia");
            assert!(
                matches!(erro, ErroEmissor::ProducaoBloqueada),
                "{indice}: {erro:?}"
            );
            assert!(executor.pedidos().is_empty(), "{indice}");
        }
        assert_eq!(snapshot_banco_nfe(&caminho, false), antes, "{indice}");
        let executor_ok = ExecutorFalso::com(vec![tipo.resposta()]);
        let mut emissor = Emissor::com_kill_switch(
            cofre_para(&pfx_bytes, &empresa),
            Journal::abrir(&caminho).expect("journal liberado"),
            empresa,
            &executor_ok,
            Box::new(KillSwitchFixo(true)),
        )
        .expect("emissor liberado");
        let resultado = tipo
            .reconciliar(&mut emissor, id)
            .expect("conclui com trava ligada");
        match tipo {
            EventoNfeProducao::Cancelamento => assert!(
                matches!(
                    resultado,
                    ResultadoNfe::Cancelada {
                        protocolo: None,
                        ..
                    }
                ),
                "{indice}: {resultado:?}"
            ),
            EventoNfeProducao::Cce => assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::EventoRegistrado {
                        codigo: 573,
                        protocolo: None,
                        xml,
                        ..
                    } if xml.is_empty()
                ),
                "{indice}: {resultado:?}"
            ),
            EventoNfeProducao::Inutilizacao => assert!(
                matches!(
                    &resultado,
                    ResultadoNfe::EventoRegistrado {
                        codigo: 563,
                        protocolo: None,
                        xml,
                        ..
                    } if xml.is_empty()
                ),
                "{indice}: {resultado:?}"
            ),
        }
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada, "{indice}");
        assert!(operacao.protocolo.is_none(), "{indice}");
        assert!(operacao.xml_retorno.is_none(), "{indice}");
        assert_eq!(executor_ok.pedidos().len(), 1, "{indice}");
    }
    for (indice, tipo) in EVENTOS_NFE_PRODUCAO.into_iter().enumerate() {
        for (corrupcao_indice, corrupcao) in [
            CorrupcaoAmbienteNfe::TextoDesconhecido,
            CorrupcaoAmbienteNfe::LinhaApagada,
            CorrupcaoAmbienteNfe::TabelaIlegivel,
        ]
        .into_iter()
        .enumerate()
        {
            let caminho = dir.join(format!(
                "journal-falha-evento-{indice}-{corrupcao_indice}.db"
            ));
            preparar_journal_producao_nfe(&caminho, &empresa);
            let executor_preparo = ExecutorFalso::com(vec![]);
            let id = tipo.preparar(&caminho, &empresa, &pfx_bytes, &executor_preparo);
            marcar_evento_producao_desconhecido(&caminho, id);
            let antes = snapshot_banco_nfe(&caminho, false);
            let consultas = Arc::new(AtomicUsize::new(0));
            let executor = ExecutorRegistraNfe::default();
            let mut emissor = Emissor::com_kill_switch(
                cofre_para(&pfx_bytes, &empresa),
                Journal::abrir(&caminho).expect("journal falha"),
                empresa,
                &executor,
                Box::new(KillSwitchAdulteraNfe {
                    caminho: caminho.clone(),
                    corrupcao,
                    consultas: Arc::clone(&consultas),
                }),
            )
            .expect("emissor falha");
            let erro = tipo
                .reconciliar(&mut emissor, id)
                .expect_err("ambiente ilegível");
            assert!(
                matches!(
                    erro,
                    ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
                ),
                "{indice}/{corrupcao_indice}: {erro:?}"
            );
            assert_eq!(consultas.load(Ordering::SeqCst), 1);
            assert!(executor.pedidos().is_empty());
            assert_eq!(snapshot_banco_nfe(&caminho, false), antes);
        }
    }
}

#[test]
fn reconciliacao_emissao_producao_so_consulta_com_trava_desligada() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let caminho = dir.join("journal-reconcilia-emissao-producao.db");
    preparar_journal_producao_nfe(&caminho, &empresa);
    let executor_preparo = ExecutorFalso::com(vec![]);
    let id = preparar_nfe_producao_para_teste(&caminho, &empresa, &pfx_bytes, &executor_preparo);
    {
        let mut journal = Journal::abrir(&caminho).expect("journal estado");
        let xml = journal.operacao(id).expect("operação").xml_preparado;
        assert!(journal.reivindicar_envio(id, &xml).expect("reivindica"));
        journal
            .marcar_desconhecida(id, "timeout")
            .expect("marca desconhecida");
    }
    let resposta = resposta_consulta_campos("151", "Cancelamento homologado", "1", None, "", "");
    let executor = ExecutorFalso::com(vec![resposta]);
    let mut emissor = Emissor::com_kill_switch(
        cofre_para(&pfx_bytes, &empresa),
        Journal::abrir(&caminho).expect("journal reconciliação"),
        empresa,
        &executor,
        Box::new(KillSwitchFixo(false)),
    )
    .expect("emissor");
    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia emissão");
    assert!(matches!(resultado, ResultadoNfe::Cancelada { .. }));
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Cancelada
    );
    assert_eq!(executor.pedidos().len(), 1);
    assert!(
        executor.pedidos()[0]
            .url
            .to_ascii_lowercase()
            .contains("nfeconsultaprotocolo4")
    );
}

#[test]
fn http_429_nao_repete_em_autorizacao_recibo_consulta_evento_e_inutilizacao() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");

    {
        let executor = ExecutorFalso::com(vec![
            resposta_lote_cstat("204", "Lote 204"),
            resposta_http(429),
        ]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara").id();
        let inicial = emissor.confirmar_nfe(id).expect("confirma 204");
        assert!(
            matches!(inicial, ResultadoNfe::Desconhecida { .. }),
            "{inicial:?}"
        );
        let erro = emissor
            .confirmar_nfe(id)
            .expect_err("429 na consulta após 204");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 2);
    }
    {
        let executor = ExecutorFalso::com(vec![resposta_http(429)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara").id();
        let erro = emissor.confirmar_nfe(id).expect_err("429 na autorização");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 1);
    }
    {
        let executor = ExecutorFalso::com(vec![resposta_lote_recibo(), resposta_http(429)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor.preparar_nfe_xml(&xml).expect("prepara").id();
        let erro = emissor.confirmar_nfe(id).expect_err("429 no recibo");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2);
        assert!(
            pedidos[1]
                .url
                .to_ascii_lowercase()
                .contains("retautorizacao")
        );
    }
    {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
        journal
            .marcar_desconhecida(id, "timeout")
            .expect("desconhecida");
        let executor = ExecutorFalso::com(vec![resposta_http(429)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let erro = emissor.reconciliar_nfe(id).expect_err("429 na consulta");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 1);
    }
    {
        let executor = ExecutorFalso::com(vec![resposta_http(429), resposta_http(429)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor
            .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
            .expect("prepara evento")
            .id();
        let erro = emissor
            .confirmar_cancelamento_nfe(id)
            .expect_err("429 no evento");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 1);
        let erro = emissor
            .reconciliar_cancelamento_nfe(id)
            .expect_err("429 na reconciliação do evento");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 2);
    }
    {
        let executor = ExecutorFalso::com(vec![resposta_http(429), resposta_http(429)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            Journal::em_memoria().expect("journal"),
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor
            .preparar_inutilizacao_nfe(&inutilizacao_nf())
            .expect("prepara inutilização")
            .id();
        let erro = emissor
            .confirmar_inutilizacao_nfe(id)
            .expect_err("429 na inutilização");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 1);
        let erro = emissor
            .reconciliar_inutilizacao_nfe(id)
            .expect_err("429 na reconciliação da inutilização");
        assert!(matches!(
            erro,
            ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Http { status: 429, .. })
        ));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 2);
    }
    {
        let mut journal = Journal::em_memoria().expect("journal");
        let id = operacao_enviada(&mut journal, chave.as_str(), &xml);
        journal
            .marcar_desconhecida(id, "timeout")
            .expect("desconhecida");
        let executor = ExecutorFalso::com(vec![resposta_consulta("656", chave.as_str(), None)]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let resultado = emissor.reconciliar_nfe(id).expect("consulta 656");
        assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(executor.pedidos().len(), 1);
    }
}

#[test]
fn codigos_incertos_em_evento_e_inutilizacao_ficam_desconhecidos() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for codigo in ["108", "109", "656", "999"] {
        let numero: u16 = codigo.parse().expect("código numérico");
        {
            let executor = ExecutorFalso::com(vec![resposta_evento_nf_com(
                128,
                numero,
                Some(CHAVE_EVENTO),
                Some("110111"),
                None,
                None,
            )]);
            let mut emissor = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::em_memoria().expect("journal"),
                empresa,
                &executor,
            )
            .expect("emissor");
            let id = emissor
                .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
                .expect("prepara evento")
                .id();
            let resultado = emissor
                .confirmar_cancelamento_nfe(id)
                .expect("confirma evento");
            let ResultadoNfe::Desconhecida { detalhe, .. } = resultado else {
                panic!("{codigo}: evento deveria desconhecer: {resultado:?}");
            };
            assert_eq!(detalhe, format!("{codigo}: Motivo {codigo}"));
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida
            );
            assert_eq!(executor.pedidos().len(), 1);
        }
        {
            let executor = ExecutorFalso::com_resultados(vec![
                Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                    "leitura",
                ))),
                Ok(resposta_evento_nf_com(
                    128,
                    numero,
                    Some(CHAVE_EVENTO),
                    Some("110111"),
                    None,
                    None,
                )),
            ]);
            let mut emissor = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::em_memoria().expect("journal"),
                empresa,
                &executor,
            )
            .expect("emissor");
            let id = emissor
                .preparar_cancelamento_nfe(&evento_cancelamento_nf(1))
                .expect("prepara evento")
                .id();
            let inicial = emissor
                .confirmar_cancelamento_nfe(id)
                .expect("envio incerto");
            assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
            let resultado = emissor
                .reconciliar_cancelamento_nfe(id)
                .expect("reconcilia evento");
            assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida
            );
            assert_eq!(executor.pedidos().len(), 2);
        }
        {
            let executor = ExecutorFalso::com(vec![resposta_inutilizacao_nf(numero)]);
            let mut emissor = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::em_memoria().expect("journal"),
                empresa,
                &executor,
            )
            .expect("emissor");
            let id = emissor
                .preparar_inutilizacao_nfe(&inutilizacao_nf())
                .expect("prepara inutilização")
                .id();
            let resultado = emissor
                .confirmar_inutilizacao_nfe(id)
                .expect("confirma inutilização");
            let ResultadoNfe::Desconhecida { detalhe, .. } = resultado else {
                panic!("{codigo}: inutilização deveria desconhecer: {resultado:?}");
            };
            assert_eq!(detalhe, format!("{codigo}: Motivo {codigo}"));
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida
            );
            assert_eq!(executor.pedidos().len(), 1);
        }
        {
            let executor = ExecutorFalso::com_resultados(vec![
                Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                    "leitura",
                ))),
                Ok(resposta_inutilizacao_nf(numero)),
            ]);
            let mut emissor = Emissor::novo(
                cofre_para(&pfx_bytes, &empresa),
                Journal::em_memoria().expect("journal"),
                empresa,
                &executor,
            )
            .expect("emissor");
            let id = emissor
                .preparar_inutilizacao_nfe(&inutilizacao_nf())
                .expect("prepara inutilização")
                .id();
            let inicial = emissor
                .confirmar_inutilizacao_nfe(id)
                .expect("envio incerto");
            assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
            let resultado = emissor
                .reconciliar_inutilizacao_nfe(id)
                .expect("reconcilia inutilização");
            assert!(matches!(resultado, ResultadoNfe::Desconhecida { .. }));
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida
            );
            assert_eq!(executor.pedidos().len(), 2);
        }
    }
}

#[test]
fn emissao_autorizada_depois_de_573_provado_termina_cancelada() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let executor = ExecutorFalso::com_resultados(vec![
        Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
            "leitura",
        ))),
        Ok(resposta_evento_nf_com(
            128,
            573,
            Some(chave.as_str()),
            Some("110111"),
            Some(1),
            Some("2"),
        )),
        Ok(resposta_autorizacao(chave.as_str(), "100")),
    ]);
    let mut emissor = Emissor::novo(
        cofre_para(&pfx_bytes, &empresa),
        Journal::em_memoria().expect("journal"),
        empresa,
        &executor,
    )
    .expect("emissor");
    let cancelamento_id = emissor
        .preparar_cancelamento_nfe(&evento_nfe_para_chave(1, chave.as_str()))
        .expect("prepara cancelamento")
        .id();
    let inicial = emissor
        .confirmar_cancelamento_nfe(cancelamento_id)
        .expect("envio incerto");
    assert!(matches!(inicial, ResultadoNfe::Desconhecida { .. }));
    let reconciliado = emissor
        .reconciliar_cancelamento_nfe(cancelamento_id)
        .expect("reconcilia 573");
    assert!(matches!(
        reconciliado,
        ResultadoNfe::Cancelada {
            protocolo: None,
            ..
        }
    ));
    let emissao_id = emissor
        .preparar_nfe_xml(&xml)
        .expect("prepara emissão")
        .id();
    let resultado = emissor.confirmar_nfe(emissao_id).expect("confirma emissão");
    assert!(
        matches!(resultado, ResultadoNfe::Cancelada { .. }),
        "{resultado:?}"
    );
    assert_eq!(
        emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .estado,
        EstadoOperacao::Cancelada
    );
    assert_eq!(executor.pedidos().len(), 3);
    let caminho_conflito = dir.join("journal-573-erro-com-comprovante.db");
    let cancelar_id = {
        let mut journal = Journal::abrir(&caminho_conflito).expect("journal conflito");
        journal
            .garantir_empresa(&empresa)
            .expect("empresa conflito");
        let id_evento = format!("ID110111{OUTRA_CHAVE_EVENTO}01");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::CancelarNfe,
                &id_evento,
                &carimbar::hash_conteudo("<evento/>"),
                "<evento/>",
            )
            .expect("cancelamento conflito");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<evento/>")
                .expect("reivindica conflito")
        );
        journal
            .marcar_autorizada(operacao.id, &id_evento, "<evento/>", Some("135"))
            .expect("autoriza evento conflito");
        operacao.id
    };
    {
        let conn = rusqlite::Connection::open(&caminho_conflito).expect("sqlite conflito");
        conn.execute(
            "UPDATE operacoes SET erro = ?2 WHERE id = ?1",
            rusqlite::params![cancelar_id, "573: Motivo 573"],
        )
        .expect("grava erro conflito");
    }
    let emissao_conflito = {
        let mut journal = Journal::abrir(&caminho_conflito).expect("journal emissao conflito");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfe,
                OUTRA_CHAVE_EVENTO,
                &carimbar::hash_conteudo("<NFe/>"),
                "<NFe/>",
            )
            .expect("emissao conflito");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<NFe/>")
                .expect("reivindica emissao conflito")
        );
        journal
            .marcar_autorizada(operacao.id, OUTRA_CHAVE_EVENTO, "<nfeProc/>", Some("135"))
            .expect("autoriza emissao conflito");
        operacao.id
    };
    let journal = Journal::abrir(&caminho_conflito).expect("journal resultado conflito");
    assert_eq!(
        journal
            .operacao(emissao_conflito)
            .expect("emissao conflito estado")
            .estado,
        EstadoOperacao::Autorizada
    );
}

#[test]
fn consulta_nao_degrada_para_homologacao_na_leitura_por_id() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let xml = nota.para_xml().expect("XML");
    let caminho = dir.join("journal-consulta-sem-empresa.db");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        operacao_enviada(&mut journal, chave.as_str(), &xml)
    };
    {
        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch("DELETE FROM empresas")
            .expect("remove empresa");
    }
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = Emissor::para_consulta(
        cofre_para(&pfx_bytes, &empresa),
        Journal::abrir(&caminho).expect("journal leitura"),
        empresa,
        &executor,
    );
    let erro = emissor
        .operacao_conferida(id)
        .expect_err("leitura por id exige ambiente persistido");
    assert!(
        matches!(
            erro,
            ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
        ),
        "{erro:?}"
    );
    let erro = emissor
        .id_venda_da_operacao(id)
        .expect_err("venda por id exige ambiente persistido");
    assert!(
        matches!(
            erro,
            ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
        ),
        "{erro:?}"
    );
    let erro = emissor
        .reconciliar_nfe(id)
        .expect_err("reconciliação por id exige ambiente persistido");
    assert!(
        matches!(
            erro,
            ErroEmissor::Journal(_) | ErroEmissor::EmpresaNaoEncontrada(_)
        ),
        "{erro:?}"
    );
    assert!(executor.pedidos().is_empty());
    let mut journal = Journal::em_memoria().expect("journal publico");
    journal.garantir_empresa(&empresa).expect("empresa publica");
    for (chave, denegar) in [
        ("operacao-denegada-publica", true),
        ("operacao-nao-encontrada-publica", false),
    ] {
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                carimbar::TipoOperacao::EmitirNfe,
                chave,
                &carimbar::hash_conteudo("<NFe/>"),
                "<NFe/>",
            )
            .expect("operacao publica");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<NFe/>")
                .expect("reivindica publica")
        );
        if denegar {
            journal
                .marcar_denegada(operacao.id, CHAVE_EVENTO, Some("135"), "302: denegada")
                .expect("marca denegada publica");
            assert_eq!(
                journal.operacao(operacao.id).expect("op").estado,
                EstadoOperacao::Denegada
            );
        } else {
            journal
                .marcar_nao_encontrada(operacao.id, "217: nao encontrada")
                .expect("marca nao encontrada publica");
            assert_eq!(
                journal.operacao(operacao.id).expect("op").estado,
                EstadoOperacao::NaoEncontrada
            );
        }
    }
}

#[test]
fn cce_135_exige_tp_evento_correto_e_nao_muda_emissao() {
    let dir = diretorio();
    let pfx_bytes = pfx(&dir);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    for (rotulo, tp_evento, n_seq, tp_amb, autoriza) in [
        ("correto_sem_opcionais", "110110", None, None, true),
        ("divergente_sem_opcionais", "110111", None, None, false),
        (
            "divergente_com_opcionais",
            "110111",
            Some(3),
            Some("2"),
            false,
        ),
    ] {
        let mut journal = Journal::em_memoria().expect("journal");
        let emissao_id =
            criar_emissao_local_nfe(&mut journal, CHAVE_EVENTO, EstadoOperacao::Autorizada);
        let emissao_antes = journal.operacao(emissao_id).expect("emissão antes");
        let executor = ExecutorFalso::com(vec![resposta_evento_nf_com(
            128,
            135,
            Some(CHAVE_EVENTO),
            Some(tp_evento),
            n_seq,
            tp_amb,
        )]);
        let mut emissor = Emissor::novo(
            cofre_para(&pfx_bytes, &empresa),
            journal,
            empresa,
            &executor,
        )
        .expect("emissor");
        let id = emissor
            .preparar_cce_nfe(&evento_cce_nf(3))
            .expect("prepara CC-e")
            .id();
        let resultado = emissor.confirmar_cce_nfe(id).expect("confirma CC-e");
        let operacao = emissor.journal().operacao(id).expect("op");
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        if autoriza {
            assert!(
                matches!(resultado, ResultadoNfe::EventoRegistrado { .. }),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada, "{rotulo}");
        } else {
            assert!(
                matches!(resultado, ResultadoNfe::Desconhecida { .. }),
                "{rotulo}: {resultado:?}"
            );
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida, "{rotulo}");
            assert_eq!(
                operacao.erro.as_deref(),
                Some("135: retorno diverge do evento enviado"),
                "{rotulo}"
            );
        }
        assert_eq!(emissao, emissao_antes, "{rotulo}: emissão intacta");
        assert_eq!(executor.pedidos().len(), 1, "{rotulo}");
    }
}
