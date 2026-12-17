//! Testes da fachada NF-e com PKI sintética e transporte replay.

#![cfg(feature = "nfe-sha1")]

use carimbar::cert::CertificadoA1;
use carimbar::dsig::{ErroDsig, PerfilAssinatura, Signer, verificar_com_perfil};
use carimbar::endpoints::Uf;
use carimbar::nfe::{
    Destinatario, Emitente, Endereco, EventoCancelamento, EventoCce, IbsCbsItem, Inutilizacao,
    Item, NotaFiscal, Pagamento, TotalIbsCbs,
};
use carimbar::nfse::Executor;
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::xml::Documento;
use carimbar::{Emissor, EstadoOperacao, Journal, KillSwitchFixo, ResultadoNfe};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::Mutex;

const CNPJ: &str = "00000001000136";
const CHAVE_EVENTO: &str = "35261100000001000136550010000000001123456780";
const RECIBO: &str = "351000000000001";
const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [5; 32];

fn diretorio() -> PathBuf {
    let unico = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!("carimbar-nfe-{unico}"));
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

fn resposta_consulta_com(cstat: &str, protocolo: Option<(Option<&str>, &str, &str)>) -> Resposta {
    let protocolo = protocolo.map(protocolo_teste_xml).unwrap_or_default();
    let motivo = motivo_consulta(cstat);
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retConsSitNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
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
    let (operacao, retorno, codigo, motivo) = match &resultado {
        ResultadoNfe::Denegada {
            operacao,
            chave,
            codigo,
            motivo,
        } => (operacao, chave, codigo, motivo),
        outro => panic!("esperava denegação: {outro:?}"),
    };
    assert_eq!(*operacao, id);
    assert_eq!(retorno.as_str(), chave.as_str());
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
    let emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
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
                        .protnfe
                        .contains(&format!("<cStat>{cstat_interno}</cStat>")),
                    "{rotulo}: {}",
                    protocolo.protnfe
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

fn resposta_evento_nf(cstat_lote: u16, cstat_inf: u16, chave: &str) -> Resposta {
    let protocolo = if matches!(cstat_inf, 135 | 136 | 155) {
        "<nProt>135260000000001</nProt>"
    } else {
        ""
    };
    let corpo = format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>{cstat_lote}</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>{cstat_inf}</cStat><xMotivo>Motivo {cstat_inf}</xMotivo><chNFe>{chave}</chNFe><tpEvento>110111</tpEvento>{protocolo}</infEvento></retEvento></retEnvEvento>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_inutilizacao_nf(cstat: u16) -> Resposta {
    let protocolo = if cstat == 102 {
        "<nProt>135260000000001</nProt>"
    } else {
        ""
    };
    let corpo = format!(
        r#"<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut><cStat>{cstat}</cStat><xMotivo>Motivo {cstat}</xMotivo>{protocolo}</infInut></retInutNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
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
    let executor = ExecutorFalso::com(vec![resposta_evento_nf(128, 135, CHAVE_EVENTO)]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let preparada = emissor
        .preparar_cce_nfe(&evento_cce_nf(3))
        .expect("prepara CC-e");
    let resultado = emissor
        .confirmar_cce_nfe(preparada.id())
        .expect("confirma CC-e");
    let ResultadoNfe::EventoRegistrado {
        codigo, protocolo, ..
    } = resultado
    else {
        panic!("CC-e autorizada: {resultado:?}");
    };
    assert_eq!(codigo, 135);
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
fn reconciliacao_evento_573_reenvia_mesmo_xml_e_autoriza_protocolo_vazio() {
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
        assert!(matches!(resultado, ResultadoNfe::Cancelada { .. }));
        let operacao = emissor.journal().operacao(preparada.id()).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.protocolo.as_deref(), Some(""));
        assert!(
            operacao
                .xml_retorno
                .as_deref()
                .unwrap_or_default()
                .contains("573")
        );
        let pedidos = executor.pedidos();
        assert_eq!(pedidos.len(), 2);
        assert_eq!(pedidos[0].corpo, pedidos[1].corpo);
        assert!(String::from_utf8_lossy(&pedidos[1].corpo).contains("<nSeqEvento>2</nSeqEvento>"));
        if let Some(id) = emissao_id {
            let emissao = emissor.journal().operacao(id).expect("emissão");
            assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        }
    }
}

#[test]
fn reconciliacao_inutilizacao_563_autoriza_e_256_rejeita() {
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
                ..
            } = resultado
            else {
                panic!("563 autoriza na reconciliação: {resultado:?}");
            };
            assert_eq!(retorno, 563);
            assert_eq!(protocolo.as_deref(), Some(""));
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
            assert_eq!(operacao.protocolo.as_deref(), Some(""));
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
