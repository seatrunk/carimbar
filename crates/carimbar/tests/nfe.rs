//! Testes da fachada NF-e com PKI sintética e transporte replay.

#![cfg(feature = "nfe-sha1")]

use carimbar::endpoints::Uf;
use carimbar::nfe::{
    Destinatario, Emitente, Endereco, IbsCbsItem, Item, NotaFiscal, Pagamento, TotalIbsCbs,
};
use carimbar::nfse::Executor;
use carimbar::transport::{ErroEnvio, Requisicao, Resposta};
use carimbar::types::{ChaveAcesso, Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{Emissor, Journal, ResultadoNfe};
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::Mutex;

const CNPJ: &str = "00000001000136";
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
    respostas: Mutex<VecDeque<Resposta>>,
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorFalso {
    fn com(respostas: Vec<Resposta>) -> Self {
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
        Ok(self
            .respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .expect("resposta"))
    }
}

fn resposta_autorizacao(chave: &str, cstat_protocolo: &str) -> Resposta {
    let motivo = match cstat_protocolo {
        "100" | "150" => "Autorizado",
        "110" | "301" | "302" => "Uso denegado",
        _ => "Rejeicao do protocolo",
    };
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>104</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><verAplic>teste</verAplic><chNFe>{chave}</chNFe><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><nProt>135260000000001</nProt><digVal>AAAA</digVal><cStat>{cstat_protocolo}</cStat><xMotivo>{motivo}</xMotivo></infProt></protNFe></retEnviNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

fn resposta_consulta(chave: &str, cstat: &str, cstat_protocolo: Option<&str>) -> Resposta {
    let protocolo = match cstat_protocolo {
        Some(cstat_protocolo) => format!(
            r#"<protNFe versao="4.00"><infProt><chNFe>{chave}</chNFe><nProt>135260000000001</nProt><cStat>{cstat_protocolo}</cStat><xMotivo>Protocolo simulado</xMotivo></infProt></protNFe>"#
        ),
        None => String::new(),
    };
    let corpo = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{cstat}</cStat><xMotivo>Situacao simulada {cstat}</xMotivo><cUF>35</cUF>{protocolo}</retConsSitNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

#[test]
fn fluxo_nfe_prepara_assina_envia_e_persiste() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx(&dir), SENHA)
        .expect("A1");
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "100")]);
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
    assert_eq!(estado.estado, carimbar::EstadoOperacao::Autorizada);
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

fn chave_sintetica() -> ChaveAcesso {
    ChaveAcesso::com_dv("3526110000000100013655001000000000112345678").expect("chave")
}

fn nfe_minima(chave: &str) -> String {
    format!(
        r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><tpAmb>2</tpAmb></ide></infNFe></NFe>"#
    )
}

fn journal_com_operacao_enviada(caminho: &Path, chave: &str, xml: &str) -> (Journal, i64) {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            carimbar::TipoOperacao::EmitirNfe,
            chave,
            &carimbar::hash_conteudo(xml),
            xml,
        )
        .expect("operação");
    assert!(journal.reivindicar_envio(operacao.id, xml).expect("envio"));
    (journal, operacao.id)
}

#[test]
fn reconciliar_100_grava_nfeproc() {
    let dir = diretorio();
    let caminho = dir.join("journal.db");
    let chave = chave_sintetica();
    let xml = nfe_minima(chave.as_str());
    let (journal, id) = journal_com_operacao_enviada(&caminho, chave.as_str(), &xml);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let executor = ExecutorFalso::com(vec![resposta_consulta(chave.as_str(), "100", Some("100"))]);
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let ResultadoNfe::Autorizada {
        chave: retorno,
        xml: autorizado,
        ..
    } = resultado
    else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(retorno.as_str(), chave.as_str());
    assert!(autorizado.contains("<nfeProc"));
    assert!(autorizado.contains("<protNFe"));
    assert!(autorizado.contains(chave.as_str()));
    let persistida = emissor.journal().operacao(id).expect("operação");
    assert_eq!(persistida.estado, carimbar::EstadoOperacao::Autorizada);
    assert!(
        persistida
            .xml_retorno
            .expect("xml autorizado")
            .contains("<nfeProc")
    );
}

#[test]
fn reconciliar_217_libera_reenvio() {
    let dir = diretorio();
    let caminho = dir.join("journal.db");
    let chave = chave_sintetica();
    let xml = nfe_minima(chave.as_str());
    let (journal, id) = journal_com_operacao_enviada(&caminho, chave.as_str(), &xml);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let executor = ExecutorFalso::com(vec![resposta_consulta(chave.as_str(), "217", None)]);
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfe::NaoEncontrada { .. }));
    assert_eq!(
        emissor.journal().operacao(id).expect("operação").estado,
        carimbar::EstadoOperacao::NaoEncontrada
    );
    let mut reaberto = Journal::abrir(&caminho).expect("reabre");
    assert!(reaberto.reivindicar_envio(id, &xml).expect("reenvio"));
}

#[test]
fn reconciliar_108_nao_libera_reenvio() {
    let dir = diretorio();
    let caminho = dir.join("journal.db");
    let chave = chave_sintetica();
    let xml = nfe_minima(chave.as_str());
    let (journal, id) = journal_com_operacao_enviada(&caminho, chave.as_str(), &xml);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let executor = ExecutorFalso::com(vec![resposta_consulta(chave.as_str(), "108", None)]);
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let resultado = emissor.reconciliar_nfe(id).expect("reconcilia");
    let ResultadoNfe::Desconhecida { detalhe, .. } = resultado else {
        panic!("esperava desconhecida: {resultado:?}");
    };
    assert!(detalhe.contains("108"));
    assert_eq!(
        emissor.journal().operacao(id).expect("operação").estado,
        carimbar::EstadoOperacao::Desconhecida
    );
    let mut reaberto = Journal::abrir(&caminho).expect("reabre");
    assert!(!reaberto.reivindicar_envio(id, &xml).expect("sem reenvio"));
}

#[test]
fn lote_104_com_protocolo_denegado_grava_denegada() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx(&dir), SENHA)
        .expect("A1");
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "110")]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let preparada = emissor
        .preparar_nfe_xml(&nota.para_xml().expect("XML"))
        .expect("prepara");
    let resultado = emissor.confirmar_nfe(preparada.id()).expect("confirma");
    let ResultadoNfe::Denegada {
        operacao,
        chave: retorno,
        codigo,
        motivo,
    } = resultado
    else {
        panic!("esperava denegada: {resultado:?}");
    };
    assert_eq!(operacao, preparada.id());
    assert_eq!(retorno.as_str(), chave.as_str());
    assert_eq!(codigo, "110");
    assert_eq!(motivo, "Uso denegado");
    let persistida = emissor
        .journal()
        .operacao(preparada.id())
        .expect("operação");
    assert_eq!(persistida.estado, carimbar::EstadoOperacao::Denegada);
    assert_eq!(persistida.chave_nfse.as_deref(), Some(chave.as_str()));
    assert_eq!(persistida.protocolo.as_deref(), Some("135260000000001"));
}

#[test]
fn denegada_bloqueia_confirmar_e_reconciliar() {
    let dir = diretorio();
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx(&dir), SENHA)
        .expect("A1");
    let journal = Journal::em_memoria().expect("journal");
    let nota = nota();
    let chave = nota.chave().expect("chave");
    let executor = ExecutorFalso::com(vec![resposta_autorizacao(chave.as_str(), "110")]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");

    let preparada = emissor
        .preparar_nfe_xml(&nota.para_xml().expect("XML"))
        .expect("prepara");
    let primeira = emissor.confirmar_nfe(preparada.id()).expect("confirma");
    assert!(matches!(primeira, ResultadoNfe::Denegada { .. }));
    let segunda = emissor.confirmar_nfe(preparada.id()).expect("sem rede");
    assert!(matches!(segunda, ResultadoNfe::Denegada { .. }));
    let terceira = emissor.reconciliar_nfe(preparada.id()).expect("sem rede");
    assert!(matches!(terceira, ResultadoNfe::Denegada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}
