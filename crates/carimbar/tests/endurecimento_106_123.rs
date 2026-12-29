//! Testes de integração dos endurecimentos das issues #106 e #123 no núcleo `carimbar`.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use carimbar::cert::CertificadoA1;
use carimbar::danfe::{gerar_danfe, gerar_danfe_com_evento, gerar_danfse, gerar_danfse_com_evento};
use carimbar::dsig::ErroDsig;
use carimbar::nfse::{
    ChaveNfse, ClienteSefin, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, EventoCancelamento,
    Executor, IdDps, InscricaoFederal, LocalPrestacao, MotivoCancelamento, NumeroDps, Prestador,
    RegimeTributario, ResultadoConsultaEvento, SerieDps, Servico, TipoEmitente, TipoRetencaoIssqn,
    TotalTributos, TribIssqn, TributoMunicipal, Valores,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{Emissor, ErroEmissor, EstadoOperacao, Journal, ResultadoNfse, TipoOperacao};

const CNPJ: &str = "00000001000136";
const CNPJ_ALFA_UPPER: &str = "00000001000A40";
const CNPJ_ALFA_LOWER: &str = "00000001000a40";
const SENHA: &str = "senha-endurecimento-123";
const MUNICIPIO: &str = "3550308";
const CHAVE_NFSE: &str = "35503082200000001000136000000000000000000000000001";
const CHAVE_NFE: &str = "35261100000001000136550010000000011123456782";

fn gerar_pfx_com_cnpj(nome: &str, cnpj_san: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("endurecimento-{nome}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let p = |arq: &str| dir.join(arq).to_str().expect("utf8").to_owned();
    let rodar = |args: &[&str]| {
        let out = Command::new("openssl")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output()
            .expect("openssl disponível");
        assert!(
            out.status.success(),
            "openssl {args:?} falhou: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    rodar(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        &p("cert.key"),
    ]);
    let san = format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj_san}");
    rodar(&[
        "req",
        "-x509",
        "-new",
        "-key",
        &p("cert.key"),
        "-out",
        &p("cert.pem"),
        "-days",
        "30",
        "-sha256",
        "-subj",
        "/CN=Empresa Endurecimento",
        "-addext",
        "basicConstraints=CA:FALSE",
        "-addext",
        "keyUsage=digitalSignature,keyEncipherment",
        "-addext",
        &san,
    ]);
    rodar(&[
        "pkcs12",
        "-export",
        "-inkey",
        &p("cert.key"),
        "-in",
        &p("cert.pem"),
        "-out",
        &p("cert.pfx"),
        "-passout",
        &format!("pass:{SENHA}"),
    ]);
    std::fs::read(dir.join("cert.pfx")).expect("pfx")
}

fn prefixar_signature(xml: &str) -> String {
    let mut s = xml.replace(
        r#"<Signature xmlns="http://www.w3.org/2000/09/xmldsig#">"#,
        r#"<ds:Signature xmlns:ds="http://www.w3.org/2000/09/xmldsig#">"#,
    );
    for tag in [
        "Signature",
        "SignedInfo",
        "CanonicalizationMethod",
        "SignatureMethod",
        "Reference",
        "Transforms",
        "Transform",
        "DigestMethod",
        "DigestValue",
        "SignatureValue",
        "KeyInfo",
        "X509Data",
        "X509Certificate",
    ] {
        s = s
            .replace(&format!("<{tag}>"), &format!("<ds:{tag}>"))
            .replace(&format!("<{tag} "), &format!("<ds:{tag} "))
            .replace(&format!("</{tag}>"), &format!("</ds:{tag}>"));
    }
    s
}

fn dps_teste(descricao: &str) -> Dps {
    let mun = CodigoMunicipio::new(MUNICIPIO).expect("mun");
    Dps {
        ambiente: TpAmb::Homologacao,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dh"),
        ver_aplic: "carimbar-0.2.1".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(1).expect("número"),
        d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
        tp_emit: TipoEmitente::Prestador,
        c_motivo_emis_ti: None,
        ch_nfse_rej: None,
        c_loc_emi: mun.clone(),
        substituicao: None,
        prestador: Prestador {
            inscricao: InscricaoFederal::parse(CNPJ).expect("cnpj"),
            inscricao_municipal: None,
            nome: Some("Empresa Teste LTDA".to_owned()),
            email: None,
            regime: RegimeTributario::mei(),
        },
        tomador: None,
        intermediario: None,
        servico: Servico {
            local_prestacao: LocalPrestacao::Municipio(mun),
            codigo_tributacao_nacional: "010101".to_owned(),
            codigo_tributacao_municipal: None,
            codigo_nbs: None,
            codigo_interno: None,
            descricao: descricao.to_owned(),
            informacoes_complementares: None,
        },
        valores: Valores {
            valor_recebido: None,
            valor_servico: Dinheiro::from_str("100.00").expect("valor"),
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

struct ExecutorFila {
    respostas: Mutex<Vec<Result<Resposta, ErroEnvio>>>,
    capturadas: Arc<Mutex<Vec<Requisicao>>>,
}

impl ExecutorFila {
    fn com(respostas: Vec<Result<Resposta, ErroEnvio>>) -> Self {
        Self {
            respostas: Mutex::new(respostas),
            capturadas: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

impl Executor for ExecutorFila {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.capturadas
            .lock()
            .expect("lock")
            .push(requisicao.clone());
        let mut fila = self.respostas.lock().expect("lock");
        if fila.is_empty() {
            return Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Configuracao(
                "fila vazia".to_owned(),
            )));
        }
        fila.remove(0)
    }
}

#[test]
fn certificado_normaliza_cnpj_alfanumerico_minusculo() {
    let pfx = gerar_pfx_com_cnpj("cnpj-alfa-lower", CNPJ_ALFA_LOWER);
    let esperado = Cnpj::parse(CNPJ_ALFA_UPPER).expect("cnpj upper");
    let cert = CertificadoA1::abrir(&pfx, SENHA, &esperado).expect("aceita CNPJ alfa minúsculo");
    assert_eq!(cert.cnpj().as_str(), CNPJ_ALFA_UPPER);
}

#[test]
fn danfse_e_danfe_evento_cancela_aceitam_envelope_e_espacos() {
    let texto_pdf = |bytes: &[u8]| -> String {
        let mut avisos = Vec::new();
        let doc =
            printpdf::PdfDocument::parse(bytes, &printpdf::PdfParseOptions::default(), &mut avisos)
                .expect("parse pdf");
        doc.extract_text()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n")
    };

    let xml_nfse = format!(
        r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{CHAVE_NFSE}"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>1</nNFSe><cStat>100</cStat><dhProc>2026-11-08T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Teste</xNome></emit><valores><vLiq>100.00</vLiq></valores><DPS versao="1.01"><infDPS Id="DPS355030820000000100013600001000000000000001"><tpAmb>2</tpAmb><prest><CNPJ>{CNPJ}</CNPJ></prest><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico</xDescServ></cServ></serv><valores><vServPrest><vServ>100.00</vServ></vServPrest></valores></infDPS></DPS></infNFSe></NFSe>"#
    );
    let pdf_normal = gerar_danfse(&xml_nfse).expect("pdf normal");
    assert!(!texto_pdf(&pdf_normal).contains("CANCELADA"));
    let envelope_nfse = format!(
        r#"<retEventos><evento><infEvento><pedRegEvento><infPedReg><chNFSe>  {CHAVE_NFSE}  </chNFSe><e101101/></infPedReg></pedRegEvento></infEvento></evento></retEventos>"#
    );
    let pdf_cancelada =
        gerar_danfse_com_evento(&xml_nfse, Some(&envelope_nfse)).expect("pdf cancelada");
    assert!(
        texto_pdf(&pdf_cancelada).contains("CANCELADA"),
        "evento em envelope deve marcar DANFSe como cancelada"
    );
    let envelope_outra_chave = envelope_nfse.replace(
        CHAVE_NFSE,
        "00000000000000000000000000000000000000000000000000",
    );
    let pdf_outra =
        gerar_danfse_com_evento(&xml_nfse, Some(&envelope_outra_chave)).expect("pdf outra");
    assert!(!texto_pdf(&pdf_outra).contains("CANCELADA"));
    let pdf_invalido = gerar_danfse_com_evento(&xml_nfse, Some("<invalido")).expect("pdf inv");
    assert!(!texto_pdf(&pdf_invalido).contains("CANCELADA"));

    let xml_nfe = format!(
        r#"<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe Id="NFe{CHAVE_NFE}" versao="4.00"><ide><cUF>35</cUF><natOp>Venda</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide><emit><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Teste</xNome><enderEmit><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF><CEP>01001000</CEP></enderEmit><IE>123456789</IE></emit><dest><CNPJ>00000002000008</CNPJ><xNome>Cliente</xNome></dest><det nItem="1"><prod><cProd>1</cProd><xProd>Item</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1</qCom><vUnCom>10.00</vUnCom><vProd>10.00</vProd></prod></det><total><ICMSTot><vProd>10.00</vProd><vNF>10.00</vNF></ICMSTot></total></infNFe></NFe><protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><chNFe>{CHAVE_NFE}</chNFe><dhRecbto>2026-11-09T10:01:00-03:00</dhRecbto><nProt>135260000000001</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></nfeProc>"#
    );
    let danfe_normal = gerar_danfe(&xml_nfe).expect("danfe normal");
    assert!(!texto_pdf(&danfe_normal).contains("CANCELADA"));
    let ret_nfe = format!(
        r#"<retEvento><infEvento><cStat> 135 </cStat><tpEvento> 110111 </tpEvento><chNFe> {CHAVE_NFE} </chNFe></infEvento></retEvento>"#
    );
    let danfe_cancelada =
        gerar_danfe_com_evento(&xml_nfe, Some(&ret_nfe)).expect("danfe cancelada");
    assert!(
        texto_pdf(&danfe_cancelada).contains("CANCELADA"),
        "evento NF-e com espaços em tpEvento/chNFe deve marcar DANFE como cancelada"
    );
    let danfe_cce = gerar_danfe_com_evento(&xml_nfe, Some(&ret_nfe.replace("110111", "110110")))
        .expect("danfe cce");
    assert!(!texto_pdf(&danfe_cce).contains("CANCELADA"));
}

#[test]
fn codigo_erro_todos_lista_todas_as_variantes_unicas() {
    use carimbar::CodigoErro;
    assert_eq!(CodigoErro::TODOS.len(), 12);
    let nomes: BTreeSet<&str> = CodigoErro::TODOS.iter().map(|c| c.as_str()).collect();
    assert_eq!(nomes.len(), 12);
    assert!(nomes.contains("uso"));
    assert!(nomes.contains("interno"));
}

#[test]
fn consulta_evento_cancelamento_aceita_multiplos_eventos_quando_um_corresponde() {
    let chave = ChaveNfse::parse(CHAVE_NFSE, TpAmb::Homologacao).expect("chave");
    let autor = InscricaoFederal::parse(CNPJ).expect("cnpj");
    let xml_outro = format!(
        r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT{CHAVE_NFSE}101101001"><dhProc>2026-11-08T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><nSeqEvento>1</nSeqEvento><pedRegEvento versao="1.01"><infPedReg Id="PRE{CHAVE_NFSE}101101"><tpAmb>2</tpAmb><verAplic>t</verAplic><dhEvento>2026-11-08T10:00:00-03:00</dhEvento><CNPJAutor>00000002000008</CNPJAutor><chNFSe>{CHAVE_NFSE}</chNFSe><e101101><xDesc>Cancelamento</xDesc><cMotivo>1</cMotivo><xMotivo>Erro</xMotivo></e101101></infPedReg></pedRegEvento></infEvento></evento>"#
    );
    let xml_valido = format!(
        r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT{CHAVE_NFSE}101101001"><dhProc>2026-11-08T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><nSeqEvento>1</nSeqEvento><pedRegEvento versao="1.01"><infPedReg Id="PRE{CHAVE_NFSE}101101"><tpAmb>2</tpAmb><verAplic>t</verAplic><dhEvento>2026-11-08T10:00:00-03:00</dhEvento><CNPJAutor>{CNPJ}</CNPJAutor><chNFSe>{CHAVE_NFSE}</chNFSe><e101101><xDesc>Cancelamento</xDesc><cMotivo>1</cMotivo><xMotivo>Erro</xMotivo></e101101></infPedReg></pedRegEvento></infEvento></evento>"#
    );

    let corpo_correspondente = serde_json::json!({
        "tipoAmbiente": 2,
        "eventos": [
            { "arquivoXml": xml_outro },
            { "arquivoXml": xml_valido }
        ]
    })
    .to_string();
    let corpo_divergente = serde_json::json!({
        "tipoAmbiente": 2,
        "eventos": [
            { "arquivoXml": xml_outro },
            { "arquivoXml": xml_outro }
        ]
    })
    .to_string();
    let corpo_inconclusivo = serde_json::json!({
        "tipoAmbiente": 2,
        "eventos": [
            "nao-objeto",
            { "arquivoXml": "<quebrado" }
        ]
    })
    .to_string();

    let executor = ExecutorFila::com(vec![
        Ok(Resposta {
            status: 200,
            cabecalhos: vec![],
            corpo: corpo_correspondente.into_bytes(),
        }),
        Ok(Resposta {
            status: 200,
            cabecalhos: vec![],
            corpo: corpo_divergente.into_bytes(),
        }),
        Ok(Resposta {
            status: 200,
            cabecalhos: vec![],
            corpo: corpo_inconclusivo.into_bytes(),
        }),
    ]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let r1 = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta 1");
    assert!(
        matches!(r1, ResultadoConsultaEvento::Correspondente(ev) if ev.xml_evento == xml_valido)
    );
    let r2 = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta 2");
    assert!(matches!(r2, ResultadoConsultaEvento::Divergente { .. }));
    let r3 = cliente
        .consultar_evento_cancelamento(&chave, &autor, 1)
        .expect("consulta 3");
    assert!(matches!(r3, ResultadoConsultaEvento::Inconclusivo { .. }));
}

#[test]
fn journal_migra_nfe_cstat_204_legada_rejeitada_para_desconhecida() {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("endurecimento-migra-204");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let caminho = dir.join("journal.db");
    let empresa = Cnpj::parse(CNPJ).expect("cnpj");

    let (id_204_puro, id_204_motivo, id_outro) = {
        let mut journal = Journal::abrir(&caminho).expect("abre 1");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (op1, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfe,
                "35260500000001000136550010000000011000000011",
                "h1",
                "<NFe/>",
            )
            .expect("op1");
        journal.reivindicar_envio(op1.id, "<NFe/>").expect("r1");
        journal.marcar_rejeitada(op1.id, "204").expect("rej1");

        let (op2, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfe,
                "35260500000001000136550010000000021000000028",
                "h2",
                "<NFe/>",
            )
            .expect("op2");
        journal.reivindicar_envio(op2.id, "<NFe/>").expect("r2");
        journal
            .marcar_rejeitada(op2.id, "204: Duplicidade de NF-e")
            .expect("rej2");

        let (op3, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfe,
                "35260500000001000136550010000000031000000035",
                "h3",
                "<NFe/>",
            )
            .expect("op3");
        journal.reivindicar_envio(op3.id, "<NFe/>").expect("r3");
        journal
            .marcar_rejeitada(op3.id, "999: Rejeição definitiva")
            .expect("rej3");

        (op1.id, op2.id, op3.id)
    };

    let journal = Journal::abrir(&caminho).expect("reabre migrando");
    assert_eq!(
        journal.operacao(id_204_puro).expect("op1").estado,
        EstadoOperacao::Desconhecida
    );
    assert_eq!(
        journal.operacao(id_204_motivo).expect("op2").estado,
        EstadoOperacao::Desconhecida
    );
    assert_eq!(
        journal.operacao(id_outro).expect("op3").estado,
        EstadoOperacao::Rejeitada
    );
}

#[test]
fn emissor_nfse_valida_assinatura_antes_de_formato_reassina_divergencia_e_fallback_releitura() {
    let empresa = Cnpj::parse(CNPJ).expect("cnpj");
    let pfx = gerar_pfx_com_cnpj("nfse-endurecimento", CNPJ);
    let cert = CertificadoA1::abrir(&pfx, SENHA, &empresa).expect("cert");

    // 1. DPS externa com <ds:Signature> prefixada E adulterada -> DigestDivergente
    let dps_orig = dps_teste("Servico original");
    let xml_dps_assinado = dps_orig.para_xml_assinado(&cert).expect("assina dps");
    let xml_dps_adulterado =
        prefixar_signature(&xml_dps_assinado).replace("Servico original", "Servico adulterado");
    {
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x11; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let exec = ExecutorFila::com(vec![]);
        let mut emissor = Emissor::novo(cofre, Journal::em_memoria().expect("j"), empresa, &exec)
            .expect("emissor");
        let prep = emissor
            .preparar_nfse_xml(&xml_dps_adulterado)
            .expect("prepara dps adulterada");
        let err = emissor
            .confirmar_nfse(prep.id())
            .expect_err("deve acusar assinatura");
        assert!(
            matches!(err, ErroEmissor::Assinatura(ErroDsig::DigestDivergente)),
            "esperava DigestDivergente, veio {err:?}"
        );
    }

    // 2. Cancelamento NFS-e externo com <ds:Signature> prefixada E adulterada -> DigestDivergente
    let evento = EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        chave: ChaveNfse::parse(CHAVE_NFSE, TpAmb::Homologacao).expect("chave"),
        autor: InscricaoFederal::parse(CNPJ).expect("autor"),
        ver_aplic: "carimbar-0.2.1".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-08T10:05:00-03:00").expect("dh"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Motivo original de cancelamento".to_owned(),
    };
    let xml_ev_assinado = evento.para_xml_assinado(&cert).expect("assina evento");
    let xml_ev_adulterado = prefixar_signature(&xml_ev_assinado).replace(
        "Motivo original de cancelamento",
        "Motivo adulterado de cancelamento",
    );
    {
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x22; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let mut journal = Journal::em_memoria().expect("j");
        journal.garantir_empresa(&empresa).expect("emp");
        let (op, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &evento.id(),
                "hc",
                &xml_ev_adulterado,
            )
            .expect("cria cancelamento");
        let exec = ExecutorFila::com(vec![]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &exec).expect("emissor");
        let err = emissor
            .confirmar_cancelamento(op.id)
            .expect_err("deve acusar assinatura");
        assert!(
            matches!(err, ErroEmissor::Assinatura(ErroDsig::DigestDivergente)),
            "esperava DigestDivergente, veio {err:?}"
        );
    }

    // 3. xml_enviado_retransmitivel: xml_enviado válido mas diferente de xml_preparado -> re-assina xml_preparado
    {
        let dps_novo = dps_teste("Descricao nova preparada");
        let xml_preparado_novo = dps_novo.para_xml().expect("xml novo");
        let id_dps: IdDps = dps_novo.id().expect("id");
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x33; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let mut journal = Journal::em_memoria().expect("j");
        journal.garantir_empresa(&empresa).expect("emp");
        let (op, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                id_dps.as_str(),
                "h-retrans",
                &xml_preparado_novo,
            )
            .expect("cria op");
        assert!(
            journal
                .reivindicar_envio(op.id, &xml_dps_assinado)
                .expect("reiv")
        );
        journal.marcar_nao_encontrada(op.id, "404").expect("404");

        let xml_nfse = format!(
            r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{CHAVE_NFSE}"><nNFSe>1</nNFSe></infNFSe></NFSe>"#
        );
        let corpo_ok = serde_json::json!({
            "tipoAmbiente": 2,
            "idDps": id_dps.as_str(),
            "chaveAcesso": CHAVE_NFSE,
            "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(&xml_nfse).expect("gzip"),
            "dhProc": "2026-11-08T10:10:00-03:00"
        })
        .to_string();
        let exec = ExecutorFila::com(vec![Ok(Resposta {
            status: 201,
            cabecalhos: vec![],
            corpo: corpo_ok.into_bytes(),
        })]);
        let futuro = std::time::SystemTime::now() + std::time::Duration::from_secs(600);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &exec)
            .expect("emissor")
            .com_relogio(futuro);
        let res = emissor.confirmar_nfse(op.id).expect("autoriza");
        assert!(matches!(res, ResultadoNfse::Autorizada { .. }));
        let reqs = exec.capturadas.lock().expect("lock");
        assert_eq!(reqs.len(), 1);
        let body: serde_json::Value = serde_json::from_slice(&reqs[0].corpo).expect("json body");
        let dps_enviada =
            carimbar::nfse::descomprimir_b64(body["dpsXmlGZipB64"].as_str().expect("b64"))
                .expect("descomprime");
        assert!(
            dps_enviada.contains("Descricao nova preparada"),
            "deveria re-assinar xml_preparado em vez de retransmitir xml_enviado divergente"
        );
    }

    // 4. transmitir_nfse: falha na releitura do journal após autorizada devolve Autorizada da resposta
    {
        let dir =
            PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("endurecimento-fallback-releitura");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let caminho = dir.join("journal.db");

        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x44; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let journal = Journal::abrir(&caminho).expect("j");
        let xml_nfse = format!(
            r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{CHAVE_NFSE}"><nNFSe>1</nNFSe></infNFSe></NFSe>"#
        );
        let dps_fallback = dps_teste("Fallback releitura");
        let id_dps_fallback = dps_fallback.id().expect("id fallback");
        let corpo_ok = serde_json::json!({
            "tipoAmbiente": 2,
            "idDps": id_dps_fallback.as_str(),
            "chaveAcesso": CHAVE_NFSE,
            "nfseXmlGZipB64": carimbar::nfse::comprimir_b64(&xml_nfse).expect("gzip"),
            "dhProc": "2026-11-08T10:15:00-03:00"
        })
        .to_string();
        let exec = ExecutorFila::com(vec![Ok(Resposta {
            status: 201,
            cabecalhos: vec![],
            corpo: corpo_ok.into_bytes(),
        })]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &exec).expect("emissor");
        let prep = emissor.preparar_nfse(&dps_fallback).expect("prep");

        let conn = rusqlite::Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER quebra_releitura AFTER UPDATE OF estado ON operacoes
             WHEN NEW.estado = 'autorizada'
             BEGIN
                 UPDATE operacoes SET empresa = '00000002000008' WHERE id = NEW.id;
             END;",
        )
        .expect("trigger");
        drop(conn);

        let res = emissor
            .confirmar_nfse(prep.id())
            .expect("deve devolver Autorizada mesmo quando releitura falha");
        assert!(
            matches!(res, ResultadoNfse::Autorizada { operacao, ref chave, .. } if operacao == prep.id() && chave.as_str() == CHAVE_NFSE),
            "esperava Autorizada de fallback, veio {res:?}"
        );
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn emissor_nfe_valida_assinatura_antes_de_formato_e_reserva_reconciliacao_evento() {
    use carimbar::endpoints::Uf;
    use carimbar::nfe::{
        Destinatario, Emitente, Endereco, EventoCancelamento as EventoCancelamentoNfe, IbsCbsItem,
        Item, NotaFiscal, Pagamento, TotalIbsCbs,
    };

    let empresa = Cnpj::parse(CNPJ).expect("cnpj");
    let pfx = gerar_pfx_com_cnpj("nfe-endurecimento", CNPJ);
    let cert = CertificadoA1::abrir(&pfx, SENHA, &empresa).expect("cert");

    let endereco = || Endereco {
        logradouro: "Rua Teste".to_owned(),
        numero: "100".to_owned(),
        complemento: None,
        bairro: "Centro".to_owned(),
        codigo_municipio: "3550308".to_owned(),
        municipio: "Sao Paulo".to_owned(),
        uf: Uf::SaoPaulo,
        cep: "01001000".to_owned(),
    };
    let nota = NotaFiscal {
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
        ver_proc: "carimbar-0.2.1".to_owned(),
        dh_cont: None,
        x_just: None,
        emitente: Emitente {
            cnpj: empresa,
            nome: "Empresa Teste".to_owned(),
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
            descricao: "Produto original".to_owned(),
            ncm: "00000000".to_owned(),
            cfop: "5102".to_owned(),
            unidade: "UN".to_owned(),
            quantidade: carimbar::types::Decimal::from_str("1").expect("qtd"),
            valor_unitario: carimbar::types::Decimal::from_str("10.00").expect("v"),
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
    };

    // 1. NF-e externa com <ds:Signature> prefixada E adulterada -> DigestDivergente
    let xml_nfe_assinada = nota.para_xml_assinado(&cert).expect("assina nfe");
    let xml_nfe_adulterada =
        prefixar_signature(&xml_nfe_assinada).replace("Produto original", "Produto adulterado");
    {
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x55; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let exec = ExecutorFila::com(vec![]);
        let mut emissor = Emissor::novo(cofre, Journal::em_memoria().expect("j"), empresa, &exec)
            .expect("emissor");
        let prep = emissor
            .preparar_nfe_xml(&xml_nfe_adulterada)
            .expect("prep nfe");
        let err = emissor
            .confirmar_nfe(prep.id())
            .expect_err("deve acusar assinatura");
        assert!(
            matches!(
                err,
                ErroEmissor::Nfe(carimbar::nfe::ErroNfe::Assinatura(
                    ErroDsig::DigestDivergente
                ))
            ),
            "esperava DigestDivergente, veio {err:?}"
        );
    }

    // 2. Evento NF-e externo com <ds:Signature> prefixada E adulterada -> DigestDivergente
    let chave_nfe = nota.chave().expect("chave");
    let canc = EventoCancelamentoNfe {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: empresa,
        chave: chave_nfe.as_str().to_owned(),
        protocolo: "135260000000001".to_owned(),
        justificativa: "Justificativa original valida".to_owned(),
        n_seq_evento: 1,
        dh_evento: "2026-11-09T10:20:00-03:00".to_owned(),
    };
    let xml_canc_assinado = canc.assinar(&cert).expect("assina canc");
    let xml_canc_adulterado = prefixar_signature(&xml_canc_assinado).replace(
        "Justificativa original valida",
        "Justificativa adulterada aqui",
    );
    {
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x66; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let mut journal = Journal::em_memoria().expect("j");
        journal.garantir_empresa(&empresa).expect("emp");
        let (op, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfe,
                &format!("ID110111{}01", chave_nfe.as_str()),
                "h-canc",
                &xml_canc_adulterado,
            )
            .expect("cria canc");
        let exec = ExecutorFila::com(vec![]);
        let mut emissor = Emissor::novo(cofre, journal, empresa, &exec).expect("emissor");
        let err = emissor
            .confirmar_cancelamento_nfe(op.id)
            .expect_err("deve acusar assinatura");
        assert!(
            matches!(err, ErroEmissor::Assinatura(ErroDsig::DigestDivergente)),
            "esperava DigestDivergente, veio {err:?}"
        );
    }

    // 3. Reconciliação simultânea do mesmo evento NF-e é bloqueada com EmAndamento e liberada ao terminar
    {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("endurecimento-reconc-evento");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let caminho = dir.join("journal.db");
        let instante = std::time::SystemTime::now();

        let id = {
            let mut journal = Journal::abrir(&caminho).expect("j");
            journal.garantir_empresa(&empresa).expect("emp");
            let xml_env = canc.env_evento(&cert).expect("env");
            let (op, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    TipoOperacao::CancelarNfe,
                    &format!("ID110111{}01", chave_nfe.as_str()),
                    "h-reconc",
                    &xml_canc_assinado,
                )
                .expect("cria");
            assert!(journal.reivindicar_envio(op.id, &xml_env).expect("reiv"));
            journal
                .marcar_desconhecida(op.id, "timeout inicial")
                .expect("desc");
            op.id
        };

        struct ExecutorConcorrente {
            caminho: PathBuf,
            pfx: Vec<u8>,
            empresa: Cnpj,
            id: i64,
            instante: std::time::SystemTime,
            resultado_concorrente: Mutex<Option<Result<carimbar::ResultadoNfe, ErroEmissor>>>,
            resultado_apos_prazo: Mutex<Option<Result<carimbar::ResultadoNfe, ErroEmissor>>>,
            chamadas: Mutex<usize>,
        }
        impl Executor for ExecutorConcorrente {
            fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
                let mut n = self.chamadas.lock().expect("lock");
                *n += 1;
                if *n == 1 {
                    let mut cofre2 =
                        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x77; 32])))
                            .expect("cofre2");
                    cofre2
                        .importar(&self.empresa, "a1", &self.pfx, SENHA)
                        .expect("imp2");
                    let journal2 = Journal::abrir(&self.caminho).expect("j2");
                    let exec2 = ExecutorFila::com(vec![]);
                    let mut emissor2 = Emissor::novo(cofre2, journal2, self.empresa, &exec2)
                        .expect("e2")
                        .com_relogio(self.instante + std::time::Duration::from_secs(299));
                    let r2 = emissor2.reconciliar_nfe(self.id);
                    *self.resultado_concorrente.lock().expect("lock") = Some(r2);
                    assert!(exec2.capturadas.lock().expect("lock").is_empty());

                    let mut cofre3 =
                        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x66; 32])))
                            .expect("cofre3");
                    cofre3
                        .importar(&self.empresa, "a1", &self.pfx, SENHA)
                        .expect("imp3");
                    let journal3 = Journal::abrir(&self.caminho).expect("j3");
                    let exec3 = ExecutorFila::com(vec![Err(ErroEnvio::ResultadoDesconhecido(
                        ErroTransporte::Timeout("apos-prazo"),
                    ))]);
                    let mut emissor3 = Emissor::novo(cofre3, journal3, self.empresa, &exec3)
                        .expect("e3")
                        .com_relogio(self.instante + std::time::Duration::from_secs(300));
                    let r_exp = emissor3.reconciliar_nfe(self.id);
                    *self.resultado_apos_prazo.lock().expect("lock") = Some(r_exp);
                    assert_eq!(exec3.capturadas.lock().expect("lock").len(), 1);
                }
                Err(ErroEnvio::ResultadoDesconhecido(ErroTransporte::Timeout(
                    "leitura",
                )))
            }
        }

        let exec = ExecutorConcorrente {
            caminho: caminho.clone(),
            pfx: pfx.clone(),
            empresa,
            id,
            instante,
            resultado_concorrente: Mutex::new(None),
            resultado_apos_prazo: Mutex::new(None),
            chamadas: Mutex::new(0),
        };
        let mut cofre =
            Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x88; 32]))).expect("cofre");
        cofre.importar(&empresa, "a1", &pfx, SENHA).expect("imp");
        let journal = Journal::abrir(&caminho).expect("j");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &exec)
            .expect("emissor")
            .com_relogio(instante);

        let r1 = emissor.reconciliar_nfe(id);
        assert!(
            matches!(r1, Ok(carimbar::ResultadoNfe::Desconhecida { .. })),
            "timeout após envio deve retornar Desconhecida, veio {r1:?}"
        );
        let r2 = exec
            .resultado_concorrente
            .lock()
            .expect("lock")
            .take()
            .expect("concorrente rodou");
        assert!(
            matches!(r2, Err(ErroEmissor::EmAndamento(op)) if op == id),
            "segunda reconciliação simultânea deve retornar EmAndamento, veio {r2:?}"
        );
        let r_exp = exec
            .resultado_apos_prazo
            .lock()
            .expect("lock")
            .take()
            .expect("apos prazo rodou");
        assert!(
            matches!(r_exp, Ok(carimbar::ResultadoNfe::Desconhecida { .. })),
            "no exato limite de 300s a reserva deve ter expirado, veio {r_exp:?}"
        );

        let r3 = emissor.reconciliar_nfe(id);
        assert!(
            !matches!(r3, Err(ErroEmissor::EmAndamento(_))),
            "após conclusão da reconciliação, reserva deve estar liberada: {r3:?}"
        );
        assert_eq!(*exec.chamadas.lock().expect("lock"), 2);
    }
}
