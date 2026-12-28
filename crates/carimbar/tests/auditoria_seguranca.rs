//! Testes de regressão dos achados críticos/altos da auditoria de segurança e produção.
//!
//! Todos os testes neste arquivo cobrem correções de comportamento que falham na base
//! e passam após as correções.

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use carimbar::bootstrap::{AmbienteVars, Bootstrap, ErroBootstrap, Opcoes};
use carimbar::danfe::{gerar_danfe, gerar_danfe_com_evento};
use carimbar::endpoints::{ConsultaNfe, ServicoNfe, Uf, resolver_nfe};
use carimbar::nfe::{ClienteNfe, Contingencia, ErroNfe, SituacaoConsulta};
use carimbar::nfse::{ClienteAdn, ErroNfse, Executor};
use carimbar::transport::{ErroEnvio, Requisicao, Resposta};
use carimbar::types::TpAmb;
use carimbar::vault::{ChaveMestra, Chaveiro, Cofre, CustoKdf, ErroCofre, Sal};
use carimbar::xml::{Documento, Elemento, Nome};

const CHAVE_NFE: &str = "35261100000001000136550010000000001123456780";
const OUTRA_CHAVE_NFE: &str = "35261100000001000136550010000000002123456789";

static SEQ: AtomicU64 = AtomicU64::new(0);

fn dir_temp(nome: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("auditoria-{nome}-{}-{ts}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

#[derive(Default)]
struct ExecutorSimulado {
    respostas: Mutex<VecDeque<Resposta>>,
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorSimulado {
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

impl Executor for ExecutorSimulado {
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
            .unwrap_or(Resposta {
                status: 200,
                cabecalhos: Vec::new(),
                corpo: Vec::new(),
            }))
    }
}

#[test]
fn consulta_cadastro_homologacao_rs_e_svrs_nao_aponta_para_producao() {
    for uf in [Uf::RioGrandeDoSul, Uf::SantaCatarina] {
        let hom = resolver_nfe(&ConsultaNfe::new(
            uf,
            ServicoNfe::ConsultaCadastro,
            TpAmb::Homologacao,
        ))
        .expect("endpoint homologação");
        let prod = resolver_nfe(&ConsultaNfe::new(
            uf,
            ServicoNfe::ConsultaCadastro,
            TpAmb::Producao,
        ))
        .expect("endpoint produção");
        assert!(
            hom.url.contains("homologacao"),
            "{uf} homologação apontou para produção: {}",
            hom.url
        );
        assert_ne!(hom.url, prod.url);
    }
}

#[test]
fn bootstrap_inicializar_nao_apaga_cofre_criado_concorrentemente() {
    struct ChaveiroCorrida {
        caminho_cofre: PathBuf,
        kek_existente: [u8; 32],
    }

    impl Chaveiro for ChaveiroCorrida {
        fn obter(
            &self,
            _servico: &str,
            _conta: &str,
        ) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>, ErroCofre> {
            Cofre::criar(
                &self.caminho_cofre,
                Box::new(ChaveMestra::de_bytes(self.kek_existente)),
            )
            .expect("processo concorrente cria cofre");
            Ok(None)
        }

        fn gravar(&self, _servico: &str, _conta: &str, _chave: &[u8; 32]) -> Result<(), ErroCofre> {
            Ok(())
        }

        fn remover(&self, _servico: &str, _conta: &str) -> Result<(), ErroCofre> {
            Ok(())
        }
    }

    let dir = dir_temp("bootstrap-toctou");
    let caminho_cofre = dir.join("cofre.db");
    let caminho_journal = dir.join("journal.db");
    let kek_existente = [42_u8; 32];
    let chaveiro = ChaveiroCorrida {
        caminho_cofre: caminho_cofre.clone(),
        kek_existente,
    };
    let bootstrap = Bootstrap::novo(
        Opcoes {
            cofre: Some(caminho_cofre.clone()),
            journal: Some(caminho_journal),
            ..Opcoes::default()
        },
        AmbienteVars::default(),
        &chaveiro,
    );

    let erro = bootstrap
        .inicializar()
        .expect_err("corrida deve falhar com CofreJaExiste");
    assert!(
        matches!(erro, ErroBootstrap::Cofre(ErroCofre::CofreJaExiste)),
        "erro inesperado: {erro}"
    );
    assert!(
        caminho_cofre.exists(),
        "o cofre criado pelo outro processo foi apagado!"
    );
    let reaberto = Cofre::abrir(
        &caminho_cofre,
        Box::new(ChaveMestra::de_bytes(kek_existente)),
    )
    .expect("cofre existente deve permanecer íntegro");
    reaberto.verificar_auditoria().expect("auditoria íntegra");
}

#[test]
fn cliente_adn_valida_e_normaliza_cnpj_consulta_contra_injecao() {
    let executor = ExecutorSimulado::com(vec![Resposta {
        status: 200,
        cabecalhos: Vec::new(),
        corpo: br#"{"StatusProcessamento":"NENHUM_DOCUMENTO_LOCALIZADO"}"#.to_vec(),
    }]);
    let cliente = ClienteAdn::new(TpAmb::Homologacao, &executor);

    let erro = cliente
        .consultar(0, Some("00000001000136&lote=false"), Some(true))
        .expect_err("injeção de query parameter deve ser recusada");
    assert!(
        matches!(
            erro,
            ErroNfse::Campo {
                campo: "cnpjConsulta",
                ..
            }
        ),
        "erro inesperado: {erro}"
    );
    assert!(executor.pedidos().is_empty());

    cliente
        .consultar(0, Some("00.000.001/0001-36"), None)
        .expect("CNPJ mascarado válido deve ser normalizado");
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    assert!(
        pedidos[0].url.ends_with("?cnpjConsulta=00000001000136"),
        "URL inesperada: {}",
        pedidos[0].url
    );
}

#[test]
fn cliente_nfe_recusa_injecao_xml_em_recibo_e_chave_e_valida_cancelamento_101_151() {
    let executor = ExecutorSimulado::com(vec![]);
    let cliente = ClienteNfe::novo(
        TpAmb::Homologacao,
        Uf::SaoPaulo,
        Contingencia::Normal,
        &executor,
    );

    for invalido in ["", "   ", "1234567890123456", "123</nRec><x/>"] {
        let erro = cliente
            .consultar_recibo(invalido, "<NFe/>")
            .expect_err("recibo inválido deve falhar antes do envio");
        assert!(
            matches!(
                erro,
                ErroNfe::Campo {
                    campo: "recibo",
                    ..
                }
            ),
            "recibo {invalido:?}: {erro}"
        );
    }

    for chave_invalida in [
        "123",
        "352611000000010001365500100000000011234567<>",
        "3526110000000100013655001000000000112345678a",
    ] {
        let erro = cliente
            .consultar(chave_invalida)
            .expect_err("chave inválida deve falhar antes do envio");
        assert!(
            matches!(erro, ErroNfe::Campo { campo: "chNFe", .. }),
            "chave {chave_invalida:?}: {erro}"
        );
    }
    assert!(executor.pedidos().is_empty());

    let xml_recibo = r#"<retConsReciNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><cStat>105</cStat><xMotivo>Lote em processamento</xMotivo></retConsReciNFe>"#;
    let exec_ok = ExecutorSimulado::com(vec![Resposta {
        status: 200,
        cabecalhos: Vec::new(),
        corpo: xml_recibo.as_bytes().to_vec(),
    }]);
    let cli_ok = ClienteNfe::novo(
        TpAmb::Homologacao,
        Uf::SaoPaulo,
        Contingencia::Normal,
        &exec_ok,
    );
    cli_ok
        .consultar_recibo("123456789012345", "<NFe/>")
        .expect("15 dígitos exatos devem ser aceitos");

    let chave_alfa = "35261100000001000A40550010000000001123456780";
    let xml_consulta_ok = format!(
        r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><cStat>217</cStat><xMotivo>Nao consta</xMotivo><chNFe>{chave_alfa}</chNFe></retConsSitNFe>"#
    );
    let exec_alfa = ExecutorSimulado::com(vec![Resposta {
        status: 200,
        cabecalhos: Vec::new(),
        corpo: xml_consulta_ok.as_bytes().to_vec(),
    }]);
    let cli_alfa = ClienteNfe::novo(
        TpAmb::Homologacao,
        Uf::SaoPaulo,
        Contingencia::Normal,
        &exec_alfa,
    );
    cli_alfa
        .consultar(chave_alfa)
        .expect("chave alfanumérica de 44 posições deve ser aceita");

    for cstat in ["101", "151"] {
        let resposta_divergente = format!(
            r#"<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><cStat>{cstat}</cStat><xMotivo>Cancelamento</xMotivo><chNFe>{CHAVE_NFE}</chNFe><protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><chNFe>{CHAVE_NFE}</chNFe><nProt>135260000000001</nProt><cStat>100</cStat></infProt></protNFe><procEventoNFe versao="1.00"><retEvento versao="1.00"><infEvento><tpAmb>2</tpAmb><cStat>135</cStat><chNFe>{OUTRA_CHAVE_NFE}</chNFe><tpEvento>110111</tpEvento></infEvento></retEvento></procEventoNFe></retConsSitNFe>"#
        );
        let exec_canc = ExecutorSimulado::com(vec![Resposta {
            status: 200,
            cabecalhos: Vec::new(),
            corpo: resposta_divergente.as_bytes().to_vec(),
        }]);
        let cli_canc = ClienteNfe::novo(
            TpAmb::Homologacao,
            Uf::SaoPaulo,
            Contingencia::Normal,
            &exec_canc,
        );
        let res = cli_canc.consultar(CHAVE_NFE).expect("interpreta consulta");
        assert_eq!(
            res.estado,
            SituacaoConsulta::Desconhecida,
            "cStat {cstat} com evento de outra chave não pode resultar em Cancelada"
        );
    }
}

#[test]
fn xml_recusa_injecao_em_prefixo_e_uri_de_namespace() {
    let raiz_prefixo_invalido =
        Elemento::new(Nome::new("Raiz")).com_namespace(Some("bad\"prefix"), "urn:exemplo");
    assert!(
        Documento::new(raiz_prefixo_invalido).to_xml().is_err(),
        "prefixo xmlns com aspas deve ser recusado"
    );

    let raiz_uri_invalida =
        Elemento::new(Nome::new("Raiz")).com_namespace(Some("ns"), "urn:exemplo\0invalido");
    assert!(
        Documento::new(raiz_uri_invalida).to_xml().is_err(),
        "URI xmlns com caractere NUL deve ser recusada"
    );
}

#[test]
fn argon2_limita_iteracoes_e_paralelismo_contra_dos() {
    let sal = Sal::de_bytes([1_u8; 16]);

    let limite_iter_ok = CustoKdf {
        memoria_kib: 64,
        iteracoes: 64,
        paralelismo: 1,
    };
    ChaveMestra::derivar("senha-teste", &sal, limite_iter_ok)
        .expect("64 iterações no limite exato devem passar");

    let acima_iter = CustoKdf {
        memoria_kib: 64,
        iteracoes: 65,
        paralelismo: 1,
    };
    assert!(matches!(
        ChaveMestra::derivar("senha-teste", &sal, acima_iter),
        Err(ErroCofre::Parametro(_))
    ));

    let limite_par_ok = CustoKdf {
        memoria_kib: 128,
        iteracoes: 1,
        paralelismo: 16,
    };
    ChaveMestra::derivar("senha-teste", &sal, limite_par_ok)
        .expect("paralelismo 16 no limite exato deve passar");

    let acima_par = CustoKdf {
        memoria_kib: 128,
        iteracoes: 1,
        paralelismo: 17,
    };
    assert!(matches!(
        ChaveMestra::derivar("senha-teste", &sal, acima_par),
        Err(ErroCofre::Parametro(_))
    ));
}

#[test]
fn rotacionar_kek_limpa_metadados_argon2id_obsoletos() {
    let dir = dir_temp("rotacionar-kek-meta");
    let caminho = dir.join("cofre.db");
    {
        let mut cofre = Cofre::criar_com_senha(&caminho, "senha-inicial", CustoKdf::rapido())
            .expect("cria cofre com senha");
        cofre
            .rotacionar_kek(Box::new(ChaveMestra::de_bytes([7_u8; 32])))
            .expect("rotaciona KEK para provedor externo");
    }
    let erro = Cofre::abrir_com_senha(&caminho, "senha-inicial")
        .expect_err("cofre rotacionado para KEK externa não deve mais aceitar abertura por senha");
    assert!(
        matches!(erro, ErroCofre::Formato(_)),
        "esperado ErroCofre::Formato após limpeza de metadados kdf, veio: {erro}"
    );
}

#[test]
fn evento_cancela_nfe_apara_espacos_e_aceita_101_e_151() {
    use printpdf::{PdfDocument, PdfParseOptions};

    let texto_pdf = |bytes: &[u8]| -> String {
        let mut avisos = Vec::new();
        let documento =
            PdfDocument::parse(bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF");
        documento
            .extract_text()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join("\n")
    };

    let nfe_proc = format!(
        r#"<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe versao="4.00" Id="NFe{CHAVE_NFE}"><ide><cUF>35</cUF><natOp>VENDA</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide><emit><CNPJ>00000001000136</CNPJ><xNome>EMPRESA SINTETICA</xNome></emit><dest><CPF>52998224725</CPF><xNome>TOMADOR</xNome></dest><det nItem="1"><prod><cProd>1</cProd><xProd>ITEM</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom><vUnCom>10.00</vUnCom><vProd>10.00</vProd></prod></det><total><ICMSTot><vNF>10.00</vNF></ICMSTot></total></infNFe></NFe><protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><chNFe>{CHAVE_NFE}</chNFe><dhRecbto>2026-11-09T10:00:01-03:00</dhRecbto><nProt>135260000000001</nProt><cStat>100</cStat></infProt></protNFe></nfeProc>"#
    );
    let pdf_normal = gerar_danfe(&nfe_proc).expect("DANFE normal");
    assert!(
        !texto_pdf(&pdf_normal).contains("CANCELADA"),
        "DANFE normal não deve conter CANCELADA"
    );
    for cstat in [" 135 ", "101", "151"] {
        let xml = format!(
            r#"<retEvento><infEvento><cStat>{cstat}</cStat><tpEvento>110111</tpEvento><chNFe>{CHAVE_NFE}</chNFe></infEvento></retEvento>"#
        );
        let pdf_cancelado = gerar_danfe_com_evento(&nfe_proc, Some(&xml)).expect("DANFE cancelado");
        let texto = texto_pdf(&pdf_cancelado);
        assert!(
            texto.contains("CANCELADA"),
            "cStat {cstat:?} deveria marcar CANCELADA no DANFE: {texto}"
        );
    }
}

#[test]
fn reexporta_documento_adn_armazenado_na_raiz_da_crate() {
    let vazio: Vec<carimbar::DocumentoAdnArmazenado> = Vec::new();
    assert!(vazio.is_empty());
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn confirmar_evento_nfe_recusa_assinatura_em_id_divergente() {
    use carimbar::dsig::{PerfilAssinatura, assinar_com_perfil};
    use carimbar::types::Cnpj;
    use carimbar::{Emissor, ErroEmissor, Journal, KillSwitchFixo, TipoOperacao, hash_conteudo};
    use std::process::{Command, Stdio};

    let dir = dir_temp("evento-nfe-id-divergente");
    let chave_pem = dir.join("chave.pem");
    let cert_pem = dir.join("cert.pem");
    let pfx_path = dir.join("a1.p12");
    let cnpj_str = "00000001000136";
    let senha = "senha-sintetica-123";
    let status_req = Command::new("openssl")
        .args([
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave_pem.to_str().expect("utf-8"),
            "-out",
            cert_pem.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA EVENTO",
            "-addext",
            &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj_str}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("openssl req");
    assert!(status_req.success());
    let status_p12 = Command::new("openssl")
        .args([
            "pkcs12",
            "-export",
            "-inkey",
            chave_pem.to_str().expect("utf-8"),
            "-in",
            cert_pem.to_str().expect("utf-8"),
            "-out",
            pfx_path.to_str().expect("utf-8"),
            "-passout",
            "env:SENHA_PFX",
        ])
        .env("SENHA_PFX", senha)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("openssl pkcs12");
    assert!(status_p12.success());

    let pfx = std::fs::read(&pfx_path).expect("lê pfx");
    let empresa = Cnpj::parse(cnpj_str).expect("CNPJ");
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([11_u8; 32]))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx, senha)
        .expect("importa A1");
    let cert = cofre.certificado(&empresa, "a1").expect("abre A1");

    let id_esperado = format!("ID110111{CHAVE_NFE}01");
    let id_outro = format!("ID110111{OUTRA_CHAVE_NFE}01");
    let xml_bruto = format!(
        r#"<evento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><infEvento Id="{id_esperado}"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>{cnpj_str}</CNPJ><chNFe>{CHAVE_NFE}</chNFe><dhEvento>2026-11-09T10:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt><xJust>Cancelamento sintetico de teste</xJust></detEvento></infEvento><extra Id="{id_outro}"/></evento>"#
    );
    let doc = Documento::parse(xml_bruto.as_bytes()).expect("parse evento");
    let assinado_errado = assinar_com_perfil(&doc, &id_outro, &cert, PerfilAssinatura::NfeSha1)
        .expect("assina outro Id")
        .to_xml()
        .expect("serializa");

    let mut journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    let (op, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::CancelarNfe,
            &id_esperado,
            &hash_conteudo(&assinado_errado),
            &assinado_errado,
        )
        .expect("cria operação");

    let executor = ExecutorSimulado::com(vec![]);
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchFixo(false)),
    )
    .expect("emissor");
    let erro = emissor
        .confirmar_cancelamento_nfe(op.id)
        .expect_err("assinatura em Id divergente deve ser recusada");
    assert!(
        matches!(
            erro,
            ErroEmissor::Divergencia {
                campo: "assinatura do evento"
            }
        ),
        "erro inesperado: {erro}"
    );
    assert!(executor.pedidos().is_empty());
}
