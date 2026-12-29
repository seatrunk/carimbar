//! Testes de integração das entregas da rodada P4:
//! - Descoberta de operações pendentes (`listar_pendentes`) no `Journal` e `Emissor`
//! - Paginação por cursor dos documentos ADN (`adn_documentos_paginados` / `documentos_adn_paginados`)
//! - Verificação de validade e janela de expiração em runtime no `CertificadoA1`

use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime};

use carimbar::cert::{CertificadoA1, ErroCertificado};
use carimbar::nfse::{DocumentoDistribuido, Executor, TipoDocumento};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{Emissor, EstadoOperacao, Journal, TipoOperacao};

const CNPJ: &str = "00000001000136";
const SENHA: &str = "senha-p4-sintetica";

struct ExecutorInerte;

impl Executor for ExecutorInerte {
    fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Configuracao(
            "sem rede nos testes P4".to_owned(),
        )))
    }
}

fn gerar_pfx_sintetico(nome: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("auditoria-p4-{nome}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let p = |arq: &str| dir.join(arq).to_str().expect("utf8").to_owned();
    let ext = format!(
        "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\n\
         subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}\n"
    );
    std::fs::write(dir.join("ext.cnf"), ext).expect("ext");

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
    let san = format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}");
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
        "/CN=Empresa P4",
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

fn gerar_pfx_expirado(nome: &str) -> Vec<u8> {
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("auditoria-p4-{nome}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let p = |arq: &str| dir.join(arq).to_str().expect("utf8").replace('\\', "/");
    std::fs::write(dir.join("index.txt"), "").expect("index");
    std::fs::write(dir.join("serial"), "01\n").expect("serial");
    let ca_cnf = format!(
        "[ca]\n\
         default_ca = ca_local\n\
         [ca_local]\n\
         database = {db}\n\
         serial = {ser}\n\
         new_certs_dir = {ncd}\n\
         default_md = sha256\n\
         policy = policy_any\n\
         x509_extensions = v3_ext\n\
         unique_subject = no\n\
         [policy_any]\n\
         commonName = supplied\n\
         [v3_ext]\n\
         basicConstraints = CA:FALSE\n\
         keyUsage = digitalSignature, keyEncipherment\n\
         subjectAltName = otherName:2.16.76.1.3.3;UTF8:{CNPJ}\n",
        db = p("index.txt"),
        ser = p("serial"),
        ncd = p(""),
    );
    std::fs::write(dir.join("ca.cnf"), ca_cnf).expect("ca.cnf");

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
    rodar(&[
        "req",
        "-new",
        "-key",
        &p("cert.key"),
        "-out",
        &p("cert.csr"),
        "-subj",
        "/CN=Empresa P4 Expirada",
    ]);
    rodar(&[
        "ca",
        "-batch",
        "-selfsign",
        "-config",
        &p("ca.cnf"),
        "-keyfile",
        &p("cert.key"),
        "-in",
        &p("cert.csr"),
        "-out",
        &p("cert.pem"),
        "-startdate",
        "20200101000000Z",
        "-enddate",
        "20200102000000Z",
        "-notext",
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
    std::fs::read(dir.join("cert.pfx")).expect("pfx expirado")
}

#[test]
fn journal_e_emissor_listam_pendentes_e_paginam_adn() {
    let empresa = Cnpj::parse(CNPJ).expect("cnpj");
    let mut journal = Journal::em_memoria().expect("journal");

    let (op_autorizada, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "op-1",
            &carimbar::hash_conteudo("op-1"),
            "<DPS/>",
        )
        .expect("op1");
    assert!(
        journal
            .reivindicar_envio(op_autorizada.id, "<DPS/>")
            .expect("reivindica 1")
    );
    journal
        .marcar_autorizada(op_autorizada.id, "ch-1", "<NFSe/>", Some("100"))
        .expect("autoriza 1");

    let (op_preparada, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "op-2",
            &carimbar::hash_conteudo("op-2"),
            "<DPS/>",
        )
        .expect("op2");

    let (op_desconhecida, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "op-3",
            &carimbar::hash_conteudo("op-3"),
            "<DPS/>",
        )
        .expect("op3");
    assert!(
        journal
            .reivindicar_envio(op_desconhecida.id, "<DPS/>")
            .expect("reivindica 3")
    );
    journal
        .marcar_desconhecida(op_desconhecida.id, "timeout")
        .expect("desconhecida 3");

    let (op_rejeitada, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "op-4",
            &carimbar::hash_conteudo("op-4"),
            "<DPS/>",
        )
        .expect("op4");
    assert!(
        journal
            .reivindicar_envio(op_rejeitada.id, "<DPS/>")
            .expect("reivindica 4")
    );
    journal
        .marcar_rejeitada(op_rejeitada.id, "E0001")
        .expect("rejeita 4");

    let pendentes = journal
        .listar_pendentes(&empresa, TpAmb::Homologacao)
        .expect("pendentes");
    let ids: Vec<(i64, EstadoOperacao)> = pendentes.iter().map(|o| (o.id, o.estado)).collect();
    assert_eq!(
        ids,
        vec![
            (op_preparada.id, EstadoOperacao::Preparada),
            (op_desconhecida.id, EstadoOperacao::Desconhecida),
        ]
    );

    let docs: Vec<DocumentoDistribuido> = (1_u64..=5)
        .map(|nsu| DocumentoDistribuido {
            nsu,
            chave_acesso: Some(format!("chave-{nsu}")),
            tipo_documento: TipoDocumento::Nfse,
            tipo_evento: None,
            xml: format!("<NFSe nsu=\"{nsu}\"/>"),
            data_hora_geracao: None,
        })
        .collect();
    journal
        .adn_persistir_lote(&empresa, TpAmb::Homologacao, &docs, 5)
        .expect("persiste adn");

    assert!(
        journal
            .adn_documentos_paginados(&empresa, TpAmb::Homologacao, 0, 0)
            .expect("limite 0")
            .is_empty()
    );
    let pag1 = journal
        .adn_documentos_paginados(&empresa, TpAmb::Homologacao, 0, 2)
        .expect("pag1");
    assert_eq!(pag1.iter().map(|d| d.nsu).collect::<Vec<_>>(), vec![1, 2]);
    let pag2 = journal
        .adn_documentos_paginados(&empresa, TpAmb::Homologacao, 2, 2)
        .expect("pag2");
    assert_eq!(pag2.iter().map(|d| d.nsu).collect::<Vec<_>>(), vec![3, 4]);
    let pag3 = journal
        .adn_documentos_paginados(&empresa, TpAmb::Homologacao, 4, 2)
        .expect("pag3");
    assert_eq!(pag3.iter().map(|d| d.nsu).collect::<Vec<_>>(), vec![5]);

    let cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([0x42; 32]))).expect("cofre");
    let emissor = Emissor::para_consulta(cofre, journal, empresa, &ExecutorInerte);
    assert_eq!(
        emissor.listar_pendentes().expect("emissor pendentes").len(),
        2
    );
    let emissor_pag = emissor
        .documentos_adn_paginados(3, 10)
        .expect("emissor pag");
    assert_eq!(
        emissor_pag.iter().map(|d| d.nsu).collect::<Vec<_>>(),
        vec![4, 5]
    );
}

#[test]
fn certificado_revalida_validade_em_runtime_e_calcula_janela_expiracao() {
    let empresa = Cnpj::parse(CNPJ).expect("cnpj");
    let pfx = gerar_pfx_sintetico("validade");
    let cert = CertificadoA1::abrir(&pfx, SENHA, &empresa).expect("abre cert");

    cert.verificar_validade().expect("válido agora");

    let inicio = cert.valido_desde();
    let fim = cert.valido_ate();
    cert.verificar_validade_em(inicio)
        .expect("válido exatamente no início");
    cert.verificar_validade_em(fim)
        .expect("válido exatamente no fim");

    let antes = inicio - Duration::from_secs(1);
    assert!(matches!(
        cert.verificar_validade_em(antes),
        Err(ErroCertificado::AindaNaoValido(_))
    ));
    let depois = fim + Duration::from_secs(1);
    assert!(matches!(
        cert.verificar_validade_em(depois),
        Err(ErroCertificado::Expirado(_))
    ));

    let falta_uma_hora = fim - Duration::from_secs(3600);
    assert_eq!(cert.segundos_ate_expiracao_em(falta_uma_hora), 3600);
    assert_eq!(cert.segundos_ate_expiracao_em(fim), 0);
    assert_eq!(cert.segundos_ate_expiracao_em(depois), -1);

    assert!(cert.expirando_em(falta_uma_hora, Duration::from_secs(3600)));
    assert!(!cert.expirando_em(falta_uma_hora, Duration::from_secs(3599)));
    assert!(cert.expirando_em(depois, Duration::from_secs(0)));
    assert!(cert.expirando_em(SystemTime::now(), Duration::from_secs(60 * 86_400)));

    let pfx_expirado = gerar_pfx_expirado("expirado");
    let cert_expirado =
        CertificadoA1::abrir_para_diagnostico(&pfx_expirado, SENHA).expect("abre expirado");
    assert!(matches!(
        cert_expirado.verificar_validade(),
        Err(ErroCertificado::Expirado(_))
    ));
}
