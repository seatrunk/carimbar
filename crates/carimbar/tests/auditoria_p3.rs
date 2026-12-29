//! Testes de integração das entregas da rodada P3:
//! - Builder completo de impostos NF-e (ICMS, PIS, COFINS, `vTotTrib` e partilha IBS UF/Mun)
//! - Proxy HTTP `CONNECT` com autenticação, `NO_PROXY` e descompressão `gzip`/`deflate`

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, OnceLock};
use std::thread;
use std::time::Duration;

use carimbar::endpoints::Uf;
use carimbar::nfe::{
    Destinatario, Emitente, Endereco, IbsCbsItem, Item, NotaFiscal, Pagamento, TotalIbsCbs,
};
use carimbar::transport::{ClienteMtls, ErroEnvio, Identidade, Opcoes, Requisicao};
use carimbar::types::{Cnpj, Decimal, Dinheiro, TpAmb};
use flate2::Compression;
use flate2::write::{GzEncoder, ZlibEncoder};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::server::WebPkiClientVerifier;
use rustls::{RootCertStore, ServerConfig, ServerConnection, StreamOwned};

fn dec(s: &str) -> Decimal {
    Decimal::from_str(s).expect("decimal")
}

fn din(centavos: u64) -> Dinheiro {
    Dinheiro::from_centavos(centavos)
}

fn nota_com_impostos(
    impostos: Option<carimbar::nfe::ImpostosItem>,
    v_ibs_uf: Dinheiro,
    v_ibs_mun: Dinheiro,
) -> NotaFiscal {
    let endereco = Endereco {
        logradouro: "Rua P3".to_owned(),
        numero: "100".to_owned(),
        complemento: None,
        bairro: "Centro".to_owned(),
        codigo_municipio: "3550308".to_owned(),
        municipio: "Sao Paulo".to_owned(),
        uf: Uf::SaoPaulo,
        cep: "01001000".to_owned(),
    };
    NotaFiscal {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        serie: 1,
        numero: 42,
        c_nf: "12345678".to_owned(),
        nat_op: "Venda de mercadoria".to_owned(),
        dh_emi: "2026-11-09T10:00:00-03:00".to_owned(),
        tp_nf: 1,
        id_dest: 1,
        c_mun_fg: "3550308".to_owned(),
        tp_imp: 1,
        tp_emis: 1,
        fin_nfe: 1,
        ind_final: 1,
        ind_pres: 1,
        ver_proc: "carimbar-0.1.1".to_owned(),
        dh_cont: None,
        x_just: None,
        emitente: Emitente {
            cnpj: Cnpj::parse("00000001000136").expect("CNPJ"),
            nome: "Empresa Sintetica".to_owned(),
            fantasia: None,
            endereco: endereco.clone(),
            ie: "123456789".to_owned(),
            crt: 3,
        },
        destinatario: Some(Destinatario {
            inscricao: "12345678000195".to_owned(),
            nome: "Cliente Sintetico".to_owned(),
            endereco,
            ind_ie_dest: 9,
            ie: None,
        }),
        itens: vec![Item {
            codigo: "P001".to_owned(),
            ean: "SEM GTIN".to_owned(),
            descricao: "Produto tributado".to_owned(),
            ncm: "00000000".to_owned(),
            cfop: "5102".to_owned(),
            unidade: "UN".to_owned(),
            quantidade: dec("1"),
            valor_unitario: dec("100.00"),
            valor_total: din(10_000),
            impostos,
            ibs_cbs: Some(IbsCbsItem {
                cst: "000".to_owned(),
                c_class_trib: "000001".to_owned(),
            }),
        }],
        mod_frete: 9,
        pagamento: Pagamento {
            tipo: "01".to_owned(),
            valor: din(10_000),
        },
        inf_cpl: None,
        total_ibs_cbs: Some(TotalIbsCbs {
            v_bc: din(10_000),
            v_ibs_uf,
            v_ibs_mun,
            v_ibs: v_ibs_uf.checked_add(v_ibs_mun).expect("soma ibs"),
            v_cbs: din(90),
        }),
    }
}

#[test]
fn nfe_impostos_regime_normal_simples_e_totais_sao_gerados_e_validados() {
    use carimbar::nfe::{Cofins, Icms, ImpostosItem, Pis};
    let normal = nota_com_impostos(
        Some(ImpostosItem {
            v_tot_trib: Some(din(2725)),
            icms: Some(Icms::Icms00 {
                orig: 0,
                mod_bc: 3,
                v_bc: din(10_000),
                p_icms: dec("18.00"),
                v_icms: din(1800),
            }),
            pis: Some(Pis::Aliq {
                cst: "01".to_owned(),
                v_bc: din(10_000),
                p_pis: dec("1.65"),
                v_pis: din(165),
            }),
            cofins: Some(Cofins::Aliq {
                cst: "01".to_owned(),
                v_bc: din(10_000),
                p_cofins: dec("7.60"),
                v_cofins: din(760),
            }),
        }),
        din(60),
        din(40),
    );
    let xml = normal.para_xml().expect("XML regime normal");
    assert!(xml.contains("<ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>100.00</vBC><pICMS>18.0000</pICMS><vICMS>18.00</vICMS></ICMS00></ICMS>"));
    assert!(xml.contains("<PIS><PISAliq><CST>01</CST><vBC>100.00</vBC><pPIS>1.6500</pPIS><vPIS>1.65</vPIS></PISAliq></PIS>"));
    assert!(xml.contains("<COFINS><COFINSAliq><CST>01</CST><vBC>100.00</vBC><pCOFINS>7.6000</pCOFINS><vCOFINS>7.60</vCOFINS></COFINSAliq></COFINS>"));
    assert!(xml.contains("<ICMSTot><vBC>100.00</vBC><vICMS>18.00</vICMS>"));
    assert!(xml.contains("<vPIS>1.65</vPIS><vCOFINS>7.60</vCOFINS>"));
    assert!(xml.contains("<vNF>100.00</vNF><vTotTrib>27.25</vTotTrib></ICMSTot>"));
    assert!(xml.contains("<vIBSUF>0.60</vIBSUF>"));
    assert!(xml.contains("<vIBSMun>0.40</vIBSMun>"));
    assert!(xml.contains("<vIBS>1.00</vIBS>"));

    let simples = nota_com_impostos(
        Some(ImpostosItem {
            v_tot_trib: None,
            icms: Some(Icms::IcmsSn102 {
                orig: 0,
                csosn: "102".to_owned(),
            }),
            pis: Some(Pis::NaoTributado {
                cst: "07".to_owned(),
            }),
            cofins: Some(Cofins::NaoTributado {
                cst: "07".to_owned(),
            }),
        }),
        din(0),
        din(0),
    );
    let xml_simples = simples.para_xml().expect("XML simples");
    assert!(xml_simples.contains("<ICMSSN102><orig>0</orig><CSOSN>102</CSOSN></ICMSSN102>"));
    assert!(xml_simples.contains("<PISNT><CST>07</CST></PISNT>"));
    assert!(xml_simples.contains("<COFINSNT><CST>07</CST></COFINSNT>"));

    let mut invalida = normal;
    invalida.total_ibs_cbs = Some(TotalIbsCbs {
        v_bc: din(10_000),
        v_ibs_uf: din(60),
        v_ibs_mun: din(10),
        v_ibs: din(100),
        v_cbs: din(90),
    });
    assert!(invalida.validar().is_err());
}

#[cfg(all(feature = "nfe-sha1", feature = "xsd"))]
#[test]
fn nfe_com_impostos_completos_passa_no_xsd_oficial() {
    use carimbar::dsig::{ErroDsig, Signer};
    use carimbar::nfe::{Cofins, Icms, ImpostosItem, Pis};
    use std::path::Path;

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

    let esquema =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/PL_010b_v1.30/nfe_v4.00.xsd");

    let normal = nota_com_impostos(
        Some(ImpostosItem {
            v_tot_trib: Some(din(2725)),
            icms: Some(Icms::Icms00 {
                orig: 0,
                mod_bc: 3,
                v_bc: din(10_000),
                p_icms: dec("18.00"),
                v_icms: din(1800),
            }),
            pis: Some(Pis::Aliq {
                cst: "01".to_owned(),
                v_bc: din(10_000),
                p_pis: dec("1.65"),
                v_pis: din(165),
            }),
            cofins: Some(Cofins::Aliq {
                cst: "01".to_owned(),
                v_bc: din(10_000),
                p_cofins: dec("7.60"),
                v_cofins: din(760),
            }),
        }),
        din(60),
        din(40),
    );
    let xml_normal = normal
        .para_xml_assinado(&AssinanteFalso)
        .expect("assina normal");
    carimbar::xml::xsd::validar(xml_normal.as_bytes(), &esquema)
        .expect("NF-e regime normal válida no XSD");

    let simples = nota_com_impostos(
        Some(ImpostosItem {
            v_tot_trib: None,
            icms: Some(Icms::IcmsSn101 {
                orig: 0,
                p_cred_sn: dec("2.50"),
                v_cred_icms_sn: din(250),
            }),
            pis: Some(Pis::Outr {
                cst: "99".to_owned(),
                v_bc: din(10_000),
                p_pis: dec("0.00"),
                v_pis: din(0),
            }),
            cofins: Some(Cofins::Outr {
                cst: "99".to_owned(),
                v_bc: din(10_000),
                p_cofins: dec("0.00"),
                v_cofins: din(0),
            }),
        }),
        din(0),
        din(0),
    );
    let xml_simples = simples
        .para_xml_assinado(&AssinanteFalso)
        .expect("assina simples");
    carimbar::xml::xsd::validar(xml_simples.as_bytes(), &esquema)
        .expect("NF-e simples nacional válida no XSD");
}

struct PkiLocal {
    ca_der: Vec<u8>,
    servidor_cert: Vec<u8>,
    servidor_chave: Vec<u8>,
    cliente_cert: Vec<u8>,
    cliente_chave: Vec<u8>,
}

fn openssl(args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl no PATH");
    assert!(
        out.status.success(),
        "openssl {args:?} falhou: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn pki_local() -> &'static PkiLocal {
    static PKI: OnceLock<PkiLocal> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("auditoria-p3-pki");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let p = |nome: &str| dir.join(nome).to_str().expect("utf8").to_owned();

        openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &p("ca.key")]);
        openssl(&[
            "req", "-x509", "-new", "-key", &p("ca.key"), "-out", &p("ca.pem"), "-days", "2",
            "-sha256", "-subj", "/CN=CA P3", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ]);
        openssl(&["x509", "-in", &p("ca.pem"), "-outform", "DER", "-out", &p("ca.der")]);

        let gerar = |nome: &str, ext: &str| {
            std::fs::write(dir.join(format!("{nome}.ext")), ext).expect("ext");
            openssl(&["genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", &p(&format!("{nome}.key"))]);
            openssl(&["req", "-new", "-key", &p(&format!("{nome}.key")), "-out", &p(&format!("{nome}.csr")), "-subj", &format!("/CN={nome}")]);
            openssl(&[
                "x509", "-req", "-in", &p(&format!("{nome}.csr")), "-CA", &p("ca.pem"),
                "-CAkey", &p("ca.key"), "-CAcreateserial", "-days", "2", "-sha256",
                "-extfile", &p(&format!("{nome}.ext")), "-out", &p(&format!("{nome}.pem")),
            ]);
            openssl(&["x509", "-in", &p(&format!("{nome}.pem")), "-outform", "DER", "-out", &p(&format!("{nome}.der"))]);
            openssl(&["pkcs8", "-topk8", "-nocrypt", "-in", &p(&format!("{nome}.key")), "-outform", "DER", "-out", &p(&format!("{nome}.pk8"))]);
            (
                std::fs::read(dir.join(format!("{nome}.der"))).expect("cert"),
                std::fs::read(dir.join(format!("{nome}.pk8"))).expect("key"),
            )
        };

        let (servidor_cert, servidor_chave) = gerar(
            "servidor",
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=IP:127.0.0.1,DNS:localhost\n",
        );
        let (cliente_cert, cliente_chave) = gerar(
            "cliente",
            "basicConstraints=CA:FALSE\nkeyUsage=digitalSignature\nextendedKeyUsage=clientAuth\n",
        );

        PkiLocal {
            ca_der: std::fs::read(dir.join("ca.der")).expect("ca"),
            servidor_cert,
            servidor_chave,
            cliente_cert,
            cliente_chave,
        }
    })
}

fn servidor_mtls_uma_resposta(resposta_raw: Vec<u8>) -> (u16, thread::JoinHandle<()>) {
    let pki = pki_local();
    let mut store = RootCertStore::empty();
    store
        .add(CertificateDer::from(pki.ca_der.clone()))
        .expect("ca");
    let verifier = WebPkiClientVerifier::builder_with_provider(
        Arc::new(store),
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .build()
    .expect("verifier");
    let config = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("tls")
            .with_client_cert_verifier(verifier)
            .with_single_cert(
                vec![CertificateDer::from(pki.servidor_cert.clone())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pki.servidor_chave.clone())),
            )
            .expect("server cert"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind tls");
    let porta = listener.local_addr().expect("addr").port();
    let handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().expect("accept tls");
        let conn = ServerConnection::new(config).expect("conn");
        let mut tls = StreamOwned::new(conn, tcp);
        let mut req = Vec::new();
        let mut buf = [0u8; 1024];
        while !req.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tls.read(&mut buf).expect("read req");
            if n == 0 {
                break;
            }
            req.extend_from_slice(&buf[..n]);
        }
        tls.write_all(&resposta_raw).expect("write resp");
        tls.flush().expect("flush");
    });
    (porta, handle)
}

fn proxy_connect_local(
    aceitar: bool,
    esperado_auth: Option<&'static str>,
) -> (u16, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let porta = listener.local_addr().expect("addr proxy").port();
    let handle = thread::spawn(move || {
        let (mut cliente, _) = listener.accept().expect("accept proxy");
        let mut cab = Vec::new();
        let mut b = [0u8; 1];
        while !cab.ends_with(b"\r\n\r\n") {
            if cliente.read(&mut b).expect("read proxy") == 0 {
                return;
            }
            cab.push(b[0]);
        }
        let texto = String::from_utf8(cab).expect("utf8");
        let primeira = texto.lines().next().expect("connect line");
        assert!(primeira.starts_with("CONNECT "), "linha: {primeira}");
        if let Some(auth) = esperado_auth {
            assert!(
                texto.contains(&format!("Proxy-Authorization: {auth}\r\n")),
                "auth ausente: {texto}"
            );
        }
        if !aceitar {
            cliente
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .expect("write 407");
            return;
        }
        let destino = primeira.split_whitespace().nth(1).expect("destino");
        let mut upstream = TcpStream::connect(destino).expect("connect upstream");
        cliente
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .expect("write 200");
        cliente.flush().expect("flush");

        let mut c2 = cliente.try_clone().expect("clone c");
        let mut u2 = upstream.try_clone().expect("clone u");
        let t1 = thread::spawn(move || {
            let _ = std::io::copy(&mut cliente, &mut upstream);
        });
        let _ = std::io::copy(&mut u2, &mut c2);
        let _ = t1.join();
    });
    (porta, handle)
}

#[test]
fn transporte_conecta_via_proxy_connect_e_descomprime_gzip_e_deflate() {
    let pki = pki_local();
    let identidade = || {
        Identidade::de_der(vec![pki.cliente_cert.clone()], pki.cliente_chave.clone())
            .expect("identidade")
    };
    let opcoes = Opcoes {
        timeout: Duration::from_secs(5),
        tentativas: 1,
        ..Opcoes::default()
    };

    // 1. Túnel proxy autenticado + resposta gzip
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(b"{\"status\":\"ok-via-proxy-gzip\"}")
        .expect("gz");
    let gz_corpo = gz.finish().expect("gz finish");
    let mut raw_gz = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        gz_corpo.len()
    )
    .into_bytes();
    raw_gz.extend_from_slice(&gz_corpo);

    let (porta_tls, h_tls) = servidor_mtls_uma_resposta(raw_gz);
    let (porta_proxy, h_proxy) = proxy_connect_local(true, Some("Basic dXNlcjpzZW5oYQ=="));

    let cliente = ClienteMtls::novo(
        identidade(),
        std::slice::from_ref(&pki.ca_der),
        opcoes.clone(),
    )
    .expect("cliente")
    .com_proxy(&format!("http://user:senha@127.0.0.1:{porta_proxy}"))
    .expect("proxy");
    let dbg_cliente = format!("{cliente:?}");
    assert!(dbg_cliente.contains("ClienteMtls"));
    assert!(!dbg_cliente.contains("senha"));
    let resp = cliente
        .executar(&Requisicao::get(format!(
            "https://127.0.0.1:{porta_tls}/ok"
        )))
        .expect("executar via proxy");
    assert_eq!(resp.status, 200);
    assert_eq!(
        resp.texto().expect("utf8"),
        "{\"status\":\"ok-via-proxy-gzip\"}"
    );
    h_tls.join().expect("tls");
    h_proxy.join().expect("proxy");

    // 2. Proxy recusa com 407 -> falha antes do envio
    let (porta_407, h_407) = proxy_connect_local(false, None);
    let cliente_407 = ClienteMtls::novo(
        identidade(),
        std::slice::from_ref(&pki.ca_der),
        opcoes.clone(),
    )
    .expect("cliente")
    .com_proxy(&format!("http://127.0.0.1:{porta_407}"))
    .expect("proxy");
    let err = cliente_407
        .executar(&Requisicao::get("https://127.0.0.1:443/negado"))
        .expect_err("proxy 407");
    assert!(matches!(err, ErroEnvio::AntesDoEnvio(_)));
    h_407.join().expect("407");

    // 3. NO_PROXY ignora proxy e conecta direto + deflate + executar_seguro
    let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
    zl.write_all(b"direto-deflate").expect("zl");
    let zl_corpo = zl.finish().expect("zl finish");
    let mut raw_zl = format!(
        "HTTP/1.1 200 OK\r\nContent-Encoding: deflate\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        zl_corpo.len()
    )
    .into_bytes();
    raw_zl.extend_from_slice(&zl_corpo);

    let (porta_direto, h_direto) = servidor_mtls_uma_resposta(raw_zl);
    let cliente_no_proxy = ClienteMtls::novo(
        identidade(),
        std::slice::from_ref(&pki.ca_der),
        opcoes.clone(),
    )
    .expect("cliente")
    .com_proxy("http://127.0.0.1:1")
    .expect("proxy invalido ignorado")
    .com_no_proxy(vec!["127.0.0.1".to_owned()])
    .com_proxy_do_ambiente()
    .expect("proxy ambiente");
    let resp_direto = cliente_no_proxy
        .executar_seguro(&Requisicao::get(format!(
            "https://127.0.0.1:{porta_direto}/direto"
        )))
        .expect("direto sem proxy");
    assert_eq!(resp_direto.texto().expect("utf8"), "direto-deflate");
    h_direto.join().expect("direto");

    // 4. Sonda via proxy + com_raizes_padrao + Bootstrap
    let (porta_sonda, h_sonda) = servidor_mtls_uma_resposta(
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok".to_vec(),
    );
    let (porta_proxy_sonda, h_proxy_sonda) = proxy_connect_local(true, None);
    let cliente_sonda = ClienteMtls::novo(
        identidade(),
        std::slice::from_ref(&pki.ca_der),
        opcoes.clone(),
    )
    .expect("cliente sonda")
    .com_proxy(&format!("http://127.0.0.1:{porta_proxy_sonda}"))
    .expect("proxy sonda");
    let sonda = cliente_sonda.sondar(&format!("https://127.0.0.1:{porta_sonda}/sonda"));
    assert!(sonda.sucesso());
    assert_eq!(sonda.status_http, Some(200));
    h_sonda.join().expect("sonda");
    h_proxy_sonda.join().expect("proxy sonda");

    let padrao = ClienteMtls::com_raizes_padrao(identidade(), opcoes)
        .expect("raizes padrao")
        .com_proxy_do_ambiente()
        .expect("env");
    assert!(format!("{padrao:?}").contains("ClienteMtls"));

    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("auditoria-p3-bootstrap");
    let _ = std::fs::remove_dir_all(&dir);
    let opcoes_bs = carimbar::bootstrap::Opcoes {
        cofre: Some(dir.join("cofre.db")),
        journal: Some(dir.join("journal.db")),
        ..carimbar::bootstrap::Opcoes::default()
    };
    let chaveiro = carimbar::vault::ChaveiroMemoria::novo();
    let env_bs = carimbar::bootstrap::AmbienteVars {
        carimbar_kek: Some(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned()
                .into(),
        ),
        ..carimbar::bootstrap::AmbienteVars::default()
    };
    let bs = carimbar::bootstrap::Bootstrap::novo(opcoes_bs, env_bs, &chaveiro);
    let _ = bs.inicializar().expect("init");
    let cnpj = Cnpj::parse("00000001000136").expect("cnpj");
    assert!(bs.criar_sonda_diagnostico(None, &cnpj, None).is_err());
}
