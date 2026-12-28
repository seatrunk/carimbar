//! Testes do certificado A1 com material sintético gerado em tempo de teste pelo
//! CLI `openssl`. Nenhum certificado ou chave é versionado.

use carimbar::cert::{CertificadoA1, ErroCertificado};
use carimbar::types::Cnpj;
use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SENHA: &str = "senha-sintetica-123";
const CNPJ_TITULAR: &str = "00000001000136";
const CNPJ_OUTRO: &str = "00000002000008";
const CNPJ_ALFANUMERICO: &str = "00000001000A40";

enum Chave {
    Rsa,
    Ec,
}

struct Opcoes<'a> {
    nome: &'a str,
    cnpj_no_san: Option<&'a str>,
    dias: u32,
    chave: Chave,
}

static SEQUENCIA_DIRETORIO: AtomicU64 = AtomicU64::new(0);

fn diretorio(nome: &str) -> PathBuf {
    let sequencia = SEQUENCIA_DIRETORIO.fetch_add(1, Ordering::Relaxed);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "a1-{nome}-{}-{unico}-{sequencia}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

fn openssl(args: &[&str], envs: &[(&str, &str)]) {
    let saida = Command::new("openssl")
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("openssl disponível no PATH");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

/// Gera um par chave/certificado sintético em `dir`, sem exportar.
fn gerar_par(dir: &Path, opcoes: &Opcoes<'_>) -> (PathBuf, PathBuf) {
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let dias = opcoes.dias.to_string();
    let mut args: Vec<String> = vec!["req", "-x509", "-nodes", "-sha256", "-days", &dias]
        .into_iter()
        .map(String::from)
        .collect();
    match opcoes.chave {
        Chave::Rsa => args.extend(["-newkey", "rsa:2048"].map(String::from)),
        Chave::Ec => args.extend(
            ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1"].map(String::from),
        ),
    }
    args.extend(
        [
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            cert.to_str().expect("utf-8"),
            "-subj",
            &format!("/CN=EMPRESA SINTETICA {}", opcoes.nome),
        ]
        .map(String::from),
    );
    if let Some(cnpj) = opcoes.cnpj_no_san {
        args.push("-addext".to_owned());
        args.push(format!(
            "subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj}"
        ));
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    openssl(&refs, &[]);
    (chave, cert)
}

fn exportar(dir: &Path, chave: &Path, cert: &Path) -> Vec<u8> {
    let pfx = dir.join("a1.p12");
    openssl(
        &[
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
            "-name",
            "a1",
        ],
        &[("CARIMBAR_SENHA_TESTE", SENHA)],
    );
    std::fs::read(pfx).expect("lê o PKCS#12 gerado")
}

/// Exporta o par em PKCS#12 com as cifras pedidas ao OpenSSL.
fn exportar_com_cifras(
    dir: &Path,
    chave: &Path,
    cert: &Path,
    nome: &str,
    cifras: &[&str],
) -> Vec<u8> {
    let pfx = dir.join(format!("{nome}.p12"));
    let mut args: Vec<String> = ["pkcs12", "-export"].map(String::from).to_vec();
    args.extend(cifras.iter().map(|cifra| String::from(*cifra)));
    args.extend(
        [
            "-in",
            cert.to_str().expect("utf-8"),
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-out",
            pfx.to_str().expect("utf-8"),
            "-passout",
            "env:CARIMBAR_SENHA_TESTE",
            "-name",
            "a1",
        ]
        .map(String::from),
    );
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    openssl(&refs, &[("CARIMBAR_SENHA_TESTE", SENHA)]);
    std::fs::read(pfx).expect("lê o PKCS#12 com as cifras pedidas")
}

fn oid_em_der(oid: &str) -> Vec<u8> {
    let arcos: Vec<u64> = oid
        .split('.')
        .map(|arco| arco.parse().expect("arco do OID"))
        .collect();
    let mut corpo = vec![u8::try_from(arcos[0] * 40 + arcos[1]).expect("primeiro arco do OID")];
    for arco in &arcos[2..] {
        let mut grupo = vec![u8::try_from(arco & 0x7f).expect("arco do OID")];
        let mut resto = arco >> 7;
        while resto > 0 {
            grupo.push(u8::try_from(resto & 0x7f).expect("arco do OID") | 0x80);
            resto >>= 7;
        }
        grupo.reverse();
        corpo.extend(grupo);
    }
    let mut der = vec![0x06, u8::try_from(corpo.len()).expect("tamanho do OID")];
    der.extend(corpo);
    der
}

fn usa_oid(pfx: &[u8], oid: &str) -> bool {
    let der = oid_em_der(oid);
    pfx.windows(der.len())
        .any(|janela| janela == der.as_slice())
}

/// PKCS#12 A1 sintético com CNPJ no SAN (chave RSA 2048).
fn a1(nome: &str, cnpj_no_san: Option<&str>, dias: u32) -> Vec<u8> {
    let dir = diretorio(nome);
    let (chave, cert) = gerar_par(
        &dir,
        &Opcoes {
            nome,
            cnpj_no_san,
            dias,
            chave: Chave::Rsa,
        },
    );
    exportar(&dir, &chave, &cert)
}

fn cnpj(texto: &str) -> Cnpj {
    Cnpj::parse(texto).expect("CNPJ sintético com DV válido")
}

fn agora() -> SystemTime {
    SystemTime::now()
}

#[test]
fn abre_a1_valido_e_vincula_titular_ao_cnpj() {
    let pfx = a1("valido", Some(CNPJ_TITULAR), 3650);
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre");
    assert_eq!(certificado.cnpj().as_str(), CNPJ_TITULAR);
    assert!(certificado.valido_ate() > agora());
    assert!(!certificado.certificado_der().is_empty());
}

#[test]
fn aceita_cnpj_alfanumerico_no_titular() {
    let pfx = a1("alfanumerico", Some(CNPJ_ALFANUMERICO), 3650);
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_ALFANUMERICO)).expect("abre");
    assert_eq!(certificado.cnpj().as_str(), CNPJ_ALFANUMERICO);
}

#[test]
fn senha_incorreta_e_recusada_sem_revelar_a_senha() {
    let pfx = a1("senha", Some(CNPJ_TITULAR), 3650);
    let erro =
        CertificadoA1::abrir(&pfx, "outra-senha", &cnpj(CNPJ_TITULAR)).expect_err("senha errada");
    assert_eq!(erro, ErroCertificado::SenhaIncorreta);
    assert!(!erro.to_string().contains("outra-senha"));
}

#[test]
fn arquivo_que_nao_e_pkcs12_e_recusado() {
    let erro = CertificadoA1::abrir(b"nao sou um pkcs12", SENHA, &cnpj(CNPJ_TITULAR))
        .expect_err("arquivo inválido");
    assert!(
        matches!(
            erro,
            ErroCertificado::ArquivoInvalido | ErroCertificado::SenhaIncorreta
        ),
        "{erro}"
    );
}

#[test]
fn pkcs12_truncado_e_recusado() {
    let pfx = a1("truncado", Some(CNPJ_TITULAR), 3650);
    let metade = &pfx[..pfx.len() / 2];
    assert!(CertificadoA1::abrir(metade, SENHA, &cnpj(CNPJ_TITULAR)).is_err());
}

#[test]
fn arquivo_acima_do_limite_e_recusado_sem_ler() {
    let grande = vec![0_u8; 1024 * 1024 + 1];
    let erro = CertificadoA1::abrir(&grande, SENHA, &cnpj(CNPJ_TITULAR)).expect_err("grande");
    assert!(
        matches!(erro, ErroCertificado::ArquivoGrande { .. }),
        "{erro}"
    );
}

#[test]
fn certificado_expirado_e_recusado() {
    let pfx = a1("expirado", Some(CNPJ_TITULAR), 1);
    let daqui_cinco_anos = agora() + Duration::from_secs(5 * 365 * 24 * 3600);
    let erro = CertificadoA1::abrir_em(&pfx, SENHA, &cnpj(CNPJ_TITULAR), daqui_cinco_anos)
        .expect_err("expirado");
    assert!(matches!(erro, ErroCertificado::Expirado(_)), "{erro}");
}

#[test]
fn certificado_ainda_nao_valido_e_recusado() {
    let pfx = a1("futuro", Some(CNPJ_TITULAR), 3650);
    let erro = CertificadoA1::abrir_em(
        &pfx,
        SENHA,
        &cnpj(CNPJ_TITULAR),
        UNIX_EPOCH + Duration::from_secs(1),
    )
    .expect_err("ainda não válido");
    assert!(matches!(erro, ErroCertificado::AindaNaoValido(_)), "{erro}");
}

#[test]
fn titular_de_outro_cnpj_e_recusado() {
    let pfx = a1("titular", Some(CNPJ_TITULAR), 3650);
    let erro = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_OUTRO)).expect_err("titular");
    assert_eq!(
        erro,
        ErroCertificado::TitularIncompativel {
            esperado: CNPJ_OUTRO.to_owned(),
            encontrado: CNPJ_TITULAR.to_owned(),
        }
    );
}

#[test]
fn certificado_sem_cnpj_do_titular_e_recusado() {
    let pfx = a1("sem-cnpj", None, 3650);
    let erro = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect_err("sem CNPJ");
    assert_eq!(erro, ErroCertificado::SemCnpjTitular);
}

#[test]
fn chave_de_um_par_com_certificado_de_outro_e_recusada() {
    let dir_a = diretorio("par-a");
    let dir_b = diretorio("par-b");
    let opcoes = |nome| Opcoes {
        nome,
        cnpj_no_san: Some(CNPJ_TITULAR),
        dias: 3650,
        chave: Chave::Rsa,
    };
    let (_, cert_a) = gerar_par(&dir_a, &opcoes("A"));
    let (chave_b, _) = gerar_par(&dir_b, &opcoes("B"));
    let pfx = exportar_com_chave_trocada(&dir_a, &cert_a, &chave_b);
    let erro = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect_err("par trocado");
    assert_eq!(erro, ErroCertificado::ChaveNaoCorresponde);
}

/// O OpenSSL recusa empacotar chave e certificado que não combinam; o writer do
/// `p12-keystore` não faz essa checagem e permite gerar o caso de teste.
fn exportar_com_chave_trocada(dir: &Path, cert: &Path, chave: &Path) -> Vec<u8> {
    let cert_der = dir.join("cert.der");
    let chave_der = dir.join("chave.der");
    openssl(
        &[
            "x509",
            "-in",
            cert.to_str().expect("utf-8"),
            "-outform",
            "DER",
            "-out",
            cert_der.to_str().expect("utf-8"),
        ],
        &[],
    );
    openssl(
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            chave.to_str().expect("utf-8"),
            "-outform",
            "DER",
            "-out",
            chave_der.to_str().expect("utf-8"),
        ],
        &[],
    );
    let certificado =
        p12_keystore::Certificate::from_der(&std::fs::read(cert_der).expect("lê cert"))
            .expect("certificado DER");
    let chave_privada =
        p12_keystore::PrivateKey::from_der(&std::fs::read(chave_der).expect("lê chave"))
            .expect("chave PKCS#8");
    let cadeia = p12_keystore::PrivateKeyChain::new(
        p12_keystore::LocalKeyId(vec![1, 2, 3, 4]),
        chave_privada,
        vec![certificado],
    );
    let mut armazem = p12_keystore::KeyStore::new();
    armazem.add_entry("a1", p12_keystore::KeyStoreEntry::PrivateKeyChain(cadeia));
    armazem.writer(SENHA).write().expect("escreve PKCS#12")
}

#[test]
fn cadeia_assinada_por_ca_inclui_a_ca_e_mantem_a_folha_primeiro() {
    let dir = diretorio("cadeia-ca");
    let ca_chave = dir.join("ca-chave.pem");
    let ca = dir.join("ca.pem");
    openssl(
        &[
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-newkey",
            "rsa:2048",
            "-keyout",
            ca_chave.to_str().expect("utf-8"),
            "-out",
            ca.to_str().expect("utf-8"),
            "-subj",
            "/CN=AC SINTETICA TESTE",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        &[],
    );

    let chave = dir.join("folha-chave.pem");
    let csr = dir.join("folha.csr");
    let folha = dir.join("folha.pem");
    let extensoes = dir.join("folha.ext");
    std::fs::write(
        &extensoes,
        format!(
            "subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ_TITULAR}\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature,nonRepudiation\n"
        ),
    )
    .expect("grava extensões");
    openssl(
        &[
            "req",
            "-new",
            "-nodes",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            csr.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA CADEIA",
        ],
        &[],
    );
    openssl(
        &[
            "x509",
            "-req",
            "-sha256",
            "-days",
            "3650",
            "-in",
            csr.to_str().expect("utf-8"),
            "-CA",
            ca.to_str().expect("utf-8"),
            "-CAkey",
            ca_chave.to_str().expect("utf-8"),
            "-CAcreateserial",
            "-extfile",
            extensoes.to_str().expect("utf-8"),
            "-out",
            folha.to_str().expect("utf-8"),
        ],
        &[],
    );

    let pfx = dir.join("cadeia.p12");
    openssl(
        &[
            "pkcs12",
            "-export",
            "-in",
            folha.to_str().expect("utf-8"),
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-certfile",
            ca.to_str().expect("utf-8"),
            "-out",
            pfx.to_str().expect("utf-8"),
            "-passout",
            "env:CARIMBAR_SENHA_TESTE",
        ],
        &[("CARIMBAR_SENHA_TESTE", SENHA)],
    );
    let pfx = std::fs::read(pfx).expect("lê PKCS#12");

    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre");
    assert_eq!(certificado.cadeia_der().len(), 2);
    assert_eq!(
        certificado.certificado_der(),
        der_do_pem(&dir, &folha).as_slice()
    );
    assert_eq!(certificado.cadeia_der()[1], der_do_pem(&dir, &ca));
}

fn der_do_pem(dir: &Path, pem: &Path) -> Vec<u8> {
    let saida = dir.join(format!(
        "{}.der",
        pem.file_stem().and_then(|s| s.to_str()).unwrap_or("cert")
    ));
    openssl(
        &[
            "x509",
            "-in",
            pem.to_str().expect("utf-8"),
            "-outform",
            "DER",
            "-out",
            saida.to_str().expect("utf-8"),
        ],
        &[],
    );
    std::fs::read(saida).expect("lê DER")
}

#[test]
fn chave_ec_e_recusada_com_o_algoritmo_informado() {
    let dir = diretorio("ec");
    let (chave, cert) = gerar_par(
        &dir,
        &Opcoes {
            nome: "EC",
            cnpj_no_san: Some(CNPJ_TITULAR),
            dias: 3650,
            chave: Chave::Ec,
        },
    );
    let pfx = exportar(&dir, &chave, &cert);
    let erro = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect_err("EC");
    assert!(
        matches!(erro, ErroCertificado::ChaveNaoSuportada(_)),
        "{erro}"
    );
}

#[test]
fn assinatura_rsa_sha256_verifica_com_a_chave_publica_do_certificado() {
    let pfx = a1("assina", Some(CNPJ_TITULAR), 3650);
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre");
    let mensagem = b"<SignedInfo>sintetico</SignedInfo>";
    let assinatura = certificado.assinar_rsa_sha256(mensagem).expect("assina");

    let chave_publica = chave_publica_do_certificado(certificado.certificado_der());
    UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &chave_publica)
        .verify(mensagem, &assinatura)
        .expect("assinatura válida");
    assert!(
        UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, &chave_publica)
            .verify(b"outra mensagem", &assinatura)
            .is_err()
    );
}

#[test]
fn identidade_tls_expoe_cadeia_e_chave_sem_copia_no_debug() {
    let pfx = a1("identidade", Some(CNPJ_TITULAR), 3650);
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre");
    let identidade = certificado.identidade_tls();
    assert_eq!(identidade.cadeia_der()[0], certificado.certificado_der());
    let chave = identidade.chave_pkcs8_der();
    assert!(!chave.is_empty());

    let debug = format!("{certificado:?} {identidade:?}");
    assert!(debug.contains("<oculta>"));
    assert!(!debug.contains(&hex(&chave[..16])));
    assert!(!debug.contains(SENHA));
}

#[test]
fn erros_nao_contem_senha_nem_chave() {
    let pfx = a1("erros", Some(CNPJ_TITULAR), 3650);
    let erro = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_OUTRO)).expect_err("titular");
    assert!(!erro.to_string().contains(SENHA));
    assert!(!format!("{erro:?}").contains(SENHA));
}

fn chave_publica_do_certificado(der: &[u8]) -> Vec<u8> {
    use x509_parser::prelude::FromDer;
    let (_, cert) = x509_parser::certificate::X509Certificate::from_der(der).expect("certificado");
    cert.public_key().subject_public_key.data.to_vec()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Par sintético exportado com as cifras pedidas, pronto para a importação.
fn a1_com_cifras(nome: &str, cifras: &[&str]) -> (Vec<u8>, PathBuf, PathBuf) {
    let dir = diretorio(nome);
    let (chave, cert) = gerar_par(
        &dir,
        &Opcoes {
            nome,
            cnpj_no_san: Some(CNPJ_TITULAR),
            dias: 3650,
            chave: Chave::Rsa,
        },
    );
    let pfx = exportar_com_cifras(&dir, &chave, &cert, nome, cifras);
    (pfx, dir, cert)
}

#[test]
fn pfx_legado_com_rc2_40_importa_e_abre() {
    let (pfx, dir, cert) = a1_com_cifras("rc2-40", &["-legacy"]);
    assert!(
        usa_oid(&pfx, "1.2.840.113549.1.12.1.6"),
        "o PFX gerado não usa RC2-40"
    );
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre RC2-40");
    assert_eq!(certificado.cnpj().as_str(), CNPJ_TITULAR);
    assert_eq!(
        certificado.certificado_der(),
        der_do_pem(&dir, &cert).as_slice()
    );
}

#[test]
fn pfx_legado_com_rc2_40_e_senha_incorreta_e_recusado() {
    let (pfx, _, _) = a1_com_cifras("rc2-40-senha", &["-legacy"]);
    let erro = CertificadoA1::abrir(&pfx, "outra-senha", &cnpj(CNPJ_TITULAR)).expect_err("senha");
    assert_eq!(erro, ErroCertificado::SenhaIncorreta);
}

#[test]
fn pfx_com_3des_importa_e_abre() {
    let (pfx, dir, cert) = a1_com_cifras(
        "3des",
        &["-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES"],
    );
    assert!(
        usa_oid(&pfx, "1.2.840.113549.1.12.1.3"),
        "o PFX gerado não usa 3DES"
    );
    assert!(
        !usa_oid(&pfx, "1.2.840.113549.1.12.1.6"),
        "o PFX gerado não deveria usar RC2-40"
    );
    let certificado = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre 3DES");
    assert_eq!(certificado.cnpj().as_str(), CNPJ_TITULAR);
    assert_eq!(
        certificado.certificado_der(),
        der_do_pem(&dir, &cert).as_slice()
    );
}

#[test]
fn pfx_com_rc2_128_falha_com_o_comando_de_conversao() {
    let (pfx, _, _) = a1_com_cifras(
        "rc2-128",
        &[
            "-legacy",
            "-certpbe",
            "PBE-SHA1-RC2-128",
            "-keypbe",
            "PBE-SHA1-RC2-128",
        ],
    );
    assert!(
        usa_oid(&pfx, "1.2.840.113549.1.12.1.5"),
        "o PFX gerado não usa RC2-128"
    );
    let erro = CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect_err("RC2-128");
    assert_eq!(erro, ErroCertificado::AlgoritmoNaoSuportado);
    assert!(erro.to_string().contains("openssl pkcs12"), "{erro}");
}

fn adulterar_mac(pfx: &[u8]) -> Vec<u8> {
    let mut adulterado = pfx.to_vec();
    let ultimo = adulterado.last_mut().expect("PKCS#12 não vazio");
    *ultimo ^= 0x01;
    adulterado
}

#[test]
fn pfx_legado_com_rc2_40_e_mac_adulterado_e_recusado() {
    let (pfx, _, _) = a1_com_cifras("rc2-40-mac-adulterado", &["-legacy"]);
    let erro = CertificadoA1::abrir(&adulterar_mac(&pfx), SENHA, &cnpj(CNPJ_TITULAR))
        .expect_err("MAC adulterado");
    assert_eq!(erro, ErroCertificado::SenhaIncorreta);
}

#[test]
fn pfx_legado_com_rc2_40_e_mac_sha256_importa_e_recusa_adulteracao() {
    let (pfx, dir, cert) = a1_com_cifras(
        "rc2-40-mac-sha256",
        &[
            "-legacy",
            "-certpbe",
            "PBE-SHA1-RC2-40",
            "-keypbe",
            "PBE-SHA1-3DES",
            "-macalg",
            "sha256",
        ],
    );
    assert!(
        usa_oid(&pfx, "1.2.840.113549.1.12.1.6"),
        "o PFX gerado não usa RC2-40"
    );
    assert!(
        usa_oid(&pfx, "2.16.840.1.101.3.4.2.1"),
        "o PFX gerado não usa MAC SHA-256"
    );
    let certificado =
        CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre RC2-40 com SHA-256");
    assert_eq!(
        certificado.certificado_der(),
        der_do_pem(&dir, &cert).as_slice()
    );
    let erro = CertificadoA1::abrir(&pfx, "outra-senha", &cnpj(CNPJ_TITULAR))
        .expect_err("senha incorreta");
    assert_eq!(erro, ErroCertificado::SenhaIncorreta);
    let erro = CertificadoA1::abrir(&adulterar_mac(&pfx), SENHA, &cnpj(CNPJ_TITULAR))
        .expect_err("MAC adulterado");
    assert_eq!(erro, ErroCertificado::SenhaIncorreta);
}

#[test]
fn pfx_com_chave_rc2_40_importa_e_recusa_senha_incorreta() {
    let (pfx, dir, cert) = a1_com_cifras(
        "keybag-rc2-40",
        &[
            "-legacy",
            "-certpbe",
            "PBE-SHA1-3DES",
            "-keypbe",
            "PBE-SHA1-RC2-40",
        ],
    );
    assert!(
        usa_oid(&pfx, "1.2.840.113549.1.12.1.6"),
        "o PFX gerado não usa RC2-40"
    );
    let certificado =
        CertificadoA1::abrir(&pfx, SENHA, &cnpj(CNPJ_TITULAR)).expect("abre chave RC2-40");
    assert_eq!(
        certificado.certificado_der(),
        der_do_pem(&dir, &cert).as_slice()
    );
    let erro = CertificadoA1::abrir(&pfx, "outra-senha", &cnpj(CNPJ_TITULAR))
        .expect_err("senha incorreta");
    assert_eq!(erro, ErroCertificado::SenhaIncorreta);
}

#[cfg(feature = "vault")]
#[test]
fn cofre_importa_rc2_40_e_3des_e_recusa_rc2_128() {
    use carimbar::vault::{ChaveMestra, Cofre, ErroCofre};
    let (pfx_rc2_40, _, _) = a1_com_cifras("cofre-rc2-40", &["-legacy"]);
    let (pfx_3des, _, _) = a1_com_cifras(
        "cofre-3des",
        &["-certpbe", "PBE-SHA1-3DES", "-keypbe", "PBE-SHA1-3DES"],
    );
    let (pfx_rc2_128, _, _) = a1_com_cifras(
        "cofre-rc2-128",
        &[
            "-legacy",
            "-certpbe",
            "PBE-SHA1-RC2-128",
            "-keypbe",
            "PBE-SHA1-RC2-128",
        ],
    );
    let dir = diretorio("cofre-certificados");
    let caminho = dir.join("cofre.db");
    let empresa = cnpj(CNPJ_TITULAR);
    {
        let mut cofre =
            Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes([7_u8; 32]))).expect("cria");
        cofre
            .importar(&empresa, "rc2-40", &pfx_rc2_40, SENHA)
            .expect("importa RC2-40");
        cofre
            .importar(&empresa, "3des", &pfx_3des, SENHA)
            .expect("importa 3DES");
        let erro = cofre
            .importar(&empresa, "rc2-128", &pfx_rc2_128, SENHA)
            .expect_err("recusa RC2-128");
        assert!(
            matches!(
                &erro,
                ErroCofre::Certificado(ErroCertificado::AlgoritmoNaoSuportado)
            ),
            "{erro}"
        );
        assert!(erro.to_string().contains("openssl pkcs12"), "{erro}");
    }
    let cofre =
        Cofre::abrir(&caminho, Box::new(ChaveMestra::de_bytes([7_u8; 32]))).expect("reabre cofre");
    assert_eq!(
        cofre
            .certificado(&empresa, "rc2-40")
            .expect("lê RC2-40")
            .cnpj(),
        &empresa
    );
    assert_eq!(
        cofre.certificado(&empresa, "3des").expect("lê 3DES").cnpj(),
        &empresa
    );
}

#[test]
fn aceita_cnpj_em_octet_string_icp_brasil() {
    let dir = diretorio("octet-string");
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx_path = dir.join("a1.p12");
    openssl(
        &[
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "365",
            "-newkey",
            "rsa:2048",
            "-keyout",
            chave.to_str().expect("utf-8"),
            "-out",
            cert.to_str().expect("utf-8"),
            "-subj",
            "/CN=EMPRESA SINTETICA OCTET",
            "-addext",
            &format!("subjectAltName=otherName:2.16.76.1.3.3;OCTETSTRING:{CNPJ_TITULAR}"),
        ],
        &[],
    );
    openssl(
        &[
            "pkcs12",
            "-export",
            "-inkey",
            chave.to_str().expect("utf-8"),
            "-in",
            cert.to_str().expect("utf-8"),
            "-out",
            pfx_path.to_str().expect("utf-8"),
            "-passout",
            "env:SENHA_PFX",
        ],
        &[("SENHA_PFX", SENHA)],
    );
    let pfx = std::fs::read(&pfx_path).expect("lê PFX");
    let empresa = cnpj(CNPJ_TITULAR);
    let a1 = CertificadoA1::abrir(&pfx, SENHA, &empresa).expect("aceita OCTET STRING ICP-Brasil");
    assert_eq!(a1.cnpj(), &empresa);
}
