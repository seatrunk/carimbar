//! Testes de certificados A1 da mesma raiz de CNPJ para matriz e filiais.
//!
//! Todo material é sintético e gerado pelo CLI `openssl` em tempo de teste.

#![cfg(feature = "fachada")]

#[cfg(feature = "nfe-sha1")]
use carimbar::ResultadoNfe;
use carimbar::cert::{CertificadoA1, ErroCertificado};
use carimbar::diagnostico::{
    CHAVE_ADN, CHAVE_AMBIENTE, CHAVE_CERTIFICADO, CHAVE_COFRE, CHAVE_CONVENIO, CHAVE_PERFIL,
    CHAVE_SEFIN, Diagnostico, StatusVerificacao,
};
#[cfg(feature = "nfe-sha1")]
use carimbar::endpoints::Uf;
#[cfg(feature = "nfe-sha1")]
use carimbar::nfe::{
    Destinatario, Emitente, Endereco, IbsCbsItem, Item, NotaFiscal, Pagamento, TotalIbsCbs,
};
use carimbar::nfse::{
    ChaveNfse, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, ErroFiscal, Executor,
    InscricaoFederal, LocalPrestacao, NumeroDps, Prestador, RegimeTributario, SerieDps, Servico,
    TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores,
    comprimir_b64, descomprimir_b64,
};
use carimbar::transport::{ErroEnvio, Requisicao, Resposta};
#[cfg(feature = "nfe-sha1")]
use carimbar::types::Decimal;
use carimbar::types::{Cnpj, ConfirmacaoProducao, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre, ErroCofre};
use carimbar::xml::Documento;
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, Journal, KillSwitchFixo, ResultadoNfse, TipoOperacao,
};
use std::collections::VecDeque;
#[cfg(feature = "nfe-sha1")]
use std::str::FromStr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const SENHA: &str = "senha-sintetica-123";
const CNPJ_MATRIZ: &str = "00000001000136";
const CNPJ_FILIAL: &str = "00000001000217";
const CNPJ_FILIAL_ALFA: &str = "00000001000A40";
const CNPJ_OUTRA_RAIZ: &str = "00000002000180";
const CNPJ_SAN_INVALIDO: &str = "00000001000218";

static SEQUENCIA: AtomicU64 = AtomicU64::new(0);

fn diretorio(nome: &str) -> std::path::PathBuf {
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::Relaxed);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "certificado-mesma-raiz-{nome}-{}-{unico}-{sequencia}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

fn openssl(args: &[&str]) {
    let saida = std::process::Command::new("openssl")
        .args(args)
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .output()
        .expect("openssl disponível no PATH");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn gerar_par(
    dir: &std::path::Path,
    nome: &str,
    cnpj_san: Option<&str>,
) -> (std::path::PathBuf, std::path::PathBuf) {
    let chave = dir.join(format!("{nome}-chave.pem"));
    let cert = dir.join(format!("{nome}-cert.pem"));
    let subj = format!("/CN=EMPRESA SINTETICA {nome}");
    let mut args: Vec<String> = vec![
        "req",
        "-x509",
        "-nodes",
        "-sha256",
        "-days",
        "3650",
        "-newkey",
        "rsa:2048",
        "-keyout",
        chave.to_str().expect("utf-8"),
        "-out",
        cert.to_str().expect("utf-8"),
        "-subj",
        &subj,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if let Some(cnpj_san) = cnpj_san {
        args.push("-addext".to_owned());
        args.push(format!(
            "subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj_san}"
        ));
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    openssl(&refs);
    (chave, cert)
}

fn exportar_pfx(
    dir: &std::path::Path,
    chave: &std::path::Path,
    cert: &std::path::Path,
    nome: &str,
) -> Vec<u8> {
    let pfx = dir.join(format!("{nome}.p12"));
    openssl(&[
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
    ]);
    std::fs::read(pfx).expect("lê PKCS#12 gerado")
}

fn pfx_valido(nome: &str, cnpj_san: Option<&str>) -> Vec<u8> {
    let dir = diretorio(nome);
    let (chave, cert) = gerar_par(&dir, "a1", cnpj_san);
    exportar_pfx(&dir, &chave, &cert, "a1")
}

fn pfx_expirado(nome: &str, cnpj_san: &str) -> Vec<u8> {
    let dir = diretorio(nome);
    let chave = dir.join("chave-exp.key");
    let csr = dir.join("cert-exp.csr");
    let cert = dir.join("cert-exp.pem");
    let pfx = dir.join("a1-exp.p12");
    let ca_chave = dir.join("ca-exp.key");
    let ca_cert = dir.join("ca-exp.pem");
    let config = dir.join("ca-exp.cnf");
    let index = dir.join("index-exp.txt");
    let serial = dir.join("serial-exp");
    openssl(&[
        "genpkey",
        "-algorithm",
        "RSA",
        "-pkeyopt",
        "rsa_keygen_bits:2048",
        "-out",
        chave.to_str().expect("utf-8"),
    ]);
    openssl(&[
        "req",
        "-new",
        "-key",
        chave.to_str().expect("utf-8"),
        "-out",
        csr.to_str().expect("utf-8"),
        "-subj",
        "/CN=EMPRESA SINTETICA EXPIRADA",
        "-addext",
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj_san}"),
    ]);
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
        ca_chave.to_str().expect("utf-8"),
        "-out",
        ca_cert.to_str().expect("utf-8"),
        "-subj",
        "/CN=CA SINTETICA EXPIRADA",
    ]);
    std::fs::write(&index, "").expect("index da CA");
    std::fs::write(&serial, "01\n").expect("serial da CA");
    std::fs::write(
        &config,
        format!(
            concat!(
                "[ca]\n",
                "default_ca = CA\n",
                "[CA]\n",
                "database = {}\n",
                "new_certs_dir = {}\n",
                "serial = {}\n",
                "private_key = {}\n",
                "certificate = {}\n",
                "default_md = sha256\n",
                "policy = policy_any\n",
                "x509_extensions = ext\n",
                "[policy_any]\n",
                "commonName = supplied\n",
                "[ext]\n",
                "basicConstraints = CA:FALSE\n",
                "keyUsage = critical,digitalSignature,keyEncipherment\n",
                "subjectAltName = otherName:2.16.76.1.3.3;UTF8:{}\n"
            ),
            index.to_str().expect("utf-8"),
            dir.to_str().expect("utf-8"),
            serial.to_str().expect("utf-8"),
            ca_chave.to_str().expect("utf-8"),
            ca_cert.to_str().expect("utf-8"),
            cnpj_san
        ),
    )
    .expect("config da CA");
    openssl(&[
        "ca",
        "-batch",
        "-notext",
        "-config",
        config.to_str().expect("utf-8"),
        "-in",
        csr.to_str().expect("utf-8"),
        "-out",
        cert.to_str().expect("utf-8"),
        "-startdate",
        "20200101000000Z",
        "-enddate",
        "20200201000000Z",
        "-md",
        "sha256",
    ]);
    openssl(&[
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
    ]);
    std::fs::read(pfx).expect("lê PKCS#12 expirado")
}

fn pfx_com_chave_trocada(nome: &str, cnpj_san: &str) -> Vec<u8> {
    let dir_a = diretorio(nome);
    let dir_b = diretorio(&format!("{nome}-outra"));
    let (_, cert_a) = gerar_par(&dir_a, "a", Some(cnpj_san));
    let (chave_b, _) = gerar_par(&dir_b, "b", Some(cnpj_san));
    let cert_der = dir_a.join("cert.der");
    let chave_der = dir_a.join("chave.der");
    openssl(&[
        "x509",
        "-in",
        cert_a.to_str().expect("utf-8"),
        "-outform",
        "DER",
        "-out",
        cert_der.to_str().expect("utf-8"),
    ]);
    openssl(&[
        "pkcs8",
        "-topk8",
        "-nocrypt",
        "-in",
        chave_b.to_str().expect("utf-8"),
        "-outform",
        "DER",
        "-out",
        chave_der.to_str().expect("utf-8"),
    ]);
    let certificado =
        p12_keystore::Certificate::from_der(&std::fs::read(&cert_der).expect("lê certificado DER"))
            .expect("certificado DER");
    let chave_privada =
        p12_keystore::PrivateKey::from_der(&std::fs::read(&chave_der).expect("lê chave DER"))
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

fn cnpj(texto: &str) -> Cnpj {
    Cnpj::parse(texto).expect("CNPJ sintético com DV válido")
}

fn resposta(status: u16, corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: corpo.into(),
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
            .expect("resposta simulada disponível"))
    }
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new("3550308").expect("município")
}

fn dps_filial(numero: u64) -> Dps {
    Dps {
        ambiente: TpAmb::Homologacao,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(numero).expect("número"),
        d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
        tp_emit: TipoEmitente::Prestador,
        c_motivo_emis_ti: None,
        ch_nfse_rej: None,
        c_loc_emi: municipio(),
        substituicao: None,
        prestador: Prestador {
            inscricao: InscricaoFederal::parse(CNPJ_FILIAL).expect("CNPJ da filial"),
            inscricao_municipal: None,
            nome: Some("Empresa Sintetica Filial".to_owned()),
            email: None,
            regime: RegimeTributario::mei(),
        },
        tomador: None,
        intermediario: None,
        servico: Servico {
            local_prestacao: LocalPrestacao::Municipio(municipio()),
            codigo_tributacao_nacional: "010101".to_owned(),
            codigo_tributacao_municipal: None,
            codigo_nbs: None,
            codigo_interno: None,
            descricao: "Servico sintetico".to_owned(),
            informacoes_complementares: None,
        },
        valores: Valores {
            valor_recebido: None,
            valor_servico: "10.00".parse::<Dinheiro>().expect("valor"),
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

fn chave_filial() -> ChaveNfse {
    ChaveNfse::parse(
        &format!("355030{}{}", CNPJ_FILIAL, "0".repeat(30)),
        TpAmb::Homologacao,
    )
    .expect("chave da filial")
}

fn nfse_autorizada_filial() -> String {
    format!(
        concat!(
            r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">"#,
            r#"<infNFSe Id="NFS35503080000000010001360000000000000000000000000">"#,
            r#"<xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao>"#,
            r#"<nNFSe>123</nNFSe><cStat>100</cStat>"#,
            r#"<dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe>"#,
            r#"<emit><CNPJ>{}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica Filial</xNome>"#,
            r#"<enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro>"#,
            r#"<cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit>"#,
            r#"<valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic>"#,
            r#"<vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores>"#,
            r#"<DPS versao="1.01"><infDPS Id="DPS355030810000000100013600001000000000000001">"#,
            r#"<tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac>"#,
            r#"<xDescServ>Servico sintetico</xDescServ></cServ></serv>"#,
            r#"<valores><vServPrest><vServ>10.00</vServ></vServPrest>"#,
            r#"<trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores>"#,
            r#"</infDPS></DPS></infNFSe></NFSe>"#
        ),
        CNPJ_FILIAL
    )
}

fn resposta_autorizacao_nfse(id: &str, chave: &ChaveNfse, xml: &str) -> Resposta {
    let corpo = serde_json::json!({
        "idDps": id,
        "chaveAcesso": chave.as_str(),
        "nfseXmlGZipB64": comprimir_b64(xml).expect("comprime NFS-e"),
        "dataHoraProcessamento": "2026-11-09T10:00:01-03:00",
        "alertas": []
    })
    .to_string()
    .into_bytes();
    resposta(201, corpo)
}

fn resposta_rejeicao_nfse(codigo: &str, descricao: &str) -> Resposta {
    let corpo = serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-09T10:00:01-03:00",
        "erros": [{
            "codigo": codigo,
            "descricao": descricao
        }]
    })
    .to_string()
    .into_bytes();
    resposta(422, corpo)
}

#[test]
fn a1_abre_matriz_e_filiais_da_mesma_raiz_e_devolve_titular_real() {
    let pfx_matriz = pfx_valido("a1-matriz", Some(CNPJ_MATRIZ));
    let pfx_filial = pfx_valido("a1-filial", Some(CNPJ_FILIAL));
    let pfx_alfa = pfx_valido("a1-alfa", Some(CNPJ_FILIAL_ALFA));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let alfa = cnpj(CNPJ_FILIAL_ALFA);
    for (pfx, titular, solicitado) in [
        (&pfx_matriz, &matriz, &matriz),
        (&pfx_matriz, &matriz, &filial),
        (&pfx_filial, &filial, &matriz),
        (&pfx_filial, &filial, &alfa),
        (&pfx_alfa, &alfa, &filial),
    ] {
        let certificado =
            CertificadoA1::abrir(pfx, SENHA, solicitado).expect("abre A1 de titular da mesma raiz");
        assert_eq!(certificado.cnpj(), titular);
    }
}

#[test]
fn a1_aceita_filial_na_matriz_e_recusa_raiz_diferente_e_san_ausente() {
    let pfx_filial = pfx_valido("a1-filial-raiz", Some(CNPJ_FILIAL));
    let pfx_sem_san = pfx_valido("a1-sem-san", None);
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let outra = cnpj(CNPJ_OUTRA_RAIZ);
    let certificado = CertificadoA1::abrir(&pfx_filial, SENHA, &matriz)
        .expect("filial abre na matriz da mesma raiz");
    assert_eq!(certificado.cnpj(), &filial);
    let erro = CertificadoA1::abrir(&pfx_filial, SENHA, &outra).expect_err("raiz diferente");
    assert_eq!(
        erro,
        ErroCertificado::TitularIncompativel {
            esperado: CNPJ_OUTRA_RAIZ.to_owned(),
            encontrado: CNPJ_FILIAL.to_owned(),
        }
    );
    let erro = CertificadoA1::abrir(&pfx_sem_san, SENHA, &filial).expect_err("sem SAN");
    assert_eq!(erro, ErroCertificado::SemCnpjTitular);
    let erro = CertificadoA1::abrir_para_diagnostico(&pfx_sem_san, SENHA)
        .expect_err("sem SAN no diagnóstico");
    assert_eq!(erro, ErroCertificado::SemCnpjTitular);
}

#[test]
fn a1_valida_cnpj_completo_do_titular_antes_da_raiz_e_recusa_digito_invalido() {
    let pfx_filial = pfx_valido("a1-filial-dv", Some(CNPJ_FILIAL));
    let pfx_invalido = pfx_valido("a1-san-dv-invalido", Some(CNPJ_SAN_INVALIDO));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let certificado = CertificadoA1::abrir(&pfx_filial, SENHA, &matriz)
        .expect("filial valida na matriz da mesma raiz");
    assert_eq!(certificado.cnpj(), &filial);
    let erro = CertificadoA1::abrir(&pfx_invalido, SENHA, &filial)
        .expect_err("DV inválido no SAN da própria filial");
    assert_eq!(erro, ErroCertificado::CertificadoInvalido);
    let erro = CertificadoA1::abrir(&pfx_invalido, SENHA, &matriz)
        .expect_err("DV inválido no SAN da mesma raiz da matriz");
    assert_eq!(erro, ErroCertificado::CertificadoInvalido);
    let erro = CertificadoA1::abrir_para_diagnostico(&pfx_invalido, SENHA)
        .expect_err("DV inválido no diagnóstico");
    assert_eq!(erro, ErroCertificado::CertificadoInvalido);
    let diagnostico =
        CertificadoA1::abrir_para_diagnostico(&pfx_filial, SENHA).expect("diagnóstico filial");
    assert_eq!(diagnostico.cnpj(), &filial);
}

#[test]
fn a1_filial_expirado_e_ainda_nao_valido_sao_recusados_pela_validade() {
    let pfx_filial_valido = pfx_valido("a1-filial-validade", Some(CNPJ_FILIAL));
    let pfx_filial_expirado = pfx_expirado("a1-filial-expirado", CNPJ_FILIAL);
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let certificado = CertificadoA1::abrir(&pfx_filial_valido, SENHA, &matriz)
        .expect("filial válida abre na matriz da mesma raiz");
    assert_eq!(certificado.cnpj(), &filial);
    let inicio = certificado.valido_desde();
    let fim = certificado.valido_ate();
    for empresa in [&filial, &matriz] {
        let no_inicio = CertificadoA1::abrir_em(&pfx_filial_valido, SENHA, empresa, inicio)
            .expect("início da validade é inclusivo");
        assert_eq!(no_inicio.cnpj(), &filial);
        let no_fim = CertificadoA1::abrir_em(&pfx_filial_valido, SENHA, empresa, fim)
            .expect("fim da validade é inclusivo");
        assert_eq!(no_fim.cnpj(), &filial);
        let erro = CertificadoA1::abrir(&pfx_filial_expirado, SENHA, empresa)
            .expect_err("certificado expirado da filial");
        assert!(matches!(erro, ErroCertificado::Expirado(_)), "{erro}");
    }
    let futuro = UNIX_EPOCH + Duration::from_secs(1);
    for empresa in [&filial, &matriz] {
        let erro = CertificadoA1::abrir_em(&pfx_filial_valido, SENHA, empresa, futuro)
            .expect_err("certificado da filial ainda não válido");
        assert!(matches!(erro, ErroCertificado::AindaNaoValido(_)), "{erro}");
    }
}

#[test]
fn a1_filial_com_chave_incompativel_e_recusado() {
    let pfx_bom = pfx_valido("a1-filial-chave-boa", Some(CNPJ_FILIAL));
    let pfx_trocado = pfx_com_chave_trocada("a1-filial-chave-trocada", CNPJ_FILIAL);
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let certificado = CertificadoA1::abrir(&pfx_bom, SENHA, &matriz)
        .expect("filial válida abre na matriz da mesma raiz");
    assert_eq!(certificado.cnpj(), &filial);
    for empresa in [&filial, &matriz] {
        let erro = CertificadoA1::abrir(&pfx_trocado, SENHA, empresa)
            .expect_err("chave incompatível com o certificado da filial");
        assert_eq!(erro, ErroCertificado::ChaveNaoCorresponde);
    }
    let erro = CertificadoA1::abrir_para_diagnostico(&pfx_trocado, SENHA)
        .expect_err("chave incompatível no diagnóstico");
    assert_eq!(erro, ErroCertificado::ChaveNaoCorresponde);
}

#[test]
fn cofre_importa_filial_para_matriz_e_duas_filiais_com_registros_isolados() {
    let pfx_matriz = pfx_valido("cofre-matriz", Some(CNPJ_MATRIZ));
    let pfx_filial = pfx_valido("cofre-filial", Some(CNPJ_FILIAL));
    let pfx_alfa = pfx_valido("cofre-alfa", Some(CNPJ_FILIAL_ALFA));
    let pfx_outra = pfx_valido("cofre-outra", Some(CNPJ_OUTRA_RAIZ));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let alfa = cnpj(CNPJ_FILIAL_ALFA);
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([11_u8; 32]))).expect("cofre");
    let meta = cofre
        .importar(&filial, "da-matriz", &pfx_matriz, SENHA)
        .expect("importa certificado da matriz na filial");
    assert_eq!(meta.empresa, filial);
    assert_eq!(meta.titular, matriz);
    let meta = cofre
        .importar(&matriz, "da-filial", &pfx_filial, SENHA)
        .expect("importa certificado da filial na matriz");
    assert_eq!(meta.empresa, matriz);
    assert_eq!(meta.titular, filial);
    let meta = cofre
        .importar(&matriz, "da-alfa", &pfx_alfa, SENHA)
        .expect("importa certificado da segunda filial na matriz");
    assert_eq!(meta.empresa, matriz);
    assert_eq!(meta.titular, alfa);
    let metas_filial = cofre.listar(&filial).expect("lista filial");
    assert_eq!(metas_filial.len(), 1);
    assert_eq!(metas_filial[0].id, "da-matriz");
    assert_eq!(metas_filial[0].titular, matriz);
    let metas_matriz = cofre.listar(&matriz).expect("lista matriz");
    assert_eq!(
        metas_matriz
            .iter()
            .map(|meta| meta.id.as_str())
            .collect::<Vec<_>>(),
        vec!["da-alfa", "da-filial"]
    );
    assert_eq!(
        cofre
            .certificado(&filial, "da-matriz")
            .expect("abre matriz na filial")
            .cnpj(),
        &matriz
    );
    assert_eq!(
        cofre
            .certificado(&matriz, "da-filial")
            .expect("abre filial na matriz")
            .cnpj(),
        &filial
    );
    assert!(matches!(
        cofre.certificado(&filial, "da-filial"),
        Err(ErroCofre::CertificadoNaoEncontrado)
    ));
    assert!(matches!(
        cofre.certificado(&matriz, "da-matriz"),
        Err(ErroCofre::CertificadoNaoEncontrado)
    ));
    let erro = cofre
        .importar(&filial, "outra-raiz", &pfx_outra, SENHA)
        .expect_err("raiz diferente não é importada");
    assert!(
        matches!(
            erro,
            ErroCofre::Certificado(ErroCertificado::TitularIncompativel { .. })
        ),
        "{erro}"
    );
    assert_eq!(cofre.listar(&filial).expect("lista").len(), 1);
}

#[test]
fn diagnostico_com_filial_mostra_titular_real_e_empresa_e_recusa_outra_raiz() {
    let pfx_matriz = pfx_valido("diag-matriz", Some(CNPJ_MATRIZ));
    let pfx_outra = pfx_valido("diag-outra", Some(CNPJ_OUTRA_RAIZ));
    let filial = cnpj(CNPJ_FILIAL);
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([12_u8; 32]))).expect("cofre");
    cofre
        .importar_para_diagnostico(&filial, "matriz", &pfx_matriz, SENHA)
        .expect("importa matriz na filial para diagnóstico");
    cofre
        .importar_para_diagnostico(&filial, "outra", &pfx_outra, SENHA)
        .expect("importa outra raiz na filial para diagnóstico");
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(filial, TpAmb::Homologacao, &kill, SystemTime::now());
    diagnostico.cofre = Some(&cofre);
    diagnostico.certificado = Some("matriz");
    let relatorio = diagnostico.executar();
    assert_eq!(
        relatorio
            .verificacoes
            .iter()
            .map(|item| item.chave)
            .collect::<Vec<_>>(),
        vec![
            CHAVE_COFRE,
            CHAVE_PERFIL,
            CHAVE_CERTIFICADO,
            CHAVE_AMBIENTE,
            CHAVE_CONVENIO,
            CHAVE_SEFIN,
            CHAVE_ADN,
        ]
    );
    let item = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("item do certificado");
    assert_eq!(item.status, StatusVerificacao::Ok, "{item:?}");
    assert!(item.detalhe.contains(CNPJ_MATRIZ), "{}", item.detalhe);
    assert!(item.detalhe.contains(CNPJ_FILIAL), "{}", item.detalhe);
    diagnostico.certificado = Some("outra");
    let relatorio = diagnostico.executar();
    let item = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("item do certificado");
    assert_eq!(item.status, StatusVerificacao::Falha, "{item:?}");
    assert!(item.detalhe.contains("titular"), "{}", item.detalhe);
    assert!(item.detalhe.contains(CNPJ_OUTRA_RAIZ), "{}", item.detalhe);
    assert!(item.detalhe.contains(CNPJ_FILIAL), "{}", item.detalhe);
}

#[test]
fn promover_producao_aceita_certificado_da_matriz_importado_na_filial() {
    let pfx_matriz = pfx_valido("promocao-matriz", Some(CNPJ_MATRIZ));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([13_u8; 32]))).expect("cofre");
    cofre
        .importar(&filial, "a1", &pfx_matriz, SENHA)
        .expect("importa certificado da matriz na filial");
    let metas_filial = cofre.listar(&filial).expect("lista");
    assert_eq!(metas_filial[0].titular, matriz);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![]);
    let mut emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        filial,
        &executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor");
    emissor
        .promover_producao(ConfirmacaoProducao::new(filial), "a1")
        .expect("promove filial com certificado da matriz");
    assert_eq!(
        emissor
            .journal()
            .certificado_producao(&filial)
            .expect("certificado de produção"),
        Some("a1".to_owned())
    );
    assert_eq!(
        emissor
            .journal()
            .ambiente_empresa(&filial)
            .expect("ambiente"),
        TpAmb::Producao
    );
}

#[test]
fn nfse_emite_filial_com_certificado_da_matriz_e_conserva_cnpj_completo() {
    let pfx_matriz = pfx_valido("nfse-cert-matriz", Some(CNPJ_MATRIZ));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let certificado_matriz =
        CertificadoA1::abrir(&pfx_matriz, SENHA, &matriz).expect("A1 da matriz");
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([21_u8; 32]))).expect("cofre");
    cofre
        .importar(&filial, "a1", &pfx_matriz, SENHA)
        .expect("vincula certificado da matriz à filial");
    let journal = Journal::em_memoria().expect("journal");
    let numero = journal
        .reservar_numero_dps(&filial, TpAmb::Homologacao, 1)
        .expect("número da DPS");
    assert_eq!(numero, 1);
    let dps = dps_filial(numero);
    let id_dps = dps.id().expect("Id da DPS");
    let chave = chave_filial();
    let xml_retorno = nfse_autorizada_filial();
    let executor = ExecutorFalso::com(vec![resposta_autorizacao_nfse(
        id_dps.as_str(),
        &chave,
        &xml_retorno,
    )]);
    let mut emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor");
    let preparada = emissor.preparar_nfse(&dps).expect("prepara DPS da filial");
    let operacao_id = preparada.id();
    let resultado = emissor
        .confirmar_nfse(operacao_id)
        .expect("confirma NFS-e da filial");
    let ResultadoNfse::Autorizada {
        operacao,
        chave: chave_retorno,
        xml_nfse,
    } = resultado
    else {
        panic!("esperava NFS-e autorizada: {resultado:?}");
    };
    assert_eq!(operacao, operacao_id);
    assert_eq!(chave_retorno.as_str(), chave.as_str());
    assert!(chave_retorno.as_str().contains(CNPJ_FILIAL));
    assert!(xml_nfse.contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>")));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    let corpo: serde_json::Value =
        serde_json::from_slice(&pedidos[0].corpo).expect("JSON da requisição");
    let xml_gzip = corpo
        .get("dpsXmlGZipB64")
        .and_then(serde_json::Value::as_str)
        .expect("dpsXmlGZipB64");
    let xml_enviado = descomprimir_b64(xml_gzip).expect("descomprime DPS");
    assert!(xml_enviado.contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>")));
    assert!(xml_enviado.contains(&format!("<nDPS>{numero}</nDPS>")));
    assert!(xml_enviado.contains(id_dps.as_str()));
    let documento = Documento::parse(xml_enviado.as_bytes()).expect("XML da DPS");
    let verificacao = carimbar::dsig::verificar(&documento).expect("verifica assinatura");
    assert_eq!(verificacao.id(), id_dps.as_str());
    assert_eq!(
        verificacao.certificado_der(),
        certificado_matriz.certificado_der()
    );
    let persistida = emissor.journal().operacao(operacao_id).expect("operação");
    assert_eq!(persistida.empresa, filial);
    assert_eq!(persistida.chave_operacao, id_dps.as_str());
    assert_eq!(persistida.estado, EstadoOperacao::Autorizada);
    assert_eq!(persistida.chave_nfse.as_deref(), Some(chave.as_str()));
    assert_eq!(
        persistida.xml_enviado.as_deref(),
        Some(xml_enviado.as_str())
    );
    assert!(persistida.chave_operacao.contains(CNPJ_FILIAL));
    assert!(
        persistida
            .xml_preparado
            .contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>"))
    );
    assert_eq!(
        emissor
            .journal()
            .ultimo_numero_dps(&filial, TpAmb::Homologacao, 1)
            .expect("último número da filial"),
        Some(1)
    );
    assert_eq!(
        emissor
            .journal()
            .ultimo_numero_dps(&matriz, TpAmb::Homologacao, 1)
            .expect("último número da matriz"),
        None
    );
    assert_eq!(
        emissor
            .journal()
            .reservar_numero_dps(&matriz, TpAmb::Homologacao, 1)
            .expect("reserva da matriz"),
        1
    );
    assert_eq!(
        emissor
            .journal()
            .reservar_numero_dps(&filial, TpAmb::Homologacao, 1)
            .expect("próxima reserva da filial"),
        2
    );
}

#[test]
fn nfse_recusa_remota_por_vinculo_nao_reconhecido_preserva_codigo_e_motivo() {
    let pfx_matriz = pfx_valido("nfse-recusa-matriz", Some(CNPJ_MATRIZ));
    let filial = cnpj(CNPJ_FILIAL);
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([22_u8; 32]))).expect("cofre");
    cofre
        .importar(&filial, "a1", &pfx_matriz, SENHA)
        .expect("vincula certificado da matriz à filial");
    let dps = dps_filial(1);
    let id_dps = dps.id().expect("Id da DPS");
    let codigo = "E0017";
    let motivo = "Certificado sem vinculo cadastral com o prestador";
    let executor = ExecutorFalso::com(vec![resposta_rejeicao_nfse(codigo, motivo)]);
    let journal = Journal::em_memoria().expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor");
    let preparada = emissor.preparar_nfse(&dps).expect("prepara DPS");
    let operacao = preparada.id();
    let resultado = emissor
        .confirmar_nfse(operacao)
        .expect("confirma NFS-e rejeitada");
    let ResultadoNfse::Rejeitada {
        operacao: retorno,
        erros,
        detalhe,
    } = resultado
    else {
        panic!("recusa remota deveria virar rejeição: {resultado:?}");
    };
    assert_eq!(retorno, operacao);
    assert_eq!(
        erros,
        vec![ErroFiscal {
            codigo: codigo.to_owned(),
            descricao: motivo.to_owned(),
            complemento: None,
        }]
    );
    assert!(detalhe.contains(codigo), "{detalhe}");
    assert!(detalhe.contains(motivo), "{detalhe}");
    let persistida = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(persistida.estado, EstadoOperacao::Rejeitada);
    let erro = persistida.erro.as_deref().expect("erro persistido");
    assert!(erro.contains(codigo), "{erro}");
    assert!(erro.contains(motivo), "{erro}");
    assert!(persistida.chave_nfse.is_none());
    assert!(persistida.chave_operacao.contains(CNPJ_FILIAL));
    assert_eq!(persistida.chave_operacao, id_dps.as_str());
    let repetida = emissor
        .confirmar_nfse(operacao)
        .expect("repete confirmação rejeitada");
    assert!(matches!(repetida, ResultadoNfse::Rejeitada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}

#[test]
fn isolamento_entre_matriz_e_filial_no_cofre_journal_e_por_id() {
    let dir = diretorio("isolamento");
    let cofre_path = dir.join("cofre.db");
    let journal_path = dir.join("journal.db");
    let pfx_matriz = pfx_valido("iso-matriz", Some(CNPJ_MATRIZ));
    let pfx_filial = pfx_valido("iso-filial", Some(CNPJ_FILIAL));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let kek = [31_u8; 32];
    {
        let mut cofre =
            Cofre::criar(&cofre_path, Box::new(ChaveMestra::de_bytes(kek))).expect("cria cofre");
        cofre
            .importar(&matriz, "so-matriz", &pfx_matriz, SENHA)
            .expect("certificado da matriz");
        cofre
            .importar(&filial, "so-filial", &pfx_filial, SENHA)
            .expect("certificado da filial");
        let meta = cofre
            .importar(&filial, "matriz-na-filial", &pfx_matriz, SENHA)
            .expect("vincula certificado da matriz à filial");
        assert_eq!(meta.empresa, filial);
        assert_eq!(meta.titular, matriz);
        let lista_matriz = cofre.listar(&matriz).expect("lista matriz");
        assert_eq!(lista_matriz.len(), 1);
        assert_eq!(lista_matriz[0].id, "so-matriz");
        let lista_filial = cofre.listar(&filial).expect("lista filial");
        assert_eq!(
            lista_filial
                .iter()
                .map(|meta| meta.id.as_str())
                .collect::<Vec<_>>(),
            vec!["matriz-na-filial", "so-filial"]
        );
        assert!(matches!(
            cofre.certificado(&matriz, "so-filial"),
            Err(ErroCofre::CertificadoNaoEncontrado)
        ));
        assert!(matches!(
            cofre.certificado(&matriz, "matriz-na-filial"),
            Err(ErroCofre::CertificadoNaoEncontrado)
        ));
        assert!(matches!(
            cofre.certificado(&filial, "so-matriz"),
            Err(ErroCofre::CertificadoNaoEncontrado)
        ));
    }
    let chave = chave_filial();
    let dps = dps_filial(1);
    let id_dps = dps.id().expect("Id da DPS");
    let xml_retorno = nfse_autorizada_filial();
    let filial_id;
    {
        let cofre =
            Cofre::abrir(&cofre_path, Box::new(ChaveMestra::de_bytes(kek))).expect("abre cofre");
        let journal = Journal::abrir(&journal_path).expect("abre journal");
        let executor = ExecutorFalso::com(vec![resposta_autorizacao_nfse(
            id_dps.as_str(),
            &chave,
            &xml_retorno,
        )]);
        let mut emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor filial");
        emissor.selecionar_certificado("matriz-na-filial");
        assert_eq!(
            emissor
                .journal()
                .reservar_numero_dps(&filial, TpAmb::Homologacao, 1)
                .expect("reserva filial"),
            1
        );
        let preparada = emissor.preparar_nfse(&dps).expect("prepara filial");
        filial_id = preparada.id();
        let resultado = emissor.confirmar_nfse(filial_id).expect("confirma filial");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        assert!(
            emissor
                .journal()
                .buscar(
                    &filial,
                    TpAmb::Homologacao,
                    TipoOperacao::EmitirNfse,
                    id_dps.as_str()
                )
                .expect("busca filial")
                .is_some()
        );
        assert!(
            emissor
                .journal()
                .buscar(
                    &matriz,
                    TpAmb::Homologacao,
                    TipoOperacao::EmitirNfse,
                    id_dps.as_str()
                )
                .expect("busca matriz")
                .is_none()
        );
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&matriz, TpAmb::Homologacao)
                .expect("total matriz"),
            0
        );
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&filial, TpAmb::Homologacao)
                .expect("total filial"),
            1
        );
        assert_eq!(
            emissor
                .journal()
                .ultimo_numero_dps(&matriz, TpAmb::Homologacao, 1)
                .expect("último matriz"),
            None
        );
        assert_eq!(executor.pedidos().len(), 1);
    }
    let executor_matriz = ExecutorFalso::com(vec![]);
    {
        let cofre =
            Cofre::abrir(&cofre_path, Box::new(ChaveMestra::de_bytes(kek))).expect("reabre cofre");
        let journal = Journal::abrir(&journal_path).expect("reabre journal");
        let mut emissor =
            Emissor::novo(cofre, journal, matriz, &executor_matriz).expect("emissor matriz");
        let erro = emissor
            .confirmar_nfse(filial_id)
            .expect_err("matriz não confirma operação da filial");
        assert!(
            matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id) if id == filial_id),
            "{erro}"
        );
        let erro = emissor
            .reconciliar_nfse(filial_id)
            .expect_err("matriz não reconcilia operação da filial");
        assert!(
            matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id) if id == filial_id),
            "{erro}"
        );
        assert!(executor_matriz.pedidos().is_empty());
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&matriz, TpAmb::Homologacao)
                .expect("total matriz"),
            0
        );
        assert_eq!(
            emissor
                .journal()
                .reservar_numero_dps(&matriz, TpAmb::Homologacao, 1)
                .expect("numeração da matriz"),
            1
        );
        assert_eq!(
            emissor
                .journal()
                .reservar_numero_dps(&filial, TpAmb::Homologacao, 1)
                .expect("próxima numeração da filial"),
            2
        );
    }
}

#[cfg(feature = "nfe-sha1")]
fn endereco_nfe() -> Endereco {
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

#[cfg(feature = "nfe-sha1")]
fn nota_filial(numero: u64) -> NotaFiscal {
    NotaFiscal {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        serie: 1,
        numero,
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
            cnpj: cnpj(CNPJ_FILIAL),
            nome: "Empresa Sintetica Filial".to_owned(),
            fantasia: None,
            endereco: endereco_nfe(),
            ie: "123456789".to_owned(),
            crt: 3,
        },
        destinatario: Some(Destinatario {
            inscricao: "12345678000195".to_owned(),
            nome: "Cliente Sintetico".to_owned(),
            endereco: endereco_nfe(),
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
            quantidade: Decimal::from_str("1").expect("quantidade"),
            valor_unitario: Decimal::from_str("10.00").expect("valor unitário"),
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

#[cfg(feature = "nfe-sha1")]
fn protocolo_nfe(chave: &str, cstat: &str, motivo: &str) -> String {
    format!(
        r#"<protNFe versao="4.00"><infProt><tpAmb>2</tpAmb><verAplic>teste</verAplic><chNFe>{chave}</chNFe><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto><nProt>135260000000001</nProt><digVal>AAAA</digVal><cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo></infProt></protNFe>"#
    )
}

#[cfg(feature = "nfe-sha1")]
fn resposta_autorizacao_nfe(chave: &str) -> Resposta {
    let protocolo = protocolo_nfe(chave, "100", "Autorizado o uso da NF-e");
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>104</cStat><xMotivo>Lote processado</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto>{protocolo}</retEnviNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

#[cfg(feature = "nfe-sha1")]
fn resposta_rejeicao_nfe(codigo: &str, motivo: &str) -> Resposta {
    let corpo = format!(
        r#"<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><tpAmb>2</tpAmb><verAplic>teste</verAplic><cStat>{codigo}</cStat><xMotivo>{motivo}</xMotivo><cUF>35</cUF><dhRecbto>2026-11-09T10:00:00-03:00</dhRecbto></retEnviNFe>"#
    );
    Resposta {
        status: 200,
        cabecalhos: vec![("content-type".to_owned(), "application/soap+xml".to_owned())],
        corpo: corpo.into_bytes(),
    }
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_emite_filial_com_certificado_da_matriz_e_conserva_cnpj_completo() {
    let pfx_matriz = pfx_valido("nfe-cert-matriz", Some(CNPJ_MATRIZ));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let certificado_matriz =
        CertificadoA1::abrir(&pfx_matriz, SENHA, &matriz).expect("A1 da matriz");
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([41_u8; 32]))).expect("cofre");
    cofre
        .importar(&filial, "a1", &pfx_matriz, SENHA)
        .expect("vincula certificado da matriz à filial");
    let journal = Journal::em_memoria().expect("journal");
    let numero = journal
        .reservar_numero_nfe(&filial, TpAmb::Homologacao, 1)
        .expect("número da NF-e");
    assert_eq!(numero, 1);
    let nota = nota_filial(numero);
    let chave = nota.chave().expect("chave da NF-e");
    let executor = ExecutorFalso::com(vec![resposta_autorizacao_nfe(chave.as_str())]);
    let mut emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor");
    let preparada = emissor
        .preparar_nfe_xml(&nota.para_xml().expect("XML da NF-e"))
        .expect("prepara NF-e da filial");
    let operacao_id = preparada.id();
    let resultado = emissor
        .confirmar_nfe(operacao_id)
        .expect("confirma NF-e da filial");
    let ResultadoNfe::Autorizada {
        operacao,
        chave: chave_retorno,
        xml,
    } = resultado
    else {
        panic!("esperava NF-e autorizada: {resultado:?}");
    };
    assert_eq!(operacao, operacao_id);
    assert_eq!(chave_retorno.as_str(), chave.as_str());
    assert!(chave_retorno.as_str().contains(CNPJ_FILIAL));
    assert!(xml.contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>")));
    let pedidos = executor.pedidos();
    assert_eq!(pedidos.len(), 1);
    let corpo = String::from_utf8_lossy(&pedidos[0].corpo);
    assert!(corpo.contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>")));
    assert!(corpo.contains(chave.as_str()));
    assert!(corpo.contains(&format!("<nNF>{numero}</nNF>")));
    let persistida = emissor.journal().operacao(operacao_id).expect("operação");
    assert_eq!(persistida.empresa, filial);
    assert_eq!(persistida.chave_operacao, chave.as_str());
    assert_eq!(persistida.estado, EstadoOperacao::Autorizada);
    assert!(persistida.chave_operacao.contains(CNPJ_FILIAL));
    assert!(
        persistida
            .xml_preparado
            .contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>"))
    );
    let xml_enviado = persistida
        .xml_enviado
        .as_deref()
        .expect("XML assinado enviado");
    assert!(xml_enviado.contains(&format!("<CNPJ>{CNPJ_FILIAL}</CNPJ>")));
    let verificacao = carimbar::nfe::verificar_xml(xml_enviado).expect("verifica NF-e");
    assert_eq!(
        verificacao.certificado_der(),
        certificado_matriz.certificado_der()
    );
    let id_esperado = format!("NFe{}", chave.as_str());
    assert_eq!(verificacao.id(), id_esperado.as_str());
    assert_eq!(
        emissor
            .journal()
            .reservar_numero_nfe(&matriz, TpAmb::Homologacao, 1)
            .expect("numeração da matriz"),
        1
    );
    assert_eq!(
        emissor
            .journal()
            .reservar_numero_nfe(&filial, TpAmb::Homologacao, 1)
            .expect("próxima numeração da filial"),
        2
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_recusa_remota_por_vinculo_nao_reconhecido_preserva_codigo_e_motivo() {
    let pfx_matriz = pfx_valido("nfe-recusa-matriz", Some(CNPJ_MATRIZ));
    let filial = cnpj(CNPJ_FILIAL);
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([42_u8; 32]))).expect("cofre");
    cofre
        .importar(&filial, "a1", &pfx_matriz, SENHA)
        .expect("vincula certificado da matriz à filial");
    let nota = nota_filial(1);
    let codigo = "283";
    let motivo = "Certificado transmissor com CNPJ diferente do emitente";
    let executor = ExecutorFalso::com(vec![resposta_rejeicao_nfe(codigo, motivo)]);
    let journal = Journal::em_memoria().expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor");
    let preparada = emissor
        .preparar_nfe_xml(&nota.para_xml().expect("XML da NF-e"))
        .expect("prepara NF-e");
    let operacao = preparada.id();
    let resultado = emissor
        .confirmar_nfe(operacao)
        .expect("confirma NF-e rejeitada");
    let ResultadoNfe::Rejeitada {
        operacao: retorno,
        codigo: codigo_retorno,
        motivo: motivo_retorno,
    } = resultado
    else {
        panic!("recusa remota deveria virar rejeição: {resultado:?}");
    };
    assert_eq!(retorno, operacao);
    assert_eq!(codigo_retorno, codigo);
    assert_eq!(motivo_retorno, motivo);
    let persistida = emissor.journal().operacao(operacao).expect("operação");
    assert_eq!(persistida.estado, EstadoOperacao::Rejeitada);
    let erro = persistida.erro.as_deref().expect("erro persistido");
    assert!(erro.contains(codigo), "{erro}");
    assert!(erro.contains(motivo), "{erro}");
    assert!(persistida.chave_operacao.contains(CNPJ_FILIAL));
    let repetida = emissor
        .confirmar_nfe(operacao)
        .expect("repete confirmação rejeitada");
    assert!(matches!(repetida, ResultadoNfe::Rejeitada { .. }));
    assert_eq!(executor.pedidos().len(), 1);
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn nfe_com_assinante_aceita_certificado_da_matriz_para_filial_e_recusa_outra_raiz() {
    let pfx_matriz = pfx_valido("com-assinante-matriz", Some(CNPJ_MATRIZ));
    let pfx_outra = pfx_valido("com-assinante-outra", Some(CNPJ_OUTRA_RAIZ));
    let matriz = cnpj(CNPJ_MATRIZ);
    let filial = cnpj(CNPJ_FILIAL);
    let outra = cnpj(CNPJ_OUTRA_RAIZ);
    let assinante_matriz = CertificadoA1::abrir(&pfx_matriz, SENHA, &matriz).expect("A1 da matriz");
    let assinante_outra =
        CertificadoA1::abrir(&pfx_outra, SENHA, &outra).expect("A1 de outra raiz");
    let executor = ExecutorFalso::com(vec![]);
    let cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([43_u8; 32]))).expect("cofre");
    let journal = Journal::em_memoria().expect("journal");
    let emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor");
    emissor
        .com_assinante(&assinante_matriz)
        .expect("aceita assinante da matriz para filial da mesma raiz");
    let cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([43_u8; 32]))).expect("cofre");
    let journal = Journal::em_memoria().expect("journal");
    let emissor = Emissor::novo(cofre, journal, filial, &executor).expect("emissor");
    let erro = emissor
        .com_assinante(&assinante_outra)
        .expect_err("recusa assinante de outra raiz");
    assert!(
        matches!(erro, ErroEmissor::CertificadoDeOutraEmpresa),
        "{erro}"
    );
}
