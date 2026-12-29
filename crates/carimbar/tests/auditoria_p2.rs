//! Testes de regressão da segunda rodada da auditoria (TipoInscricao XSD,
//! ordenação UTC, inutilização NF-e, limites ADN/cache, WAL/índices/permissões
//! e resolução do certificado promovido em `Emissor::diagnosticar`).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use carimbar::bootstrap::{AmbienteVars, Bootstrap, Opcoes};
use carimbar::dsig::{assinar, verificar};
use carimbar::nfse::{
    CacheParametros, ChaveNfse, ClienteAdn, ClienteParametros, CodigoMunicipio, DataHoraFiscal,
    ErroNfse, Executor, IdDps, InscricaoFederal, NumeroDps, SerieDps, TipoInscricao, comprimir_b64,
};
use carimbar::transport::{ErroEnvio, Requisicao, Resposta, raizes_padrao};
use carimbar::types::{Cnpj, TpAmb};
use carimbar::vault::{ChaveMestra, ChaveiroMemoria, Cofre, CustoKdf};
use carimbar::xml::Documento;
use carimbar::{Emissor, Journal, KillSwitchFixo};

const CNPJ: &str = "00000001000136";
const SENHA: &str = "senha-sintetica-123";

static SEQ: AtomicU64 = AtomicU64::new(0);

fn dir_temp(nome: &str) -> PathBuf {
    let n = SEQ.fetch_add(1, Ordering::Relaxed);
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "auditoria-p2-{nome}-{}-{ts}-{n}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

fn gerar_pfx(dir: &std::path::Path, nome: &str) -> Vec<u8> {
    let chave_pem = dir.join(format!("{nome}-chave.pem"));
    let cert_pem = dir.join(format!("{nome}-cert.pem"));
    let pfx_path = dir.join(format!("{nome}.p12"));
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
            &format!("/CN=EMPRESA SINTETICA {nome}"),
            "-addext",
            &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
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
        .env("SENHA_PFX", SENHA)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .expect("openssl pkcs12");
    assert!(status_p12.success());
    std::fs::read(&pfx_path).expect("lê pfx")
}

#[derive(Default)]
struct ExecutorSimulado {
    respostas: Mutex<VecDeque<Resposta>>,
}

impl ExecutorSimulado {
    fn com(respostas: Vec<Resposta>) -> Self {
        Self {
            respostas: Mutex::new(respostas.into()),
        }
    }
}

impl Executor for ExecutorSimulado {
    fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        Ok(self
            .respostas
            .lock()
            .expect("respostas")
            .pop_front()
            .unwrap_or(Resposta {
                status: 200,
                cabecalhos: Vec::new(),
                corpo: br#"{"parametrosConvenio":{"tipoConvenioDeserializationSetter":"1","aderenteAmbienteNacional":"1","aderenteEmissorNacional":"1","situacaoEmissaoPadraoContribuintesRFB":"1","aderenteMAN":"1"}}"#.to_vec(),
            }))
    }
}

#[test]
fn identificadores_seguem_xsd_tipo_inscricao_e_offset_chave_nfse() {
    assert_eq!(TipoInscricao::Cpf.codigo(), '1');
    assert_eq!(TipoInscricao::Cnpj.codigo(), '2');

    let municipio = CodigoMunicipio::new("3550308").expect("município");
    let cnpj = InscricaoFederal::parse(CNPJ).expect("CNPJ");
    let cpf = InscricaoFederal::parse("52998224725").expect("CPF");

    let id_cnpj = IdDps::gerar(
        &municipio,
        &cnpj,
        SerieDps::new(1).expect("série"),
        NumeroDps::new(1).expect("número"),
        TpAmb::Homologacao,
    )
    .expect("Id CNPJ");
    assert_eq!(
        id_cnpj.as_str(),
        "DPS355030820000000100013600001000000000000001"
    );

    let id_cpf = IdDps::gerar(
        &municipio,
        &cpf,
        SerieDps::new(1).expect("série"),
        NumeroDps::new(1).expect("número"),
        TpAmb::Homologacao,
    )
    .expect("Id CPF");
    assert_eq!(
        id_cpf.as_str(),
        "DPS355030810005299822472500001000000000000001"
    );
    assert!(
        IdDps::parse(
            "DPS355030810005299822472A00001000000000000001",
            TpAmb::Homologacao
        )
        .is_err(),
        "CPF (tipo 1) não pode ser alfanumérico"
    );

    let chave_alfa = format!("35503082200000001000A40{}", "0".repeat(27));
    assert!(ChaveNfse::parse(&chave_alfa, TpAmb::Homologacao).is_ok());
    let letra_antes_offset_9 = format!("355030A22{CNPJ}{}", "0".repeat(27));
    assert!(
        ChaveNfse::parse(&letra_antes_offset_9, TpAmb::Homologacao).is_err(),
        "posições 0..9 da chave NFS-e devem ser somente dígitos"
    );
}

#[test]
fn data_hora_fiscal_ordena_por_instante_utc() {
    let brasilia = DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("brt");
    let utc_anterior = DataHoraFiscal::parse("2026-11-08T11:00:00+00:00").expect("utc");
    assert_eq!(
        utc_anterior.partial_cmp(&brasilia),
        Some(std::cmp::Ordering::Less),
        "11:00+00:00 (11:00Z) deve ordenar antes de 10:00-03:00 (13:00Z)"
    );
    assert!(utc_anterior < brasilia);
}

#[test]
fn cliente_adn_recusa_lote_acima_do_limite_agregado_descomprimido() {
    let payload_grande = " ".repeat(7 * 1024 * 1024);
    let b64 = comprimir_b64(&payload_grande).expect("gzip");
    let itens: Vec<serde_json::Value> = (1_u64..=5)
        .map(|nsu| {
            serde_json::json!({
                "NSU": nsu,
                "ArquivoXml": b64,
                "TipoDocumento": "NFSE"
            })
        })
        .collect();
    let corpo = serde_json::json!({
        "StatusProcessamento": "DOCUMENTOS_LOCALIZADOS",
        "TipoAmbiente": 2,
        "LoteDFe": itens
    })
    .to_string()
    .into_bytes();

    let executor = ExecutorSimulado::com(vec![Resposta {
        status: 200,
        cabecalhos: Vec::new(),
        corpo,
    }]);
    let cliente = ClienteAdn::new(TpAmb::Homologacao, &executor);
    let erro = cliente
        .consultar(0, None, Some(true))
        .expect_err("lote com 35 MiB descomprimidos deve exceder o teto agregado de 32 MiB");
    assert!(matches!(erro, ErroNfse::Json(_)), "erro inesperado: {erro}");
}

#[test]
fn cache_parametros_nao_entra_em_panic_com_ttl_max_e_limita_entradas() {
    let executor = ExecutorSimulado::default();
    let cache_max = CacheParametros::novo(Duration::MAX);
    let cliente_max = ClienteParametros::new(TpAmb::Homologacao, &executor, Some(&cache_max));
    cliente_max
        .consultar_convenio("3550308", false)
        .expect("TTL gigante não deve dar panic");
    assert_eq!(cache_max.tamanho(), 0);
    cache_max.invalidar("inexistente");
    cache_max.limpar();

    let cache = CacheParametros::padrao();
    let cliente = ClienteParametros::new(TpAmb::Homologacao, &executor, Some(&cache));
    for i in 1..=1030_u32 {
        let mun = format!("{i:07}");
        cliente
            .consultar_convenio(&mun, false)
            .expect("consulta convenio");
    }
    assert!(
        cache.tamanho() <= 1024,
        "cache de parâmetros deveria limitar entradas a 1024, tinha {}",
        cache.tamanho()
    );
}

#[test]
fn journal_ativa_wal_e_indices_e_restringe_permissoes() {
    let dir = dir_temp("wal-indices-permissoes");
    let dados = dir.join("dados");
    let cofre_path = dados.join("cofre.db");
    let journal_path = dados.join("journal.db");
    let opcoes = Opcoes {
        cofre: Some(cofre_path.clone()),
        journal: Some(journal_path.clone()),
        ..Opcoes::default()
    }
    .com_kek([3_u8; 32]);
    let chaveiro = ChaveiroMemoria::novo();
    let bootstrap = Bootstrap::novo(opcoes, AmbienteVars::default(), &chaveiro);
    bootstrap.inicializar().expect("inicializa");

    let cofre_senha_path = dados.join("cofre-senha.db");
    let _cofre_senha = Cofre::criar_com_senha(&cofre_senha_path, "senha-teste", CustoKdf::rapido())
        .expect("cofre com senha");
    let _journal_mem = Journal::em_memoria().expect("journal em memória");

    let conn = rusqlite::Connection::open(&journal_path).expect("abre sqlite");
    let modo: String = conn
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .expect("journal_mode");
    assert_eq!(modo.to_ascii_lowercase(), "wal");

    let idx_chave: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'operacoes_chave_nfse'",
            [],
            |row| row.get(0),
        )
        .expect("consulta índice operacoes_chave_nfse");
    assert_eq!(idx_chave, 1);

    let idx_reservas: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name = 'reservas_nfe_operacao'",
            [],
            |row| row.get(0),
        )
        .expect("consulta índice reservas_nfe_operacao");
    assert_eq!(idx_reservas, 1);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(&dados)
                .expect("meta dir")
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&cofre_path)
                .expect("meta cofre")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&cofre_senha_path)
                .expect("meta cofre senha")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&journal_path)
                .expect("meta journal")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }
}

#[test]
fn emissor_diagnosticar_resolve_certificado_promovido_com_multiplos_certificados() {
    let dir = dir_temp("emissor-diagnostico-promovido");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx_a = gerar_pfx(&dir, "a1-antigo");
    let pfx_b = gerar_pfx(&dir, "a1-atual");
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([5_u8; 32]))).expect("cofre");
    cofre
        .importar(&empresa, "a1-antigo", &pfx_a, SENHA)
        .expect("importa a1-antigo");
    cofre
        .importar(&empresa, "a1-atual", &pfx_b, SENHA)
        .expect("importa a1-atual");

    let cert = cofre.certificado(&empresa, "a1-atual").expect("abre cert");
    let doc = Documento::parse(br#"<raiz><alvo Id="ID1">ok</alvo></raiz>"#).expect("doc");
    let assinado = assinar(&doc, "ID1", &cert).expect("assina");
    assert_eq!(verificar(&assinado).expect("verifica").id(), "ID1");
    assert!(raizes_padrao().total() > 0);

    let journal = Journal::em_memoria().expect("journal");
    journal.garantir_empresa(&empresa).expect("empresa");
    journal
        .promover_empresa(&empresa, "a1-atual")
        .expect("promove para produção");

    let executor = ExecutorSimulado::default();
    let emissor = Emissor::com_kill_switch(
        cofre,
        journal,
        empresa,
        &executor,
        Box::new(KillSwitchFixo(true)),
    )
    .expect("emissor");
    let relatorio = emissor.diagnosticar();
    assert!(
        relatorio.passou("certificado"),
        "esperava certificado resolvido pelo journal de produção: {:?}",
        relatorio.verificacao("certificado")
    );
}

#[cfg(feature = "nfe-sha1")]
#[test]
fn inutilizacao_nfe_formata_ano_com_dois_digitos() {
    use carimbar::endpoints::Uf;
    use carimbar::nfe::Inutilizacao;

    let dir = dir_temp("inut-ano-zero-pad");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let pfx = gerar_pfx(&dir, "inut");
    let mut cofre =
        Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes([6_u8; 32]))).expect("cofre");
    cofre
        .importar(&empresa, "a1", &pfx, SENHA)
        .expect("importa A1");
    let cert = cofre.certificado(&empresa, "a1").expect("abre A1");

    let inut = Inutilizacao {
        ambiente: TpAmb::Homologacao,
        uf: Uf::SaoPaulo,
        cnpj: empresa,
        ano: 5,
        serie: 1,
        numero_inicial: 10,
        numero_final: 12,
        justificativa: "Inutilizacao sintetica de teste com ano de um digito".to_owned(),
    };
    let xml = inut.assinar(&cert).expect("assina inutilização");
    assert!(
        xml.contains("<ano>05</ano>"),
        "ano deve ter zero à esquerda para atender Tano [0-9]{{2}}: {xml}"
    );
}
