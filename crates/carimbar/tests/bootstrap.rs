//! Testes do bootstrap único, do chaveiro em memória e do relógio fiscal.

use carimbar::bootstrap::{self, AmbienteVars, Bootstrap, Opcoes};
use carimbar::types::Cnpj;
use carimbar::vault::{Chaveiro, ChaveiroMemoria, ErroCofre, SERVICO_CHAVEIRO, TAMANHO_CHAVE};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};
use zeroize::Zeroizing;

struct ChaveiroFalho;

impl Chaveiro for ChaveiroFalho {
    fn obter(
        &self,
        _servico: &str,
        _conta: &str,
    ) -> Result<Option<Zeroizing<[u8; TAMANHO_CHAVE]>>, ErroCofre> {
        Err(ErroCofre::Chaveiro("sem daemon".to_owned()))
    }

    fn gravar(
        &self,
        _servico: &str,
        _conta: &str,
        _chave: &[u8; TAMANHO_CHAVE],
    ) -> Result<(), ErroCofre> {
        Err(ErroCofre::Chaveiro("sem daemon".to_owned()))
    }

    fn remover(&self, _servico: &str, _conta: &str) -> Result<(), ErroCofre> {
        Err(ErroCofre::Chaveiro("sem daemon".to_owned()))
    }
}

fn diretorio(nome: &str) -> PathBuf {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("bootstrap-{nome}-{id}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("diretório temporário");
    dir
}

fn ambiente(dir: &Path) -> AmbienteVars {
    AmbienteVars {
        xdg_data_home: Some(dir.join("xdg")),
        home: Some(dir.join("home")),
        appdata: Some(dir.join("appdata")),
        ..AmbienteVars::default()
    }
}

#[test]
fn init_cria_diretorio_cofre_journal_e_grava_kek_no_chaveiro() {
    let dir = diretorio("init");
    let env = ambiente(&dir);
    let chaveiro = ChaveiroMemoria::novo();
    let bootstrap = Bootstrap::novo(Opcoes::default(), env.clone(), &chaveiro);
    let inicial = bootstrap.inicializar().expect("init");
    let diretorio_dados = bootstrap::diretorio_dados(&env).expect("diretório de dados");
    assert_eq!(inicial.cofre, diretorio_dados.join("cofre.db"));
    assert_eq!(inicial.journal, diretorio_dados.join("journal.db"));
    assert!(inicial.criado);
    assert!(inicial.cofre.is_file());
    assert!(inicial.journal.is_file());

    let conta = bootstrap::conta_chaveiro(&inicial.cofre).expect("conta");
    assert_eq!(
        conta,
        std::path::absolute(&inicial.cofre)
            .expect("absoluto")
            .display()
            .to_string()
    );
    let kek_antes = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê chaveiro")
        .expect("entrada gravada pelo init");
    assert!(kek_antes.iter().any(|byte| *byte != 0));

    let segundo = Bootstrap::novo(Opcoes::default(), env.clone(), &chaveiro)
        .inicializar()
        .expect("segundo init");
    assert!(!segundo.criado);
    assert_eq!(segundo.cofre, inicial.cofre);
    assert_eq!(segundo.journal, inicial.journal);
    let kek_depois = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê chaveiro")
        .expect("entrada preservada");
    assert_eq!(&kek_antes[..], &kek_depois[..]);

    let cofre = Bootstrap::novo(Opcoes::default(), env, &chaveiro)
        .abrir_cofre()
        .expect("abre cofre existente");
    let empresa = Cnpj::parse("00000001000136").expect("CNPJ");
    assert!(cofre.listar(&empresa).expect("lista").is_empty());
}

#[test]
fn init_sem_chaveiro_disponivel_falha_sem_criar_arquivos() {
    let dir = diretorio("sem-chaveiro");
    let env = ambiente(&dir);
    let diretorio_dados = bootstrap::diretorio_dados(&env).expect("diretório de dados");
    let erro = match Bootstrap::novo(Opcoes::default(), env, &ChaveiroFalho).inicializar() {
        Ok(_) => panic!("init sem chaveiro deveria falhar"),
        Err(erro) => erro.to_string(),
    };
    assert!(erro.contains("CARIMBAR_KEK"), "{erro}");
    assert!(!diretorio_dados.join("cofre.db").exists());
    assert!(!diretorio_dados.join("journal.db").exists());
    let vazio = !diretorio_dados.exists()
        || std::fs::read_dir(&diretorio_dados)
            .expect("lê diretório")
            .next()
            .is_none();
    assert!(
        vazio,
        "nenhum arquivo pode ser criado quando o chaveiro falha"
    );
}

#[test]
fn abrir_cofre_ausente_nao_cria_arquivo() {
    let dir = diretorio("ausente");
    let env = ambiente(&dir);
    let chaveiro = ChaveiroMemoria::novo();
    let cofre_esperado = bootstrap::diretorio_dados(&env)
        .expect("diretório de dados")
        .join("cofre.db");
    let erro = match Bootstrap::novo(Opcoes::default(), env, &chaveiro).abrir_cofre() {
        Ok(_) => panic!("cofre ausente deveria falhar"),
        Err(erro) => erro.to_string(),
    };
    assert!(erro.contains("rode carimbar init"), "{erro}");
    assert!(!cofre_esperado.exists());
}

#[test]
fn init_com_carimbar_kek_env_dispensa_chaveiro() {
    let dir = diretorio("env-kek");
    let mut env = ambiente(&dir);
    let kek_hex = "44".repeat(32);
    env.carimbar_kek = Some(kek_hex);
    let inicial = Bootstrap::novo(Opcoes::default(), env.clone(), &ChaveiroFalho)
        .inicializar()
        .expect("init com CARIMBAR_KEK");
    assert!(inicial.criado);
    let cofre = Bootstrap::novo(Opcoes::default(), env, &ChaveiroFalho)
        .abrir_cofre()
        .expect("abre com CARIMBAR_KEK");
    let empresa = Cnpj::parse("00000001000136").expect("CNPJ");
    assert!(cofre.listar(&empresa).expect("lista").is_empty());
}

#[test]
fn precedencia_argumento_env_chaveiro_e_padrao() {
    let dir = diretorio("precedencia");
    let env_base = ambiente(&dir);
    let dados = bootstrap::diretorio_dados(&env_base).expect("dados");
    let cofre_padrao = dados.join("cofre.db");
    let cofre_arg = dir.join("arg").join("cofre.db");
    let cofre_env = dir.join("env").join("cofre.db");
    let journal_arg = dir.join("arg").join("journal.db");
    let journal_env = dir.join("env").join("journal.db");
    let raizes_arg = dir.join("raizes-arg");
    let raizes_env = dir.join("raizes-env");

    let chaveiro = ChaveiroMemoria::novo();
    let conta_padrao = bootstrap::conta_chaveiro(&cofre_padrao).expect("conta padrão");
    let conta_env = bootstrap::conta_chaveiro(&cofre_env).expect("conta env");
    chaveiro
        .gravar(SERVICO_CHAVEIRO, &conta_padrao, &[0x33; TAMANHO_CHAVE])
        .expect("grava padrão");
    chaveiro
        .gravar(SERVICO_CHAVEIRO, &conta_env, &[0x44; TAMANHO_CHAVE])
        .expect("grava env");
    let kek_env = "22".repeat(32);

    let env = AmbienteVars {
        carimbar_cofre: Some(cofre_env.clone()),
        carimbar_journal: Some(journal_env.clone()),
        carimbar_kek: Some(kek_env.clone()),
        carimbar_raizes: Some(raizes_env.clone()),
        ..env_base.clone()
    };
    let opcoes_arg = Opcoes {
        cofre: Some(cofre_arg.clone()),
        journal: Some(journal_arg.clone()),
        raizes: Some(raizes_arg.clone()),
        ..Opcoes::default()
    }
    .com_kek([0x11; TAMANHO_CHAVE]);
    let com_arg = Bootstrap::novo(opcoes_arg, env.clone(), &chaveiro);
    assert_eq!(com_arg.resolver_cofre().expect("cofre"), cofre_arg);
    assert_eq!(com_arg.resolver_journal().expect("journal"), journal_arg);
    assert_eq!(com_arg.resolver_raizes().expect("raizes"), Some(raizes_arg));
    assert_eq!(
        &com_arg.resolver_kek(&cofre_arg).expect("kek arg")[..],
        &[0x11; TAMANHO_CHAVE]
    );

    let com_env = Bootstrap::novo(Opcoes::default(), env, &chaveiro);
    assert_eq!(com_env.resolver_cofre().expect("cofre"), cofre_env);
    assert_eq!(com_env.resolver_journal().expect("journal"), journal_env);
    assert_eq!(com_env.resolver_raizes().expect("raizes"), Some(raizes_env));
    assert_eq!(
        &com_env.resolver_kek(&cofre_env).expect("kek env")[..],
        &[0x22; TAMANHO_CHAVE]
    );

    let sem_env = Bootstrap::novo(Opcoes::default(), env_base, &chaveiro);
    assert_eq!(sem_env.resolver_cofre().expect("cofre"), cofre_padrao);
    assert_eq!(sem_env.resolver_raizes().expect("raizes"), None);
    assert_eq!(
        &sem_env.resolver_kek(&cofre_padrao).expect("kek chaveiro")[..],
        &[0x33; TAMANHO_CHAVE]
    );
    let kek_lido = bootstrap::kek_de_hex(&kek_env).expect("kek hex");
    assert_eq!(&kek_lido[..], &[0x22; TAMANHO_CHAVE]);
}

#[test]
fn relogio_fiscal_fica_sessenta_segundos_atras_em_brasilia() {
    let instante = UNIX_EPOCH + Duration::from_secs(1_794_142_800);
    let dh = bootstrap::dh_emi_em(instante).expect("dhEmi");
    assert_eq!(dh.to_string(), "2026-11-08T09:59:00-03:00");
    let chaveiro = ChaveiroMemoria::novo();
    let com_relogio = Bootstrap::novo(Opcoes::default(), AmbienteVars::default(), &chaveiro)
        .com_relogio(instante);
    assert_eq!(com_relogio.agora_fiscal().expect("relógio"), dh);
    assert_eq!(
        bootstrap::formatar_tempo(instante),
        "2026-11-08T13:00:00+00:00"
    );

    let bissexto = UNIX_EPOCH + Duration::from_secs(1_709_261_970);
    assert_eq!(
        bootstrap::agora_fiscal_em(bissexto)
            .expect("virada bissexta")
            .to_string(),
        "2024-02-29T23:58:30-03:00"
    );
    let ano = UNIX_EPOCH + Duration::from_secs(1_735_698_600);
    assert_eq!(
        bootstrap::agora_fiscal_em(ano)
            .expect("virada de ano")
            .to_string(),
        "2024-12-31T23:29:00-03:00"
    );
    let mes = UNIX_EPOCH + Duration::from_secs(1_772_332_200);
    assert_eq!(
        bootstrap::agora_fiscal_em(mes)
            .expect("virada de mês")
            .to_string(),
        "2026-02-28T23:29:00-03:00"
    );
}
