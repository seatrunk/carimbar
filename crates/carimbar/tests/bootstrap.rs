//! Testes do bootstrap único, do chaveiro em memória e do relógio fiscal.

use carimbar::Journal;
use carimbar::bootstrap::{self, AmbienteVars, Bootstrap, ErroBootstrap, Opcoes};
use carimbar::types::Cnpj;
use carimbar::vault::{Chaveiro, ChaveiroMemoria, ErroCofre, SERVICO_CHAVEIRO, TAMANHO_CHAVE};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};
use zeroize::Zeroizing;

const FILHO: &str = "CARIMBAR_TESTE_AMBIENTE_FILHO";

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
    let cofre_esperado = dir.join("xdg").join("carimbar").join("cofre.db");
    let journal_esperado = dir.join("xdg").join("carimbar").join("journal.db");
    assert_eq!(inicial.cofre, cofre_esperado);
    assert_eq!(inicial.journal, journal_esperado);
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

    let empresa = Cnpj::parse("00000001000136").expect("CNPJ");
    Journal::abrir(&inicial.journal)
        .expect("journal do init")
        .garantir_empresa(&empresa)
        .expect("empresa gravada no journal");

    let segundo = Bootstrap::novo(Opcoes::default(), env.clone(), &chaveiro)
        .inicializar()
        .expect("segundo init");
    assert!(!segundo.criado);
    assert_eq!(segundo.cofre, inicial.cofre);
    assert_eq!(segundo.journal, inicial.journal);
    assert!(
        Journal::abrir(&segundo.journal)
            .expect("journal do segundo init")
            .ambiente_empresa(&empresa)
            .is_ok(),
        "a empresa gravada antes do segundo init precisa continuar no journal"
    );
    let kek_depois = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê chaveiro")
        .expect("entrada preservada");
    assert_eq!(&kek_antes[..], &kek_depois[..]);

    let cofre = Bootstrap::novo(Opcoes::default(), env, &chaveiro)
        .abrir_cofre()
        .expect("abre cofre existente");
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
    env.carimbar_kek = Some(Zeroizing::new(kek_hex));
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
fn debug_de_ambiente_vars_nao_expoe_a_kek() {
    let dir = diretorio("debug-kek");
    let kek_hex = "5f".repeat(32);
    let mut env = ambiente(&dir);
    env.carimbar_kek = Some(Zeroizing::new(kek_hex.clone()));
    let texto = format!("{env:?}");
    assert!(!texto.contains(&kek_hex), "{texto}");
    assert!(!texto.contains("5f5f"), "{texto}");
    assert!(texto.contains("<oculta>"), "{texto}");
    assert!(texto.contains("carimbar_cofre"), "{texto}");
}

#[test]
fn carimbar_kek_vazia_falha_sem_consultar_o_chaveiro() {
    let dir = diretorio("kek-vazia");
    let mut env = ambiente(&dir);
    env.carimbar_kek = Some(Zeroizing::new(String::new()));
    let chaveiro = ChaveiroMemoria::novo();
    let erro = match Bootstrap::novo(Opcoes::default(), env.clone(), &chaveiro).inicializar() {
        Ok(inicial) => panic!("CARIMBAR_KEK vazia deveria falhar: {inicial:?}"),
        Err(erro) => erro,
    };
    assert!(matches!(erro, ErroBootstrap::Kek(_)), "{erro}");
    let mensagem = erro.to_string();
    assert!(mensagem.contains("CARIMBAR_KEK"), "{mensagem}");
    let cofre = bootstrap::diretorio_dados(&env)
        .expect("dados")
        .join("cofre.db");
    assert!(!cofre.exists());
    let conta = bootstrap::conta_chaveiro(&cofre).expect("conta");
    let sem_entrada = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê chaveiro")
        .is_none();
    assert!(
        sem_entrada,
        "CARIMBAR_KEK vazia não pode gravar no chaveiro"
    );
    let erro = Bootstrap::novo(Opcoes::default(), env, &ChaveiroFalho)
        .resolver_kek(&cofre)
        .expect_err("resolver_kek com CARIMBAR_KEK vazia");
    assert!(matches!(erro, ErroBootstrap::Kek(_)), "{erro}");
    assert!(!erro.to_string().contains("chaveiro do sistema"), "{erro}");
}

#[test]
fn ambiente_do_processo_descarta_entradas_vazias_e_falha_fechado_na_kek() {
    let dir = diretorio("ambiente-vazio");
    let saida = Command::new(std::env::current_exe().expect("binário de teste"))
        .args(["ambiente_vars_do_processo_filho", "--exact"])
        .env(FILHO, "1")
        .env("CARIMBAR_COFRE", "")
        .env("CARIMBAR_JOURNAL", "")
        .env("CARIMBAR_RAIZES", "")
        .env("CARIMBAR_KEK", "")
        .env("HOME", "")
        .env("APPDATA", "")
        .env("XDG_DATA_HOME", dir.join("xdg"))
        .output()
        .expect("processo filho");
    let stdout = String::from_utf8_lossy(&saida.stdout);
    let stderr = String::from_utf8_lossy(&saida.stderr);
    assert!(saida.status.success(), "filho: {stdout}{stderr}");
    assert!(
        stdout.contains("1 passed"),
        "filho não executou: {stdout}{stderr}"
    );
}

#[test]
fn ambiente_vars_do_processo_filho() {
    if std::env::var_os(FILHO).is_none() {
        return;
    }
    let ambiente = AmbienteVars::do_processo();
    assert!(ambiente.carimbar_cofre.is_none());
    assert!(ambiente.carimbar_journal.is_none());
    assert!(ambiente.carimbar_raizes.is_none());
    assert!(ambiente.home.is_none());
    assert!(ambiente.appdata.is_none());
    assert_eq!(
        ambiente.carimbar_kek.as_deref().map(String::as_str),
        Some("")
    );
    let cofre = Bootstrap::novo(
        Opcoes::default(),
        ambiente.clone(),
        &ChaveiroMemoria::novo(),
    )
    .resolver_cofre()
    .expect("cofre padrão");
    assert!(cofre.ends_with("carimbar/cofre.db"), "{}", cofre.display());
    let erro = match Bootstrap::novo(Opcoes::default(), ambiente, &ChaveiroFalho).inicializar() {
        Ok(inicial) => panic!("CARIMBAR_KEK vazia deveria falhar: {inicial:?}"),
        Err(erro) => erro,
    };
    assert!(matches!(erro, ErroBootstrap::Kek(_)), "{erro}");
    assert!(erro.to_string().contains("CARIMBAR_KEK"), "{erro}");
    assert!(!cofre.exists());
}

#[test]
fn init_recusa_chaveiro_com_entrada_para_cofre_ausente() {
    let dir = diretorio("chaveiro-existente");
    let env = ambiente(&dir);
    let cofre = bootstrap::diretorio_dados(&env)
        .expect("dados")
        .join("cofre.db");
    let conta = bootstrap::conta_chaveiro(&cofre).expect("conta");
    let preexistente = [0x5a; TAMANHO_CHAVE];
    let chaveiro = ChaveiroMemoria::novo();
    chaveiro
        .gravar(SERVICO_CHAVEIRO, &conta, &preexistente)
        .expect("grava entrada pré-existente");
    let erro = match Bootstrap::novo(Opcoes::default(), env, &chaveiro).inicializar() {
        Ok(inicial) => panic!("init não pode sobrescrever o chaveiro: {inicial:?}"),
        Err(erro) => erro,
    };
    assert!(matches!(erro, ErroBootstrap::ChaveJaExistente(_)), "{erro}");
    assert!(
        erro.to_string().contains(&cofre.display().to_string()),
        "{erro}"
    );
    let preservada = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê chaveiro")
        .expect("entrada preservada");
    assert_eq!(&preservada[..], &preexistente[..]);
    assert!(!cofre.exists());
}

#[test]
fn init_remove_do_chaveiro_a_kek_gravada_quando_a_criacao_falha() {
    let dir = diretorio("rollback");
    let ocupado = dir.join("ocupado");
    std::fs::write(&ocupado, b"arquivo").expect("arquivo no lugar do diretório");
    let cofre = ocupado.join("cofre.db");
    let opcoes = Opcoes {
        cofre: Some(cofre.clone()),
        journal: Some(dir.join("journal.db")),
        ..Opcoes::default()
    };
    let chaveiro = ChaveiroMemoria::novo();
    let erro = match Bootstrap::novo(opcoes, ambiente(&dir), &chaveiro).inicializar() {
        Ok(inicial) => panic!("init deveria falhar: {inicial:?}"),
        Err(erro) => erro,
    };
    assert!(
        !matches!(erro, ErroBootstrap::ChaveJaExistente(_)),
        "{erro}"
    );
    let conta = bootstrap::conta_chaveiro(&cofre).expect("conta");
    let depois = chaveiro
        .obter(SERVICO_CHAVEIRO, &conta)
        .expect("lê chaveiro");
    assert!(
        depois.is_none(),
        "a KEK desta chamada precisa sair no rollback"
    );
    assert!(!cofre.exists());
}

#[test]
fn cofre_existente_sem_chaveiro_orienta_carimbar_kek() {
    let dir = diretorio("sem-entrada");
    let env = ambiente(&dir);
    let chaveiro = ChaveiroMemoria::novo();
    Bootstrap::novo(
        Opcoes::default().com_kek([0x21; TAMANHO_CHAVE]),
        env.clone(),
        &chaveiro,
    )
    .inicializar()
    .expect("init com KEK explícita");
    let erro = match Bootstrap::novo(Opcoes::default(), env.clone(), &chaveiro).abrir_cofre() {
        Ok(_) => panic!("cofre existente sem entrada no chaveiro deveria falhar"),
        Err(erro) => erro,
    };
    assert!(matches!(erro, ErroBootstrap::ChaveSemEntrada(_)), "{erro}");
    let mensagem = erro.to_string();
    assert!(mensagem.contains("CARIMBAR_KEK"), "{mensagem}");
    assert!(!mensagem.contains("carimbar init"), "{mensagem}");
    let erro = match Bootstrap::novo(Opcoes::default(), env, &chaveiro).inicializar() {
        Ok(_) => panic!("init de cofre existente sem entrada deveria falhar"),
        Err(erro) => erro,
    };
    assert!(matches!(erro, ErroBootstrap::ChaveSemEntrada(_)), "{erro}");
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
        carimbar_kek: Some(Zeroizing::new(kek_env.clone())),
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
