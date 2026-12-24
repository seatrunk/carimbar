//! Testes de transições protegidas e migração de schema do journal.

use carimbar::types::{Cnpj, TpAmb};
use carimbar::{ErroEmissor, EstadoOperacao, Journal, TipoOperacao};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CNPJ: &str = "00000001000136";

fn copia_temporaria(nome: &str) -> PathBuf {
    static SEQUENCIA: AtomicUsize = AtomicUsize::new(0);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let caminho = std::env::temp_dir().join(format!(
        "carimbar-{nome}-{}-{sequencia}-{unico}.db",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&caminho);
    caminho
}

fn fixture_0_0_3() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("fixtures")
        .join("journal_0_0_3.db")
}

fn user_version(caminho: &Path) -> i64 {
    let conn = Connection::open(caminho).expect("abre sqlite");
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("lê user_version")
}

fn fotografar(caminho: &Path) -> Vec<String> {
    let conn = Connection::open(caminho).expect("abre sqlite");
    let mut saida = Vec::new();
    for tabela in [
        "empresas",
        "operacoes",
        "adn_cursor",
        "numeracao",
        "adn_documentos",
    ] {
        let sql = if tabela == "operacoes" {
            "SELECT id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado, xml_preparado, xml_enviado, xml_retorno, chave_nfse, protocolo, erro, criado_em, atualizado_em FROM operacoes"
        } else {
            ""
        };
        let consulta = if sql.is_empty() {
            format!("SELECT * FROM {tabela}")
        } else {
            sql.to_owned()
        };
        let mut stmt = conn.prepare(&consulta).expect("prepara consulta");
        let colunas = stmt.column_count();
        let linhas = stmt
            .query_map([], |row| {
                let mut campos = Vec::new();
                for indice in 0..colunas {
                    let valor: rusqlite::types::Value = row.get(indice)?;
                    campos.push(format!("{valor:?}"));
                }
                Ok(format!("{tabela}:{}", campos.join("|")))
            })
            .expect("consulta")
            .collect::<Result<Vec<_>, _>>()
            .expect("linhas");
        saida.extend(linhas);
    }
    saida.sort();
    saida
}

fn operacao_terminal(journal: &mut Journal, chave: &str, destino: EstadoOperacao) -> i64 {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            chave,
            &carimbar::hash_conteudo(chave),
            "<DPS/>",
        )
        .expect("cria");
    assert!(
        journal
            .reivindicar_envio(operacao.id, "<assinada/>")
            .expect("reivindica")
    );
    match destino {
        EstadoOperacao::Autorizada => journal
            .marcar_autorizada(operacao.id, "chave-sintetica", "<NFSe/>", Some("135"))
            .expect("autorizada"),
        EstadoOperacao::Cancelada => journal
            .marcar_cancelada(operacao.id, "<evento/>")
            .expect("cancelada"),
        EstadoOperacao::Denegada => journal
            .marcar_denegada(operacao.id, "chave-sintetica", Some("135"), "110: denegada")
            .expect("denegada"),
        EstadoOperacao::Rejeitada => journal
            .marcar_rejeitada(operacao.id, "539: rejeitada")
            .expect("rejeitada"),
        outro => panic!("estado terminal inesperado: {outro:?}"),
    }
    operacao.id
}

#[test]
fn journal_novo_nasce_na_versao_1() {
    let caminho = copia_temporaria("novo");
    let journal = Journal::abrir(&caminho).expect("abre novo");
    drop(journal);
    assert_eq!(user_version(&caminho), 1);
}

#[test]
fn migra_journal_0_0_3_preservando_registros() {
    let caminho = copia_temporaria("migracao");
    std::fs::copy(fixture_0_0_3(), &caminho).expect("copia fixture");
    assert_eq!(user_version(&caminho), 0);
    let antes = fotografar(&caminho);

    let journal = Journal::abrir(&caminho).expect("migra");
    assert_eq!(user_version(&caminho), 1);
    let depois = fotografar(&caminho);
    assert_eq!(depois, antes);

    let conn = Connection::open(&caminho).expect("abre migrado");
    let mut stmt = conn
        .prepare("PRAGMA table_info(operacoes)")
        .expect("pragma");
    let colunas = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .expect("colunas")
        .collect::<Result<Vec<_>, _>>()
        .expect("lê colunas");
    assert!(colunas.iter().any(|nome| nome == "id_venda"), "{colunas:?}");
    assert!(
        colunas.iter().any(|nome| nome == "identidade_pedido"),
        "{colunas:?}"
    );
    let tabela_saltos: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'saltos_dps'",
            [],
            |row| row.get(0),
        )
        .expect("tabela saltos");
    assert_eq!(tabela_saltos, 1);
    let indice: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'index' AND name = 'operacoes_id_venda_ativa'",
            [],
            |row| row.get(0),
        )
        .expect("índice id_venda");
    assert_eq!(indice, 1);
    let saltos: i64 = conn
        .query_row("SELECT COUNT(*) FROM saltos_dps", [], |row| row.get(0))
        .expect("conta saltos");
    assert_eq!(saltos, 0);

    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    assert_eq!(
        journal.ambiente_empresa(&empresa).expect("ambiente"),
        TpAmb::Producao
    );
    assert_eq!(
        journal.certificado_producao(&empresa).expect("certificado"),
        Some("cert-sintetico-0".to_owned())
    );
    let autorizada = journal
        .buscar(
            &empresa,
            TpAmb::Producao,
            TipoOperacao::EmitirNfse,
            "DPS-000000000000000000000000000000000000000000000000000001",
        )
        .expect("busca")
        .expect("operação autorizada");
    assert_eq!(autorizada.estado, EstadoOperacao::Autorizada);
    assert_eq!(autorizada.chave_nfse.as_deref(), Some("chave-sintetica-1"));
    assert_eq!(autorizada.xml_retorno.as_deref(), Some("<NFSe/>"));
    assert_eq!(autorizada.criado_em, 1700000200);
    assert_eq!(
        journal
            .total_operacoes(&empresa, TpAmb::Producao)
            .expect("total produção"),
        2
    );
    assert_eq!(
        journal
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total homologação"),
        1
    );
    assert_eq!(
        journal
            .adn_cursor(&empresa, TpAmb::Producao)
            .expect("cursor"),
        7
    );
    let documentos = journal
        .adn_documentos(&empresa, TpAmb::Producao)
        .expect("documentos");
    assert_eq!(documentos.len(), 1);
    assert_eq!(documentos[0].nsu, 7);
    assert_eq!(documentos[0].xml, "<NFSeDoc/>");
    assert_eq!(
        journal
            .reservar_numero_nfe(&empresa, TpAmb::Producao, 1)
            .expect("numero"),
        43
    );
}

#[test]
fn versao_futura_falha_sem_tocar_no_arquivo() {
    let caminho = copia_temporaria("futura");
    {
        let conn = Connection::open(&caminho).expect("cria sqlite");
        conn.execute_batch(
            "CREATE TABLE operacoes (id INTEGER PRIMARY KEY, estado TEXT NOT NULL);
             INSERT INTO operacoes (id, estado) VALUES (1, 'autorizada');
             PRAGMA user_version = 99;",
        )
        .expect("prepara versão futura");
    }
    let bytes_antes = std::fs::read(&caminho).expect("lê bytes");
    let modificado_antes = std::fs::metadata(&caminho)
        .expect("lê metadados")
        .modified()
        .expect("mtime");

    let erro = Journal::abrir(&caminho).expect_err("recusa versão futura");
    assert!(matches!(
        erro,
        ErroEmissor::VersaoJournalIncompativel {
            encontrada: 99,
            suportada: 1
        }
    ));

    let bytes_depois = std::fs::read(&caminho).expect("lê bytes");
    let modificado_depois = std::fs::metadata(&caminho)
        .expect("lê metadados")
        .modified()
        .expect("mtime");
    assert_eq!(bytes_depois, bytes_antes);
    assert_eq!(modificado_depois, modificado_antes);
    assert_eq!(user_version(&caminho), 99);
}

fn escrever_journal_1_sem_schema_de_pedido(caminho: &Path) {
    let conn = Connection::open(caminho).expect("cria sqlite");
    conn.execute_batch(
        "CREATE TABLE empresas (
             cnpj TEXT PRIMARY KEY,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('homologacao','producao')),
             certificado_id TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL
         );
         CREATE TABLE operacoes (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             tipo TEXT NOT NULL,
             chave_operacao TEXT NOT NULL,
             hash_conteudo TEXT NOT NULL,
             estado TEXT NOT NULL,
             xml_preparado TEXT NOT NULL,
             xml_enviado TEXT,
             xml_retorno TEXT,
             chave_nfse TEXT,
             protocolo TEXT,
             erro TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             UNIQUE (empresa, ambiente, tipo, chave_operacao)
         );
         CREATE INDEX operacoes_empresa_estado
             ON operacoes (empresa, ambiente, estado);
         CREATE TABLE adn_cursor (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             ultimo_nsu INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente)
         );
         CREATE TABLE numeracao (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             modelo TEXT NOT NULL,
             serie INTEGER NOT NULL,
             ultimo INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, modelo, serie)
         );
         CREATE TABLE adn_documentos (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             nsu INTEGER NOT NULL,
             chave_acesso TEXT,
             tipo_documento TEXT NOT NULL,
             tipo_evento TEXT,
             xml TEXT NOT NULL,
             data_hora_geracao TEXT,
             criado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, nsu)
         );
         INSERT INTO empresas (cnpj, ambiente, certificado_id, criado_em, atualizado_em)
             VALUES ('00000001000136', 'homologacao', 'cert-1', 1700000000, 1700000000);
         INSERT INTO operacoes
             (empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, xml_retorno, chave_nfse, criado_em, atualizado_em)
             VALUES ('00000001000136', 'homologacao', 'nfse:emitir', 'DPS-antiga', 'hash-1',
                     'autorizada', '<DPS/>', '<NFSe/>', 'chave-1', 1700000100, 1700000200);
         PRAGMA user_version = 1;",
    )
    .expect("escreve esquema anterior ao suporte a pedidos");
}

#[test]
fn migra_journal_na_versao_1_sem_colunas_de_pedido_preservando_registros() {
    let caminho = copia_temporaria("migracao-v1");
    escrever_journal_1_sem_schema_de_pedido(&caminho);
    assert_eq!(user_version(&caminho), 1);
    let antes = fotografar(&caminho);
    let colunas_antes: Vec<String> = {
        let conn = Connection::open(&caminho).expect("abre sqlite");
        let mut stmt = conn
            .prepare("PRAGMA table_info(operacoes)")
            .expect("pragma");
        stmt.query_map([], |row| row.get::<_, String>(1))
            .expect("colunas")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê colunas")
    };
    assert!(!colunas_antes.iter().any(|nome| nome == "id_venda"));
    assert!(!colunas_antes.iter().any(|nome| nome == "identidade_pedido"));

    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    {
        let journal = Journal::abrir(&caminho).expect("migra journal na versão 1");
        assert_eq!(user_version(&caminho), 1);
        assert!(journal.saltos_dps(1).expect("saltos").is_empty());
        let operacao = journal.operacao(1).expect("operação preservada");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-1"));
        assert_eq!(operacao.xml_retorno.as_deref(), Some("<NFSe/>"));
        assert_eq!(operacao.criado_em, 1700000100);
        assert_eq!(operacao.id_venda, None);
        assert_eq!(operacao.identidade_pedido, None);
        assert_eq!(
            journal
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            1
        );
        assert_eq!(
            journal.ambiente_empresa(&empresa).expect("ambiente"),
            TpAmb::Homologacao
        );
    }
    assert_eq!(fotografar(&caminho), antes);

    {
        let journal = Journal::abrir(&caminho).expect("reabre journal migrado");
        assert!(journal.saltos_dps(1).expect("saltos").is_empty());
        assert_eq!(
            journal
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            1
        );
    }
    assert_eq!(fotografar(&caminho), antes);

    let conn = Connection::open(&caminho).expect("abre migrado");
    let mut stmt = conn
        .prepare("PRAGMA table_info(operacoes)")
        .expect("pragma");
    let colunas = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .expect("colunas")
        .collect::<Result<Vec<_>, _>>()
        .expect("lê colunas");
    assert!(colunas.iter().any(|nome| nome == "id_venda"), "{colunas:?}");
    assert!(
        colunas.iter().any(|nome| nome == "identidade_pedido"),
        "{colunas:?}"
    );
    let tabela_saltos: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'saltos_dps'",
            [],
            |row| row.get(0),
        )
        .expect("tabela saltos");
    assert_eq!(tabela_saltos, 1);
    let indice: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'index' AND name = 'operacoes_id_venda_ativa'",
            [],
            |row| row.get(0),
        )
        .expect("índice id_venda");
    assert_eq!(indice, 1);
    let saltos: i64 = conn
        .query_row("SELECT COUNT(*) FROM saltos_dps", [], |row| row.get(0))
        .expect("conta saltos");
    assert_eq!(saltos, 0);
}

#[test]
fn estados_terminais_nao_rebaixam_para_desconhecida() {
    let mut journal = Journal::em_memoria().expect("journal");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    journal.garantir_empresa(&empresa).expect("empresa");
    let terminais = [
        EstadoOperacao::Autorizada,
        EstadoOperacao::Cancelada,
        EstadoOperacao::Denegada,
        EstadoOperacao::Rejeitada,
    ];
    for (indice, estado) in terminais.into_iter().enumerate() {
        let chave = format!("DPS-{indice}");
        let id = operacao_terminal(&mut journal, &chave, estado);
        let antes = journal.operacao(id).expect("lê");
        assert_eq!(antes.estado, estado);
        let erro = journal
            .marcar_desconhecida(id, "erro de corrida")
            .expect_err("recusa rebaixamento");
        assert!(matches!(
            erro,
            ErroEmissor::EstadoInvalido {
                id: recusado,
                estado: atual,
                ..
            } if recusado == id && atual == estado.as_str()
        ));
        let depois = journal.operacao(id).expect("lê");
        assert_eq!(depois, antes);
    }
}

type Persistir = fn(&mut Journal, i64) -> Result<(), ErroEmissor>;

struct Caso {
    metodo: &'static str,
    destino: EstadoOperacao,
    permitidas: &'static [EstadoOperacao],
    persistir: Persistir,
}

fn estados() -> [EstadoOperacao; 9] {
    [
        EstadoOperacao::Preparada,
        EstadoOperacao::Enviada,
        EstadoOperacao::Autorizada,
        EstadoOperacao::Rejeitada,
        EstadoOperacao::FalhaAntesDoEnvio,
        EstadoOperacao::Desconhecida,
        EstadoOperacao::Denegada,
        EstadoOperacao::NaoEncontrada,
        EstadoOperacao::Cancelada,
    ]
}

fn persistir_autorizada(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_autorizada(id, "chave-sintetica", "<NFSe/>", Some("135"))
}

fn persistir_rejeitada(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_rejeitada(id, "539: rejeitada")
}

fn persistir_falha_antes_envio(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_falha_antes_envio(id, "falha de transporte")
}

fn persistir_desconhecida(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_desconhecida(id, "108: paralisado")
}

fn persistir_nao_encontrada(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_nao_encontrada(id, "217: nao consta")
}

fn persistir_cancelada(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_cancelada(id, "<evento/>")
}

fn persistir_denegada(journal: &mut Journal, id: i64) -> Result<(), ErroEmissor> {
    journal.marcar_denegada(id, "chave-sintetica", Some("135"), "110: denegada")
}

fn casos() -> Vec<Caso> {
    vec![
        Caso {
            metodo: "marcar_autorizada",
            destino: EstadoOperacao::Autorizada,
            permitidas: &[
                EstadoOperacao::Preparada,
                EstadoOperacao::Enviada,
                EstadoOperacao::Desconhecida,
            ],
            persistir: persistir_autorizada,
        },
        Caso {
            metodo: "marcar_rejeitada",
            destino: EstadoOperacao::Rejeitada,
            permitidas: &[EstadoOperacao::Enviada, EstadoOperacao::Desconhecida],
            persistir: persistir_rejeitada,
        },
        Caso {
            metodo: "marcar_falha_antes_envio",
            destino: EstadoOperacao::FalhaAntesDoEnvio,
            permitidas: &[EstadoOperacao::Enviada],
            persistir: persistir_falha_antes_envio,
        },
        Caso {
            metodo: "marcar_desconhecida",
            destino: EstadoOperacao::Desconhecida,
            permitidas: &[EstadoOperacao::Enviada, EstadoOperacao::Desconhecida],
            persistir: persistir_desconhecida,
        },
        Caso {
            metodo: "marcar_nao_encontrada",
            destino: EstadoOperacao::NaoEncontrada,
            permitidas: &[EstadoOperacao::Enviada, EstadoOperacao::Desconhecida],
            persistir: persistir_nao_encontrada,
        },
        Caso {
            metodo: "marcar_cancelada",
            destino: EstadoOperacao::Cancelada,
            permitidas: &[
                EstadoOperacao::Autorizada,
                EstadoOperacao::Enviada,
                EstadoOperacao::Desconhecida,
            ],
            persistir: persistir_cancelada,
        },
        Caso {
            metodo: "marcar_denegada",
            destino: EstadoOperacao::Denegada,
            permitidas: &[EstadoOperacao::Enviada, EstadoOperacao::Desconhecida],
            persistir: persistir_denegada,
        },
    ]
}

fn produzir(journal: &mut Journal, chave: &str, alvo: EstadoOperacao) -> Result<i64, ErroEmissor> {
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let (operacao, _) = journal
        .criar(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            chave,
            &carimbar::hash_conteudo(chave),
            "<DPS/>",
        )
        .expect("cria");
    let id = operacao.id;
    if alvo == EstadoOperacao::Preparada {
        return Ok(id);
    }
    assert!(journal.reivindicar_envio(id, "<assinada/>")?);
    match alvo {
        EstadoOperacao::Preparada | EstadoOperacao::Enviada => {}
        EstadoOperacao::Autorizada => persistir_autorizada(journal, id)?,
        EstadoOperacao::Rejeitada => persistir_rejeitada(journal, id)?,
        EstadoOperacao::FalhaAntesDoEnvio => persistir_falha_antes_envio(journal, id)?,
        EstadoOperacao::Desconhecida => persistir_desconhecida(journal, id)?,
        EstadoOperacao::NaoEncontrada => persistir_nao_encontrada(journal, id)?,
        EstadoOperacao::Cancelada => persistir_cancelada(journal, id)?,
        EstadoOperacao::Denegada => persistir_denegada(journal, id)?,
    }
    Ok(id)
}

#[test]
fn matriz_de_transicoes_por_metodo() {
    let mut journal = Journal::em_memoria().expect("journal");
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    journal.garantir_empresa(&empresa).expect("empresa");
    for caso in casos() {
        let metodo = caso.metodo;
        for origem in estados() {
            let origem_txt = origem.as_str();
            let chave = format!("DPS-{metodo}-{origem_txt}");
            let id = produzir(&mut journal, &chave, origem).expect("prepara");
            let antes = journal.operacao(id).expect("lê");
            let resultado = (caso.persistir)(&mut journal, id);
            if caso.permitidas.contains(&origem) {
                assert!(resultado.is_ok(), "{metodo} deveria aceitar {origem:?}");
                let depois = journal.operacao(id).expect("lê");
                assert_eq!(
                    depois.estado, caso.destino,
                    "{metodo} a partir de {origem:?}"
                );
                continue;
            }
            let erro = resultado.expect_err("origem proibida recusada");
            assert!(
                matches!(
                    erro,
                    ErroEmissor::EstadoInvalido {
                        id: recusado,
                        estado,
                        ..
                    } if recusado == id && estado == origem_txt
                ),
                "{metodo} de {origem:?}: {erro:?}"
            );
            assert_eq!(
                journal.operacao(id).expect("lê"),
                antes,
                "{metodo} de {origem:?}"
            );
        }
    }
}

#[test]
fn versao_negativa_falha_sem_tocar_no_arquivo() {
    let caminho = copia_temporaria("negativa");
    {
        let conn = Connection::open(&caminho).expect("cria sqlite");
        conn.execute_batch(
            "CREATE TABLE operacoes (id INTEGER PRIMARY KEY, estado TEXT NOT NULL);
             INSERT INTO operacoes (id, estado) VALUES (1, 'autorizada');
             PRAGMA user_version = -1;",
        )
        .expect("prepara versão negativa");
    }
    let bytes_antes = std::fs::read(&caminho).expect("lê bytes");
    let modificado_antes = std::fs::metadata(&caminho)
        .expect("lê metadados")
        .modified()
        .expect("mtime");

    let erro = Journal::abrir(&caminho).expect_err("recusa negativa");
    assert!(matches!(
        erro,
        ErroEmissor::VersaoJournalIncompativel {
            encontrada: -1,
            suportada: 1
        }
    ));

    let bytes_depois = std::fs::read(&caminho).expect("lê bytes");
    let modificado_depois = std::fs::metadata(&caminho)
        .expect("lê metadados")
        .modified()
        .expect("mtime");
    assert_eq!(bytes_depois, bytes_antes);
    assert_eq!(modificado_depois, modificado_antes);
    assert_eq!(user_version(&caminho), -1);
}

fn escrever_journal_1_anterior_as_reservas_nfe(caminho: &Path) {
    let conn = Connection::open(caminho).expect("cria sqlite");
    conn.execute_batch(
        "CREATE TABLE empresas (
             cnpj TEXT PRIMARY KEY,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('homologacao','producao')),
             certificado_id TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL
         );
         CREATE TABLE operacoes (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             tipo TEXT NOT NULL,
             chave_operacao TEXT NOT NULL,
             hash_conteudo TEXT NOT NULL,
             estado TEXT NOT NULL,
             xml_preparado TEXT NOT NULL,
             xml_enviado TEXT,
             xml_retorno TEXT,
             chave_nfse TEXT,
             protocolo TEXT,
             erro TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             id_venda TEXT,
             identidade_pedido TEXT,
             UNIQUE (empresa, ambiente, tipo, chave_operacao)
         );
         CREATE INDEX operacoes_empresa_estado
             ON operacoes (empresa, ambiente, estado);
         CREATE TABLE adn_cursor (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             ultimo_nsu INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente)
         );
         CREATE TABLE numeracao (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             modelo TEXT NOT NULL,
             serie INTEGER NOT NULL,
             ultimo INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, modelo, serie)
         );
         CREATE TABLE adn_documentos (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             nsu INTEGER NOT NULL,
             chave_acesso TEXT,
             tipo_documento TEXT NOT NULL,
             tipo_evento TEXT,
             xml TEXT NOT NULL,
             data_hora_geracao TEXT,
             criado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, nsu)
         );
         CREATE TABLE saltos_dps (
             operacao INTEGER NOT NULL,
             tentativa INTEGER NOT NULL,
             numero_anterior INTEGER NOT NULL,
             numero_novo INTEGER NOT NULL,
             motivo TEXT NOT NULL,
             em INTEGER NOT NULL,
             PRIMARY KEY (operacao, tentativa)
         );
         CREATE UNIQUE INDEX operacoes_id_venda_ativa
             ON operacoes (empresa, ambiente, id_venda)
             WHERE id_venda IS NOT NULL AND estado != 'rejeitada';
         INSERT INTO empresas (cnpj, ambiente, certificado_id, criado_em, atualizado_em)
             VALUES ('00000001000136', 'homologacao', 'cert-1', 1700000000, 1700000000);
         INSERT INTO operacoes
             (empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, criado_em, atualizado_em)
             VALUES ('00000001000136', 'homologacao', 'nfe:emitir', 'chave-antiga', 'hash-1',
                     'preparada', '<NFe/>', 1700000100, 1700000200);
         PRAGMA user_version = 1;",
    )
    .expect("escreve esquema anterior às reservas de NF-e");
}

#[test]
fn migra_journal_1_sem_reservas_nfe_preservando_registros() {
    let caminho = copia_temporaria("migracao-v1-reservas-nfe");
    escrever_journal_1_anterior_as_reservas_nfe(&caminho);
    assert_eq!(user_version(&caminho), 1);
    let antes = fotografar(&caminho);
    let tabela_antes: i64 = Connection::open(&caminho)
        .expect("abre sqlite")
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name = 'reservas_nfe'",
            [],
            |row| row.get(0),
        )
        .expect("consulta tabela");
    assert_eq!(tabela_antes, 0);

    let journal = Journal::abrir(&caminho).expect("migra journal da versão anterior");
    assert_eq!(user_version(&caminho), 1);
    assert_eq!(fotografar(&caminho), antes);
    let conn = Connection::open(&caminho).expect("abre migrado");
    let tabela_depois: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name = 'reservas_nfe'",
            [],
            |row| row.get(0),
        )
        .expect("consulta tabela");
    assert_eq!(tabela_depois, 1);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let operacao = journal.operacao(1).expect("operação preservada");
    assert_eq!(operacao.chave_operacao, "chave-antiga");
    assert_eq!(operacao.estado, EstadoOperacao::Preparada);
    assert_eq!(
        journal
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    drop(journal);
    let leitor = Connection::open(&caminho).expect("abre leitor");
    leitor
        .execute_batch("BEGIN; SELECT COUNT(*) FROM operacoes;")
        .expect("mantém leitor ativo");
    let reaberto = Journal::abrir(&caminho).expect("abre journal completo com leitor ativo");
    assert_eq!(user_version(&caminho), 1);
    drop(leitor);
    assert_eq!(
        reaberto
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
}

fn fotografar_completo(caminho: &Path) -> Vec<String> {
    let conn = Connection::open(caminho).expect("abre sqlite");
    let mut tabelas = Vec::new();
    let mut stmt = conn
        .prepare(
            "SELECT name FROM sqlite_master
             WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
        )
        .expect("prepara tabelas");
    let nomes = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .expect("consulta tabelas")
        .collect::<Result<Vec<_>, _>>()
        .expect("nomes");
    drop(stmt);
    for tabela in nomes {
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM {tabela}"))
            .expect("prepara consulta");
        let colunas = stmt.column_count();
        let linhas = stmt
            .query_map([], |row| {
                let mut campos = Vec::new();
                for indice in 0..colunas {
                    let valor: rusqlite::types::Value = row.get(indice)?;
                    campos.push(format!("{valor:?}"));
                }
                Ok(format!("{tabela}:{}", campos.join("|")))
            })
            .expect("consulta")
            .collect::<Result<Vec<_>, _>>()
            .expect("linhas");
        tabelas.extend(linhas);
    }
    tabelas.sort();
    tabelas
}

fn chave_dps_migracao(numero: u64) -> String {
    format!("DPS355030810000000100013600001{numero:015}")
}

fn escrever_journal_1_completo_sem_tentativas(caminho: &Path) {
    let chave_dps = chave_dps_migracao(8);
    let conn = Connection::open(caminho).expect("cria sqlite");
    conn.execute_batch(&format!(
        "CREATE TABLE empresas (
             cnpj TEXT PRIMARY KEY,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('homologacao','producao')),
             certificado_id TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL
         );
         CREATE TABLE operacoes (
             id INTEGER PRIMARY KEY AUTOINCREMENT,
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             tipo TEXT NOT NULL,
             chave_operacao TEXT NOT NULL,
             hash_conteudo TEXT NOT NULL,
             estado TEXT NOT NULL,
             xml_preparado TEXT NOT NULL,
             xml_enviado TEXT,
             xml_retorno TEXT,
             chave_nfse TEXT,
             protocolo TEXT,
             erro TEXT,
             criado_em INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             id_venda TEXT,
             identidade_pedido TEXT,
             UNIQUE (empresa, ambiente, tipo, chave_operacao)
         );
         CREATE INDEX operacoes_empresa_estado
             ON operacoes (empresa, ambiente, estado);
         CREATE TABLE adn_cursor (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             ultimo_nsu INTEGER NOT NULL,
             atualizado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente)
         );
         CREATE TABLE numeracao (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             modelo TEXT NOT NULL,
             serie INTEGER NOT NULL,
             ultimo INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, modelo, serie)
         );
         CREATE TABLE adn_documentos (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL,
             nsu INTEGER NOT NULL,
             chave_acesso TEXT,
             tipo_documento TEXT NOT NULL,
             tipo_evento TEXT,
             xml TEXT NOT NULL,
             data_hora_geracao TEXT,
             criado_em INTEGER NOT NULL,
             PRIMARY KEY (empresa, ambiente, nsu)
         );
         CREATE TABLE saltos_dps (
             operacao INTEGER NOT NULL,
             tentativa INTEGER NOT NULL,
             numero_anterior INTEGER NOT NULL,
             numero_novo INTEGER NOT NULL,
             motivo TEXT NOT NULL,
             em INTEGER NOT NULL,
             PRIMARY KEY (operacao, tentativa)
         );
         CREATE UNIQUE INDEX operacoes_id_venda_ativa
             ON operacoes (empresa, ambiente, id_venda)
             WHERE id_venda IS NOT NULL AND estado != 'rejeitada';
         CREATE TABLE reservas_nfe (
             empresa TEXT NOT NULL,
             ambiente TEXT NOT NULL CHECK (ambiente IN ('producao','homologacao')),
             serie INTEGER NOT NULL,
             numero INTEGER NOT NULL,
             operacao INTEGER NOT NULL,
             em_voo INTEGER NOT NULL DEFAULT 0,
             PRIMARY KEY (empresa, ambiente, serie, numero)
         );
         INSERT INTO empresas (cnpj, ambiente, certificado_id, criado_em, atualizado_em)
             VALUES ('00000001000136', 'homologacao', 'cert-1', 1700000000, 1700000000);
         INSERT INTO operacoes
             (id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, xml_enviado, criado_em, atualizado_em, id_venda, identidade_pedido)
             VALUES (1, '00000001000136', 'homologacao', 'nfse:emitir', '{chave_dps}',
                     'hash-1', 'preparada', '<DPS/>', NULL, 1700000100, 1700000200,
                     'venda-legado', 'identidade-legado');
         INSERT INTO operacoes
             (id, empresa, ambiente, tipo, chave_operacao, hash_conteudo, estado,
              xml_preparado, xml_enviado, criado_em, atualizado_em)
             VALUES (2, '00000001000136', 'homologacao', 'nfe:emitir', 'chave-nfe',
                     'hash-2', 'enviada', '<NFe/>', '<NFeAssinada/>', 1700000300, 1700000400);
         INSERT INTO adn_cursor (empresa, ambiente, ultimo_nsu, atualizado_em)
             VALUES ('00000001000136', 'homologacao', 9, 1700000500);
         INSERT INTO numeracao (empresa, ambiente, modelo, serie, ultimo)
             VALUES ('00000001000136', 'homologacao', '55', 1, 42);
         INSERT INTO numeracao (empresa, ambiente, modelo, serie, ultimo)
             VALUES ('00000001000136', 'homologacao', 'DPS', 1, 7);
         INSERT INTO adn_documentos
             (empresa, ambiente, nsu, chave_acesso, tipo_documento, tipo_evento, xml,
              data_hora_geracao, criado_em)
             VALUES ('00000001000136', 'homologacao', 9, NULL, 'NFSE', NULL, '<NFSeDoc/>',
                     '2026-01-01T00:00:00-03:00', 1700000600);
         INSERT INTO saltos_dps
             (operacao, tentativa, numero_anterior, numero_novo, motivo, em)
             VALUES (1, 1, 5, 7, 'E0014', 1700000700);
         INSERT INTO reservas_nfe
             (empresa, ambiente, serie, numero, operacao, em_voo)
             VALUES ('00000001000136', 'homologacao', 1, 9, 2, 1700000999);
         PRAGMA user_version = 1;"
    ))
    .expect("escreve journal v1 completo");
}

fn contar_tentativas(caminho: &Path) -> i64 {
    let conn = Connection::open(caminho).expect("abre sqlite");
    conn.query_row("SELECT COUNT(*) FROM tentativas_envio", [], |row| {
        row.get(0)
    })
    .expect("conta tentativas")
}

#[test]
fn journal_novo_cria_schema_de_tentativas() {
    let caminho = copia_temporaria("novo-tentativas");
    {
        let journal = Journal::abrir(&caminho).expect("abre novo");
        let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
        assert_eq!(
            journal
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            0
        );
    }
    assert_eq!(user_version(&caminho), 1);
    let conn = Connection::open(&caminho).expect("sqlite");
    let tabela: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'table' AND name = 'tentativas_envio'",
            [],
            |row| row.get(0),
        )
        .expect("tabela");
    let indice: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'index' AND name = 'tentativas_envio_operacao'",
            [],
            |row| row.get(0),
        )
        .expect("índice");
    assert_eq!(tabela, 1);
    assert_eq!(indice, 1);
}

#[test]
fn migra_journal_1_sem_tentativas_preservando_tudo_e_reabertura_idempotente() {
    use carimbar::{ReservaEnvioNfse, SituacaoEnvio};
    let caminho = copia_temporaria("migracao-v1-tentativas");
    escrever_journal_1_completo_sem_tentativas(&caminho);
    let antes = fotografar_completo(&caminho);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let chave_legada = chave_dps_migracao(8);
    {
        let journal = Journal::abrir(&caminho).expect("migra");
        assert_eq!(user_version(&caminho), 1);
        assert_eq!(fotografar_completo(&caminho).len(), antes.len());
        for linha in &antes {
            assert!(
                fotografar_completo(&caminho).contains(linha),
                "linha preservada ausente: {linha}"
            );
        }
        assert_eq!(
            journal
                .situacao_envio(1, &chave_legada)
                .expect("situação legada"),
            SituacaoEnvio::PrimeiroEnvio
        );
        assert_eq!(
            journal.situacao_envio_atual(2).expect("situação enviada"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal
                .adn_cursor(&empresa, TpAmb::Homologacao)
                .expect("cursor"),
            9
        );
        assert_eq!(
            journal
                .ultimo_numero_dps(&empresa, TpAmb::Homologacao, 1)
                .expect("numeração DPS"),
            Some(7)
        );
        assert_eq!(
            journal
                .adn_documentos(&empresa, TpAmb::Homologacao)
                .expect("documentos")
                .len(),
            1
        );
        assert_eq!(journal.saltos_dps(1).expect("saltos").len(), 1);
        assert!(
            journal
                .conferir_reserva_nfe(2, &empresa, TpAmb::Homologacao, 1, 9)
                .is_ok()
        );
        assert_eq!(
            journal
                .buscar_por_id_venda(&empresa, TpAmb::Homologacao, "venda-legado")
                .expect("busca")
                .expect("legado")
                .id,
            1
        );
        assert_eq!(contar_tentativas(&caminho), 0);
    }
    let depois_primeira = fotografar_completo(&caminho);
    for linha in &antes {
        assert!(depois_primeira.contains(linha));
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        assert_eq!(user_version(&caminho), 1);
        assert_eq!(
            journal.situacao_envio(1, &chave_legada).expect("situação"),
            SituacaoEnvio::PrimeiroEnvio
        );
        let resultado = journal
            .reservar_envio_nfse(1, "<DPS assinada/>", 2_000)
            .expect("reserva");
        assert!(matches!(
            resultado,
            ReservaEnvioNfse::Reservada { operacao: 1, .. }
        ));
    }
    let com_evidencia = fotografar_completo(&caminho);
    assert_eq!(contar_tentativas(&caminho), 1);
    for _ in 0..2 {
        let journal = Journal::abrir(&caminho).expect("reabre");
        assert_eq!(user_version(&caminho), 1);
        assert_eq!(fotografar_completo(&caminho), com_evidencia);
        assert_eq!(
            journal.situacao_envio(1, &chave_legada).expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal.operacao(1).expect("op").estado,
            EstadoOperacao::Enviada
        );
        assert_eq!(journal.saltos_dps(1).expect("saltos").len(), 1);
    }
}

#[test]
fn reabertura_repetida_do_fixture_preserva_registros_e_situacao() {
    use carimbar::SituacaoEnvio;
    let caminho = copia_temporaria("fixture-reabre");
    std::fs::copy(fixture_0_0_3(), &caminho).expect("copia fixture");
    let antes = fotografar(&caminho);
    let empresa = Cnpj::parse(CNPJ).expect("CNPJ");
    let chave_autorizada = "DPS-000000000000000000000000000000000000000000000000000001";
    let chave_cancelamento = "EVT-000000000000000000000000000000000000000000000000000001";
    for _ in 0..2 {
        let journal = Journal::abrir(&caminho).expect("abre");
        assert_eq!(user_version(&caminho), 1);
        assert_eq!(fotografar(&caminho), antes);
        assert_eq!(contar_tentativas(&caminho), 0);
        assert_eq!(
            journal
                .situacao_envio(1, chave_autorizada)
                .expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal
                .situacao_envio(2, chave_cancelamento)
                .expect("situação"),
            SituacaoEnvio::PrimeiroEnvio
        );
        assert_eq!(
            journal
                .total_operacoes(&empresa, TpAmb::Producao)
                .expect("total"),
            2
        );
        assert_eq!(
            journal
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            1
        );
    }
}

#[test]
fn migra_journal_1_com_tentativas_sem_indice_criando_indice() {
    use carimbar::SituacaoEnvio;
    let caminho = copia_temporaria("migracao-indice-tentativas");
    escrever_journal_1_completo_sem_tentativas(&caminho);
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TABLE tentativas_envio (
                 id INTEGER PRIMARY KEY AUTOINCREMENT,
                 operacao INTEGER NOT NULL,
                 identidade_fiscal TEXT NOT NULL,
                 numero_tentativa INTEGER NOT NULL,
                 primeiro_envio INTEGER NOT NULL CHECK (primeiro_envio IN (0,1)),
                 estado TEXT NOT NULL CHECK (
                     estado IN ('reservada','falha_antes_transmissao','pode_ter_chegado')
                 ),
                 reservada_em INTEGER NOT NULL,
                 prazo_em INTEGER NOT NULL,
                 reconciliacao_em INTEGER,
                 atualizada_em INTEGER NOT NULL,
                 UNIQUE (operacao, identidade_fiscal, numero_tentativa)
             );",
        )
        .expect("tabela sem índice");
    }
    let antes = fotografar_completo(&caminho);
    {
        let journal = Journal::abrir(&caminho).expect("migra índice");
        assert_eq!(
            journal.situacao_envio_atual(1).expect("situação"),
            SituacaoEnvio::PrimeiroEnvio
        );
    }
    let conn = Connection::open(&caminho).expect("sqlite");
    let indice: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master
             WHERE type = 'index' AND name = 'tentativas_envio_operacao'",
            [],
            |row| row.get(0),
        )
        .expect("índice");
    assert_eq!(indice, 1);
    assert_eq!(fotografar_completo(&caminho), antes);
}
