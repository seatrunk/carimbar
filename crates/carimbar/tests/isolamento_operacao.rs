//! Testes de isolamento por empresa, ambiente e tipo da fachada.

#![cfg(feature = "fachada")]

use carimbar::nfse::Executor;
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{Emissor, ErroEmissor, Journal, TipoOperacao};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [9; 32];
const CNPJ_PRINCIPAL: &str = "00000001000136";
const CNPJ_FILIAL: &str = "00000001000217";
const CNPJ_OUTRA: &str = "00000002000180";

static SEQUENCIA: AtomicU64 = AtomicU64::new(0);

fn diretorio(nome: &str) -> PathBuf {
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!(
        "carimbar-isolamento-{nome}-{}-{unico}-{sequencia}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("diretório temporário");
    dir
}

fn openssl(args: &[&str]) {
    let saida = Command::new("openssl")
        .args(args)
        .env("CARIMBAR_SENHA_TESTE", SENHA)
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

fn gerar_pfx(dir: &Path, nome: &str, cnpj: &str) -> Vec<u8> {
    let chave = dir.join(format!("{nome}.key"));
    let cert = dir.join(format!("{nome}.pem"));
    let pfx = dir.join(format!("{nome}.p12"));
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
        chave.to_str().expect("utf-8"),
        "-out",
        cert.to_str().expect("utf-8"),
        "-subj",
        &format!("/CN=EMPRESA SINTETICA {nome}"),
        "-addext",
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj}"),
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
    std::fs::read(pfx).expect("lê pfx")
}

struct Pki {
    pfx_principal: Vec<u8>,
    pfx_outra: Vec<u8>,
}

fn pki() -> &'static Pki {
    static PKI: OnceLock<Pki> = OnceLock::new();
    PKI.get_or_init(|| {
        let dir = diretorio("pki");
        Pki {
            pfx_principal: gerar_pfx(&dir, "principal", CNPJ_PRINCIPAL),
            pfx_outra: gerar_pfx(&dir, "outra", CNPJ_OUTRA),
        }
    })
}

fn cofre_para(pfx: &[u8], empresa: &Cnpj) -> Cofre {
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(empresa, "a1", pfx, SENHA)
        .expect("importa certificado");
    cofre
}

#[derive(Default)]
struct ExecutorRegistra {
    pedidos: Mutex<Vec<Requisicao>>,
}

impl ExecutorRegistra {
    fn pedidos(&self) -> Vec<Requisicao> {
        self.pedidos.lock().expect("pedidos").clone()
    }
}

impl Executor for ExecutorRegistra {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos
            .lock()
            .expect("pedidos")
            .push(requisicao.clone());
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
            "https://exemplo.invalid".to_owned(),
        )))
    }
}

fn snapshot_banco(caminho: &Path) -> String {
    let conn = rusqlite::Connection::open(caminho).expect("snapshot sqlite");
    let tabelas: Vec<String> = {
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master
                 WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .expect("prepara tabelas");
        stmt.query_map([], |row| row.get::<_, String>(0))
            .expect("consulta tabelas")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê tabelas")
    };
    let mut conteudo = Vec::new();
    for tabela in tabelas {
        conteudo.push(format!("T:{tabela}"));
        let mut stmt = conn
            .prepare(&format!("SELECT * FROM \"{tabela}\""))
            .expect("prepara conteúdo");
        let colunas = stmt.column_count();
        let linhas = stmt
            .query_map([], |row| {
                let mut campos = Vec::new();
                for indice in 0..colunas {
                    let valor: rusqlite::types::Value = row.get(indice)?;
                    campos.push(format!("{valor:?}"));
                }
                Ok(campos.join("|"))
            })
            .expect("consulta conteúdo")
            .collect::<Result<Vec<_>, _>>()
            .expect("lê conteúdo");
        conteudo.extend(linhas);
    }
    carimbar::hash_conteudo(&conteudo.join("\n"))
}

struct Fixture {
    caminho: PathBuf,
    ids: Vec<(TipoOperacao, i64)>,
    segredos: Vec<String>,
}

impl Fixture {
    fn id(&self, tipo: TipoOperacao) -> i64 {
        self.ids
            .iter()
            .find(|(tipo_fixture, _)| *tipo_fixture == tipo)
            .map(|(_, id)| *id)
            .expect("tipo no fixture")
    }
}

fn criar_fixture(caminho: &Path, empresa: &Cnpj) -> Fixture {
    let _ = std::fs::remove_file(caminho);
    let mut journal = Journal::abrir(caminho).expect("journal");
    journal.garantir_empresa(empresa).expect("empresa");
    let tipos = [
        TipoOperacao::EmitirNfse,
        TipoOperacao::CancelarNfse,
        TipoOperacao::EmitirNfe,
        TipoOperacao::CancelarNfe,
        TipoOperacao::CceNfe,
        TipoOperacao::InutilizarNfe,
    ];
    let mut ids = Vec::new();
    let mut segredos = Vec::new();
    for (indice, tipo) in tipos.into_iter().enumerate() {
        let chave = format!("CHAVE-SENTINELA-{indice}");
        let xml = format!("<XML-SENTINELA-{indice}/>");
        let hash = carimbar::hash_conteudo(&xml);
        let (operacao, nova) = journal
            .criar(empresa, TpAmb::Homologacao, tipo, &chave, &hash, &xml)
            .expect("cria operação");
        assert!(nova);
        let venda = format!("VENDA-SENTINELA-{indice}");
        let protocolo = format!("PROTOCOLO-SENTINELA-{indice}");
        ids.push((tipo, operacao.id));
        segredos.extend([chave, xml, venda.clone(), protocolo.clone()]);
        let conn = rusqlite::Connection::open(caminho).expect("segunda conexão");
        conn.execute(
            "UPDATE operacoes SET id_venda = ?1, protocolo = ?2 WHERE id = ?3",
            rusqlite::params![venda, protocolo, operacao.id],
        )
        .expect("marca sentinelas");
    }
    segredos.extend([
        CNPJ_PRINCIPAL.to_owned(),
        CNPJ_FILIAL.to_owned(),
        CNPJ_OUTRA.to_owned(),
    ]);
    Fixture {
        caminho: caminho.to_path_buf(),
        ids,
        segredos,
    }
}

#[derive(Debug, Clone, Copy)]
enum Metodo {
    ConfirmarNfse,
    ReconciliarNfse,
    GerarDanfse,
    ConfirmarCancelamentoNfse,
    ReconciliarCancelamento,
    IdVenda,
    OperacaoConferida,
    #[cfg(feature = "nfe-sha1")]
    ConfirmarNfe,
    #[cfg(feature = "nfe-sha1")]
    ReconciliarNfe,
    #[cfg(feature = "nfe-sha1")]
    GerarDanfeNfe,
    #[cfg(feature = "nfe-sha1")]
    ConfirmarCancelamentoNfe,
    #[cfg(feature = "nfe-sha1")]
    ConfirmarCceNfe,
    #[cfg(feature = "nfe-sha1")]
    ConfirmarCartaCorrecaoNfe,
    #[cfg(feature = "nfe-sha1")]
    ConfirmarInutilizacaoNfe,
    #[cfg(feature = "nfe-sha1")]
    ConfirmarEventoNfe,
    #[cfg(feature = "nfe-sha1")]
    ReconciliarCancelamentoNfe,
    #[cfg(feature = "nfe-sha1")]
    ReconciliarCceNfe,
    #[cfg(feature = "nfe-sha1")]
    ReconciliarCartaCorrecaoNfe,
    #[cfg(feature = "nfe-sha1")]
    ReconciliarInutilizacaoNfe,
    #[cfg(feature = "nfe-sha1")]
    ReconciliarEventoNfe,
}

struct CasoMetodo {
    metodo: Metodo,
    tipo_valido: TipoOperacao,
    tipo_errado: Option<TipoOperacao>,
}

fn metodos() -> Vec<CasoMetodo> {
    let casos = vec![
        CasoMetodo {
            metodo: Metodo::ConfirmarNfse,
            tipo_valido: TipoOperacao::EmitirNfse,
            tipo_errado: Some(TipoOperacao::CancelarNfse),
        },
        CasoMetodo {
            metodo: Metodo::ReconciliarNfse,
            tipo_valido: TipoOperacao::EmitirNfse,
            tipo_errado: Some(TipoOperacao::CancelarNfse),
        },
        CasoMetodo {
            metodo: Metodo::GerarDanfse,
            tipo_valido: TipoOperacao::EmitirNfse,
            tipo_errado: Some(TipoOperacao::CancelarNfse),
        },
        CasoMetodo {
            metodo: Metodo::ConfirmarCancelamentoNfse,
            tipo_valido: TipoOperacao::CancelarNfse,
            tipo_errado: Some(TipoOperacao::EmitirNfse),
        },
        CasoMetodo {
            metodo: Metodo::ReconciliarCancelamento,
            tipo_valido: TipoOperacao::CancelarNfse,
            tipo_errado: Some(TipoOperacao::EmitirNfse),
        },
        CasoMetodo {
            metodo: Metodo::IdVenda,
            tipo_valido: TipoOperacao::EmitirNfse,
            tipo_errado: None,
        },
        CasoMetodo {
            metodo: Metodo::OperacaoConferida,
            tipo_valido: TipoOperacao::EmitirNfse,
            tipo_errado: None,
        },
    ];
    #[cfg(feature = "nfe-sha1")]
    let casos = {
        let mut casos = casos;
        casos.extend([
            CasoMetodo {
                metodo: Metodo::ConfirmarNfe,
                tipo_valido: TipoOperacao::EmitirNfe,
                tipo_errado: Some(TipoOperacao::EmitirNfse),
            },
            CasoMetodo {
                metodo: Metodo::ReconciliarNfe,
                tipo_valido: TipoOperacao::EmitirNfe,
                tipo_errado: Some(TipoOperacao::EmitirNfse),
            },
            CasoMetodo {
                metodo: Metodo::GerarDanfeNfe,
                tipo_valido: TipoOperacao::EmitirNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ConfirmarCancelamentoNfe,
                tipo_valido: TipoOperacao::CancelarNfe,
                tipo_errado: Some(TipoOperacao::CceNfe),
            },
            CasoMetodo {
                metodo: Metodo::ConfirmarCceNfe,
                tipo_valido: TipoOperacao::CceNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ConfirmarCartaCorrecaoNfe,
                tipo_valido: TipoOperacao::CceNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ConfirmarInutilizacaoNfe,
                tipo_valido: TipoOperacao::InutilizarNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ConfirmarEventoNfe,
                tipo_valido: TipoOperacao::CancelarNfe,
                tipo_errado: Some(TipoOperacao::EmitirNfe),
            },
            CasoMetodo {
                metodo: Metodo::ReconciliarCancelamentoNfe,
                tipo_valido: TipoOperacao::CancelarNfe,
                tipo_errado: Some(TipoOperacao::CceNfe),
            },
            CasoMetodo {
                metodo: Metodo::ReconciliarCceNfe,
                tipo_valido: TipoOperacao::CceNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ReconciliarCartaCorrecaoNfe,
                tipo_valido: TipoOperacao::CceNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ReconciliarInutilizacaoNfe,
                tipo_valido: TipoOperacao::InutilizarNfe,
                tipo_errado: Some(TipoOperacao::CancelarNfe),
            },
            CasoMetodo {
                metodo: Metodo::ReconciliarEventoNfe,
                tipo_valido: TipoOperacao::CancelarNfe,
                tipo_errado: Some(TipoOperacao::EmitirNfe),
            },
        ]);
        casos
    };
    casos
}

fn chamar(metodo: Metodo, emissor: &mut Emissor<'_>, id: i64) -> Result<(), ErroEmissor> {
    match metodo {
        Metodo::ConfirmarNfse => emissor.confirmar_nfse(id).map(|_| ()),
        Metodo::ReconciliarNfse => emissor.reconciliar_nfse(id).map(|_| ()),
        Metodo::GerarDanfse => emissor.gerar_danfse(id).map(|_| ()),
        Metodo::ConfirmarCancelamentoNfse => emissor.confirmar_cancelamento(id).map(|_| ()),
        Metodo::ReconciliarCancelamento => emissor.reconciliar_cancelamento(id).map(|_| ()),
        Metodo::IdVenda => emissor.id_venda_da_operacao(id).map(|_| ()),
        Metodo::OperacaoConferida => emissor.operacao_conferida(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ConfirmarNfe => emissor.confirmar_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ReconciliarNfe => emissor.reconciliar_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::GerarDanfeNfe => emissor.gerar_danfe_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ConfirmarCancelamentoNfe => emissor.confirmar_cancelamento_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ConfirmarCceNfe => emissor.confirmar_cce_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ConfirmarCartaCorrecaoNfe => emissor.confirmar_carta_correcao_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ConfirmarInutilizacaoNfe => emissor.confirmar_inutilizacao_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ConfirmarEventoNfe => emissor.confirmar_evento_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ReconciliarCancelamentoNfe => emissor.reconciliar_cancelamento_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ReconciliarCceNfe => emissor.reconciliar_cce_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ReconciliarCartaCorrecaoNfe => {
            emissor.reconciliar_carta_correcao_nfe(id).map(|_| ())
        }
        #[cfg(feature = "nfe-sha1")]
        Metodo::ReconciliarInutilizacaoNfe => emissor.reconciliar_inutilizacao_nfe(id).map(|_| ()),
        #[cfg(feature = "nfe-sha1")]
        Metodo::ReconciliarEventoNfe => emissor.reconciliar_evento_nfe(id).map(|_| ()),
    }
}

fn sem_vazamento(erro: &ErroEmissor, segredos: &[String]) {
    let texto = erro.to_string();
    for segredo in segredos {
        assert!(!texto.contains(segredo), "erro vazou {segredo}: {texto}");
    }
}

#[test]
fn isolamento_por_empresa_ambiente_tipo_e_id_no_core() {
    let dir = diretorio("casos");
    let principal = Cnpj::parse(CNPJ_PRINCIPAL).expect("CNPJ principal");
    let filial = Cnpj::parse(CNPJ_FILIAL).expect("CNPJ filial");
    let outra = Cnpj::parse(CNPJ_OUTRA).expect("CNPJ outra raiz");
    let pki = pki();
    let casos = metodos();

    {
        let fixture = criar_fixture(&dir.join("outra-raiz.db"), &principal);
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::novo(
            cofre_para(&pki.pfx_outra, &outra),
            Journal::abrir(&fixture.caminho).expect("journal"),
            outra,
            &executor,
        )
        .expect("emissor outra raiz");
        for caso in &casos {
            let id = fixture.id(caso.tipo_valido);
            let antes = snapshot_banco(&fixture.caminho);
            let erro = chamar(caso.metodo, &mut emissor, id).expect_err("outra raiz");
            assert!(
                matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id_erro) if id_erro == id),
                "{:?}: {erro:?}",
                caso.metodo
            );
            sem_vazamento(&erro, &fixture.segredos);
            assert_eq!(snapshot_banco(&fixture.caminho), antes);
        }
        assert!(executor.pedidos().is_empty());
    }

    {
        let fixture = criar_fixture(&dir.join("filial-mesma-raiz.db"), &principal);
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::novo(
            cofre_para(&pki.pfx_principal, &filial),
            Journal::abrir(&fixture.caminho).expect("journal"),
            filial,
            &executor,
        )
        .expect("emissor filial");
        for caso in &casos {
            let id = fixture.id(caso.tipo_valido);
            let antes = snapshot_banco(&fixture.caminho);
            let erro = chamar(caso.metodo, &mut emissor, id).expect_err("filial");
            assert!(
                matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id_erro) if id_erro == id),
                "{:?}: {erro:?}",
                caso.metodo
            );
            sem_vazamento(&erro, &fixture.segredos);
            assert_eq!(snapshot_banco(&fixture.caminho), antes);
        }
        assert!(executor.pedidos().is_empty());
    }

    {
        let fixture = criar_fixture(&dir.join("ambiente-trocado.db"), &principal);
        {
            let journal = Journal::abrir(&fixture.caminho).expect("journal promoção");
            journal
                .promover_empresa(&principal, "a1")
                .expect("promove produção");
        }
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::novo(
            cofre_para(&pki.pfx_principal, &principal),
            Journal::abrir(&fixture.caminho).expect("journal"),
            principal,
            &executor,
        )
        .expect("emissor produção");
        for caso in &casos {
            let id = fixture.id(caso.tipo_valido);
            let antes = snapshot_banco(&fixture.caminho);
            let erro = chamar(caso.metodo, &mut emissor, id).expect_err("ambiente trocado");
            assert!(
                matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id_erro) if id_erro == id),
                "{:?}: {erro:?}",
                caso.metodo
            );
            sem_vazamento(&erro, &fixture.segredos);
            assert_eq!(snapshot_banco(&fixture.caminho), antes);
        }
        assert!(executor.pedidos().is_empty());
    }

    {
        let fixture = criar_fixture(&dir.join("tipo-errado.db"), &principal);
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::novo(
            cofre_para(&pki.pfx_principal, &principal),
            Journal::abrir(&fixture.caminho).expect("journal"),
            principal,
            &executor,
        )
        .expect("emissor principal");
        for caso in &casos {
            let Some(tipo_errado) = caso.tipo_errado else {
                continue;
            };
            let id = fixture.id(tipo_errado);
            let antes = snapshot_banco(&fixture.caminho);
            let erro = chamar(caso.metodo, &mut emissor, id).expect_err("tipo errado");
            assert!(
                matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(id_erro) if id_erro == id),
                "{:?}: {erro:?}",
                caso.metodo
            );
            sem_vazamento(&erro, &fixture.segredos);
            assert_eq!(snapshot_banco(&fixture.caminho), antes);
        }
        assert!(executor.pedidos().is_empty());
    }

    {
        let fixture = criar_fixture(&dir.join("id-inexistente.db"), &principal);
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::novo(
            cofre_para(&pki.pfx_principal, &principal),
            Journal::abrir(&fixture.caminho).expect("journal"),
            principal,
            &executor,
        )
        .expect("emissor principal");
        for caso in &casos {
            let id = 987_654;
            let antes = snapshot_banco(&fixture.caminho);
            let erro = chamar(caso.metodo, &mut emissor, id).expect_err("id inexistente");
            assert!(
                matches!(erro, ErroEmissor::OperacaoNaoEncontrada(id_erro) if id_erro == id),
                "{:?}: {erro:?}",
                caso.metodo
            );
            sem_vazamento(&erro, &fixture.segredos);
            assert_eq!(snapshot_banco(&fixture.caminho), antes);
        }
        assert!(executor.pedidos().is_empty());
    }

    {
        let fixture = criar_fixture(&dir.join("ambiente-ilegivel.db"), &principal);
        let executor = ExecutorRegistra::default();
        let mut emissor = Emissor::novo(
            cofre_para(&pki.pfx_principal, &principal),
            Journal::abrir(&fixture.caminho).expect("journal"),
            principal,
            &executor,
        )
        .expect("emissor principal");
        let conn = rusqlite::Connection::open(&fixture.caminho).expect("sqlite");
        conn.execute_batch("PRAGMA ignore_check_constraints = ON; UPDATE empresas SET ambiente = 'ambiente-invalido'")
            .expect("corrompe ambiente");
        drop(conn);
        for caso in &casos {
            let id = fixture.id(caso.tipo_valido);
            let antes = snapshot_banco(&fixture.caminho);
            let erro = chamar(caso.metodo, &mut emissor, id).expect_err("ambiente ilegível");
            assert!(
                matches!(erro, ErroEmissor::Journal(_)),
                "{:?}: {erro:?}",
                caso.metodo
            );
            sem_vazamento(&erro, &fixture.segredos);
            assert_eq!(snapshot_banco(&fixture.caminho), antes);
        }
        assert!(executor.pedidos().is_empty());
    }
}

#[test]
fn leitura_conferida_devolve_operacao_e_venda_da_empresa() {
    let dir = diretorio("leitura");
    let principal = Cnpj::parse(CNPJ_PRINCIPAL).expect("CNPJ principal");
    let fixture = criar_fixture(&dir.join("journal.db"), &principal);
    let executor = ExecutorRegistra::default();
    let emissor = Emissor::novo(
        cofre_para(&pki().pfx_principal, &principal),
        Journal::abrir(&fixture.caminho).expect("journal"),
        principal,
        &executor,
    )
    .expect("emissor principal");
    for caso in metodos() {
        let id = fixture.id(caso.tipo_valido);
        let operacao = emissor.operacao_conferida(id).expect("operação conferida");
        assert_eq!(operacao.id, id);
        assert_eq!(operacao.empresa, principal);
        assert_eq!(operacao.ambiente, TpAmb::Homologacao);
        let venda = operacao.id_venda.clone().expect("venda sentinela");
        assert_eq!(
            emissor.id_venda_da_operacao(id).expect("venda"),
            Some(venda)
        );
    }
    assert!(executor.pedidos().is_empty());
}
