//! Testes do contexto de operação: matriz de estado por tipo, chave de cada
//! tipo, falha local e recusa por empresa, ambiente e tipo.

#![cfg(feature = "fachada")]

use carimbar::contexto_operacao::AcaoOperacao;
use carimbar::nfse::Executor;
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{
    DesfechoTentativaNfse, Emissor, ErroEmissor, EstadoOperacao, Journal, TipoOperacao,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CNPJ_PRINCIPAL: &str = "00000001000136";
const CNPJ_OUTRA: &str = "00000002000180";
const KEK: [u8; 32] = [7; 32];
const CHAVE_NFSE: &str = "35503080000001000136000000000000000000000000001";
const CHAVE_NFE: &str = "35261100000001000136550010000000011123456788";
const CHAVE_GRAVADA: &str = "SENTINELA-NAO-E-CHAVE-DE-DOCUMENTO";
const INSTANTE: i64 = 1_794_142_800;

const TIPOS: [TipoOperacao; 6] = [
    TipoOperacao::EmitirNfse,
    TipoOperacao::CancelarNfse,
    TipoOperacao::EmitirNfe,
    TipoOperacao::CancelarNfe,
    TipoOperacao::CceNfe,
    TipoOperacao::InutilizarNfe,
];

const ESTADOS: [EstadoOperacao; 9] = [
    EstadoOperacao::Preparada,
    EstadoOperacao::Enviada,
    EstadoOperacao::Autorizada,
    EstadoOperacao::Rejeitada,
    EstadoOperacao::FalhaAntesDoEnvio,
    EstadoOperacao::Desconhecida,
    EstadoOperacao::Denegada,
    EstadoOperacao::NaoEncontrada,
    EstadoOperacao::Cancelada,
];

static SEQUENCIA: AtomicU64 = AtomicU64::new(0);

struct ExecutorNunca;

impl Executor for ExecutorNunca {
    fn executar(&self, _requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
            "https://exemplo.invalid".to_owned(),
        )))
    }
}

fn diretorio(nome: &str) -> PathBuf {
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let dir = std::env::temp_dir().join(format!(
        "carimbar-contexto-{nome}-{}-{unico}-{sequencia}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).expect("diretório temporário");
    dir
}

fn cnpj(texto: &str) -> Cnpj {
    Cnpj::parse(texto).expect("CNPJ sintético")
}

fn emissor_para<'a>(caminho: &Path, empresa: Cnpj, executor: &'a ExecutorNunca) -> Emissor<'a> {
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    Emissor::novo(
        cofre,
        Journal::abrir(caminho).expect("journal"),
        empresa,
        executor,
    )
    .expect("emissor")
}

fn xml_preparado(tipo: TipoOperacao) -> String {
    match tipo {
        TipoOperacao::EmitirNfse => {
            "<DPS xmlns=\"http://www.sped.fazenda.gov.br/nfse\"><infDPS Id=\"DPS-SENTINELA\"/></DPS>"
                .to_owned()
        }
        TipoOperacao::CancelarNfse => format!(
            "<pedRegEvento xmlns=\"http://www.sped.fazenda.gov.br/nfse\">\
             <infPedReg Id=\"PRE-SENTINELA\"><CNPJAutor>{CNPJ_PRINCIPAL}</CNPJAutor>\
             <chNFSe>{CHAVE_NFSE}</chNFSe></infPedReg></pedRegEvento>"
        ),
        TipoOperacao::EmitirNfe => format!(
            "<NFe xmlns=\"http://www.portalfiscal.inf.br/nfe\">\
             <infNFe Id=\"NFe{CHAVE_NFE}\"/></NFe>"
        ),
        TipoOperacao::CancelarNfe | TipoOperacao::CceNfe => format!(
            "<evento xmlns=\"http://www.portalfiscal.inf.br/nfe\">\
             <infEvento Id=\"ID-SENTINELA\"><chNFe>{CHAVE_NFE}</chNFe></infEvento></evento>"
        ),
        TipoOperacao::InutilizarNfe => {
            "<inutNFe><infInut Id=\"ID-SENTINELA\"/></inutNFe>".to_owned()
        }
    }
}

fn criar_operacao(
    journal: &mut Journal,
    empresa: &Cnpj,
    tipo: TipoOperacao,
    chave: &str,
    xml: &str,
) -> i64 {
    let hash = carimbar::hash_conteudo(xml);
    let (operacao, nova) = journal
        .criar(empresa, TpAmb::Homologacao, tipo, chave, &hash, xml)
        .expect("cria operação");
    assert!(nova);
    operacao.id
}

fn criar(journal: &mut Journal, empresa: &Cnpj, tipo: TipoOperacao, sufixo: &str) -> i64 {
    criar_com_xml(journal, empresa, tipo, sufixo, &xml_preparado(tipo))
}

fn criar_com_xml(
    journal: &mut Journal,
    empresa: &Cnpj,
    tipo: TipoOperacao,
    sufixo: &str,
    xml: &str,
) -> i64 {
    let chave = format!("CHAVE-{}-{sufixo}", tipo.as_str());
    criar_operacao(journal, empresa, tipo, &chave, xml)
}

fn levar_a(journal: &mut Journal, id: i64, estado: EstadoOperacao) {
    if estado == EstadoOperacao::Preparada {
        return;
    }
    assert!(
        journal
            .reivindicar_envio(id, "<assinado/>")
            .expect("reivindica envio")
    );
    match estado {
        EstadoOperacao::Preparada | EstadoOperacao::Enviada => {}
        EstadoOperacao::Desconhecida => journal
            .marcar_desconhecida(id, "detalhe")
            .expect("desconhecida"),
        EstadoOperacao::FalhaAntesDoEnvio => journal
            .marcar_falha_antes_envio(id, "detalhe")
            .expect("falha antes do envio"),
        EstadoOperacao::NaoEncontrada => journal
            .marcar_nao_encontrada(id, "detalhe")
            .expect("não encontrada"),
        EstadoOperacao::Rejeitada => journal
            .marcar_rejeitada(id, "573: motivo")
            .expect("rejeitada"),
        EstadoOperacao::Autorizada => journal
            .marcar_autorizada(id, CHAVE_GRAVADA, "<retorno/>", None)
            .expect("autorizada"),
        EstadoOperacao::Cancelada => journal
            .marcar_cancelada(id, "<evento/>")
            .expect("cancelada"),
        EstadoOperacao::Denegada => journal
            .marcar_denegada(id, CHAVE_GRAVADA, None, "110: motivo")
            .expect("denegada"),
    }
}

fn quebrar_leitura_do_journal(caminho: &Path) {
    let conexao = rusqlite::Connection::open(caminho).expect("conexão do journal");
    conexao
        .execute_batch("ALTER TABLE operacoes RENAME COLUMN id_venda TO id_venda_ilegivel")
        .expect("quebra a leitura das operações");
}

fn acao_esperada(tipo: TipoOperacao, estado: EstadoOperacao) -> AcaoOperacao {
    match (tipo, estado) {
        (_, EstadoOperacao::Preparada) => AcaoOperacao::Confirmar,
        (TipoOperacao::CancelarNfse, EstadoOperacao::FalhaAntesDoEnvio) => {
            AcaoOperacao::Reconciliar
        }
        (_, EstadoOperacao::FalhaAntesDoEnvio) => AcaoOperacao::Confirmar,
        (_, EstadoOperacao::Enviada) | (_, EstadoOperacao::Desconhecida) => {
            AcaoOperacao::Reconciliar
        }
        (TipoOperacao::EmitirNfse, EstadoOperacao::NaoEncontrada)
        | (TipoOperacao::CancelarNfse, EstadoOperacao::NaoEncontrada) => AcaoOperacao::Reconciliar,
        (_, EstadoOperacao::NaoEncontrada) => AcaoOperacao::Confirmar,
        (_, EstadoOperacao::Rejeitada) => AcaoOperacao::Corrigir,
        (_, EstadoOperacao::Autorizada)
        | (_, EstadoOperacao::Cancelada)
        | (_, EstadoOperacao::Denegada) => AcaoOperacao::Nenhuma,
    }
}

fn texto_esperado(acao: AcaoOperacao) -> &'static str {
    match acao {
        AcaoOperacao::Confirmar => "confirmar",
        AcaoOperacao::Reconciliar => "reconciliar",
        AcaoOperacao::Corrigir => "corrigir",
        AcaoOperacao::Recuperar => "recuperar",
        AcaoOperacao::Nenhuma => "nenhuma",
    }
}

#[test]
fn matriz_de_estado_e_tipo_no_contexto() {
    let dir = diretorio("matriz");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let mut casos = Vec::new();
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        for tipo in TIPOS {
            for estado in ESTADOS {
                let sufixo = format!("{}-{}", tipo.as_str(), estado.as_str());
                let id = criar(&mut journal, &empresa, tipo, &sufixo);
                levar_a(&mut journal, id, estado);
                casos.push((tipo, estado, id));
            }
        }
    }

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    assert_eq!(casos.len(), 54);
    for (tipo, estado, id) in casos {
        let contexto = emissor.contexto_operacao(id).expect("contexto");
        assert_eq!(contexto.operacao, id);
        assert_eq!(contexto.tipo, tipo, "{tipo:?}");
        assert_eq!(contexto.estado, estado, "{tipo:?} {estado:?}");
        let esperada = acao_esperada(tipo, estado);
        assert_eq!(contexto.acao, esperada, "{tipo:?} {estado:?}");
        assert_eq!(
            contexto.acao.as_str(),
            texto_esperado(esperada),
            "{tipo:?} {estado:?}"
        );
    }
}

#[test]
fn falha_antes_do_envio_sem_pode_ter_chegado_continua_confirmando() {
    let dir = diretorio("falha-transmissao");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let id = criar(
            &mut journal,
            &empresa,
            TipoOperacao::CancelarNfse,
            "sem-chegada",
        );
        assert!(
            journal
                .reivindicar_envio(id, "<assinado/>")
                .expect("reivindica envio")
        );
        let tentativa = journal
            .tentativa_atual(id)
            .expect("tentativa atual")
            .expect("tentativa reservada");
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa.id,
                    DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                        erro: "detalhe".to_owned(),
                    },
                    INSTANTE,
                )
                .expect("conclui tentativa")
        );
        id
    };

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    assert_eq!(
        emissor
            .journal()
            .situacao_envio_atual(id)
            .expect("situação de envio"),
        carimbar::SituacaoEnvio::FalhaAntesDaTransmissao
    );
    let contexto = emissor.contexto_operacao(id).expect("contexto");
    assert_eq!(contexto.estado, EstadoOperacao::FalhaAntesDoEnvio);
    assert_eq!(contexto.acao, AcaoOperacao::Confirmar);
}

#[test]
fn chave_do_contexto_e_a_chave_do_documento() {
    let dir = diretorio("chaves");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let mut casos = Vec::new();
    let sem_chave;
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        for (tipo, chave, esperada) in [
            (
                TipoOperacao::EmitirNfse,
                "PRE-NFSE-SENTINELA",
                Some(CHAVE_GRAVADA),
            ),
            (
                TipoOperacao::CancelarNfse,
                "PRE-EVENTO-NFSE-SENTINELA",
                Some(CHAVE_NFSE),
            ),
            (TipoOperacao::EmitirNfe, CHAVE_NFE, Some(CHAVE_NFE)),
            (
                TipoOperacao::CancelarNfe,
                "ID110111-EVENTO-SENTINELA",
                Some(CHAVE_NFE),
            ),
            (
                TipoOperacao::CceNfe,
                "ID110110-EVENTO-SENTINELA",
                Some(CHAVE_NFE),
            ),
            (TipoOperacao::InutilizarNfe, "ID-INUTILIZACAO", None),
        ] {
            let id = criar_operacao(&mut journal, &empresa, tipo, chave, &xml_preparado(tipo));
            levar_a(&mut journal, id, EstadoOperacao::Autorizada);
            casos.push((tipo, esperada, id));
        }
        sem_chave = criar(
            &mut journal,
            &empresa,
            TipoOperacao::EmitirNfse,
            "sem-chave",
        );
    }

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    assert_eq!(casos.len(), 6);
    for (tipo, esperada, id) in casos {
        let chave = emissor.contexto_operacao(id).expect("contexto").chave;
        assert_eq!(chave.as_deref(), esperada, "{tipo:?}");
    }
    let preparada = emissor.contexto_operacao(sem_chave).expect("contexto");
    assert_eq!(preparada.estado, EstadoOperacao::Preparada);
    assert!(preparada.chave.is_none());
}

#[test]
fn falha_local_recupera_so_a_operacao_autorizada() {
    let dir = diretorio("falha-local");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let mut casos = Vec::new();
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        for estado in [
            EstadoOperacao::Preparada,
            EstadoOperacao::Autorizada,
            EstadoOperacao::Cancelada,
        ] {
            let sufixo = format!("falha-local-{}", estado.as_str());
            let id = criar(&mut journal, &empresa, TipoOperacao::EmitirNfe, &sufixo);
            levar_a(&mut journal, id, estado);
            casos.push((estado, id));
        }
    }

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    for (estado, id) in casos {
        let contexto = emissor.contexto_operacao(id).expect("contexto");
        assert_eq!(contexto.estado, estado);
        let com_falha = contexto.clone().com_falha_local();
        assert_eq!(com_falha.operacao, id);
        assert_eq!(com_falha.chave, contexto.chave);
        if matches!(
            estado,
            EstadoOperacao::Autorizada | EstadoOperacao::Cancelada
        ) {
            assert_eq!(com_falha.acao, AcaoOperacao::Recuperar);
        } else {
            assert_eq!(com_falha.acao, contexto.acao);
        }
    }
}

#[test]
fn contexto_recusa_id_de_outra_empresa() {
    let dir = diretorio("outra-empresa");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        criar(&mut journal, &empresa, TipoOperacao::CancelarNfse, "alheia")
    };

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, cnpj(CNPJ_OUTRA), &executor);
    let erro = emissor.contexto_operacao(id).expect_err("outra empresa");
    assert!(
        matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(alheio) if alheio == id),
        "{erro:?}"
    );
    assert!(emissor.contexto_do_erro(id, &erro).is_none());
}

#[test]
fn contexto_recusa_operacao_de_outro_ambiente() {
    let dir = diretorio("outro-ambiente");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        criar(&mut journal, &empresa, TipoOperacao::EmitirNfse, "ambiente")
    };
    {
        let journal = Journal::abrir(&caminho).expect("journal");
        journal
            .promover_empresa(&empresa, "a1")
            .expect("promove produção");
    }

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    let erro = emissor.contexto_operacao(id).expect_err("outro ambiente");
    assert!(
        matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(alheio) if alheio == id),
        "{erro:?}"
    );
    assert!(emissor.contexto_do_erro(id, &erro).is_none());
}

#[test]
fn contexto_do_erro_recusa_id_inexistente() {
    let dir = diretorio("inexistente");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        criar(
            &mut journal,
            &empresa,
            TipoOperacao::EmitirNfse,
            "existente",
        );
    }

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    let erro = emissor.contexto_operacao(999).expect_err("inexistente");
    assert!(
        matches!(erro, ErroEmissor::OperacaoNaoEncontrada(999)),
        "{erro:?}"
    );
    assert!(emissor.contexto_do_erro(999, &erro).is_none());
    assert!(emissor.contexto_do_erro(1, &erro).is_none());
}

#[test]
fn contexto_do_erro_recusa_id_de_outro_tipo() {
    let dir = diretorio("outro-tipo");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let (emitir_nfe, emitir_nfse) = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let emitir_nfe = criar(&mut journal, &empresa, TipoOperacao::EmitirNfe, "cruzado");
        levar_a(&mut journal, emitir_nfe, EstadoOperacao::Enviada);
        let emitir_nfse = criar(
            &mut journal,
            &empresa,
            TipoOperacao::EmitirNfse,
            "preparada",
        );
        (emitir_nfe, emitir_nfse)
    };

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    let erro = emissor.gerar_danfse(emitir_nfe).expect_err("tipo alheio");
    assert!(
        matches!(erro, ErroEmissor::OperacaoDeOutraEmpresa(alheio) if alheio == emitir_nfe),
        "{erro:?}"
    );
    assert!(emissor.contexto_do_erro(emitir_nfe, &erro).is_none());

    let do_tipo_certo = emissor
        .gerar_danfse(emitir_nfse)
        .expect_err("estado sem XML");
    let contexto = emissor
        .contexto_do_erro(emitir_nfse, &do_tipo_certo)
        .expect("contexto do tipo certo");
    assert_eq!(contexto.operacao, emitir_nfse);
    assert_eq!(contexto.estado, EstadoOperacao::Preparada);
    assert_eq!(contexto.acao, AcaoOperacao::Confirmar);
}

#[test]
fn contexto_do_erro_devolve_none_quando_a_leitura_falha() {
    use carimbar::contexto_operacao::operacao_do_erro;

    let dir = diretorio("leitura");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let id = criar_com_xml(
            &mut journal,
            &empresa,
            TipoOperacao::CancelarNfse,
            "sem-ped-reg",
            "<pedRegEvento><outro/></pedRegEvento>",
        );
        levar_a(&mut journal, id, EstadoOperacao::Autorizada);
        id
    };

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    let contexto = emissor.contexto_operacao(id).expect("contexto sem chave");
    assert_eq!(contexto.estado, EstadoOperacao::Autorizada);
    assert_eq!(contexto.acao, AcaoOperacao::Nenhuma);
    assert!(contexto.chave.is_none());

    quebrar_leitura_do_journal(&caminho);
    let erro = emissor.contexto_operacao(id).expect_err("leitura quebrada");
    assert!(matches!(erro, ErroEmissor::Journal(_)), "{erro:?}");
    assert!(emissor.contexto_do_erro(id, &erro).is_none());
    assert_eq!(operacao_do_erro(id, &erro), Some(id));
    assert!(
        emissor
            .contexto_do_erro(id, &ErroEmissor::ProducaoBloqueada)
            .is_none()
    );
}

#[test]
fn evento_com_xml_ilegivel_mantem_estado_e_acao_sem_chave() {
    let dir = diretorio("xml-ilegivel");
    let caminho = dir.join("journal.db");
    let empresa = cnpj(CNPJ_PRINCIPAL);
    let mut casos = Vec::new();
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        for (tipo, xml) in [
            (
                TipoOperacao::CancelarNfse,
                "<pedRegEvento><outro/></pedRegEvento>",
            ),
            (
                TipoOperacao::CancelarNfe,
                "<evento xmlns=\"http://www.portalfiscal.inf.br/nfe\">\
                 <infEvento><chNFe>  </chNFe></infEvento></evento>",
            ),
            (TipoOperacao::CceNfe, "isto-nao-e-xml"),
        ] {
            let sufixo = format!("ilegivel-{}", tipo.as_str());
            let id = criar_com_xml(&mut journal, &empresa, tipo, &sufixo, xml);
            levar_a(&mut journal, id, EstadoOperacao::Enviada);
            casos.push((tipo, id));
        }
    }

    let executor = ExecutorNunca;
    let emissor = emissor_para(&caminho, empresa, &executor);
    assert_eq!(casos.len(), 3);
    for (tipo, id) in casos {
        let contexto = emissor.contexto_operacao(id).expect("contexto");
        assert_eq!(contexto.operacao, id, "{tipo:?}");
        assert_eq!(contexto.estado, EstadoOperacao::Enviada, "{tipo:?}");
        assert_eq!(contexto.acao, AcaoOperacao::Reconciliar, "{tipo:?}");
        assert!(contexto.chave.is_none(), "{tipo:?}");
    }
}

#[test]
fn operacao_do_erro_segue_o_que_o_nucleo_aceitou() {
    use carimbar::contexto_operacao::operacao_do_erro;
    use carimbar::nfse::ErroNfse;

    assert!(operacao_do_erro(7, &ErroEmissor::OperacaoDeOutraEmpresa(7)).is_none());
    assert!(operacao_do_erro(7, &ErroEmissor::OperacaoNaoEncontrada(7)).is_none());

    let transporte = ErroEmissor::Nfse(ErroNfse::Transporte("conexão encerrada".to_owned()));
    assert_eq!(operacao_do_erro(7, &transporte), Some(7));

    let leitura = ErroEmissor::Journal("leitura interrompida".to_owned());
    assert_eq!(operacao_do_erro(7, &leitura), Some(7));
}
