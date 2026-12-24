//! Testes de evidência durável de envio e reserva com prazo no journal.

use carimbar::types::{Cnpj, TpAmb};
use carimbar::{ErroEmissor, EstadoOperacao, Journal, TipoOperacao, hash_conteudo};
use rusqlite::Connection;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::Barrier;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const CNPJ: &str = "00000001000136";

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
}

fn caminho_unico(nome: &str) -> PathBuf {
    static SEQUENCIA: AtomicUsize = AtomicUsize::new(0);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let caminho = std::env::temp_dir().join(format!(
        "carimbar-tentativas-{nome}-{}-{sequencia}-{unico}.db",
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

fn chave_dps(numero: u64) -> String {
    format!("DPS355030810000000100013600001{numero:015}")
}

fn criar_operacao(journal: &mut Journal, tipo: TipoOperacao, chave: &str, xml: &str) -> i64 {
    journal.garantir_empresa(&empresa()).expect("empresa");
    let (operacao, _) = journal
        .criar(
            &empresa(),
            TpAmb::Homologacao,
            tipo,
            chave,
            &hash_conteudo(xml),
            xml,
        )
        .expect("cria operação");
    operacao.id
}

fn reservar(journal: &mut Journal, id: i64, xml: &str, instante: i64) -> (i64, i64) {
    use carimbar::ReservaEnvioNfse;
    match journal
        .reservar_envio_nfse(id, xml, instante)
        .expect("reserva")
    {
        ReservaEnvioNfse::Reservada {
            operacao,
            tentativa,
        } => {
            assert_eq!(operacao, id);
            (tentativa.id, i64::from(tentativa.numero_tentativa))
        }
        outro => panic!("esperava reserva, veio {outro:?}"),
    }
}

#[test]
fn pedido_com_mesmo_conteudo_recupera_e_muda_conteudo_conflita() {
    let mut journal = Journal::em_memoria().expect("journal");
    let empresa = empresa();
    journal.garantir_empresa(&empresa).expect("empresa");
    let hash_a = hash_conteudo("<DPS>A</DPS>");
    let (operacao, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-A",
            "venda-a",
            "identidade-a",
            &hash_a,
            "<DPS>A</DPS>",
        )
        .expect("cria pedido");
    assert!(nova);
    assert_eq!(operacao.id_venda.as_deref(), Some("venda-a"));

    let (mesma, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-A",
            "venda-a",
            "identidade-a",
            &hash_a,
            "<DPS>A</DPS>",
        )
        .expect("repete pedido");
    assert!(!nova);
    assert_eq!(mesma.id, operacao.id);

    let erro = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-A",
            "venda-a",
            "identidade-a",
            &hash_conteudo("<DPS>B</DPS>"),
            "<DPS>B</DPS>",
        )
        .expect_err("conteúdo divergente");
    assert!(matches!(
        erro,
        ErroEmissor::ConflitoIdempotencia { chave } if chave == "venda-a"
    ));

    let erro = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-A",
            "venda-a",
            "identidade-b",
            &hash_a,
            "<DPS>A</DPS>",
        )
        .expect_err("identidade divergente");
    assert!(matches!(
        erro,
        ErroEmissor::ConflitoIdempotencia { chave } if chave == "venda-a"
    ));

    let erro = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::CancelarNfse,
            "DPS-A",
            "venda-a",
            "identidade-a",
            &hash_a,
            "<DPS>A</DPS>",
        )
        .expect_err("tipo divergente");
    assert!(matches!(
        erro,
        ErroEmissor::ConflitoIdempotencia { chave } if chave == "venda-a"
    ));

    assert_eq!(
        journal
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        1
    );
    assert_eq!(
        journal.operacao(operacao.id).expect("lê").estado,
        EstadoOperacao::Preparada
    );

    assert!(
        journal
            .reivindicar_envio(operacao.id, "<assinada/>")
            .expect("envia")
    );
    journal
        .marcar_autorizada(operacao.id, "chave-a", "<NFSe/>", Some("135"))
        .expect("autoriza");
    let (autorizada, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-A",
            "venda-a",
            "identidade-a",
            &hash_a,
            "<DPS>A</DPS>",
        )
        .expect("repete após autorização");
    assert!(!nova);
    assert_eq!(autorizada.id, operacao.id);
    assert_eq!(autorizada.estado, EstadoOperacao::Autorizada);
    let erro = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-A",
            "venda-a",
            "identidade-a",
            &hash_conteudo("<DPS>Outro</DPS>"),
            "<DPS>Outro</DPS>",
        )
        .expect_err("mudança após autorização");
    assert!(matches!(
        erro,
        ErroEmissor::ConflitoIdempotencia { chave } if chave == "venda-a"
    ));
    let depois = journal.operacao(operacao.id).expect("lê");
    assert_eq!(depois.estado, EstadoOperacao::Autorizada);
    assert_eq!(depois.xml_retorno.as_deref(), Some("<NFSe/>"));
}

#[test]
fn pedido_cancelado_nao_libera_mesma_venda() {
    let mut journal = Journal::em_memoria().expect("journal");
    let empresa = empresa();
    journal.garantir_empresa(&empresa).expect("empresa");
    let hash = hash_conteudo("<DPS>C</DPS>");
    let (operacao, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-C",
            "venda-c",
            "identidade-c",
            &hash,
            "<DPS>C</DPS>",
        )
        .expect("cria");
    assert!(nova);
    assert!(
        journal
            .reivindicar_envio(operacao.id, "<assinada/>")
            .expect("envia")
    );
    journal
        .marcar_cancelada(operacao.id, "<evento/>")
        .expect("cancela");
    let (repetida, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-C",
            "venda-c",
            "identidade-c",
            &hash,
            "<DPS>C</DPS>",
        )
        .expect("repete cancelada");
    assert!(!nova);
    assert_eq!(repetida.id, operacao.id);
    assert_eq!(repetida.estado, EstadoOperacao::Cancelada);
    let erro = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-C",
            "venda-c",
            "identidade-c",
            &hash_conteudo("<DPS>C2</DPS>"),
            "<DPS>C2</DPS>",
        )
        .expect_err("mudança em cancelada");
    assert!(matches!(
        erro,
        ErroEmissor::ConflitoIdempotencia { chave } if chave == "venda-c"
    ));
    assert_eq!(
        journal
            .buscar_por_id_venda(&empresa, TpAmb::Homologacao, "venda-c")
            .expect("busca")
            .expect("vigente")
            .estado,
        EstadoOperacao::Cancelada
    );
    assert_eq!(
        journal
            .contar_operacoes_ativas_por_id_venda(&empresa, TpAmb::Homologacao, "venda-c")
            .expect("conta"),
        1
    );
    assert!(
        !journal
            .reivindicar_envio(operacao.id, "<outra/>")
            .expect("reivindica")
    );
}

#[test]
fn rejeicao_fiscal_preserva_tentativa_e_permite_novo_pedido() {
    let mut journal = Journal::em_memoria().expect("journal");
    let empresa = empresa();
    journal.garantir_empresa(&empresa).expect("empresa");
    let hash_a = hash_conteudo("<DPS>R1</DPS>");
    let (rejeitada, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-R1",
            "venda-r",
            "identidade-r1",
            &hash_a,
            "<DPS>R1</DPS>",
        )
        .expect("cria");
    assert!(nova);
    assert!(
        journal
            .reivindicar_envio(rejeitada.id, "<assinada/>")
            .expect("envia")
    );
    journal
        .marcar_rejeitada(rejeitada.id, "539: rejeitada")
        .expect("rejeita");
    assert_eq!(
        journal
            .tentativas_envio(rejeitada.id)
            .expect("tentativas")
            .len(),
        1
    );
    let (nova_op, nova) = journal
        .criar_pedido_com_conteudo(
            &empresa,
            TpAmb::Homologacao,
            TipoOperacao::EmitirNfse,
            "DPS-R2",
            "venda-r",
            "identidade-r2",
            &hash_conteudo("<DPS>R2</DPS>"),
            "<DPS>R2</DPS>",
        )
        .expect("novo após rejeição");
    assert!(nova);
    assert_ne!(nova_op.id, rejeitada.id);
    let historico = journal.operacao(rejeitada.id).expect("histórico");
    assert_eq!(historico.estado, EstadoOperacao::Rejeitada);
    assert_eq!(
        journal
            .tentativas_envio(rejeitada.id)
            .expect("tentativas")
            .len(),
        1
    );
    assert_eq!(
        journal
            .total_operacoes(&empresa, TpAmb::Homologacao)
            .expect("total"),
        2
    );
    assert_eq!(
        journal
            .buscar_por_id_venda(&empresa, TpAmb::Homologacao, "venda-r")
            .expect("busca")
            .expect("vigente")
            .id,
        nova_op.id
    );
}

#[test]
fn reivindicar_envio_registra_primeiro_envio_uma_vez() {
    use carimbar::{EstadoTentativa, SituacaoEnvio};
    let mut journal = Journal::em_memoria().expect("journal");
    let chave = chave_dps(1);
    let id = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave,
        "<DPS>1</DPS>",
    );
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::PrimeiroEnvio
    );
    assert!(journal.tentativas_envio(id).expect("tentativas").is_empty());
    assert_eq!(journal.tentativa_atual(id).expect("atual"), None);
    assert!(
        !journal
            .reivindicar_envio(999_999, "<assinada/>")
            .expect("inexistente")
    );
    assert!(matches!(
        journal.situacao_envio(999_999, &chave),
        Err(ErroEmissor::OperacaoNaoEncontrada(999_999))
    ));
    assert!(matches!(
        journal.situacao_envio_atual(999_999),
        Err(ErroEmissor::OperacaoNaoEncontrada(999_999))
    ));
    assert!(
        journal
            .reivindicar_envio(id, "<assinada/>")
            .expect("primeira")
    );
    assert!(
        !journal
            .reivindicar_envio(id, "<assinada/>")
            .expect("segunda")
    );
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(id, "outra-identidade")
            .expect("outra"),
        SituacaoEnvio::PrimeiroEnvio
    );
    let lista = journal.tentativas_envio(id).expect("tentativas");
    assert_eq!(lista.len(), 1);
    let tentativa = &lista[0];
    assert_eq!(tentativa.operacao, id);
    assert_eq!(tentativa.identidade_fiscal, chave);
    assert_eq!(tentativa.numero_tentativa, 1);
    assert!(tentativa.primeiro_envio);
    assert_eq!(tentativa.estado, EstadoTentativa::Reservada);
    assert!(tentativa.reservada_em > 0);
    assert_eq!(tentativa.prazo_em, tentativa.reservada_em + 300);
    assert_eq!(tentativa.reconciliacao_em, None);
    let operacao = journal.operacao(id).expect("operaçao");
    assert_eq!(operacao.estado, EstadoOperacao::Enviada);
    assert_eq!(operacao.xml_enviado.as_deref(), Some("<assinada/>"));
    assert_eq!(
        journal
            .tentativa_atual(id)
            .expect("atual")
            .expect("existe")
            .id,
        tentativa.id
    );
}

#[test]
fn falha_antes_da_transmissao_permite_nova_tentativa() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, SituacaoEnvio};
    let mut journal = Journal::em_memoria().expect("journal");
    let chave = chave_dps(2);
    let id = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave,
        "<DPS>2</DPS>",
    );
    let instante = 1_000_i64;
    let (tentativa_1, numero) = reservar(&mut journal, id, "<xml1/>", instante);
    assert_eq!(numero, 1);
    let primeira = journal.tentativa_atual(id).expect("atual").expect("existe");
    assert_eq!(primeira.id, tentativa_1);
    assert!(primeira.primeiro_envio);
    assert_eq!(primeira.estado, EstadoTentativa::Reservada);
    assert_eq!(primeira.reservada_em, instante);
    assert_eq!(primeira.prazo_em, instante + 300);
    assert_eq!(primeira.reconciliacao_em, None);
    assert_eq!(
        journal.operacao(id).expect("op").estado,
        EstadoOperacao::Enviada
    );
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::PodeTerChegado
    );
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_1,
                DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                    erro: "sem rede".to_owned(),
                },
                instante + 5,
            )
            .expect("falha antes")
    );
    let operacao = journal.operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
    assert_eq!(operacao.erro.as_deref(), Some("sem rede"));
    assert_eq!(operacao.xml_enviado.as_deref(), Some("<xml1/>"));
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::FalhaAntesDaTransmissao
    );
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa_1,
                DesfechoTentativaNfse::Autorizada {
                    chave_nfse: "chave".to_owned(),
                    xml_retorno: "<NFSe/>".to_owned(),
                    protocolo: None,
                },
                instante + 6,
            )
            .expect("autorização após falha")
    );
    assert_eq!(
        journal.operacao(id).expect("op").estado,
        EstadoOperacao::FalhaAntesDoEnvio
    );
    let lista = journal.tentativas_envio(id).expect("tentativas");
    assert_eq!(lista.len(), 1);
    assert_eq!(lista[0].estado, EstadoTentativa::FalhaAntesDaTransmissao);
    assert_eq!(lista[0].atualizada_em, instante + 5);

    let (tentativa_2, numero) = reservar(&mut journal, id, "<xml2/>", instante + 10);
    assert_ne!(tentativa_2, tentativa_1);
    assert_eq!(numero, 2);
    let segunda = journal.tentativa_atual(id).expect("atual").expect("existe");
    assert!(!segunda.primeiro_envio);
    assert_eq!(segunda.estado, EstadoTentativa::Reservada);
    assert_eq!(segunda.reservada_em, instante + 10);
    assert_eq!(
        journal.operacao(id).expect("op").xml_enviado.as_deref(),
        Some("<xml2/>")
    );
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::PodeTerChegado
    );
    let lista = journal.tentativas_envio(id).expect("tentativas");
    assert_eq!(lista.len(), 2);
    assert_eq!(lista[0].id, tentativa_1);
    assert_eq!(lista[0].estado, EstadoTentativa::FalhaAntesDaTransmissao);
    assert_eq!(lista[1].id, tentativa_2);
}

#[test]
fn evidencia_sobrevive_a_404_falha_local_e_reabertura() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, SituacaoEnvio};
    let caminho = caminho_unico("evidencia-404");
    let chave = chave_dps(3);
    let (id, tentativa_id) = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave,
            "<DPS>3</DPS>",
        );
        let (tentativa_id, _) = reservar(&mut journal, id, "<xml/>", 2_000);
        (id, tentativa_id)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_id,
                    DesfechoTentativaNfse::NaoEncontrada {
                        detalhe: "404".to_owned(),
                    },
                    2_001,
                )
                .expect("404")
        );
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::NaoEncontrada
        );
        assert_eq!(
            journal.situacao_envio_atual(id).expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].id, tentativa_id);
        assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre após queda");
        assert_eq!(
            journal.situacao_envio(id, &chave).expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 1);
        assert!(
            journal
                .reivindicar_envio(id, "<xml2/>")
                .expect("reivindica")
        );
        journal
            .marcar_falha_antes_envio(id, "falha local")
            .expect("falha local");
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
        assert_eq!(
            journal.situacao_envio_atual(id).expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 2);
        assert_eq!(lista[0].id, tentativa_id);
        assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
        assert_eq!(lista[1].numero_tentativa, 2);
        assert_eq!(lista[1].estado, EstadoTentativa::Reservada);
        assert!(!lista[1].primeiro_envio);
    }
    {
        let journal = Journal::abrir(&caminho).expect("reabre final");
        assert_eq!(
            journal.situacao_envio(id, &chave).expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 2);
    }
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn conclusao_por_tentativa_preserva_evidencia_anterior_em_emissao_e_cancelamento() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, ReservaEnvioNfse, SituacaoEnvio};
    let cenarios = [
        (TipoOperacao::EmitirNfse, chave_dps(900)),
        (
            TipoOperacao::CancelarNfse,
            format!("EVT{}", &chave_dps(901)[3..]),
        ),
    ];
    for (indice, (tipo, chave)) in cenarios.into_iter().enumerate() {
        let caminho = caminho_unico(&format!("conclusao-tentativa-{indice}"));
        let base = 10_000 + indice as i64 * 1_000;
        let (id, tentativa_1) = {
            let mut journal = Journal::abrir(&caminho).expect("journal");
            let id = criar_operacao(&mut journal, tipo, &chave, "<DPS/>");
            let (tentativa_1, _) = reservar(&mut journal, id, "<xml1/>", base);
            assert!(
                journal
                    .concluir_tentativa_nfse(
                        tentativa_1,
                        DesfechoTentativaNfse::NaoEncontrada {
                            detalhe: "404".to_owned(),
                        },
                        base + 1,
                    )
                    .expect("não encontrada")
            );
            assert_eq!(
                journal.operacao(id).expect("op").estado,
                EstadoOperacao::NaoEncontrada
            );
            assert_eq!(
                journal.situacao_envio(id, &chave).expect("situação"),
                SituacaoEnvio::PodeTerChegado
            );
            (id, tentativa_1)
        };
        let tentativa_2 = {
            let mut journal = Journal::abrir(&caminho).expect("reabre");
            assert!(
                journal
                    .reivindicar_envio(id, "<xml2/>")
                    .expect("reivindica")
            );
            let tentativa_2 = journal
                .tentativa_atual(id)
                .expect("atual")
                .expect("existe")
                .id;
            assert_ne!(tentativa_2, tentativa_1);
            assert!(
                journal
                    .concluir_tentativa_nfse(
                        tentativa_2,
                        DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                            erro: "sem rede".to_owned(),
                        },
                        base + 2,
                    )
                    .expect("falha antes")
            );
            assert_eq!(
                journal.operacao(id).expect("op").estado,
                EstadoOperacao::FalhaAntesDoEnvio
            );
            assert_eq!(
                journal.situacao_envio(id, &chave).expect("situação"),
                SituacaoEnvio::PodeTerChegado
            );
            tentativa_2
        };
        {
            let mut journal = Journal::abrir(&caminho).expect("reabre final");
            let lista = journal.tentativas_envio(id).expect("tentativas");
            assert_eq!(lista.len(), 2);
            assert_eq!(lista[0].id, tentativa_1);
            assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
            assert_eq!(lista[1].id, tentativa_2);
            assert_eq!(lista[1].estado, EstadoTentativa::FalhaAntesDaTransmissao);
            assert_eq!(
                journal.situacao_envio(id, &chave).expect("situação"),
                SituacaoEnvio::PodeTerChegado
            );
            let pendente = journal
                .reservar_envio_nfse(id, "<xml3/>", base + 2)
                .expect("pendente");
            assert!(matches!(
                pendente,
                ReservaEnvioNfse::Pendente { operacao } if operacao == id
            ));
            let reconciliacao = journal
                .reservar_envio_nfse(id, "<xml3/>", base + 300)
                .expect("reconciliação");
            match reconciliacao {
                ReservaEnvioNfse::Reconciliacao {
                    operacao,
                    tentativa,
                } => {
                    assert_eq!(operacao, id);
                    assert_eq!(tentativa.id, tentativa_1);
                    assert_eq!(tentativa.reconciliacao_em, Some(base + 300));
                    assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
                }
                outro => panic!("esperava reconciliação: {outro:?}"),
            }
            let lista = journal.tentativas_envio(id).expect("tentativas");
            assert_eq!(lista.len(), 2);
            assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
            assert_eq!(lista[1].estado, EstadoTentativa::FalhaAntesDaTransmissao);
            assert_eq!(
                journal.operacao(id).expect("op").estado,
                EstadoOperacao::FalhaAntesDoEnvio
            );
        }
        let _ = std::fs::remove_file(&caminho);
    }
}

#[test]
fn falha_local_seguida_de_envio_incerto_e_identidade_diferente_isolada() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, ReservaEnvioNfse, SituacaoEnvio};
    let mut journal = Journal::em_memoria().expect("journal");
    let chave = chave_dps(950);
    let outra = chave_dps(951);
    let id = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave,
        "<DPS>950</DPS>",
    );
    let (tentativa_1, numero) = reservar(&mut journal, id, "<xml1/>", 20_000);
    assert_eq!(numero, 1);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_1,
                DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                    erro: "falha local".to_owned(),
                },
                20_001,
            )
            .expect("falha local")
    );
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::FalhaAntesDaTransmissao
    );
    let (tentativa_2, numero) = reservar(&mut journal, id, "<xml2/>", 20_002);
    assert_eq!(numero, 2);
    assert_ne!(tentativa_2, tentativa_1);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_2,
                DesfechoTentativaNfse::Desconhecida {
                    erro: "timeout".to_owned(),
                },
                20_003,
            )
            .expect("envio incerto")
    );
    assert_eq!(
        journal.situacao_envio(id, &chave).expect("situação"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal.situacao_envio(id, &outra).expect("outra"),
        SituacaoEnvio::PrimeiroEnvio
    );
    let resultado = journal
        .reservar_envio_nfse(id, "<xml3/>", 20_004)
        .expect("reserva");
    assert!(matches!(
        resultado,
        ReservaEnvioNfse::Pendente { operacao } if operacao == id
    ));
    let lista = journal.tentativas_envio(id).expect("tentativas");
    assert_eq!(lista.len(), 2);
    assert_eq!(lista[0].id, tentativa_1);
    assert_eq!(lista[0].estado, EstadoTentativa::FalhaAntesDaTransmissao);
    assert_eq!(lista[1].id, tentativa_2);
    assert_eq!(lista[1].estado, EstadoTentativa::PodeTerChegado);
}

#[test]
fn salto_dps_preserva_evidencia_do_numero_anterior_e_reserva_novo_numero() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, SituacaoEnvio};
    let caminho = caminho_unico("salto-evidencia");
    let antiga = chave_dps(10);
    let nova = chave_dps(11);
    let (id, tentativa_antiga) = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &antiga,
            "<DPS>10</DPS>",
        );
        assert!(
            journal
                .reivindicar_envio(id, "<DPS assinada 10/>")
                .expect("envia")
        );
        let lista = journal.tentativas_envio(id).expect("tentativas");
        (id, lista[0].id)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        assert!(matches!(
            journal.registrar_salto_dps(
                999_999,
                1,
                10,
                11,
                "E0014",
                &nova,
                "<DPS>11</DPS>",
                "<DPS assinada 11/>",
            ),
            Err(ErroEmissor::OperacaoNaoEncontrada(999_999))
        ));
        journal
            .registrar_salto_dps(
                id,
                1,
                10,
                11,
                "E0014",
                &nova,
                "<DPS>11</DPS>",
                "<DPS assinada 11/>",
            )
            .expect("salto");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 2);
        assert_eq!(lista[0].id, tentativa_antiga);
        assert_eq!(lista[0].identidade_fiscal, antiga);
        assert_eq!(lista[0].estado, EstadoTentativa::Reservada);
        assert_eq!(lista[1].identidade_fiscal, nova);
        assert_eq!(lista[1].estado, EstadoTentativa::Reservada);
        assert!(lista[1].primeiro_envio);
        assert_eq!(lista[1].numero_tentativa, 1);
        assert_eq!(
            journal.situacao_envio(id, &antiga).expect("antiga"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal.situacao_envio(id, &nova).expect("nova"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal.situacao_envio_atual(id).expect("atual"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(journal.operacao(id).expect("op").chave_operacao, nova);
        assert!(
            !journal
                .concluir_tentativa_nfse(
                    tentativa_antiga,
                    DesfechoTentativaNfse::Autorizada {
                        chave_nfse: "chave-antiga".to_owned(),
                        xml_retorno: "<NFSe antiga/>".to_owned(),
                        protocolo: Some("111".to_owned()),
                    },
                    9_999,
                )
                .expect("resultado antigo")
        );
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::Enviada
        );
    }
    {
        let journal = Journal::abrir(&caminho).expect("reabre final");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 2);
        assert_eq!(lista[0].identidade_fiscal, antiga);
        assert_eq!(lista[1].identidade_fiscal, nova);
        assert_eq!(
            journal.situacao_envio(id, &antiga).expect("antiga"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal
                .tentativa_atual(id)
                .expect("atual")
                .expect("existe")
                .id,
            lista[1].id
        );
        assert_eq!(journal.saltos_dps(id).expect("saltos").len(), 1);
    }
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn abrir_leitura_nao_migra_e_le_situacao_legada() {
    use carimbar::SituacaoEnvio;
    let caminho = caminho_unico("fixture-leitura");
    std::fs::copy(fixture_0_0_3(), &caminho).expect("copia fixture");
    let chave_autorizada = "DPS-000000000000000000000000000000000000000000000000000001";
    let chave_cancelamento = "EVT-000000000000000000000000000000000000000000000000000001";
    {
        let journal = Journal::abrir_leitura(&caminho).expect("abre leitura");
        assert_eq!(
            journal
                .situacao_envio(1, chave_autorizada)
                .expect("situação autorizada"),
            SituacaoEnvio::PodeTerChegado
        );
        assert_eq!(
            journal
                .situacao_envio(2, chave_cancelamento)
                .expect("situação preparada"),
            SituacaoEnvio::PrimeiroEnvio
        );
        assert_eq!(
            journal
                .situacao_envio(1, &chave_dps(7))
                .expect("situação sem saltos"),
            SituacaoEnvio::PrimeiroEnvio
        );
        assert!(journal.tentativas_envio(1).expect("tentativas").is_empty());
        assert_eq!(journal.tentativa_atual(1).expect("atual"), None);
    }
    let conn = Connection::open(&caminho).expect("abre sqlite");
    let versao: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .expect("versão");
    assert_eq!(versao, 0);
    let tabela: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'tentativas_envio'",
            [],
            |row| row.get(0),
        )
        .expect("tabela");
    assert_eq!(tabela, 0);
    drop(conn);
    let _ = std::fs::remove_file(&caminho);
}

struct Legado {
    preparada_sem_xml: i64,
    preparada_com_xml: i64,
    falha_sem_xml: i64,
    falha_com_xml: i64,
    enviada: i64,
    desconhecida: i64,
    nao_encontrada: i64,
    salto: i64,
}

fn preparar_legado(caminho: &Path) -> Legado {
    let ids = {
        let mut journal = Journal::abrir(caminho).expect("journal");
        let preparada_sem_xml = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(100),
            "<DPS>100</DPS>",
        );
        let preparada_com_xml = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(101),
            "<DPS>101</DPS>",
        );
        let falha_sem_xml = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(102),
            "<DPS>102</DPS>",
        );
        let falha_com_xml = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(103),
            "<DPS>103</DPS>",
        );
        let enviada = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(104),
            "<DPS>104</DPS>",
        );
        let desconhecida = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(105),
            "<DPS>105</DPS>",
        );
        let nao_encontrada = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(106),
            "<DPS>106</DPS>",
        );
        let salto = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(111),
            "<DPS>111</DPS>",
        );
        Legado {
            preparada_sem_xml,
            preparada_com_xml,
            falha_sem_xml,
            falha_com_xml,
            enviada,
            desconhecida,
            nao_encontrada,
            salto,
        }
    };
    let conn = Connection::open(caminho).expect("sqlite");
    conn.execute_batch(&format!(
        "UPDATE operacoes SET estado = 'preparada', xml_enviado = NULL, atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'preparada', xml_enviado = '<enviado/>', atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'falha_antes_envio', xml_enviado = NULL, atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'falha_antes_envio', xml_enviado = '<enviado/>', atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'enviada', xml_enviado = '<enviado/>', atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'desconhecida', xml_enviado = '<enviado/>', atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'nao_encontrada', xml_enviado = '<enviado/>', atualizado_em = 1000 WHERE id = {};
         UPDATE operacoes SET estado = 'preparada', xml_enviado = NULL, atualizado_em = 1000 WHERE id = {};
         INSERT INTO saltos_dps
             (operacao, tentativa, numero_anterior, numero_novo, motivo, em)
             VALUES ({}, 1, 110, 111, 'E0014', 1000);",
        ids.preparada_sem_xml,
        ids.preparada_com_xml,
        ids.falha_sem_xml,
        ids.falha_com_xml,
        ids.enviada,
        ids.desconhecida,
        ids.nao_encontrada,
        ids.salto,
        ids.salto
    ))
    .expect("ajusta legado");
    ids
}

#[test]
fn legado_sem_evidencia_classifica_envio_e_salto_sem_migrar_dados() {
    use carimbar::{EstadoTentativa, SituacaoEnvio};
    let caminho = caminho_unico("legado-estados");
    let ids = preparar_legado(&caminho);
    let mut journal = Journal::abrir(&caminho).expect("journal");
    assert_eq!(
        journal
            .situacao_envio(ids.preparada_sem_xml, &chave_dps(100))
            .expect("preparada sem xml"),
        SituacaoEnvio::PrimeiroEnvio
    );
    assert_eq!(
        journal
            .situacao_envio(ids.preparada_com_xml, &chave_dps(101))
            .expect("preparada com xml"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.falha_sem_xml, &chave_dps(102))
            .expect("falha sem xml"),
        SituacaoEnvio::FalhaAntesDaTransmissao
    );
    assert_eq!(
        journal
            .situacao_envio(ids.falha_com_xml, &chave_dps(103))
            .expect("falha com xml"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.enviada, &chave_dps(104))
            .expect("enviada"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.desconhecida, &chave_dps(105))
            .expect("desconhecida"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.nao_encontrada, &chave_dps(106))
            .expect("nao encontrada"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.salto, &chave_dps(111))
            .expect("salto atual"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.salto, &chave_dps(110))
            .expect("salto anterior"),
        SituacaoEnvio::PodeTerChegado
    );
    assert_eq!(
        journal
            .situacao_envio(ids.salto, &chave_dps(112))
            .expect("fora do salto"),
        SituacaoEnvio::PrimeiroEnvio
    );
    let outra_assinatura = format!("EVT{}", &chave_dps(110)[3..]);
    assert_eq!(outra_assinatura.len(), 45);
    assert_eq!(
        journal
            .situacao_envio(ids.salto, &outra_assinatura)
            .expect("outra assinatura"),
        SituacaoEnvio::PrimeiroEnvio
    );

    let (tentativa_preparada, numero) =
        reservar(&mut journal, ids.preparada_sem_xml, "<ass/>", 1001);
    assert_eq!(numero, 1);
    let lista = journal
        .tentativas_envio(ids.preparada_sem_xml)
        .expect("tentativas");
    assert_eq!(lista.len(), 1);
    assert_eq!(lista[0].id, tentativa_preparada);
    assert!(lista[0].primeiro_envio);
    assert_eq!(
        journal.operacao(ids.preparada_sem_xml).expect("op").estado,
        EstadoOperacao::Enviada
    );

    let (_tentativa_falha, numero) = reservar(&mut journal, ids.falha_sem_xml, "<ass/>", 1001);
    assert_eq!(numero, 2);
    let lista = journal
        .tentativas_envio(ids.falha_sem_xml)
        .expect("tentativas");
    assert_eq!(lista.len(), 2);
    assert_eq!(lista[0].estado, EstadoTentativa::FalhaAntesDaTransmissao);
    assert_eq!(lista[0].numero_tentativa, 1);
    assert!(!lista[0].primeiro_envio);
    assert_eq!(lista[1].estado, EstadoTentativa::Reservada);
    assert_eq!(lista[1].numero_tentativa, 2);
    assert!(!lista[1].primeiro_envio);
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn legado_ambiguo_bloqueia_novo_envio_ate_reconciliacao_exclusiva() {
    use carimbar::{EstadoTentativa, ReservaEnvioNfse, SituacaoEnvio};
    let caminho = caminho_unico("legado-ambiguo");
    let ids = preparar_legado(&caminho);
    let mut journal = Journal::abrir(&caminho).expect("journal");
    let id = ids.enviada;
    assert_eq!(
        journal.situacao_envio_atual(id).expect("situação"),
        SituacaoEnvio::PodeTerChegado
    );
    assert!(journal.tentativas_envio(id).expect("tentativas").is_empty());
    let resultado = journal
        .reservar_envio_nfse(id, "<novo/>", 1299)
        .expect("299 s");
    assert!(matches!(
        resultado,
        ReservaEnvioNfse::Pendente { operacao } if operacao == id
    ));
    let lista = journal.tentativas_envio(id).expect("tentativas");
    assert_eq!(lista.len(), 1);
    assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
    assert_eq!(lista[0].reservada_em, 1000);
    assert_eq!(lista[0].prazo_em, 1300);
    assert_eq!(lista[0].numero_tentativa, 1);
    assert!(!lista[0].primeiro_envio);
    assert_eq!(lista[0].atualizada_em, 1000);
    let operacao = journal.operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Enviada);
    assert_eq!(operacao.xml_enviado.as_deref(), Some("<enviado/>"));
    let resultado = journal
        .reservar_envio_nfse(id, "<novo/>", 1300)
        .expect("300 s");
    match resultado {
        ReservaEnvioNfse::Reconciliacao {
            operacao: alvo,
            tentativa,
        } => {
            assert_eq!(alvo, id);
            assert_eq!(tentativa.id, lista[0].id);
            assert_eq!(tentativa.reconciliacao_em, Some(1300));
            assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
        }
        outro => panic!("esperava reconciliação: {outro:?}"),
    }
    let resultado = journal
        .reservar_envio_nfse(id, "<novo/>", 1301)
        .expect("301 s");
    assert!(matches!(
        resultado,
        ReservaEnvioNfse::Pendente { operacao } if operacao == id
    ));
    assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 1);
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn duas_conexoes_concorrentes_no_prazo_de_300s() {
    use carimbar::ReservaEnvioNfse;
    let caminho = caminho_unico("concorrencia-300");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(200),
            "<DPS>200</DPS>",
        )
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let (tentativa_id, _) = reservar(&mut journal, id, "<xml/>", 1_000);
        assert_eq!(
            journal
                .tentativa_atual(id)
                .expect("atual")
                .expect("existe")
                .id,
            tentativa_id
        );
    }
    let disputar = |instante: i64| {
        let caminho = caminho.clone();
        std::thread::scope(|escopo| {
            let barreira = Arc::new(Barrier::new(2));
            let mut empregos = Vec::new();
            for _ in 0..2 {
                let caminho = caminho.clone();
                let barreira = Arc::clone(&barreira);
                empregos.push(escopo.spawn(move || {
                    let mut journal = Journal::abrir(&caminho).expect("conexão");
                    barreira.wait();
                    journal
                        .reservar_envio_nfse(id, "<xml/>", instante)
                        .expect("reserva")
                }));
            }
            empregos
                .into_iter()
                .map(|emprego| emprego.join().expect("thread"))
                .collect::<Vec<_>>()
        })
    };
    let em_299 = disputar(1_299);
    assert_eq!(em_299.len(), 2);
    for resultado in em_299 {
        assert!(matches!(
            resultado,
            ReservaEnvioNfse::Pendente { operacao } if operacao == id
        ));
    }
    {
        let journal = Journal::abrir(&caminho).expect("journal");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].reconciliacao_em, None);
    }
    let em_300 = disputar(1_300);
    let reconciliacoes = em_300
        .iter()
        .filter(|resultado| matches!(resultado, ReservaEnvioNfse::Reconciliacao { .. }))
        .count();
    let pendentes = em_300
        .iter()
        .filter(|resultado| matches!(resultado, ReservaEnvioNfse::Pendente { .. }))
        .count();
    assert_eq!(reconciliacoes, 1);
    assert_eq!(pendentes, 1);
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].reconciliacao_em, Some(1_300));
        let resultado = journal
            .reservar_envio_nfse(id, "<xml/>", 1_301)
            .expect("301 s");
        assert!(matches!(
            resultado,
            ReservaEnvioNfse::Pendente { operacao } if operacao == id
        ));
    }
    let em_1599 = disputar(1_599);
    assert_eq!(em_1599.len(), 2);
    for resultado in em_1599 {
        assert!(matches!(
            resultado,
            ReservaEnvioNfse::Pendente { operacao } if operacao == id
        ));
    }
    {
        let journal = Journal::abrir(&caminho).expect("journal");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].reconciliacao_em, Some(1_300));
    }
    let em_1600 = disputar(1_600);
    let reconciliacoes = em_1600
        .iter()
        .filter(|resultado| matches!(resultado, ReservaEnvioNfse::Reconciliacao { .. }))
        .count();
    let pendentes = em_1600
        .iter()
        .filter(|resultado| matches!(resultado, ReservaEnvioNfse::Pendente { .. }))
        .count();
    assert_eq!(reconciliacoes, 1);
    assert_eq!(pendentes, 1);
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].reconciliacao_em, Some(1_600));
        let resultado = journal
            .reservar_envio_nfse(id, "<xml/>", 1_601)
            .expect("601 s");
        assert!(matches!(
            resultado,
            ReservaEnvioNfse::Pendente { operacao } if operacao == id
        ));
    }
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn queda_entre_concessao_e_conclusao_preserva_reconciliacao_ate_o_prazo() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, ReservaEnvioNfse, SituacaoEnvio};
    let caminho = caminho_unico("queda-reconciliacao");
    let chave = chave_dps(850);
    let (id, tentativa_id) = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave,
            "<DPS>850</DPS>",
        );
        let (tentativa_id, _) = reservar(&mut journal, id, "<xml/>", 30_000);
        (id, tentativa_id)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        let resultado = journal
            .reservar_envio_nfse(id, "<xml/>", 30_300)
            .expect("primeira reconciliação");
        match resultado {
            ReservaEnvioNfse::Reconciliacao {
                operacao,
                tentativa,
            } => {
                assert_eq!(operacao, id);
                assert_eq!(tentativa.id, tentativa_id);
                assert_eq!(tentativa.reconciliacao_em, Some(30_300));
            }
            outro => panic!("esperava reconciliação: {outro:?}"),
        }
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre após queda");
        let tentativa = journal.tentativa_atual(id).expect("atual").expect("existe");
        assert_eq!(tentativa.id, tentativa_id);
        assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
        assert_eq!(tentativa.reconciliacao_em, Some(30_300));
        assert_eq!(
            journal.situacao_envio_atual(id).expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        let resultado = journal
            .reservar_envio_nfse(id, "<xml/>", 30_599)
            .expect("299 s após concessão");
        assert!(matches!(
            resultado,
            ReservaEnvioNfse::Pendente { operacao } if operacao == id
        ));
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_id,
                    DesfechoTentativaNfse::Desconhecida {
                        erro: "consulta sem resposta".to_owned(),
                    },
                    30_599,
                )
                .expect("consulta inconclusiva")
        );
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        let resultado = journal
            .reservar_envio_nfse(id, "<xml/>", 30_600)
            .expect("300 s após concessão");
        match resultado {
            ReservaEnvioNfse::Reconciliacao {
                operacao,
                tentativa,
            } => {
                assert_eq!(operacao, id);
                assert_eq!(tentativa.id, tentativa_id);
                assert_eq!(tentativa.reconciliacao_em, Some(30_600));
            }
            outro => panic!("esperava nova reconciliação: {outro:?}"),
        }
        assert_eq!(journal.tentativas_envio(id).expect("tentativas").len(), 1);
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_id,
                    DesfechoTentativaNfse::Autorizada {
                        chave_nfse: "chave-tardia".to_owned(),
                        xml_retorno: "<NFSe tardia/>".to_owned(),
                        protocolo: Some("777".to_owned()),
                    },
                    30_601,
                )
                .expect("autorização tardia")
        );
        let operacao = journal.operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-tardia"));
    }
    {
        let journal = Journal::abrir(&caminho).expect("reabre final");
        let operacao = journal.operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        let tentativa = journal.tentativa_atual(id).expect("atual").expect("existe");
        assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
        assert_eq!(tentativa.reconciliacao_em, Some(30_600));
    }
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn resultado_atrasado_da_primeira_consulta_nao_sobrescreve_desfecho_terminal() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, ReservaEnvioNfse};
    let mut journal = Journal::em_memoria().expect("journal");
    for indice in 0..3 {
        let base = 40_000 + indice as i64 * 1_000;
        let tipo = if indice == 1 {
            TipoOperacao::CancelarNfse
        } else {
            TipoOperacao::EmitirNfse
        };
        let chave = chave_dps(860 + indice as u64);
        let id = criar_operacao(&mut journal, tipo, &chave, "<DPS/>");
        let (tentativa_id, _) = reservar(&mut journal, id, "<xml/>", base);
        let primeira = journal
            .reservar_envio_nfse(id, "<xml/>", base + 300)
            .expect("primeira reconciliação");
        assert!(matches!(
            primeira,
            ReservaEnvioNfse::Reconciliacao { operacao, .. } if operacao == id
        ));
        let segunda = journal
            .reservar_envio_nfse(id, "<xml/>", base + 600)
            .expect("segunda reconciliação");
        match segunda {
            ReservaEnvioNfse::Reconciliacao {
                operacao,
                tentativa,
            } => {
                assert_eq!(operacao, id);
                assert_eq!(tentativa.id, tentativa_id);
                assert_eq!(tentativa.reconciliacao_em, Some(base + 600));
            }
            outro => panic!("esperava reconciliação: {outro:?}"),
        }
        let terminal = match indice {
            0 => DesfechoTentativaNfse::Autorizada {
                chave_nfse: "chave".to_owned(),
                xml_retorno: "<NFSe/>".to_owned(),
                protocolo: Some("100".to_owned()),
            },
            1 => DesfechoTentativaNfse::Cancelada {
                xml_evento: "<evento/>".to_owned(),
            },
            _ => DesfechoTentativaNfse::Rejeitada {
                erro: "539: rejeitada".to_owned(),
            },
        };
        assert!(
            journal
                .concluir_tentativa_nfse(tentativa_id, terminal, base + 601)
                .expect("desfecho terminal")
        );
        let esperado = match indice {
            0 => EstadoOperacao::Autorizada,
            1 => EstadoOperacao::Cancelada,
            _ => EstadoOperacao::Rejeitada,
        };
        let operacao = journal.operacao(id).expect("op");
        assert_eq!(operacao.estado, esperado);
        for atrasado in [
            DesfechoTentativaNfse::NaoEncontrada {
                detalhe: "consulta atrasada".to_owned(),
            },
            DesfechoTentativaNfse::Desconhecida {
                erro: "consulta atrasada".to_owned(),
            },
        ] {
            assert!(
                !journal
                    .concluir_tentativa_nfse(tentativa_id, atrasado, base + 602)
                    .expect("resultado atrasado")
            );
        }
        assert_eq!(journal.operacao(id).expect("op"), operacao);
        let tentativa = journal.tentativa_atual(id).expect("atual").expect("existe");
        assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
        assert_eq!(tentativa.reconciliacao_em, Some(base + 600));
    }
}

#[test]
fn resultado_atrasado_nao_sobrescreve_autorizacao_cancelamento_ou_evidencia_mais_nova() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa};
    let mut journal = Journal::em_memoria().expect("journal");
    let id = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave_dps(300),
        "<DPS>300</DPS>",
    );
    let (tentativa_a, _) = reservar(&mut journal, id, "<a/>", 3_000);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_a,
                DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                    erro: "antes".to_owned(),
                },
                3_001,
            )
            .expect("falha")
    );
    let (tentativa_b, _) = reservar(&mut journal, id, "<b/>", 3_002);
    assert_ne!(tentativa_a, tentativa_b);
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa_a,
                DesfechoTentativaNfse::Autorizada {
                    chave_nfse: "chave-antiga".to_owned(),
                    xml_retorno: "<NFSe antiga/>".to_owned(),
                    protocolo: Some("111".to_owned()),
                },
                3_003,
            )
            .expect("resultado atrasado")
    );
    assert_eq!(
        journal.operacao(id).expect("op").estado,
        EstadoOperacao::Enviada
    );
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_b,
                DesfechoTentativaNfse::Autorizada {
                    chave_nfse: "chave-A".to_owned(),
                    xml_retorno: "<NFSe/>".to_owned(),
                    protocolo: Some("135".to_owned()),
                },
                3_004,
            )
            .expect("autoriza")
    );
    let autorizada = journal.operacao(id).expect("op");
    assert_eq!(autorizada.estado, EstadoOperacao::Autorizada);
    for desfecho in [
        DesfechoTentativaNfse::Cancelada {
            xml_evento: "<evento/>".to_owned(),
        },
        DesfechoTentativaNfse::Desconhecida {
            erro: "erro".to_owned(),
        },
        DesfechoTentativaNfse::Rejeitada {
            erro: "rejeita".to_owned(),
        },
        DesfechoTentativaNfse::FalhaAntesDaTransmissao {
            erro: "falha".to_owned(),
        },
    ] {
        assert!(
            !journal
                .concluir_tentativa_nfse(tentativa_b, desfecho, 3_005)
                .expect("resultado atrasado")
        );
    }
    assert_eq!(journal.operacao(id).expect("op"), autorizada);

    let id_cancelamento = criar_operacao(
        &mut journal,
        TipoOperacao::CancelarNfse,
        "PRE-cancelamento-1",
        "<pedRegEvento/>",
    );
    let (tentativa_c, _) = reservar(&mut journal, id_cancelamento, "<evento/>", 4_000);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_c,
                DesfechoTentativaNfse::Cancelada {
                    xml_evento: "<evento-reg/>".to_owned(),
                },
                4_001,
            )
            .expect("cancelamento")
    );
    let cancelada = journal.operacao(id_cancelamento).expect("op");
    assert_eq!(cancelada.estado, EstadoOperacao::Cancelada);
    assert_eq!(cancelada.xml_retorno.as_deref(), Some("<evento-reg/>"));
    for desfecho in [
        DesfechoTentativaNfse::Autorizada {
            chave_nfse: "chave".to_owned(),
            xml_retorno: "<NFSe/>".to_owned(),
            protocolo: None,
        },
        DesfechoTentativaNfse::Desconhecida {
            erro: "erro".to_owned(),
        },
        DesfechoTentativaNfse::Cancelada {
            xml_evento: "<outro evento/>".to_owned(),
        },
    ] {
        assert!(
            !journal
                .concluir_tentativa_nfse(tentativa_c, desfecho, 4_002)
                .expect("resultado atrasado")
        );
    }
    assert_eq!(journal.operacao(id_cancelamento).expect("op"), cancelada);
    let lista = journal
        .tentativas_envio(id_cancelamento)
        .expect("tentativas");
    assert_eq!(lista.len(), 1);
    assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
}

#[test]
fn autorizacao_tardia_da_mesma_tentativa_e_recuperavel_apos_reabertura() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, SituacaoEnvio};
    let caminho = caminho_unico("autorizacao-tardia");
    let chave_a = chave_dps(400);
    let chave_b = chave_dps(401);
    let (id_desconhecida, tentativa_desconhecida) = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_a,
            "<DPS>400</DPS>",
        );
        let (tentativa, _) = reservar(&mut journal, id, "<xml/>", 3_000);
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa,
                    DesfechoTentativaNfse::Desconhecida {
                        erro: "timeout".to_owned(),
                    },
                    3_001,
                )
                .expect("desconhecida")
        );
        (id, tentativa)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        let atual = journal
            .tentativa_atual(id_desconhecida)
            .expect("atual")
            .expect("existe");
        assert_eq!(atual.id, tentativa_desconhecida);
        assert_eq!(atual.estado, EstadoTentativa::PodeTerChegado);
        assert_eq!(
            journal
                .situacao_envio_atual(id_desconhecida)
                .expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_desconhecida,
                    DesfechoTentativaNfse::Autorizada {
                        chave_nfse: "chave-tardia".to_owned(),
                        xml_retorno: "<NFSe tardia/>".to_owned(),
                        protocolo: Some("999".to_owned()),
                    },
                    3_002,
                )
                .expect("autorização tardia")
        );
        let operacao = journal.operacao(id_desconhecida).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-tardia"));
        assert_eq!(operacao.xml_retorno.as_deref(), Some("<NFSe tardia/>"));
        assert_eq!(operacao.protocolo.as_deref(), Some("999"));
        assert_eq!(
            journal
                .tentativas_envio(id_desconhecida)
                .expect("tentativas")
                .len(),
            1
        );
    }
    let (id_nao_encontrada, tentativa_nao_encontrada) = {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_b,
            "<DPS>401</DPS>",
        );
        let (tentativa, _) = reservar(&mut journal, id, "<xml/>", 4_000);
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa,
                    DesfechoTentativaNfse::NaoEncontrada {
                        detalhe: "404".to_owned(),
                    },
                    4_001,
                )
                .expect("não encontrada")
        );
        (id, tentativa)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre final");
        assert_eq!(
            journal.operacao(id_nao_encontrada).expect("op").estado,
            EstadoOperacao::NaoEncontrada
        );
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_nao_encontrada,
                    DesfechoTentativaNfse::Autorizada {
                        chave_nfse: "chave-tardia-b".to_owned(),
                        xml_retorno: "<NFSe B/>".to_owned(),
                        protocolo: None,
                    },
                    4_002,
                )
                .expect("autorização tardia pós-404")
        );
        let operacao = journal.operacao(id_nao_encontrada).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-tardia-b"));
    }
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn conclusao_por_tentativa_registra_cada_desfecho() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa};
    let mut journal = Journal::em_memoria().expect("journal");
    let id = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave_dps(500),
        "<DPS>500</DPS>",
    );
    let (tentativa, _) = reservar(&mut journal, id, "<xml/>", 5_000);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa,
                DesfechoTentativaNfse::Desconhecida {
                    erro: "108: paralisado".to_owned(),
                },
                5_001,
            )
            .expect("desconhecida")
    );
    let operacao = journal.operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
    assert_eq!(operacao.erro.as_deref(), Some("108: paralisado"));
    assert_eq!(
        journal.tentativas_envio(id).expect("tentativas")[0].estado,
        EstadoTentativa::PodeTerChegado
    );
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa,
                DesfechoTentativaNfse::NaoEncontrada {
                    detalhe: "217: não consta".to_owned(),
                },
                5_002,
            )
            .expect("não encontrada")
    );
    let operacao = journal.operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::NaoEncontrada);
    assert_eq!(operacao.erro.as_deref(), Some("217: não consta"));
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa,
                DesfechoTentativaNfse::Rejeitada {
                    erro: "539: rejeitada".to_owned(),
                },
                5_003,
            )
            .expect("rejeitada")
    );
    let operacao = journal.operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Rejeitada);
    assert_eq!(operacao.erro.as_deref(), Some("539: rejeitada"));
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa,
                DesfechoTentativaNfse::Autorizada {
                    chave_nfse: "chave".to_owned(),
                    xml_retorno: "<NFSe/>".to_owned(),
                    protocolo: None,
                },
                5_004,
            )
            .expect("tardia após rejeitada")
    );

    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa,
                DesfechoTentativaNfse::NaoEncontrada {
                    detalhe: "repetida".to_owned(),
                },
                5_005,
            )
            .expect("não encontrada após rejeitada")
    );
    let id_denegada = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave_dps(501),
        "<DPS>501</DPS>",
    );
    let (tentativa_denegada, _) = reservar(&mut journal, id_denegada, "<xml/>", 6_000);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_denegada,
                DesfechoTentativaNfse::Denegada {
                    chave: "chave-D".to_owned(),
                    protocolo: Some("138".to_owned()),
                    erro: "110: uso denegado".to_owned(),
                },
                6_001,
            )
            .expect("denegada")
    );
    let operacao = journal.operacao(id_denegada).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Denegada);
    assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-D"));
    assert_eq!(operacao.protocolo.as_deref(), Some("138"));
    assert_eq!(operacao.erro.as_deref(), Some("110: uso denegado"));
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa_denegada,
                DesfechoTentativaNfse::Desconhecida {
                    erro: "tardia".to_owned(),
                },
                6_002,
            )
            .expect("resultado atrasado após denegada")
    );
    assert_eq!(journal.operacao(id_denegada).expect("op"), operacao);

    let id_possivel = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave_dps(502),
        "<DPS>502</DPS>",
    );
    let (tentativa_possivel, _) = reservar(&mut journal, id_possivel, "<xml/>", 7_000);
    assert!(
        journal
            .concluir_tentativa_nfse(
                tentativa_possivel,
                DesfechoTentativaNfse::Desconhecida {
                    erro: "incerto".to_owned(),
                },
                7_001,
            )
            .expect("desconhecida")
    );
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa_possivel,
                DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                    erro: "não pode".to_owned(),
                },
                7_002,
            )
            .expect("falha após possível envio")
    );
    let operacao = journal.operacao(id_possivel).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
    assert_eq!(operacao.erro.as_deref(), Some("incerto"));
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa_possivel,
                DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                    erro: "repetida".to_owned(),
                },
                7_003,
            )
            .expect("falha repetida")
    );
    let id_estado_alterado = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfse,
        &chave_dps(503),
        "<DPS>503</DPS>",
    );
    let (tentativa_reservada, _) = reservar(&mut journal, id_estado_alterado, "<xml/>", 7_100);
    journal
        .marcar_desconhecida(id_estado_alterado, "resultado incerto")
        .expect("desconhecida legada");
    assert!(
        !journal
            .concluir_tentativa_nfse(
                tentativa_reservada,
                DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                    erro: "não pode".to_owned(),
                },
                7_101,
            )
            .expect("falha em estado desconhecido")
    );
    let estado_alterado = journal.operacao(id_estado_alterado).expect("op");
    assert_eq!(estado_alterado.estado, EstadoOperacao::Desconhecida);
    assert_eq!(
        journal
            .tentativa_atual(id_estado_alterado)
            .expect("atual")
            .expect("existe")
            .estado,
        EstadoTentativa::Reservada
    );
}

#[test]
fn reservar_envio_nfse_recusa_tipo_e_estados_invalidos() {
    use carimbar::DesfechoTentativaNfse;
    let mut journal = Journal::em_memoria().expect("journal");
    let id_nfe = criar_operacao(
        &mut journal,
        TipoOperacao::EmitirNfe,
        "3526010000000100013655001000000000112345678",
        "<NFe/>",
    );
    let erro = journal
        .reservar_envio_nfse(id_nfe, "<NFe assinada/>", 1_000)
        .expect_err("tipo não NFS-e");
    assert!(matches!(erro, ErroEmissor::Journal(mensagem) if mensagem.contains("NFS-e")));
    assert!(
        journal
            .reivindicar_envio(id_nfe, "<NFe assinada/>")
            .expect("envia NF-e")
    );
    let tentativa_nfe = journal
        .tentativa_atual(id_nfe)
        .expect("atual")
        .expect("existe");
    let erro = journal
        .concluir_tentativa_nfse(
            tentativa_nfe.id,
            DesfechoTentativaNfse::Desconhecida {
                erro: "erro".to_owned(),
            },
            1_001,
        )
        .expect_err("conclusão fora de NFS-e");
    assert!(matches!(erro, ErroEmissor::Journal(mensagem) if mensagem.contains("NFS-e")));
    let erro = journal
        .concluir_tentativa_nfse(
            999_999,
            DesfechoTentativaNfse::Desconhecida {
                erro: "erro".to_owned(),
            },
            1_001,
        )
        .expect_err("tentativa inexistente");
    assert!(matches!(erro, ErroEmissor::Journal(mensagem) if mensagem.contains("não encontrada")));

    let estados = [
        EstadoOperacao::Autorizada,
        EstadoOperacao::Rejeitada,
        EstadoOperacao::Denegada,
        EstadoOperacao::Cancelada,
    ];
    for (indice, estado) in estados.into_iter().enumerate() {
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(600 + indice as u64),
            "<DPS/>",
        );
        assert!(journal.reivindicar_envio(id, "<assinada/>").expect("envia"));
        match estado {
            EstadoOperacao::Autorizada => journal
                .marcar_autorizada(id, "chave", "<NFSe/>", None)
                .expect("autoriza"),
            EstadoOperacao::Rejeitada => journal
                .marcar_rejeitada(id, "539: rejeitada")
                .expect("rejeita"),
            EstadoOperacao::Denegada => journal
                .marcar_denegada(id, "chave", None, "110: denegada")
                .expect("denega"),
            EstadoOperacao::Cancelada => {
                journal.marcar_cancelada(id, "<evento/>").expect("cancela")
            }
            outro => panic!("estado inesperado: {outro:?}"),
        }
        let erro = journal
            .reservar_envio_nfse(id, "<outro/>", 8_000)
            .expect_err("estado terminal recusa reserva");
        assert!(matches!(
            erro,
            ErroEmissor::EstadoInvalido {
                id: recusado,
                estado: atual,
                acao: "reservar envio de NFS-e",
            } if recusado == id && atual == estado.as_str()
        ));
    }
}

#[test]
fn falha_de_persistencia_desfaz_reivindicacao_e_salto() {
    let caminho = caminho_unico("falha-persistencia");
    let antiga = chave_dps(700);
    let nova = chave_dps(701);
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &antiga,
            "<DPS>700</DPS>",
        )
    };
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER falha_tentativa BEFORE INSERT ON tentativas_envio
             BEGIN SELECT RAISE(ABORT, 'falha sintetica'); END;",
        )
        .expect("cria gatilho");
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        let erro = journal
            .reivindicar_envio(id, "<assinada/>")
            .expect_err("falha ao gravar evidência");
        assert!(matches!(erro, ErroEmissor::Journal(_)));
        let operacao = journal.operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Preparada);
        assert_eq!(operacao.xml_enviado, None);
        assert!(journal.tentativas_envio(id).expect("tentativas").is_empty());
        let erro = journal
            .reservar_envio_nfse(id, "<assinada/>", 1_000)
            .expect_err("falha ao reservar tentativa");
        assert!(matches!(erro, ErroEmissor::Journal(_)));
        assert_eq!(journal.operacao(id).expect("op"), operacao);
        assert!(journal.tentativas_envio(id).expect("tentativas").is_empty());
    }
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch("DROP TRIGGER falha_tentativa;")
            .expect("remove gatilho");
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        assert!(
            journal
                .reivindicar_envio(id, "<assinada 1/>")
                .expect("envia")
        );
    }
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER falha_tentativa BEFORE INSERT ON tentativas_envio
             BEGIN SELECT RAISE(ABORT, 'falha sintetica'); END;",
        )
        .expect("recria gatilho");
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        let antes = journal.operacao(id).expect("op");
        let erro = journal
            .registrar_salto_dps(
                id,
                1,
                700,
                701,
                "E0014",
                &nova,
                "<DPS>701</DPS>",
                "<DPS assinada 701/>",
            )
            .expect_err("falha ao gravar nova tentativa");
        assert!(matches!(erro, ErroEmissor::Journal(_)));
        assert_eq!(journal.operacao(id).expect("op"), antes);
        assert!(journal.saltos_dps(id).expect("saltos").is_empty());
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 1);
        assert_eq!(lista[0].identidade_fiscal, antiga);
    }
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch("DROP TRIGGER falha_tentativa;")
            .expect("remove gatilho");
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        journal
            .registrar_salto_dps(
                id,
                1,
                700,
                701,
                "E0014",
                &nova,
                "<DPS>701</DPS>",
                "<DPS assinada 701/>",
            )
            .expect("salto");
        assert_eq!(journal.saltos_dps(id).expect("saltos").len(), 1);
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 2);
        assert_eq!(lista[1].identidade_fiscal, nova);
    }
    let _ = std::fs::remove_file(&caminho);
}

#[test]
fn salto_dps_legado_preserva_numero_anterior_como_possivel_envio() {
    use carimbar::{EstadoTentativa, SituacaoEnvio};
    let caminho = caminho_unico("salto-legado");
    let antiga = chave_dps(800);
    let nova = chave_dps(801);
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &antiga,
            "<DPS>800</DPS>",
        )
    };
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(&format!(
            "UPDATE operacoes
             SET estado = 'enviada', xml_enviado = '<enviado/>', atualizado_em = 1000
             WHERE id = {id};"
        ))
        .expect("legado");
    }
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre");
        assert!(journal.tentativas_envio(id).expect("tentativas").is_empty());
        journal
            .registrar_salto_dps(
                id,
                1,
                800,
                801,
                "E0014",
                &nova,
                "<DPS>801</DPS>",
                "<DPS assinada 801/>",
            )
            .expect("salto legado");
        let lista = journal.tentativas_envio(id).expect("tentativas");
        assert_eq!(lista.len(), 2);
        assert_eq!(lista[0].identidade_fiscal, antiga);
        assert_eq!(lista[0].estado, EstadoTentativa::PodeTerChegado);
        assert_eq!(lista[0].reservada_em, 1000);
        assert_eq!(lista[1].identidade_fiscal, nova);
        assert_eq!(lista[1].estado, EstadoTentativa::Reservada);
        assert!(lista[1].primeiro_envio);
        assert_eq!(
            journal.situacao_envio(id, &antiga).expect("antiga"),
            SituacaoEnvio::PodeTerChegado
        );
    }
    let _ = std::fs::remove_file(&caminho);
}

fn assinatura_estado_invariante(
    op: &carimbar::Operacao,
    tentativas: &[carimbar::TentativaEnvio],
) -> String {
    let mut texto = format!("{}|{}", op.estado.as_str(), op.chave_operacao);
    for tentativa in tentativas {
        texto.push_str(&format!(
            "|{}:{}:{}",
            tentativa.identidade_fiscal,
            tentativa.numero_tentativa,
            tentativa.estado.as_str()
        ));
    }
    texto
}

fn estado_terminal(estado: EstadoOperacao) -> bool {
    matches!(
        estado,
        EstadoOperacao::Autorizada
            | EstadoOperacao::Rejeitada
            | EstadoOperacao::Denegada
            | EstadoOperacao::Cancelada
    )
}

fn registrar_no_invariante(
    caminho: PathBuf,
    id: i64,
    tempo: i64,
    fila: &mut std::collections::VecDeque<(PathBuf, i64)>,
    vistos: &mut std::collections::HashSet<String>,
) {
    let (op, tentativas) = {
        let journal = Journal::abrir(&caminho).expect("abre nó do invariante");
        (
            journal.operacao(id).expect("operação do invariante"),
            journal
                .tentativas_envio(id)
                .expect("tentativas do invariante"),
        )
    };
    if estado_terminal(op.estado) {
        let _ = std::fs::remove_file(&caminho);
        return;
    }
    if vistos.contains(&assinatura_estado_invariante(&op, &tentativas)) {
        let _ = std::fs::remove_file(&caminho);
        return;
    }
    fila.push_back((caminho, tempo));
}

fn executar_filho_invariante<F>(
    origem: &Path,
    nome: &str,
    id: i64,
    tempo: i64,
    aplicar: F,
    fila: &mut std::collections::VecDeque<(PathBuf, i64)>,
    vistos: &mut std::collections::HashSet<String>,
) where
    F: FnOnce(&mut Journal) -> bool,
{
    let destino = caminho_unico(nome);
    std::fs::copy(origem, &destino).expect("copia journal do invariante");
    let aplicou = {
        let mut journal = Journal::abrir(&destino).expect("abre filho do invariante");
        aplicar(&mut journal)
    };
    if !aplicou {
        let _ = std::fs::remove_file(&destino);
        return;
    }
    registrar_no_invariante(destino, id, tempo, fila, vistos);
}

#[test]
fn toda_reconciliacao_concedida_tem_conclusao_aceita() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, ReservaEnvioNfse};
    use std::collections::{BTreeSet, HashSet, VecDeque};

    const MAX_TENTATIVAS: usize = 2;
    let cenarios = [
        (TipoOperacao::EmitirNfse, chave_dps(1500)),
        (
            TipoOperacao::CancelarNfse,
            format!("EVT{}", &chave_dps(1501)[3..]),
        ),
    ];
    for (indice, (tipo, chave_original)) in cenarios.into_iter().enumerate() {
        let chave_salto = chave_dps(1510 + indice as u64);
        let caminho_inicial = caminho_unico(&format!("invariante-{indice}"));
        let id = {
            let mut journal = Journal::abrir(&caminho_inicial).expect("journal invariante");
            criar_operacao(&mut journal, tipo, &chave_original, "<DPS>invariante</DPS>")
        };
        let mut vistos = HashSet::new();
        let mut fila = VecDeque::new();
        fila.push_back((caminho_inicial, 100_000_i64));
        let mut estados_vistos = BTreeSet::new();
        let mut estados_reconciliados = BTreeSet::new();
        let mut total_reconciliacoes = 0_usize;

        while let Some((caminho, tempo)) = fila.pop_front() {
            let (op, tentativas) = {
                let journal = Journal::abrir(&caminho).expect("abre nó");
                (
                    journal.operacao(id).expect("operação"),
                    journal.tentativas_envio(id).expect("tentativas"),
                )
            };
            if !vistos.insert(assinatura_estado_invariante(&op, &tentativas)) {
                let _ = std::fs::remove_file(&caminho);
                continue;
            }
            estados_vistos.insert(op.estado.as_str().to_owned());
            let proximo = tempo + 300;

            let tem_possivel = tentativas.iter().rev().any(|tentativa| {
                tentativa.identidade_fiscal == op.chave_operacao
                    && tentativa.estado != EstadoTentativa::FalhaAntesDaTransmissao
            });
            if tentativas.len() < MAX_TENTATIVAS || tem_possivel {
                let destino = caminho_unico(&format!("invariante-reconc-{indice}"));
                std::fs::copy(&caminho, &destino).expect("copia reconciliação");
                let resultado = {
                    let mut journal = Journal::abrir(&destino).expect("abre reconciliação");
                    journal
                        .reservar_envio_nfse(id, "<xml-invariante/>", proximo)
                        .expect("reserva do invariante")
                };
                if let ReservaEnvioNfse::Reconciliacao { tentativa, .. } = &resultado {
                    total_reconciliacoes += 1;
                    estados_reconciliados.insert(op.estado.as_str().to_owned());
                    let sonda = caminho_unico(&format!("invariante-sonda-{indice}"));
                    std::fs::copy(&destino, &sonda).expect("copia sonda");
                    {
                        let mut journal = Journal::abrir(&sonda).expect("abre sonda");
                        assert!(
                            journal
                                .concluir_tentativa_nfse(
                                    tentativa.id,
                                    DesfechoTentativaNfse::Autorizada {
                                        chave_nfse: "chave-invariante".to_owned(),
                                        xml_retorno: "<NFSe invariante/>".to_owned(),
                                        protocolo: Some("777".to_owned()),
                                    },
                                    proximo + 1,
                                )
                                .expect("conclusão do invariante"),
                            "reconciliação concedida em {} sem conclusão aceita",
                            op.estado.as_str()
                        );
                        let concluida = journal.operacao(id).expect("operação concluída");
                        assert_eq!(concluida.estado, EstadoOperacao::Autorizada);
                        assert_eq!(concluida.chave_nfse.as_deref(), Some("chave-invariante"));
                        assert_eq!(concluida.xml_retorno.as_deref(), Some("<NFSe invariante/>"));
                        assert_eq!(concluida.protocolo.as_deref(), Some("777"));
                    }
                    let _ = std::fs::remove_file(&sonda);
                }
                registrar_no_invariante(destino, id, proximo, &mut fila, &mut vistos);
            }

            if matches!(
                op.estado,
                EstadoOperacao::Preparada
                    | EstadoOperacao::FalhaAntesDoEnvio
                    | EstadoOperacao::NaoEncontrada
            ) && tentativas.len() < MAX_TENTATIVAS
            {
                executar_filho_invariante(
                    &caminho,
                    &format!("invariante-reiv-{indice}"),
                    id,
                    proximo,
                    |journal| {
                        journal
                            .reivindicar_envio(id, "<xml-reivindicado/>")
                            .expect("reivindica")
                    },
                    &mut fila,
                    &mut vistos,
                );
            }
            if op.estado == EstadoOperacao::Enviada {
                executar_filho_invariante(
                    &caminho,
                    &format!("invariante-falha-{indice}"),
                    id,
                    proximo,
                    |journal| {
                        journal
                            .marcar_falha_antes_envio(id, "falha-invariante")
                            .is_ok()
                    },
                    &mut fila,
                    &mut vistos,
                );
            }
            if matches!(
                op.estado,
                EstadoOperacao::Enviada | EstadoOperacao::Desconhecida
            ) {
                executar_filho_invariante(
                    &caminho,
                    &format!("invariante-desconhecida-{indice}"),
                    id,
                    proximo,
                    |journal| {
                        journal
                            .marcar_desconhecida(id, "desconhecida-invariante")
                            .is_ok()
                    },
                    &mut fila,
                    &mut vistos,
                );
                executar_filho_invariante(
                    &caminho,
                    &format!("invariante-nao-encontrada-{indice}"),
                    id,
                    proximo,
                    |journal| {
                        journal
                            .marcar_nao_encontrada(id, "nao-encontrada-invariante")
                            .is_ok()
                    },
                    &mut fila,
                    &mut vistos,
                );
            }
            for tentativa in &tentativas {
                let tentativa_id = tentativa.id;
                for desfecho in [
                    DesfechoTentativaNfse::Desconhecida {
                        erro: "consulta-invariante".to_owned(),
                    },
                    DesfechoTentativaNfse::NaoEncontrada {
                        detalhe: "ausencia-invariante".to_owned(),
                    },
                    DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                        erro: "transmissao-invariante".to_owned(),
                    },
                ] {
                    executar_filho_invariante(
                        &caminho,
                        &format!("invariante-conclusao-{indice}"),
                        id,
                        proximo,
                        move |journal| {
                            journal
                                .concluir_tentativa_nfse(tentativa_id, desfecho, proximo)
                                .expect("conclusão exploratória")
                        },
                        &mut fila,
                        &mut vistos,
                    );
                }
            }
            if op.estado == EstadoOperacao::Enviada
                && op.chave_operacao == chave_original
                && tentativas.len() < MAX_TENTATIVAS
            {
                let chave_salto_filho = chave_salto.clone();
                executar_filho_invariante(
                    &caminho,
                    &format!("invariante-salto-{indice}"),
                    id,
                    proximo,
                    move |journal| {
                        journal
                            .registrar_salto_dps(
                                id,
                                1,
                                1500 + indice as u64,
                                1510 + indice as u64,
                                "E0014",
                                &chave_salto_filho,
                                "<DPS salto invariante/>",
                                "<DPS assinado salto invariante/>",
                            )
                            .is_ok()
                    },
                    &mut fila,
                    &mut vistos,
                );
            }
            let _ = std::fs::remove_file(&caminho);
        }
        for estado in [
            EstadoOperacao::Preparada,
            EstadoOperacao::Enviada,
            EstadoOperacao::FalhaAntesDoEnvio,
            EstadoOperacao::Desconhecida,
            EstadoOperacao::NaoEncontrada,
        ] {
            assert!(
                estados_vistos.contains(estado.as_str()),
                "estado não terminal não visitado: {}",
                estado.as_str()
            );
        }
        for estado in [
            EstadoOperacao::Enviada,
            EstadoOperacao::FalhaAntesDoEnvio,
            EstadoOperacao::Desconhecida,
            EstadoOperacao::NaoEncontrada,
        ] {
            assert!(
                estados_reconciliados.contains(estado.as_str()),
                "estado sem reconciliação concedida: {}",
                estado.as_str()
            );
        }
        assert!(total_reconciliacoes > 0);
    }
}

#[test]
fn reconciliacao_conclui_nos_tres_caminhos_com_reabertura() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa, ReservaEnvioNfse};

    let cenarios = [
        (TipoOperacao::EmitirNfse, chave_dps(1600)),
        (
            TipoOperacao::CancelarNfse,
            format!("EVT{}", &chave_dps(1601)[3..]),
        ),
    ];
    for (tipo_indice, (tipo, chave)) in cenarios.into_iter().enumerate() {
        for caminho_indice in 0..3 {
            let base = 200_000 + (tipo_indice as i64) * 10_000 + (caminho_indice as i64) * 1_000;
            let caminho = caminho_unico(&format!("caminhos-{tipo_indice}-{caminho_indice}"));
            let (id, tentativa_id) = match caminho_indice {
                0 => {
                    let id = {
                        let mut journal = Journal::abrir(&caminho).expect("journal legado");
                        criar_operacao(&mut journal, tipo, &chave, "<DPS legado/>")
                    };
                    {
                        let conn = Connection::open(&caminho).expect("sqlite legado");
                        conn.execute_batch(&format!(
                            "UPDATE operacoes
                             SET estado = 'falha_antes_envio', xml_enviado = '<legado/>',
                                 atualizado_em = {base}
                             WHERE id = {id};"
                        ))
                        .expect("marca legado");
                    }
                    let mut journal = Journal::abrir(&caminho).expect("reabre legado");
                    assert!(
                        journal
                            .tentativas_envio(id)
                            .expect("tentativas legadas")
                            .is_empty()
                    );
                    let resultado = journal
                        .reservar_envio_nfse(id, "<xml legado/>", base + 300)
                        .expect("reconciliação legada");
                    match resultado {
                        ReservaEnvioNfse::Reconciliacao {
                            operacao,
                            tentativa,
                        } => {
                            assert_eq!(operacao, id);
                            assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
                            (id, tentativa.id)
                        }
                        outro => panic!("esperava reconciliação legada: {outro:?}"),
                    }
                }
                1 => {
                    let (id, tentativa_id) = {
                        let mut journal = Journal::abrir(&caminho).expect("journal falha marcada");
                        let id = criar_operacao(&mut journal, tipo, &chave, "<DPS falha/>");
                        let (tentativa_id, _) = reservar(&mut journal, id, "<xml 1/>", base);
                        journal
                            .marcar_falha_antes_envio(id, "falha de transporte")
                            .expect("marca falha antes do envio");
                        let atual = journal.operacao(id).expect("op após falha");
                        assert_eq!(atual.estado, EstadoOperacao::FalhaAntesDoEnvio);
                        let tentativas = journal.tentativas_envio(id).expect("tentativas");
                        assert_eq!(tentativas.len(), 1);
                        assert_eq!(tentativas[0].id, tentativa_id);
                        assert_eq!(tentativas[0].estado, EstadoTentativa::Reservada);
                        (id, tentativa_id)
                    };
                    let mut journal = Journal::abrir(&caminho).expect("reabre falha marcada");
                    let resultado = journal
                        .reservar_envio_nfse(id, "<xml 2/>", base + 300)
                        .expect("reconciliação após falha");
                    match resultado {
                        ReservaEnvioNfse::Reconciliacao {
                            operacao,
                            tentativa,
                        } => {
                            assert_eq!(operacao, id);
                            assert_eq!(tentativa.id, tentativa_id);
                            assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
                        }
                        outro => panic!("esperava reconciliação após falha: {outro:?}"),
                    }
                    (id, tentativa_id)
                }
                _ => {
                    let (id, tentativa_id) = {
                        let mut journal =
                            Journal::abrir(&caminho).expect("journal tentativa anterior");
                        let id = criar_operacao(&mut journal, tipo, &chave, "<DPS primeiro/>");
                        let (tentativa_1, _) = reservar(&mut journal, id, "<xml 1/>", base);
                        assert!(
                            journal
                                .concluir_tentativa_nfse(
                                    tentativa_1,
                                    DesfechoTentativaNfse::NaoEncontrada {
                                        detalhe: "404".to_owned(),
                                    },
                                    base + 1,
                                )
                                .expect("não encontrada")
                        );
                        assert!(
                            journal
                                .reivindicar_envio(id, "<xml 2/>")
                                .expect("reivindica")
                        );
                        let tentativa_2 =
                            journal.tentativa_atual(id).expect("atual").expect("existe");
                        assert_eq!(tentativa_2.numero_tentativa, 2);
                        assert!(
                            journal
                                .concluir_tentativa_nfse(
                                    tentativa_2.id,
                                    DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                                        erro: "sem rede".to_owned(),
                                    },
                                    base + 2,
                                )
                                .expect("falha antes")
                        );
                        assert_eq!(
                            journal.operacao(id).expect("op").estado,
                            EstadoOperacao::FalhaAntesDoEnvio
                        );
                        (id, tentativa_1)
                    };
                    let mut journal = Journal::abrir(&caminho).expect("reabre tentativa anterior");
                    let resultado = journal
                        .reservar_envio_nfse(id, "<xml 3/>", base + 300)
                        .expect("reconciliação da anterior");
                    match resultado {
                        ReservaEnvioNfse::Reconciliacao {
                            operacao,
                            tentativa,
                        } => {
                            assert_eq!(operacao, id);
                            assert_eq!(tentativa.id, tentativa_id);
                            assert_eq!(tentativa.numero_tentativa, 1);
                            assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
                        }
                        outro => panic!("esperava reconciliação da anterior: {outro:?}"),
                    }
                    (id, tentativa_id)
                }
            };

            let caminho_terminal =
                caminho_unico(&format!("caminhos-terminal-{tipo_indice}-{caminho_indice}"));
            std::fs::copy(&caminho, &caminho_terminal).expect("copia terminal");
            {
                let mut journal =
                    Journal::abrir(&caminho_terminal).expect("reabre concessão terminal");
                let reconciliada = journal
                    .tentativas_envio(id)
                    .expect("tentativas")
                    .into_iter()
                    .find(|tentativa| tentativa.id == tentativa_id)
                    .expect("tentativa reconciliada");
                assert_eq!(reconciliada.reconciliacao_em, Some(base + 300));
                let aceito = match tipo {
                    TipoOperacao::EmitirNfse => journal
                        .concluir_tentativa_nfse(
                            tentativa_id,
                            DesfechoTentativaNfse::Autorizada {
                                chave_nfse: "chave-reconciliada".to_owned(),
                                xml_retorno: "<NFSe reconciliada/>".to_owned(),
                                protocolo: Some("900".to_owned()),
                            },
                            base + 301,
                        )
                        .expect("autorização reconciliada"),
                    TipoOperacao::CancelarNfse => journal
                        .concluir_tentativa_nfse(
                            tentativa_id,
                            DesfechoTentativaNfse::Cancelada {
                                xml_evento: "<evento reconciliado/>".to_owned(),
                            },
                            base + 301,
                        )
                        .expect("cancelamento reconciliado"),
                    outro => panic!("tipo inesperado: {outro:?}"),
                };
                assert!(aceito);
                let operacao = journal.operacao(id).expect("op concluída");
                match tipo {
                    TipoOperacao::EmitirNfse => {
                        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
                        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-reconciliada"));
                        assert_eq!(
                            operacao.xml_retorno.as_deref(),
                            Some("<NFSe reconciliada/>")
                        );
                    }
                    TipoOperacao::CancelarNfse => {
                        assert_eq!(operacao.estado, EstadoOperacao::Cancelada);
                        assert_eq!(
                            operacao.xml_retorno.as_deref(),
                            Some("<evento reconciliado/>")
                        );
                    }
                    outro => panic!("tipo inesperado: {outro:?}"),
                }
            }
            {
                let journal = Journal::abrir(&caminho_terminal).expect("reabre terminal final");
                let operacao = journal.operacao(id).expect("op terminal final");
                assert_eq!(
                    operacao.estado,
                    if tipo == TipoOperacao::EmitirNfse {
                        EstadoOperacao::Autorizada
                    } else {
                        EstadoOperacao::Cancelada
                    }
                );
            }
            let _ = std::fs::remove_file(&caminho_terminal);

            {
                let mut journal = Journal::abrir(&caminho).expect("reabre concessão");
                let reconciliada = journal
                    .tentativas_envio(id)
                    .expect("tentativas")
                    .into_iter()
                    .find(|tentativa| tentativa.id == tentativa_id)
                    .expect("tentativa reconciliada");
                assert_eq!(reconciliada.reconciliacao_em, Some(base + 300));
                let esperado_tentativas = if caminho_indice == 2 { 2 } else { 1 };
                assert_eq!(
                    journal.tentativas_envio(id).expect("tentativas").len(),
                    esperado_tentativas
                );
                assert!(
                    journal
                        .concluir_tentativa_nfse(
                            tentativa_id,
                            DesfechoTentativaNfse::Desconhecida {
                                erro: "consulta sem prova".to_owned(),
                            },
                            base + 301,
                        )
                        .expect("consulta desconhecida")
                );
                assert_eq!(
                    journal.operacao(id).expect("op desconhecida").estado,
                    EstadoOperacao::Desconhecida
                );
                assert!(
                    journal
                        .concluir_tentativa_nfse(
                            tentativa_id,
                            DesfechoTentativaNfse::NaoEncontrada {
                                detalhe: "consulta sem prova".to_owned(),
                            },
                            base + 302,
                        )
                        .expect("consulta não encontrada")
                );
                assert_eq!(
                    journal.operacao(id).expect("op não encontrada").estado,
                    EstadoOperacao::NaoEncontrada
                );
                let tentativas = journal.tentativas_envio(id).expect("tentativas");
                assert_eq!(tentativas.len(), esperado_tentativas);
                let reconciliada = tentativas
                    .iter()
                    .find(|tentativa| tentativa.id == tentativa_id)
                    .expect("tentativa reconciliada");
                assert_eq!(reconciliada.estado, EstadoTentativa::PodeTerChegado);
                assert_eq!(reconciliada.reconciliacao_em, Some(base + 300));
                let pendente = journal
                    .reservar_envio_nfse(id, "<xml 4/>", base + 303)
                    .expect("pendente no prazo");
                assert!(matches!(
                    pendente,
                    ReservaEnvioNfse::Pendente { operacao } if operacao == id
                ));
                assert_eq!(
                    journal.tentativas_envio(id).expect("tentativas").len(),
                    esperado_tentativas
                );
            }
            {
                let mut journal = Journal::abrir(&caminho).expect("reabre prazo");
                let nova = journal
                    .reservar_envio_nfse(id, "<xml 5/>", base + 600)
                    .expect("nova reconciliação");
                match nova {
                    ReservaEnvioNfse::Reconciliacao {
                        operacao,
                        tentativa,
                    } => {
                        assert_eq!(operacao, id);
                        assert_eq!(tentativa.id, tentativa_id);
                        assert_eq!(tentativa.reconciliacao_em, Some(base + 600));
                    }
                    outro => panic!("esperava nova reconciliação no prazo: {outro:?}"),
                }
            }
            {
                let mut journal = Journal::abrir(&caminho).expect("reabre conclusão");
                let aceito = match tipo {
                    TipoOperacao::EmitirNfse => journal
                        .concluir_tentativa_nfse(
                            tentativa_id,
                            DesfechoTentativaNfse::Autorizada {
                                chave_nfse: "chave-apos-consulta".to_owned(),
                                xml_retorno: "<NFSe após consulta/>".to_owned(),
                                protocolo: Some("901".to_owned()),
                            },
                            base + 601,
                        )
                        .expect("autorização após consulta"),
                    TipoOperacao::CancelarNfse => journal
                        .concluir_tentativa_nfse(
                            tentativa_id,
                            DesfechoTentativaNfse::Cancelada {
                                xml_evento: "<evento após consulta/>".to_owned(),
                            },
                            base + 601,
                        )
                        .expect("cancelamento após consulta"),
                    outro => panic!("tipo inesperado: {outro:?}"),
                };
                assert!(aceito);
            }
            let journal = Journal::abrir(&caminho).expect("reabre final caminhos");
            let operacao = journal.operacao(id).expect("op final");
            assert_eq!(
                operacao.estado,
                if tipo == TipoOperacao::EmitirNfse {
                    EstadoOperacao::Autorizada
                } else {
                    EstadoOperacao::Cancelada
                }
            );
            let esperado_tentativas = if caminho_indice == 2 { 2 } else { 1 };
            assert_eq!(
                journal
                    .tentativas_envio(id)
                    .expect("tentativas finais")
                    .len(),
                esperado_tentativas
            );
            let _ = std::fs::remove_file(&caminho);
        }
    }
}

#[test]
fn tentativa_anterior_a_salto_ou_outra_possivel_segue_recusada_sem_alterar_operacao() {
    use carimbar::{DesfechoTentativaNfse, EstadoTentativa};

    let cenarios = [
        (TipoOperacao::EmitirNfse, chave_dps(1700)),
        (
            TipoOperacao::CancelarNfse,
            format!("EVT{}", &chave_dps(1701)[3..]),
        ),
    ];
    for (indice, (tipo, chave_original)) in cenarios.into_iter().enumerate() {
        let chave_nova = chave_dps(1710 + indice as u64);
        let base = 300_000 + indice as i64 * 10_000;
        let caminho = caminho_unico(&format!("negativos-salto-{indice}"));
        let (id, tentativa_antiga) = {
            let mut journal = Journal::abrir(&caminho).expect("journal negativos");
            let id = criar_operacao(&mut journal, tipo, &chave_original, "<DPS/>");
            let (tentativa, _) = reservar(&mut journal, id, "<xml 1/>", base);
            journal
                .registrar_salto_dps(
                    id,
                    1,
                    1700 + indice as u64,
                    1710 + indice as u64,
                    "E0014",
                    &chave_nova,
                    "<DPS nova/>",
                    "<DPS nova assinada/>",
                )
                .expect("salto");
            (id, tentativa)
        };
        {
            let mut journal = Journal::abrir(&caminho).expect("reabre negativos");
            let antes = journal.operacao(id).expect("op antes");
            let tentativas_antes = journal.tentativas_envio(id).expect("tentativas antes");
            assert!(
                !journal
                    .concluir_tentativa_nfse(
                        tentativa_antiga,
                        DesfechoTentativaNfse::Autorizada {
                            chave_nfse: "chave-antiga".to_owned(),
                            xml_retorno: "<NFSe antiga/>".to_owned(),
                            protocolo: None,
                        },
                        base + 1,
                    )
                    .expect("anterior ao salto")
            );
            assert_eq!(journal.operacao(id).expect("op depois"), antes);
            assert_eq!(
                journal.tentativas_envio(id).expect("tentativas depois"),
                tentativas_antes
            );
            let tentativa_nova = tentativas_antes.last().expect("nova").id;
            assert!(
                journal
                    .concluir_tentativa_nfse(
                        tentativa_nova,
                        DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                            erro: "sem rede".to_owned(),
                        },
                        base + 2,
                    )
                    .expect("falha nova")
            );
            assert_eq!(
                journal
                    .tentativas_envio(id)
                    .expect("nova tentativa")
                    .last()
                    .expect("existe")
                    .estado,
                EstadoTentativa::FalhaAntesDaTransmissao
            );
            let antes_falha = journal.operacao(id).expect("op antes falha");
            let tentativas_antes_falha = journal
                .tentativas_envio(id)
                .expect("tentativas antes falha");
            assert!(
                !journal
                    .concluir_tentativa_nfse(
                        tentativa_antiga,
                        DesfechoTentativaNfse::Autorizada {
                            chave_nfse: "chave-antiga-2".to_owned(),
                            xml_retorno: "<NFSe antiga 2/>".to_owned(),
                            protocolo: None,
                        },
                        base + 3,
                    )
                    .expect("anterior ao salto após falha")
            );
            assert_eq!(journal.operacao(id).expect("op depois falha"), antes_falha);
            assert_eq!(
                journal
                    .tentativas_envio(id)
                    .expect("tentativas depois falha"),
                tentativas_antes_falha
            );
        }
        let _ = std::fs::remove_file(&caminho);

        let caminho = caminho_unico(&format!("negativos-possivel-{indice}"));
        {
            let mut journal = Journal::abrir(&caminho).expect("journal possível");
            let id = criar_operacao(
                &mut journal,
                tipo,
                &chave_dps(1720 + indice as u64),
                "<DPS terceiro/>",
            );
            let (tentativa_1, _) = reservar(&mut journal, id, "<xml 1/>", base);
            assert!(
                journal
                    .concluir_tentativa_nfse(
                        tentativa_1,
                        DesfechoTentativaNfse::NaoEncontrada {
                            detalhe: "404".to_owned(),
                        },
                        base + 1,
                    )
                    .expect("não encontrada")
            );
            assert!(
                journal
                    .reivindicar_envio(id, "<xml 2/>")
                    .expect("reivindica")
            );
            let tentativa_2 = journal
                .tentativa_atual(id)
                .expect("atual")
                .expect("existe")
                .id;
            let antes = journal.operacao(id).expect("op antes reservada");
            let tentativas_antes = journal.tentativas_envio(id).expect("tentativas antes");
            assert!(
                !journal
                    .concluir_tentativa_nfse(
                        tentativa_1,
                        DesfechoTentativaNfse::Autorizada {
                            chave_nfse: "chave-antiga".to_owned(),
                            xml_retorno: "<NFSe antiga/>".to_owned(),
                            protocolo: None,
                        },
                        base + 2,
                    )
                    .expect("anterior a reservada")
            );
            assert_eq!(journal.operacao(id).expect("op depois"), antes);
            assert_eq!(
                journal.tentativas_envio(id).expect("tentativas depois"),
                tentativas_antes
            );
            assert!(
                journal
                    .concluir_tentativa_nfse(
                        tentativa_2,
                        DesfechoTentativaNfse::Desconhecida {
                            erro: "consulta incerta".to_owned(),
                        },
                        base + 3,
                    )
                    .expect("desconhecida")
            );
            let antes_pode = journal.operacao(id).expect("op antes possível");
            let tentativas_antes_pode = journal
                .tentativas_envio(id)
                .expect("tentativas antes possível");
            assert_eq!(
                tentativas_antes_pode
                    .iter()
                    .find(|tentativa| tentativa.id == tentativa_2)
                    .expect("tentativa 2")
                    .estado,
                EstadoTentativa::PodeTerChegado
            );
            for desfecho in [
                DesfechoTentativaNfse::Autorizada {
                    chave_nfse: "chave-antiga-2".to_owned(),
                    xml_retorno: "<NFSe antiga 2/>".to_owned(),
                    protocolo: None,
                },
                DesfechoTentativaNfse::Desconhecida {
                    erro: "antiga".to_owned(),
                },
            ] {
                assert!(
                    !journal
                        .concluir_tentativa_nfse(tentativa_1, desfecho, base + 4)
                        .expect("anterior a possível")
                );
            }
            assert_eq!(
                journal.operacao(id).expect("op depois possível"),
                antes_pode
            );
            assert_eq!(
                journal
                    .tentativas_envio(id)
                    .expect("tentativas depois possível"),
                tentativas_antes_pode
            );
        }
        let _ = std::fs::remove_file(&caminho);
    }
}

#[test]
fn denegacao_tardia_e_aceita_em_nao_encontrada_e_falha_antes_envio() {
    use carimbar::{DesfechoTentativaNfse, SituacaoEnvio};

    let caminho = caminho_unico("denegacao-tardia");
    let (id_nao_encontrada, tentativa_nao_encontrada) = {
        let mut journal = Journal::abrir(&caminho).expect("journal denegação");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(1800),
            "<DPS 1800/>",
        );
        let (tentativa, _) = reservar(&mut journal, id, "<xml/>", 400_000);
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa,
                    DesfechoTentativaNfse::NaoEncontrada {
                        detalhe: "404".to_owned(),
                    },
                    400_001,
                )
                .expect("não encontrada")
        );
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::NaoEncontrada
        );
        (id, tentativa)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre denegação");
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_nao_encontrada,
                    DesfechoTentativaNfse::Denegada {
                        chave: "chave-denegada".to_owned(),
                        protocolo: Some("138".to_owned()),
                        erro: "110: denegada".to_owned(),
                    },
                    400_002,
                )
                .expect("denegação tardia")
        );
        let operacao = journal.operacao(id_nao_encontrada).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Denegada);
        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-denegada"));
        assert_eq!(operacao.protocolo.as_deref(), Some("138"));
        assert_eq!(operacao.erro.as_deref(), Some("110: denegada"));
        let depois = journal.operacao(id_nao_encontrada).expect("op depois");
        for desfecho in [
            DesfechoTentativaNfse::Autorizada {
                chave_nfse: "outra".to_owned(),
                xml_retorno: "<NFSe/>".to_owned(),
                protocolo: None,
            },
            DesfechoTentativaNfse::Cancelada {
                xml_evento: "<evento/>".to_owned(),
            },
            DesfechoTentativaNfse::Rejeitada {
                erro: "rejeitada".to_owned(),
            },
            DesfechoTentativaNfse::Desconhecida {
                erro: "desconhecida".to_owned(),
            },
            DesfechoTentativaNfse::NaoEncontrada {
                detalhe: "não encontrada".to_owned(),
            },
            DesfechoTentativaNfse::FalhaAntesDaTransmissao {
                erro: "falha".to_owned(),
            },
        ] {
            assert!(
                !journal
                    .concluir_tentativa_nfse(tentativa_nao_encontrada, desfecho, 400_003)
                    .expect("terminal não sobrescreve")
            );
        }
        assert_eq!(
            journal
                .operacao(id_nao_encontrada)
                .expect("op final terminal"),
            depois
        );
    }
    {
        let journal = Journal::abrir(&caminho).expect("reabre final denegação");
        assert_eq!(
            journal
                .operacao(id_nao_encontrada)
                .expect("op final")
                .estado,
            EstadoOperacao::Denegada
        );
        assert_eq!(
            journal
                .situacao_envio_atual(id_nao_encontrada)
                .expect("situação"),
            SituacaoEnvio::PodeTerChegado
        );
    }

    let (id_falha, tentativa_falha) = {
        let mut journal = Journal::abrir(&caminho).expect("reabre falha denegação");
        let id = criar_operacao(
            &mut journal,
            TipoOperacao::EmitirNfse,
            &chave_dps(1801),
            "<DPS 1801/>",
        );
        let (tentativa, _) = reservar(&mut journal, id, "<xml/>", 401_000);
        journal
            .marcar_falha_antes_envio(id, "falha")
            .expect("falha");
        assert_eq!(
            journal.operacao(id).expect("op").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
        (id, tentativa)
    };
    {
        let mut journal = Journal::abrir(&caminho).expect("reabre denegação falha");
        assert!(
            journal
                .concluir_tentativa_nfse(
                    tentativa_falha,
                    DesfechoTentativaNfse::Denegada {
                        chave: "chave-denegada-falha".to_owned(),
                        protocolo: Some("139".to_owned()),
                        erro: "110: denegada após falha".to_owned(),
                    },
                    401_001,
                )
                .expect("denegação em falha")
        );
        let operacao = journal.operacao(id_falha).expect("op falha");
        assert_eq!(operacao.estado, EstadoOperacao::Denegada);
        assert_eq!(operacao.chave_nfse.as_deref(), Some("chave-denegada-falha"));
        assert_eq!(operacao.protocolo.as_deref(), Some("139"));
        assert_eq!(operacao.erro.as_deref(), Some("110: denegada após falha"));
        let depois = journal.operacao(id_falha).expect("op depois");
        assert!(
            !journal
                .concluir_tentativa_nfse(
                    tentativa_falha,
                    DesfechoTentativaNfse::Autorizada {
                        chave_nfse: "outra".to_owned(),
                        xml_retorno: "<NFSe/>".to_owned(),
                        protocolo: None,
                    },
                    401_002,
                )
                .expect("terminal não sobrescreve")
        );
        assert_eq!(journal.operacao(id_falha).expect("op final"), depois);
    }
    let _ = std::fs::remove_file(&caminho);
}
