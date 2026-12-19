//! Testes de integração do relatório de diagnóstico.

use std::time::UNIX_EPOCH;

use carimbar::diagnostico::{
    CHAVE_AMBIENTE, CHAVE_CERTIFICADO, CHAVE_COFRE, CHAVE_PERFIL, Diagnostico, StatusVerificacao,
};
use carimbar::emissor::KillSwitchFixo;
use carimbar::types::{Cnpj, TpAmb};
use serde_json::Value;

#[test]
fn diagnostico_expoe_acao_pergunta_e_dados_necessarios() {
    let empresa = Cnpj::parse("00000001000136").expect("CNPJ sintético");
    let kill = KillSwitchFixo(true);
    let mut diagnostico = Diagnostico::novo(empresa, TpAmb::Homologacao, &kill, UNIX_EPOCH);
    diagnostico.falha_cofre = Some("cofre ausente".to_owned());

    let relatorio = diagnostico.executar();

    assert!(!relatorio.ok);
    assert_eq!(
        relatorio.status(CHAVE_PERFIL),
        Some(StatusVerificacao::NaoVerificado)
    );
    assert_eq!(StatusVerificacao::NaoVerificado.as_str(), "nao_verificado");
    assert_eq!(
        StatusVerificacao::NaoVerificado.to_string(),
        "nao_verificado"
    );
    let cofre = relatorio.verificacao(CHAVE_COFRE).expect("cofre");
    assert!(!cofre.sucesso());
    assert!(!cofre.nao_verificado());
    assert_eq!(cofre.status, StatusVerificacao::Falha);
    assert_eq!(cofre.acao.as_deref(), Some("carimbar init"));
    assert_eq!(cofre.pergunta, None);
    assert!(cofre.dados_necessarios.is_empty());

    let perfil = relatorio.verificacao(CHAVE_PERFIL).expect("perfil");
    assert!(perfil.nao_verificado());
    assert_eq!(perfil.acao.as_deref(), Some("carimbar init"));
    assert_eq!(perfil.pergunta, None);
    assert!(perfil.dados_necessarios.is_empty());

    let certificado = relatorio
        .verificacao(CHAVE_CERTIFICADO)
        .expect("certificado");
    assert!(certificado.nao_verificado());
    assert_eq!(certificado.acao.as_deref(), Some("carimbar init"));
    let ambiente = relatorio.verificacao(CHAVE_AMBIENTE).expect("ambiente");
    assert!(ambiente.sucesso());
    assert_eq!(ambiente.acao, None);
    assert_eq!(ambiente.pergunta, None);

    let valor: Value = serde_json::to_value(&relatorio).expect("serializa relatório");
    let itens = valor["verificacoes"].as_array().expect("lista");
    assert_eq!(itens.len(), 7);
    for item in itens {
        assert!(item.get("acao").is_some(), "{item}");
        assert!(item.get("pergunta").is_some(), "{item}");
        assert!(item.get("dados_necessarios").is_some(), "{item}");
        assert!(item["dados_necessarios"].is_array(), "{item}");
    }
    assert_eq!(itens[1]["status"], "nao_verificado");
}
