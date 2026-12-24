//! Teste de integração do classificador público de erros.

#[test]
fn classificador_publico_cobre_variantes_e_precedencia() {
    use carimbar::dsig::ErroDsig;
    use carimbar::endpoints::ErroEndpoints;
    use carimbar::types::ErroTipo;
    use carimbar::vault::ErroCofre;
    use carimbar::{CodigoErro, ErroEmissor, codigo_de_erro};

    assert_eq!(CodigoErro::Uso.as_str(), "uso");
    assert_eq!(CodigoErro::Validacao.as_str(), "validacao");
    assert_eq!(CodigoErro::PerfilIncompleto.as_str(), "perfil_incompleto");
    assert_eq!(CodigoErro::Certificado.as_str(), "certificado");
    assert_eq!(CodigoErro::Cofre.as_str(), "cofre");
    assert_eq!(CodigoErro::Journal.as_str(), "journal");
    assert_eq!(CodigoErro::Arquivo.as_str(), "arquivo");
    assert_eq!(CodigoErro::ProducaoBloqueada.as_str(), "producao_bloqueada");
    assert_eq!(CodigoErro::Conflito.as_str(), "conflito");
    assert_eq!(CodigoErro::Fiscal.as_str(), "fiscal");
    assert_eq!(CodigoErro::Transporte.as_str(), "transporte");
    assert_eq!(CodigoErro::Interno.as_str(), "interno");

    assert_eq!(
        codigo_de_erro(&ErroTipo::Repetido { campo: "cnpj" }),
        CodigoErro::Validacao
    );
    assert_eq!(
        codigo_de_erro(&ErroEndpoints::NaoDisponivel {
            servico: "nfse",
            contexto: "SP".to_owned(),
            ambiente: "homologacao",
        }),
        CodigoErro::Validacao
    );
    assert_eq!(
        codigo_de_erro(&ErroCofre::Certificado(
            carimbar::cert::ErroCertificado::SenhaIncorreta
        )),
        CodigoErro::Certificado
    );
    assert_eq!(
        codigo_de_erro(&ErroEmissor::Cofre(ErroCofre::Certificado(
            carimbar::cert::ErroCertificado::SenhaIncorreta
        ))),
        CodigoErro::Certificado
    );
    assert_eq!(
        codigo_de_erro(&ErroEmissor::Cofre(ErroCofre::ChaveIncorreta)),
        CodigoErro::Cofre
    );
    assert_eq!(
        codigo_de_erro(&ErroEmissor::ProducaoBloqueada),
        CodigoErro::ProducaoBloqueada
    );
    assert_eq!(
        codigo_de_erro(&ErroEmissor::Journal("teste".to_owned())),
        CodigoErro::Journal
    );
    assert_eq!(
        codigo_de_erro(&ErroDsig::FormatoNamespaceNaoPadrao),
        CodigoErro::Validacao
    );
}
