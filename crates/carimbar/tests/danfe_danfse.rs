//! Testes de extração e geração do DANFSe com XML sintético.

use carimbar::danfe::{
    ErroDanfe, OpcoesDanfse, extrair_dados, gerar_danfse, gerar_danfse_com_evento,
};
use printpdf::{PdfDocument, PdfParseOptions};

const ID_NFSE: &str = "NFS35503080000000010001360000000000000000000000";
const CHAVE_NFSE: &str = "35503080000000010001360000000000000000000000";
const EMITENTE_PADRAO: &str = r#"<CNPJ>00000001000136</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac>"#;
const TOMADOR_PADRAO: &str = r#"<CNPJ>12345678000195</CNPJ><xNome>Tomador Sintetico</xNome>"#;

fn nfse_com_corpo(cstat: &str, descricao: &str, emit: &str, toma: &str, extra: &str) -> String {
    format!(
        r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">
  <infNFSe Id="{ID_NFSE}">
    <xLocEmi>Sao Paulo</xLocEmi>
    <xLocPrestacao>Sao Paulo</xLocPrestacao>
    <nNFSe>123</nNFSe>
    <cStat>{cstat}</cStat>
    <dhProc>2026-11-09T10:00:00-03:00</dhProc>
    <nDFSe>1</nDFSe>
    {extra}
    <emit>{emit}</emit>
    <valores>
      <vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq>
    </valores>
    <DPS versao="1.01">
      <infDPS Id="DPS355030810000000100013600001000000000000001">
        <tpAmb>2</tpAmb>
        <toma>{toma}</toma>
        <serv><cServ><cTribNac>010101</cTribNac><xDescServ>{descricao}</xDescServ></cServ></serv>
        <valores>
          <vServPrest><vServ>10.00</vServ></vServPrest>
          <trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib>
        </valores>
      </infDPS>
    </DPS>
  </infNFSe>
</NFSe>"#
    )
}

fn nfse(cstat: &str, descricao: &str) -> String {
    nfse_com_corpo(cstat, descricao, EMITENTE_PADRAO, TOMADOR_PADRAO, "")
}

fn evento_nfse(chave: &str, tipo: &str) -> String {
    format!(
        r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT1"><verAplic>1.0</verAplic><ambGer>2</ambGer><nSeqEvento>1</nSeqEvento><dhProc>2026-11-09T11:00:00-03:00</dhProc><nDFSe>1</nDFSe><pedRegEvento versao="1.01"><infPedReg Id="PRE1"><chNFSe>{chave}</chNFSe><{tipo}><xDesc>Evento sintetico</xDesc></{tipo}></infPedReg></pedRegEvento></infEvento></evento>"#
    )
}

fn texto_pdf(bytes: &[u8]) -> String {
    let mut avisos = Vec::new();
    let documento =
        PdfDocument::parse(bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF gerado");
    documento
        .extract_text()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join("\n")
}

fn paginas_pdf(bytes: &[u8]) -> Vec<String> {
    let mut avisos = Vec::new();
    let documento =
        PdfDocument::parse(bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF gerado");
    documento
        .extract_text()
        .into_iter()
        .map(|pagina| pagina.join("\n"))
        .collect()
}

#[test]
fn extrai_campos_da_nfse_autorizada() {
    let dados = extrair_dados(&nfse("100", "Servico sintetico")).expect("dados");
    assert_eq!(dados.numero, "123");
    assert_eq!(dados.chave, &ID_NFSE[3..]);
    assert_eq!(dados.emitente.inscricao, "00000001000136");
    assert_eq!(dados.tomador.expect("tomador").nome, "Tomador Sintetico");
    assert_eq!(dados.valor_servico, "10.00");
    assert_eq!(dados.valor_liquido, "9.80");
    assert_eq!(dados.aliquota.as_deref(), Some("2.00"));
    assert!(!dados.cancelada);
}

#[test]
fn gera_pdf_com_dados_fiscais() {
    let bytes = gerar_danfse(&nfse("100", "Serviço sintético")).expect("PDF");
    assert!(bytes.starts_with(b"%PDF"));
    let texto = texto_pdf(&bytes);
    assert!(texto.contains("DANFSe"), "{texto}");
    assert!(texto.contains("123"), "{texto}");
    assert!(texto.contains("Empresa Sintetica"), "{texto}");
    assert!(texto.contains("Serviço sintético"), "{texto}");
    assert!(texto.contains("10.00"), "{texto}");
    assert!(texto.contains("9.80"), "{texto}");
    assert!(texto.contains("AMBIENTE DE HOMOLOGA"), "{texto}");
}

#[test]
fn dps_isolada_nao_vira_nota_autorizada() {
    let erro = gerar_danfse(
        r#"<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infDPS Id="DPS1"/></DPS>"#,
    )
    .expect_err("DPS não autorizada");
    assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)));
}

#[test]
fn nfse_nao_autorizada_e_rejeitada() {
    let erro = extrair_dados(&nfse("999", "Servico")).expect_err("cStat inválido");
    assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)));
}

#[test]
fn descricao_longa_gera_multiplas_paginas() {
    let descricao = "servico sintetico com descricao muito longa ".repeat(120);
    let bytes = gerar_danfse(&nfse("100", &descricao)).expect("PDF");
    let mut avisos = Vec::new();
    let documento =
        PdfDocument::parse(&bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF");
    assert!(documento.page_count() > 1);
    let texto = texto_pdf(&bytes);
    assert!(texto.contains("Página 1/"), "{texto}");
}

#[test]
fn cancelamento_pelo_status_e_pelo_evento() {
    let erro = extrair_dados(&nfse("101", "Servico")).expect_err("101 não autoriza NFS-e");
    assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)));

    let evento = evento_nfse(CHAVE_NFSE, "e101101");
    let bytes = gerar_danfse_com_evento(&nfse("100", "Servico"), Some(&evento)).expect("PDF");
    let texto = texto_pdf(&bytes);
    assert!(texto.contains("CANCELADA"), "{texto}");
}

#[test]
fn opcoes_explicitas_marcam_cancelamento() {
    let bytes = carimbar::danfe::gerar_danfse_com_opcoes(
        &nfse("100", "Servico"),
        &OpcoesDanfse { cancelada: true },
    )
    .expect("PDF");
    let texto = texto_pdf(&bytes);
    assert!(texto.contains("CANCELADA"), "{texto}");
}

#[test]
fn autorizacoes_100_102_103_107_sao_aceitas_no_danfse() {
    for cstat in ["100", "102", "103", "107"] {
        let dados = extrair_dados(&nfse(cstat, "Servico")).expect("dados");
        assert!(!dados.cancelada, "{cstat}");
        let bytes = gerar_danfse(&nfse(cstat, "Servico")).expect("PDF");
        assert!(bytes.starts_with(b"%PDF"), "{cstat}");
    }
}

#[test]
fn cstat_101_nao_e_autorizacao_de_nfse() {
    for cstat in ["101", "150"] {
        let erro = extrair_dados(&nfse(cstat, "Servico")).expect_err("não autoriza");
        assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)), "{cstat}");
    }
}

#[test]
fn texto_livre_nao_marca_cancelamento_no_danfse() {
    let xml = nfse_com_corpo(
        "100",
        "Servico",
        EMITENTE_PADRAO,
        TOMADOR_PADRAO,
        "<xOutInf>Prazo de cancelamento concedido ao contribuinte</xOutInf>",
    );
    let dados = extrair_dados(&xml).expect("dados");
    assert!(!dados.cancelada);
    let bytes = gerar_danfse(&xml).expect("PDF");
    let texto = texto_pdf(&bytes);
    assert!(!texto.contains("CANCELADA"), "{texto}");
}

#[test]
fn evento_efetivo_compativel_marca_e_os_demais_nao() {
    for tipo in ["e101101", "e105102", "e105104", "e305101"] {
        let evento = evento_nfse(CHAVE_NFSE, tipo);
        let bytes = gerar_danfse_com_evento(&nfse("100", "Servico"), Some(&evento)).expect("PDF");
        let texto = texto_pdf(&bytes);
        assert!(texto.contains("CANCELADA"), "{tipo}: {texto}");
    }

    let outra_chave = "35503080000000010001360000000000000000000001";
    let casos = [
        evento_nfse(outra_chave, "e101101"),
        evento_nfse(CHAVE_NFSE, "e202201"),
        format!(
            r#"<pedRegEvento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infPedReg Id="PRE1"><chNFSe>{CHAVE_NFSE}</chNFSe><e101101><xDesc>Cancelamento de NFS-e</xDesc></e101101></infPedReg></pedRegEvento>"#
        ),
        format!(
            r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT1"><pedRegEvento versao="1.01"><infPedReg Id="PRE1"><e101101><xDesc>Cancelamento de NFS-e</xDesc></e101101></infPedReg></pedRegEvento></infEvento></evento>"#
        ),
        format!(
            r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT1"><e101101><xDesc>Cancelamento de NFS-e</xDesc></e101101></infEvento></evento>"#
        ),
        format!(
            r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT1"><pedRegEvento versao="1.01"><e101101><xDesc>Cancelamento de NFS-e</xDesc></e101101></pedRegEvento></infEvento></evento>"#
        ),
        "<evento".to_owned(),
        "<evento/>".to_owned(),
    ];
    for evento in &casos {
        let bytes = gerar_danfse_com_evento(&nfse("100", "Servico"), Some(evento)).expect("PDF");
        let texto = texto_pdf(&bytes);
        assert!(!texto.contains("CANCELADA"), "{evento}: {texto}");
    }
}

#[test]
fn aceita_tomador_estrangeiro_por_nif_preservando_caracteres() {
    let toma = "<NIF>00AB-00123</NIF><xNome>Tomador Exterior</xNome>";
    let xml = nfse_com_corpo("100", "Servico", EMITENTE_PADRAO, toma, "");
    let dados = extrair_dados(&xml).expect("dados");
    let tomador = dados.tomador.expect("tomador");
    assert_eq!(tomador.inscricao, "00AB-00123");
    assert_eq!(tomador.nome, "Tomador Exterior");
    let texto = texto_pdf(&gerar_danfse(&xml).expect("PDF"));
    assert!(texto.contains("00AB-00123"), "{texto}");
    assert!(texto.contains("Tomador Exterior"), "{texto}");
}

#[test]
fn aceita_tomador_estrangeiro_por_motivos_validos_de_ausencia_de_nif() {
    let casos = [
        ("0", "Não informado na nota de origem"),
        ("1", "Dispensado do NIF"),
        ("2", "Não exigência do NIF"),
    ];
    for (codigo, motivo) in casos {
        let toma = format!("<cNaoNIF>{codigo}</cNaoNIF><xNome>Tomador Exterior</xNome>");
        let xml = nfse_com_corpo("100", "Servico", EMITENTE_PADRAO, &toma, "");
        let dados = extrair_dados(&xml).expect("dados");
        assert_eq!(dados.tomador.expect("tomador").inscricao, motivo);
        let texto = texto_pdf(&gerar_danfse(&xml).expect("PDF"));
        assert!(texto.contains(motivo), "{codigo}: {texto}");
    }

    let invalido = nfse_com_corpo(
        "100",
        "Servico",
        EMITENTE_PADRAO,
        "<cNaoNIF>9</cNaoNIF><xNome>Tomador Exterior</xNome>",
        "",
    );
    assert!(extrair_dados(&invalido).is_err());
    let ausente = nfse_com_corpo(
        "100",
        "Servico",
        EMITENTE_PADRAO,
        "<xNome>Tomador Exterior</xNome>",
        "",
    );
    assert!(extrair_dados(&ausente).is_err());
}

#[test]
fn tomador_estrangeiro_nao_relaxa_emitente_nem_identificacao_nacional() {
    let toma_nif = "<NIF>00AB-00123</NIF><xNome>Tomador Exterior</xNome>";
    let xml = nfse_com_corpo("100", "Servico", EMITENTE_PADRAO, toma_nif, "");
    assert_eq!(
        extrair_dados(&xml)
            .expect("dados")
            .tomador
            .expect("tomador")
            .inscricao,
        "00AB-00123"
    );

    let emit_nif = "<NIF>12345</NIF><IM>1</IM><xNome>Emitente Estrangeiro</xNome>";
    let xml_emit_nif = nfse_com_corpo("100", "Servico", emit_nif, TOMADOR_PADRAO, "");
    assert!(extrair_dados(&xml_emit_nif).is_err());

    let emit_sem_nif = "<cNaoNIF>1</cNaoNIF><IM>1</IM><xNome>Emitente Estrangeiro</xNome>";
    let xml_emit_sem_nif = nfse_com_corpo("100", "Servico", emit_sem_nif, TOMADOR_PADRAO, "");
    assert!(extrair_dados(&xml_emit_sem_nif).is_err());

    let emit_cpf = "<CPF>00123456789</CPF><IM>1</IM><xNome>Emitente Pessoa Fisica</xNome>";
    let xml_emit_cpf = nfse_com_corpo("100", "Servico", emit_cpf, TOMADOR_PADRAO, "");
    assert_eq!(
        extrair_dados(&xml_emit_cpf)
            .expect("dados")
            .emitente
            .inscricao,
        "00123456789"
    );

    let toma_cpf = "<CPF>00012345678</CPF><xNome>Tomador Pessoa Fisica</xNome>";
    let xml_toma_cpf = nfse_com_corpo("100", "Servico", EMITENTE_PADRAO, toma_cpf, "");
    assert_eq!(
        extrair_dados(&xml_toma_cpf)
            .expect("dados")
            .tomador
            .expect("tomador")
            .inscricao,
        "00012345678"
    );
}

#[test]
fn pagina_atual_e_total_em_todas_as_paginas_do_danfse_autorizado() {
    let descricao = "servico sintetico com descricao muito longa ".repeat(120);
    let bytes = gerar_danfse(&nfse("102", &descricao)).expect("PDF");
    let paginas = paginas_pdf(&bytes);
    let total = paginas.len();
    assert!(total > 1, "total={total}");
    for (indice, pagina) in paginas.iter().enumerate() {
        let esperado = format!("Página {}/{}", indice + 1, total);
        assert!(pagina.contains(&esperado), "{esperado}: {pagina}");
    }
    assert!(
        paginas[0].contains(&format!("Página 1/{}", total)),
        "{}",
        paginas[0]
    );
}
