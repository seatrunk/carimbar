//! Testes de extração e geração do DANFE.

use carimbar::danfe::{
    ErroDanfe, OpcoesDanfeNfe, extrair_dados_nfe, gerar_danfe, gerar_danfe_com_evento,
    gerar_danfe_com_opcoes,
};
use printpdf::{PdfDocument, PdfParseOptions};

const CHAVE: &str = "35261100000001000136550010000000001123456780";
const OUTRA_CHAVE: &str = "35261100000001000136550010000000001123456781";
const DEST_PADRAO: &str = r#"<CNPJ>12345678000195</CNPJ><xNome>Cliente Sintetico</xNome><enderDest><xLgr>Rua B</xLgr><nro>2</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF><CEP>01001000</CEP></enderDest><indIEDest>9</indIEDest>"#;

fn nfe_proc_com(
    cstat: &str,
    itens: usize,
    chave: &str,
    chave_protocolo: Option<&str>,
    emit_cnpj: &str,
    dest: &str,
    inf_cpl: &str,
    extra_inf: &str,
) -> String {
    let mut det = String::new();
    for indice in 1..=itens {
        det.push_str(&format!(
            r#"<det nItem="{indice}"><prod><cProd>{indice}</cProd><xProd>Produto {indice}</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom><vUnCom>10.0000000000</vUnCom><vProd>10.00</vProd></prod><imposto></imposto></det>"#
        ));
    }
    let chave_protocolo = chave_protocolo
        .map(|valor| format!("<chNFe>{valor}</chNFe>"))
        .unwrap_or_default();
    format!(
        r#"<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><natOp>Venda</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide><emit><CNPJ>{emit_cnpj}</CNPJ><xNome>Empresa Sintetica</xNome><enderEmit><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF><CEP>01001000</CEP></enderEmit><IE>123456789</IE></emit><dest>{dest}</dest>{det}<total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc><vIPI>0.00</vIPI><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS><vNF>10.00</vNF></ICMSTot></total><transp><modFrete>9</modFrete></transp><pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag><infAdic><infCpl>{inf_cpl}</infCpl></infAdic>{extra_inf}</infNFe></NFe><protNFe versao="4.00"><infProt>{chave_protocolo}<nProt>135260000000001</nProt><cStat>{cstat}</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></nfeProc>"#
    )
}

fn nfe_proc(cstat: &str, itens: usize, cancelada: bool) -> String {
    let extra = if cancelada {
        "<xOutInf>NF-e cancelada</xOutInf>"
    } else {
        ""
    };
    nfe_proc_com(
        cstat,
        itens,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        DEST_PADRAO,
        "Teste sintetico",
        extra,
    )
}

fn ret_evento_nfe(cstat: &str, tp_evento: &str, chave: &str) -> String {
    format!(
        r#"<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo><retEvento versao="1.00"><infEvento><cStat>{cstat}</cStat><xMotivo>Retorno do evento</xMotivo><chNFe>{chave}</chNFe><tpEvento>{tp_evento}</tpEvento><nProt>135260000000002</nProt></infEvento></retEvento></retEnvEvento>"#
    )
}

fn texto_pdf(bytes: &[u8]) -> String {
    let mut avisos = Vec::new();
    let documento =
        PdfDocument::parse(bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF");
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
        PdfDocument::parse(bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF");
    documento
        .extract_text()
        .into_iter()
        .map(|pagina| pagina.join("\n"))
        .collect()
}

#[test]
fn extrai_campos_do_nfe_proc() {
    let dados = extrair_dados_nfe(&nfe_proc("100", 1, false)).expect("dados");
    assert_eq!(dados.chave, CHAVE);
    assert_eq!(dados.protocolo, "135260000000001");
    assert_eq!(dados.emitente.nome, "Empresa Sintetica");
    assert_eq!(dados.destinatario.expect("dest").nome, "Cliente Sintetico");
    assert_eq!(dados.itens.len(), 1);
    assert_eq!(dados.totais.v_nf, "10.00");
    assert!(!dados.cancelada);
}

#[test]
fn gera_pdf_com_dados_e_barcode() {
    let bytes = gerar_danfe(&nfe_proc("100", 1, false)).expect("PDF");
    assert!(bytes.starts_with(b"%PDF"));
    let texto = texto_pdf(&bytes);
    assert!(texto.contains("DANFE"), "{texto}");
    assert!(texto.contains(CHAVE), "{texto}");
    assert!(texto.contains("Empresa Sintetica"), "{texto}");
    assert!(texto.contains("Produto 1"), "{texto}");
    assert!(texto.contains("10.00"), "{texto}");
    assert!(texto.contains("HOMOLOGA"), "{texto}");
}

#[test]
fn xml_sem_protocolo_nao_e_autorizado() {
    let erro =
        gerar_danfe(r#"<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe Id="NFe1"/></NFe>"#)
            .expect_err("sem protocolo");
    assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)));
}

#[test]
fn cstat_invalido_nao_e_autorizado() {
    let erro = extrair_dados_nfe(&nfe_proc("999", 1, false)).expect_err("cStat");
    assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)));
}

#[test]
fn cancelamento_por_status_evento_e_opcao() {
    let dados = extrair_dados_nfe(&nfe_proc("101", 1, false)).expect("dados");
    assert!(dados.cancelada);
    assert!(
        texto_pdf(&gerar_danfe(&nfe_proc("101", 1, false)).expect("PDF")).contains("CANCELADA")
    );

    let evento = ret_evento_nfe("135", "110111", CHAVE);
    let bytes = gerar_danfe_com_evento(&nfe_proc("100", 1, false), Some(&evento)).expect("PDF");
    assert!(texto_pdf(&bytes).contains("CANCELADA"));

    let evento_nfse = r#"<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infEvento Id="EVT1"><pedRegEvento versao="1.01"><infPedReg Id="PRE1"><chNFSe>35503080000000010001360000000000000000000000</chNFSe><e101101><xDesc>Cancelamento de NFS-e</xDesc></e101101></infPedReg></pedRegEvento></infEvento></evento>"#;
    let bytes = gerar_danfe_com_evento(&nfe_proc("100", 1, false), Some(evento_nfse)).expect("PDF");
    assert!(!texto_pdf(&bytes).contains("CANCELADA"));

    let bytes = gerar_danfe_com_opcoes(
        &nfe_proc("100", 1, false),
        &OpcoesDanfeNfe { cancelada: true },
    )
    .expect("PDF");
    assert!(texto_pdf(&bytes).contains("CANCELADA"));
    assert!(
        !extrair_dados_nfe(&nfe_proc("100", 1, false))
            .expect("dados")
            .cancelada
    );
    assert!(
        !texto_pdf(&gerar_danfe(&nfe_proc("100", 1, false)).expect("PDF")).contains("CANCELADA")
    );
}

#[test]
fn evento_efetivo_de_cancelamento_nfe_exige_status_tipo_e_chave() {
    for cstat in ["135", "136", "155"] {
        let evento = ret_evento_nfe(cstat, "110111", CHAVE);
        let bytes = gerar_danfe_com_evento(&nfe_proc("100", 1, false), Some(&evento)).expect("PDF");
        assert!(texto_pdf(&bytes).contains("CANCELADA"), "{cstat}");
    }

    let proc_evento = format!(
        r#"<procEventoNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><evento versao="1.00"><infEvento Id="ID110111{CHAVE}01"><tpEvento>110111</tpEvento><chNFe>{CHAVE}</chNFe></infEvento></evento><retEvento versao="1.00"><infEvento><cStat>135</cStat><xMotivo>Evento registrado</xMotivo><chNFe>{CHAVE}</chNFe><tpEvento>110111</tpEvento><nProt>135260000000002</nProt></infEvento></retEvento></procEventoNFe>"#
    );
    let bytes =
        gerar_danfe_com_evento(&nfe_proc("100", 1, false), Some(&proc_evento)).expect("PDF");
    assert!(texto_pdf(&bytes).contains("CANCELADA"));

    let sem_retorno = format!(
        r#"<evento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><infEvento Id="ID110111{CHAVE}01"><tpEvento>110111</tpEvento><chNFe>{CHAVE}</chNFe><cStat>135</cStat></infEvento></evento>"#
    );
    let casos = [
        ret_evento_nfe("573", "110111", CHAVE),
        ret_evento_nfe("999", "110111", CHAVE),
        ret_evento_nfe("135", "110110", CHAVE),
        ret_evento_nfe("135", "110111", OUTRA_CHAVE),
        sem_retorno,
        "<retEnvEvento".to_owned(),
    ];
    for evento in &casos {
        let bytes = gerar_danfe_com_evento(&nfe_proc("100", 1, false), Some(evento)).expect("PDF");
        let texto = texto_pdf(&bytes);
        assert!(!texto.contains("CANCELADA"), "{evento}: {texto}");
    }
}

#[test]
fn muitos_itens_geram_multiplas_paginas() {
    let bytes = gerar_danfe(&nfe_proc("100", 100, false)).expect("PDF");
    let paginas = paginas_pdf(&bytes);
    let total = paginas.len();
    assert!(total > 1, "total={total}");
    let indicacao = format!("1/{total}");
    assert_eq!(paginas[0].matches(&indicacao).count(), 2, "{}", paginas[0]);
    for (indice, pagina) in paginas.iter().enumerate() {
        let rodape = format!("Folha {}/{}", indice + 1, total);
        assert!(pagina.contains(&rodape), "{rodape}: {pagina}");
    }
    assert!(!texto_pdf(&bytes).contains("1/1"));
}

#[test]
fn protocolo_150_autoriza_e_status_de_evento_nao_e_autorizacao() {
    for cstat in ["100", "150"] {
        let dados = extrair_dados_nfe(&nfe_proc(cstat, 1, false)).expect("dados");
        assert!(!dados.cancelada, "{cstat}");
        let texto = texto_pdf(&gerar_danfe(&nfe_proc(cstat, 1, false)).expect("PDF"));
        assert!(texto.contains("DANFE"), "{cstat}: {texto}");
        assert!(texto.contains(CHAVE), "{cstat}: {texto}");
    }
    for cstat in ["135", "136", "155", "110111", "573"] {
        let erro = extrair_dados_nfe(&nfe_proc(cstat, 1, false)).expect_err("evento não autoriza");
        assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)), "{cstat}");
    }
}

#[test]
fn protocolo_de_chave_divergente_ou_ausente_e_rejeitado() {
    for cstat in ["100", "150", "101"] {
        for chave_protocolo in [None, Some(OUTRA_CHAVE)] {
            let xml = nfe_proc_com(
                cstat,
                1,
                CHAVE,
                chave_protocolo,
                "00000001000136",
                DEST_PADRAO,
                "Teste sintetico",
                "",
            );
            let erro = extrair_dados_nfe(&xml).expect_err("protocolo divergente");
            assert!(matches!(erro, ErroDanfe::NaoAutorizada(_)), "{cstat}");
        }
    }
}

#[test]
fn texto_livre_prazo_de_cancelamento_nao_marca_danfe() {
    let xml = nfe_proc_com(
        "100",
        1,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        DEST_PADRAO,
        "Prazo de cancelamento informado ao cliente",
        "<xOutInf>prazo de cancelamento</xOutInf>",
    );
    let dados = extrair_dados_nfe(&xml).expect("dados");
    assert!(!dados.cancelada);
    let texto = texto_pdf(&gerar_danfe(&xml).expect("PDF"));
    assert!(!texto.contains("CANCELADA"), "{texto}");
}

#[test]
fn aceita_destinatario_estrangeiro_por_id_estrangeiro_preservando_caracteres() {
    let dest = "<idEstrangeiro>00AB-12345</idEstrangeiro><xNome>Cliente Exterior</xNome><indIEDest>9</indIEDest>";
    let xml = nfe_proc_com(
        "100",
        1,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        dest,
        "Teste sintetico",
        "",
    );
    let dados = extrair_dados_nfe(&xml).expect("dados");
    let destinatario = dados.destinatario.expect("destinatário");
    assert_eq!(destinatario.inscricao, "00AB-12345");
    assert_eq!(destinatario.nome, "Cliente Exterior");
    let texto = texto_pdf(&gerar_danfe(&xml).expect("PDF"));
    assert!(texto.contains("00AB-12345"), "{texto}");
    assert!(texto.contains("Cliente Exterior"), "{texto}");
}

#[test]
fn aceita_destinatario_estrangeiro_sem_identificacao() {
    let dest =
        "<idEstrangeiro></idEstrangeiro><xNome>Cliente Exterior</xNome><indIEDest>9</indIEDest>";
    let xml = nfe_proc_com(
        "100",
        1,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        dest,
        "Teste sintetico",
        "",
    );
    let dados = extrair_dados_nfe(&xml).expect("dados");
    let destinatario = dados.destinatario.expect("destinatário");
    assert_eq!(destinatario.inscricao, "Estrangeiro sem identificação");
    let texto = texto_pdf(&gerar_danfe(&xml).expect("PDF"));
    assert!(texto.contains("Estrangeiro sem identificação"), "{texto}");
    assert!(!texto.contains("00000000000000"), "{texto}");
    assert!(!texto.contains("00000000000"), "{texto}");
}

#[test]
fn destinatario_estrangeiro_nao_relaxa_emitente_nem_destinatario_nacional() {
    let dest_estrangeiro =
        "<idEstrangeiro>00AB-12345</idEstrangeiro><xNome>Cliente Exterior</xNome>";
    let xml = nfe_proc_com(
        "100",
        1,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        dest_estrangeiro,
        "Teste sintetico",
        "",
    );
    assert_eq!(
        extrair_dados_nfe(&xml)
            .expect("dados")
            .destinatario
            .expect("destinatário")
            .inscricao,
        "00AB-12345"
    );

    let emit_estrangeiro = format!(
        r#"<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe versao="4.00" Id="NFe{CHAVE}"><ide><cUF>35</cUF><natOp>Venda</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide><emit><idEstrangeiro>EXT12345</idEstrangeiro><xNome>Empresa Exterior</xNome></emit><dest>{DEST_PADRAO}</dest><det nItem="1"><prod><cProd>1</cProd><xProd>Produto 1</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom><vUnCom>10.0000000000</vUnCom><vProd>10.00</vProd></prod><imposto></imposto></det><total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc><vIPI>0.00</vIPI><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS><vNF>10.00</vNF></ICMSTot></total><transp><modFrete>9</modFrete></transp><pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag><infAdic><infCpl>Teste</infCpl></infAdic></infNFe></NFe><protNFe versao="4.00"><infProt><chNFe>{CHAVE}</chNFe><nProt>135260000000001</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></nfeProc>"#
    );
    assert!(extrair_dados_nfe(&emit_estrangeiro).is_err());

    let dest_sem_identificacao = "<xNome>Cliente Sem Documento</xNome>";
    let xml_sem_identificacao = nfe_proc_com(
        "100",
        1,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        dest_sem_identificacao,
        "Teste sintetico",
        "",
    );
    assert!(extrair_dados_nfe(&xml_sem_identificacao).is_err());

    let dest_cpf = "<CPF>00012345678</CPF><xNome>Cliente Pessoa Fisica</xNome>";
    let xml_cpf = nfe_proc_com(
        "100",
        1,
        CHAVE,
        Some(CHAVE),
        "00000001000136",
        dest_cpf,
        "Teste sintetico",
        "",
    );
    assert_eq!(
        extrair_dados_nfe(&xml_cpf)
            .expect("dados")
            .destinatario
            .expect("destinatário")
            .inscricao,
        "00012345678"
    );

    let emit_cpf = nfe_proc("100", 1, false).replacen(
        "<CNPJ>00000001000136</CNPJ>",
        "<CPF>00123456789</CPF>",
        1,
    );
    assert_eq!(
        extrair_dados_nfe(&emit_cpf)
            .expect("dados")
            .emitente
            .inscricao,
        "00123456789"
    );
}
