//! Testes de decodificação independente do Code 128 do DANFE.

use carimbar::danfe::gerar_danfe;
use printpdf::{Op, PdfDocument, PdfParseOptions};

const TABELA: [&str; 106] = [
    "212222", "222122", "222221", "121223", "121322", "131222", "122213", "122312", "132212",
    "221213", "221312", "231212", "112232", "122132", "122231", "113222", "123122", "123221",
    "223211", "221132", "221231", "213212", "223112", "312131", "311222", "321122", "321221",
    "312212", "322112", "322211", "212123", "212321", "232121", "111323", "131123", "131321",
    "112313", "132113", "132311", "211313", "231113", "231311", "112133", "112331", "132131",
    "113123", "113321", "133121", "313121", "211331", "231131", "213113", "213311", "213131",
    "311123", "311321", "331121", "312113", "312311", "332111", "314111", "221411", "431111",
    "111224", "111422", "121124", "121421", "141122", "141221", "112214", "112412", "122114",
    "122411", "142112", "142211", "241211", "221114", "413111", "241112", "134111", "111242",
    "111142", "121241", "114212", "124112", "124211", "411212", "421112", "421211", "212141",
    "214121", "412121", "111143", "111341", "131141", "114113", "114311", "411113", "411311",
    "113141", "114131", "311141", "411131", "211412", "211214", "211232",
];
const STOP: &str = "2331112";
const MODULO_ESPERADO_MM: f32 = 0.22;
const ALTURA_ESPERADA_MM: f32 = 12.0;
const X0_ESPERADO_MM: f32 = 15.0;
const AREA_DIREITA_MM: f32 = 195.0;
const LARGURA_PAGINA_MM: f32 = 210.0;
const PT_PARA_MM: f32 = 25.4 / 72.0;

#[derive(Debug, Clone)]
struct Barra {
    x: f32,
    y: f32,
    largura: f32,
    altura: f32,
}

struct Decodificacao {
    chave: String,
    valores: Vec<u8>,
    barras: Vec<Barra>,
    modulo: f32,
}

const DEST: &str = r#"<CNPJ>12345678000195</CNPJ><xNome>Cliente Sintetico</xNome>"#;

fn nfe_com_chave(chave: &str, emit_cnpj: &str) -> String {
    format!(
        r#"<nfeProc xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><NFe><infNFe versao="4.00" Id="NFe{chave}"><ide><cUF>35</cUF><natOp>Venda</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide><emit><CNPJ>{emit_cnpj}</CNPJ><xNome>Empresa Sintetica</xNome></emit><dest>{DEST}</dest><det nItem="1"><prod><cProd>1</cProd><xProd>Produto 1</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom><vUnCom>10.0000000000</vUnCom><vProd>10.00</vProd></prod><imposto></imposto></det><total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc><vIPI>0.00</vIPI><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS><vNF>10.00</vNF></ICMSTot></total><transp><modFrete>9</modFrete></transp><pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag><infAdic><infCpl>Teste sintetico</infCpl></infAdic></infNFe></NFe><protNFe versao="4.00"><infProt><chNFe>{chave}</chNFe><nProt>135260000000001</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></nfeProc>"#
    )
}

fn ler_barras(bytes: &[u8]) -> Vec<Barra> {
    let mut avisos = Vec::new();
    let documento =
        PdfDocument::parse(bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF");
    let mut barras = Vec::new();
    for pagina in &documento.pages {
        for op in &pagina.ops {
            if let Op::DrawRectangle { rectangle } = op {
                barras.push(Barra {
                    x: rectangle.x.0 * PT_PARA_MM,
                    y: rectangle.y.0 * PT_PARA_MM,
                    largura: rectangle.width.0 * PT_PARA_MM,
                    altura: rectangle.height.0 * PT_PARA_MM,
                });
            }
        }
    }
    barras.sort_by(|a, b| a.x.partial_cmp(&b.x).expect("x comparável"));
    barras
}

fn decodificar(bytes: &[u8]) -> Decodificacao {
    let barras = ler_barras(bytes);
    assert!(!barras.is_empty(), "sem retângulos de barras");
    let modulo = barras
        .iter()
        .map(|barra| barra.largura)
        .fold(f32::INFINITY, f32::min);
    assert!(modulo > 0.0, "módulo inválido");
    for (indice, barra) in barras.iter().enumerate() {
        assert!(
            (barra.altura - ALTURA_ESPERADA_MM).abs() < 0.02,
            "altura {}",
            barra.altura
        );
        if let Some(proxima) = barras.get(indice + 1) {
            let espaco = proxima.x - (barra.x + barra.largura);
            assert!(espaco > 0.0, "barras sobrepostas ou sem espaço: {espaco}");
        }
    }

    let mut larguras = Vec::new();
    for (indice, barra) in barras.iter().enumerate() {
        let largura = (barra.largura / modulo).round();
        assert!(largura >= 1.0, "largura de barra {largura}");
        assert!(
            (barra.largura - largura * modulo).abs() < 0.02,
            "largura não múltipla do módulo: {}",
            barra.largura
        );
        larguras.push(largura as usize);
        if let Some(proxima) = barras.get(indice + 1) {
            let espaco = proxima.x - (barra.x + barra.largura);
            let modulos = (espaco / modulo).round();
            assert!(modulos >= 1.0, "espaço {modulos}");
            assert!(
                (espaco - modulos * modulo).abs() < 0.02,
                "espaço não múltiplo do módulo: {espaco}"
            );
            larguras.push(modulos as usize);
        }
    }

    assert!(larguras.len() >= 7, "larguras insuficientes");
    let (corpo, stop) = larguras.split_at(larguras.len() - 7);
    let stop: String = stop.iter().map(|valor| valor.to_string()).collect();
    assert_eq!(stop, STOP, "sequência de parada");
    assert_eq!(corpo.len() % 6, 0, "símbolos incompletos");

    let mut valores = Vec::new();
    for grupo in corpo.chunks(6) {
        let padrao: String = grupo.iter().map(|valor| valor.to_string()).collect();
        let indice = TABELA
            .iter()
            .position(|esperado| *esperado == padrao.as_str())
            .unwrap_or_else(|| panic!("padrão fora da tabela: {padrao}"));
        valores.push(indice as u8);
    }

    assert!(!valores.is_empty(), "sem símbolos");
    let dados = &valores[..valores.len() - 1];
    let soma: usize = dados
        .iter()
        .enumerate()
        .map(|(indice, valor)| (*valor as usize) * indice.max(1))
        .sum();
    let checksum = valores[valores.len() - 1] as usize;
    assert_eq!(checksum, soma % 103, "dígito de controle");

    let mut conjunto = match valores[0] {
        103 => 'A',
        104 => 'B',
        105 => 'C',
        outro => panic!("símbolo de início inválido: {outro}"),
    };
    let mut chave = String::new();
    for &valor in &dados[1..] {
        match valor {
            99 => conjunto = 'C',
            100 => conjunto = 'B',
            101 => conjunto = 'A',
            _ => match conjunto {
                'C' => {
                    assert!(valor <= 99, "valor fora do conjunto C: {valor}");
                    chave.push_str(&format!("{valor:02}"));
                }
                'A' => {
                    let codigo = if valor < 64 { valor + 32 } else { valor - 64 };
                    chave.push(char::from(codigo));
                }
                'B' => chave.push(char::from(valor + 32)),
                _ => panic!("conjunto inválido"),
            },
        }
    }

    Decodificacao {
        chave,
        valores,
        barras,
        modulo,
    }
}

#[test]
fn code128_decodifica_chave_numerica_e_alfanumerica_com_dv_e_margens() {
    let numerica: (&str, &str, Vec<u8>) = (
        "35261100000001000136550010000000001123456780",
        "00000001000136",
        vec![
            105, 35, 26, 11, 0, 0, 0, 1, 0, 1, 36, 55, 0, 10, 0, 0, 0, 0, 11, 23, 45, 67, 80, 64,
        ],
    );
    let alfanumerica: (&str, &str, Vec<u8>) = (
        "352611AB12CD34EF5602550010000000011123456787",
        "AB12CD34EF5602",
        vec![
            105, 35, 26, 11, 101, 33, 34, 17, 18, 35, 36, 19, 20, 37, 38, 99, 56, 2, 55, 0, 10, 0,
            0, 0, 1, 11, 23, 45, 67, 87, 21,
        ],
    );
    for (chave, cnpj, esperados) in [numerica, alfanumerica] {
        let bytes = gerar_danfe(&nfe_com_chave(chave, cnpj)).expect("PDF");
        let decodificacao = decodificar(&bytes);
        assert_eq!(decodificacao.chave, chave);
        assert_eq!(decodificacao.valores, esperados);
        assert!(
            (decodificacao.modulo - MODULO_ESPERADO_MM).abs() < 0.01,
            "módulo {}",
            decodificacao.modulo
        );
        let primeira = decodificacao.barras.first().expect("primeira barra");
        let ultima = decodificacao.barras.last().expect("última barra");
        assert!(
            (primeira.x - X0_ESPERADO_MM).abs() < 0.02,
            "x {}",
            primeira.x
        );
        assert!(primeira.x >= 10.0 * decodificacao.modulo, "margem esquerda");
        let borda_direita = ultima.x + ultima.largura;
        assert!(
            borda_direita <= AREA_DIREITA_MM + 0.02,
            "borda {borda_direita}"
        );
        assert!(
            LARGURA_PAGINA_MM - borda_direita >= 10.0 * decodificacao.modulo,
            "margem direita"
        );
    }

    let invalida = nfe_com_chave(&"a".repeat(44), "00000001000136");
    assert!(gerar_danfe(&invalida).is_err());
    let curta = nfe_com_chave(&"1".repeat(43), "00000001000136");
    assert!(gerar_danfe(&curta).is_err());
}

#[test]
fn code128_transicoes_em_posicao_impar_e_corridas_de_digitos() {
    let casos: [(&str, &str, Vec<u8>); 3] = [
        (
            "352611AB12345CDEFG39550010000000011123456786",
            "AB12345CDEFG39",
            vec![
                105, 35, 26, 11, 101, 33, 34, 17, 99, 23, 45, 101, 35, 36, 37, 38, 39, 99, 39, 55,
                0, 10, 0, 0, 0, 1, 11, 23, 45, 67, 86, 49,
            ],
        ),
        (
            "352611A12B3456CD7802550010000000011123456787",
            "A12B3456CD7802",
            vec![
                105, 35, 26, 11, 101, 33, 17, 18, 34, 99, 34, 56, 101, 35, 36, 99, 78, 2, 55, 0,
                10, 0, 0, 0, 1, 11, 23, 45, 67, 87, 21,
            ],
        ),
        (
            "352611ABCDEFG1234567550010000000011123456780",
            "ABCDEFG1234567",
            vec![
                105, 35, 26, 11, 101, 33, 34, 35, 36, 37, 38, 39, 17, 99, 23, 45, 67, 55, 0, 10, 0,
                0, 0, 1, 11, 23, 45, 67, 80, 49,
            ],
        ),
    ];
    for (chave, cnpj, esperados) in casos {
        let bytes = gerar_danfe(&nfe_com_chave(chave, cnpj)).expect("PDF");
        let decodificacao = decodificar(&bytes);
        assert_eq!(decodificacao.chave, chave);
        assert_eq!(decodificacao.valores, esperados);
    }
}

#[test]
fn code128_maior_chave_alfanumerica_cabe_na_area_existente_com_silencio() {
    let chave = "352611ZZZZZZZZZZZZ62550010000000011123456787";
    let cnpj = "ZZZZZZZZZZZZ62";
    let esperados: Vec<u8> = vec![
        105, 35, 26, 11, 101, 58, 58, 58, 58, 58, 58, 58, 58, 58, 58, 58, 58, 99, 62, 55, 0, 10, 0,
        0, 0, 1, 11, 23, 45, 67, 87, 93,
    ];
    let bytes = gerar_danfe(&nfe_com_chave(chave, cnpj)).expect("PDF");
    let decodificacao = decodificar(&bytes);
    assert_eq!(decodificacao.chave, chave);
    assert_eq!(decodificacao.valores, esperados);
    let modulo = decodificacao.modulo;
    assert!(
        (modulo - MODULO_ESPERADO_MM).abs() < 0.01,
        "módulo {modulo}"
    );
    assert!(modulo >= 0.2, "módulo mínimo {modulo}");
    let primeira = decodificacao.barras.first().expect("primeira barra");
    let ultima = decodificacao.barras.last().expect("última barra");
    let esquerda = primeira.x;
    let borda_direita = ultima.x + ultima.largura;
    assert!((esquerda - X0_ESPERADO_MM).abs() < 0.02, "x {esquerda}");
    assert!(esquerda >= 10.0 * modulo, "margem esquerda {esquerda}");
    assert!(
        borda_direita <= AREA_DIREITA_MM + 0.02,
        "borda direita {borda_direita}"
    );
    assert!(
        LARGURA_PAGINA_MM - borda_direita >= 10.0 * modulo,
        "margem direita {}",
        LARGURA_PAGINA_MM - borda_direita
    );
    let topo = primeira.y + primeira.altura;
    let base = primeira.y;
    assert!(
        decodificacao
            .barras
            .iter()
            .all(|barra| (barra.y - base).abs() < 0.02 && (barra.altura - 12.0).abs() < 0.02),
        "alinhamento ou altura das barras"
    );
    assert!(
        base >= 220.0 && topo <= 240.0,
        "faixa vertical {base}..{topo}"
    );

    let mut avisos = Vec::new();
    let documento =
        PdfDocument::parse(&bytes, &PdfParseOptions::default(), &mut avisos).expect("lê PDF");
    for op in &documento.pages[0].ops {
        if let Op::SetTextCursor { pos } = op {
            let x = pos.x.0 * PT_PARA_MM;
            let y = pos.y.0 * PT_PARA_MM;
            let dentro_x = x >= esquerda && x <= borda_direita;
            let dentro_y = y >= base && y <= topo;
            assert!(!(dentro_x && dentro_y), "texto sobre barcode em {x},{y}");
        }
    }
}
