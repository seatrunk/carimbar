//! Testes de integração da DPS, eventos, cliente Sefin e fachada com respostas
//! simuladas. Nada acessa SEFAZ, Sefin ou ADN.

use carimbar::dsig::{ErroDsig, Signer};
use carimbar::nfse::{
    ChaveNfse, ClienteSefin, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, EnderecoNacional,
    ErroFiscal, ErroNfse, EventoCancelamento, Executor, InscricaoFederal, LocalPrestacao,
    MotivoCancelamento, NumeroDps, OpSimplesNacional, Pessoa, Prestador, RegimeTributario,
    ResultadoEmissao, ResultadoEvento, SerieDps, Servico, TipoEmitente, TipoRetencaoIssqn,
    TotalTributos, TotalTributosPercentual, TotalTributosValor, TribIssqn, TributoMunicipal,
    Valores, comprimir_b64, descomprimir_b64,
};
use carimbar::transport::{ErroEnvio, ErroTransporte, Requisicao, Resposta};
use carimbar::types::{Cnpj, Decimal, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::{Emissor, EstadoOperacao, Journal};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CNPJ: &str = "00000001000136";
const MUNICIPIO: &str = "3550308";
const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [7; 32];

fn diretorio(nome: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("nfse-{nome}"));
    std::fs::create_dir_all(&dir).expect("cria diretório temporário");
    dir
}

fn openssl(args: &[&str]) {
    let saida = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .output()
        .expect("openssl disponível no PATH");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn pfx_sintetico(nome: &str) -> Vec<u8> {
    let dir = diretorio(nome);
    let chave = dir.join("chave.pem");
    let cert = dir.join("cert.pem");
    let pfx = dir.join("a1.p12");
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
        &format!("subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}"),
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

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
}

fn cofre_com_certificado(empresa: &Cnpj) -> Cofre {
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(empresa, "a1", &pfx_sintetico("emissor"), SENHA)
        .expect("importa A1");
    cofre
}

struct AssinanteFalso;

impl Signer for AssinanteFalso {
    fn certificado_der(&self) -> &[u8] {
        &[0x30, 0x82, 0x01, 0x00]
    }

    fn assinar_rsa_sha256(&self, _dados: &[u8]) -> Result<Vec<u8>, ErroDsig> {
        Ok(vec![0x30, 0x31, 0x32, 0x33])
    }
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new(MUNICIPIO).expect("município")
}

fn dps(ambiente: TpAmb) -> Dps {
    Dps {
        ambiente,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(1).expect("número"),
        d_compet: DataFiscal::parse("2026-11-08").expect("dCompet"),
        tp_emit: TipoEmitente::Prestador,
        c_motivo_emis_ti: None,
        ch_nfse_rej: None,
        c_loc_emi: municipio(),
        substituicao: None,
        prestador: Prestador {
            inscricao: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
            inscricao_municipal: None,
            nome: Some("Empresa Sintetica".to_owned()),
            email: None,
            regime: RegimeTributario::mei(),
        },
        tomador: None,
        intermediario: None,
        servico: Servico {
            local_prestacao: LocalPrestacao::Municipio(municipio()),
            codigo_tributacao_nacional: "010101".to_owned(),
            codigo_tributacao_municipal: None,
            codigo_nbs: None,
            codigo_interno: None,
            descricao: "Servico sintetico de teste".to_owned(),
            informacoes_complementares: None,
        },
        valores: Valores {
            valor_recebido: None,
            valor_servico: "10.00".parse::<Dinheiro>().expect("valor"),
            desconto_incondicional: None,
            desconto_condicional: None,
            tributo_municipal: TributoMunicipal {
                trib_issqn: TribIssqn::Tributavel,
                tipo_retencao: TipoRetencaoIssqn::NaoRetido,
                aliquota: None,
            },
            total_tributos: TotalTributos::IndicadorZero,
        },
        ibs_cbs: None,
    }
}

fn chave(ambiente: TpAmb) -> ChaveNfse {
    let valor = format!("{}{}{}", "355030", CNPJ, "0".repeat(30));
    ChaveNfse::parse(&valor, ambiente).expect("chave sintética")
}

fn pessoa(email: &str) -> Pessoa {
    Pessoa {
        inscricao: InscricaoFederal::parse("52998224725").expect("CPF"),
        inscricao_municipal: None,
        nome: Some("Pessoa Sintetica".to_owned()),
        endereco: None,
        email: Some(email.to_owned()),
    }
}

fn endereco_nacional() -> EnderecoNacional {
    EnderecoNacional {
        municipio: municipio(),
        cep: "01001000".to_owned(),
        logradouro: "Rua A".to_owned(),
        numero: "100".to_owned(),
        complemento: Some("Sala 1".to_owned()),
        bairro: "Centro".to_owned(),
    }
}

fn assert_codigo(erro: ErroNfse, codigo: &str) {
    let mensagem = erro.to_string();
    assert!(
        mensagem.contains(codigo),
        "mensagem sem o código {codigo}: {mensagem}"
    );
}

fn evento(ambiente: TpAmb) -> EventoCancelamento {
    EventoCancelamento {
        ambiente,
        chave: chave(ambiente),
        autor: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
        ver_aplic: "carimbar-0.0.2".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-08T11:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Erro na emissao da nota sintetica".to_owned(),
    }
}

#[derive(Default)]
struct ExecutorFalso {
    respostas: RefCell<VecDeque<Result<Resposta, ErroEnvio>>>,
    pedidos: RefCell<Vec<Requisicao>>,
}

impl ExecutorFalso {
    fn com(respostas: Vec<Result<Resposta, ErroEnvio>>) -> Self {
        Self {
            respostas: RefCell::new(respostas.into()),
            pedidos: RefCell::new(Vec::new()),
        }
    }

    fn pedido(&self, indice: usize) -> Requisicao {
        self.pedidos.borrow()[indice].clone()
    }
}

impl Executor for ExecutorFalso {
    fn executar(&self, requisicao: &Requisicao) -> Result<Resposta, ErroEnvio> {
        self.pedidos.borrow_mut().push(requisicao.clone());
        self.respostas
            .borrow_mut()
            .pop_front()
            .expect("resposta simulada disponível")
    }
}

fn resposta(status: u16, corpo: impl Into<Vec<u8>>) -> Resposta {
    Resposta {
        status,
        cabecalhos: vec![("content-type".to_owned(), "application/json".to_owned())],
        corpo: corpo.into(),
    }
}

fn corpo_autorizacao() -> Vec<u8> {
    let xml = "<NFSe xmlns=\"http://www.sped.fazenda.gov.br/nfse\"/>";
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS355030810000000100013600001000000000000001",
        "chaveAcesso": chave(TpAmb::Homologacao).as_str(),
        "nfseXmlGZipB64": comprimir_b64(xml).expect("comprime"),
        "alertas": []
    })
    .to_string()
    .into_bytes()
}

fn corpo_rejeicao() -> Vec<u8> {
    serde_json::json!({
        "tipoAmbiente": 2,
        "versaoAplicativo": "SefinNac_1.0.0",
        "dataHoraProcessamento": "2026-11-08T10:00:01-03:00",
        "idDps": "DPS355030810000000100013600001000000000000001",
        "erros": [{"codigo": "E0001", "descricao": "DPS invalida", "complemento": "campo X"}]
    })
    .to_string()
    .into_bytes()
}

#[test]
fn dps_minima_serializa_na_ordem_do_xsd_de_homologacao() {
    let xml = dps(TpAmb::Homologacao).para_xml().expect("XML");
    assert!(xml.starts_with("<?xml"));
    assert!(xml.contains("xmlns=\"http://www.sped.fazenda.gov.br/nfse\""));
    assert!(xml.contains("<infDPS Id=\"DPS355030810000000100013600001000000000000001\">"));
    assert!(xml.contains("<finNFSe>0</finNFSe>"));
    let pos = |trecho: &str| xml.find(trecho).expect(trecho);
    assert!(pos("<tpAmb>") < pos("<dhEmi>"));
    assert!(pos("<dhEmi>") < pos("<verAplic>"));
    assert!(pos("<prest>") < pos("<serv>"));
    assert!(pos("<serv>") < pos("<valores>"));
}

#[test]
fn dps_de_producao_omite_fin_nfse() {
    let xml = dps(TpAmb::Producao).para_xml().expect("XML");
    assert!(!xml.contains("<finNFSe>"));
    assert!(xml.contains("<tpAmb>1</tpAmb>"));
}

#[test]
fn serie_fora_do_intervalo_falha_com_e0010() {
    for valor in [0, 50_000] {
        let erro = SerieDps::new(valor).expect_err("série fora de 1..=49999");
        assert_codigo(erro, "E0010");
    }
    assert_eq!(SerieDps::new(1).expect("série mínima").get(), 1);
    assert_eq!(SerieDps::new(49_999).expect("série máxima").get(), 49_999);
}

#[test]
fn mei_com_total_de_tributos_do_simples_falha_com_e0710() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.valores.total_tributos =
        TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2));
    assert_codigo(invalida.validar().expect_err("MEI com pTotTribSN"), "E0710");
}

#[test]
fn me_epp_com_indicador_de_total_de_tributos_falha_com_e0712() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.prestador.regime.op_simples_nacional = OpSimplesNacional::MeEpp;
    assert_codigo(
        invalida.validar().expect_err("ME/EPP com indTotTrib"),
        "E0712",
    );
}

#[test]
fn nao_optante_com_total_do_simples_falha_com_e0713() {
    let mut com_indicador = dps(TpAmb::Homologacao);
    com_indicador.prestador.regime = RegimeTributario::nao_optante();
    com_indicador.valores.total_tributos = TotalTributos::IndicadorZero;
    assert_codigo(
        com_indicador
            .validar()
            .expect_err("não optante com indTotTrib"),
        "E0713",
    );

    let mut com_percentual = dps(TpAmb::Homologacao);
    com_percentual.prestador.regime = RegimeTributario::nao_optante();
    com_percentual.valores.total_tributos =
        TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2));
    assert_codigo(
        com_percentual
            .validar()
            .expect_err("não optante com pTotTribSN"),
        "E0713",
    );
}

#[test]
fn nao_optante_com_aproximacao_por_valor_e_por_percentual_e_aceito() {
    let mut por_valor = dps(TpAmb::Homologacao);
    por_valor.prestador.regime = RegimeTributario::nao_optante();
    por_valor.valores.total_tributos = TotalTributos::Valor(TotalTributosValor {
        federal: "1.00".parse::<Dinheiro>().expect("federal"),
        estadual: "0.50".parse::<Dinheiro>().expect("estadual"),
        municipal: "0.25".parse::<Dinheiro>().expect("municipal"),
    });
    let xml = por_valor.para_xml().expect("XML com vTotTrib");
    assert!(
        xml.contains("<vTotTrib><vTotTribFed>1.00</vTotTribFed><vTotTribEst>0.50</vTotTribEst>"),
        "sem vTotTrib: {xml}"
    );

    let mut por_percentual = dps(TpAmb::Homologacao);
    por_percentual.prestador.regime = RegimeTributario::nao_optante();
    por_percentual.valores.total_tributos = TotalTributos::Percentual(TotalTributosPercentual {
        federal: Decimal::new(150, 2),
        estadual: Decimal::new(50, 2),
        municipal: Decimal::new(25, 2),
    });
    let xml = por_percentual.para_xml().expect("XML com pTotTrib");
    assert!(
        xml.contains("<pTotTrib><pTotTribFed>1.50</pTotTribFed><pTotTribEst>0.50</pTotTribEst>"),
        "sem pTotTrib: {xml}"
    );
}

#[test]
fn me_epp_com_percentual_do_simples_e_aceito() {
    let mut valida = dps(TpAmb::Homologacao);
    valida.prestador.regime.op_simples_nacional = OpSimplesNacional::MeEpp;
    valida.valores.total_tributos = TotalTributos::PercentualSimplesNacional(Decimal::new(150, 2));
    let xml = valida.para_xml().expect("XML de ME/EPP");
    assert!(xml.contains("<pTotTribSN>1.50</pTotTribSN>"), "XML: {xml}");
}

#[test]
fn email_invalido_do_prestador_falha_com_e0148() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.prestador.email = Some("empresa.sem-arroba".to_owned());
    assert_codigo(
        invalida.validar().expect_err("e-mail do prestador"),
        "E0148",
    );
}

#[test]
fn email_invalido_do_tomador_falha_com_e0247() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.tomador = Some(pessoa("tomador.invalido"));
    assert_codigo(invalida.validar().expect_err("e-mail do tomador"), "E0247");
}

#[test]
fn email_invalido_do_intermediario_falha_com_e0300() {
    let mut invalida = dps(TpAmb::Homologacao);
    invalida.intermediario = Some(pessoa("intermediario@sem-dominio"));
    assert_codigo(
        invalida.validar().expect_err("e-mail do intermediário"),
        "E0300",
    );
}

#[test]
fn emails_validos_de_prestador_tomador_e_intermediario_passam() {
    let mut valida = dps(TpAmb::Homologacao);
    valida.prestador.email = Some("empresa@exemplo.com.br".to_owned());
    valida.tomador = Some(pessoa("tomador@exemplo.com.br"));
    valida.intermediario = Some(pessoa("intermediario@exemplo.com.br"));
    valida.validar().expect("e-mails válidos");
}

#[test]
fn pessoa_com_endereco_nacional_serializa_end_antes_de_email() {
    let mut valida = dps(TpAmb::Homologacao);
    let mut tomador = pessoa("tomador@exemplo.com.br");
    tomador.endereco = Some(endereco_nacional());
    valida.tomador = Some(tomador);
    let xml = valida.para_xml().expect("XML com endereço");
    let pos = |trecho: &str| xml.find(trecho).expect(trecho);
    assert!(
        pos(
            "<end><endNac><cMun>3550308</cMun><CEP>01001000</CEP></endNac><xLgr>Rua A</xLgr><nro>100</nro><xCpl>Sala 1</xCpl><xBairro>Centro</xBairro></end>"
        ) < pos("<email>tomador@exemplo.com.br</email>"),
        "end precisa vir antes de email: {xml}"
    );
}

#[test]
fn endereco_nacional_invalido_e_recusado() {
    let mut com_cep = dps(TpAmb::Homologacao);
    let mut tomador = pessoa("tomador@exemplo.com.br");
    tomador.endereco = Some(EnderecoNacional {
        cep: "0100100".to_owned(),
        ..endereco_nacional()
    });
    com_cep.tomador = Some(tomador);
    assert!(matches!(
        com_cep.validar().expect_err("CEP com 7 dígitos"),
        ErroNfse::Campo {
            campo: "end/endNac/CEP",
            ..
        }
    ));

    let mut sem_logradouro = dps(TpAmb::Homologacao);
    let mut tomador = pessoa("tomador@exemplo.com.br");
    tomador.endereco = Some(EnderecoNacional {
        logradouro: String::new(),
        ..endereco_nacional()
    });
    sem_logradouro.tomador = Some(tomador);
    assert!(matches!(
        sem_logradouro.validar().expect_err("logradouro vazio"),
        ErroNfse::Campo {
            campo: "end/xLgr",
            ..
        }
    ));
}

#[test]
fn dps_assinada_contem_signature() {
    let assinada = dps(TpAmb::Homologacao)
        .para_xml_assinado(&AssinanteFalso)
        .expect("assinada");
    assert!(assinada.contains("<ds:Signature"));
    assert!(assinada.contains("<ds:SignatureValue>"));
}

#[test]
fn emitir_assina_envia_e_interpreta_autorizacao() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(201, corpo_autorizacao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("emissao");

    let ResultadoEmissao::Autorizada(autorizada) = resultado else {
        panic!("esperava autorização: {resultado:?}");
    };
    assert_eq!(
        autorizada.id_dps,
        "DPS355030810000000100013600001000000000000001"
    );
    assert_eq!(
        autorizada.chave.as_str(),
        chave(TpAmb::Homologacao).as_str()
    );
    assert_eq!(
        autorizada.xml_nfse,
        "<NFSe xmlns=\"http://www.sped.fazenda.gov.br/nfse\"/>"
    );

    let pedido = executor.pedido(0);
    assert_eq!(pedido.metodo, carimbar::transport::Metodo::Post);
    assert!(pedido.url.ends_with("/nfse"));
    let corpo: serde_json::Value = serde_json::from_slice(&pedido.corpo).expect("JSON do pedido");
    let b64 = corpo["dpsXmlGZipB64"].as_str().expect("dpsXmlGZipB64");
    let xml = descomprimir_b64(b64).expect("descomprime DPS");
    assert!(xml.contains("<ds:Signature"));
}

#[test]
fn emitir_interpreta_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resposta");
    let ResultadoEmissao::Rejeitada(rejeicao) = resultado else {
        panic!("esperava rejeição: {resultado:?}");
    };
    assert_eq!(
        rejeicao.erros,
        vec![ErroFiscal {
            codigo: "E0001".to_owned(),
            descricao: "DPS invalida".to_owned(),
            complemento: Some("campo X".to_owned()),
        }]
    );
}

#[test]
fn emitir_interpreta_duplicidade() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(409, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resposta");
    assert!(matches!(resultado, ResultadoEmissao::Duplicidade(_)));
}

fn espera_erro_http(resultado: Result<ResultadoEmissao, ErroNfse>, status: u16, trecho: &str) {
    match resultado {
        Ok(ResultadoEmissao::Rejeitada(_)) => {
            panic!("HTTP {status} nao pode virar rejeicao fiscal")
        }
        Err(ErroNfse::Http {
            status: obtido,
            corpo,
        }) => {
            assert_eq!(obtido, status);
            assert!(
                corpo.contains(trecho),
                "corpo de HTTP {status} sem {trecho:?}: {corpo:?}"
            );
        }
        outro => panic!("esperava erro HTTP {status}: {outro:?}"),
    }
}

#[test]
fn http_401_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(401, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        401,
        "DPS invalida",
    );
}

#[test]
fn http_429_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(429, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        429,
        "DPS invalida",
    );
}

#[test]
fn http_403_com_corpo_fiscal_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(403, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        403,
        "DPS invalida",
    );
}

#[test]
fn http_408_com_corpo_fiscal_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(408, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        408,
        "DPS invalida",
    );
}

#[test]
fn http_404_com_corpo_html_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(
        404,
        "<html><body><h1>404 Not Found</h1></body></html>",
    ))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        404,
        "404 Not Found",
    );
}

#[test]
fn http_400_com_corpo_vazio_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, ""))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    match cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso) {
        Ok(ResultadoEmissao::Rejeitada(_)) => {
            panic!("HTTP 400 sem corpo nao pode virar rejeicao fiscal")
        }
        Err(ErroNfse::Http { status, corpo }) => {
            assert_eq!(status, 400);
            assert!(corpo.is_empty(), "esperava corpo vazio: {corpo:?}");
        }
        outro => panic!("esperava erro HTTP 400: {outro:?}"),
    }
}

#[test]
fn http_404_com_erro_string_nao_vira_rejeicao_fiscal() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, "{\"erro\":\"Not Found\"}"))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    espera_erro_http(
        cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
        404,
        "Not Found",
    );
}

#[test]
fn http_400_sem_codigo_nao_vira_rejeicao_fiscal() {
    let corpos = [
        serde_json::json!({"erros": [{"descricao": "DPS invalida"}]}),
        serde_json::json!({"erros": [{"codigo": "", "descricao": "DPS invalida"}]}),
    ];
    for corpo in corpos {
        let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo.to_string()))]);
        let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
        espera_erro_http(
            cliente.emitir(&dps(TpAmb::Homologacao), &AssinanteFalso),
            400,
            "DPS invalida",
        );
    }
}

#[test]
fn http_404_com_erro_string_deixa_operacao_desconhecida() {
    let empresa = empresa();
    let cofre = cofre_com_certificado(&empresa);
    let journal = Journal::em_memoria().expect("journal");
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, "{\"erro\":\"Not Found\"}"))]);
    let mut emissor = Emissor::novo(cofre, journal, empresa, &executor).expect("emissor");
    let operacao = emissor
        .preparar_nfse(&dps(TpAmb::Homologacao))
        .expect("prepara")
        .id();

    let erro = emissor
        .confirmar_nfse(operacao)
        .expect_err("404 operacional");
    match erro {
        carimbar::ErroEmissor::Nfse(ErroNfse::Http { status, corpo }) => {
            assert_eq!(status, 404);
            assert!(corpo.contains("Not Found"), "corpo: {corpo:?}");
        }
        outro => panic!("esperava erro HTTP 404: {outro:?}"),
    }
    let estado = emissor
        .journal()
        .operacao(operacao)
        .expect("operacao")
        .estado;
    assert_eq!(estado, EstadoOperacao::Desconhecida);
}

#[test]
fn emitir_preserva_resultado_desconhecido_e_antenvio() {
    let executor = ExecutorFalso::com(vec![Err(ErroEnvio::ResultadoDesconhecido(
        ErroTransporte::Timeout("leitura"),
    ))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resultado desconhecido nao e erro local");
    assert!(matches!(resultado, ResultadoEmissao::Desconhecido { .. }));

    let executor = ExecutorFalso::com(vec![Err(ErroEnvio::AntesDoEnvio(ErroTransporte::Url(
        "https://exemplo.invalid".to_owned(),
    )))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let erro = cliente
        .emitir(&dps(TpAmb::Homologacao), &AssinanteFalso)
        .expect_err("falha antes do envio");
    assert!(erro.seguro_para_reenviar());
}

#[test]
fn consulta_de_nfse_e_dps_usa_get_e_placeholders() {
    let corpo_nfse = serde_json::json!({
        "chaveAcesso": chave(TpAmb::Homologacao).as_str(),
        "nfseXmlGZipB64": comprimir_b64("<NFSe/>").expect("comprime")
    })
    .to_string()
    .into_bytes();
    let corpo_dps = serde_json::json!({
        "idDps": "DPS355030810000000100013600001000000000000001",
        "chaveAcesso": chave(TpAmb::Homologacao).as_str()
    })
    .to_string()
    .into_bytes();
    let executor = ExecutorFalso::com(vec![
        Ok(resposta(200, corpo_nfse)),
        Ok(resposta(200, corpo_dps)),
    ]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);

    let nfse = cliente
        .consultar(&chave(TpAmb::Homologacao))
        .expect("consulta");
    assert_eq!(nfse.xml_nfse, "<NFSe/>");
    let pedido = executor.pedido(0);
    assert_eq!(pedido.metodo, carimbar::transport::Metodo::Get);
    assert!(
        pedido
            .url
            .ends_with(&format!("/nfse/{}", chave(TpAmb::Homologacao).as_str()))
    );

    let id = dps(TpAmb::Homologacao).id().expect("Id");
    let localizada = cliente.consultar_dps(&id).expect("consulta DPS");
    assert_eq!(localizada.id_dps, id.as_str());
    assert_eq!(
        localizada.chave.as_str(),
        chave(TpAmb::Homologacao).as_str()
    );
    assert!(
        executor
            .pedido(1)
            .url
            .ends_with(&format!("/dps/{}", id.as_str()))
    );
}

#[test]
fn consulta_inexistente_retorna_nao_encontrada() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(404, b"{}".to_vec()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    assert_eq!(
        cliente.consultar(&chave(TpAmb::Homologacao)),
        Err(ErroNfse::NaoEncontrada)
    );
}

#[test]
fn registrar_cancelamento_envia_pedido_assinado() {
    let corpo = serde_json::json!({
        "eventoXmlGZipB64": comprimir_b64("<evento/>").expect("comprime")
    })
    .to_string()
    .into_bytes();
    let executor = ExecutorFalso::com(vec![Ok(resposta(201, corpo))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .registrar_cancelamento(&evento(TpAmb::Homologacao), &AssinanteFalso)
        .expect("evento");
    let ResultadoEvento::Registrado(registrado) = resultado else {
        panic!("esperava registro: {resultado:?}");
    };
    assert_eq!(registrado.xml_evento, "<evento/>");

    let pedido = executor.pedido(0);
    assert!(pedido.url.ends_with(&format!(
        "/nfse/{}/eventos",
        chave(TpAmb::Homologacao).as_str()
    )));
    let corpo: serde_json::Value = serde_json::from_slice(&pedido.corpo).expect("JSON do pedido");
    let b64 = corpo["pedidoRegistroEventoXmlGZipB64"]
        .as_str()
        .expect("pedidoRegistroEventoXmlGZipB64");
    let xml = descomprimir_b64(b64).expect("descomprime evento");
    assert!(xml.contains("<ds:Signature"));
    assert!(xml.contains("Cancelamento de NFS-e"));
}

#[test]
fn evento_rejeitado_e_interpretado() {
    let executor = ExecutorFalso::com(vec![Ok(resposta(400, corpo_rejeicao()))]);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let resultado = cliente
        .registrar_cancelamento(&evento(TpAmb::Homologacao), &AssinanteFalso)
        .expect("resposta");
    assert!(matches!(resultado, ResultadoEvento::Rejeitado(_)));
}

#[test]
fn cliente_recusa_dps_de_outro_ambiente() {
    let executor = ExecutorFalso::default();
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &executor);
    let erro = cliente
        .emitir(&dps(TpAmb::Producao), &AssinanteFalso)
        .expect_err("ambiente diverge");
    assert!(matches!(
        erro,
        ErroNfse::Campo {
            campo: "dps.tpAmb",
            ..
        }
    ));
}
