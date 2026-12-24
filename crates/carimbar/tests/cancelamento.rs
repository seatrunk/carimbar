//! Testes de cancelamento idempotente e reconciliação da NFS-e.

#![cfg(feature = "fachada")]

mod simulador;

use carimbar::nfse::{
    ChaveNfse, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, ErroNfse, EventoCancelamento,
    InscricaoFederal, LocalPrestacao, MotivoCancelamento, NumeroDps, Prestador, RegimeTributario,
    SerieDps, Servico, TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal,
    Valores,
};
use carimbar::types::{Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{ChaveMestra, Cofre};
use carimbar::xml::Documento;
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, Journal, ResultadoNfse, SituacaoEnvio, TipoOperacao,
    hash_conteudo,
};
use printpdf::{PdfDocument, PdfParseOptions};
use rusqlite::Connection;
use simulador::{Simulador, TrocaEvento};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CNPJ: &str = "00000001000136";
const MUNICIPIO: &str = "3550308";
const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [13; 32];
const INSTANTE: u64 = 1_794_142_800;

static SEQUENCIA: AtomicU64 = AtomicU64::new(1);
static PFX: OnceLock<Vec<u8>> = OnceLock::new();

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
}

fn caminho_unico(nome: &str) -> PathBuf {
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "cancelamento-{nome}-{}-{sequencia}-{unico}.db",
        std::process::id()
    ))
}

fn openssl(args: &[&str]) {
    let saida = Command::new("openssl")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .env("CARIMBAR_SENHA_TESTE", SENHA)
        .output()
        .expect("openssl disponível");
    assert!(
        saida.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&saida.stderr)
    );
}

fn pfx_sintetico() -> &'static [u8] {
    PFX.get_or_init(|| {
        let dir = caminho_unico("pki");
        let dir = dir.with_extension("");
        std::fs::create_dir_all(&dir).expect("diretório da PKI");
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
            "/CN=EMPRESA SINTETICA CANCELAMENTO",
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
    })
}

fn relogio(segundos: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(INSTANTE + segundos)
}

fn abrir_emissor<'a>(
    simulador: &'a Simulador,
    caminho: &Path,
    empresa: Cnpj,
    instante: SystemTime,
) -> Emissor<'a> {
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", pfx_sintetico(), SENHA)
        .expect("importa A1");
    let journal = Journal::abrir(caminho).expect("abre journal");
    Emissor::novo(cofre, journal, empresa, simulador)
        .expect("emissor")
        .com_relogio(instante)
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new(MUNICIPIO).expect("município")
}

fn dps(numero: u64) -> Dps {
    Dps {
        ambiente: TpAmb::Homologacao,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-0.1.0".to_owned(),
        serie: SerieDps::new(1).expect("série"),
        numero: NumeroDps::new(numero).expect("número"),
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

fn evento(chave: &ChaveNfse) -> EventoCancelamento {
    EventoCancelamento {
        ambiente: TpAmb::Homologacao,
        chave: chave.clone(),
        autor: InscricaoFederal::parse(CNPJ).expect("CNPJ"),
        ver_aplic: "carimbar-0.1.0".to_owned(),
        dh_evento: DataHoraFiscal::parse("2026-11-08T11:00:00-03:00").expect("dhEvento"),
        motivo: MotivoCancelamento::ErroEmissao,
        descricao: "Cancelamento sintetico de teste".to_owned(),
    }
}

fn emitir_autorizada(
    simulador: &Simulador,
    caminho: &Path,
    instante: SystemTime,
    numero: u64,
) -> (i64, ChaveNfse) {
    let empresa = empresa();
    let mut emissor = abrir_emissor(simulador, caminho, empresa, instante);
    let preparada = emissor.preparar_nfse(&dps(numero)).expect("prepara NFSe");
    let id = preparada.id();
    let resultado = emissor.confirmar_nfse(id).expect("confirma NFSe");
    let ResultadoNfse::Autorizada { chave, .. } = resultado else {
        panic!("esperava NFS-e autorizada: {resultado:?}");
    };
    (id, chave)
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

fn chave_sintetica() -> ChaveNfse {
    let valor = format!("{}{}{}{}{}", MUNICIPIO, "2", "1", CNPJ, "0".repeat(27));
    ChaveNfse::parse(&valor, TpAmb::Homologacao).expect("chave sintética")
}

fn chave_alternativa(chave: &ChaveNfse) -> String {
    let mut texto = chave.as_str().to_owned();
    let ultimo = texto.pop().unwrap_or('0');
    texto.push(if ultimo == '9' { '8' } else { '9' });
    texto
}

fn nfse_autorizada_xml(chave: &ChaveNfse) -> String {
    format!(
        r#"<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01"><infNFSe Id="NFS{chave}"><xLocEmi>Sao Paulo</xLocEmi><xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat><dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe><emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome><enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit><valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN><vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="DPS355030810000000100013600001000000000000001"><tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac><xDescServ>Servico sintetico</xDescServ></cServ></serv><valores><vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN></tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>"#,
        chave = chave.as_str()
    )
}

fn evento_xml_valido(chave: &str) -> String {
    format!(
        "<evento xmlns=\"http://www.sped.fazenda.gov.br/nfse\" versao=\"1.01\"><infEvento Id=\"EVT{chave}101101001\"><verAplic>teste</verAplic><ambGer>2</ambGer><nSeqEvento>1</nSeqEvento><dhProc>2026-11-08T11:00:01-03:00</dhProc><nDFSe>1</nDFSe><pedRegEvento versao=\"1.01\"><infPedReg Id=\"PRE{chave}101101\"><tpAmb>2</tpAmb><verAplic>carimbar-0.1.0</verAplic><dhEvento>2026-11-08T11:00:00-03:00</dhEvento><CNPJAutor>{CNPJ}</CNPJAutor><chNFSe>{chave}</chNFSe><e101101><xDesc>Cancelamento de NFS-e</xDesc><cMotivo>1</cMotivo><xMotivo>Cancelamento sintetico de teste</xMotivo></e101101></infPedReg></pedRegEvento></infEvento></evento>"
    )
}

#[test]
fn preparar_cancelamento_repete_mesma_intencao_entre_reabertura_e_confirma_uma_vez() {
    let caminho = caminho_unico("repete");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let emissao_id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS-cancelamento-teste",
                &hash_conteudo("<DPS/>"),
                "<DPS/>",
            )
            .expect("cria emissão");
        assert!(
            journal
                .reivindicar_envio(operacao.id, "<DPS assinada/>")
                .expect("reivindica")
        );
        journal
            .marcar_autorizada(
                operacao.id,
                chave.as_str(),
                &nfse_autorizada_xml(&chave),
                Some("100"),
            )
            .expect("autoriza");
        operacao.id
    };
    let relogio_evento = relogio(10);
    let id = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio_evento);
        let primeira = emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara cancelamento");
        assert!(primeira.nova);
        let id = primeira.id();
        assert_eq!(
            primeira.operacao.criado_em,
            i64::try_from(INSTANTE + 10).expect("instante")
        );
        let erro = emissor
            .reconciliar_cancelamento(id)
            .expect_err("preparação ainda não transmitida");
        assert!(matches!(
            erro,
            ErroEmissor::EstadoInvalido {
                id: recusado,
                estado: "preparada",
                ..
            } if recusado == id
        ));
        let mut outra_hora = evento(&chave);
        outra_hora.dh_evento =
            DataHoraFiscal::parse("2026-11-09T12:00:00-03:00").expect("dhEvento");
        outra_hora.ver_aplic = "outra-versao-0.2.0".to_owned();
        let segunda = emissor
            .preparar_cancelamento(&outra_hora)
            .expect("repete intenção");
        assert!(!segunda.nova);
        assert_eq!(segunda.id(), id);
        assert!(segunda.operacao.xml_preparado.contains("carimbar-0.1.0"));
        assert_eq!(simulador.pedidos_evento(), 0);
        id
    };
    {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(20));
        let repetida = emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("repete após reabrir");
        assert!(!repetida.nova);
        assert_eq!(repetida.id(), id);
        let emissao_xml = emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .xml_retorno
            .expect("XML da emissão");
        let protocolo = emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .protocolo;
        assert_eq!(simulador.pedidos_evento(), 0);
        let resultado = emissor
            .confirmar_cancelamento(id)
            .expect("confirma cancelamento");
        let ResultadoNfse::Cancelada {
            operacao,
            xml_evento,
        } = resultado
        else {
            panic!("esperava cancelamento: {resultado:?}");
        };
        assert_eq!(operacao, id);
        assert!(xml_evento.contains("<infEvento"));
        assert_eq!(simulador.pedidos_evento(), 1);
        assert_eq!(simulador.eventos_registrados(), 1);

        let cancelamento = emissor.journal().operacao(id).expect("cancelamento");
        assert_eq!(cancelamento.estado, EstadoOperacao::Cancelada);
        assert_eq!(
            cancelamento.xml_retorno.as_deref(),
            Some(xml_evento.as_str())
        );
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        assert_eq!(emissao.xml_retorno.as_deref(), Some(emissao_xml.as_str()));
        assert_eq!(emissao.chave_nfse.as_deref(), Some(chave.as_str()));
        assert_eq!(emissao.protocolo, protocolo);

        let repetida = emissor
            .confirmar_cancelamento(id)
            .expect("repete cancelamento");
        assert!(matches!(
            repetida,
            ResultadoNfse::Cancelada { operacao: retorno, xml_evento: evento_retorno }
                if retorno == id && evento_retorno == xml_evento
        ));
        let reconciliada = emissor
            .reconciliar_cancelamento(id)
            .expect("terminal reconcilia");
        assert!(matches!(reconciliada, ResultadoNfse::Cancelada { .. }));
        assert_eq!(simulador.pedidos_evento(), 1);
        assert_eq!(simulador.eventos_registrados(), 1);

        let confirmada = emissor
            .confirmar_nfse(emissao_id)
            .expect("confirma emissão");
        let ResultadoNfse::Cancelada {
            operacao: alvo,
            xml_evento: evento_emissao,
        } = confirmada
        else {
            panic!("esperava emissão cancelada: {confirmada:?}");
        };
        assert_eq!(alvo, emissao_id);
        assert_eq!(evento_emissao, xml_evento);
        let reconciliada_emissao = emissor
            .reconciliar_nfse(emissao_id)
            .expect("reconcilia emissão cancelada");
        assert!(matches!(
            reconciliada_emissao,
            ResultadoNfse::Cancelada { .. }
        ));

        let pdf = emissor.gerar_danfse(emissao_id).expect("DANFSe cancelada");
        assert!(texto_pdf(&pdf).contains("CANCELADA"));
    }
}

#[test]
fn falha_antes_do_envio_permite_nova_preparacao_e_uma_confirmacao_aceita() {
    let caminho = caminho_unico("falha-antes");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    simulador.falhar_proximo_evento_antes();
    let id = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
        let id = emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara")
            .id();
        let erro = emissor
            .confirmar_cancelamento(id)
            .expect_err("falha antes de transmitir");
        assert!(matches!(erro, ErroEmissor::Nfse(ErroNfse::AntesDoEnvio(_))));
        let operacao = emissor.journal().operacao(id).expect("operação");
        assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
        assert_eq!(
            emissor
                .journal()
                .situacao_envio_atual(id)
                .expect("situação"),
            SituacaoEnvio::FalhaAntesDaTransmissao
        );
        assert_eq!(simulador.pedidos_evento(), 1);
        assert_eq!(simulador.eventos_registrados(), 0);
        id
    };
    {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(60));
        let mut outra_hora = evento(&chave);
        outra_hora.dh_evento =
            DataHoraFiscal::parse("2026-11-08T12:00:00-03:00").expect("dhEvento");
        let repetida = emissor
            .preparar_cancelamento(&outra_hora)
            .expect("nova preparação");
        assert!(!repetida.nova);
        assert_eq!(repetida.id(), id);
        let resultado = emissor
            .confirmar_cancelamento(id)
            .expect("confirma após falha local");
        assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
        assert_eq!(simulador.eventos_registrados(), 1);
        assert_eq!(simulador.pedidos_evento(), 2);
        let tentativas = emissor.journal().tentativas_envio(id).expect("tentativas");
        assert_eq!(tentativas.len(), 2);
        assert_eq!(
            tentativas[0].estado,
            carimbar::EstadoTentativa::FalhaAntesDaTransmissao
        );
        assert_eq!(
            tentativas[1].estado,
            carimbar::EstadoTentativa::PodeTerChegado
        );
    }
}

#[test]
fn confirmar_cancelamento_legado_falha_antes_do_envio_com_xml_enviado_consulta_sem_reenviar() {
    let caminho = caminho_unico("falha-legado-xml");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let pedido = evento(&chave).para_xml().expect("pedido");
    let natural = format!("PRE{}101101", chave.as_str());
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (cancelamento, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &natural,
                &hash_conteudo(&pedido),
                &pedido,
            )
            .expect("cria cancelamento");
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute(
            "UPDATE operacoes
             SET estado = 'falha_antes_envio', xml_enviado = ?1, atualizado_em = ?2
             WHERE id = ?3",
            rusqlite::params![
                "<pedido assinado/>",
                i64::try_from(INSTANTE).expect("instante"),
                cancelamento.id
            ],
        )
        .expect("grava legado");
        cancelamento.id
    };
    let cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    let journal = Journal::abrir(&caminho).expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &simulador)
        .expect("emissor")
        .com_relogio(relogio(300));
    let resultado = emissor
        .confirmar_cancelamento(id)
        .expect("consulta sem assinar");
    assert!(matches!(
        resultado,
        ResultadoNfse::Desconhecido { operacao, .. } if operacao == id
    ));
    assert_eq!(simulador.consultas_evento(), 1);
    assert_eq!(simulador.pedidos_evento(), 0);
    assert_eq!(simulador.eventos_registrados(), 0);
}

#[test]
fn confirmacao_cancela_todas_as_emissoes_autorizadas_da_mesma_chave() {
    let caminho = caminho_unico("confirmacao-duplicadas");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let emissoes = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let mut emissoes = Vec::new();
        for sufixo in ["a", "b"] {
            let xml = format!("<NFSe-{sufixo}/>");
            let (emissao, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    TipoOperacao::EmitirNfse,
                    &format!("DPS-duplicada-{sufixo}"),
                    &hash_conteudo(&xml),
                    &xml,
                )
                .expect("cria emissão");
            assert!(
                journal
                    .reivindicar_envio(emissao.id, "<DPS assinada/>")
                    .expect("reivindica")
            );
            journal
                .marcar_autorizada(emissao.id, chave.as_str(), &xml, Some("100"))
                .expect("autoriza");
            emissoes.push((emissao.id, xml));
        }
        emissoes
    };
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    let id = emissor
        .preparar_cancelamento(&evento(&chave))
        .expect("prepara")
        .id();
    let resultado = emissor
        .confirmar_cancelamento(id)
        .expect("confirma cancelamento");
    assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.eventos_registrados(), 1);
    for (emissao_id, xml) in emissoes {
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        assert_eq!(emissao.xml_retorno.as_deref(), Some(xml.as_str()));
        assert_eq!(emissao.chave_nfse.as_deref(), Some(chave.as_str()));
    }
}

#[test]
fn emissao_reconhecida_depois_do_evento_de_cancelamento_termina_cancelada() {
    let caminho = caminho_unico("reconhecida-depois");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let (emissao_id, chave, xml_emissao) = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
        let emissao_id = emissor
            .preparar_nfse(&dps(1))
            .expect("prepara emissão")
            .id();
        simulador.perder_proxima_resposta();
        let resultado = emissor
            .confirmar_nfse(emissao_id)
            .expect("resposta perdida");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        let documento = simulador
            .documentos()
            .into_iter()
            .next()
            .expect("documento emitido");
        let chave = ChaveNfse::parse(&documento.chave, TpAmb::Homologacao).expect("chave");
        let cancelamento_id = emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara cancelamento")
            .id();
        let cancelamento = emissor
            .confirmar_cancelamento(cancelamento_id)
            .expect("confirma cancelamento");
        assert!(matches!(cancelamento, ResultadoNfse::Cancelada { .. }));
        assert_eq!(
            emissor
                .journal()
                .operacao(emissao_id)
                .expect("emissão")
                .estado,
            EstadoOperacao::Desconhecida
        );
        (emissao_id, chave, documento.xml)
    };
    let outro_xml = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(300));
        let resultado = emissor
            .confirmar_nfse(emissao_id)
            .expect("consulta a emissão");
        let ResultadoNfse::Cancelada {
            operacao,
            xml_evento,
        } = resultado
        else {
            panic!("esperava emissão cancelada: {resultado:?}");
        };
        assert_eq!(operacao, emissao_id);
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        assert_eq!(emissao.xml_retorno.as_deref(), Some(xml_emissao.as_str()));
        assert_eq!(emissao.chave_nfse.as_deref(), Some(chave.as_str()));
        assert!(emissao.protocolo.is_none());
        let repetida = emissor.confirmar_nfse(emissao_id).expect("repete emissão");
        let ResultadoNfse::Cancelada {
            operacao: outra_operacao,
            xml_evento: outro_evento,
        } = repetida
        else {
            panic!("esperava emissão cancelada repetida: {repetida:?}");
        };
        assert_eq!(outra_operacao, emissao_id);
        assert_eq!(outro_evento, xml_evento);
        outro_evento
    };
    assert_eq!(outro_xml, xml_evento_do_cancelamento(&simulador, &chave));
}

fn xml_evento_do_cancelamento(simulador: &Simulador, chave: &ChaveNfse) -> String {
    simulador
        .eventos_da_chave(chave.as_str())
        .into_iter()
        .next()
        .expect("evento registrado")
}

#[test]
fn dono_atrasado_recebe_cancelada_persistido_sem_alterar() {
    for rejeitar in [false, true] {
        let nome = if rejeitar { "rejeicao" } else { "sucesso" };
        let caminho = caminho_unico(&format!("dono-atrasado-{nome}"));
        let _ = std::fs::remove_file(&caminho);
        let simulador = Simulador::novo();
        let empresa = empresa();
        let (emissao_id, chave) = emitir_autorizada(&simulador, &caminho, relogio(0), 1);
        let id = {
            let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
            emissor
                .preparar_cancelamento(&evento(&chave))
                .expect("prepara")
                .id()
        };
        if rejeitar {
            simulador.rejeitar_proximo_evento();
        }
        let pausa = simulador.pausar_proximo_envio();
        let caminho_dono = caminho.clone();
        let simulador_dono = simulador.clone();
        let dono = std::thread::spawn(move || {
            let mut emissor = abrir_emissor(&simulador_dono, &caminho_dono, empresa, relogio(0));
            emissor.confirmar_cancelamento(id)
        });
        pausa.aguardar_inicio();
        let mut outra = abrir_emissor(&simulador, &caminho, empresa, relogio(300));
        let resultado = outra
            .reconciliar_cancelamento(id)
            .expect("outra conexão conclui");
        let ResultadoNfse::Cancelada {
            operacao,
            xml_evento,
        } = resultado
        else {
            panic!("{nome}: esperava cancelamento: {resultado:?}");
        };
        assert_eq!(operacao, id, "{nome}");
        let cancelamento_antes = outra.journal().operacao(id).expect("cancelamento");
        let emissao_antes = outra.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(
            cancelamento_antes.estado,
            EstadoOperacao::Cancelada,
            "{nome}"
        );
        assert_eq!(emissao_antes.estado, EstadoOperacao::Cancelada, "{nome}");
        pausa.liberar();
        let resultado_dono = dono.join().expect("thread").expect("dono conclui");
        let ResultadoNfse::Cancelada {
            operacao: operacao_dono,
            xml_evento: evento_dono,
        } = resultado_dono
        else {
            panic!("{nome}: esperava cancelamento persistido: {resultado_dono:?}");
        };
        assert_eq!(operacao_dono, id, "{nome}");
        assert_eq!(evento_dono, xml_evento, "{nome}");
        assert_eq!(
            outra.journal().operacao(id).expect("cancelamento"),
            cancelamento_antes,
            "{nome}"
        );
        assert_eq!(
            outra.journal().operacao(emissao_id).expect("emissão"),
            emissao_antes,
            "{nome}"
        );
        assert_eq!(simulador.pedidos_evento(), 1, "{nome}");
        assert_eq!(simulador.eventos_registrados(), 1, "{nome}");
        assert_eq!(simulador.consultas_evento(), 1, "{nome}");
    }
}

#[test]
fn preparar_cancelamento_separa_chaves_diferentes() {
    let caminho = caminho_unico("chaves-diferentes");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave_a = chave_sintetica();
    let chave_b = ChaveNfse::parse(&chave_alternativa(&chave_a), TpAmb::Homologacao)
        .expect("chave alternativa");
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    let id_a = emissor
        .preparar_cancelamento(&evento(&chave_a))
        .expect("prepara chave A")
        .id();
    assert_eq!(
        emissor
            .journal()
            .operacao(id_a)
            .expect("operação A")
            .chave_operacao,
        format!("PRE{}101101", chave_a.as_str())
    );
    let segunda = emissor
        .preparar_cancelamento(&evento(&chave_b))
        .expect("prepara chave B");
    assert!(segunda.nova);
    assert_ne!(segunda.id(), id_a);
    assert_eq!(
        emissor
            .journal()
            .operacao(segunda.id())
            .expect("operação B")
            .chave_operacao,
        format!("PRE{}101101", chave_b.as_str())
    );
    assert_eq!(simulador.pedidos_evento(), 0);
    let erro = emissor
        .reconciliar_cancelamento(id_a)
        .expect_err("preparação não reconcilia");
    assert!(matches!(
        erro,
        ErroEmissor::EstadoInvalido {
            id: alvo,
            estado: "preparada",
            ..
        } if alvo == id_a
    ));
}

#[test]
fn preparar_cancelamento_recusa_autor_divergente_sem_operacao_nem_rede() {
    let chave = chave_sintetica();
    let autores = [
        (
            "cpf",
            InscricaoFederal::parse("52998224725").expect("CPF sintético"),
        ),
        (
            "outro-cnpj",
            InscricaoFederal::parse("00000002000180").expect("CNPJ sintético"),
        ),
    ];
    for (nome, autor) in autores {
        let caminho = caminho_unico(&format!("autor-divergente-{nome}"));
        let _ = std::fs::remove_file(&caminho);
        let simulador = Simulador::novo();
        let empresa = empresa();
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
        let mut divergente = evento(&chave);
        divergente.autor = autor;
        let erro = emissor
            .preparar_cancelamento(&divergente)
            .expect_err("autor divergente");
        assert!(
            matches!(
                erro,
                ErroEmissor::Divergencia {
                    campo: "evento.autor"
                }
            ),
            "{nome}: {erro:?}"
        );
        assert_eq!(
            emissor
                .journal()
                .total_operacoes(&empresa, TpAmb::Homologacao)
                .expect("total"),
            0,
            "{nome}"
        );
        assert_eq!(simulador.pedidos_evento(), 0, "{nome}");
        assert_eq!(simulador.consultas_evento(), 0, "{nome}");
        assert!(simulador.submissoes().is_empty(), "{nome}");
        assert!(simulador.consultas().is_empty(), "{nome}");
    }
}

#[test]
fn cancelamento_nfse_legado_com_autor_cpf_confirma() {
    let caminho = caminho_unico("legado-autor-cpf");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let mut pedido = evento(&chave);
    pedido.autor = InscricaoFederal::parse("52998224725").expect("CPF sintético");
    let natural = pedido.id();
    let xml = pedido.para_xml().expect("pedido com CPF");
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &natural,
                &hash_conteudo(&xml),
                &xml,
            )
            .expect("cancelamento legado");
        operacao.id
    };
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    let resultado = emissor
        .confirmar_cancelamento(id)
        .expect("confirma cancelamento com CPF");
    assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.eventos_registrados(), 1);
    assert_eq!(
        emissor.journal().operacao(id).expect("operação").estado,
        EstadoOperacao::Cancelada
    );
}

#[test]
fn reconciliar_cancelamento_recusa_falha_antes_do_envio_sem_evidencia() {
    let caminho = caminho_unico("reconciliar-falha-sem-evidencia");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let pedido = evento(&chave).para_xml().expect("pedido");
    let natural = format!("PRE{}101101", chave.as_str());
    let id = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (cancelamento, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &natural,
                &hash_conteudo(&pedido),
                &pedido,
            )
            .expect("cria cancelamento");
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET estado = 'falha_antes_envio' WHERE id = ?1",
            [cancelamento.id],
        )
        .expect("deixa falha");
        cancelamento.id
    };
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    let erro = emissor
        .reconciliar_cancelamento(id)
        .expect_err("falha sem evidência não reconcilia");
    assert!(matches!(
        erro,
        ErroEmissor::EstadoInvalido {
            id: alvo,
            estado: "falha_antes_envio",
            ..
        } if alvo == id
    ));
    assert_eq!(simulador.consultas_evento(), 0);
    assert_eq!(simulador.pedidos_evento(), 0);
}

#[test]
fn confirmar_cancelamento_sufixado_confere_operacao_anterior_da_mesma_chave() {
    let caminho = caminho_unico("sufixado-conferencia");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let pedido = evento(&chave).para_xml().expect("pedido");
    let natural = format!("PRE{}101101", chave.as_str());
    let sufixada = format!("{natural}-2");
    let id_sufixada = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (anterior, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &natural,
                &hash_conteudo(&pedido),
                &pedido,
            )
            .expect("cria anterior");
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET estado = 'desconhecida', erro = 'incerta' WHERE id = ?1",
            [anterior.id],
        )
        .expect("deixa anterior pendente");
        drop(conn);
        let (sufixada, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &sufixada,
                &hash_conteudo(&pedido),
                &pedido,
            )
            .expect("cria sufixada");
        sufixada.id
    };
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    let erro = emissor
        .confirmar_cancelamento(id_sufixada)
        .expect_err("anterior pendente bloqueia");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(simulador.pedidos_evento(), 0);
    assert_eq!(
        emissor
            .journal()
            .operacao(id_sufixada)
            .expect("operação")
            .estado,
        EstadoOperacao::Preparada
    );
    let erro = emissor
        .reconciliar_cancelamento(id_sufixada)
        .expect_err("preparação não reconcilia");
    assert!(matches!(
        erro,
        ErroEmissor::EstadoInvalido {
            id: alvo,
            estado: "preparada",
            ..
        } if alvo == id_sufixada
    ));
}

#[test]
fn rejeicao_permite_intencao_corrigida_e_mesma_intencao_nao_reenvia() {
    let caminho = caminho_unico("rejeicao");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    simulador.rejeitar_proximo_evento();
    let id_original = emissor
        .preparar_cancelamento(&evento(&chave))
        .expect("prepara original")
        .id();
    let resultado = emissor
        .confirmar_cancelamento(id_original)
        .expect("confirma rejeitado");
    assert!(matches!(resultado, ResultadoNfse::Rejeitada { .. }));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.eventos_registrados(), 0);
    let original = emissor
        .journal()
        .operacao(id_original)
        .expect("operação rejeitada");
    assert_eq!(original.estado, EstadoOperacao::Rejeitada);

    let repetida = emissor
        .preparar_cancelamento(&evento(&chave))
        .expect("mesma intenção após rejeição");
    assert!(!repetida.nova);
    assert_eq!(repetida.id(), id_original);
    let repetida_resultado = emissor
        .confirmar_cancelamento(id_original)
        .expect("repete rejeitada");
    assert!(matches!(
        repetida_resultado,
        ResultadoNfse::Rejeitada { .. }
    ));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.consultas_evento(), 0);

    let mut corrigido = evento(&chave);
    corrigido.descricao = "Cancelamento corrigido sintetico".to_owned();
    let nova = emissor
        .preparar_cancelamento(&corrigido)
        .expect("prepara corrigido");
    assert!(nova.nova);
    let id_corrigido = nova.id();
    assert_ne!(id_corrigido, id_original);
    assert_eq!(
        emissor
            .journal()
            .operacao(id_corrigido)
            .expect("corrigido")
            .chave_operacao,
        format!("PRE{}101101-2", chave.as_str())
    );
    let original_depois = emissor
        .journal()
        .operacao(id_original)
        .expect("operação original");
    assert_eq!(original_depois.estado, EstadoOperacao::Rejeitada);
    assert_eq!(original_depois.xml_preparado, original.xml_preparado);
    assert_eq!(original_depois.erro, original.erro);
    let resultado = emissor
        .confirmar_cancelamento(id_corrigido)
        .expect("confirma corrigido");
    assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.eventos_registrados(), 1);
    assert_eq!(simulador.pedidos_evento(), 2);
    assert_eq!(
        emissor
            .journal()
            .operacao(id_original)
            .expect("original intacta")
            .estado,
        EstadoOperacao::Rejeitada
    );
}

#[test]
fn resposta_direta_com_evento_trocado_nao_cancela_e_consulta_resolve() {
    let caminho = caminho_unico("resposta-trocada");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let (emissao_id, chave) = emitir_autorizada(&simulador, &caminho, relogio(0), 1);
    let id = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
        let id = emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara")
            .id();
        simulador.devolver_evento_trocado(TrocaEvento::OutraChave);
        let resultado = emissor
            .confirmar_cancelamento(id)
            .expect("evento estranho não cancela");
        assert!(matches!(
            resultado,
            ResultadoNfse::Desconhecido { operacao: alvo, .. } if alvo == id
        ));
        assert_eq!(simulador.pedidos_evento(), 1);
        assert_eq!(simulador.eventos_registrados(), 1);
        assert_eq!(simulador.consultas_evento(), 0);
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
        assert_eq!(
            emissor
                .journal()
                .operacao(emissao_id)
                .expect("emissão")
                .estado,
            EstadoOperacao::Autorizada
        );
        id
    };
    simulador.limpar_evento_trocado();
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(300));
    let resultado = emissor
        .confirmar_cancelamento(id)
        .expect("consulta resolve");
    assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.consultas_evento(), 1);
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(
        emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .estado,
        EstadoOperacao::Cancelada
    );
}

#[test]
fn outra_intencao_com_preparacao_abandonada_nao_transmite_a_operacao_antiga() {
    let caminho = caminho_unico("abandonada");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    let id_antiga = emissor
        .preparar_cancelamento(&evento(&chave))
        .expect("prepara antiga")
        .id();
    let mut outra = evento(&chave);
    outra.descricao = "Outro motivo sintetico de cancelamento".to_owned();
    let preparada = emissor
        .preparar_cancelamento(&outra)
        .expect("prepara nova intenção");
    assert!(preparada.nova);
    let id_nova = preparada.id();
    assert_ne!(id_nova, id_antiga);
    let erro = emissor
        .confirmar_cancelamento(id_antiga)
        .expect_err("antiga abandonada não transmite");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(simulador.pedidos_evento(), 0);
    assert_eq!(
        emissor
            .journal()
            .operacao(id_antiga)
            .expect("antiga")
            .estado,
        EstadoOperacao::Preparada
    );
    let resultado = emissor
        .confirmar_cancelamento(id_nova)
        .expect("confirma nova");
    assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.eventos_registrados(), 1);
    assert_eq!(simulador.pedidos_evento(), 1);
    let antiga = emissor.journal().operacao(id_antiga).expect("antiga");
    assert_eq!(antiga.estado, EstadoOperacao::Preparada);
    assert!(antiga.xml_enviado.is_none());
}

#[test]
fn outra_intencao_com_envio_pendente_e_confirmado_conflita_sem_rede() {
    let caminho = caminho_unico("conflito-pendente");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
    simulador.perder_proxima_resposta_evento();
    let id = emissor
        .preparar_cancelamento(&evento(&chave))
        .expect("prepara")
        .id();
    let resultado = emissor.confirmar_cancelamento(id).expect("envio incerto");
    assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.eventos_registrados(), 1);
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Desconhecida
    );

    let mut outra = evento(&chave);
    outra.descricao = "Outra justificativa sintetica de cancelamento".to_owned();
    let erro = emissor
        .preparar_cancelamento(&outra)
        .expect_err("intenção divergente pendente");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.consultas_evento(), 0);

    let mut reconciliador = abrir_emissor(&simulador, &caminho, empresa, relogio(300));
    let confirmado = reconciliador
        .confirmar_cancelamento(id)
        .expect("confirma após 300 s");
    assert!(matches!(confirmado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.eventos_registrados(), 1);
    assert_eq!(simulador.consultas_evento(), 1);

    let erro = reconciliador
        .preparar_cancelamento(&outra)
        .expect_err("intenção divergente após confirmado");
    assert!(matches!(erro, ErroEmissor::ConflitoIdempotencia { .. }));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.consultas_evento(), 1);
}

#[test]
fn resposta_perdida_consulta_aos_299_e_300_com_duas_conexoes() {
    let caminho = caminho_unico("resposta-perdida");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let (emissao_id, chave) = emitir_autorizada(&simulador, &caminho, relogio(0), 1);
    let id = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
        simulador.perder_proxima_resposta_evento();
        let id = emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara")
            .id();
        let resultado = emissor
            .confirmar_cancelamento(id)
            .expect("resultado incerto");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        assert_eq!(simulador.pedidos_evento(), 1);
        assert_eq!(simulador.eventos_registrados(), 1);
        assert_eq!(
            emissor
                .journal()
                .operacao(emissao_id)
                .expect("emissão")
                .estado,
            EstadoOperacao::Autorizada
        );
        id
    };
    {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(299));
        let erro = emissor
            .confirmar_cancelamento(id)
            .expect_err("antes de 300 s");
        assert!(matches!(erro, ErroEmissor::EmAndamento(alvo) if alvo == id));
        assert_eq!(simulador.consultas_evento(), 0);
        assert_eq!(simulador.pedidos_evento(), 1);
        assert_eq!(
            emissor
                .journal()
                .operacao(emissao_id)
                .expect("emissão")
                .estado,
            EstadoOperacao::Autorizada
        );
    }
    let pausa = simulador.pausar_proxima_consulta_evento();
    let caminho_primeiro = caminho.clone();
    let simulador_primeiro = simulador.clone();
    let dono = std::thread::spawn(move || {
        let mut emissor = abrir_emissor(
            &simulador_primeiro,
            &caminho_primeiro,
            empresa,
            relogio(300),
        );
        emissor.confirmar_cancelamento(id)
    });
    pausa.aguardar_inicio();
    {
        let mut outra = abrir_emissor(&simulador, &caminho, empresa, relogio(300));
        let resultado = outra.confirmar_cancelamento(id);
        assert!(
            matches!(resultado, Err(ErroEmissor::EmAndamento(alvo)) if alvo == id),
            "segunda conexão deveria ficar em andamento: {resultado:?}"
        );
    }
    pausa.liberar();
    let resultado = dono.join().expect("thread").expect("consulta conclui");
    let ResultadoNfse::Cancelada {
        operacao,
        xml_evento,
    } = resultado
    else {
        panic!("esperava cancelamento: {resultado:?}");
    };
    assert_eq!(operacao, id);
    assert!(xml_evento.contains("<infEvento"));
    assert_eq!(simulador.consultas_evento(), 1);
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(simulador.eventos_registrados(), 1);
    let journal = Journal::abrir(&caminho).expect("journal");
    assert_eq!(
        journal.operacao(id).expect("cancelamento").estado,
        EstadoOperacao::Cancelada
    );
    assert_eq!(
        journal.operacao(emissao_id).expect("emissão").estado,
        EstadoOperacao::Cancelada
    );
}

#[test]
fn consultas_de_evento_inexistentes_ou_trocadas_nao_cancelam_a_emissao() {
    #[derive(Clone, Copy)]
    enum Caso {
        InexistenteHtml,
        InexistenteJsonVazio,
        OutraChave,
        OutroAutor,
        OutroAmbiente,
        AtrasoVisibilidade,
    }
    let casos = [
        Caso::InexistenteHtml,
        Caso::InexistenteJsonVazio,
        Caso::OutraChave,
        Caso::OutroAutor,
        Caso::OutroAmbiente,
        Caso::AtrasoVisibilidade,
    ];
    for caso in casos {
        let nome = match caso {
            Caso::InexistenteHtml => "html",
            Caso::InexistenteJsonVazio => "json",
            Caso::OutraChave => "outra-chave",
            Caso::OutroAutor => "outro-autor",
            Caso::OutroAmbiente => "outro-ambiente",
            Caso::AtrasoVisibilidade => "atraso",
        };
        let caminho = caminho_unico(&format!("consulta-{nome}"));
        let _ = std::fs::remove_file(&caminho);
        let simulador = Simulador::novo();
        let empresa = empresa();
        let (emissao_id, chave) = emitir_autorizada(&simulador, &caminho, relogio(0), 1);
        let id = {
            let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
            let id = emissor
                .preparar_cancelamento(&evento(&chave))
                .expect("prepara")
                .id();
            match caso {
                Caso::InexistenteHtml | Caso::InexistenteJsonVazio => {
                    simulador.perder_proxima_resposta_evento_sem_registrar();
                }
                _ => simulador.perder_proxima_resposta_evento(),
            }
            let resultado = emissor.confirmar_cancelamento(id).expect("envio incerto");
            assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
            id
        };
        match caso {
            Caso::InexistenteHtml => simulador.definir_corpo_404(b"<html>404</html>".to_vec()),
            Caso::InexistenteJsonVazio => simulador.definir_corpo_404(b"{}".to_vec()),
            Caso::OutraChave => simulador.devolver_evento_trocado(TrocaEvento::OutraChave),
            Caso::OutroAutor => simulador.devolver_evento_trocado(TrocaEvento::OutroAutor),
            Caso::OutroAmbiente => simulador.devolver_evento_trocado(TrocaEvento::OutroAmbiente),
            Caso::AtrasoVisibilidade => simulador.atrasar_visibilidade_evento(1),
        }
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(300));
        let resultado = emissor
            .confirmar_cancelamento(id)
            .expect("consulta inválida mantém pendente");
        let ResultadoNfse::Desconhecido { operacao: alvo, .. } = resultado else {
            panic!("{nome}: esperava desconhecido: {resultado:?}");
        };
        assert_eq!(alvo, id, "{nome}");
        assert_eq!(simulador.consultas_evento(), 1, "{nome}");
        assert_eq!(simulador.pedidos_evento(), 1, "{nome}");
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida,
            "{nome}"
        );
        assert_eq!(
            emissor
                .journal()
                .operacao(emissao_id)
                .expect("emissão")
                .estado,
            EstadoOperacao::Autorizada,
            "{nome}"
        );

        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(600));
        match caso {
            Caso::InexistenteHtml | Caso::InexistenteJsonVazio => {
                let resultado = emissor
                    .confirmar_cancelamento(id)
                    .expect("continua inexistente");
                assert!(matches!(
                    resultado,
                    ResultadoNfse::Desconhecido { operacao: alvo, .. } if alvo == id
                ));
                assert_eq!(
                    emissor
                        .journal()
                        .operacao(emissao_id)
                        .expect("emissão")
                        .estado,
                    EstadoOperacao::Autorizada,
                    "{nome}"
                );
                assert_eq!(simulador.pedidos_evento(), 1, "{nome}");
            }
            Caso::OutraChave | Caso::OutroAutor | Caso::OutroAmbiente => {
                simulador.limpar_evento_trocado();
                let resultado = emissor
                    .confirmar_cancelamento(id)
                    .expect("consulta válida cancela");
                assert!(
                    matches!(resultado, ResultadoNfse::Cancelada { .. }),
                    "{nome}"
                );
                assert_eq!(
                    emissor
                        .journal()
                        .operacao(emissao_id)
                        .expect("emissão")
                        .estado,
                    EstadoOperacao::Cancelada,
                    "{nome}"
                );
                assert_eq!(simulador.pedidos_evento(), 1, "{nome}");
            }
            Caso::AtrasoVisibilidade => {
                let resultado = emissor
                    .confirmar_cancelamento(id)
                    .expect("evento visível cancela");
                assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
                assert_eq!(
                    emissor
                        .journal()
                        .operacao(emissao_id)
                        .expect("emissão")
                        .estado,
                    EstadoOperacao::Cancelada
                );
                assert_eq!(simulador.pedidos_evento(), 1);
            }
        }
        assert_eq!(simulador.consultas_evento(), 2, "{nome}");
    }
}

#[test]
fn falha_na_segunda_gravacao_desfaz_evento_e_emissao() {
    let caminho = caminho_unico("gatilho");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let (emissao_id, chave) = emitir_autorizada(&simulador, &caminho, relogio(0), 1);
    let emissao_antes = {
        let journal = Journal::abrir(&caminho).expect("journal");
        journal.operacao(emissao_id).expect("emissão")
    };
    let id = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(10));
        emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara")
            .id()
    };
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER falha_cancelamento_emissao
             BEFORE UPDATE OF estado ON operacoes
             FOR EACH ROW WHEN NEW.tipo = 'nfse:emitir' AND NEW.estado = 'cancelada'
             BEGIN SELECT RAISE(ABORT, 'falha sintetica'); END;",
        )
        .expect("cria gatilho");
    }
    {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(10));
        let erro = emissor
            .confirmar_cancelamento(id)
            .expect_err("falha de persistência");
        assert!(matches!(erro, ErroEmissor::Journal(_)), "{erro:?}");
        assert_eq!(simulador.pedidos_evento(), 1);
        let cancelamento = emissor.journal().operacao(id).expect("cancelamento");
        assert_eq!(cancelamento.estado, EstadoOperacao::Enviada);
        assert!(cancelamento.xml_retorno.is_none());
        let emissao = emissor.journal().operacao(emissao_id).expect("emissão");
        assert_eq!(emissao, emissao_antes);
    }
    {
        let conn = Connection::open(&caminho).expect("sqlite");
        conn.execute_batch("DROP TRIGGER falha_cancelamento_emissao;")
            .expect("remove gatilho");
    }
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(310));
    let resultado = emissor
        .confirmar_cancelamento(id)
        .expect("recupera pela consulta");
    assert!(matches!(resultado, ResultadoNfse::Cancelada { .. }));
    assert_eq!(simulador.pedidos_evento(), 1);
    assert_eq!(
        emissor
            .journal()
            .operacao(emissao_id)
            .expect("emissão")
            .estado,
        EstadoOperacao::Cancelada
    );
}

#[test]
fn reabertura_reflete_cancelamento_legado_valido_e_ignora_invalidos() {
    #[derive(Clone, Copy)]
    enum Legado {
        Valido,
        OutraChave,
        Ilegivel,
        Rejeitado,
        Pendente,
    }
    let chave = chave_sintetica();
    let casos = [
        Legado::Valido,
        Legado::OutraChave,
        Legado::Ilegivel,
        Legado::Rejeitado,
        Legado::Pendente,
    ];
    for caso in casos {
        let nome = match caso {
            Legado::Valido => "valido",
            Legado::OutraChave => "outra-chave",
            Legado::Ilegivel => "ilegivel",
            Legado::Rejeitado => "rejeitado",
            Legado::Pendente => "pendente",
        };
        let caminho = caminho_unico(&format!("legado-{nome}"));
        let _ = std::fs::remove_file(&caminho);
        let empresa = empresa();
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let (emissao, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                "DPS-legado",
                &hash_conteudo("<DPS/>"),
                "<DPS/>",
            )
            .expect("cria emissão");
        assert!(
            journal
                .reivindicar_envio(emissao.id, "<DPS assinada/>")
                .expect("reivindica")
        );
        journal
            .marcar_autorizada(emissao.id, chave.as_str(), "<NFSe/>", Some("100"))
            .expect("autoriza");
        let natural = format!("PRE{}101101", chave.as_str());
        let pedido = evento(&chave).para_xml().expect("pedido de evento");
        let (cancelamento, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &natural,
                &hash_conteudo(&pedido),
                &pedido,
            )
            .expect("cria cancelamento");
        assert!(
            journal
                .reivindicar_envio(cancelamento.id, "<pedido assinado/>")
                .expect("reivindica cancelamento")
        );
        match caso {
            Legado::Valido => journal
                .marcar_cancelada(cancelamento.id, &evento_xml_valido(chave.as_str()))
                .expect("cancela legado"),
            Legado::OutraChave => journal
                .marcar_cancelada(
                    cancelamento.id,
                    &evento_xml_valido(&chave_alternativa(&chave)),
                )
                .expect("cancela outra chave"),
            Legado::Ilegivel => journal
                .marcar_cancelada(cancelamento.id, "<evento>")
                .expect("cancela ilegível"),
            Legado::Rejeitado => journal
                .marcar_rejeitada(cancelamento.id, "E0001: rejeitado")
                .expect("rejeita legado"),
            Legado::Pendente => {
                journal
                    .marcar_desconhecida(cancelamento.id, "consulta incerta")
                    .expect("pendente legado");
                let conn = Connection::open(&caminho).expect("sqlite");
                conn.execute(
                    "UPDATE operacoes SET xml_retorno = ?1 WHERE id = ?2",
                    rusqlite::params![evento_xml_valido(chave.as_str()), cancelamento.id],
                )
                .expect("grava evento pendente");
            }
        }
        drop(journal);
        let journal = Journal::abrir(&caminho).expect("reabre");
        let emissao_depois = journal.operacao(emissao.id).expect("emissão reaberta");
        let esperado = if matches!(caso, Legado::Valido) {
            EstadoOperacao::Cancelada
        } else {
            EstadoOperacao::Autorizada
        };
        assert_eq!(emissao_depois.estado, esperado, "{nome}");
        assert_eq!(
            emissao_depois.xml_retorno.as_deref(),
            Some("<NFSe/>"),
            "{nome}"
        );
        assert_eq!(
            emissao_depois.chave_nfse.as_deref(),
            Some(chave.as_str()),
            "{nome}"
        );
        let antes = journal.operacao(emissao.id).expect("emissão");
        drop(journal);
        let journal = Journal::abrir(&caminho).expect("reabre de novo");
        assert_eq!(
            journal.operacao(emissao.id).expect("emissão"),
            antes,
            "{nome}"
        );
    }
}

#[test]
fn cancelamento_nfse_com_assinatura_de_outro_id_nao_transmite() {
    let caminho = caminho_unico("assinatura-id");
    let _ = std::fs::remove_file(&caminho);
    let simulador = Simulador::novo();
    let empresa = empresa();
    let chave = chave_sintetica();
    let id = {
        let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(0));
        emissor
            .preparar_cancelamento(&evento(&chave))
            .expect("prepara")
            .id()
    };
    let mut cofre = Cofre::criar_em_memoria(Box::new(ChaveMestra::de_bytes(KEK))).expect("cofre");
    cofre
        .importar(&empresa, "a1", pfx_sintetico(), SENHA)
        .expect("importa A1");
    let certificado = cofre.certificado(&empresa, "a1").expect("certificado");
    let operacao = Journal::abrir(&caminho)
        .expect("journal")
        .operacao(id)
        .expect("operação");
    let com_outro_id = operacao.xml_preparado.replacen(
        "</pedRegEvento>",
        "<outro Id=\"PRE-outro-id\"/></pedRegEvento>",
        1,
    );
    assert_ne!(com_outro_id, operacao.xml_preparado);
    let documento = Documento::parse(com_outro_id.as_bytes()).expect("XML");
    let assinado = carimbar::dsig::assinar(&documento, "PRE-outro-id", &certificado)
        .expect("assina")
        .to_xml()
        .expect("XML assinado");
    let conn = Connection::open(&caminho).expect("sqlite");
    conn.execute(
        "UPDATE operacoes SET xml_preparado = ?1, hash_conteudo = ?2 WHERE id = ?3",
        rusqlite::params![assinado, hash_conteudo(&assinado), id],
    )
    .expect("grava assinatura");
    let mut emissor = abrir_emissor(&simulador, &caminho, empresa, relogio(10));
    let erro = emissor
        .confirmar_cancelamento(id)
        .expect_err("assinatura com outro id");
    assert!(matches!(
        erro,
        ErroEmissor::Divergencia {
            campo: "assinatura do evento"
        }
    ));
    assert_eq!(simulador.pedidos_evento(), 0);
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Preparada
    );
}

#[test]
fn reabertura_confirma_cancelamento_legado_com_mais_de_uma_emissao() {
    let caminho = caminho_unico("legado-duplicado");
    let _ = std::fs::remove_file(&caminho);
    let chave = chave_sintetica();
    let empresa = empresa();
    let emissoes = {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        journal.garantir_empresa(&empresa).expect("empresa");
        let mut emissoes = Vec::new();
        for sufixo in ["a", "b"] {
            let xml = format!("<NFSe-legado-{sufixo}/>");
            let (emissao, _) = journal
                .criar(
                    &empresa,
                    TpAmb::Homologacao,
                    TipoOperacao::EmitirNfse,
                    &format!("DPS-legado-{sufixo}"),
                    &hash_conteudo(&xml),
                    &xml,
                )
                .expect("cria emissão");
            assert!(
                journal
                    .reivindicar_envio(emissao.id, "<DPS assinada/>")
                    .expect("reivindica")
            );
            journal
                .marcar_autorizada(emissao.id, chave.as_str(), &xml, Some("100"))
                .expect("autoriza");
            emissoes.push((emissao.id, xml));
        }
        emissoes
    };
    let natural = format!("PRE{}101101", chave.as_str());
    let pedido = evento(&chave).para_xml().expect("pedido");
    {
        let mut journal = Journal::abrir(&caminho).expect("journal");
        let (cancelamento, _) = journal
            .criar(
                &empresa,
                TpAmb::Homologacao,
                TipoOperacao::CancelarNfse,
                &natural,
                &hash_conteudo(&pedido),
                &pedido,
            )
            .expect("cria cancelamento");
        assert!(
            journal
                .reivindicar_envio(cancelamento.id, "<pedido assinado/>")
                .expect("reivindica cancelamento")
        );
        journal
            .marcar_cancelada(cancelamento.id, &evento_xml_valido(chave.as_str()))
            .expect("cancela legado");
    }
    let journal = Journal::abrir(&caminho).expect("reabre");
    let mut antes = Vec::new();
    for (emissao_id, xml) in &emissoes {
        let emissao = journal.operacao(*emissao_id).expect("emissão");
        assert_eq!(emissao.estado, EstadoOperacao::Cancelada);
        assert_eq!(emissao.xml_retorno.as_deref(), Some(xml.as_str()));
        assert_eq!(emissao.chave_nfse.as_deref(), Some(chave.as_str()));
        antes.push(emissao);
    }
    drop(journal);
    let journal = Journal::abrir(&caminho).expect("reabre de novo");
    for ((emissao_id, _), anterior) in emissoes.iter().zip(&antes) {
        assert_eq!(&journal.operacao(*emissao_id).expect("emissão"), anterior);
    }
}
