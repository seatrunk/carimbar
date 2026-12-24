#![allow(missing_docs)]

mod simulador;

use carimbar::nfse::{
    ClienteSefin, CodigoMunicipio, DataFiscal, DataHoraFiscal, Dps, InscricaoFederal,
    LocalPrestacao, NumeroDps, Prestador, RegimeTributario, ResultadoEmissao, SerieDps, Servico,
    TipoEmitente, TipoRetencaoIssqn, TotalTributos, TribIssqn, TributoMunicipal, Valores,
};
use carimbar::types::{Cnpj, Dinheiro, TpAmb};
use carimbar::vault::{
    ChaveMestra, Cofre, OpSimplesNacional as OpSimplesVault, PerfilEmpresa,
    RegimeEspecialTributacao as RegimeEspecialVault, ServicoPadrao,
};
use carimbar::{
    Emissor, ErroEmissor, EstadoOperacao, EstadoTentativa, Journal, KillSwitch, ResultadoNfse,
    TipoOperacao, hash_conteudo,
};
use simulador::{Divergencia, Simulador};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const CNPJ: &str = "00000001000136";
const MUNICIPIO: &str = "3550308";
const SENHA: &str = "senha-sintetica-123";
const KEK: [u8; 32] = [11; 32];
const INSTANTE: u64 = 1_794_142_800;

static SEQUENCIA: AtomicU64 = AtomicU64::new(1);
static PFX: OnceLock<Vec<u8>> = OnceLock::new();
static COFRE_TEMPLATE: OnceLock<PathBuf> = OnceLock::new();

fn empresa() -> Cnpj {
    Cnpj::parse(CNPJ).expect("CNPJ sintético")
}

fn municipio() -> CodigoMunicipio {
    CodigoMunicipio::new(MUNICIPIO).expect("município")
}

fn caminho_unico(nome: &str) -> PathBuf {
    let sequencia = SEQUENCIA.fetch_add(1, Ordering::SeqCst);
    let unico = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duracao| duracao.as_nanos())
        .unwrap_or_default();
    std::env::temp_dir().join(format!(
        "carimbar-simulador-{nome}-{}-{sequencia}-{unico}",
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
        std::fs::create_dir_all(&dir).expect("diretório da PKI");
        let chave = dir.join("chave.pem");
        let cert = dir.join("cert.pem");
        let pfx = dir.join("a1.p12");
        let _ = std::fs::remove_file(&pfx);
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
            "/CN=EMPRESA SINTETICA SIMULADOR",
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

fn perfil() -> PerfilEmpresa {
    PerfilEmpresa {
        razao_social: "Empresa Sintetica Simulador".to_owned(),
        inscricao_municipal: None,
        email: None,
        municipio: MUNICIPIO.to_owned(),
        op_simp_nac: OpSimplesVault::Mei,
        reg_ap_trib_sn: None,
        reg_esp_trib: RegimeEspecialVault::Nenhum,
        p_tot_trib_sn: None,
        serie_padrao: 1,
        servico_padrao: Some(ServicoPadrao {
            codigo: "010101".to_owned(),
            descricao: "Servico sintetico".to_owned(),
        }),
    }
}

fn cofre_template() -> PathBuf {
    COFRE_TEMPLATE
        .get_or_init(|| {
            let caminho = caminho_unico("cofre-template.db");
            let _ = std::fs::remove_file(&caminho);
            let empresa = empresa();
            let mut cofre =
                Cofre::criar(&caminho, Box::new(ChaveMestra::de_bytes(KEK))).expect("cria cofre");
            cofre
                .importar(&empresa, "a1", pfx_sintetico(), SENHA)
                .expect("importa A1");
            cofre
                .configurar_empresa(&empresa, &perfil())
                .expect("configura perfil");
            drop(cofre);
            caminho
        })
        .clone()
}

fn abrir_cofre(caminho: &Path) -> Cofre {
    Cofre::abrir(caminho, Box::new(ChaveMestra::de_bytes(KEK))).expect("abre cofre")
}

struct Cenario {
    simulador: Simulador,
    cofre_path: PathBuf,
    journal_path: PathBuf,
    empresa: Cnpj,
    base: u64,
}

impl Cenario {
    fn novo(nome: &str) -> Self {
        let cofre_path = caminho_unico(&format!("{nome}-cofre.db"));
        let _ = std::fs::remove_file(&cofre_path);
        std::fs::copy(cofre_template(), &cofre_path).expect("copia cofre");
        let journal_path = caminho_unico(&format!("{nome}-journal.db"));
        let _ = std::fs::remove_file(&journal_path);
        Self {
            simulador: Simulador::novo(),
            cofre_path,
            journal_path,
            empresa: empresa(),
            base: INSTANTE,
        }
    }

    fn relogio(&self, segundos: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(self.base + segundos)
    }

    fn emissor(&self, segundos: u64) -> Emissor<'_> {
        let cofre = abrir_cofre(&self.cofre_path);
        let journal = Journal::abrir(&self.journal_path).expect("abre journal");
        Emissor::novo(cofre, journal, self.empresa, &self.simulador)
            .expect("emissor")
            .com_relogio(self.relogio(segundos))
    }

    fn emissor_com_kill(&self, segundos: u64, kill_switch: Box<dyn KillSwitch>) -> Emissor<'_> {
        let cofre = abrir_cofre(&self.cofre_path);
        let journal = Journal::abrir(&self.journal_path).expect("abre journal");
        Emissor::com_kill_switch(cofre, journal, self.empresa, &self.simulador, kill_switch)
            .expect("emissor")
            .com_relogio(self.relogio(segundos))
    }

    fn promover_producao(&self) {
        let journal = Journal::abrir(&self.journal_path).expect("journal");
        journal.garantir_empresa(&self.empresa).expect("empresa");
        journal
            .promover_empresa(&self.empresa, "a1")
            .expect("promove");
    }

    fn preparar_pedido(&self, segundos: u64, id_venda: &str) -> (i64, String, String) {
        let mut emissor = self.emissor(segundos);
        let preparada = emissor
            .preparar_pedido(&pedido_json(id_venda))
            .expect("prepara pedido");
        let id = preparada.id();
        let operacao = emissor.journal().operacao(id).expect("operação");
        self.simulador
            .vincular_venda(id_venda, &operacao.chave_operacao);
        (id, operacao.chave_operacao, operacao.xml_preparado)
    }

    fn preparar_dps(&self, segundos: u64, numero: u64) -> (i64, String) {
        let mut emissor = self.emissor(segundos);
        let preparada = emissor
            .preparar_nfse(&dps_numero(numero, TpAmb::Homologacao))
            .expect("prepara DPS");
        let id = preparada.id();
        let operacao = emissor.journal().operacao(id).expect("operação");
        (id, operacao.chave_operacao)
    }
}

fn dps_numero(numero: u64, ambiente: TpAmb) -> Dps {
    Dps {
        ambiente,
        dh_emi: DataHoraFiscal::parse("2026-11-08T10:00:00-03:00").expect("dhEmi"),
        ver_aplic: "carimbar-0.0.4".to_owned(),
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

fn pedido_json(id_venda: &str) -> String {
    serde_json::json!({
        "id_venda": id_venda,
        "servico": {
            "codigo": "010101",
            "descricao": "Consultoria sintetica"
        },
        "valor": "10.00",
        "tomador": {
            "documento": "52998224725",
            "nome": "Tomador Sintetico",
            "email": "tomador@exemplo.com.br"
        }
    })
    .to_string()
}

fn abrir_em_thread(
    cofre_path: PathBuf,
    journal_path: PathBuf,
    empresa: Cnpj,
    simulador: Simulador,
    instante: SystemTime,
    id: i64,
) -> Result<ResultadoNfse, ErroEmissor> {
    let cofre = abrir_cofre(&cofre_path);
    let journal = Journal::abrir(&journal_path).expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &simulador)
        .expect("emissor")
        .com_relogio(instante);
    emissor.confirmar_nfse(id)
}

fn abrir_reconciliacao_em_thread(
    cofre_path: PathBuf,
    journal_path: PathBuf,
    empresa: Cnpj,
    simulador: Simulador,
    instante: SystemTime,
    id: i64,
) -> Result<ResultadoNfse, ErroEmissor> {
    let cofre = abrir_cofre(&cofre_path);
    let journal = Journal::abrir(&journal_path).expect("journal");
    let mut emissor = Emissor::novo(cofre, journal, empresa, &simulador)
        .expect("emissor")
        .com_relogio(instante);
    emissor.reconciliar_nfse(id)
}

#[test]
fn resposta_perdida_consulta_404_incerta_e_nota_disponivel_sem_salto() {
    let cenario = Cenario::novo("perdida");
    cenario.simulador.atrasar_visibilidade(2);
    cenario.simulador.perder_proxima_resposta();
    let (id, id_dps, _) = cenario.preparar_pedido(0, "venda-perdida");
    {
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        let ResultadoNfse::Desconhecido { operacao, .. } = resultado else {
            panic!("esperava desconhecido: {resultado:?}");
        };
        assert_eq!(operacao, id);
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(
        cenario.simulador.submissoes_da_venda("venda-perdida").len(),
        1
    );
    assert_eq!(cenario.simulador.autorizacoes(), 1);
    assert_eq!(cenario.simulador.autorizacoes_da_venda("venda-perdida"), 1);
    assert_eq!(
        cenario.simulador.documentos_da_venda("venda-perdida").len(),
        1
    );
    let documento = cenario.simulador.documentos_da_venda("venda-perdida")[0].clone();
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
    }
    assert_eq!(cenario.simulador.consultas().len(), 1);
    {
        let mut emissor = cenario.emissor(600);
        let antes = cenario.simulador.consultas().len();
        let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        assert_eq!(cenario.simulador.consultas().len(), antes + 1);
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
    }
    {
        let mut emissor = cenario.emissor(900);
        let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
        let ResultadoNfse::Autorizada {
            operacao,
            chave,
            xml_nfse,
        } = resultado
        else {
            panic!("esperava autorizada: {resultado:?}");
        };
        assert_eq!(operacao, id);
        assert_eq!(chave.as_str(), documento.chave);
        assert_eq!(xml_nfse, documento.xml);
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.chave_operacao, id_dps);
        assert_eq!(
            operacao.chave_nfse.as_deref(),
            Some(documento.chave.as_str())
        );
        assert_eq!(
            operacao.xml_retorno.as_deref(),
            Some(documento.xml.as_str())
        );
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        let repetido = emissor.confirmar_nfse(id).expect("repete");
        assert!(matches!(repetido, ResultadoNfse::Autorizada { .. }));
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    assert_eq!(cenario.simulador.autorizacoes(), 1);
    assert_eq!(cenario.simulador.autorizacoes_da_venda("venda-perdida"), 1);
}

#[test]
fn legado_reenviado_com_e0014_em_400_e_409_nao_salta_apos_reabertura_e_falha_local() {
    for status in [400_u16, 409_u16] {
        let cenario = Cenario::novo(&format!("legado-{status}"));
        cenario.simulador.perder_proxima_resposta();
        let (id, id_dps, _) = cenario.preparar_pedido(0, "venda-legado");
        {
            let mut emissor = cenario.emissor(0);
            let resultado = emissor.confirmar_nfse(id).expect("confirma");
            assert!(
                matches!(resultado, ResultadoNfse::Desconhecido { .. }),
                "{status}: {resultado:?}"
            );
        }
        assert_eq!(cenario.simulador.autorizacoes(), 1);
        assert_eq!(cenario.simulador.autorizacoes_da_venda("venda-legado"), 1);
        let documento = cenario.simulador.documentos_da_venda("venda-legado")[0].clone();
        assert_eq!(cenario.simulador.submissoes().len(), 1);
        {
            let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
            conn.execute("DELETE FROM tentativas_envio WHERE operacao = ?1", [id])
                .expect("remove tentativas");
            conn.execute(
                "UPDATE operacoes
                 SET estado = 'nao_encontrada', erro = 'DPS nao encontrada', atualizado_em = ?2
                 WHERE id = ?1",
                rusqlite::params![id, i64::try_from(INSTANTE).expect("instante")],
            )
            .expect("marca legado");
        }
        cenario.simulador.definir_status_e0014(status);
        cenario.simulador.atrasar_visibilidade(1);
        {
            let mut emissor = cenario.emissor(300);
            let resultado = emissor.confirmar_nfse(id).expect("confirma");
            assert!(
                matches!(resultado, ResultadoNfse::Desconhecido { .. }),
                "{status}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
            assert!(operacao.chave_nfse.is_none());
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 2);
        assert!(cenario.simulador.submissoes()[1].e0014);
        assert_eq!(cenario.simulador.contar_post_numero(1), 2);
        assert_eq!(cenario.simulador.contar_post_numero(2), 0);
        cenario.simulador.falhar_proximas_consultas(1);
        {
            let mut emissor = cenario.emissor(600);
            let resultado = emissor.confirmar_nfse(id).expect("reabre e consulta");
            assert!(
                matches!(resultado, ResultadoNfse::Desconhecido { .. }),
                "{status}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
            assert!(operacao.chave_nfse.is_none());
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 2);
        {
            let mut emissor = cenario.emissor(900);
            let resultado = emissor.confirmar_nfse(id).expect("recupera");
            let ResultadoNfse::Autorizada {
                operacao,
                chave,
                xml_nfse,
            } = resultado
            else {
                panic!("esperava autorizada: {resultado:?}");
            };
            assert_eq!(operacao, id);
            assert_eq!(chave.as_str(), documento.chave);
            assert_eq!(xml_nfse, documento.xml);
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
            assert_eq!(operacao.chave_operacao, id_dps);
            assert_eq!(
                operacao.chave_nfse.as_deref(),
                Some(documento.chave.as_str())
            );
            assert_eq!(
                operacao.xml_retorno.as_deref(),
                Some(documento.xml.as_str())
            );
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 2);
        assert_eq!(cenario.simulador.contar_post_numero(1), 2);
        assert_eq!(cenario.simulador.contar_post_numero(2), 0);
        assert_eq!(cenario.simulador.autorizacoes(), 1);
        assert_eq!(cenario.simulador.autorizacoes_da_venda("venda-legado"), 1);
    }

    let cenario = Cenario::novo("legado-cru");
    cenario.simulador.definir_status_e0014(409);
    cenario.simulador.ocupar_numero(1, 1);
    let (id, chave) = cenario.preparar_dps(0, 1);
    {
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute(
            "UPDATE operacoes
             SET estado = 'nao_encontrada', xml_enviado = xml_preparado,
                 erro = 'DPS nao encontrada', atualizado_em = ?2
             WHERE id = ?1",
            rusqlite::params![id, i64::try_from(INSTANTE).expect("instante")],
        )
        .expect("marca legado cru");
    }
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
        assert_eq!(operacao.chave_operacao, chave);
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert!(cenario.simulador.submissoes()[0].e0014);
    assert_eq!(cenario.simulador.contar_post_numero(1), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    assert_eq!(cenario.simulador.autorizacoes(), 0);
}

#[test]
fn legado_reenvio_com_falha_antes_de_transmitir_reenvia_mesmo_numero_e_autoriza() {
    let cenario = Cenario::novo("legado-falha-reenvio");
    let original = dps_numero(1, TpAmb::Homologacao);
    let xml = original.para_xml().expect("xml");
    let chave = original.id().expect("Id").as_str().to_owned();
    let id = {
        let mut journal = Journal::abrir(&cenario.journal_path).expect("journal");
        journal.garantir_empresa(&cenario.empresa).expect("empresa");
        let (operacao, _) = journal
            .criar_pedido_com_conteudo(
                &cenario.empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                &chave,
                "venda-legado-envio",
                "identidade-legado-envio",
                &hash_conteudo(&xml),
                &xml,
            )
            .expect("cria");
        assert!(
            journal
                .reivindicar_envio(operacao.id, &xml)
                .expect("reivindica")
        );
        journal
            .marcar_nao_encontrada(operacao.id, "DPS nao encontrada")
            .expect("marca");
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET atualizado_em = 1000 WHERE id = ?1",
            [operacao.id],
        )
        .expect("ajusta tempo");
        conn.execute(
            "UPDATE tentativas_envio
             SET reservada_em = 1000, prazo_em = 1300, reconciliacao_em = NULL,
                 atualizada_em = 1000
             WHERE operacao = ?1",
            [operacao.id],
        )
        .expect("ajusta tentativa");
        operacao.id
    };
    cenario.simulador.falhar_proximo_envio_antes();
    {
        let mut emissor = cenario.emissor(300);
        let erro = emissor
            .confirmar_nfse(id)
            .expect_err("falha antes de transmitir");
        assert!(matches!(erro, ErroEmissor::Nfse(_)));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
        let tentativas = emissor.journal().tentativas_envio(id).expect("tentativas");
        assert_eq!(tentativas.len(), 2);
        assert_eq!(
            tentativas[1].estado,
            EstadoTentativa::FalhaAntesDaTransmissao
        );
        assert!(!tentativas[1].primeiro_envio);
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    }
    assert_eq!(cenario.simulador.submissoes().len(), 0);
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.confirmar_nfse(id).expect("reenvia");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
        assert_eq!(operacao.chave_operacao, chave);
        let tentativas = emissor.journal().tentativas_envio(id).expect("tentativas");
        assert_eq!(tentativas.len(), 3);
        assert!(!tentativas[2].primeiro_envio);
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        let repetido = emissor.confirmar_nfse(id).expect("repete");
        assert!(matches!(repetido, ResultadoNfse::Autorizada { .. }));
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.submissoes()[0].id_dps, chave);
    assert_eq!(cenario.simulador.submissoes()[0].numero, 1);
    assert!(!cenario.simulador.submissoes()[0].e0014);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    assert_eq!(cenario.simulador.autorizacoes(), 1);
}

#[test]
fn legado_reenvio_com_falha_antes_e_e0014_consulta_sem_saltar_nem_reenviar() {
    let cenario = Cenario::novo("legado-falha-e0014");
    cenario.simulador.ocupar_numero(1, 1);
    let original = dps_numero(1, TpAmb::Homologacao);
    let xml = original.para_xml().expect("xml");
    let chave = original.id().expect("Id").as_str().to_owned();
    let id = {
        let mut journal = Journal::abrir(&cenario.journal_path).expect("journal");
        journal.garantir_empresa(&cenario.empresa).expect("empresa");
        let (operacao, _) = journal
            .criar_pedido_com_conteudo(
                &cenario.empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                &chave,
                "venda-legado-envio",
                "identidade-legado-envio",
                &hash_conteudo(&xml),
                &xml,
            )
            .expect("cria");
        assert!(
            journal
                .reivindicar_envio(operacao.id, &xml)
                .expect("reivindica")
        );
        journal
            .marcar_nao_encontrada(operacao.id, "DPS nao encontrada")
            .expect("marca");
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET atualizado_em = 1000 WHERE id = ?1",
            [operacao.id],
        )
        .expect("ajusta tempo");
        conn.execute(
            "UPDATE tentativas_envio
             SET reservada_em = 1000, prazo_em = 1300, reconciliacao_em = NULL,
                 atualizada_em = 1000
             WHERE operacao = ?1",
            [operacao.id],
        )
        .expect("ajusta tentativa");
        operacao.id
    };
    cenario.simulador.falhar_proximo_envio_antes();
    {
        let mut emissor = cenario.emissor(300);
        let erro = emissor
            .confirmar_nfse(id)
            .expect_err("falha antes de transmitir");
        assert!(matches!(erro, ErroEmissor::Nfse(_)));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::FalhaAntesDoEnvio
        );
    }
    assert_eq!(cenario.simulador.submissoes().len(), 0);
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.confirmar_nfse(id).expect("reenvia e recebe E0014");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert!(cenario.simulador.submissoes()[0].e0014);
    assert_eq!(cenario.simulador.contar_post_numero(1), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    assert!(!cenario.simulador.consultas().is_empty());
    for segundos in [600_u64, 900] {
        let mut emissor = cenario.emissor(segundos);
        let resultado = emissor.confirmar_nfse(id).expect("somente consulta");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.contar_post_numero(1), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    assert_eq!(cenario.simulador.autorizacoes(), 0);
}

#[test]
fn falha_repetida_exige_primeiro_envio_falso_e_possivel_anterior() {
    let cenario = Cenario::novo("falha-nao-repetida");
    let (id, id_dps, _) = cenario.preparar_pedido(0, "venda-falha-nao-repetida");
    {
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET estado = 'falha_antes_envio', atualizado_em = ?2
             WHERE id = ?1",
            rusqlite::params![id, i64::try_from(INSTANTE).expect("instante")],
        )
        .expect("falha");
        conn.execute_batch(&format!(
            "INSERT INTO tentativas_envio
                 (operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
                  reservada_em, prazo_em, reconciliacao_em, atualizada_em)
             VALUES ({id}, '{id_dps}', 1, 0, 'pode_ter_chegado', 1000, 1300, NULL, 1000),
                    ({id}, '{id_dps}', 2, 1, 'falha_antes_transmissao', 1300, 1600, NULL, 1300);"
        ))
        .expect("tentativas");
    }
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.confirmar_nfse(id).expect("consulta");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Desconhecida
        );
    }
    assert!(cenario.simulador.submissoes().is_empty());
    assert!(!cenario.simulador.consultas().is_empty());

    let cenario = Cenario::novo("falha-sem-possivel");
    let (id, id_dps, _) = cenario.preparar_pedido(0, "venda-falha-sem-possivel");
    let agora = i64::try_from(INSTANTE).expect("instante") + 300;
    {
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET estado = 'falha_antes_envio', atualizado_em = ?2
             WHERE id = ?1",
            rusqlite::params![id, agora],
        )
        .expect("falha");
        conn.execute_batch(&format!(
            "INSERT INTO tentativas_envio
                 (operacao, identidade_fiscal, numero_tentativa, primeiro_envio, estado,
                  reservada_em, prazo_em, reconciliacao_em, atualizada_em)
             VALUES ({id}, '{id_dps}', 1, 1, 'falha_antes_transmissao', 1000, 1300, NULL, 1000),
                    ({id}, '{id_dps}', 2, 0, 'falha_antes_transmissao', 1300, 1600, NULL, 1300);"
        ))
        .expect("tentativas");
    }
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.confirmar_nfse(id).expect("reserva normal");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
    }
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.submissoes()[0].id_dps, id_dps);
    assert_eq!(cenario.simulador.autorizacoes(), 1);
}

#[test]
fn divergencias_de_id_chave_cnpj_ambiente_e_conteudo_mantem_pendente_sem_gravar() {
    for (indice, divergencia) in [
        Divergencia::IdDps,
        Divergencia::Chave,
        Divergencia::Cnpj,
        Divergencia::Ambiente,
        Divergencia::Conteudo,
    ]
    .into_iter()
    .enumerate()
    {
        let cenario = Cenario::novo(&format!("divergencia-{indice}"));
        cenario.simulador.perder_proxima_resposta();
        let (id, id_dps) = cenario.preparar_dps(0, 1);
        cenario.simulador.vincular_venda("venda-div", &id_dps);
        {
            let mut emissor = cenario.emissor(0);
            let resultado = emissor.confirmar_nfse(id).expect("confirma");
            assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        }
        cenario.simulador.divergir_consulta(divergencia);
        {
            let mut emissor = cenario.emissor(300);
            let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfse::Desconhecido { .. }),
                "{divergencia:?}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_ne!(operacao.estado, EstadoOperacao::Autorizada);
            assert!(operacao.chave_nfse.is_none(), "{divergencia:?}");
            assert!(operacao.xml_retorno.is_none(), "{divergencia:?}");
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 1);
        assert_eq!(cenario.simulador.autorizacoes(), 1);
        assert_eq!(cenario.simulador.autorizacoes_da_venda("venda-div"), 1);
    }
}

#[test]
fn colisao_inicial_em_400_e_409_com_espacos_salta_e_codigos_parecidos_nao() {
    for status in [400_u16, 409_u16] {
        let cenario = Cenario::novo(&format!("colisao-{status}"));
        cenario.simulador.definir_status_e0014(status);
        cenario.simulador.ocupar_numero(1, 1);
        let (id, _id_inicial, _) = cenario.preparar_pedido(0, "venda-colisao");
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        let operacao = emissor.journal().operacao(id).expect("op");
        let saltos = emissor.journal().saltos_dps(id).expect("saltos");
        assert_eq!(saltos.len(), 1);
        assert_eq!((saltos[0].numero_anterior, saltos[0].numero_novo), (1, 2));
        assert!(operacao.chave_operacao.ends_with("000000000000002"));
        let submissoes = cenario.simulador.submissoes();
        assert_eq!(submissoes.len(), 2);
        assert_eq!(submissoes[0].numero, 1);
        assert!(submissoes[0].e0014);
        assert_eq!(submissoes[1].numero, 2);
        assert!(submissoes[1].aceita);
        assert_eq!(cenario.simulador.contar_post_numero(2), 1);
    }
    for status in [400_u16, 409_u16] {
        let cenario = Cenario::novo(&format!("espacos-{status}"));
        cenario.simulador.definir_status_e0014(status);
        cenario.simulador.definir_codigo_rejeicao(" E0014 ");
        cenario.simulador.ocupar_numero(1, 1);
        let (id, _, _) = cenario.preparar_pedido(0, "venda-espacos");
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        assert_eq!(emissor.journal().saltos_dps(id).expect("saltos").len(), 1);
    }
    for (status, codigo, esperado_rejeitada) in [
        (400_u16, "E00140", true),
        (400_u16, "E0014X", true),
        (400_u16, "E001", true),
        (409_u16, "E00140", false),
        (409_u16, "E0014X", false),
    ] {
        let cenario = Cenario::novo(&format!("parecido-{status}-{codigo}"));
        cenario.simulador.definir_status_e0014(status);
        cenario.simulador.definir_codigo_rejeicao(codigo);
        cenario.simulador.ocupar_numero(1, 1);
        let (id, _, _) = cenario.preparar_pedido(0, "venda-parecido");
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id);
        if esperado_rejeitada {
            assert!(
                matches!(resultado, Ok(ResultadoNfse::Rejeitada { .. })),
                "{status} {codigo}: {resultado:?}"
            );
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Rejeitada
            );
        } else {
            assert!(
                matches!(resultado, Ok(ResultadoNfse::Desconhecido { .. })),
                "{status} {codigo}: {resultado:?}"
            );
            assert_eq!(
                emissor.journal().operacao(id).expect("op").estado,
                EstadoOperacao::Desconhecida
            );
        }
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        assert_eq!(cenario.simulador.submissoes().len(), 1);
    }
}

#[test]
fn falha_antes_do_envio_seguida_de_colisao_inicial_salta() {
    let cenario = Cenario::novo("falha-depois-colisao");
    cenario.simulador.ocupar_numero(1, 1);
    cenario.simulador.falhar_proximo_envio_antes();
    let (id, _, _) = cenario.preparar_pedido(0, "venda-falha");
    {
        let mut emissor = cenario.emissor(0);
        let erro = emissor.confirmar_nfse(id).expect_err("falha antes");
        assert!(matches!(erro, ErroEmissor::Nfse(_)));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
        assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        let tentativas = emissor.journal().tentativas_envio(id).expect("tentativas");
        assert_eq!(tentativas.len(), 1);
        assert_eq!(
            tentativas[0].estado,
            EstadoTentativa::FalhaAntesDaTransmissao
        );
    }
    {
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        let saltos = emissor.journal().saltos_dps(id).expect("saltos");
        assert_eq!(saltos.len(), 1);
        assert_eq!((saltos[0].numero_anterior, saltos[0].numero_novo), (1, 2));
    }
    assert_eq!(cenario.simulador.contar_post_numero(1), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 1);
}

#[test]
fn cinco_saltos_com_reabertura_e_sexta_colisao_rejeita_sem_setimo_envio() {
    let cenario = Cenario::novo("limite-saltos");
    for numero in 1..=6 {
        cenario.simulador.ocupar_numero(1, numero);
    }
    let (id, _, _) = cenario.preparar_pedido(0, "venda-limite");
    let mut falha_no_post = 2_u32;
    for salto in 1..=4_usize {
        cenario.simulador.falhar_envio_antes_no(falha_no_post);
        {
            let mut emissor = cenario.emissor(0);
            let erro = emissor
                .confirmar_nfse(id)
                .expect_err("falha local depois do salto");
            assert!(matches!(erro, ErroEmissor::Nfse(_)));
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
            let saltos = emissor.journal().saltos_dps(id).expect("saltos");
            assert_eq!(saltos.len(), salto);
            assert_eq!(
                saltos[salto - 1].em,
                i64::try_from(INSTANTE).expect("instante")
            );
        }
        falha_no_post += 2;
    }
    {
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        let ResultadoNfse::Rejeitada {
            operacao, detalhe, ..
        } = resultado
        else {
            panic!("esperava rejeição: {resultado:?}");
        };
        assert_eq!(operacao, id);
        assert!(detalhe.contains("E0014"), "{detalhe}");
        let atual = emissor.journal().operacao(id).expect("op");
        assert_eq!(atual.estado, EstadoOperacao::Rejeitada);
        assert!(atual.chave_operacao.ends_with("000000000000006"));
        let saltos = emissor.journal().saltos_dps(id).expect("saltos");
        assert_eq!(saltos.len(), 5);
        let numeros: Vec<(u64, u64)> = saltos
            .iter()
            .map(|salto| (salto.numero_anterior, salto.numero_novo))
            .collect();
        assert_eq!(numeros, vec![(1, 2), (2, 3), (3, 4), (4, 5), (5, 6)]);
        for salto in &saltos {
            assert_eq!(salto.em, i64::try_from(INSTANTE).expect("instante"));
        }
    }
    assert_eq!(cenario.simulador.contar_post_numero(7), 0);
    assert_eq!(cenario.simulador.contar_post_numero(6), 1);
    assert_eq!(cenario.simulador.autorizacoes(), 0);
}

#[test]
fn xml_cru_com_e0014_em_400_e_409_consulta_sem_saltar_nem_rejeitar() {
    for status in [400_u16, 409_u16] {
        let cenario = Cenario::novo(&format!("xml-cru-{status}"));
        cenario.simulador.definir_status_e0014(status);
        cenario.simulador.ocupar_numero(1, 1);
        let (id, _) = cenario.preparar_dps(0, 1);
        {
            let mut emissor = cenario.emissor(0);
            let resultado = emissor.confirmar_nfse(id).expect("confirma");
            assert!(
                matches!(resultado, ResultadoNfse::Desconhecido { .. }),
                "{status}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
            assert!(operacao.id_venda.is_none());
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 1);
        assert_eq!(cenario.simulador.consultas().len(), 1);
        {
            let mut emissor = cenario.emissor(300);
            let resultado = emissor.confirmar_nfse(id).expect("consulta posterior");
            assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 1);
    }
}

#[test]
fn consultas_404_html_json_vazio_e_falha_de_transporte_mantem_pendente() {
    let casos = [
        (
            "html",
            Some("<html><body>404</body></html>".as_bytes().to_vec()),
            0,
        ),
        ("vazio", Some(Vec::new()), 0),
        ("transporte", None, 1),
    ];
    for (nome, corpo, falhas) in casos {
        let cenario = Cenario::novo(&format!("inconclusiva-{nome}"));
        cenario.simulador.perder_proxima_resposta();
        if let Some(corpo) = corpo {
            cenario.simulador.atrasar_visibilidade(1);
            cenario.simulador.definir_corpo_404(corpo);
        }
        if falhas > 0 {
            cenario.simulador.falhar_proximas_consultas(falhas);
        }
        let (id, id_dps) = cenario.preparar_dps(0, 1);
        cenario
            .simulador
            .vincular_venda("venda-inconclusiva", &id_dps);
        {
            let mut emissor = cenario.emissor(0);
            let resultado = emissor.confirmar_nfse(id).expect("confirma");
            assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
        }
        {
            let mut emissor = cenario.emissor(300);
            let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
            assert!(
                matches!(resultado, ResultadoNfse::Desconhecido { .. }),
                "{nome}: {resultado:?}"
            );
            let operacao = emissor.journal().operacao(id).expect("op");
            assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
            assert!(operacao.chave_nfse.is_none());
            assert!(operacao.xml_retorno.is_none());
            assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
        }
        assert_eq!(cenario.simulador.submissoes().len(), 1);
        assert_eq!(cenario.simulador.autorizacoes(), 1);
        assert_eq!(
            cenario
                .simulador
                .autorizacoes_da_venda("venda-inconclusiva"),
            1
        );
    }
}

#[test]
fn duas_conexoes_em_299_e_300_e_resposta_tardia_do_dono() {
    let cenario = Cenario::novo("concorrencia");
    let (id, _, _) = cenario.preparar_pedido(0, "venda-concorrente");
    let pausa = cenario.simulador.pausar_proximo_envio();
    let cofre = cenario.cofre_path.clone();
    let journal = cenario.journal_path.clone();
    let empresa = cenario.empresa;
    let simulador = cenario.simulador.clone();
    let instante_0 = cenario.relogio(0);
    let dono = std::thread::spawn(move || {
        abrir_em_thread(cofre, journal, empresa, simulador, instante_0, id)
    });
    pausa.aguardar_inicio();
    {
        let mut emissor = cenario.emissor(299);
        let resultado = emissor.confirmar_nfse(id);
        assert!(
            matches!(resultado, Err(ErroEmissor::EmAndamento(alvo)) if alvo == id),
            "299: {resultado:?}"
        );
    }
    assert_eq!(cenario.simulador.consultas().len(), 0);
    assert_eq!(cenario.simulador.submissoes().len(), 0);
    let cofre = cenario.cofre_path.clone();
    let journal = cenario.journal_path.clone();
    let empresa = cenario.empresa;
    let simulador = cenario.simulador.clone();
    let instante_300 = cenario.relogio(300);
    let barreira = Arc::new(Barrier::new(3));
    let mut threads = Vec::new();
    for _ in 0..2 {
        let cofre = cofre.clone();
        let journal = journal.clone();
        let simulador = simulador.clone();
        let barreira = Arc::clone(&barreira);
        threads.push(std::thread::spawn(move || {
            barreira.wait();
            abrir_reconciliacao_em_thread(cofre, journal, empresa, simulador, instante_300, id)
        }));
    }
    barreira.wait();
    let resultados: Vec<_> = threads
        .into_iter()
        .map(|thread| thread.join().expect("thread"))
        .collect();
    let consultas = resultados
        .iter()
        .filter(|resultado| matches!(resultado, Ok(ResultadoNfse::Desconhecido { .. })))
        .count();
    let espera = resultados
        .iter()
        .filter(|resultado| matches!(resultado, Err(ErroEmissor::EmAndamento(alvo)) if *alvo == id))
        .count();
    assert_eq!(consultas, 1, "{resultados:?}");
    assert_eq!(espera, 1, "{resultados:?}");
    assert_eq!(cenario.simulador.consultas().len(), 1);
    assert_eq!(cenario.simulador.submissoes().len(), 0);
    pausa.liberar();
    let resultado_dono = dono.join().expect("dono").expect("confirma");
    assert!(matches!(resultado_dono, ResultadoNfse::Autorizada { .. }));
    let emissor = cenario.emissor(301);
    let operacao = emissor.journal().operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Autorizada);
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.autorizacoes(), 1);
    assert_eq!(cenario.simulador.consultas().len(), 1);
}

#[test]
fn dono_atrasado_com_e0014_depois_de_consulta_concedida_nao_salta() {
    let cenario = Cenario::novo("dono-atrasado-e0014");
    cenario.simulador.ocupar_numero(1, 1);
    let (id, _, _) = cenario.preparar_pedido(0, "venda-atrasada");
    let pausa = cenario.simulador.pausar_proximo_envio();
    let cofre = cenario.cofre_path.clone();
    let journal = cenario.journal_path.clone();
    let empresa = cenario.empresa;
    let simulador = cenario.simulador.clone();
    let instante_0 = cenario.relogio(0);
    let dono = std::thread::spawn(move || {
        abrir_em_thread(cofre, journal, empresa, simulador, instante_0, id)
    });
    pausa.aguardar_inicio();
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.reconciliar_nfse(id).expect("consulta concedida");
        assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
    }
    assert_eq!(cenario.simulador.consultas().len(), 1);
    pausa.liberar();
    let resultado_dono = dono.join().expect("dono").expect("dono");
    assert!(matches!(resultado_dono, ResultadoNfse::Desconhecido { .. }));
    let emissor = cenario.emissor(301);
    let operacao = emissor.journal().operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::Desconhecida);
    assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    assert_eq!(cenario.simulador.consultas().len(), 1);
}

#[test]
fn producao_desliga_trava_entre_e0014_e_reenvio_sem_post_novo() {
    let cenario = Cenario::novo("producao-trava");
    cenario.promover_producao();
    cenario.simulador.ocupar_numero(1, 1);
    let chamadas = Arc::new(AtomicUsize::new(0));
    let liberado = Arc::new(AtomicBool::new(false));
    let kill = KillSwitchSequencia {
        chamadas: Arc::clone(&chamadas),
        liberado: Arc::clone(&liberado),
    };
    let id = {
        let mut emissor = cenario.emissor_com_kill(0, Box::new(kill));
        let preparada = emissor
            .preparar_pedido(&pedido_json("venda-producao"))
            .expect("prepara");
        preparada.id()
    };
    {
        let kill = KillSwitchSequencia {
            chamadas: Arc::clone(&chamadas),
            liberado: Arc::clone(&liberado),
        };
        let mut emissor = cenario.emissor_com_kill(0, Box::new(kill));
        let erro = emissor.confirmar_nfse(id).expect_err("trava bloqueia");
        assert!(matches!(erro, ErroEmissor::ProducaoBloqueada), "{erro:?}");
        let operacao = emissor.journal().operacao(id).expect("op");
        assert_eq!(operacao.estado, EstadoOperacao::FalhaAntesDoEnvio);
        assert!(operacao.chave_operacao.ends_with("000000000000002"));
        let saltos = emissor.journal().saltos_dps(id).expect("saltos");
        assert_eq!(saltos.len(), 1);
        let tentativa = emissor
            .journal()
            .tentativa_atual(id)
            .expect("atual")
            .expect("existe");
        assert_eq!(tentativa.estado, EstadoTentativa::FalhaAntesDaTransmissao);
    }
    assert_eq!(cenario.simulador.contar_post_numero(1), 1);
    assert_eq!(cenario.simulador.contar_post_numero(2), 0);
    liberado.store(true, Ordering::SeqCst);
    {
        let kill = KillSwitchSequencia {
            chamadas: Arc::clone(&chamadas),
            liberado: Arc::clone(&liberado),
        };
        let mut emissor = cenario.emissor_com_kill(0, Box::new(kill));
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        let operacao = emissor.journal().operacao(id).expect("op");
        assert!(operacao.chave_operacao.ends_with("000000000000002"));
        assert_eq!(emissor.journal().saltos_dps(id).expect("saltos").len(), 1);
    }
    assert_eq!(cenario.simulador.contar_post_numero(2), 1);
    assert_eq!(cenario.simulador.contar_post_numero(3), 0);
}

#[test]
fn corrida_para_estado_terminal_entre_leitura_e_reserva_devolve_persistido() {
    let cenario = Cenario::novo("corrida-terminal");
    cenario.promover_producao();
    let id = {
        let kill = KillCorrida {
            caminho: cenario.journal_path.clone(),
            id: 0,
            feito: AtomicBool::new(true),
        };
        let mut emissor = cenario.emissor_com_kill(0, Box::new(kill));
        emissor
            .preparar_pedido(&pedido_json("venda-corrida"))
            .expect("prepara")
            .id()
    };
    let kill = KillCorrida {
        caminho: cenario.journal_path.clone(),
        id,
        feito: AtomicBool::new(false),
    };
    let mut emissor = cenario.emissor_com_kill(0, Box::new(kill));
    let resultado = emissor.confirmar_nfse(id).expect("recupera");
    let ResultadoNfse::Cancelada {
        operacao,
        xml_evento,
    } = resultado
    else {
        panic!("esperava cancelamento persistido: {resultado:?}");
    };
    assert_eq!(operacao, id);
    assert_eq!(xml_evento, "<evento/>");
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Cancelada
    );
    assert!(cenario.simulador.submissoes().is_empty());
}

struct KillCorrida {
    caminho: PathBuf,
    id: i64,
    feito: AtomicBool,
}

impl KillSwitch for KillCorrida {
    fn producao_permitida(&self) -> bool {
        if !self.feito.swap(true, Ordering::SeqCst) {
            let conn = rusqlite::Connection::open(&self.caminho).expect("sqlite");
            conn.execute(
                "UPDATE operacoes
                 SET estado = 'cancelada', xml_retorno = '<evento/>'
                 WHERE id = ?1",
                [self.id],
            )
            .expect("muda estado em corrida");
        }
        true
    }
}

struct KillSwitchSequencia {
    chamadas: Arc<AtomicUsize>,
    liberado: Arc<AtomicBool>,
}

impl KillSwitch for KillSwitchSequencia {
    fn producao_permitida(&self) -> bool {
        let chamada = self.chamadas.fetch_add(1, Ordering::SeqCst) + 1;
        if chamada < 3 {
            true
        } else {
            self.liberado.load(Ordering::SeqCst)
        }
    }
}

#[test]
fn resposta_tardia_do_dono_apos_autorizacao_nao_sobrescreve() {
    let cenario = Cenario::novo("dono-tardio");
    let (id, _, _) = cenario.preparar_pedido(0, "venda-tardia");
    let pausa = cenario.simulador.pausar_proximo_envio_depois_de_autorizar();
    let cofre = cenario.cofre_path.clone();
    let journal = cenario.journal_path.clone();
    let empresa = cenario.empresa;
    let simulador = cenario.simulador.clone();
    let instante_0 = cenario.relogio(0);
    let dono = std::thread::spawn(move || {
        abrir_em_thread(cofre, journal, empresa, simulador, instante_0, id)
    });
    pausa.aguardar_inicio();
    {
        let mut emissor = cenario.emissor(300);
        let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        assert_eq!(
            emissor.journal().operacao(id).expect("op").estado,
            EstadoOperacao::Autorizada
        );
    }
    pausa.liberar();
    let resultado_dono = dono.join().expect("dono").expect("dono");
    assert!(matches!(resultado_dono, ResultadoNfse::Autorizada { .. }));
    let emissor = cenario.emissor(301);
    assert_eq!(
        emissor.journal().operacao(id).expect("op").estado,
        EstadoOperacao::Autorizada
    );
    assert_eq!(cenario.simulador.submissoes().len(), 1);
    assert_eq!(cenario.simulador.autorizacoes(), 1);
}

#[test]
fn salto_usa_relogio_do_momento_da_reserva_apos_post_pausado() {
    let cenario = Cenario::novo("relogio-salto");
    cenario.simulador.ocupar_numero(1, 1);
    let (id, _, _) = cenario.preparar_pedido(0, "venda-relogio");
    let pausa = cenario.simulador.pausar_proximo_envio();
    let cofre = cenario.cofre_path.clone();
    let journal = cenario.journal_path.clone();
    let empresa = cenario.empresa;
    let simulador = cenario.simulador.clone();
    let emissor = std::thread::spawn(move || {
        let cofre = abrir_cofre(&cofre);
        let journal = Journal::abrir(&journal).expect("journal");
        let mut emissor = Emissor::novo(cofre, journal, empresa, &simulador).expect("emissor");
        emissor.confirmar_nfse(id)
    });
    pausa.aguardar_inicio();
    let segundo_antes = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("relogio")
        .as_secs();
    let limite = SystemTime::now() + Duration::from_secs(2);
    loop {
        let agora = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("relogio")
            .as_secs();
        if agora > segundo_antes {
            break;
        }
        assert!(SystemTime::now() <= limite, "relógio não avançou em 2 s");
        std::thread::sleep(Duration::from_millis(20));
    }
    pausa.liberar();
    let resultado = emissor.join().expect("thread").expect("confirma");
    assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
    let emissor = cenario.emissor(0);
    let tentativas = emissor.journal().tentativas_envio(id).expect("tentativas");
    let nova = tentativas.last().expect("tentativa nova");
    assert_eq!(nova.estado, EstadoTentativa::PodeTerChegado);
    assert!(
        nova.reservada_em > i64::try_from(segundo_antes).expect("segundo"),
        "{} <= {}",
        nova.reservada_em,
        segundo_antes
    );
}

#[test]
fn confirmacao_que_perde_para_nao_encontrada_devolve_persistido() {
    let cenario = Cenario::novo("resultado-nao-encontrada");
    cenario.simulador.falhar_proximo_envio_antes();
    let (id, _, _) = cenario.preparar_pedido(0, "venda-nao-encontrada");
    {
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute_batch(
            "CREATE TRIGGER derruba_estado AFTER INSERT ON tentativas_envio
             BEGIN
               UPDATE operacoes SET estado = 'nao_encontrada', erro = 'legado'
               WHERE id = NEW.operacao AND estado = 'enviada';
             END;",
        )
        .expect("trigger");
    }
    {
        let mut emissor = cenario.emissor(0);
        let resultado = emissor.confirmar_nfse(id).expect("confirma");
        let ResultadoNfse::NaoEncontrada { operacao, detalhe } = resultado else {
            panic!("esperava não encontrada persistida: {resultado:?}");
        };
        assert_eq!(operacao, id);
        assert_eq!(detalhe, "legado");
    }
}

#[test]
fn legado_nao_encontrada_consulta_inconclusiva_mantem_estado() {
    let cenario = Cenario::novo("legado-consulta");
    let original = dps_numero(1, TpAmb::Homologacao);
    let xml = original.para_xml().expect("xml");
    let chave = original.id().expect("Id").as_str().to_owned();
    let id = {
        let mut journal = Journal::abrir(&cenario.journal_path).expect("journal");
        journal.garantir_empresa(&cenario.empresa).expect("empresa");
        let (operacao, _) = journal
            .criar(
                &cenario.empresa,
                TpAmb::Homologacao,
                TipoOperacao::EmitirNfse,
                &chave,
                &hash_conteudo(&xml),
                &xml,
            )
            .expect("cria");
        assert!(
            journal
                .reivindicar_envio(operacao.id, &xml)
                .expect("reivindica")
        );
        journal
            .marcar_nao_encontrada(operacao.id, "DPS não encontrada")
            .expect("marca");
        let conn = rusqlite::Connection::open(&cenario.journal_path).expect("sqlite");
        conn.execute(
            "UPDATE operacoes SET atualizado_em = 1000 WHERE id = ?1",
            [operacao.id],
        )
        .expect("atualiza legado");
        conn.execute(
            "UPDATE tentativas_envio
             SET reservada_em = 1000, prazo_em = 1300, reconciliacao_em = NULL,
                 atualizada_em = 1000
             WHERE operacao = ?1",
            [operacao.id],
        )
        .expect("ajusta tentativa");
        operacao.id
    };
    let mut emissor = cenario.emissor(300);
    let resultado = emissor.reconciliar_nfse(id).expect("reconcilia");
    assert!(matches!(resultado, ResultadoNfse::Desconhecido { .. }));
    let operacao = emissor.journal().operacao(id).expect("op");
    assert_eq!(operacao.estado, EstadoOperacao::NaoEncontrada);
    assert!(operacao.chave_nfse.is_none());
    assert!(operacao.xml_retorno.is_none());
    assert!(emissor.journal().saltos_dps(id).expect("saltos").is_empty());
    assert_eq!(cenario.simulador.submissoes().len(), 0);
}

#[test]
fn simulador_autoriza_duas_dps_da_mesma_venda_e_conta_duas_autorizacoes() {
    let cenario = Cenario::novo("simulador-duas");
    let xml_1 = dps_numero(1, TpAmb::Homologacao).para_xml().expect("xml 1");
    let id_1 = dps_numero(1, TpAmb::Homologacao)
        .id()
        .expect("id 1")
        .as_str()
        .to_owned();
    let id_2 = dps_numero(2, TpAmb::Homologacao)
        .id()
        .expect("id 2")
        .as_str()
        .to_owned();
    cenario.simulador.vincular_venda("venda-unica", &id_1);
    cenario.simulador.vincular_venda("venda-unica", &id_2);
    {
        let mut emissor = cenario.emissor(0);
        let preparada = emissor
            .preparar_nfse(&dps_numero(1, TpAmb::Homologacao))
            .expect("prepara 1");
        let resultado = emissor.confirmar_nfse(preparada.id()).expect("emite 1");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        let preparada = emissor
            .preparar_nfse(&dps_numero(2, TpAmb::Homologacao))
            .expect("prepara 2");
        let resultado = emissor.confirmar_nfse(preparada.id()).expect("emite 2");
        assert!(matches!(resultado, ResultadoNfse::Autorizada { .. }));
        let tentativa = emissor
            .journal()
            .tentativa_atual(preparada.id())
            .expect("atual")
            .expect("existe");
        assert_eq!(tentativa.estado, EstadoTentativa::PodeTerChegado);
    }
    assert_eq!(cenario.simulador.autorizacoes(), 2);
    assert_eq!(cenario.simulador.autorizacoes_da_venda("venda-unica"), 2);
    assert_eq!(
        cenario.simulador.documentos_da_venda("venda-unica").len(),
        2
    );
    let documentos = cenario.simulador.documentos_da_venda("venda-unica");
    assert_ne!(documentos[0].chave, documentos[1].chave);
    let cliente = ClienteSefin::new(TpAmb::Homologacao, &cenario.simulador);
    let repetida = cliente.emitir_xml(&xml_1).expect("repete numero");
    let (ResultadoEmissao::Duplicidade(rejeicao) | ResultadoEmissao::Rejeitada(rejeicao)) =
        repetida
    else {
        panic!("esperava E0014: {repetida:?}");
    };
    assert!(rejeicao.contem_codigo("E0014"));
    assert_eq!(cenario.simulador.autorizacoes(), 2);
    assert_eq!(cenario.simulador.submissoes().len(), 3);
}
