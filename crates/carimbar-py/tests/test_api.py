"""Testes pytest sobre o wheel instalado, com backend replay local."""

import base64
import gzip
import json
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
from importlib.metadata import version
from pathlib import Path

import pytest

import carimbar

CNPJ = "00000001000136"
CNPJ_OUTRO = "00000002000180"
SENHA = "senha-sintetica-123"
KEK = "07" * 32
CHAVE_NFSE = "355030" + CNPJ + "0" * 30
CHAVE_NFE = "35261100000001000136550010000000011123456788"
ID_DPS = "DPS355030820000000100013600001000000000000001"


def pfx(diretorio: Path, nome: str = "a1", cnpj: str = CNPJ) -> Path:
    chave = diretorio / f"{nome}-chave.pem"
    cert = diretorio / f"{nome}-cert.pem"
    arquivo = diretorio / f"{nome}.p12"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-nodes", "-sha256", "-days", "3650",
            "-newkey", "rsa:2048", "-keyout", str(chave), "-out", str(cert),
            "-subj", "/CN=EMPRESA SINTETICA PY",
            "-addext", f"subjectAltName=otherName:2.16.76.1.3.3;UTF8:{cnpj}",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "pkcs12", "-export", "-in", str(cert), "-inkey", str(chave),
            "-out", str(arquivo), "-passout", f"pass:{SENHA}",
        ],
        check=True,
    )
    return arquivo


def pfx_expirado(diretorio: Path, nome: str = "expirado") -> Path:
    chave = diretorio / f"{nome}-chave.pem"
    csr = diretorio / f"{nome}.csr"
    cert = diretorio / f"{nome}-cert.pem"
    arquivo = diretorio / f"{nome}.p12"
    ca_chave = diretorio / f"{nome}-ca.key"
    ca_cert = diretorio / f"{nome}-ca.pem"
    config = diretorio / f"{nome}-ca.cnf"
    index = diretorio / f"{nome}-index.txt"
    serial = diretorio / f"{nome}-serial"
    subprocess.run(
        [
            "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", str(chave),
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-new", "-key", str(chave), "-out", str(csr),
            "-subj", "/CN=EMPRESA SINTETICA EXPIRADA",
            "-addext", f"subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-nodes", "-sha256", "-days", "3650",
            "-newkey", "rsa:2048", "-keyout", str(ca_chave), "-out", str(ca_cert),
            "-subj", "/CN=CA SINTETICA EXPIRADA",
        ],
        check=True,
    )
    index.write_text("")
    serial.write_text("01\n")
    config.write_text(
        "[ca]\n"
        "default_ca = CA\n"
        "[CA]\n"
        f"database = {index}\n"
        f"new_certs_dir = {diretorio}\n"
        f"serial = {serial}\n"
        f"private_key = {ca_chave}\n"
        f"certificate = {ca_cert}\n"
        "default_md = sha256\n"
        "policy = policy_any\n"
        "x509_extensions = ext\n"
        "[policy_any]\n"
        "commonName = supplied\n"
        "[ext]\n"
        "basicConstraints = CA:FALSE\n"
        "keyUsage = critical,digitalSignature,keyEncipherment\n"
        f"subjectAltName = otherName:2.16.76.1.3.3;UTF8:{CNPJ}\n"
    )
    subprocess.run(
        [
            "openssl", "ca", "-batch", "-notext", "-config", str(config),
            "-in", str(csr), "-out", str(cert), "-startdate", "20200101000000Z",
            "-enddate", "20200201000000Z", "-md", "sha256",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "pkcs12", "-export", "-in", str(cert), "-inkey", str(chave),
            "-out", str(arquivo), "-passout", f"pass:{SENHA}",
        ],
        check=True,
    )
    return arquivo


def remover_journal(diretorio: Path) -> None:
    for nome in ("journal.db", "journal.db-wal", "journal.db-shm"):
        (diretorio / nome).unlink(missing_ok=True)


def inicializar_cofre(diretorio: Path, monkeypatch) -> carimbar.Cofre:
    monkeypatch.setenv("CARIMBAR_KEK", KEK)
    carimbar.inicializar(
        cofre=str(diretorio / "cofre.db"),
        journal=str(diretorio / "journal.db"),
    )
    return carimbar.Cofre(str(diretorio / "cofre.db"), KEK)


def criar_cofre(diretorio: Path, monkeypatch) -> carimbar.Cofre:
    cofre = inicializar_cofre(diretorio, monkeypatch)
    cofre.importar(CNPJ, "a1", pfx(diretorio).read_bytes(), SENHA)
    return cofre


def dps_xml(cnpj: str = CNPJ, id_dps: str = ID_DPS) -> str:
    return (
        f'<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
        f'<infDPS Id="{id_dps}"><tpAmb>2</tpAmb>'
        f'<dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.0.2</verAplic>'
        f'<serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit>'
        f'<finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi>'
        f'<prest><CNPJ>{cnpj}</CNPJ><xNome>Empresa Sintetica</xNome>'
        f'<regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest>'
        f'<serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest>'
        f'<cServ><cTribNac>010101</cTribNac>'
        f'<xDescServ>Servico sintetico de teste</xDescServ></cServ></serv>'
        f'<valores><vServPrest><vServ>10.00</vServ></vServPrest>'
        f'<trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun>'
        f'<totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores>'
        f'</infDPS></DPS>'
    )


def dps_xml_invalida() -> str:
    return dps_xml().replace(
        "<xDescServ>Servico sintetico de teste</xDescServ>", "<xDescServ></xDescServ>"
    )


def nfse_xml() -> str:
    return (
        f'<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
        f'<infNFSe Id="NFS{CHAVE_NFSE}"><xLocEmi>Sao Paulo</xLocEmi>'
        f'<xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat>'
        f'<dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe>'
        f'<emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome>'
        f'<enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro>'
        f'<cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit>'
        f'<valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN>'
        f'<vLiq>9.80</vLiq></valores><DPS versao="1.01"><infDPS Id="{ID_DPS}">'
        f'<tpAmb>2</tpAmb><serv><cServ><cTribNac>010101</cTribNac>'
        f'<xDescServ>Servico sintetico</xDescServ></cServ></serv><valores>'
        f'<vServPrest><vServ>10.00</vServ></vServPrest><trib><tribMun><tribISSQN>1</tribISSQN>'
        f'</tribMun></trib></valores></infDPS></DPS></infNFSe></NFSe>'
    )


def nfe_xml() -> str:
    return (
        f'<NFe xmlns="http://www.portalfiscal.inf.br/nfe"><infNFe versao="4.00" Id="NFe{CHAVE_NFE}">'
        f'<ide><cUF>35</cUF><natOp>Venda</natOp><mod>55</mod><serie>1</serie><nNF>1</nNF>'
        f'<dhEmi>2026-11-09T10:00:00-03:00</dhEmi><tpNF>1</tpNF><tpEmis>1</tpEmis><tpAmb>2</tpAmb></ide>'
        f'<emit><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome><enderEmit><xLgr>Rua A</xLgr>'
        f'<nro>1</nro><xBairro>Centro</xBairro><cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF>'
        f'<CEP>01001000</CEP></enderEmit><IE>123456789</IE></emit><det nItem="1"><prod><cProd>1</cProd>'
        f'<xProd>Produto</xProd><NCM>00000000</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom>'
        f'<vUnCom>10.0000000000</vUnCom><vProd>10.00</vProd></prod><imposto></imposto></det>'
        f'<total><ICMSTot><vBC>0.00</vBC><vICMS>0.00</vICMS><vProd>10.00</vProd><vFrete>0.00</vFrete>'
        f'<vSeg>0.00</vSeg><vDesc>0.00</vDesc><vIPI>0.00</vIPI><vPIS>0.00</vPIS><vCOFINS>0.00</vCOFINS>'
        f'<vNF>10.00</vNF></ICMSTot></total><transp><modFrete>9</modFrete></transp>'
        f'<pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag></infNFe></NFe>'
    )


def gzip_b64(texto: str) -> str:
    return base64.b64encode(gzip.compress(texto.encode())).decode()


def replay_nfse(diretorio: Path) -> Path:
    corpo = json.dumps(
        {
            "idDps": ID_DPS,
            "chaveAcesso": CHAVE_NFSE,
            "nfseXmlGZipB64": gzip_b64(nfse_xml()),
            "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
            "alertas": [],
        }
    )
    caminho = diretorio / "replay-nfse.json"
    caminho.write_text(json.dumps({"respostas": [{"url_contem": "/nfse", "status": 201, "corpo": corpo}]}))
    return caminho


def replay_nfe(diretorio: Path) -> Path:
    corpo = (
        f'<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><cStat>104</cStat>'
        f'<xMotivo>Lote processado</xMotivo><protNFe versao="4.00"><infProt><chNFe>{CHAVE_NFE}</chNFe>'
        f'<nProt>135</nProt><cStat>100</cStat><xMotivo>Autorizado</xMotivo></infProt></protNFe></retEnviNFe>'
    )
    caminho = diretorio / "replay-nfe.json"
    caminho.write_text(
        json.dumps({"respostas": [{"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}]})
    )
    return caminho


def test_dinheiro_preserva_precisao():
    assert carimbar.Dinheiro("0.10").somar(carimbar.Dinheiro("0.20")).texto() == "0.30"
    with pytest.raises(TypeError):
        carimbar.Dinheiro(0.1)


def test_cofre_lista_metadados_sem_segredo(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    lista = cofre.listar(CNPJ)
    assert len(lista) == 1
    assert lista[0]["id"] == "a1"
    assert "pfx" not in lista[0]
    cofre.verificar_auditoria()


@pytest.mark.replay
def test_nfse_com_replay_gera_pdf(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
    )
    resultado = emissor.emitir(dps_xml())
    assert resultado["estado"] == "autorizada"
    assert resultado["chave"] == CHAVE_NFSE
    pdf = emissor.gerar_danfse(resultado["operacao"])
    assert pdf.startswith(b"%PDF")


@pytest.mark.replay
def test_dps_invalida_falha(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
    )
    with pytest.raises(carimbar.ErroValidacao) as recusada:
        emissor.emitir(dps_xml_invalida())
    assert "xDescServ" in str(recusada.value)
    preparada = emissor.preparar_emissao(dps_xml())
    assert preparada["operacao"] == 1


def replay_evento_nfe(
    diretorio: Path,
    status: int = 200,
    cstat: int = 135,
    tp_evento: str = "110111",
    n_seq_evento: int | None = None,
) -> Path:
    protocolo = "<nProt>135260000000001</nProt>" if cstat in (135, 136, 155) else ""
    sequencia = (
        f"<nSeqEvento>{n_seq_evento}</nSeqEvento>" if n_seq_evento is not None else ""
    )
    corpo = (
        f'<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00">'
        f'<idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo>'
        f'<retEvento versao="1.00"><infEvento><cStat>{cstat}</cStat>'
        f'<xMotivo>Motivo {cstat}</xMotivo><chNFe>{CHAVE_NFE}</chNFe>'
        f'<tpEvento>{tp_evento}</tpEvento>{sequencia}{protocolo}'
        f'</infEvento></retEvento></retEnvEvento>'
    )
    caminho = diretorio / "replay-evento-nfe.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {
                        "url_contem": "recepcaoevento",
                        "status": status,
                        "corpo": corpo,
                    }
                ]
            }
        )
    )
    return caminho


def replay_inutilizacao_nfe(diretorio: Path) -> Path:
    corpo = (
        '<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut>'
        '<cStat>102</cStat><xMotivo>Inutilizacao homologada</xMotivo>'
        '<nProt>135260000000002</nProt></infInut></retInutNFe>'
    )
    caminho = diretorio / "replay-inut-nfe.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {
                        "url_contem": "nfeinutilizacao4",
                        "status": 200,
                        "corpo": corpo,
                    }
                ]
            }
        )
    )
    return caminho


@pytest.mark.replay
def test_nfe_com_replay_gera_danfe(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfe(tmp_path)),
    )
    resultado = emissor.emitir_nfe(nfe_xml())
    assert resultado["estado"] == "autorizada"
    assert resultado["chave"] == CHAVE_NFE
    pdf = emissor.gerar_danfe_nfe(resultado["operacao"])
    assert pdf.startswith(b"%PDF")


@pytest.mark.replay
def test_nfe_eventos_e_inutilizacao_com_replay(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_evento_nfe(tmp_path)),
    )
    cancelamento = emissor.cancelar_nfe(
        CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste"
    )
    assert cancelamento["estado"] == "cancelada"
    assert (
        emissor.estado_operacao(cancelamento["operacao"])["estado"]
        == "autorizada"
    )
    replay_evento_nfe(tmp_path, tp_evento="110110")
    cce = emissor.cce_nfe(CHAVE_NFE, "Correcao sintetica de teste", seq_evento=3)
    assert cce["estado"] == "autorizada"
    assert cce["codigo"] == 135
    assert emissor.estado_operacao(cce["operacao"])["estado"] == "autorizada"

    emissor_inut = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_inutilizacao_nfe(tmp_path)),
    )
    inutilizacao = emissor_inut.inutilizar_nfe(
        "SP", 26, 1, 10, 12, "Inutilizacao sintetica de teste"
    )
    assert inutilizacao["estado"] == "autorizada"
    assert inutilizacao["codigo"] == 102
    assert (
        emissor_inut.estado_operacao(inutilizacao["operacao"])["estado"]
        == "autorizada"
    )


@pytest.mark.replay
def test_nfe_reconciliacao_com_replay(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    caminho = replay_evento_nfe(tmp_path, status=500, cstat=135)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(caminho),
    )
    with pytest.raises(carimbar.ErroTransporteCarimbar):
        emissor.cancelar_nfe(
            CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste"
        )
    assert emissor.estado_operacao(1)["estado"] == "desconhecida"
    replay_evento_nfe(tmp_path, status=200, cstat=573)
    resultado = emissor.reconciliar_nfe(1)
    assert resultado["operacao"] == 1
    assert emissor.estado_operacao(1)["estado"] == "autorizada"


@pytest.mark.replay
def test_certificado_ambiguo_falha(tmp_path, monkeypatch):
    """Dois certificados e nenhuma escolha: falha antes de assinar ou de ir à rede."""

    cofre = inicializar_cofre(tmp_path, monkeypatch)
    for identificador in ("a1", "b1"):
        cofre.importar(
            CNPJ, identificador, pfx(tmp_path, identificador).read_bytes(), SENHA
        )
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
    )
    with pytest.raises(carimbar.ErroValidacao) as recusada:
        emissor.preparar_emissao(dps_xml())
    mensagem = str(recusada.value)
    assert "certificado ambíguo" in mensagem
    assert "a1" in mensagem
    assert "b1" in mensagem

    cofre.remover(CNPJ, "a1")
    preparada = emissor.preparar_emissao(dps_xml())
    assert preparada["estado"] == "preparada"


def test_cofre_inexistente_falha_sem_criar_arquivo(tmp_path, monkeypatch):
    monkeypatch.delenv("CARIMBAR_KEK", raising=False)
    monkeypatch.delenv("CARIMBAR_COFRE", raising=False)
    monkeypatch.delenv("CARIMBAR_JOURNAL", raising=False)
    caminho = tmp_path / "ausente.db"
    with pytest.raises(carimbar.ErroCofre) as recusado:
        carimbar.Cofre(str(caminho))
    assert "rode carimbar init" in str(recusado.value)
    assert not caminho.exists()

    with pytest.raises(carimbar.ErroCofre) as recusado_emissor:
        carimbar.Emissor(
            str(caminho), str(tmp_path / "journal.db"), CNPJ, kek_hex=None
        )
    assert "rode carimbar init" in str(recusado_emissor.value)
    assert not caminho.exists()


def test_inicializar_cria_diretorio_padrao_e_abre_com_kek_none(tmp_path, monkeypatch):
    monkeypatch.delenv("CARIMBAR_COFRE", raising=False)
    monkeypatch.delenv("CARIMBAR_JOURNAL", raising=False)
    monkeypatch.setenv("CARIMBAR_KEK", KEK)
    dados = tmp_path / "xdg"
    monkeypatch.setenv("XDG_DATA_HOME", str(dados))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    carimbar.inicializar()
    cofre_path = dados / "carimbar" / "cofre.db"
    journal_path = dados / "carimbar" / "journal.db"
    assert cofre_path.is_file()
    assert journal_path.is_file()
    carimbar.inicializar()
    cofre = carimbar.Cofre(str(cofre_path), kek_hex=None)
    cofre.importar(CNPJ, "a1", pfx(tmp_path).read_bytes(), SENHA)
    assert len(cofre.listar(CNPJ)) == 1


def test_emissor_aceita_kek_none(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        kek_hex=None,
    )
    preparada = emissor.preparar_emissao(dps_xml())
    assert preparada["estado"] == "preparada"


def test_cofre_configurar_e_ler_perfil_fiscal(tmp_path, monkeypatch):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    assert cofre.perfil(CNPJ) is None
    perfil = {
        "razao_social": "Empresa Sintetica Python",
        "inscricao_municipal": "12345",
        "email": "fiscal@exemplo.com.br",
        "municipio": "3550308",
        "op_simp_nac": 3,
        "reg_ap_trib_sn": 1,
        "reg_esp_trib": 0,
        "p_tot_trib_sn": "12.50",
        "serie_padrao": 1,
        "servico_padrao": {
            "codigo": "010101",
            "descricao": "Servico sintetico de teste",
        },
    }
    cofre.configurar_empresa(CNPJ, perfil)
    lido = cofre.perfil(CNPJ)
    assert lido == perfil
    assert isinstance(lido["p_tot_trib_sn"], str)
    assert not isinstance(lido["p_tot_trib_sn"], float)
    cofre.verificar_auditoria()

    reaberto = carimbar.Cofre(str(tmp_path / "cofre.db"), KEK)
    assert reaberto.perfil(CNPJ) == perfil

    invalidos = [
        ({**perfil, "campo_desconhecido": "x"}, carimbar.ErroValidacao),
        ({**perfil, "op_simp_nac": 1}, carimbar.ErroCofre),
        ({**perfil, "p_tot_trib_sn": 12.5}, carimbar.ErroValidacao),
        ({**perfil, "municipio": "355030"}, carimbar.ErroCofre),
        ({**perfil, "serie_padrao": 50000}, carimbar.ErroCofre),
    ]
    for invalido, esperado in invalidos:
        with pytest.raises(esperado):
            cofre.configurar_empresa(CNPJ, invalido)

    perfil_mei = {
        "razao_social": "Empresa Sintetica MEI",
        "municipio": "3550308",
        "op_simp_nac": 2,
        "reg_esp_trib": 0,
        "serie_padrao": 7,
    }
    cofre.configurar_empresa(CNPJ, perfil_mei)
    lido_mei = cofre.perfil(CNPJ)
    assert lido_mei["razao_social"] == "Empresa Sintetica MEI"
    assert lido_mei["op_simp_nac"] == 2
    assert lido_mei["reg_ap_trib_sn"] is None
    assert lido_mei["p_tot_trib_sn"] is None
    assert lido_mei["serie_padrao"] == 7

def test_perfil_recusa_bool_em_campos_inteiros(tmp_path, monkeypatch):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    perfil = {
        "razao_social": "Empresa Sintetica Bool",
        "municipio": "3550308",
        "op_simp_nac": 3,
        "reg_ap_trib_sn": 1,
        "reg_esp_trib": 0,
        "p_tot_trib_sn": "12.50",
        "serie_padrao": 1,
    }
    cofre.configurar_empresa(CNPJ, perfil)
    for campo in ("op_simp_nac", "reg_ap_trib_sn", "reg_esp_trib", "serie_padrao"):
        for valor in (True, False):
            with pytest.raises(carimbar.ErroValidacao):
                cofre.configurar_empresa(CNPJ, {**perfil, campo: valor})
    lido = cofre.perfil(CNPJ)
    assert lido["razao_social"] == perfil["razao_social"]
    assert lido["op_simp_nac"] == perfil["op_simp_nac"]
    assert lido["reg_ap_trib_sn"] == perfil["reg_ap_trib_sn"]
    assert lido["reg_esp_trib"] == perfil["reg_esp_trib"]
    assert lido["serie_padrao"] == perfil["serie_padrao"]


def test_perfil_reg_esp_trib_opcional_e_recusa_codigos_invalidos(tmp_path, monkeypatch):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    perfil = {
        "razao_social": "Empresa Sintetica Regime",
        "municipio": "3550308",
        "op_simp_nac": 2,
        "serie_padrao": 1,
    }
    cofre.configurar_empresa(CNPJ, perfil)
    assert cofre.perfil(CNPJ)["reg_esp_trib"] == 0

    cofre.configurar_empresa(CNPJ, {**perfil, "reg_esp_trib": None})
    assert cofre.perfil(CNPJ)["reg_esp_trib"] == 0

    for codigo in (0, 1, 2, 3, 4, 5, 6, 9):
        cofre.configurar_empresa(CNPJ, {**perfil, "reg_esp_trib": codigo})
        assert cofre.perfil(CNPJ)["reg_esp_trib"] == codigo

    for codigo in (7, 8, 10):
        with pytest.raises(carimbar.ErroCofre):
            cofre.configurar_empresa(CNPJ, {**perfil, "reg_esp_trib": codigo})

    with pytest.raises(carimbar.ErroValidacao):
        cofre.configurar_empresa(CNPJ, {**perfil, "reg_esp_trib": "9"})


INSTANTE_FIXO = 1_794_142_800

PERFIL_MEI = {
    "razao_social": "Empresa Sintetica MEI",
    "municipio": "3550308",
    "op_simp_nac": 2,
    "serie_padrao": 1,
}

PEDIDO_EQUIVALENCIA = {
    "id_venda": "venda-equivalencia",
    "servico": {"codigo": "010101", "descricao": "Servico sintetico de teste"},
    "valor": "10.00",
    "tomador": {"documento": "52998224725", "nome": "Tomador Sintetico"},
}

XML_PEDIDO_EQUIVALENCIA = (
    '<?xml version="1.0" encoding="UTF-8"?>'
    '<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
    '<infDPS Id="DPS355030820000000100013600001000000000000001">'
    "<tpAmb>2</tpAmb>"
    "<dhEmi>2026-11-08T09:59:00-03:00</dhEmi>"
    f"<verAplic>carimbar-{version('carimbar')}</verAplic>"
    "<serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet>"
    "<tpEmit>1</tpEmit><finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi>"
    "<prest><CNPJ>00000001000136</CNPJ>"
    "<xNome>Empresa Sintetica MEI</xNome>"
    "<regTrib><opSimpNac>2</opSimpNac><regEspTrib>0</regEspTrib></regTrib></prest>"
    "<toma><CPF>52998224725</CPF><xNome>Tomador Sintetico</xNome></toma>"
    "<serv><locPrest><cLocPrestacao>3550308</cLocPrestacao></locPrest>"
    "<cServ><cTribNac>010101</cTribNac>"
    "<xDescServ>Servico sintetico de teste</xDescServ></cServ></serv>"
    "<valores><vServPrest><vServ>10.00</vServ></vServPrest>"
    "<trib><tribMun><tribISSQN>1</tribISSQN><tpRetISSQN>1</tpRetISSQN></tribMun>"
    "<totTrib><indTotTrib>0</indTotTrib></totTrib></trib></valores>"
    "</infDPS></DPS>"
)


def configurar_perfil_mei(cofre: carimbar.Cofre) -> None:
    cofre.configurar_empresa(CNPJ, PERFIL_MEI)


def operacoes_no_journal(diretorio: Path) -> list[dict]:
    conexao = sqlite3.connect(diretorio / "journal.db")
    conexao.row_factory = sqlite3.Row
    try:
        return [dict(linha) for linha in conexao.execute("SELECT * FROM operacoes ORDER BY id")]
    finally:
        conexao.close()


def replay_rejeicao_e_autorizacao(diretorio: Path) -> Path:
    rejeicao = json.dumps(
        {
            "idDps": ID_DPS,
            "erros": [{"codigo": "E0001", "descricao": "DPS invalida"}],
        }
    )
    autorizada = json.dumps(
        {
            "idDps": ID_DPS,
            "chaveAcesso": CHAVE_NFSE,
            "nfseXmlGZipB64": gzip_b64(nfse_xml()),
            "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
            "alertas": [],
        }
    )
    caminho = diretorio / "replay-pedido-rejeicao.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "/nfse", "status": 400, "corpo": rejeicao},
                    {"url_contem": "/nfse", "status": 201, "corpo": autorizada},
                ]
            }
        )
    )
    return caminho


@pytest.mark.replay
def test_pedido_preparar_emitir_campos_e_xml_equivalente(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
        relogio=INSTANTE_FIXO,
    )
    preparada = emissor.preparar_pedido(PEDIDO_EQUIVALENCIA)
    assert preparada == {
        "operacao": 1,
        "estado": "preparada",
        "nova": True,
        "chave": ID_DPS,
        "numero_dps": 1,
        "id_venda": "venda-equivalencia",
        "acao": "confirmar",
    }
    operacoes = operacoes_no_journal(tmp_path)
    assert len(operacoes) == 1
    assert operacoes[0]["xml_preparado"] == XML_PEDIDO_EQUIVALENCIA

    emitida = emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)
    assert emitida["operacao"] == preparada["operacao"]
    assert emitida["estado"] == "autorizada"
    assert emitida["chave"] == CHAVE_NFSE
    assert emitida["numero_dps"] == 1
    assert emitida["id_venda"] == "venda-equivalencia"
    assert emitida["xml_nfse"]
    assert operacoes_no_journal(tmp_path)[0]["xml_preparado"] == XML_PEDIDO_EQUIVALENCIA


@pytest.mark.replay
def test_pedido_recusa_campo_desconhecido_float_e_bool(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
        relogio=INSTANTE_FIXO,
    )
    with pytest.raises(carimbar.ErroValidacao):
        emissor.preparar_pedido({**PEDIDO_EQUIVALENCIA, "campo_desconhecido": "x"})
    with pytest.raises(carimbar.ErroValidacao):
        emissor.preparar_pedido({**PEDIDO_EQUIVALENCIA, "valor": 10.0})
    with pytest.raises(carimbar.ErroValidacao):
        emissor.emitir_pedido({**PEDIDO_EQUIVALENCIA, "serie": True})
    assert operacoes_no_journal(tmp_path) == []


@pytest.mark.replay
def test_pedido_idempotencia_e_conflito_sem_nova_operacao(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
        relogio=INSTANTE_FIXO,
    )
    primeira = emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)
    segunda = emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)
    assert segunda["operacao"] == primeira["operacao"]
    assert segunda["numero_dps"] == 1
    assert segunda["id_venda"] == "venda-equivalencia"
    assert segunda["estado"] == "autorizada"

    with pytest.raises(carimbar.ErroConflito):
        emissor.emitir_pedido({**PEDIDO_EQUIVALENCIA, "valor": "99.00"})

    operacoes = operacoes_no_journal(tmp_path)
    assert len(operacoes) == 1
    assert operacoes[0]["estado"] == "autorizada"
    assert operacoes[0]["id_venda"] == "venda-equivalencia"


@pytest.mark.replay
def test_pedido_apos_rejeicao_cria_nova_operacao_com_numero_novo(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_rejeicao_e_autorizacao(tmp_path)),
        relogio=INSTANTE_FIXO,
    )
    with pytest.raises(carimbar.ErroFiscal):
        emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)
    operacoes = operacoes_no_journal(tmp_path)
    assert len(operacoes) == 1
    assert operacoes[0]["estado"] == "rejeitada"
    assert "<nDPS>1</nDPS>" in operacoes[0]["xml_preparado"]

    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
        relogio=INSTANTE_FIXO,
    )
    segunda = emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)
    assert segunda["estado"] == "autorizada"
    assert segunda["operacao"] != operacoes[0]["id"]
    assert segunda["numero_dps"] == 2
    assert segunda["id_venda"] == "venda-equivalencia"

    operacoes = operacoes_no_journal(tmp_path)
    assert len(operacoes) == 2
    assert [operacao["estado"] for operacao in operacoes] == ["rejeitada", "autorizada"]
    assert "<nDPS>2</nDPS>" in operacoes[1]["xml_preparado"]


def replay_convenio(diretorio: Path) -> Path:
    corpo = json.dumps(
        {
            "parametrosConvenio": {
                "tipoConvenioDeserializationSetter": 1,
                "aderenteAmbienteNacional": "1",
                "aderenteEmissorNacional": "1",
                "situacaoEmissaoPadraoContribuintesRFB": "1",
                "aderenteMAN": "1",
            }
        }
    )
    caminho = diretorio / "replay-convenio.json"
    caminho.write_text(
        json.dumps({"respostas": [{"url_contem": "convenio", "status": 200, "corpo": corpo}]})
    )
    return caminho


def servidor_tls(diretorio: Path):
    ca_chave = diretorio / "diag-ca.key"
    ca_cert = diretorio / "diag-ca.pem"
    servidor_chave = diretorio / "diag-srv.key"
    servidor_pedido = diretorio / "diag-srv.csr"
    servidor_cert = diretorio / "diag-srv.pem"
    extensoes = diretorio / "diag-srv.ext"
    subprocess.run(
        [
            "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", str(ca_chave),
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-new", "-key", str(ca_chave), "-out", str(ca_cert),
            "-days", "2", "-sha256", "-subj", "/CN=CA SINTETICA PY",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
        ],
        check=True,
    )
    extensoes.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n"
    )
    subprocess.run(
        [
            "openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
            "-out", str(servidor_chave),
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "req", "-new", "-key", str(servidor_chave), "-out", str(servidor_pedido),
            "-subj", "/CN=localhost",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(servidor_pedido), "-CA", str(ca_cert),
            "-CAkey", str(ca_chave), "-CAcreateserial", "-days", "2", "-sha256",
            "-extfile", str(extensoes), "-out", str(servidor_cert),
        ],
        check=True,
    )
    raizes = diretorio / "diag-raizes"
    raizes.mkdir(exist_ok=True)
    subprocess.run(
        [
            "openssl", "x509", "-in", str(ca_cert), "-outform", "der",
            "-out", str(raizes / "ca.der"),
        ],
        check=True,
    )

    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(str(servidor_cert), str(servidor_chave))
    ouvinte = socket.socket()
    ouvinte.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ouvinte.bind(("127.0.0.1", 0))
    ouvinte.listen(8)
    porta = ouvinte.getsockname()[1]

    def atender():
        while True:
            try:
                conexao, _ = ouvinte.accept()
            except OSError:
                return
            try:
                with contexto.wrap_socket(conexao, server_side=True) as tls:
                    tls.settimeout(5)
                    try:
                        tls.recv(4096)
                    except OSError:
                        pass
                    tls.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            except OSError:
                conexao.close()

    threading.Thread(target=atender, daemon=True).start()
    return porta, raizes, ouvinte


def porta_fechada() -> int:
    soquete = socket.socket()
    soquete.bind(("127.0.0.1", 0))
    porta = soquete.getsockname()[1]
    soquete.close()
    return porta


def verificacoes(relatorio: dict) -> dict:
    return {item["chave"]: item for item in relatorio["verificacoes"]}


@pytest.mark.replay
def test_diagnostico_aprova_ambiente_completo(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    porta, raizes, ouvinte = servidor_tls(tmp_path)
    try:
        monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
        monkeypatch.setenv(
            "CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0"
        )
        emissor = carimbar.Emissor.com_replay(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
            str(replay_convenio(tmp_path)),
            None,
            str(raizes),
        )

        relatorio = emissor.diagnosticar()
    finally:
        ouvinte.close()

    assert relatorio["ok"] is True, relatorio
    assert relatorio["empresa"] == CNPJ
    assert relatorio["ambiente"] == "homologacao"
    itens = verificacoes(relatorio)
    assert len(itens) == 7
    for chave in ("cofre", "perfil", "certificado", "ambiente", "convenio", "sefin", "adn"):
        assert itens[chave]["status"] == "ok", (chave, relatorio)
    assert itens["sefin"]["classificacao"] == "ok"
    assert itens["adn"]["classificacao"] == "ok"
    for item in relatorio["verificacoes"]:
        assert isinstance(item["detalhe"], str)
        assert item["classificacao"] in (None, "ok", "certificado_recusado", "renegociacao", "falha_tls", "falha_de_rede")


@pytest.mark.replay
def test_diagnostico_reporta_falhas_independentes(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    porta = porta_fechada()
    monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
    monkeypatch.setenv("CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0")
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_convenio(tmp_path)),
        4102444800,
    )

    relatorio = emissor.diagnosticar()

    assert relatorio["ok"] is False, relatorio
    itens = verificacoes(relatorio)
    assert itens["cofre"]["status"] == "ok"
    assert itens["certificado"]["status"] == "falha"
    assert itens["perfil"]["status"] == "falha"
    assert itens["convenio"]["status"] == "nao_verificado"
    assert itens["ambiente"]["status"] == "ok"
    assert itens["sefin"]["classificacao"] == "falha_de_rede"
    assert itens["adn"]["classificacao"] == "falha_de_rede"

def test_diagnostico_sem_certificado_devolve_relatorio_completo_e_nao_cria_journal(
    tmp_path, monkeypatch
):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    cofre.configurar_empresa(CNPJ, PERFIL_MEI)
    remover_journal(tmp_path)
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
    )

    relatorio = emissor.diagnosticar()

    assert relatorio["ok"] is False, relatorio
    itens = verificacoes(relatorio)
    assert len(itens) == 7
    assert itens["cofre"]["status"] == "ok"
    assert itens["perfil"]["status"] == "ok"
    assert itens["certificado"]["status"] == "falha"
    assert "certificado ausente" in itens["certificado"]["detalhe"]
    assert "certificado não resolvido" in itens["convenio"]["detalhe"]
    assert itens["ambiente"]["status"] == "ok"
    assert not (tmp_path / "journal.db").exists()


def test_diagnostico_certificado_ambiguo_devolve_relatorio_completo_e_nao_cria_journal(
    tmp_path, monkeypatch
):
    cofre = criar_cofre(tmp_path, monkeypatch)
    cofre.importar(CNPJ, "b1", pfx(tmp_path, "b1").read_bytes(), SENHA)
    remover_journal(tmp_path)
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
    )

    relatorio = emissor.diagnosticar()

    assert relatorio["ok"] is False, relatorio
    itens = verificacoes(relatorio)
    assert len(itens) == 7
    assert itens["cofre"]["status"] == "ok"
    assert itens["certificado"]["status"] == "falha"
    assert "ambíguo" in itens["certificado"]["detalhe"]
    assert itens["ambiente"]["status"] == "ok"
    assert not (tmp_path / "journal.db").exists()


def test_diagnostico_falha_de_kek_e_cofre_devolve_relatorio_completo(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    remover_journal(tmp_path)
    monkeypatch.setenv("CARIMBAR_KEK", KEK)
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        None,
    )
    monkeypatch.setenv("CARIMBAR_KEK", "08" * 32)

    relatorio_kek = emissor.diagnosticar()

    assert relatorio_kek["ok"] is False, relatorio_kek
    itens_kek = verificacoes(relatorio_kek)
    assert len(itens_kek) == 7
    assert itens_kek["cofre"]["status"] == "falha"
    assert itens_kek["ambiente"]["status"] == "ok"
    assert not (tmp_path / "journal.db").exists()

    monkeypatch.setenv("CARIMBAR_KEK", KEK)
    for nome in ("cofre.db", "cofre.db-wal", "cofre.db-shm"):
        (tmp_path / nome).unlink(missing_ok=True)
    relatorio_ausente = emissor.diagnosticar()
    itens_ausente = verificacoes(relatorio_ausente)
    assert len(itens_ausente) == 7
    assert itens_ausente["cofre"]["status"] == "falha"
    assert "cofre ausente" in itens_ausente["cofre"]["detalhe"]
    assert itens_ausente["ambiente"]["status"] == "ok"
    assert not (tmp_path / "journal.db").exists()


@pytest.mark.replay
def test_diagnostico_titular_divergente_no_cofre_ponta_a_ponta(tmp_path, monkeypatch):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    cofre.configurar_empresa(CNPJ, PERFIL_MEI)
    cofre._importar_para_diagnostico(
        CNPJ, "a1", pfx(tmp_path, "outro", CNPJ_OUTRO).read_bytes(), SENHA
    )
    remover_journal(tmp_path)
    porta, raizes, ouvinte = servidor_tls(tmp_path)
    try:
        monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
        monkeypatch.setenv(
            "CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0"
        )
        emissor = carimbar.Emissor.com_replay(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
            str(replay_convenio(tmp_path)),
            None,
            str(raizes),
        )
        relatorio = emissor.diagnosticar()
    finally:
        ouvinte.close()

    assert relatorio["ok"] is False, relatorio
    itens = verificacoes(relatorio)
    assert len(itens) == 7
    assert itens["certificado"]["status"] == "falha"
    assert "titular" in itens["certificado"]["detalhe"]
    assert CNPJ_OUTRO in itens["certificado"]["detalhe"]
    assert itens["convenio"]["status"] == "ok"
    assert itens["sefin"]["status"] == "ok"
    assert itens["adn"]["status"] == "ok"
    assert not (tmp_path / "journal.db").exists()


@pytest.mark.replay
def test_diagnostico_certificado_vencido_real_ponta_a_ponta(tmp_path, monkeypatch):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    cofre.configurar_empresa(CNPJ, PERFIL_MEI)
    cofre._importar_para_diagnostico(
        CNPJ, "a1", pfx_expirado(tmp_path).read_bytes(), SENHA
    )
    remover_journal(tmp_path)
    porta, raizes, ouvinte = servidor_tls(tmp_path)
    try:
        monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
        monkeypatch.setenv(
            "CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0"
        )
        emissor = carimbar.Emissor.com_replay(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
            str(replay_convenio(tmp_path)),
            None,
            str(raizes),
        )
        relatorio = emissor.diagnosticar()
    finally:
        ouvinte.close()

    assert relatorio["ok"] is False, relatorio
    itens = verificacoes(relatorio)
    assert len(itens) == 7
    assert itens["certificado"]["status"] == "falha"
    assert "vencido" in itens["certificado"]["detalhe"]
    assert itens["convenio"]["status"] == "ok"
    assert itens["sefin"]["status"] == "ok"
    assert itens["adn"]["status"] == "ok"
    assert not (tmp_path / "journal.db").exists()


SHIM_REDE = r"""
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <unistd.h>

static void registrar(const char *tipo, const char *alvo) {
    const char *caminho = getenv("CARIMBAR_REGISTRO_REDE");
    if (caminho == NULL) {
        return;
    }
    FILE *arquivo = fopen(caminho, "a");
    if (arquivo == NULL) {
        return;
    }
    fprintf(arquivo, "%s %s\n", tipo, alvo);
    fclose(arquivo);
}

int getaddrinfo(const char *node, const char *servico, const struct addrinfo *dicas,
                struct addrinfo **resultado) {
    registrar("recusa-getaddrinfo", node == NULL ? "" : node);
    return EAI_AGAIN;
}

static const char *destino_de(const struct sockaddr *endereco, char *destino, size_t tamanho) {
    if (endereco == NULL || endereco->sa_family != AF_INET) {
        snprintf(destino, tamanho, "sem-endereco");
        return destino;
    }
    const struct sockaddr_in *ipv4 = (const struct sockaddr_in *)endereco;
    if (inet_ntop(AF_INET, &ipv4->sin_addr, destino, tamanho) == NULL) {
        snprintf(destino, tamanho, "ilegivel");
    }
    return destino;
}

int connect(int descritor, const struct sockaddr *endereco, socklen_t tamanho) {
    char destino[64];
    if (strcmp(destino_de(endereco, destino, sizeof(destino)), "127.0.0.1") == 0) {
        return (int)syscall(SYS_connect, descritor, endereco, tamanho);
    }
    char linha[96];
    errno = ECONNREFUSED;
    snprintf(linha, sizeof(linha), "%s errno=%d", destino, errno);
    registrar("recusa-connect", linha);
    return -1;
}
"""

ROTEIRO_DIAGNOSTICO = """
import json
import sys

import carimbar

emissor = carimbar.Emissor(
    sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4], None, sys.argv[5]
)
print(json.dumps(emissor.diagnosticar()))
"""


def test_emissor_sem_replay_ignora_sondas_do_ambiente_no_release(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    raizes = tmp_path / "raizes-ignoradas"
    raizes.mkdir()
    ca_chave = tmp_path / "ignorada-ca.key"
    ca_cert = tmp_path / "ignorada-ca.pem"
    subprocess.run(
        [
            "openssl", "req", "-x509", "-nodes", "-sha256", "-days", "2",
            "-newkey", "rsa:2048", "-keyout", str(ca_chave), "-out", str(ca_cert),
            "-subj", "/CN=CA IGNORADA",
            "-addext", "basicConstraints=critical,CA:TRUE",
        ],
        check=True,
    )
    subprocess.run(
        [
            "openssl", "x509", "-in", str(ca_cert), "-outform", "der",
            "-out", str(raizes / "ca.der"),
        ],
        check=True,
    )
    fonte = tmp_path / "shim-rede.c"
    fonte.write_text(SHIM_REDE)
    biblioteca = tmp_path / "shim-rede.so"
    subprocess.run(
        ["cc", "-shared", "-fPIC", "-O1", "-o", str(biblioteca), str(fonte)],
        check=True,
    )
    registro = tmp_path / "registro-rede.txt"
    roteiro = tmp_path / "roteiro-diagnostico.py"
    roteiro.write_text(ROTEIRO_DIAGNOSTICO)

    ouvinte = socket.socket()
    ouvinte.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ouvinte.bind(("127.0.0.1", 0))
    ouvinte.listen(8)
    ouvinte.settimeout(0.2)
    porta = ouvinte.getsockname()[1]
    aceitos = []
    parar = threading.Event()

    def contar_conexoes():
        while not parar.is_set():
            try:
                conexao, _ = ouvinte.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            aceitos.append(1)
            conexao.close()

    threading.Thread(target=contar_conexoes, daemon=True).start()
    try:
        monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
        monkeypatch.setenv(
            "CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0"
        )
        monkeypatch.setenv("LD_PRELOAD", str(biblioteca))
        monkeypatch.setenv("CARIMBAR_REGISTRO_REDE", str(registro))
        saida = subprocess.run(
            [
                sys.executable, str(roteiro),
                str(tmp_path / "cofre.db"),
                str(tmp_path / "journal.db"),
                CNPJ, KEK, str(raizes),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
    finally:
        parar.set()
        ouvinte.close()

    relatorio = json.loads(saida.stdout)
    itens = verificacoes(relatorio)
    assert len(itens) == 7
    assert aceitos == []
    assert registro.is_file()
    linhas = [linha for linha in registro.read_text().splitlines() if linha.strip()]
    assert linhas
    assert not [linha for linha in linhas if "127.0.0.1" in linha or "localhost" in linha]
    nomes = [
        linha.split(maxsplit=1)[1]
        for linha in linhas
        if linha.startswith("recusa-getaddrinfo ")
    ]
    assert nomes
    assert all(nome.endswith(".nfse.gov.br") for nome in nomes), nomes
    assert [nome for nome in nomes if "sefin" in nome], nomes
    assert [nome for nome in nomes if "adn" in nome], nomes
    conexoes = [linha for linha in linhas if linha.startswith("recusa-connect ")]
    assert all(not linha.endswith(" errno=0") for linha in conexoes), conexoes
    assert itens["sefin"]["classificacao"] == "falha_de_rede"
    assert itens["adn"]["classificacao"] == "falha_de_rede"


@pytest.mark.sem_replay
def test_wheel_de_release_nao_expoe_com_replay():
    assert not hasattr(carimbar.Emissor, "com_replay")
    assert not hasattr(carimbar.Cofre, "_envenenar_mutex")


def test_diagnostico_nao_modifica_journal_existente(tmp_path, monkeypatch):
    cofre = inicializar_cofre(tmp_path, monkeypatch)
    cofre.configurar_empresa(CNPJ, PERFIL_MEI)
    journal = tmp_path / "journal.db"
    antes = journal.read_bytes()
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(journal),
        CNPJ,
        KEK,
    )

    relatorio = emissor.diagnosticar()

    assert len(verificacoes(relatorio)) == 7
    assert journal.read_bytes() == antes


CHAVE_NFE_OUTRA = "35261100000001000136550010000000021123456785"


def protocolo_nfe_xml(chave=None, nprot=None, cstat="110", motivo="Uso Denegado"):
    chave_xml = f"<chNFe>{chave}</chNFe>" if chave is not None else ""
    nprot_xml = f"<nProt>{nprot}</nProt>" if nprot is not None else ""
    return (
        f'<protNFe versao="4.00"><infProt>{chave_xml}{nprot_xml}'
        f'<cStat>{cstat}</cStat><xMotivo>{motivo}</xMotivo></infProt></protNFe>'
    )


def replay_nfe_confirmacao_denegada(diretorio: Path, nprot="135260000000001"):
    protocolo = protocolo_nfe_xml(CHAVE_NFE, nprot, "110", "Uso Denegado")
    corpo = (
        '<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">'
        f'<cStat>104</cStat><xMotivo>Lote processado</xMotivo>{protocolo}</retEnviNFe>'
    )
    caminho = diretorio / "replay-confirmacao.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}
                ]
            }
        )
    )
    return caminho


def replay_nfe_desconhecida(diretorio: Path):
    corpo = (
        '<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">'
        '<cStat>108</cStat><xMotivo>Servico Paralisado Momentaneamente</xMotivo></retEnviNFe>'
    )
    caminho = diretorio / "replay-desconhecida.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "nfeautorizacao4", "status": 200, "corpo": corpo}
                ]
            }
        )
    )
    return caminho


def replay_nfe_consulta(
    diretorio: Path,
    chave_recebida=None,
    nprot=None,
    codigo_externo="302",
    motivo_externo="Uso Denegado: irregularidade fiscal do destinatario",
    codigo_interno="302",
    motivo_interno="Uso Denegado: irregularidade fiscal do destinatario",
):
    protocolo = ""
    if chave_recebida is not None or nprot is not None:
        protocolo = protocolo_nfe_xml(
            chave_recebida, nprot, codigo_interno, motivo_interno
        )
    corpo = (
        '<retConsSitNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">'
        f"<cStat>{codigo_externo}</cStat><xMotivo>{motivo_externo}</xMotivo>"
        f"{protocolo}</retConsSitNFe>"
    )
    caminho = diretorio / "replay-consulta.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "nfeconsultaprotocolo4", "status": 200, "corpo": corpo}
                ]
            }
        )
    )
    return caminho


def emissor_nfe_replay(diretorio: Path, replay: Path) -> carimbar.Emissor:
    return carimbar.Emissor.com_replay(
        str(diretorio / "cofre.db"),
        str(diretorio / "journal.db"),
        CNPJ,
        KEK,
        str(replay),
    )


def conferir_denegada_py(resultado, operacao, chave, protocolo, codigo, motivo):
    assert isinstance(resultado, dict)
    assert set(resultado.keys()) == {
        "estado",
        "operacao",
        "chave",
        "protocolo",
        "codigo",
        "motivo",
        "acao",
    }
    assert resultado["acao"] == "nenhuma"
    assert resultado["estado"] == "denegada"
    assert isinstance(resultado["estado"], str)
    assert resultado["operacao"] == operacao
    assert isinstance(resultado["operacao"], int)
    assert resultado["chave"] == chave
    assert isinstance(resultado["chave"], str)
    if protocolo is None:
        assert resultado["protocolo"] is None
    else:
        assert resultado["protocolo"] == protocolo
        assert isinstance(resultado["protocolo"], str)
    assert resultado["codigo"] == codigo
    assert isinstance(resultado["codigo"], str)
    assert resultado["motivo"] == motivo
    assert isinstance(resultado["motivo"], str)
    assert "erro" not in resultado


@pytest.mark.replay
def test_nfe_denegada_confirmacao_python(tmp_path, monkeypatch):
    for rotulo, nprot in (
        ("com-nprot", "135260000000001"),
        ("sem-nprot", None),
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        criar_cofre(diretorio, monkeypatch)
        replay = replay_nfe_confirmacao_denegada(diretorio, nprot=nprot)
        emissor = emissor_nfe_replay(diretorio, replay)
        resultado = emissor.emitir_nfe(nfe_xml())
        conferir_denegada_py(
            resultado, 1, CHAVE_NFE, nprot, "110", "Uso Denegado"
        )


@pytest.mark.replay
def test_nfe_denegada_leitura_terminal_python(tmp_path, monkeypatch):
    for rotulo, nprot in (
        ("com-nprot", "135260000000001"),
        ("sem-nprot", None),
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        criar_cofre(diretorio, monkeypatch)
        replay = replay_nfe_confirmacao_denegada(diretorio, nprot=nprot)
        emissor = emissor_nfe_replay(diretorio, replay)
        primeira = emissor.emitir_nfe(nfe_xml())
        assert primeira["estado"] == "denegada"
        resultado = emissor.reconciliar_nfe(primeira["operacao"])
        conferir_denegada_py(
            resultado,
            primeira["operacao"],
            CHAVE_NFE,
            nprot,
            "110",
            "Uso Denegado",
        )


@pytest.mark.replay
def test_nfe_denegada_reconciliacao_python(tmp_path, monkeypatch):
    for rotulo, nprot in (
        ("com-nprot", "135260000000001"),
        ("sem-nprot", None),
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        criar_cofre(diretorio, monkeypatch)
        emissor = emissor_nfe_replay(diretorio, replay_nfe_desconhecida(diretorio))
        with pytest.raises(carimbar.ErroTransporteCarimbar):
            emissor.emitir_nfe(nfe_xml())
        assert emissor.estado_operacao(1)["estado"] == "desconhecida"
        replay = replay_nfe_consulta(
            diretorio,
            chave_recebida=CHAVE_NFE,
            nprot=nprot,
            codigo_externo="302",
            codigo_interno="302",
        )
        resultado = emissor_nfe_replay(diretorio, replay).reconciliar_nfe(1)
        conferir_denegada_py(
            resultado,
            1,
            CHAVE_NFE,
            nprot,
            "302",
            "Uso Denegado: irregularidade fiscal do destinatario",
        )


@pytest.mark.replay
def test_nfe_consulta_avulsa_python_separa_chaves_e_nao_altera_journal(
    tmp_path, monkeypatch
):
    for rotulo, nprot in (
        ("com-nprot", "135260000000001"),
        ("sem-nprot", None),
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        criar_cofre(diretorio, monkeypatch)
        replay = replay_nfe_consulta(diretorio, CHAVE_NFE, nprot)
        journal_path = diretorio / "journal.db"
        linhas_antes = operacoes_no_journal(diretorio)
        bytes_antes = journal_path.read_bytes()
        resultado = emissor_nfe_replay(diretorio, replay).consultar_nfe(CHAVE_NFE)
        assert set(resultado.keys()) == {
            "estado",
            "chave_pedida",
            "chave_recebida",
            "protocolo",
            "codigo",
            "motivo",
        }
        assert resultado["estado"] == "denegada"
        assert isinstance(resultado["estado"], str)
        assert resultado["chave_pedida"] == CHAVE_NFE
        assert isinstance(resultado["chave_pedida"], str)
        assert resultado["chave_recebida"] == CHAVE_NFE
        assert isinstance(resultado["chave_recebida"], str)
        if nprot is None:
            assert resultado["protocolo"] is None
        else:
            assert resultado["protocolo"] == nprot
            assert isinstance(resultado["protocolo"], str)
        assert resultado["codigo"] == "302"
        assert isinstance(resultado["codigo"], str)
        assert resultado["motivo"] == "Uso Denegado: irregularidade fiscal do destinatario"
        assert isinstance(resultado["motivo"], str)
        assert "erro" not in resultado
        assert operacoes_no_journal(diretorio) == linhas_antes
        assert journal_path.read_bytes() == bytes_antes


@pytest.mark.replay
def test_nfe_consulta_avulsa_python_nao_combina_chave_com_outra_nota(
    tmp_path, monkeypatch
):
    criar_cofre(tmp_path, monkeypatch)
    numero_outra = "999999999999999"
    motivo_externo = (
        f"Situacao da NF-e {CHAVE_NFE_OUTRA} protocolo {numero_outra}"
    )
    replay = replay_nfe_consulta(
        tmp_path,
        chave_recebida=CHAVE_NFE_OUTRA,
        nprot=numero_outra,
        codigo_externo="100",
        motivo_externo=motivo_externo,
        codigo_interno="100",
        motivo_interno="Autorizado o uso da NF-e",
    )
    journal_path = tmp_path / "journal.db"
    linhas_antes = operacoes_no_journal(tmp_path)
    bytes_antes = journal_path.read_bytes()
    resultado = emissor_nfe_replay(tmp_path, replay).consultar_nfe(CHAVE_NFE)
    assert resultado["estado"] == "desconhecida"
    assert resultado["chave_pedida"] == CHAVE_NFE
    assert resultado["chave_recebida"] == CHAVE_NFE_OUTRA
    assert resultado["protocolo"] is None
    assert resultado["codigo"] == "100"
    assert resultado["motivo"] == "protocolo com chave divergente da operação"
    assert CHAVE_NFE_OUTRA not in resultado["motivo"]
    assert numero_outra not in resultado["motivo"]
    assert "chave" not in resultado
    assert "erro" not in resultado
    assert operacoes_no_journal(tmp_path) == linhas_antes
    assert journal_path.read_bytes() == bytes_antes


@pytest.mark.replay
def test_cofre_com_mutex_envenenado_retorna_erro_cofre(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    cofre._envenenar_mutex()
    perfil = {
        "razao_social": "Empresa Sintetica Python",
        "municipio": "3550308",
        "op_simp_nac": 2,
        "serie_padrao": 1,
    }
    chamadas = [
        lambda: cofre.importar(CNPJ, "a1", pfx(tmp_path, "outro").read_bytes(), SENHA),
        lambda: cofre._importar_para_diagnostico(
            CNPJ, "a1", pfx(tmp_path, "diag").read_bytes(), SENHA
        ),
        lambda: cofre.listar(CNPJ),
        lambda: cofre.configurar_empresa(CNPJ, perfil),
        lambda: cofre.perfil(CNPJ),
        lambda: cofre.remover(CNPJ, "a1"),
        lambda: cofre.rotacionar_dek(CNPJ),
        lambda: cofre.rotacionar_kek("08" * 32),
        lambda: cofre.verificar_auditoria(),
    ]
    for chamada in chamadas:
        with pytest.raises(carimbar.ErroCofre) as erro:
            chamada()
        assert "envenenado" in str(erro.value)
        assert erro.value.codigo == "cofre"


def test_erros_python_tem_codigo_estavel_sem_replay(tmp_path, monkeypatch):
    monkeypatch.delenv("CARIMBAR_KEK", raising=False)
    monkeypatch.delenv("CARIMBAR_COFRE", raising=False)
    monkeypatch.delenv("CARIMBAR_JOURNAL", raising=False)
    ausente = tmp_path / "ausente.db"
    with pytest.raises(carimbar.ErroCofre) as erro:
        carimbar.Cofre(str(ausente))
    assert erro.value.codigo == "cofre"
    assert not ausente.exists()

    cofre = inicializar_cofre(tmp_path, monkeypatch)
    with pytest.raises(carimbar.ErroCofre) as erro:
        carimbar.Cofre(str(tmp_path / "cofre.db"), "08" * 32)
    assert erro.value.codigo == "cofre"

    with pytest.raises(carimbar.ErroValidacao) as erro:
        carimbar.Cofre(str(tmp_path / "cofre.db"), "zz")
    assert erro.value.codigo == "cofre"

    with pytest.raises(carimbar.ErroValidacao) as erro:
        cofre.listar("invalido")
    assert erro.value.codigo == "validacao"

    with pytest.raises(carimbar.ErroCofre) as erro:
        cofre.importar(CNPJ, "x", b"nao e um pfx", SENHA)
    assert erro.value.codigo == "certificado"

    with pytest.raises(carimbar.ErroCofre) as erro:
        cofre.importar(CNPJ, "b1", pfx(tmp_path, "b1").read_bytes(), "senha-errada")
    assert erro.value.codigo == "certificado"

    perfil_invalido = {
        "razao_social": "Empresa Sintetica Codigo",
        "municipio": "355030",
        "op_simp_nac": 2,
        "serie_padrao": 1,
    }
    with pytest.raises(carimbar.ErroCofre) as erro:
        cofre.configurar_empresa(CNPJ, perfil_invalido)
    assert erro.value.codigo == "validacao"

    with pytest.raises(carimbar.ErroValidacao) as erro:
        carimbar.Dinheiro("nao-e-dinheiro")
    assert erro.value.codigo == "validacao"


def test_erro_python_journal_corrompido_tem_codigo_journal(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    journal = tmp_path / "journal.db"
    journal.write_bytes(b"journal corrompido")
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(journal),
        CNPJ,
        KEK,
    )
    with pytest.raises(carimbar.ErroCarimbar) as erro:
        emissor.emitir(dps_xml())
    assert erro.value.codigo == "journal"


@pytest.mark.replay
def test_erros_python_emissao_tem_codigo_estavel(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
        relogio=INSTANTE_FIXO,
    )
    with pytest.raises(carimbar.ErroCarimbar) as erro:
        emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)
    assert erro.value.codigo == "perfil_incompleto"

    configurar_perfil_mei(cofre)
    with pytest.raises(carimbar.ErroValidacao) as erro:
        emissor.emitir(dps_xml_invalida())
    assert erro.value.codigo == "validacao"

    with pytest.raises(carimbar.ErroValidacao) as erro:
        emissor.cancelar(CHAVE_NFSE, "descricao sintetica", motivo=7)
    assert erro.value.codigo == "uso"

    with pytest.raises(carimbar.ErroValidacao) as erro:
        emissor.consultar("chave-invalida")
    assert erro.value.codigo == "validacao"

    primeira = emissor.emitir_pedido({**PEDIDO_EQUIVALENCIA, "valor": "10.00"})
    assert primeira["estado"] == "autorizada"
    with pytest.raises(carimbar.ErroConflito) as erro:
        emissor.emitir_pedido({**PEDIDO_EQUIVALENCIA, "valor": "99.00"})
    assert erro.value.codigo == "conflito"

    monkeypatch.delenv("CARIMBAR_PRODUCAO", raising=False)
    with pytest.raises(carimbar.ErroProducao) as erro:
        emissor.promover_producao("a1", CNPJ)
    assert erro.value.codigo == "producao_bloqueada"

    fiscal_dir = tmp_path / "fiscal"
    fiscal_dir.mkdir()
    cofre_fiscal = criar_cofre(fiscal_dir, monkeypatch)
    configurar_perfil_mei(cofre_fiscal)
    emissor_fiscal = carimbar.Emissor.com_replay(
        str(fiscal_dir / "cofre.db"),
        str(fiscal_dir / "journal.db"),
        CNPJ,
        KEK,
        str(replay_rejeicao_e_autorizacao(fiscal_dir)),
        relogio=INSTANTE_FIXO,
    )
    with pytest.raises(carimbar.ErroFiscal) as erro:
        emissor_fiscal.emitir_pedido(PEDIDO_EQUIVALENCIA)
    assert erro.value.codigo == "fiscal"

    transporte_dir = tmp_path / "transporte"
    transporte_dir.mkdir()
    cofre_transporte = criar_cofre(transporte_dir, monkeypatch)
    configurar_perfil_mei(cofre_transporte)
    replay_http = transporte_dir / "replay-http.json"
    replay_http.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "/nfse", "status": 500, "corpo": "erro"}
                ]
            }
        )
    )
    emissor_transporte = carimbar.Emissor.com_replay(
        str(transporte_dir / "cofre.db"),
        str(transporte_dir / "journal.db"),
        CNPJ,
        KEK,
        str(replay_http),
    )
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        emissor_transporte.emitir(dps_xml())
    assert erro.value.codigo == "transporte"


def _assert_err(esperado, chamada, codigo):
    with pytest.raises(esperado) as erro:
        chamada()
    assert erro.value.codigo == codigo, str(erro.value)


def test_matriz_erros_emissor_por_operacao(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    _assert_err(
        carimbar.ErroValidacao,
        lambda: carimbar.Emissor(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            "invalido",
            KEK,
        ),
        "validacao",
    )
    _assert_err(
        carimbar.ErroCofre,
        lambda: carimbar.Emissor(
            str(tmp_path / "ausente.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
        ),
        "cofre",
    )
    raizes_ausentes = str(tmp_path / "raizes-ausentes")
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        None,
        raizes_ausentes,
    )
    operacoes = [
        ("ambiente", lambda: emissor.ambiente()),
        ("preparar_emissao", lambda: emissor.preparar_emissao(dps_xml())),
        ("preparar_pedido", lambda: emissor.preparar_pedido(PEDIDO_EQUIVALENCIA)),
        ("emitir_pedido", lambda: emissor.emitir_pedido(PEDIDO_EQUIVALENCIA)),
        ("emitir", lambda: emissor.emitir(dps_xml())),
        ("confirmar_emissao", lambda: emissor.confirmar_emissao(1)),
        ("consultar", lambda: emissor.consultar(CHAVE_NFSE)),
        ("cancelar", lambda: emissor.cancelar(CHAVE_NFSE, "descricao sintetica")),
        ("gerar_danfse", lambda: emissor.gerar_danfse(1)),
        ("sincronizar_adn", lambda: emissor.sincronizar_adn(1)),
        ("consultar_convenio", lambda: emissor.consultar_convenio("3550308", True)),
        (
            "consultar_aliquota",
            lambda: emissor.consultar_aliquota("3550308", "010101", "2026-11", True),
        ),
        ("estado_operacao", lambda: emissor.estado_operacao(1)),
    ]
    for rotulo, chamada in operacoes:
        with pytest.raises(carimbar.ErroCarimbar) as erro:
            chamada()
        assert erro.value.codigo == "transporte", (rotulo, str(erro.value))
    relatorio = emissor.diagnosticar()
    assert isinstance(relatorio, dict)
    assert relatorio["empresa"] == CNPJ

    monkeypatch.delenv("CARIMBAR_PRODUCAO", raising=False)
    _assert_err(
        carimbar.ErroProducao,
        lambda: emissor.promover_producao("a1", CNPJ),
        "producao_bloqueada",
    )

    bloqueio = tmp_path / "bloqueio"
    bloqueio.write_text("arquivo")
    emissor_journal = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(bloqueio / "journal.db"),
        CNPJ,
        KEK,
    )
    _assert_err(
        carimbar.ErroCarimbar,
        lambda: emissor_journal.emitir(dps_xml_invalida()),
        "arquivo",
    )
    _assert_err(
        carimbar.ErroCarimbar,
        lambda: emissor_journal.rebaixar_homologacao(),
        "journal",
    )


@pytest.mark.replay
def test_matriz_erros_emissor_nfe_por_operacao(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        None,
        str(tmp_path / "raizes-ausentes"),
    )
    operacoes = [
        ("emitir_nfe", lambda: emissor.emitir_nfe(nfe_xml())),
        (
            "cancelar_nfe",
            lambda: emissor.cancelar_nfe(
                CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste"
            ),
        ),
        (
            "cce_nfe",
            lambda: emissor.cce_nfe(CHAVE_NFE, "Correcao sintetica de teste"),
        ),
        (
            "carta_correcao_nfe",
            lambda: emissor.carta_correcao_nfe(
                CHAVE_NFE, "Correcao sintetica de teste"
            ),
        ),
        (
            "inutilizar_nfe",
            lambda: emissor.inutilizar_nfe(
                "SP", 26, 1, 10, 12, "Inutilizacao sintetica de teste"
            ),
        ),
        ("reconciliar_nfe", lambda: emissor.reconciliar_nfe(1)),
        ("consultar_nfe", lambda: emissor.consultar_nfe(CHAVE_NFE)),
        ("gerar_danfe_nfe", lambda: emissor.gerar_danfe_nfe(1)),
    ]
    for rotulo, chamada in operacoes:
        with pytest.raises(carimbar.ErroCarimbar) as erro:
            chamada()
        assert erro.value.codigo == "transporte", (rotulo, str(erro.value))

    replay_valido = replay_nfse(tmp_path)
    emissor_valido = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_valido),
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: emissor_valido.inutilizar_nfe(
            "XX", 26, 1, 10, 12, "Inutilizacao sintetica de teste"
        ),
        "validacao",
    )


def test_matriz_erros_cofre_por_operacao(tmp_path, monkeypatch):
    assert carimbar.validar_cnpj(CNPJ)
    assert not carimbar.validar_cnpj("invalido")
    assert carimbar.validar_chave_acesso(CHAVE_NFE)
    assert not carimbar.validar_chave_acesso("invalida")
    cofre = criar_cofre(tmp_path, monkeypatch)
    ausente = tmp_path / "ausente.db"
    _assert_err(
        carimbar.ErroCofre,
        lambda: carimbar.Cofre(str(ausente)),
        "cofre",
    )
    _assert_err(
        carimbar.ErroCofre,
        lambda: carimbar.Cofre(str(tmp_path / "cofre.db"), "08" * 32),
        "cofre",
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: carimbar.Cofre(str(tmp_path / "cofre.db"), "zz"),
        "cofre",
    )
    _assert_err(
        carimbar.ErroCofre,
        lambda: cofre.importar(CNPJ, "b1", b"nao e pfx", SENHA),
        "certificado",
    )
    _assert_err(
        carimbar.ErroCofre,
        lambda: cofre._importar_para_diagnostico(CNPJ, "d1", b"nao e pfx", SENHA),
        "certificado",
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: cofre.listar("invalido"),
        "validacao",
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: cofre.configurar_empresa(
            CNPJ, {"razao_social": "Empresa Sintetica"}
        ),
        "validacao",
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: cofre.perfil("invalido"),
        "validacao",
    )
    _assert_err(
        carimbar.ErroCofre,
        lambda: cofre.remover(CNPJ, "nao-existe"),
        "certificado",
    )
    _assert_err(
        carimbar.ErroCofre,
        lambda: cofre.rotacionar_dek(CNPJ_OUTRO),
        "cofre",
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: cofre.rotacionar_kek("zz"),
        "cofre",
    )

    bloqueio = tmp_path / "bloqueio"
    bloqueio.write_text("arquivo")
    _assert_err(
        carimbar.ErroCofre,
        lambda: carimbar.inicializar(
            cofre=str(bloqueio / "cofre.db"),
            journal=str(bloqueio / "journal.db"),
        ),
        "arquivo",
    )
    _assert_err(
        carimbar.ErroValidacao,
        lambda: carimbar.Dinheiro("nao-e-dinheiro"),
        "validacao",
    )

    del cofre
    conexao = sqlite3.connect(tmp_path / "cofre.db")
    try:
        conexao.execute("UPDATE auditoria SET detalhe = 'adulterado' WHERE seq = 1")
        conexao.commit()
    finally:
        conexao.close()
    cofre_reaberto = carimbar.Cofre(str(tmp_path / "cofre.db"), KEK)
    _assert_err(
        carimbar.ErroCofre,
        lambda: cofre_reaberto.verificar_auditoria(),
        "cofre",
    )


def test_erros_bootstrap_preservam_codigo_original(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)

    emissor_raizes = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        None,
        str(tmp_path / "raizes-ausentes"),
    )
    _assert_err(
        carimbar.ErroCarimbar,
        lambda: emissor_raizes.emitir(dps_xml()),
        "transporte",
    )

    bloqueio = tmp_path / "bloqueio"
    bloqueio.write_text("arquivo")
    emissor_caminho = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(bloqueio / "journal.db"),
        CNPJ,
        KEK,
    )
    _assert_err(
        carimbar.ErroCarimbar,
        lambda: emissor_caminho.emitir(dps_xml()),
        "arquivo",
    )

    emissor_kek = carimbar.Emissor(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        None,
    )
    monkeypatch.setenv("CARIMBAR_KEK", "zz")
    _assert_err(
        carimbar.ErroCarimbar,
        lambda: emissor_kek.emitir(dps_xml()),
        "cofre",
    )


@pytest.mark.replay
def test_erro_bootstrap_replay_preserva_codigo_original(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(tmp_path / "replay-ausente.json"),
    )
    _assert_err(
        carimbar.ErroCarimbar,
        lambda: emissor.emitir(dps_xml()),
        "arquivo",
    )


# --- contexto da operação e reconciliação de NFS-e ------------------------

MUNICIPIO = "3550308"
CNPJ_FILIAL = "00000001000217"
CNPJ_RAIZ_DIFERENTE = "00000003000125"
CHAVE_NFSE_RECUPERAVEL = MUNICIPIO + "2" + "2" + CNPJ + "0" * 27
INSTANTE_RECONCILIACAO = INSTANTE_FIXO + 600


def replay(diretorio: Path, nome: str, respostas: list) -> Path:
    caminho = diretorio / nome
    caminho.write_text(json.dumps({"respostas": respostas}))
    return caminho


def replay_vazio(diretorio: Path, nome: str = "replay-vazio.json") -> Path:
    return replay(diretorio, nome, [])


def replay_http_500(diretorio: Path, trecho: str = "/nfse") -> Path:
    return replay(
        diretorio, "replay-500.json", [{"url_contem": trecho, "status": 500, "corpo": "erro"}]
    )


def nfse_recuperavel_xml(dps: str, chave: str = CHAVE_NFSE_RECUPERAVEL) -> str:
    return (
        f'<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
        f'<infNFSe Id="NFS{chave}"><xLocEmi>Sao Paulo</xLocEmi><nNFSe>123</nNFSe>'
        f'<dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe>'
        f'<emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome></emit>'
        f"{dps}</infNFSe></NFSe>"
    )


def replay_reconciliacao_nfse(
    diretorio: Path,
    dps_preparada: str,
    id_dps: str = ID_DPS,
    chave: str = CHAVE_NFSE_RECUPERAVEL,
) -> Path:
    consulta_dps = json.dumps({"idDps": id_dps, "chaveAcesso": chave})
    consulta_nfse = json.dumps(
        {"chaveAcesso": chave, "nfseXmlGZipB64": gzip_b64(nfse_recuperavel_xml(dps_preparada, chave))}
    )
    return replay(
        diretorio,
        "replay-reconciliacao-nfse.json",
        [
            {"url_contem": "/dps/", "status": 200, "corpo": consulta_dps},
            {"url_contem": "/nfse/", "status": 200, "corpo": consulta_nfse},
        ],
    )


def evento_cancelamento_xml(chave: str = CHAVE_NFSE) -> str:
    return (
        f'<evento xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
        f'<infEvento Id="EVT{chave}101101001"><verAplic>teste</verAplic>'
        f"<ambGer>2</ambGer><nSeqEvento>1</nSeqEvento>"
        f"<dhProc>2026-11-08T11:00:01-03:00</dhProc><nDFSe>1</nDFSe>"
        f'<pedRegEvento versao="1.01"><infPedReg Id="PRE{chave}101101">'
        f"<tpAmb>2</tpAmb><verAplic>carimbar-0.1.0</verAplic>"
        f"<dhEvento>2026-11-08T11:00:00-03:00</dhEvento>"
        f"<CNPJAutor>{CNPJ}</CNPJAutor><chNFSe>{chave}</chNFSe>"
        f"<e101101><xDesc>Cancelamento de NFS-e</xDesc><cMotivo>1</cMotivo>"
        f"<xMotivo>Cancelamento sintetico de teste</xMotivo></e101101>"
        f"</infPedReg></pedRegEvento></infEvento></evento>"
    )


def replay_registro_cancelamento(diretorio: Path) -> Path:
    corpo = json.dumps({"eventoXmlGZipB64": gzip_b64(evento_cancelamento_xml())})
    return replay(
        diretorio, "replay-cancelamento.json", [{"url_contem": "/nfse/", "status": 200, "corpo": corpo}]
    )


def replay_inutilizacao_duplicada(
    diretorio: Path, cstat: int = 563, identidade: bool = True
) -> Path:
    campos = (
        f"<CNPJ>{CNPJ}</CNPJ><serie>1</serie><nNFIni>10</nNFIni><nNFFin>12</nNFFin>"
        if identidade
        else ""
    )
    corpo = (
        '<retInutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut>'
        f"<cStat>{cstat}</cStat><xMotivo>Duplicidade de Inutilizacao</xMotivo>"
        f"{campos}</infInut></retInutNFe>"
    )
    return replay(
        diretorio,
        "replay-inutilizacao-duplicada.json",
        [{"url_contem": "nfeinutilizacao4", "status": 200, "corpo": corpo}],
    )


def replay_consulta_cancelamento(diretorio: Path) -> Path:
    corpo = json.dumps({"eventoXmlGZipB64": evento_cancelamento_xml()})
    return replay(
        diretorio,
        "replay-consulta-cancelamento.json",
        [{"url_contem": "/eventos/", "status": 200, "corpo": corpo}],
    )


def emissor_nfse(diretorio: Path, replay_path: Path, relogio=INSTANTE_FIXO) -> carimbar.Emissor:
    return carimbar.Emissor.com_replay(
        str(diretorio / "cofre.db"),
        str(diretorio / "journal.db"),
        CNPJ,
        KEK,
        str(replay_path),
        relogio,
    )


def conferir_atributos(erro, operacao=None, estado=None, chave=None, acao=None):
    assert erro.value.operacao == operacao, str(erro.value)
    assert erro.value.estado == estado, str(erro.value)
    assert erro.value.chave == chave, str(erro.value)
    assert erro.value.acao == acao, str(erro.value)


@pytest.mark.replay
def test_reconciliar_nfse_emissao_pendente_recuperada(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    pendente = emissor_nfse(tmp_path, replay_http_500(tmp_path))
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        pendente.emitir(dps_xml())
    conferir_atributos(erro, 1, "desconhecida", None, "reconciliar")

    antes = operacoes_no_journal(tmp_path)[0]
    assert antes["estado"] == "desconhecida"

    reconciliador = emissor_nfse(
        tmp_path,
        replay_reconciliacao_nfse(tmp_path, antes["xml_preparado"]),
        INSTANTE_RECONCILIACAO,
    )
    resultado = reconciliador.reconciliar_nfse(1)

    assert resultado["operacao"] == 1
    assert resultado["estado"] == "autorizada"
    assert resultado["chave"] == CHAVE_NFSE_RECUPERAVEL
    assert resultado["acao"] == "nenhuma"
    assert resultado["xml_nfse"]
    depois = operacoes_no_journal(tmp_path)[0]
    assert depois["estado"] == "autorizada"
    assert depois["chave_nfse"] == CHAVE_NFSE_RECUPERAVEL
    assert depois["xml_enviado"] == antes["xml_enviado"]


@pytest.mark.replay
def test_reconciliar_nfse_emissao_pendente_continua_pendente(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    pendente = emissor_nfse(tmp_path, replay_http_500(tmp_path))
    with pytest.raises(carimbar.ErroTransporteCarimbar):
        pendente.emitir(dps_xml())
    antes = operacoes_no_journal(tmp_path)[0]

    outra_dps = ID_DPS[:-1] + "2"
    reconciliador = emissor_nfse(
        tmp_path,
        replay_reconciliacao_nfse(tmp_path, antes["xml_preparado"], id_dps=outra_dps),
        INSTANTE_RECONCILIACAO,
    )
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        reconciliador.reconciliar_nfse(1)
    conferir_atributos(erro, 1, "desconhecida", None, "reconciliar")

    depois = operacoes_no_journal(tmp_path)[0]
    assert depois["estado"] == "desconhecida"
    assert depois["chave_nfse"] is None
    assert depois["xml_enviado"] == antes["xml_enviado"]


@pytest.mark.replay
def test_reconciliar_nfse_estado_terminal_nao_consulta(tmp_path, monkeypatch):
    autorizada_dir = tmp_path / "autorizada"
    autorizada_dir.mkdir()
    criar_cofre(autorizada_dir, monkeypatch)
    emissor_nfse(autorizada_dir, replay_nfse(autorizada_dir)).emitir(dps_xml())
    resultado = emissor_nfse(autorizada_dir, replay_vazio(autorizada_dir)).reconciliar_nfse(1)
    assert resultado["estado"] == "autorizada"
    assert resultado["chave"] == CHAVE_NFSE
    assert resultado["acao"] == "nenhuma"

    rejeitada_dir = tmp_path / "rejeitada"
    rejeitada_dir.mkdir()
    criar_cofre(rejeitada_dir, monkeypatch)
    with pytest.raises(carimbar.ErroFiscal):
        emissor_nfse(
            rejeitada_dir, replay_rejeicao_e_autorizacao(rejeitada_dir)
        ).emitir(dps_xml())
    with pytest.raises(carimbar.ErroFiscal) as rejeitada:
        emissor_nfse(
            rejeitada_dir, replay_vazio(rejeitada_dir)
        ).reconciliar_nfse(1)
    conferir_atributos(rejeitada, 1, "rejeitada", None, "corrigir")
    assert rejeitada.value.codigo == "fiscal"

    cancelada_dir = tmp_path / "cancelada"
    cancelada_dir.mkdir()
    criar_cofre(cancelada_dir, monkeypatch)
    emissor_nfse(cancelada_dir, replay_nfse(cancelada_dir)).emitir(dps_xml())
    cancelado = emissor_nfse(
        cancelada_dir, replay_registro_cancelamento(cancelada_dir)
    ).cancelar(CHAVE_NFSE, "Cancelamento sintetico de teste", 1)
    assert cancelado["estado"] == "cancelada"
    resultado_cancelada = emissor_nfse(
        cancelada_dir, replay_vazio(cancelada_dir)
    ).reconciliar_nfse(1)
    assert resultado_cancelada["estado"] == "cancelada"
    assert resultado_cancelada["chave"] == CHAVE_NFSE
    assert resultado_cancelada["acao"] == "nenhuma"
    assert resultado_cancelada["xml_evento"]


@pytest.mark.replay
def test_reconciliar_nfse_cancelamento_pendente_e_registrado(tmp_path, monkeypatch):
    pendente_dir = tmp_path / "pendente"
    pendente_dir.mkdir()
    criar_cofre(pendente_dir, monkeypatch)
    emissor_nfse(pendente_dir, replay_nfse(pendente_dir)).emitir(dps_xml())
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        emissor_nfse(
            pendente_dir, replay_http_500(pendente_dir)
        ).cancelar(CHAVE_NFSE, "Cancelamento sintetico de teste", 1)
    conferir_atributos(erro, 2, "desconhecida", CHAVE_NFSE, "reconciliar")
    assert emissor_nfse(pendente_dir, replay_vazio(pendente_dir)).estado_operacao(2)[
        "tipo"
    ] == "nfse:cancelar"

    reconciliado = emissor_nfse(
        pendente_dir, replay_consulta_cancelamento(pendente_dir), INSTANTE_RECONCILIACAO
    ).reconciliar_nfse(2)
    assert reconciliado["estado"] == "cancelada"
    assert reconciliado["chave"] == CHAVE_NFSE
    assert reconciliado["acao"] == "nenhuma"
    assert reconciliado["xml_evento"] == evento_cancelamento_xml()

    registrado_dir = tmp_path / "registrado"
    registrado_dir.mkdir()
    criar_cofre(registrado_dir, monkeypatch)
    emissor_nfse(registrado_dir, replay_nfse(registrado_dir)).emitir(dps_xml())
    registrado = emissor_nfse(
        registrado_dir, replay_registro_cancelamento(registrado_dir)
    ).cancelar(CHAVE_NFSE, "Cancelamento sintetico de teste", 1)
    assert registrado["estado"] == "cancelada"
    repetido = emissor_nfse(
        registrado_dir, replay_vazio(registrado_dir)
    ).reconciliar_nfse(registrado["operacao"])
    assert repetido["estado"] == "cancelada"
    assert repetido["chave"] == CHAVE_NFSE
    assert repetido["acao"] == "nenhuma"


@pytest.mark.replay
def test_reconciliar_nfse_recusa_operacao_sem_contexto(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = emissor_nfse(tmp_path, replay_vazio(tmp_path))
    preparada = emissor.preparar_emissao(dps_xml())
    journal = tmp_path / "journal.db"
    bytes_antes = journal.read_bytes()

    with pytest.raises(carimbar.ErroValidacao) as nao_encontrada:
        emissor.reconciliar_nfse(999)
    conferir_sem_contexto(nao_encontrada, "validacao")
    with pytest.raises(carimbar.ErroValidacao) as ausente:
        emissor.estado_operacao(999)
    conferir_sem_contexto(ausente, "validacao")
    assert journal.read_bytes() == bytes_antes

    with pytest.raises(carimbar.ErroValidacao) as adiantada:
        emissor.reconciliar_nfse(preparada["operacao"])
    assert adiantada.value.operacao == preparada["operacao"]
    assert adiantada.value.estado == "preparada"
    assert adiantada.value.chave is None
    assert adiantada.value.acao == "confirmar"
    assert adiantada.value.codigo == "conflito"
    assert journal.read_bytes() == bytes_antes

    estado_preparada = emissor.estado_operacao(preparada["operacao"])
    assert estado_preparada["operacao"] == preparada["operacao"]
    assert estado_preparada["estado"] == "preparada"
    assert estado_preparada["tipo"] == "nfse:emitir"
    assert estado_preparada["chave"] is None
    assert estado_preparada["acao"] == "confirmar"
    assert estado_preparada["erro"] is None

    cofre.importar(CNPJ_OUTRO, "outro", pfx(tmp_path, "outro", CNPJ_OUTRO).read_bytes(), SENHA)
    emissor_outro = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ_OUTRO,
        KEK,
        str(replay_vazio(tmp_path, "replay-vazio-outro.json")),
    )
    alheia = emissor_outro.preparar_emissao(
        dps_xml(cnpj=CNPJ_OUTRO, id_dps=ID_DPS.replace(CNPJ, CNPJ_OUTRO))
    )
    assert emissor_outro.estado_operacao(alheia["operacao"])["estado"] == "preparada"

    bytes_da_outra_empresa = journal.read_bytes()
    for chamada in (
        lambda: emissor.reconciliar_nfse(alheia["operacao"]),
        lambda: emissor.estado_operacao(alheia["operacao"]),
        lambda: emissor.gerar_danfse(alheia["operacao"]),
    ):
        with pytest.raises(carimbar.ErroValidacao) as cruzada:
            chamada()
        conferir_sem_contexto(cruzada, "validacao")
        assert journal.read_bytes() == bytes_da_outra_empresa

    monkeypatch.setenv("CARIMBAR_PRODUCAO", "1")
    emissor.promover_producao("a1", CNPJ)
    bytes_em_producao = journal.read_bytes()
    for chamada in (
        lambda: emissor.reconciliar_nfse(preparada["operacao"]),
        lambda: emissor.estado_operacao(preparada["operacao"]),
    ):
        with pytest.raises(carimbar.ErroValidacao) as ambiente:
            chamada()
        conferir_sem_contexto(ambiente, "validacao")
        assert journal.read_bytes() == bytes_em_producao


@pytest.mark.replay
def test_timeout_nfse_devolve_contexto_e_reconcilia_mesmo_id(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)

    pedido_dir = tmp_path / "pedido"
    pedido_dir.mkdir()
    cofre_pedido = criar_cofre(pedido_dir, monkeypatch)
    configurar_perfil_mei(cofre_pedido)
    pedido = emissor_nfse(pedido_dir, replay_http_500(pedido_dir))
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro_pedido:
        pedido.emitir_pedido(PEDIDO_EQUIVALENCIA)
    conferir_atributos(erro_pedido, 1, "desconhecida", None, "reconciliar")

    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro_confirmacao:
        emissor_nfse(tmp_path, replay_http_500(tmp_path, "/nfse")).emitir(dps_xml())
    assert erro_confirmacao.value.operacao == 1
    assert erro_confirmacao.value.acao == "reconciliar"

    with pytest.raises(carimbar.ErroTransporteCarimbar) as retomada:
        emissor_nfse(
            tmp_path, replay_vazio(tmp_path), INSTANTE_RECONCILIACAO
        ).confirmar_emissao(erro_confirmacao.value.operacao)
    assert retomada.value.operacao == erro_confirmacao.value.operacao
    assert retomada.value.acao == "reconciliar"


@pytest.mark.replay
def test_nfe_429_e_656_nao_repetem_a_transmissao(tmp_path, monkeypatch):
    for rotulo, resposta, esperado in (
        ("429", {"url_contem": "nfeautorizacao4", "status": 429, "corpo": "{}"}, "429"),
        (
            "656",
            {
                "url_contem": "nfeautorizacao4",
                "status": 200,
                "corpo": '<retEnviNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00">'
                "<cStat>656</cStat><xMotivo>Consumo Indevido</xMotivo></retEnviNFe>",
            },
            "656",
        ),
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        criar_cofre(diretorio, monkeypatch)
        caminho = replay(
            diretorio,
            "replay-unico.json",
            [
                resposta,
                {"url_contem": "nfeautorizacao4", "status": 200, "corpo": "corpo-nao-usado"},
            ],
        )
        emissor = carimbar.Emissor.com_replay(
            str(diretorio / "cofre.db"),
            str(diretorio / "journal.db"),
            CNPJ,
            KEK,
            str(caminho),
        )
        with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
            emissor.emitir_nfe(nfe_xml())
        assert esperado in str(erro.value), (rotulo, str(erro.value))
        assert erro.value.operacao == 1, rotulo
        assert erro.value.estado == "desconhecida", rotulo
        assert erro.value.acao == "reconciliar", rotulo
        assert erro.value.chave == CHAVE_NFE, rotulo
        assert emissor.estado_operacao(1)["estado"] == "desconhecida", rotulo
        linhas = operacoes_no_journal(diretorio)
        assert len(linhas) == 1, rotulo
        assert linhas[0]["xml_enviado"], rotulo


CENARIOS_EVENTO_NFE = (
    (
        "cancelar",
        "recepcaoevento",
        lambda emissor: emissor.cancelar_nfe(
            CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste", 1, True
        ),
        lambda diretorio: replay_evento_nfe(diretorio, cstat=135),
        "cancelada",
        CHAVE_NFE,
    ),
    (
        "cce",
        "recepcaoevento",
        lambda emissor: emissor.cce_nfe(
            CHAVE_NFE, "Correcao sintetica de teste", 1, True
        ),
        lambda diretorio: replay_evento_nfe(
            diretorio, cstat=135, tp_evento="110110"
        ),
        "autorizada",
        CHAVE_NFE,
    ),
    (
        "inutilizar",
        "nfeinutilizacao4",
        lambda emissor: emissor.inutilizar_nfe(
            "SP", 26, 1, 10, 12, "Inutilizacao sintetica de teste", True
        ),
        replay_inutilizacao_nfe,
        "autorizada",
        None,
    ),
)


@pytest.mark.replay
def test_reconciliar_nfe_producao_exige_trava_e_confirmacao(tmp_path, monkeypatch):
    for rotulo, trecho, chamada, replay_ok, estado_resultado, chave in (
        CENARIOS_EVENTO_NFE
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        cofre = criar_cofre(diretorio, monkeypatch)
        configurar_perfil_mei(cofre)
        monkeypatch.setenv("CARIMBAR_PRODUCAO", "1")
        produtor = carimbar.Emissor.com_replay(
            str(diretorio / "cofre.db"),
            str(diretorio / "journal.db"),
            CNPJ,
            KEK,
            str(replay_http_500(diretorio, trecho)),
        )
        produtor.promover_producao("a1", CNPJ)
        with pytest.raises(carimbar.ErroTransporteCarimbar) as pendente:
            chamada(produtor)
        assert pendente.value.operacao == 1, rotulo
        assert pendente.value.estado == "desconhecida", rotulo
        assert pendente.value.acao == "reconciliar", rotulo
        assert pendente.value.chave == chave, rotulo
        linhas = operacoes_no_journal(diretorio)
        assert len(linhas) == 1, rotulo
        assert linhas[0]["estado"] == "desconhecida", rotulo

        for trava, confirmar, transmite in (
            ("0", False, False),
            ("0", True, False),
            ("1", False, False),
            ("1", True, True),
        ):
            monkeypatch.setenv("CARIMBAR_PRODUCAO", trava)
            antes = operacoes_no_journal(diretorio)
            emissor = carimbar.Emissor.com_replay(
                str(diretorio / "cofre.db"),
                str(diretorio / "journal.db"),
                CNPJ,
                KEK,
                str(
                    replay_ok(diretorio)
                    if transmite
                    else replay_vazio(diretorio, "replay-vazio-producao.json")
                ),
            )
            if transmite:
                resultado = emissor.reconciliar_nfe(1, confirmar_producao=True)
                assert resultado["operacao"] == 1, rotulo
                assert resultado["estado"] == estado_resultado, rotulo
                assert resultado["chave"] == chave, rotulo
                assert resultado["acao"] == "nenhuma", rotulo
                assert operacoes_no_journal(diretorio)[0]["estado"] == "autorizada"
            else:
                with pytest.raises(carimbar.ErroProducao) as erro:
                    emissor.reconciliar_nfe(1, confirmar_producao=confirmar)
                assert erro.value.codigo == "producao_bloqueada", rotulo
                assert erro.value.operacao == 1, rotulo
                assert erro.value.estado == "desconhecida", rotulo
                assert erro.value.acao == "reconciliar", rotulo
                assert erro.value.chave == chave, rotulo
                assert operacoes_no_journal(diretorio) == antes


def emissor_de_evento_pendente(
    diretorio: Path, monkeypatch, trecho: str
) -> carimbar.Emissor:
    cofre = criar_cofre(diretorio, monkeypatch)
    configurar_perfil_mei(cofre)
    return carimbar.Emissor.com_replay(
        str(diretorio / "cofre.db"),
        str(diretorio / "journal.db"),
        CNPJ,
        KEK,
        str(replay_http_500(diretorio, trecho)),
    )


@pytest.mark.replay
def test_reconciliar_nfe_cancelamento_573_conclui_sem_protocolo(tmp_path, monkeypatch):
    pendente = emissor_de_evento_pendente(tmp_path, monkeypatch, "recepcaoevento")
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        pendente.cancelar_nfe(
            CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste", 1
        )
    conferir_atributos(erro, 1, "desconhecida", CHAVE_NFE, "reconciliar")
    linhas = operacoes_no_journal(tmp_path)
    assert len(linhas) == 1
    assert linhas[0]["estado"] == "desconhecida"

    caminho = replay_evento_nfe(tmp_path, cstat=573)
    resultado = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(caminho),
    ).reconciliar_nfe(linhas[0]["id"])
    assert resultado["operacao"] == linhas[0]["id"]
    assert resultado["estado"] == "cancelada"
    assert resultado["protocolo"] is None
    assert resultado["comprovante_disponivel"] is False
    assert resultado["chave"] == CHAVE_NFE
    assert resultado["acao"] == "nenhuma"
    assert operacoes_no_journal(tmp_path)[0]["estado"] == "autorizada"
    assert operacoes_no_journal(tmp_path)[0]["protocolo"] is None


@pytest.mark.replay
def test_reconciliar_nfe_cce_573_sem_comprovante(tmp_path, monkeypatch):
    pendente = emissor_de_evento_pendente(tmp_path, monkeypatch, "recepcaoevento")
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        pendente.cce_nfe(CHAVE_NFE, "Correcao sintetica de teste", seq_evento=3)
    conferir_atributos(erro, 1, "desconhecida", CHAVE_NFE, "reconciliar")

    caminho = replay_evento_nfe(
        tmp_path, cstat=573, tp_evento="110110", n_seq_evento=3
    )
    resultado = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(caminho),
    ).reconciliar_nfe(1)
    assert resultado["operacao"] == 1
    assert resultado["estado"] == "autorizada"
    assert resultado["codigo"] == 573
    assert resultado["protocolo"] is None
    assert resultado["comprovante_disponivel"] is False
    assert resultado["xml"] == ""
    assert resultado["chave"] == CHAVE_NFE
    assert operacoes_no_journal(tmp_path)[0]["estado"] == "autorizada"


@pytest.mark.replay
def test_reconciliar_nfe_inutilizacao_563_com_identidade(tmp_path, monkeypatch):
    pendente = emissor_de_evento_pendente(tmp_path, monkeypatch, "nfeinutilizacao4")
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        pendente.inutilizar_nfe("SP", 26, 1, 10, 12, "Inutilizacao sintetica de teste")
    conferir_atributos(erro, 1, "desconhecida", None, "reconciliar")

    caminho = replay_inutilizacao_duplicada(tmp_path, cstat=563, identidade=True)
    resultado = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(caminho),
    ).reconciliar_nfe(1)
    assert resultado["operacao"] == 1
    assert resultado["estado"] == "autorizada"
    assert resultado["codigo"] == 563
    assert resultado["protocolo"] is None
    assert resultado["comprovante_disponivel"] is False
    assert resultado["xml"] == ""
    assert resultado["chave"] is None
    assert operacoes_no_journal(tmp_path)[0]["estado"] == "autorizada"


@pytest.mark.replay
def test_reconciliar_nfe_inutilizacao_563_sem_identidade_continua_pendente(
    tmp_path, monkeypatch
):
    pendente = emissor_de_evento_pendente(tmp_path, monkeypatch, "nfeinutilizacao4")
    with pytest.raises(carimbar.ErroTransporteCarimbar):
        pendente.inutilizar_nfe("SP", 26, 1, 10, 12, "Inutilizacao sintetica de teste")

    caminho = replay_inutilizacao_duplicada(tmp_path, cstat=563, identidade=False)
    with pytest.raises(carimbar.ErroTransporteCarimbar) as duplicidade:
        carimbar.Emissor.com_replay(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
            str(caminho),
        ).reconciliar_nfe(1)
    assert "563" in str(duplicidade.value)
    conferir_atributos(duplicidade, 1, "desconhecida", None, "reconciliar")
    assert operacoes_no_journal(tmp_path)[0]["estado"] == "desconhecida"


def conferir_sem_contexto(erro, codigo):
    assert erro.value.operacao is None, str(erro.value)
    assert erro.value.estado is None, str(erro.value)
    assert erro.value.chave is None, str(erro.value)
    assert erro.value.acao is None, str(erro.value)
    assert erro.value.codigo == codigo, str(erro.value)


@pytest.mark.replay
def test_operacao_de_nfe_recusada_pelas_operacoes_de_nfse(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_http_500(tmp_path, "recepcaoevento")),
    )
    with pytest.raises(carimbar.ErroTransporteCarimbar):
        emissor.cancelar_nfe(
            CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste", 1
        )
    linha = operacoes_no_journal(tmp_path)[0]
    assert emissor.estado_operacao(linha["id"])["tipo"] == "nfe:cancelar"

    for chamada in (
        lambda: emissor.reconciliar_nfse(linha["id"]),
        lambda: emissor.confirmar_emissao(linha["id"]),
        lambda: emissor.gerar_danfse(linha["id"]),
    ):
        with pytest.raises(carimbar.ErroValidacao) as alheia:
            chamada()
        conferir_sem_contexto(alheia, "validacao")


@pytest.mark.replay
def test_operacao_de_nfse_recusada_pela_reconciliacao_de_nfe(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_vazio(tmp_path)),
    )
    preparada = emissor.preparar_emissao(dps_xml())
    assert preparada["estado"] == "preparada"
    for confirmar in (False, True):
        with pytest.raises(carimbar.ErroValidacao) as alheia:
            emissor.reconciliar_nfe(preparada["operacao"], confirmar_producao=confirmar)
        conferir_sem_contexto(alheia, "validacao")

    monkeypatch.setenv("CARIMBAR_PRODUCAO", "1")
    emissor.promover_producao("a1", CNPJ)
    producao = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_vazio(tmp_path, "replay-vazio-producao.json")),
    )
    preparada_producao = producao.preparar_emissao(
        dps_xml().replace("<tpAmb>2</tpAmb>", "<tpAmb>1</tpAmb>")
    )
    assert preparada_producao["estado"] == "preparada"
    with pytest.raises(carimbar.ErroValidacao) as sem_confirmacao:
        producao.reconciliar_nfe(preparada_producao["operacao"], confirmar_producao=False)
    conferir_sem_contexto(sem_confirmacao, "validacao")


@pytest.mark.replay
def test_emitir_nfe_sem_resposta_reconcilia_o_mesmo_id(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    pendente = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_http_500(tmp_path, "nfeautorizacao4")),
    )
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        pendente.emitir_nfe(nfe_xml())
    conferir_atributos(erro, 1, "desconhecida", CHAVE_NFE, "reconciliar")
    linhas = operacoes_no_journal(tmp_path)
    assert len(linhas) == 1
    assert linhas[0]["estado"] == "desconhecida"

    caminho = replay_nfe_consulta(
        tmp_path,
        chave_recebida=CHAVE_NFE,
        nprot="135260000000001",
        codigo_externo="100",
        motivo_externo="Autorizado o uso da NF-e",
        codigo_interno="100",
        motivo_interno="Autorizado o uso da NF-e",
    )
    resultado = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(caminho),
    ).reconciliar_nfe(linhas[0]["id"])
    assert resultado["operacao"] == linhas[0]["id"]
    assert resultado["estado"] == "autorizada"
    assert resultado["chave"] == CHAVE_NFE
    assert resultado["acao"] == "nenhuma"
    depois = operacoes_no_journal(tmp_path)
    assert len(depois) == 1
    assert depois[0]["estado"] == "autorizada"
    assert depois[0]["protocolo"] == "135260000000001"


@pytest.mark.replay
def test_emissao_preparada_confirma_e_repete_o_mesmo_id(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    preparador = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_vazio(tmp_path)),
    )
    preparada = preparador.preparar_emissao(dps_xml())
    assert preparada["estado"] == "preparada"
    assert preparada["acao"] == "confirmar"
    assert preparada["chave"] is None

    confirmado = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
    ).confirmar_emissao(preparada["operacao"])
    assert confirmado["operacao"] == preparada["operacao"]
    assert confirmado["estado"] == "autorizada"
    assert confirmado["chave"] == CHAVE_NFSE

    repetido = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
    ).emitir(dps_xml())
    assert repetido["operacao"] == preparada["operacao"]
    assert repetido["estado"] == "autorizada"
    assert len(operacoes_no_journal(tmp_path)) == 1

    falha_dir = tmp_path / "falha"
    falha_dir.mkdir()
    cofre_falha = criar_cofre(falha_dir, monkeypatch)
    configurar_perfil_mei(cofre_falha)
    falho = carimbar.Emissor.com_replay(
        str(falha_dir / "cofre.db"),
        str(falha_dir / "journal.db"),
        CNPJ,
        KEK,
        str(replay_vazio(falha_dir)),
    )
    preparada_falha = falho.preparar_emissao(dps_xml())
    with pytest.raises(carimbar.ErroTransporteCarimbar) as erro:
        falho.confirmar_emissao(preparada_falha["operacao"])
    conferir_atributos(
        erro, preparada_falha["operacao"], "falha_antes_envio", None, "confirmar"
    )
    retomado = carimbar.Emissor.com_replay(
        str(falha_dir / "cofre.db"),
        str(falha_dir / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(falha_dir)),
    ).emitir(dps_xml())
    assert retomado["operacao"] == preparada_falha["operacao"]
    assert retomado["estado"] == "autorizada"
    assert len(operacoes_no_journal(falha_dir)) == 1


@pytest.mark.replay
def test_gerar_danfse_com_xml_ilegivel_devolve_recuperar(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emitido = carimbar.Emissor.com_replay(
        str(tmp_path / "cofre.db"),
        str(tmp_path / "journal.db"),
        CNPJ,
        KEK,
        str(replay_nfse(tmp_path)),
    ).emitir(dps_xml())
    assert emitido["estado"] == "autorizada"
    operacao = emitido["operacao"]

    conexao = sqlite3.connect(tmp_path / "journal.db")
    try:
        conexao.execute(
            "UPDATE operacoes SET xml_retorno = ?1 WHERE id = ?2",
            ("<NFSe>ilegivel", operacao),
        )
        conexao.commit()
    finally:
        conexao.close()

    with pytest.raises(carimbar.ErroCarimbar) as erro:
        carimbar.Emissor.com_replay(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
            str(replay_vazio(tmp_path, "replay-vazio-danfse.json")),
        ).gerar_danfse(operacao)
    assert erro.value.operacao == operacao
    assert erro.value.estado == "autorizada"
    assert erro.value.chave == CHAVE_NFSE
    assert erro.value.acao == "recuperar"


@pytest.mark.replay
def test_certificado_da_matriz_emite_pela_filial_e_vice_versa(tmp_path, monkeypatch):
    for rotulo, empresa, dono_do_certificado, nome in (
        ("matriz-pela-filial", CNPJ_FILIAL, CNPJ, "matriz"),
        ("filial-pela-matriz", CNPJ, CNPJ_FILIAL, "filial"),
    ):
        diretorio = tmp_path / rotulo
        diretorio.mkdir()
        cofre = inicializar_cofre(diretorio, monkeypatch)
        cofre.importar(
            empresa,
            nome,
            pfx(diretorio, nome, dono_do_certificado).read_bytes(),
            SENHA,
        )
        assert [item["id"] for item in cofre.listar(empresa)] == [nome]
        cofre.configurar_empresa(empresa, {**PERFIL_MEI, "serie_padrao": 1})

        emissor = carimbar.Emissor.com_replay(
            str(diretorio / "cofre.db"),
            str(diretorio / "journal.db"),
            empresa,
            KEK,
            str(replay_nfse(diretorio)),
            INSTANTE_FIXO,
        )
        preparada = emissor.preparar_emissao(
            dps_xml(cnpj=empresa, id_dps=ID_DPS.replace(CNPJ, empresa))
        )
        assert preparada["estado"] == "preparada", rotulo
        linhas = operacoes_no_journal(diretorio)
        assert len(linhas) == 1, rotulo
        assert linhas[0]["empresa"] == empresa, rotulo
        assert f"<CNPJ>{dono_do_certificado}</CNPJ>" not in linhas[0]["xml_preparado"]
        assert f"<CNPJ>{empresa}</CNPJ>" in linhas[0]["xml_preparado"], rotulo

        emitida = emissor.emitir(dps_xml(cnpj=empresa, id_dps=ID_DPS.replace(CNPJ, empresa)))
        assert emitida["estado"] == "autorizada", rotulo
        assert emitida["operacao"] == preparada["operacao"], rotulo
        assert len(operacoes_no_journal(diretorio)) == 1, rotulo

    raiz_dir = tmp_path / "raiz"
    raiz_dir.mkdir()
    cofre_raiz = inicializar_cofre(raiz_dir, monkeypatch)
    cofre_raiz.configurar_empresa(CNPJ_RAIZ_DIFERENTE, {**PERFIL_MEI, "serie_padrao": 1})
    with pytest.raises(carimbar.ErroCofre) as recusado:
        cofre_raiz.importar(
            CNPJ_RAIZ_DIFERENTE, "matriz", pfx(raiz_dir, "matriz").read_bytes(), SENHA
        )
    assert recusado.value.codigo == "certificado"


def test_diagnostico_com_ambiente_ilegivel_nao_faz_requisicao(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    emissor_preparo = carimbar.Emissor(
        str(tmp_path / "cofre.db"), str(tmp_path / "journal.db"), CNPJ, KEK
    )
    emissor_preparo.preparar_emissao(dps_xml())
    conexao = sqlite3.connect(tmp_path / "journal.db")
    try:
        conexao.execute("ALTER TABLE empresas RENAME COLUMN ambiente TO ambiente_ilegivel")
        conexao.commit()
    finally:
        conexao.close()

    ouvinte = socket.socket()
    ouvinte.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ouvinte.bind(("127.0.0.1", 0))
    ouvinte.listen(8)
    ouvinte.settimeout(0.2)
    porta = ouvinte.getsockname()[1]
    aceitos = []
    parar = threading.Event()

    def contar():
        while not parar.is_set():
            try:
                conexao_aceita, _ = ouvinte.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            aceitos.append(1)
            conexao_aceita.close()

    threading.Thread(target=contar, daemon=True).start()
    try:
        monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
        monkeypatch.setenv("CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0")
        relatorio = carimbar.Emissor(
            str(tmp_path / "cofre.db"), str(tmp_path / "journal.db"), CNPJ, KEK
        ).diagnosticar()
    finally:
        parar.set()
        ouvinte.close()

    itens = verificacoes(relatorio)
    assert len(itens) == 7
    assert relatorio["ambiente"] == "indeterminado"
    assert aceitos == []
    assert itens["ambiente"]["status"] == "falha"
    assert "indeterminado" in itens["ambiente"]["detalhe"]
    for chave in ("convenio", "sefin", "adn"):
        assert itens[chave]["status"] == "nao_verificado", (chave, itens[chave])
        assert "indeterminado" in itens[chave]["detalhe"], (chave, itens[chave])



def gatilho_quebra_empresas(diretorio: Path) -> None:
    conexao = sqlite3.connect(diretorio / "journal.db")
    try:
        conexao.execute(
            "CREATE TRIGGER quebra_empresas AFTER UPDATE OF estado ON operacoes "
            "WHEN NEW.estado IN ('autorizada', 'rejeitada', 'desconhecida', 'cancelada') "
            "BEGIN UPDATE empresas SET cnpj = cnpj || '-ilegivel'; END"
        )
        conexao.commit()
    finally:
        conexao.close()


def reabrir_empresas(diretorio: Path) -> None:
    conexao = sqlite3.connect(diretorio / "journal.db")
    try:
        conexao.execute("DROP TRIGGER quebra_empresas")
        conexao.execute("UPDATE empresas SET cnpj = ?1", (CNPJ,))
        conexao.commit()
    finally:
        conexao.close()


@pytest.mark.replay
def test_falha_de_leitura_depois_da_confirmacao_preserva_resultado_e_id(
    tmp_path, monkeypatch
):
    rejeicao_dir = tmp_path / "rejeicao"
    rejeicao_dir.mkdir()
    criar_cofre(rejeicao_dir, monkeypatch)
    gatilho_quebra_empresas(rejeicao_dir)
    with pytest.raises(carimbar.ErroFiscal) as rejeitada:
        emissor_nfse(
            rejeicao_dir, replay_rejeicao_e_autorizacao(rejeicao_dir)
        ).emitir(dps_xml())
    conferir_atributos(rejeitada, 1, None, None, None)
    assert operacoes_no_journal(rejeicao_dir)[0]["estado"] == "rejeitada"

    pendente_dir = tmp_path / "pendente"
    pendente_dir.mkdir()
    criar_cofre(pendente_dir, monkeypatch)
    gatilho_quebra_empresas(pendente_dir)
    with pytest.raises(carimbar.ErroTransporteCarimbar) as pendente:
        emissor_nfse(pendente_dir, replay_http_500(pendente_dir)).emitir(dps_xml())
    conferir_atributos(pendente, 1, None, None, None)
    assert operacoes_no_journal(pendente_dir)[0]["estado"] == "desconhecida"

    emissao_dir = tmp_path / "emissao"
    emissao_dir.mkdir()
    criar_cofre(emissao_dir, monkeypatch)
    gatilho_quebra_empresas(emissao_dir)
    autorizada_nfse = emissor_nfse(emissao_dir, replay_nfse(emissao_dir)).emitir(
        dps_xml()
    )
    assert autorizada_nfse["operacao"] == 1
    assert autorizada_nfse["estado"] == "autorizada"
    assert autorizada_nfse["chave"] == CHAVE_NFSE
    assert autorizada_nfse["acao"] is None
    assert operacoes_no_journal(emissao_dir)[0]["estado"] == "autorizada"

    reabrir_empresas(emissao_dir)
    recuperada = emissor_nfse(
        emissao_dir, replay_vazio(emissao_dir, "replay-vazio-emissao.json")
    ).reconciliar_nfse(1)
    assert recuperada["operacao"] == 1
    assert recuperada["estado"] == "autorizada"
    assert recuperada["chave"] == CHAVE_NFSE
    assert recuperada["acao"] == "nenhuma"
    assert len(operacoes_no_journal(emissao_dir)) == 1

    nfe_autorizada_dir = tmp_path / "nfe-autorizada"
    nfe_autorizada_dir.mkdir()
    criar_cofre(nfe_autorizada_dir, monkeypatch)
    gatilho_quebra_empresas(nfe_autorizada_dir)
    autorizada_nfe = emissor_nfe_replay(
        nfe_autorizada_dir, replay_nfe(nfe_autorizada_dir)
    ).emitir_nfe(nfe_xml())
    assert autorizada_nfe["operacao"] == 1
    assert autorizada_nfe["estado"] == "autorizada"
    assert autorizada_nfe["chave"] == CHAVE_NFE
    assert autorizada_nfe["acao"] is None
    assert operacoes_no_journal(nfe_autorizada_dir)[0]["estado"] == "autorizada"

    cancelamento_dir = tmp_path / "cancelamento"
    cancelamento_dir.mkdir()
    criar_cofre(cancelamento_dir, monkeypatch)
    emitida = emissor_nfse(cancelamento_dir, replay_nfse(cancelamento_dir)).emitir(
        dps_xml()
    )
    assert emitida["estado"] == "autorizada"
    gatilho_quebra_empresas(cancelamento_dir)
    cancelado = emissor_nfse(
        cancelamento_dir, replay_registro_cancelamento(cancelamento_dir)
    ).cancelar(CHAVE_NFSE, "Cancelamento sintetico de teste", 1)
    assert cancelado["estado"] == "cancelada"
    assert cancelado["operacao"] == emitida["operacao"] + 1
    assert cancelado["acao"] is None
    assert cancelado["chave"] is None
    assert cancelado["xml_evento"]

    nfe_dir = tmp_path / "nfe"
    nfe_dir.mkdir()
    criar_cofre(nfe_dir, monkeypatch)
    gatilho_quebra_empresas(nfe_dir)
    cancelada_nfe = emissor_nfe_replay(
        nfe_dir, replay_evento_nfe(nfe_dir, cstat=135)
    ).cancelar_nfe(CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste")
    assert cancelada_nfe["estado"] == "cancelada"
    assert cancelada_nfe["operacao"] == 1
    assert cancelada_nfe["acao"] is None
    assert cancelada_nfe["chave"] is None
    assert cancelada_nfe["comprovante_disponivel"] is True

    nfe_pendente_dir = tmp_path / "nfe-pendente"
    nfe_pendente_dir.mkdir()
    criar_cofre(nfe_pendente_dir, monkeypatch)
    gatilho_quebra_empresas(nfe_pendente_dir)
    with pytest.raises(carimbar.ErroTransporteCarimbar) as nfe_pendente:
        emissor_nfe_replay(
            nfe_pendente_dir, replay_http_500(nfe_pendente_dir, "recepcaoevento")
        ).cancelar_nfe(CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste")
    conferir_atributos(nfe_pendente, 1, None, None, None)


@pytest.mark.replay
def test_estado_operacao_de_evento_com_xml_ilegivel_mantem_estado_e_acao(
    tmp_path, monkeypatch
):
    criar_cofre(tmp_path, monkeypatch)
    resultado = emissor_nfe_replay(
        tmp_path, replay_evento_nfe(tmp_path, cstat=135)
    ).cancelar_nfe(CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste")
    assert resultado["estado"] == "cancelada"
    conexao = sqlite3.connect(tmp_path / "journal.db")
    try:
        conexao.execute(
            "UPDATE operacoes SET xml_preparado = ?1 WHERE id = ?2",
            ("<evento>ilegivel", resultado["operacao"]),
        )
        conexao.commit()
    finally:
        conexao.close()

    estado = emissor_nfe_replay(
        tmp_path, replay_vazio(tmp_path, "replay-vazio-estado.json")
    ).estado_operacao(resultado["operacao"])
    assert estado["operacao"] == resultado["operacao"]
    assert estado["tipo"] == "nfe:cancelar"
    assert estado["estado"] == "autorizada"
    assert estado["acao"] == "nenhuma"
    assert estado["chave"] is None


@pytest.mark.replay
def test_confirmar_emissao_recusa_id_de_nfe_em_producao_sem_confirmacao(
    tmp_path, monkeypatch
):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    monkeypatch.setenv("CARIMBAR_PRODUCAO", "1")
    emissor = emissor_nfe_replay(tmp_path, replay_http_500(tmp_path, "recepcaoevento"))
    emissor.promover_producao("a1", CNPJ)
    with pytest.raises(carimbar.ErroTransporteCarimbar):
        emissor.cancelar_nfe(
            CHAVE_NFE, "135260000000001", "Cancelamento sintetico de teste", 1, True
        )
    operacao = operacoes_no_journal(tmp_path)[0]["id"]

    with pytest.raises(carimbar.ErroValidacao) as recusada:
        emissor.confirmar_emissao(operacao)
    conferir_sem_contexto(recusada, "validacao")


def test_consulta_por_id_nao_cadastra_empresa_desconhecida(tmp_path, monkeypatch):
    criar_cofre(tmp_path, monkeypatch)
    journal = tmp_path / "journal.db"
    emissor = carimbar.Emissor(
        str(tmp_path / "cofre.db"), str(journal), CNPJ, KEK
    )
    antes = journal.read_bytes()
    for chamada in (
        lambda: emissor.gerar_danfse(1),
        lambda: emissor.gerar_danfe_nfe(1),
        lambda: emissor.reconciliar_nfe(1),
    ):
        with pytest.raises(carimbar.ErroValidacao) as recusada:
            chamada()
        conferir_sem_contexto(recusada, "validacao")
        assert journal.read_bytes() == antes


def test_cofre_valido_ate_iso8601_e_acesso_concorrente(tmp_path, monkeypatch):
    cofre = criar_cofre(tmp_path, monkeypatch)
    metas = cofre.listar(CNPJ)
    assert len(metas) == 1
    assert "T" in metas[0]["valido_ate"]
    assert metas[0]["valido_ate"].endswith("+00:00")
    assert "SystemTime" not in metas[0]["valido_ate"]

    erros = []

    def trabalhador():
        try:
            assert len(cofre.listar(CNPJ)) == 1
            cofre.verificar_auditoria()
        except Exception as exc:
            erros.append(exc)

    threads = [threading.Thread(target=trabalhador) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not erros


def test_selecoes_do_ci_tem_casos(tmp_path):
    raiz = Path(__file__).resolve().parent
    for selecao in ("not replay", "sem_replay", "not sem_replay"):
        saida = subprocess.run(
            [sys.executable, "-m", "pytest", str(raiz), "--collect-only", "-q", "-m", selecao],
            capture_output=True,
            text=True,
            check=True,
        )
        casos = [linha for linha in saida.stdout.splitlines() if "::" in linha]
        assert casos, (selecao, saida.stdout, saida.stderr)


def test_diagnostico_com_journal_corrompido_reporta_ambiente_indeterminado(
    tmp_path, monkeypatch
):
    cofre = criar_cofre(tmp_path, monkeypatch)
    configurar_perfil_mei(cofre)
    (tmp_path / "journal.db").write_bytes(b"nao-e-sqlite-valido")

    ouvinte = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    ouvinte.bind(("127.0.0.1", 0))
    ouvinte.listen(1)
    ouvinte.settimeout(0.05)
    porta = ouvinte.getsockname()[1]
    aceitos = []
    parar = threading.Event()

    def contar():
        while not parar.is_set():
            try:
                conexao_aceita, _ = ouvinte.accept()
            except socket.timeout:
                continue
            except OSError:
                return
            aceitos.append(1)
            conexao_aceita.close()

    threading.Thread(target=contar, daemon=True).start()
    try:
        monkeypatch.setenv("CARIMBAR_SONDA_SEFIN", f"https://127.0.0.1:{porta}/nfse")
        monkeypatch.setenv(
            "CARIMBAR_SONDA_ADN", f"https://127.0.0.1:{porta}/contribuintes/DFe/0"
        )
        relatorio = carimbar.Emissor(
            str(tmp_path / "cofre.db"), str(tmp_path / "journal.db"), CNPJ, KEK
        ).diagnosticar()
    finally:
        parar.set()
        ouvinte.close()

    itens = verificacoes(relatorio)
    assert relatorio["ok"] is False
    assert relatorio["ambiente"] == "indeterminado"
    assert aceitos == []
    assert itens["ambiente"]["status"] == "falha"
    assert "indeterminado" in itens["ambiente"]["detalhe"]
    for chave in ("convenio", "sefin", "adn"):
        assert itens[chave]["status"] == "nao_verificado", (chave, itens[chave])


@pytest.mark.replay
def test_reconciliar_nfe_producao_dispensa_confirmacao_em_emissao_e_evento_terminal(
    tmp_path, monkeypatch
):
    # 1. Emissão de NF-e em produção só consulta: dispensa confirmar_producao=True
    dir_emissao = tmp_path / "emissao"
    dir_emissao.mkdir()
    cofre = criar_cofre(dir_emissao, monkeypatch)
    configurar_perfil_mei(cofre)
    monkeypatch.setenv("CARIMBAR_PRODUCAO", "1")
    produtor = carimbar.Emissor.com_replay(
        str(dir_emissao / "cofre.db"),
        str(dir_emissao / "journal.db"),
        CNPJ,
        KEK,
        str(replay_http_500(dir_emissao, "nfeautorizacao4")),
    )
    produtor.promover_producao("a1", CNPJ)
    with pytest.raises(carimbar.ErroTransporteCarimbar):
        produtor.emitir_nfe(
            nfe_xml().replace("<tpAmb>2</tpAmb>", "<tpAmb>1</tpAmb>"),
            confirmar_producao=True,
        )
    replay_consulta = replay_nfe_consulta(
        dir_emissao,
        chave_recebida=CHAVE_NFE,
        nprot="135260000000009",
        codigo_externo="100",
        motivo_externo="Autorizado o uso da NF-e",
        codigo_interno="100",
        motivo_interno="Autorizado o uso da NF-e",
    )
    reconciliado = carimbar.Emissor.com_replay(
        str(dir_emissao / "cofre.db"),
        str(dir_emissao / "journal.db"),
        CNPJ,
        KEK,
        str(replay_consulta),
    ).reconciliar_nfe(1, confirmar_producao=False)
    assert reconciliado["estado"] == "autorizada"

    # 2. Evento de NF-e já autorizado em produção só lê o journal: dispensa confirmar_producao=True
    rotulo, _trecho, chamada, replay_ok, estado_resultado, _chave = CENARIOS_EVENTO_NFE[0]
    dir_evento = tmp_path / f"evento-{rotulo}"
    dir_evento.mkdir()
    cofre_ev = criar_cofre(dir_evento, monkeypatch)
    configurar_perfil_mei(cofre_ev)
    emissor_ev = carimbar.Emissor.com_replay(
        str(dir_evento / "cofre.db"),
        str(dir_evento / "journal.db"),
        CNPJ,
        KEK,
        str(replay_ok(dir_evento)),
    )
    emissor_ev.promover_producao("a1", CNPJ)
    chamada(emissor_ev)
    terminal = carimbar.Emissor.com_replay(
        str(dir_evento / "cofre.db"),
        str(dir_evento / "journal.db"),
        CNPJ,
        KEK,
        str(replay_vazio(dir_evento, "replay-vazio-terminal.json")),
    ).reconciliar_nfe(1, confirmar_producao=False)
    assert terminal["estado"] == estado_resultado
