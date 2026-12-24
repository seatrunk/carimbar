"""Testes pytest sobre o wheel instalado, com backend replay local."""

import base64
import gzip
import json
import socket
import sqlite3
import ssl
import subprocess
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
ID_DPS = "DPS355030810000000100013600001000000000000001"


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


def dps_xml() -> str:
    return (
        f'<DPS xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
        f'<infDPS Id="{ID_DPS}"><tpAmb>2</tpAmb>'
        f'<dhEmi>2026-11-08T10:00:00-03:00</dhEmi><verAplic>carimbar-0.0.2</verAplic>'
        f'<serie>1</serie><nDPS>1</nDPS><dCompet>2026-11-08</dCompet><tpEmit>1</tpEmit>'
        f'<finNFSe>0</finNFSe><cLocEmi>3550308</cLocEmi>'
        f'<prest><CNPJ>{CNPJ}</CNPJ><xNome>Empresa Sintetica</xNome>'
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
    diretorio: Path, status: int = 200, cstat: int = 135, tp_evento: str = "110111"
) -> Path:
    protocolo = "<nProt>135260000000001</nProt>" if cstat in (135, 136, 155) else ""
    corpo = (
        f'<retEnvEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00">'
        f'<idLote>1</idLote><cStat>128</cStat><xMotivo>Lote de evento processado</xMotivo>'
        f'<retEvento versao="1.00"><infEvento><cStat>{cstat}</cStat>'
        f'<xMotivo>Motivo {cstat}</xMotivo><chNFe>{CHAVE_NFE}</chNFe>'
        f'<tpEvento>{tp_evento}</tpEvento>{protocolo}</infEvento></retEvento></retEnvEvento>'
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
    '<infDPS Id="DPS355030810000000100013600001000000000000001">'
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
        emissor = carimbar.Emissor(
            str(tmp_path / "cofre.db"),
            str(tmp_path / "journal.db"),
            CNPJ,
            KEK,
            None,
            str(raizes),
        )
        relatorio = emissor.diagnosticar()
    finally:
        parar.set()
        ouvinte.close()

    assert len(verificacoes(relatorio)) == 7
    assert aceitos == []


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
    }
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
