import base64
import gzip
import json
import os
import re
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import threading
from pathlib import Path

import pytest

SENHA = "senha-sintetica-123"
KEK = "07" * 32
CNPJ = "00000001000136"
CHAVE_NFSE = "355030" + CNPJ + "0" * 30
ID_DPS = "DPS355030810000000100013600001000000000000001"
CHAVE_RECUPERACAO = "3550308" + "2" + "1" + CNPJ + "0" * 27
RAIZ = Path(__file__).resolve().parents[3]
REJEICOES = RAIZ / "docs" / "rejeicoes.md"
JOURNAL_CLI = "journal.db"
JOURNAL_PYTHON = "carimbar-journal.db"
PADRAO_BLOCO = re.compile(
    r"<!-- bloco:([a-z0-9:-]+) -->\s*```[A-Za-z0-9_-]*\n(.*?)\n```",
    re.S,
)

pytestmark = pytest.mark.skipif(
    os.environ.get("CARIMBAR_E2E_INSTALACAO") != "1"
    or not os.environ.get("CARIMBAR_BIN"),
    reason="executa no job de instalacao com binario e wheel do mesmo commit",
)


def executar_openssl(args, env=None):
    resultado = subprocess.run(
        ["openssl", *args],
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )
    assert resultado.returncode == 0, resultado.stderr


def gerar_pfx(diretorio, nome):
    diretorio.mkdir(parents=True, exist_ok=True)
    chave = diretorio / f"{nome}-chave.pem"
    cert = diretorio / f"{nome}-cert.pem"
    pfx = diretorio / f"{nome}.p12"
    executar_openssl(
        [
            "req",
            "-x509",
            "-nodes",
            "-sha256",
            "-days",
            "3650",
            "-newkey",
            "rsa:2048",
            "-keyout",
            str(chave),
            "-out",
            str(cert),
            "-subj",
            "/CN=EMPRESA SINTETICA INSTALACAO",
            "-addext",
            f"subjectAltName=otherName:2.16.76.1.3.3;UTF8:{CNPJ}",
        ]
    )
    env = os.environ.copy()
    env["CARIMBAR_SENHA_TESTE"] = SENHA
    executar_openssl(
        [
            "pkcs12",
            "-export",
            "-in",
            str(cert),
            "-inkey",
            str(chave),
            "-out",
            str(pfx),
            "-passout",
            "env:CARIMBAR_SENHA_TESTE",
        ],
        env=env,
    )
    return pfx, cert, chave


def servidor_tls(diretorio):
    diretorio.mkdir(parents=True, exist_ok=True)
    ca_chave = diretorio / "ca.key"
    ca_cert = diretorio / "ca.pem"
    servidor_chave = diretorio / "srv.key"
    servidor_pedido = diretorio / "srv.csr"
    servidor_cert = diretorio / "srv.pem"
    extensoes = diretorio / "srv.ext"
    executar_openssl(
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(ca_chave),
        ]
    )
    executar_openssl(
        [
            "req",
            "-x509",
            "-new",
            "-key",
            str(ca_chave),
            "-out",
            str(ca_cert),
            "-days",
            "2",
            "-sha256",
            "-subj",
            "/CN=CA SINTETICA INSTALACAO",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ]
    )
    extensoes.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=IP:127.0.0.1,DNS:localhost\n",
        encoding="utf-8",
    )
    executar_openssl(
        [
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
            "-out",
            str(servidor_chave),
        ]
    )
    executar_openssl(
        [
            "req",
            "-new",
            "-key",
            str(servidor_chave),
            "-out",
            str(servidor_pedido),
            "-subj",
            "/CN=localhost",
        ]
    )
    executar_openssl(
        [
            "x509",
            "-req",
            "-in",
            str(servidor_pedido),
            "-CA",
            str(ca_cert),
            "-CAkey",
            str(ca_chave),
            "-CAcreateserial",
            "-days",
            "2",
            "-sha256",
            "-extfile",
            str(extensoes),
            "-out",
            str(servidor_cert),
        ]
    )
    raizes = diretorio / "raizes"
    raizes.mkdir(exist_ok=True)
    executar_openssl(
        [
            "x509",
            "-in",
            str(ca_cert),
            "-outform",
            "der",
            "-out",
            str(raizes / "ca.der"),
        ]
    )
    contexto = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    contexto.load_cert_chain(str(servidor_cert), str(servidor_chave))
    ouvinte = socket.socket()
    ouvinte.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    ouvinte.bind(("127.0.0.1", 0))
    ouvinte.listen(16)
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
                    tls.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                    )
            except OSError:
                try:
                    conexao.close()
                except OSError:
                    pass

    threading.Thread(target=atender, daemon=True).start()
    return porta, raizes, ouvinte


def nfse_xml():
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


def criar_replay(diretorio):
    convenio = json.dumps(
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
    nfse = json.dumps(
        {
            "idDps": ID_DPS,
            "chaveAcesso": CHAVE_NFSE,
            "nfseXmlGZipB64": base64.b64encode(
                gzip.compress(nfse_xml().encode("utf-8"))
            ).decode("ascii"),
            "dataHoraProcessamento": "2026-11-09T10:00:00-03:00",
            "alertas": [],
        }
    )
    caminho = diretorio / "replay.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "convenio", "status": 200, "corpo": convenio},
                    {"url_contem": "/nfse", "status": 201, "corpo": nfse},
                ]
            }
        ),
        encoding="utf-8",
    )
    return caminho


def extrair_blocos_de(caminho):
    texto = caminho.read_text(encoding="utf-8")
    blocos = {}
    for nome, corpo in PADRAO_BLOCO.findall(texto):
        assert nome not in blocos, f"bloco duplicado em {caminho.name}: {nome}"
        blocos[nome] = corpo
    return blocos


def extrair_blocos():
    return extrair_blocos_de(RAIZ / "INSTALL.md")


def selecionar_blocos(blocos, interface, cenario):
    nomes = [
        f"{interface}:init-importar",
        f"{interface}:configurar-{cenario}",
        f"{interface}:diagnostico",
        f"{interface}:pedido-emitir",
    ]
    for nome in nomes:
        assert nome in blocos, f"bloco {nome} ausente em INSTALL.md"
    return [blocos[nome] for nome in nomes]


RUNNER_PYTHON = (
    "import contextlib\n"
    "import io\n"
    "import json\n"
    "import os\n"
    "import sys\n"
    "import carimbar\n"
    "_real = carimbar.Emissor\n"
    "def _emissor(*args, **kwargs):\n"
    "    cofre = kwargs.pop('cofre', args[0] if len(args) > 0 else None)\n"
    "    journal = kwargs.pop('journal', args[1] if len(args) > 1 else None)\n"
    "    empresa = kwargs.pop('empresa', args[2] if len(args) > 2 else None)\n"
    "    kek = kwargs.pop('kek_hex', args[3] if len(args) > 3 else None)\n"
    "    raizes = kwargs.pop('raizes', None) or os.environ.get('CARIMBAR_E2E_RAIZES')\n"
    "    relogio = os.environ.get('CARIMBAR_E2E_RELOGIO')\n"
    "    return _real.com_replay(\n"
    "        cofre,\n"
    "        journal,\n"
    "        empresa,\n"
    "        kek,\n"
    "        os.environ['CARIMBAR_E2E_REPLAY'],\n"
    "        int(relogio) if relogio else None,\n"
    "        raizes,\n"
    "    )\n"
    "carimbar.Emissor = _emissor\n"
    "with open(sys.argv[1], encoding='utf-8') as arquivo:\n"
    "    codigos = json.load(arquivo)\n"
    "espaco = {'__name__': '__main__'}\n"
    "for indice, codigo in enumerate(codigos):\n"
    "    saida = io.StringIO()\n"
    "    with contextlib.redirect_stdout(saida):\n"
    "        exec(compile(codigo, f'bloco {indice}', 'exec'), espaco)\n"
    "    sys.stdout.write(json.dumps({'indice': indice, 'saida': saida.getvalue()}) + '\\n')\n"
    "    sys.stdout.flush()\n"
)


def executar_blocos_python(diretorio, env, codigos):
    runner = diretorio / "runner.py"
    runner.write_text(RUNNER_PYTHON, encoding="utf-8")
    blocos_json = diretorio / "blocos.json"
    blocos_json.write_text(json.dumps(codigos), encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(runner), str(blocos_json)],
        cwd=diretorio,
        env=env,
        text=True,
        capture_output=True,
        timeout=300,
        check=False,
    )


def saidas_dos_blocos(resultado):
    saidas = []
    for linha in resultado.stdout.splitlines():
        if not linha.strip():
            continue
        saidas.append(json.loads(linha)["saida"])
    return saidas


def ambiente_base(diretorio, porta, raizes, replay):
    env = os.environ.copy()
    env.update(
        {
            "CARIMBAR_KEK": KEK,
            "CARIMBAR_SENHA_PFX": SENHA,
            "CARIMBAR_PRODUCAO": "0",
            "CARIMBAR_COFRE": str(diretorio / "cofre.db"),
            "CARIMBAR_JOURNAL": str(diretorio / "journal.db"),
            "CARIMBAR_RAIZES": str(raizes),
            "CARIMBAR_SONDA_SEFIN": f"https://127.0.0.1:{porta}/nfse",
            "CARIMBAR_SONDA_ADN": f"https://127.0.0.1:{porta}/contribuintes/DFe/0",
            "CARIMBAR_E2E_REPLAY": str(replay),
            "CARIMBAR_E2E_BIN_REAL": str(Path(os.environ["CARIMBAR_BIN"]).resolve()),
            "CARIMBAR_E2E_RAIZES": str(raizes),
            "XDG_DATA_HOME": str(diretorio / "xdg"),
            "HOME": str(diretorio / "home"),
        }
    )
    for variavel in ("CARIMBAR_CERTIFICADO", "CARIMBAR_REPLAY", "CARIMBAR_RELOGIO"):
        env.pop(variavel, None)
    return env


def verificar_sem_segredo(saidas, material):
    texto = "\n".join(saidas)
    pfx, cert, chave = material
    proibidos = [
        SENHA,
        KEK,
        "-----BEGIN",
        "PRIVATE KEY",
        base64.b64encode(pfx.read_bytes()).decode("ascii"),
    ]
    for arquivo in (cert, chave):
        conteudo = arquivo.read_text(encoding="utf-8")
        for linha in conteudo.splitlines():
            if linha and not linha.startswith("-----"):
                proibidos.append(linha)
    for proibido in proibidos:
        assert proibido not in texto, "saida contem senha, KEK ou material de certificado"


def verificar_diagnostico_cli(relatorio):
    assert relatorio["ok"] is True, relatorio
    assert relatorio["empresa"] == CNPJ
    itens = {item["chave"]: item for item in relatorio["verificacoes"]}
    for chave in ("cofre", "perfil", "certificado"):
        assert itens[chave]["status"] == "ok", (chave, relatorio)
    for item in relatorio["verificacoes"]:
        assert "acao" in item, item
        assert "pergunta" in item, item
        assert "dados_necessarios" in item, item


def verificar_diagnostico_python(relatorio):
    assert relatorio["ok"] is True, relatorio
    assert relatorio["empresa"] == CNPJ
    itens = {item["chave"]: item for item in relatorio["verificacoes"]}
    for chave in ("cofre", "perfil", "certificado"):
        assert itens[chave]["status"] == "ok", (chave, relatorio)


def executar_cli(cenario, blocos, diretorio, material, porta, raizes, replay):
    diretorio.mkdir(parents=True)
    shutil.copyfile(material[0], diretorio / "a1.p12")
    shim = diretorio / "shim"
    shim.mkdir()
    executavel = shim / "carimbar"
    executavel.write_text(
        '#!/usr/bin/env bash\n'
        'exec "$CARIMBAR_E2E_BIN_REAL" --replay "$CARIMBAR_E2E_REPLAY" "$@"\n',
        encoding="utf-8",
    )
    executavel.chmod(0o755)
    env = ambiente_base(diretorio, porta, raizes, replay)
    env["PATH"] = f"{shim}{os.pathsep}{env.get('PATH', '')}"
    codigos = selecionar_blocos(blocos, "cli", cenario)
    if cenario == "mei":
        assert "--op-simp-nac 2" in codigos[1]
    else:
        assert "--op-simp-nac 3" in codigos[1]
        assert "--p-tot-trib-sn 5.00" in codigos[1]
    saidas = []
    resultados = []
    for indice, codigo in enumerate(codigos):
        resultado = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", codigo],
            cwd=diretorio,
            env=env,
            text=True,
            capture_output=True,
            timeout=180,
            check=False,
        )
        assert resultado.returncode == 0, (
            f"bloco cli {indice} falhou: stdout={resultado.stdout} stderr={resultado.stderr}"
        )
        resultados.append((resultado.stdout, resultado.stderr))
        saidas.extend([resultado.stdout, resultado.stderr])
    assert "a1-principal" in resultados[0][0] + resultados[0][1]
    relatorio = json.loads(resultados[2][0])
    verificar_diagnostico_cli(relatorio)
    emissao = json.loads(resultados[3][0])
    assert emissao["estado"] == "autorizada", emissao
    assert emissao["chave"] == CHAVE_NFSE, emissao
    assert emissao["id_venda"] == "venda-0001", emissao
    assert (diretorio / "nfse.xml").is_file()
    assert (diretorio / "danfse.pdf").read_bytes().startswith(b"%PDF")
    verificar_sem_segredo(saidas, material)


def executar_python(cenario, blocos, diretorio, material, porta, raizes, replay):
    diretorio.mkdir(parents=True)
    shutil.copyfile(material[0], diretorio / "a1.p12")
    env = ambiente_base(diretorio, porta, raizes, replay)
    codigos = selecionar_blocos(blocos, "python", cenario)
    if cenario == "mei":
        assert '"op_simp_nac": 2' in codigos[1]
    else:
        assert '"op_simp_nac": 3' in codigos[1]
        assert '"p_tot_trib_sn": "5.00"' in codigos[1]
    resultado = executar_blocos_python(diretorio, env, codigos)
    assert resultado.returncode == 0, (
        f"blocos python falharam: stdout={resultado.stdout} stderr={resultado.stderr}"
    )
    saidas_blocos = saidas_dos_blocos(resultado)
    assert len(saidas_blocos) == len(codigos), resultado.stdout
    relatorio = json.loads(saidas_blocos[2])
    verificar_diagnostico_python(relatorio)
    emissao = json.loads(saidas_blocos[3])
    assert emissao["estado"] == "autorizada", emissao
    assert emissao["chave"] == CHAVE_NFSE, emissao
    assert emissao["id_venda"] == "venda-0001", emissao
    assert (diretorio / "danfse.pdf").read_bytes().startswith(b"%PDF")
    saidas = [resultado.stdout, resultado.stderr, *saidas_blocos]
    verificar_sem_segredo(saidas, material)


@pytest.mark.parametrize("cenario", ["mei", "me-epp"])
def test_fluxo_guiado_do_install_md_com_binario_e_wheel(tmp_path, cenario):
    blocos = extrair_blocos()
    material = gerar_pfx(tmp_path / "certificado", "a1")
    replay = criar_replay(tmp_path)
    porta, raizes, ouvinte = servidor_tls(tmp_path / "tls")
    try:
        executar_cli(cenario, blocos, tmp_path / "cli", material, porta, raizes, replay)
        executar_python(cenario, blocos, tmp_path / "py", material, porta, raizes, replay)
    finally:
        ouvinte.close()


def criar_replay_perda(diretorio):
    caminho = diretorio / "replay-perda.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "/nfse", "status": 500, "corpo": "falha simulada"}
                ]
            }
        ),
        encoding="utf-8",
    )
    return caminho


def criar_replay_recuperacao(diretorio, id_dps, chave, nfse):
    dps = json.dumps({"idDps": id_dps, "chaveAcesso": chave})
    corpo = json.dumps(
        {
            "chaveAcesso": chave,
            "nfseXmlGZipB64": base64.b64encode(
                gzip.compress(nfse.encode("utf-8"))
            ).decode("ascii"),
        }
    )
    caminho = diretorio / "replay-recuperacao.json"
    caminho.write_text(
        json.dumps(
            {
                "respostas": [
                    {"url_contem": "/dps/", "status": 200, "corpo": dps},
                    {"url_contem": f"/nfse/{chave}", "status": 200, "corpo": corpo},
                ]
            }
        ),
        encoding="utf-8",
    )
    return caminho


def nfse_da_recuperacao(dps_xml, chave):
    dps = re.sub(r"^\s*<\?xml[^>]*\?>\s*", "", dps_xml)
    return (
        f'<NFSe xmlns="http://www.sped.fazenda.gov.br/nfse" versao="1.01">'
        f'<infNFSe Id="NFS{chave}"><xLocEmi>Sao Paulo</xLocEmi>'
        f'<xLocPrestacao>Sao Paulo</xLocPrestacao><nNFSe>123</nNFSe><cStat>100</cStat>'
        f'<dhProc>2026-11-09T10:00:00-03:00</dhProc><nDFSe>1</nDFSe>'
        f'<emit><CNPJ>{CNPJ}</CNPJ><IM>12345</IM><xNome>Empresa Sintetica</xNome>'
        f'<enderNac><xLgr>Rua A</xLgr><nro>1</nro><xBairro>Centro</xBairro>'
        f'<cMun>3550308</cMun><UF>SP</UF><CEP>01001000</CEP></enderNac></emit>'
        f'<valores><vBC>10.00</vBC><pAliqAplic>2.00</pAliqAplic><vISSQN>0.20</vISSQN>'
        f'<vLiq>9.80</vLiq></valores>{dps}</infNFSe></NFSe>'
    )


def id_dps_do_xml(xml):
    achado = re.search(r'<infDPS Id="([^"]+)"', xml)
    assert achado is not None, xml[:200]
    return achado.group(1)


def journal_do_diretorio(diretorio, nome, consulta, parametros=()):
    with sqlite3.connect(f"file:{diretorio / nome}?mode=ro", uri=True) as conexao:
        return conexao.execute(consulta, parametros).fetchall()


def xml_preparado_da_operacao(diretorio, nome, operacao):
    linhas = journal_do_diretorio(
        diretorio, nome, "SELECT xml_preparado FROM operacoes WHERE id = ?", (operacao,)
    )
    assert len(linhas) == 1, linhas
    return linhas[0][0]


def reserva_mais_prazo(diretorio, nome, operacao):
    linhas = journal_do_diretorio(
        diretorio,
        nome,
        "SELECT MIN(reservada_em) FROM tentativas_envio WHERE operacao = ?",
        (operacao,),
    )
    assert linhas and linhas[0][0] is not None, linhas
    return int(linhas[0][0]) + 400


def conferir_recuperacao(diretorio, nome, operacao):
    operacoes = journal_do_diretorio(
        diretorio, nome, "SELECT id, estado, chave_nfse FROM operacoes ORDER BY id"
    )
    assert len(operacoes) == 1, operacoes
    identificador, estado, chave = operacoes[0]
    assert identificador == operacao, operacoes
    assert estado == "autorizada", operacoes
    assert chave == CHAVE_RECUPERACAO, operacoes
    tentativas = journal_do_diretorio(
        diretorio,
        nome,
        "SELECT COUNT(*) FROM tentativas_envio WHERE operacao = ?",
        (operacao,),
    )
    assert tentativas[0][0] == 1, tentativas
    return {"operacao": identificador, "chave": chave}


def preparar_arquivos(diretorio, material):
    diretorio.mkdir(parents=True)
    shutil.copyfile(material[0], diretorio / "a1.p12")


def executar_recuperacao_cli(diretorio, blocos, material, porta, raizes):
    preparar_arquivos(diretorio, material)
    shim = diretorio / "shim"
    shim.mkdir()
    executavel = shim / "carimbar"
    executavel.write_text(
        "#!/usr/bin/env bash\n"
        'relogio=${CARIMBAR_E2E_RELOGIO:+--relogio "$CARIMBAR_E2E_RELOGIO"}\n'
        'exec "$CARIMBAR_E2E_BIN_REAL" --replay "$CARIMBAR_E2E_REPLAY" $relogio "$@"\n',
        encoding="utf-8",
    )
    executavel.chmod(0o755)
    perda = criar_replay_perda(diretorio)
    env = ambiente_base(diretorio, porta, raizes, perda)
    env["PATH"] = f"{shim}{os.pathsep}{env.get('PATH', '')}"
    env.pop("CARIMBAR_E2E_RELOGIO", None)

    def rodar(codigo, replay, esperado=0, relogio=None):
        ambiente = dict(env)
        ambiente["CARIMBAR_E2E_REPLAY"] = str(replay)
        if relogio is None:
            ambiente.pop("CARIMBAR_E2E_RELOGIO", None)
        else:
            ambiente["CARIMBAR_E2E_RELOGIO"] = str(relogio)
        resultado = subprocess.run(
            ["bash", "-euo", "pipefail", "-c", codigo],
            cwd=diretorio,
            env=ambiente,
            text=True,
            capture_output=True,
            timeout=180,
            check=False,
        )
        assert resultado.returncode == esperado, (
            f"saída {resultado.returncode}, esperada {esperado}: "
            f"stdout={resultado.stdout} stderr={resultado.stderr}"
        )
        return resultado

    for nome in ("cli:init-importar", "cli:configurar-me-epp"):
        assert nome in blocos, f"bloco {nome} ausente"
        rodar(blocos[nome], perda)
    perdeu = rodar(blocos["cli:emissao-sem-resposta"], perda, esperado=4)
    erro = json.loads(perdeu.stderr)["erro"]
    assert erro["codigo"] == "transporte", erro
    assert erro["estado"] == "desconhecida", erro
    assert erro["acao"] == "reconciliar", erro
    operacao = erro["operacao"]
    assert not (diretorio / "nfse.xml").exists(), "resultado perdido não grava arquivo"
    xml_preparado = xml_preparado_da_operacao(diretorio, JOURNAL_CLI, operacao)
    nfse = nfse_da_recuperacao(xml_preparado, CHAVE_RECUPERACAO)
    recuperacao = criar_replay_recuperacao(
        diretorio, id_dps_do_xml(xml_preparado), CHAVE_RECUPERACAO, nfse
    )
    recuperado = rodar(
        blocos["cli:recuperar-arquivo"].replace(
            "--operacao 7", f"--operacao {operacao}"
        ),
        recuperacao,
        relogio=reserva_mais_prazo(diretorio, JOURNAL_CLI, operacao),
    )
    assert (diretorio / "nfse.xml").read_text(encoding="utf-8") == nfse
    assert (diretorio / "danfse.pdf").read_bytes().startswith(b"%PDF")
    verificar_sem_segredo(
        [perdeu.stdout, perdeu.stderr, recuperado.stdout, recuperado.stderr], material
    )
    return conferir_recuperacao(diretorio, JOURNAL_CLI, operacao)


def executar_recuperacao_python(diretorio, blocos, material, porta, raizes):
    preparar_arquivos(diretorio, material)
    perda = criar_replay_perda(diretorio)
    env = ambiente_base(diretorio, porta, raizes, perda)
    env.pop("CARIMBAR_E2E_RELOGIO", None)
    for nome in ("python:init-importar", "python:configurar-me-epp"):
        assert nome in blocos, f"bloco {nome} ausente"
    preparacao = executar_blocos_python(
        diretorio,
        env,
        [blocos["python:init-importar"], blocos["python:configurar-me-epp"]],
    )
    assert preparacao.returncode == 0, preparacao.stderr
    perdeu = executar_blocos_python(
        diretorio, env, [blocos["python:emissao-sem-resposta"]]
    )
    assert perdeu.returncode == 0, perdeu.stderr
    saidas = saidas_dos_blocos(perdeu)
    assert len(saidas) == 1, perdeu.stdout
    codigo_erro, operacao, estado, acao = saidas[0].split()
    assert codigo_erro == "transporte", saidas
    assert estado == "desconhecida", saidas
    assert acao == "reconciliar", saidas
    operacao = int(operacao)
    assert not (diretorio / "nfse.xml").exists(), "resultado perdido não grava arquivo"
    xml_preparado = xml_preparado_da_operacao(diretorio, JOURNAL_PYTHON, operacao)
    nfse = nfse_da_recuperacao(xml_preparado, CHAVE_RECUPERACAO)
    recuperacao = criar_replay_recuperacao(
        diretorio, id_dps_do_xml(xml_preparado), CHAVE_RECUPERACAO, nfse
    )
    ambiente = dict(env)
    ambiente["CARIMBAR_E2E_REPLAY"] = str(recuperacao)
    ambiente["CARIMBAR_E2E_RELOGIO"] = str(
        reserva_mais_prazo(diretorio, JOURNAL_PYTHON, operacao)
    )
    recuperado = executar_blocos_python(
        diretorio,
        ambiente,
        [
            blocos["python:recuperar-arquivo"].replace(
                "reconciliar_nfse(7)", f"reconciliar_nfse({operacao})"
            )
        ],
    )
    assert recuperado.returncode == 0, recuperado.stderr
    saidas = saidas_dos_blocos(recuperado)
    assert len(saidas) == 1, recuperado.stdout
    estado, chave = saidas[0].split()
    assert estado == "autorizada", saidas
    assert chave == CHAVE_RECUPERACAO, saidas
    assert (diretorio / "nfse.xml").read_text(encoding="utf-8") == nfse
    assert (diretorio / "danfse.pdf").read_bytes().startswith(b"%PDF")
    verificar_sem_segredo(
        [perdeu.stdout, perdeu.stderr, recuperado.stdout, recuperado.stderr], material
    )
    return conferir_recuperacao(diretorio, JOURNAL_PYTHON, operacao)


def test_emissao_sem_resposta_recupera_pela_consulta(tmp_path):
    blocos = extrair_blocos()
    blocos.update(extrair_blocos_de(REJEICOES))
    material = gerar_pfx(tmp_path / "certificado", "a1")
    porta, raizes, ouvinte = servidor_tls(tmp_path / "tls")
    try:
        cli = executar_recuperacao_cli(
            tmp_path / "recuperacao-cli", blocos, material, porta, raizes
        )
        python = executar_recuperacao_python(
            tmp_path / "recuperacao-py", blocos, material, porta, raizes
        )
    finally:
        ouvinte.close()
    assert cli["operacao"] == python["operacao"], (cli, python)
    assert cli["chave"] == python["chave"], (cli, python)
