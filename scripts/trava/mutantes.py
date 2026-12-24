#!/usr/bin/env python3
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import time
import tomllib
from dataclasses import dataclass, field

import comum

TOTAL_SHARDS = 8


@dataclass
class EntradaMutante:
    motivo: str
    regex: str


@dataclass
class ValidacaoConfig:
    erros: list
    avisos: list
    entradas: list


@dataclass
class ResultadoShard:
    passou: bool
    mensagem: str
    missed: list
    nada_a_mutar: bool
    status: str
    erros_auditoria: list = field(default_factory=list)
    avisos_auditoria: list = field(default_factory=list)


def analisar_config_mutantes(texto):
    erros, entradas_brutas = comum.analisar_config_mutantes(texto)
    entradas = [EntradaMutante(motivo=motivo, regex=regex) for motivo, regex in entradas_brutas]
    return erros, entradas


def validar_config_mutantes(texto, linhas_mutantes=None):
    erros, entradas = analisar_config_mutantes(texto)
    avisos = []
    if erros:
        entradas_para_validar = []
    else:
        entradas_para_validar = entradas
    lista = [linha for linha in (linhas_mutantes or []) if linha.strip()]
    regex_vistas = set()
    for entrada in entradas_para_validar:
        if entrada.regex in regex_vistas:
            erros.append(f"exclusão duplicada em .cargo/mutants.toml: {entrada.regex}")
            continue
        regex_vistas.add(entrada.regex)
        erro_dialeto = comum.validar_regex_comum(entrada.regex)
        if erro_dialeto:
            erros.append(
                f"regex fora do dialeto comum em .cargo/mutants.toml: {entrada.regex} ({erro_dialeto})"
            )
            continue
        erro_nome = comum.validar_exclusao_por_nome(entrada.regex)
        if erro_nome:
            erros.append(
                f"exclusão inválida em .cargo/mutants.toml: {entrada.regex} ({erro_nome})"
            )
            continue
        try:
            padrao = re.compile(entrada.regex)
        except re.error as erro:
            erros.append(f"regex inválida em .cargo/mutants.toml: {entrada.regex} ({erro})")
            continue
        if linhas_mutantes is None:
            continue
        correspondencias = [linha for linha in lista if padrao.search(linha)]
        if len(correspondencias) == 0:
            avisos.append(f"exclusão sem mutante correspondente: {entrada.regex}")
        elif len(correspondencias) > 1:
            erros.append(f"exclusão ampla demais: {entrada.regex}")
    return ValidacaoConfig(erros=erros, avisos=avisos, entradas=entradas)


def listar_mutantes(repo):
    resultado = subprocess.run(
        [
            "cargo",
            "mutants",
            "--list",
            "--json",
            "--all-features",
            "-p",
            "carimbar",
            "-p",
            "carimbar-cli",
            "--no-config",
        ],
        cwd=repo,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if resultado.returncode != 0:
        detalhe = (resultado.stderr or resultado.stdout or "").strip()
        raise RuntimeError(detalhe or f"cargo mutants --list saiu {resultado.returncode}")
    saida = resultado.stdout.strip()
    if not saida:
        return []
    try:
        dados = json.loads(saida)
    except json.JSONDecodeError:
        return [linha for linha in resultado.stdout.splitlines() if linha.strip()]
    if not isinstance(dados, list):
        return []
    nomes = []
    for item in dados:
        if isinstance(item, dict) and isinstance(item.get("name"), str):
            nomes.append(item["name"])
    return nomes


def detectar_dependencia_mutants(objeto):
    achou = False

    def inspecionar_tabela(tabela):
        nonlocal achou
        if not isinstance(tabela, dict):
            return
        if "mutants" in tabela:
            achou = True
        for valor in tabela.values():
            if isinstance(valor, dict) and valor.get("package") == "mutants":
                achou = True

    if not isinstance(objeto, dict):
        return False
    for chave in ("dependencies", "dev-dependencies", "build-dependencies"):
        inspecionar_tabela(objeto.get(chave))
    alvo = objeto.get("target")
    if isinstance(alvo, dict):
        for tabela in alvo.values():
            if isinstance(tabela, dict):
                for chave in ("dependencies", "dev-dependencies", "build-dependencies"):
                    inspecionar_tabela(tabela.get(chave))
    workspace = objeto.get("workspace")
    if isinstance(workspace, dict):
        inspecionar_tabela(workspace.get("dependencies"))
        alvo = workspace.get("target")
        if isinstance(alvo, dict):
            for tabela in alvo.values():
                if isinstance(tabela, dict):
                    for chave in ("dependencies", "dev-dependencies", "build-dependencies"):
                        inspecionar_tabela(tabela.get(chave))
    return achou


def _arquivos_rust_crates(repo):
    resultado = comum.rodar_git(repo, ["ls-files", "-z", "--", "crates"], text=False)
    if resultado.returncode == 0:
        caminhos = [
            b.decode("utf-8", "surrogateescape")
            for b in resultado.stdout.split(b"\0")
            if b
        ]
        return sorted(p for p in caminhos if p.endswith(".rs"))
    arquivos = []
    base = os.path.join(repo, "crates")
    if not os.path.isdir(base):
        return arquivos
    for diretorio, _, nomes in os.walk(base):
        for nome in sorted(nomes):
            if nome.endswith(".rs"):
                absoluto = os.path.join(diretorio, nome)
                arquivos.append(os.path.relpath(absoluto, repo).replace(os.sep, "/"))
    return sorted(arquivos)


def auditar_supressoes(repo):
    ocorrencias = []
    for relativo in _arquivos_rust_crates(repo):
        caminho = os.path.join(repo, relativo)
        try:
            with open(caminho, "r", encoding="utf-8", errors="replace") as arquivo:
                texto = arquivo.read()
        except OSError:
            continue
        tokens = comum.tokenizar_rust(texto)
        i = 0
        while i < len(tokens):
            if tokens[i].valor != "#":
                i += 1
                continue
            j = i + 1
            if j < len(tokens) and tokens[j].valor == "!":
                j += 1
            if j >= len(tokens) or tokens[j].valor != "[":
                i += 1
                continue
            fechamento = comum.achar_fechamento(tokens, j, len(tokens))
            valores = [t.valor for t in tokens[j + 1:fechamento]]
            for k in range(len(valores) - 3):
                if valores[k:k + 4] == ["mutants", ":", ":", "skip"]:
                    linha = texto.count("\n", 0, tokens[i].inicio) + 1
                    ocorrencias.append((relativo, linha, f"{relativo}:{linha}"))
                    break
            i = fechamento + 1
    ocorrencias.sort(key=lambda item: (item[0], item[1]))
    ocorrencias = [item[2] for item in ocorrencias]
    arquivos_manifesto = []
    raiz_manifesto = os.path.join(repo, "Cargo.toml")
    if os.path.isfile(raiz_manifesto):
        arquivos_manifesto.append("Cargo.toml")
    base_crates = os.path.join(repo, "crates")
    if os.path.isdir(base_crates):
        for diretorio, _, arquivos in os.walk(base_crates):
            for nome in sorted(arquivos):
                if nome == "Cargo.toml":
                    absoluto = os.path.join(diretorio, nome)
                    arquivos_manifesto.append(os.path.relpath(absoluto, repo).replace(os.sep, "/"))
    dependencias = []
    for relativo in sorted(arquivos_manifesto):
        caminho = os.path.join(repo, relativo)
        try:
            with open(caminho, "r", encoding="utf-8") as arquivo:
                dados = tomllib.loads(arquivo.read())
        except (OSError, tomllib.TOMLDecodeError):
            continue
        if detectar_dependencia_mutants(dados):
            dependencias.append(relativo)
    return ocorrencias, dependencias


def gerar_diff(repo, base_ref, saida):
    base = comum.merge_base(repo, base_ref, "HEAD")
    resultado = comum.rodar_git(
        repo,
        ["diff", "--no-renames", "--no-color", "--no-ext-diff", base, "HEAD", "--", "."],
        text=False,
    )
    if resultado.returncode != 0:
        raise RuntimeError(resultado.stderr.decode("utf-8", "replace"))
    with open(saida, "wb") as arquivo:
        arquivo.write(resultado.stdout)
    return saida


def executar_auditoria(repo):
    erros = []
    avisos = []
    caminho_config = os.path.join(repo, ".cargo", "mutants.toml")
    texto_config = None
    if os.path.isfile(caminho_config):
        with open(caminho_config, "r", encoding="utf-8") as arquivo:
            texto_config = arquivo.read()
    pre_erros, entradas = analisar_config_mutantes(texto_config)
    erros.extend(pre_erros)
    if not pre_erros and entradas:
        try:
            linhas = listar_mutantes(repo)
        except Exception as erro:
            erros.append(f"erro ao listar mutantes: {erro}")
        else:
            validacao = validar_config_mutantes(texto_config, linhas)
            erros.extend(validacao.erros)
            avisos.extend(validacao.avisos)
    elif not pre_erros and texto_config is not None:
        validacao = validar_config_mutantes(texto_config, None)
        avisos.extend(validacao.avisos)
    ocorrencias, dependencias = auditar_supressoes(repo)
    for ocorrencia in ocorrencias:
        erros.append(f"supressão proibida: {ocorrencia}")
    for dependencia in dependencias:
        erros.append(f"dependência mutants proibida: {dependencia}")
    return erros, avisos


def nome_mutante_cenario(cenario):
    if isinstance(cenario, str):
        if cenario in ("Baseline", "baseline"):
            return None, True
        return cenario, False
    if isinstance(cenario, dict):
        if "Mutant" in cenario:
            valor = cenario["Mutant"]
            if isinstance(valor, dict):
                return valor.get("name") or valor.get("scenario") or str(valor), False
            return str(valor), False
        if "mutant" in cenario:
            valor = cenario["mutant"]
            if isinstance(valor, dict):
                return valor.get("name") or str(valor), False
            return str(valor), False
        if "Baseline" in cenario:
            return None, True
        if "name" in cenario:
            return str(cenario["name"]), False
    return str(cenario), False


def status_resumo(summary):
    if isinstance(summary, str):
        return summary
    if isinstance(summary, dict) and summary:
        return next(iter(summary.keys()))
    return ""


def normalizar_auditoria(auditoria):
    if not isinstance(auditoria, dict):
        return [], []
    erros = auditoria.get("erros") or []
    avisos = auditoria.get("avisos") or []
    if not isinstance(erros, list):
        erros = []
    if not isinstance(avisos, list):
        avisos = []
    return [str(erro) for erro in erros], [str(aviso) for aviso in avisos]


def segundos_duracao(valor):
    if isinstance(valor, (int, float)):
        return max(0.0, float(valor))
    texto = str(valor).strip()
    m = re.match(r"^(\d+(?:[.,]\d+)?)\s*([smh]?)$", texto, re.I)
    if not m:
        raise ValueError(f"duração inválida: {valor}")
    numero = float(m.group(1).replace(",", "."))
    unidade = (m.group(2) or "s").lower()
    fator = {"s": 1, "m": 60, "h": 3600}[unidade]
    return numero * fator


def detectar_fase_timeout(log_texto):
    texto = re.sub(r"\x1b\[[0-9;]*m", "", log_texto or "")
    linhas = [linha.strip() for linha in texto.splitlines() if linha.strip()]
    ultimo_baseline = None
    ultimo_mutante = None
    for linha in linhas:
        if "Unmutated baseline" in linha:
            ultimo_baseline = linha
            ultimo_mutante = None
        elif re.search(r"crates/\S+\.rs:\d+:\d+:", linha) or "Testing mutant" in linha:
            ultimo_mutante = linha
            ultimo_baseline = None
    if ultimo_mutante is not None:
        return "mutação"
    if ultimo_baseline is not None:
        cabecalho = ultimo_baseline.split("Unmutated baseline", 1)[0]
        if re.search(r"\b(?:Build|Check|build|check)\b", cabecalho):
            return "build"
        return "baseline"
    if re.search(r"(?i)\b(?:build|compiling|cargo build)\b", texto):
        return "build"
    return "build"


def mensagem_timeout(teto, fase):
    return f"timeout ({teto}) na fase de {fase}"


def avaliar_resultado_shard(repo, codigo, log_texto, diretorio_saida=None, auditoria=None, teto=None):
    erros_auditoria, avisos_auditoria = normalizar_auditoria(auditoria)
    if erros_auditoria:
        return ResultadoShard(
            passou=False,
            mensagem="; ".join(erros_auditoria),
            missed=[],
            nada_a_mutar=False,
            status="falhou",
            erros_auditoria=erros_auditoria,
            avisos_auditoria=avisos_auditoria,
        )
    if diretorio_saida is None:
        diretorio_saida = os.path.join(repo, "mutants.out")
    if codigo == 124:
        tempo = teto if teto else "30m"
        fase = detectar_fase_timeout(log_texto)
        return ResultadoShard(
            passou=False,
            mensagem=mensagem_timeout(tempo, fase),
            missed=[],
            nada_a_mutar=False,
            status="falhou",
            erros_auditoria=erros_auditoria,
            avisos_auditoria=avisos_auditoria,
        )
    texto_log = log_texto or ""
    arquivo_outcomes = os.path.join(diretorio_saida, "outcomes.json")
    missed = []
    erros = []
    nada_a_mutar = False
    mutantes_encontrados = 0
    timeouts = 0
    if os.path.isfile(arquivo_outcomes):
        try:
            with open(arquivo_outcomes, "r", encoding="utf-8") as arquivo:
                dados = json.load(arquivo)
        except (OSError, json.JSONDecodeError) as erro:
            return ResultadoShard(
                passou=False,
                mensagem=f"erro ao ler outcomes.json: {erro}",
                missed=[],
                nada_a_mutar=False,
                status="falhou",
                erros_auditoria=erros_auditoria,
                avisos_auditoria=avisos_auditoria,
            )
        if not isinstance(dados, dict) or not isinstance(dados.get("outcomes"), list):
            return ResultadoShard(
                passou=False,
                mensagem="outcomes.json inválido: campo outcomes ausente ou não é lista",
                missed=[],
                nada_a_mutar=False,
                status="falhou",
                erros_auditoria=erros_auditoria,
                avisos_auditoria=avisos_auditoria,
            )
        outcomes = dados["outcomes"]
        missed_dos_outcomes = []
        for entrada in outcomes:
            if not isinstance(entrada, dict):
                erros.append("outcomes.json inválido: veredito não é objeto")
                continue
            nome, baseline = nome_mutante_cenario(entrada.get("scenario"))
            status = status_resumo(entrada.get("summary"))
            if baseline:
                if status != "Success":
                    erros.append(f"baseline falhou: {status or 'sem veredito'}")
                continue
            mutantes_encontrados += 1
            if status == "CaughtMutant":
                continue
            if status == "Unviable":
                continue
            if status == "Timeout":
                timeouts += 1
                continue
            if status == "MissedMutant":
                if nome:
                    missed_dos_outcomes.append(nome)
                continue
            erros.append(f"mutante sem veredito: {nome or 'desconhecido'} ({status or 'desconhecido'})")
        anunciados = None
        m_anunciados = re.search(
            r"Found\s+(\d+)\s+mutants?\s+to\s+test",
            re.sub(r"\x1b\[[0-9;]*m", "", texto_log),
        )
        if m_anunciados:
            anunciados = int(m_anunciados.group(1))
        if anunciados is not None and mutantes_encontrados != anunciados:
            erros.append(
                "outcomes.json inconsistente: "
                f"{mutantes_encontrados} mutantes registrados para {anunciados} anunciados"
            )
        arquivo_missed = os.path.join(diretorio_saida, "missed.txt")
        if os.path.isfile(arquivo_missed):
            with open(arquivo_missed, "r", encoding="utf-8") as arquivo:
                missed = [linha.rstrip("\r\n") for linha in arquivo if linha.rstrip("\r\n")]
        if not missed:
            missed = list(dict.fromkeys(missed_dos_outcomes))
        if mutantes_encontrados == 0 and not missed and (anunciados in (None, 0)):
            nada_a_mutar = True
        if codigo not in (0, 2, 3):
            erros.append(f"erro do cargo-mutants: exit code {codigo}")
        elif codigo == 2 and not missed:
            erros.append("erro do cargo-mutants: exit code 2 sem mutante missed")
        elif codigo == 3 and timeouts == 0:
            erros.append("erro do cargo-mutants: exit code 3 sem timeout de mutante")
    else:
        if codigo == 0 and re.search(
            r"(?i)(no mutants|\b0 mutants\b|zero mutants|found 0 mutants|nenhum mutante|diff changes no rust source files|no mutants to test|nada a mutar)",
            texto_log,
        ):
            nada_a_mutar = True
        elif codigo not in (0, 2, 3):
            erros.append(f"erro do cargo-mutants: exit code {codigo}")
        else:
            erros.append("erro do cargo-mutants: outcomes.json ausente")
    if erros:
        return ResultadoShard(
            passou=False,
            mensagem="; ".join(erros),
            missed=missed,
            nada_a_mutar=nada_a_mutar,
            status="falhou",
            erros_auditoria=erros_auditoria,
            avisos_auditoria=avisos_auditoria,
        )
    if missed:
        return ResultadoShard(
            passou=False,
            mensagem="mutantes missed",
            missed=missed,
            nada_a_mutar=False,
            status="falhou",
            erros_auditoria=erros_auditoria,
            avisos_auditoria=avisos_auditoria,
        )
    if nada_a_mutar:
        mensagem = "nada a mutar"
    else:
        mensagem = "ok"
    return ResultadoShard(
        passou=True,
        mensagem=mensagem,
        missed=[],
        nada_a_mutar=nada_a_mutar,
        status="ok",
        erros_auditoria=erros_auditoria,
        avisos_auditoria=avisos_auditoria,
    )


def linhas_resultado_shard(shard, resultado):
    linhas = [f"## mutantes shard {shard}/{TOTAL_SHARDS}"]
    if resultado.passou:
        linhas.append(resultado.mensagem)
    else:
        linhas.append(resultado.mensagem)
        for nome in resultado.missed:
            linhas.append(f"missed: {nome}")
    for aviso in resultado.avisos_auditoria:
        linhas.append(f"aviso: {aviso}")
    return linhas


def gravar_resultado_shard(caminho, shard, resultado, codigo):
    dados = {
        "shard": shard,
        "codigo": codigo,
        "status": resultado.status,
        "passou": resultado.passou,
        "mensagem": resultado.mensagem,
        "missed": resultado.missed,
        "nada_a_mutar": resultado.nada_a_mutar,
        "erros_auditoria": resultado.erros_auditoria,
        "avisos_auditoria": resultado.avisos_auditoria,
    }
    os.makedirs(os.path.dirname(caminho) or ".", exist_ok=True)
    with open(caminho, "w", encoding="utf-8") as arquivo:
        json.dump(dados, arquivo, ensure_ascii=False, indent=2)


def consolidar(repo, base_ref, diretorio_artefatos, resultado_shards, labels, corpo):
    entradas = []
    if os.path.isdir(diretorio_artefatos):
        for nome in sorted(os.listdir(diretorio_artefatos)):
            if nome.endswith(".json"):
                caminho = os.path.join(diretorio_artefatos, nome)
                try:
                    with open(caminho, "r", encoding="utf-8") as arquivo:
                        entradas.append(json.load(arquivo))
                except (OSError, json.JSONDecodeError):
                    entradas.append({"shard": nome, "passou": False, "mensagem": "resultado ilegível"})
    por_shard = {}
    for entrada in entradas:
        if isinstance(entrada, dict):
            por_shard[str(entrada.get("shard"))] = entrada
    linhas = ["## mutantes", f"resultado dos shards: {resultado_shards}"]
    todos_ok = resultado_shards == "success"
    missed_consolidados = []
    erros_auditoria = []
    avisos_auditoria = []
    for shard in range(1, TOTAL_SHARDS + 1):
        entrada = por_shard.get(str(shard))
        if entrada is None:
            linhas.append(f"shard {shard}/{TOTAL_SHARDS}: sem resultado")
            todos_ok = False
            continue
        passou = bool(entrada.get("passou"))
        mensagem = str(entrada.get("mensagem") or "")
        linhas.append(f"shard {shard}/{TOTAL_SHARDS}: {entrada.get('status', 'falhou')} - {mensagem}")
        if not passou:
            todos_ok = False
        for nome in entrada.get("missed") or []:
            if nome not in missed_consolidados:
                missed_consolidados.append(nome)
        for erro in entrada.get("erros_auditoria") or []:
            if isinstance(erro, str) and erro not in erros_auditoria:
                erros_auditoria.append(erro)
        for aviso in entrada.get("avisos_auditoria") or []:
            if isinstance(aviso, str) and aviso not in avisos_auditoria:
                avisos_auditoria.append(aviso)
    for nome in missed_consolidados:
        linhas.append(f"missed: {nome}")
    for erro in erros_auditoria:
        linhas.append(erro)
    for aviso in avisos_auditoria:
        linhas.append(f"aviso: {aviso}")
    try:
        base = comum.merge_base(repo, base_ref)
        producao = comum.arquivos_producao_alterados(repo, base)
        isento_a = len(producao) == 0
        import prova_de_vermelho
        removidos = prova_de_vermelho.testes_removidos(repo, base) if isento_a else []
        valvulas = comum.coletar_valvulas(
            repo,
            base,
            labels,
            corpo,
            exempt_a=isento_a,
            removidos=removidos,
        )
    except Exception:
        valvulas = comum.coletar_valvulas(repo, base_ref, labels, corpo)
    linhas.extend(comum.criar_bloco_valvulas(valvulas))
    return todos_ok, linhas


FUNCOES_PILOTO = {
    "crates/carimbar/src/journal.rs": ("reivindicar_envio", "marcar_", "exigir_transicao"),
    "crates/carimbar/src/emissor.rs": (
        "confirmar_nfse",
        "reconciliar_nfse",
        "confirmar_nfe",
        "reconciliar_nfe",
    ),
    "crates/carimbar/src/nfe/cliente.rs": (
        "autorizar_xml",
        "consultar_recibo",
        "resultado_do_protocolo",
    ),
}


def _eh_teste_ou_fixture(caminho):
    return re.match(r"^crates/[^/]+/tests/", caminho) is not None


def diff_so_testes_ou_config(repo, base_ref, head="HEAD"):
    alterados = comum.arquivos_alterados(repo, base_ref, head)
    if not alterados:
        return False
    if comum.arquivos_producao_alterados(repo, base_ref, head):
        return False
    return all(_eh_teste_ou_fixture(p) or p == ".cargo/mutants.toml" for p in alterados)


def _nome_piloto(nome, alvos):
    for alvo in alvos:
        if nome == alvo or (alvo.endswith("_") and nome.startswith(alvo)):
            return True
    return False


def _funcoes_teste_alteradas(repo, base_ref, head="HEAD"):
    base = comum.merge_base(repo, base_ref, head)
    filtro = lambda p: re.match(r"^crates/[^/]+/tests/.*\.rs$", p) is not None
    caminhos = sorted(set(comum.git_listar(repo, base, filtro)) | set(comum.git_listar(repo, head, filtro)))
    raizes = set()
    for caminho in caminhos:
        base_texto = comum.git_mostrar_texto(repo, base, caminho)
        head_texto = comum.git_mostrar_texto(repo, head, caminho)
        base_funcoes = (
            {f.chave: f for f in comum.analisar_arquivo_rust(base_texto, caminho)}
            if base_texto is not None
            else {}
        )
        head_funcoes = (
            {f.chave: f for f in comum.analisar_arquivo_rust(head_texto, caminho)}
            if head_texto is not None
            else {}
        )
        for chave, funcao in head_funcoes.items():
            anterior = base_funcoes.get(chave)
            if anterior is None or anterior.corpo_tokens != funcao.corpo_tokens:
                raizes.add(chave)
    return raizes


def _config_mutantes_em(repo, ref):
    texto = comum.git_mostrar_texto(repo, ref, ".cargo/mutants.toml")
    if texto is None:
        caminho = os.path.join(repo, ".cargo", "mutants.toml")
        if os.path.isfile(caminho):
            with open(caminho, "r", encoding="utf-8") as arquivo:
                texto = arquivo.read()
    return texto


def _alvos_config_mutantes(repo, base_ref, head="HEAD"):
    base = comum.merge_base(repo, base_ref, head)
    regexes = []
    for ref in (base, head):
        texto = _config_mutantes_em(repo, ref)
        for _, regex in comum.ler_entradas_config_mutantes(texto):
            if regex not in regexes:
                regexes.append(regex)
    resolvidos = {}
    for regex in regexes:
        nome = comum.funcao_da_exclusao(regex)
        if not nome:
            continue
        for arquivo, alvos in FUNCOES_PILOTO.items():
            if _nome_piloto(nome, alvos):
                resolvidos.setdefault(arquivo, set()).add(nome)
    if resolvidos:
        return sorted((arquivo, sorted(nomes)) for arquivo, nomes in resolvidos.items())
    return sorted((arquivo, list(alvos)) for arquivo, alvos in FUNCOES_PILOTO.items())


def alvos_mutacao_dirigida(repo, base_ref, head="HEAD"):
    if not diff_so_testes_ou_config(repo, base_ref, head):
        return None
    import prova_de_vermelho

    alterados = comum.arquivos_alterados(repo, base_ref, head)
    config_alterado = ".cargo/mutants.toml" in alterados
    raizes = _funcoes_teste_alteradas(repo, base_ref, head)
    if not raizes:
        if config_alterado:
            return _alvos_config_mutantes(repo, base_ref, head)
        return []
    por_chave, arestas = prova_de_vermelho.montar_grafo_crate(repo)
    chamadas = set()
    for raiz in raizes:
        alcancaveis = {raiz} | prova_de_vermelho._alcancaveis(raiz, arestas)
        for alcancavel in alcancaveis:
            funcao = por_chave.get(alcancavel)
            if funcao is not None:
                chamadas |= funcao.chamadas
    por_arquivo = {}
    for arquivo, alvos in FUNCOES_PILOTO.items():
        encontrados = sorted(nome for nome in chamadas if _nome_piloto(nome, alvos))
        if encontrados:
            por_arquivo[arquivo] = encontrados
    return sorted(por_arquivo.items())


def regex_alvos_piloto(alvos):
    partes = []
    for arquivo, funcoes in alvos:
        base = re.escape(os.path.basename(arquivo))
        nomes = "|".join(re.escape(nome) for nome in funcoes)
        partes.append(f"({base}.*({nomes}))")
    return "|".join(partes)


def _comando_base_shard(shard):
    return [
        "cargo",
        "mutants",
        "--all-features",
        "-p",
        "carimbar",
        "-p",
        "carimbar-cli",
        "--sharding",
        "round-robin",
        "--shard",
        f"{int(shard) - 1}/{TOTAL_SHARDS}",
    ]


def _montar_comando_shard(repo, diff_path, shard, base_ref=None):
    if base_ref:
        alvos = alvos_mutacao_dirigida(repo, base_ref)
        if alvos is not None:
            if not alvos:
                return None, alvos
            comando = _comando_base_shard(shard)
            for arquivo, _ in alvos:
                comando += ["--file", arquivo]
            comando += ["--re", regex_alvos_piloto(alvos)]
            return comando, alvos
    comando = _comando_base_shard(shard)
    comando[2:2] = ["--in-diff", diff_path]
    return comando, None


def _anexar_log(log_path, texto):
    if log_path:
        with open(log_path, "a", encoding="utf-8") as arquivo:
            arquivo.write(texto + "\n")


def _rodar_com_log(comando, repo, log_path, runner=None):
    if runner is not None:
        return runner(comando, repo, log_path)
    with open(log_path, "a", encoding="utf-8") as arquivo_log:
        processo = subprocess.Popen(
            comando,
            cwd=repo,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            errors="replace",
        )
        for linha in processo.stdout or []:
            arquivo_log.write(linha)
            sys.stdout.write(linha)
        sys.stdout.flush()
        if processo.stdout is not None:
            processo.stdout.close()
        return processo.wait()


def executar_shard(
    repo,
    diff_path,
    shard,
    teto,
    log_path,
    runner=None,
    base_ref=None,
    inicio_job=None,
    limite_job=None,
    relogio=None,
):
    relogio = relogio or time.time
    teto_seg = segundos_duracao(teto)
    limite_seg = segundos_duracao(limite_job) if limite_job else None
    inicio = float(inicio_job) if inicio_job not in (None, "") else relogio()
    comando_base, alvos = _montar_comando_shard(repo, diff_path, shard, base_ref)
    if comando_base is None:
        _anexar_log(log_path, "nada a mutar")
        comum.escrever_resumo([f"## mutantes shard {shard}/{TOTAL_SHARDS}", "nada a mutar"])
        return 0

    def restante_job():
        if limite_seg is None:
            return None
        decorrido = max(0.0, relogio() - inicio)
        return limite_seg - decorrido - 60.0

    def arg_timeout(segundos):
        if abs(segundos - teto_seg) < 0.001:
            return str(teto)
        return f"{max(1, int(segundos))}s"

    def montar_comando(segundos):
        return ["timeout", arg_timeout(segundos)] + comando_base

    restante = restante_job()
    primeira_seg = teto_seg if restante is None else min(teto_seg, restante)
    if primeira_seg <= 0:
        mensagem = mensagem_timeout(teto, "build")
        _anexar_log(log_path, mensagem)
        return 124
    codigo = _rodar_com_log(montar_comando(primeira_seg), repo, log_path, runner=runner)
    if codigo == 4:
        restante = restante_job()
        if restante is not None and restante <= 0:
            mensagem = f"repetição não executada: tempo restante do job insuficiente ({limite_job})"
            _anexar_log(log_path, mensagem)
            comum.escrever_resumo([mensagem])
            return codigo
        segundos = teto_seg if restante is None else min(teto_seg, restante)
        if segundos <= 0:
            return codigo
        mensagem = "repetição: cargo-mutants saiu 4 (baseline falhou); repetindo uma vez"
        _anexar_log(log_path, mensagem)
        comum.escrever_resumo([mensagem])
        shutil.rmtree(os.path.join(repo, "mutants.out"), ignore_errors=True)
        codigo = _rodar_com_log(montar_comando(segundos), repo, log_path, runner=runner)
    return codigo


def _status_testes_cargo(saida):
    status = {}
    for linha in (saida or "").splitlines():
        limpa = re.sub(r"\x1b\[[0-9;]*m", "", linha).strip()
        m = re.match(r"^test\s+(\S+)\s+\.\.\.\s+(ok|FAILED|ignored)\b", limpa)
        if m:
            status[m.group(1)] = m.group(2)
    return status


def executar_baseline_idempotente(repo, comando=None, runner=None, log_path=None, teto="30m"):
    comando = comando or [
        "cargo",
        "test",
        "--locked",
        "--all-features",
        "-p",
        "carimbar",
        "-p",
        "carimbar-cli",
    ]
    saidas = []
    codigos = []
    for volta in (1, 2):
        if runner is not None:
            resultado = runner(comando, repo, volta)
            if isinstance(resultado, tuple):
                codigo, saida = resultado
            else:
                codigo, saida = resultado, ""
        else:
            processo = subprocess.run(
                comando,
                cwd=repo,
                capture_output=True,
                text=True,
                errors="replace",
                check=False,
            )
            codigo = processo.returncode
            saida = (processo.stdout or "") + "\n" + (processo.stderr or "")
        saidas.append(saida or "")
        codigos.append(codigo)
        if log_path:
            _anexar_log(log_path, f"## baseline volta {volta} (exit {codigo})")
            _anexar_log(log_path, saida or "")
    if 124 in codigos:
        return 1, mensagem_timeout(teto, "baseline")
    status1 = _status_testes_cargo(saidas[0])
    status2 = _status_testes_cargo(saidas[1])
    nomes = sorted(set(status1) | set(status2))
    nao_idempotentes = [
        nome
        for nome in nomes
        if (status1.get(nome) == "ok") != (status2.get(nome) == "ok")
    ]
    if nao_idempotentes:
        return 1, f"teste não idempotente: {', '.join(nao_idempotentes)}"
    if codigos[0] != 0:
        mensagem = f"baseline falhou na primeira execução (exit {codigos[0]})"
        return 1, mensagem
    if codigos[1] != 0:
        return 1, f"baseline falhou na segunda execução (exit {codigos[1]})"
    return 0, "baseline idempotente: ok"


def gravar_auditoria(caminho, erros, avisos):
    if not caminho:
        return
    os.makedirs(os.path.dirname(caminho) or ".", exist_ok=True)
    with open(caminho, "w", encoding="utf-8") as arquivo:
        json.dump(
            {"erros": list(erros), "avisos": list(avisos)},
            arquivo,
            ensure_ascii=False,
            indent=2,
        )


def ler_auditoria(caminho):
    if not caminho or not os.path.isfile(caminho):
        return None
    try:
        with open(caminho, "r", encoding="utf-8") as arquivo:
            return json.load(arquivo)
    except (OSError, json.JSONDecodeError):
        return None


def preparar_cli(repo, base_ref, saida_diff, auditoria_json=""):
    erros, avisos = executar_auditoria(repo)
    linhas = ["## auditoria de mutantes"]
    for aviso in avisos:
        linhas.append(f"aviso: {aviso}")
    for erro in erros:
        linhas.append(erro)
    if not erros:
        linhas.append("auditoria ok")
        if base_ref:
            try:
                gerar_diff(repo, base_ref, saida_diff)
            except Exception as erro:
                erros.append(f"erro ao preparar diff: {erro}")
                linhas.append(f"erro ao preparar diff: {erro}")
    gravar_auditoria(auditoria_json, erros, avisos)
    comum.escrever_resumo(linhas)
    return 1 if erros else 0


def resultado_shard_cli(repo, shard, log_path, codigo, saida_json, auditoria_json="", teto=None):
    log_texto = ""
    if os.path.isfile(log_path):
        with open(log_path, "r", encoding="utf-8", errors="replace") as arquivo:
            log_texto = arquivo.read()
    auditoria = ler_auditoria(auditoria_json)
    resultado = avaliar_resultado_shard(repo, codigo, log_texto, auditoria=auditoria, teto=teto)
    gravar_resultado_shard(saida_json, int(shard), resultado, codigo)
    linhas = linhas_resultado_shard(int(shard), resultado)
    if codigo == 124 and log_path:
        with open(log_path, "a", encoding="utf-8") as arquivo:
            arquivo.write(resultado.mensagem + "\n")
    comum.escrever_resumo(linhas)
    return 0 if resultado.passou else 1


def consolidar_cli(repo, base_ref, artefatos, resultado_shards, labels, corpo):
    todos_ok, linhas = consolidar(repo, base_ref, artefatos, resultado_shards, labels, corpo)
    comum.escrever_resumo(linhas)
    return 0 if todos_ok else 1


def main(argv=None):
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="comando", required=True)
    p_preparar = sub.add_parser("preparar")
    p_preparar.add_argument("--repo", default=".")
    p_preparar.add_argument("--base", default=os.environ.get("BASE_SHA", ""))
    p_preparar.add_argument("--saida", required=True)
    p_preparar.add_argument("--auditoria-json", default="")
    p_rodar = sub.add_parser("rodar-shard")
    p_rodar.add_argument("--repo", default=".")
    p_rodar.add_argument("--diff", required=True)
    p_rodar.add_argument("--shard", required=True)
    p_rodar.add_argument("--teto", default="30m")
    p_rodar.add_argument("--log", required=True)
    p_rodar.add_argument("--base", default="")
    p_rodar.add_argument("--inicio-job", default="")
    p_rodar.add_argument("--limite-job", default="")
    p_baseline = sub.add_parser("baseline")
    p_baseline.add_argument("--repo", default=".")
    p_baseline.add_argument("--log", default="")
    p_baseline.add_argument("--base", default="")
    p_baseline.add_argument("--teto", default=os.environ.get("TETO_MUTANTES", "30m"))
    p_resultado = sub.add_parser("resultado-shard")
    p_resultado.add_argument("--repo", default=".")
    p_resultado.add_argument("--base", default="")
    p_resultado.add_argument("--shard", required=True)
    p_resultado.add_argument("--log", required=True)
    p_resultado.add_argument("--codigo", type=int, required=True)
    p_resultado.add_argument("--saida-json", required=True)
    p_resultado.add_argument("--auditoria-json", default="")
    p_resultado.add_argument("--teto", default=os.environ.get("TETO_MUTANTES", "30m"))
    p_consolidar = sub.add_parser("consolidar")
    p_consolidar.add_argument("--repo", default=".")
    p_consolidar.add_argument("--base", default="")
    p_consolidar.add_argument("--artefatos", required=True)
    p_consolidar.add_argument("--resultado-shards", default="")
    args = parser.parse_args(argv)
    if args.comando == "preparar":
        return preparar_cli(args.repo, args.base, args.saida, args.auditoria_json)
    if args.comando == "rodar-shard":
        return executar_shard(
            args.repo,
            args.diff,
            args.shard,
            args.teto,
            args.log,
            base_ref=args.base or None,
            inicio_job=args.inicio_job or None,
            limite_job=args.limite_job or None,
        )
    if args.comando == "baseline":
        if args.base:
            tem_producao = bool(comum.arquivos_producao_alterados(args.repo, args.base))
            alvos = None if tem_producao else alvos_mutacao_dirigida(args.repo, args.base)
            if not tem_producao and not alvos:
                comum.escrever_resumo(["## baseline de mutantes", "nada a mutar"])
                return 0
        codigo, mensagem = executar_baseline_idempotente(
            args.repo, log_path=args.log, teto=args.teto
        )
        comum.escrever_resumo(["## baseline de mutantes", mensagem])
        return codigo
    if args.comando == "resultado-shard":
        return resultado_shard_cli(
            args.repo,
            args.shard,
            args.log,
            args.codigo,
            args.saida_json,
            args.auditoria_json,
            teto=args.teto,
        )
    if args.comando == "consolidar":
        labels = comum.ler_labels(os.environ.get("PR_LABELS", ""))
        corpo = os.environ.get("PR_BODY", "")
        resultado_shards = args.resultado_shards or os.environ.get("RESULTADO_SHARDS", "")
        return consolidar_cli(
            args.repo,
            args.base,
            args.artefatos,
            resultado_shards,
            labels,
            corpo,
        )
    return 1


if __name__ == "__main__":
    sys.exit(main())
