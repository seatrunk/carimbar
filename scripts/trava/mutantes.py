#!/usr/bin/env python3
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tomllib
from dataclasses import dataclass, field

import comum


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


def localizar_linhas_itens_exclude_re(texto):
    linhas = texto.splitlines()
    inicio_chave = None
    for i, linha in enumerate(linhas):
        limpa = linha.lstrip()
        if limpa.startswith("#"):
            continue
        if re.match(r"^\s*exclude_re\s*=", linha):
            inicio_chave = i
            break
    if inicio_chave is None:
        return []
    base_pos = sum(len(l) + 1 for l in linhas[:inicio_chave])
    pos = texto.find("=", base_pos)
    if pos == -1:
        return []
    pos += 1
    n = len(texto)
    while pos < n and texto[pos].isspace():
        pos += 1
    if pos >= n or texto[pos] != "[":
        return []
    pos += 1
    itens = []
    while pos < n:
        c = texto[pos]
        if c.isspace() or c == ",":
            pos += 1
            continue
        if c == "#":
            j = texto.find("\n", pos)
            pos = n if j == -1 else j + 1
            continue
        if c == "]":
            break
        if c in ('"', "'"):
            linha_num = texto.count("\n", 0, pos) + 1
            aspa = c
            j = pos + 1
            valor = []
            while j < n:
                if aspa == '"' and texto[j] == "\\" and j + 1 < n:
                    valor.append(texto[j + 1])
                    j += 2
                    continue
                if texto[j] == aspa:
                    j += 1
                    break
                valor.append(texto[j])
                j += 1
            itens.append((linha_num, "".join(valor)))
            pos = j
            continue
        pos += 1
    return itens


def analisar_config_mutantes(texto):
    erros = []
    entradas = []
    if texto is None:
        return ["configuração ausente: .cargo/mutants.toml"], []
    try:
        dados = tomllib.loads(texto)
    except tomllib.TOMLDecodeError as erro:
        return [f"configuração inválida em .cargo/mutants.toml: {erro}"], []
    if not isinstance(dados, dict):
        return ["configuração inválida em .cargo/mutants.toml"], []
    for chave in dados:
        if chave != "exclude_re":
            erros.append(f"chave não permitida em .cargo/mutants.toml: {chave}")
    if "exclude_re" not in dados:
        erros.append("chave exclude_re ausente em .cargo/mutants.toml")
        return erros, []
    valor = dados.get("exclude_re")
    if not isinstance(valor, list) or any(not isinstance(item, str) for item in valor):
        erros.append("exclude_re deve ser uma lista de textos em .cargo/mutants.toml")
        return erros, []
    linhas = texto.splitlines()
    itens_localizados = localizar_linhas_itens_exclude_re(texto)
    if len(itens_localizados) != len(valor):
        itens_localizados = []
        for idx, regex in enumerate(valor):
            itens_localizados.append((0, regex))
    contagem_por_linha = {}
    for linha_num, _ in itens_localizados:
        contagem_por_linha[linha_num] = contagem_por_linha.get(linha_num, 0) + 1
    vistos_na_linha = {}
    for idx, regex in enumerate(valor):
        if idx < len(itens_localizados):
            linha_num = itens_localizados[idx][0]
        else:
            linha_num = 0
        motivo = None
        if linha_num >= 2:
            anterior = linhas[linha_num - 2]
            m = re.match(r"^\s*# motivo:\s*(.*?)\s*$", anterior)
            if m and m.group(1).strip():
                motivo = m.group(1).strip()
        if linha_num > 0:
            vistos_na_linha[linha_num] = vistos_na_linha.get(linha_num, 0) + 1
            if vistos_na_linha[linha_num] > 1:
                motivo = None
        if motivo is None:
            erros.append(f"entrada sem motivo em .cargo/mutants.toml: {regex}")
        else:
            entradas.append(EntradaMutante(motivo=motivo, regex=regex))
    return erros, entradas


def validar_config_mutantes(texto, linhas_mutantes=None):
    erros, entradas = analisar_config_mutantes(texto)
    avisos = []
    if erros:
        entradas_para_validar = []
    else:
        entradas_para_validar = entradas
    lista = [linha for linha in (linhas_mutantes or []) if linha.strip()]
    for entrada in entradas_para_validar:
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


def auditar_supressoes(repo):
    ocorrencias = []
    resultado = comum.rodar_git(repo, ["grep", "-n", "mutants::skip", "--", "crates"])
    if resultado.returncode == 0:
        for linha in resultado.stdout.splitlines():
            partes = linha.split(":", 2)
            if len(partes) >= 2:
                ocorrencias.append(f"{partes[0]}:{partes[1]}")
    elif resultado.returncode not in (0, 1):
        ocorrencias.append(f"git grep falhou: {resultado.stderr.strip()}")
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


def avaliar_resultado_shard(repo, codigo, log_texto, diretorio_saida=None, auditoria=None):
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
        return ResultadoShard(
            passou=False,
            mensagem="diff grande demais: quebre a tarefa",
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
        if isinstance(dados, dict):
            outcomes = dados.get("outcomes", [])
        elif isinstance(dados, list):
            outcomes = dados
        else:
            outcomes = []
        missed_dos_outcomes = []
        for entrada in outcomes:
            if not isinstance(entrada, dict):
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
        arquivo_missed = os.path.join(diretorio_saida, "missed.txt")
        if os.path.isfile(arquivo_missed):
            with open(arquivo_missed, "r", encoding="utf-8") as arquivo:
                missed = [linha.rstrip("\r\n") for linha in arquivo if linha.rstrip("\r\n")]
        if not missed:
            missed = list(dict.fromkeys(missed_dos_outcomes))
        if mutantes_encontrados == 0 and not missed:
            nada_a_mutar = True
        if codigo not in (0, 2, 3):
            erros.append(f"erro do cargo-mutants: exit code {codigo}")
        elif codigo == 2 and not missed:
            erros.append("erro do cargo-mutants: exit code 2 sem mutante missed")
        elif codigo == 3 and timeouts == 0:
            erros.append("erro do cargo-mutants: exit code 3 sem timeout de mutante")
    else:
        if codigo == 0 and re.search(
            r"(?i)(no mutants|0 mutants|zero mutants|found 0 mutants|nenhum mutante|diff changes no rust source files|no mutants to test)",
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
    linhas = [f"## mutantes shard {shard}/4"]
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
    for shard in (1, 2, 3, 4):
        entrada = por_shard.get(str(shard))
        if entrada is None:
            linhas.append(f"shard {shard}/4: sem resultado")
            todos_ok = False
            continue
        passou = bool(entrada.get("passou"))
        mensagem = str(entrada.get("mensagem") or "")
        linhas.append(f"shard {shard}/4: {entrada.get('status', 'falhou')} - {mensagem}")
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
        )
        for linha in processo.stdout or []:
            arquivo_log.write(linha)
            sys.stdout.write(linha)
        sys.stdout.flush()
        return processo.wait()


def executar_shard(repo, diff_path, shard, teto, log_path, runner=None):
    shard_idx = int(shard) - 1
    comando = [
        "timeout",
        str(teto),
        "cargo",
        "mutants",
        "--in-diff",
        diff_path,
        "--all-features",
        "-p",
        "carimbar",
        "-p",
        "carimbar-cli",
        "--shard",
        f"{shard_idx}/4",
    ]
    codigo = _rodar_com_log(comando, repo, log_path, runner=runner)
    if codigo == 4:
        mensagem = "repetição: cargo-mutants saiu 4 (baseline falhou); repetindo uma vez"
        with open(log_path, "a", encoding="utf-8") as arquivo_log:
            arquivo_log.write(mensagem + "\n")
        comum.escrever_resumo([mensagem])
        shutil.rmtree(os.path.join(repo, "mutants.out"), ignore_errors=True)
        codigo = _rodar_com_log(comando, repo, log_path, runner=runner)
    return codigo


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


def resultado_shard_cli(repo, shard, log_path, codigo, saida_json, auditoria_json=""):
    log_texto = ""
    if os.path.isfile(log_path):
        with open(log_path, "r", encoding="utf-8", errors="replace") as arquivo:
            log_texto = arquivo.read()
    auditoria = ler_auditoria(auditoria_json)
    resultado = avaliar_resultado_shard(repo, codigo, log_texto, auditoria=auditoria)
    gravar_resultado_shard(saida_json, int(shard), resultado, codigo)
    linhas = linhas_resultado_shard(int(shard), resultado)
    if not resultado.passou and resultado.mensagem == "diff grande demais: quebre a tarefa":
        linhas.append("diff grande demais: quebre a tarefa")
        if log_path:
            with open(log_path, "a", encoding="utf-8") as arquivo:
                arquivo.write("diff grande demais: quebre a tarefa\n")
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
    p_resultado = sub.add_parser("resultado-shard")
    p_resultado.add_argument("--repo", default=".")
    p_resultado.add_argument("--base", default="")
    p_resultado.add_argument("--shard", required=True)
    p_resultado.add_argument("--log", required=True)
    p_resultado.add_argument("--codigo", type=int, required=True)
    p_resultado.add_argument("--saida-json", required=True)
    p_resultado.add_argument("--auditoria-json", default="")
    p_consolidar = sub.add_parser("consolidar")
    p_consolidar.add_argument("--repo", default=".")
    p_consolidar.add_argument("--base", default="")
    p_consolidar.add_argument("--artefatos", required=True)
    p_consolidar.add_argument("--resultado-shards", default="")
    args = parser.parse_args(argv)
    if args.comando == "preparar":
        return preparar_cli(args.repo, args.base, args.saida, args.auditoria_json)
    if args.comando == "rodar-shard":
        return executar_shard(args.repo, args.diff, args.shard, args.teto, args.log)
    if args.comando == "resultado-shard":
        return resultado_shard_cli(
            args.repo,
            args.shard,
            args.log,
            args.codigo,
            args.saida_json,
            args.auditoria_json,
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
