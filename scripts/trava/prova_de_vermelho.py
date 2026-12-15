#!/usr/bin/env python3
import argparse
import json
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from dataclasses import dataclass

import comum


@dataclass
class TesteSelecionado:
    arquivo: str
    crate: str
    alvo: str
    pacote: str
    funcao: comum.FuncaoRust
    executavel_todas: bool
    executavel_padrao: bool
    cfg_not_nfe_sha1: bool

    @property
    def nome_completo(self):
        return self.funcao.nome_completo

    @property
    def chave(self):
        return (self.arquivo, self.funcao.nome_completo)


@dataclass
class ResultadoCargo:
    codigo: int
    saida: str


def limpar_ansi(texto):
    return re.sub(r"\x1b\[[0-9;]*m", "", texto)


def info_caminho_teste(arquivo):
    partes = arquivo.split("/")
    crate = partes[1]
    resto = partes[3:]
    if len(resto) == 1 and resto[0].endswith(".rs"):
        alvo = resto[0][:-3]
    elif len(resto) >= 2 and resto[-1] == "main.rs" and len(resto) == 2:
        alvo = resto[0]
    elif resto and resto[0].endswith(".rs"):
        alvo = resto[0][:-3]
    elif resto:
        alvo = resto[0]
    else:
        alvo = ""
    return crate, alvo


def nome_pacote(repo, crate):
    texto = comum.git_mostrar_texto(repo, "HEAD", f"crates/{crate}/Cargo.toml")
    if texto is None:
        caminho = os.path.join(repo, "crates", crate, "Cargo.toml")
        if os.path.isfile(caminho):
            with open(caminho, "r", encoding="utf-8") as arquivo:
                texto = arquivo.read()
    if texto:
        try:
            dados = tomllib.loads(texto)
            nome = dados.get("package", {}).get("name")
            if isinstance(nome, str) and nome:
                return nome
        except tomllib.TOMLDecodeError:
            pass
    return crate


def selecionar_testes_de_mapas(base_map, head_map):
    base_funcoes = {}
    for arquivo, texto in base_map.items():
        for funcao in comum.analisar_arquivo_rust(texto, arquivo):
            if funcao.eh_teste:
                base_funcoes[(arquivo, funcao.nome_completo)] = funcao
    selecionados = []
    for arquivo in sorted(head_map):
        texto = head_map[arquivo]
        for funcao in comum.analisar_arquivo_rust(texto, arquivo):
            if not funcao.eh_teste:
                continue
            chave = (arquivo, funcao.nome_completo)
            base = base_funcoes.get(chave)
            if base is None or base.corpo_tokens != funcao.corpo_tokens:
                selecionados.append((arquivo, funcao))
    selecionados.sort(key=lambda item: (item[0], item[1].linha_inicio, item[1].nome_completo))
    return selecionados


def selecionar_testes(repo, base_ref, head="HEAD"):
    base = comum.merge_base(repo, base_ref, head)
    filtro = lambda p: re.match(r"^crates/[^/]+/tests/.*\.rs$", p) is not None
    caminhos_base = comum.git_listar(repo, base, filtro)
    caminhos_head = comum.git_listar(repo, head, filtro)
    base_map = {}
    for caminho in caminhos_base:
        texto = comum.git_mostrar_texto(repo, base, caminho)
        if texto is not None:
            base_map[caminho] = texto
    head_map = {}
    for caminho in caminhos_head:
        texto = comum.git_mostrar_texto(repo, head, caminho)
        if texto is not None:
            head_map[caminho] = texto
    selecionados = selecionar_testes_de_mapas(base_map, head_map)
    resultado = []
    for arquivo, funcao in selecionados:
        crate, alvo = info_caminho_teste(arquivo)
        padrao, todas = comum.ler_features_cargo(repo, crate, head)
        item = TesteSelecionado(
            arquivo=arquivo,
            crate=crate,
            alvo=alvo,
            pacote=nome_pacote(repo, crate),
            funcao=funcao,
            executavel_todas=comum.funcao_executavel(funcao, todas),
            executavel_padrao=comum.funcao_executavel(funcao, padrao),
            cfg_not_nfe_sha1=comum.contem_cfg_not_nfe_sha1(funcao),
        )
        resultado.append(item)
    return resultado


def testes_removidos(repo, base_ref, head="HEAD"):
    base = comum.merge_base(repo, base_ref, head)
    filtro = lambda p: re.match(r"^crates/[^/]+/tests/.*\.rs$", p) is not None
    caminhos_base = comum.git_listar(repo, base, filtro)
    caminhos_head = comum.git_listar(repo, head, filtro)
    base_funcoes = set()
    for caminho in caminhos_base:
        texto = comum.git_mostrar_texto(repo, base, caminho)
        if texto is None:
            continue
        for funcao in comum.analisar_arquivo_rust(texto, caminho):
            if funcao.eh_teste:
                base_funcoes.add((caminho, funcao.nome_completo))
    head_funcoes = set()
    for caminho in caminhos_head:
        texto = comum.git_mostrar_texto(repo, head, caminho)
        if texto is None:
            continue
        for funcao in comum.analisar_arquivo_rust(texto, caminho):
            if funcao.eh_teste:
                head_funcoes.add((caminho, funcao.nome_completo))
    removidos = sorted(base_funcoes - head_funcoes)
    return [f"{arquivo}::{nome}" for arquivo, nome in removidos]


def preparar_arvore_base(repo, base_commit, selecionados):
    temporario = tempfile.mkdtemp(prefix="trava-base-")
    resultado = comum.rodar_git(repo, ["worktree", "add", "--detach", temporario, base_commit])
    if resultado.returncode != 0:
        shutil.rmtree(temporario, ignore_errors=True)
        raise RuntimeError(resultado.stderr.strip() or "não foi possível criar worktree base")
    crates_selecionados = {t.crate for t in selecionados}
    alterados = comum.arquivos_alterados(repo, base_commit, "HEAD")
    for caminho in alterados:
        m = re.match(r"^crates/([^/]+)/tests/", caminho)
        if not m:
            continue
        crate = m.group(1)
        fixture = re.match(r"^crates/[^/]+/tests/fixtures/", caminho) is not None
        if crate not in crates_selecionados and not fixture:
            continue
        destino = os.path.join(temporario, caminho)
        if comum.git_existe(repo, "HEAD", caminho):
            dados = comum.git_mostrar_bytes(repo, "HEAD", caminho)
            os.makedirs(os.path.dirname(destino), exist_ok=True)
            with open(destino, "wb") as arquivo:
                arquivo.write(dados)
        elif os.path.exists(destino):
            os.remove(destino)
    return temporario


def remover_arvore_base(repo, diretorio):
    resultado = comum.rodar_git(repo, ["worktree", "remove", "--force", diretorio])
    if resultado.returncode != 0:
        shutil.rmtree(diretorio, ignore_errors=True)
        comum.rodar_git(repo, ["worktree", "prune"])


def parse_erros_compilacao(saida):
    erros = []
    texto = limpar_ansi(saida)
    linhas = texto.splitlines()
    build_finished = None
    tem_execucao_teste = False
    for linha in linhas:
        limpa = linha.strip()
        if re.match(r"^test\s+\S+\s+\.\.\.\s+(ok|FAILED|ignored)\b", limpa) or limpa.startswith("test result:"):
            tem_execucao_teste = True
        if not limpa.startswith("{"):
            continue
        try:
            objeto = json.loads(limpa)
        except json.JSONDecodeError:
            continue
        if not isinstance(objeto, dict):
            continue
        motivo = objeto.get("reason")
        if motivo == "build-finished":
            if objeto.get("success") is True:
                build_finished = True
            elif objeto.get("success") is False:
                build_finished = False
            continue
        if motivo != "compiler-message":
            continue
        mensagem = objeto.get("message")
        if not isinstance(mensagem, dict):
            continue
        if mensagem.get("level") != "error":
            continue
        spans = mensagem.get("spans") or []
        primarios = [s for s in spans if isinstance(s, dict) and s.get("is_primary")]
        usados = primarios or [s for s in spans if isinstance(s, dict)]
        locais = []
        for span in usados:
            arquivo = span.get("file_name") or ""
            linha_num = span.get("line_start") or 0
            if arquivo:
                locais.append((str(arquivo), int(linha_num)))
        texto_mensagem = str(mensagem.get("message") or "")
        if not locais and mensagem.get("code") is None and texto_mensagem.startswith("aborting due to "):
            continue
        erros.append({"mensagem": texto_mensagem, "locais": locais})
    if erros:
        return erros
    if build_finished is True or tem_execucao_teste:
        return []
    i = 0
    while i < len(linhas):
        linha = linhas[i]
        if re.match(r"^\s*error\[[^\]]+\]:", linha):
            locais = []
            j = i + 1
            while j < len(linhas) and j < i + 8:
                m = re.match(r"^\s*-->\s+(.+?):(\d+):\d+\s*$", linhas[j])
                if m:
                    locais.append((m.group(1), int(m.group(2))))
                if re.match(r"^\s*error\[[^\]]+\]:", linhas[j]):
                    break
                j += 1
            erros.append({"mensagem": linha.strip(), "locais": locais})
        i += 1
    if not erros:
        for linha in linhas:
            if "could not compile" in linha:
                erros.append({"mensagem": linha.strip(), "locais": []})
                break
    if not erros and build_finished is False:
        erros.append({"mensagem": "falha de compilação", "locais": []})
    return erros


def interpretar_saida_teste(codigo, saida, nome_teste):
    if codigo == 124:
        return {"tipo": "timeout"}
    texto = limpar_ansi(saida)
    erros = parse_erros_compilacao(texto)
    if erros:
        return {"tipo": "compile", "erros": erros}
    status_encontrado = None
    padrao = re.compile(r"^test\s+(\S+)\s+\.\.\.\s+(ok|FAILED|ignored)\b")
    for linha in texto.splitlines():
        m = padrao.match(linha.strip())
        if m and (m.group(1) == nome_teste or m.group(1).endswith("::" + nome_teste)):
            status_encontrado = m.group(2)
    if status_encontrado == "ok":
        if codigo == 0:
            return {"tipo": "passed"}
        return {"tipo": "red"}
    if status_encontrado == "FAILED":
        return {"tipo": "red"}
    if status_encontrado == "ignored":
        if codigo == 0:
            return {"tipo": "ignored"}
        return {"tipo": "red"}
    if codigo == 0:
        return {"tipo": "absent"}
    return {"tipo": "red"}


def executar_cargo_na_base(worktree, pacote, alvo, nome, todas_features, timeout="10m"):
    comando = [
        "timeout",
        timeout,
        "cargo",
        "test",
        "--locked",
        "-p",
        pacote,
        "--test",
        alvo,
    ]
    if todas_features:
        comando.append("--all-features")
    comando += ["--message-format=json", "--", nome, "--exact"]
    ambiente = os.environ.copy()
    ambiente["CARGO_TERM_COLOR"] = "never"
    ambiente.setdefault("CARIMBAR_PRODUCAO", "0")
    resultado = subprocess.run(
        comando,
        cwd=worktree,
        capture_output=True,
        text=True,
        env=ambiente,
        check=False,
    )
    saida = (resultado.stdout or "") + "\n" + (resultado.stderr or "")
    return ResultadoCargo(resultado.returncode, saida)


def normalizar_caminho_erro(worktree, caminho):
    bruto = caminho.strip()
    if os.path.isabs(bruto):
        absoluto = os.path.realpath(bruto)
        raiz = os.path.realpath(worktree)
        try:
            relativo = os.path.relpath(absoluto, raiz)
        except ValueError:
            relativo = bruto
        if not relativo.startswith(".."):
            return relativo.replace(os.sep, "/")
        if "crates/" in relativo:
            return relativo[relativo.index("crates/"):].replace(os.sep, "/")
    normalizado = posixpath.normpath(bruto.replace("\\", "/"))
    while normalizado.startswith("./"):
        normalizado = normalizado[2:]
    if normalizado.startswith("crates/"):
        return normalizado
    if "crates/" in normalizado:
        return normalizado[normalizado.index("crates/"):]
    return normalizado


def listar_funcoes_arvore(worktree):
    funcoes_por_arquivo = {}
    raiz = os.path.join(worktree, "crates")
    if not os.path.isdir(raiz):
        return funcoes_por_arquivo
    for crate in sorted(os.listdir(raiz)):
        base_tests = os.path.join(raiz, crate, "tests")
        if not os.path.isdir(base_tests):
            continue
        for diretorio, _, arquivos in os.walk(base_tests):
            for nome_arquivo in sorted(arquivos):
                if not nome_arquivo.endswith(".rs"):
                    continue
                absoluto = os.path.join(diretorio, nome_arquivo)
                relativo = os.path.relpath(absoluto, worktree).replace(os.sep, "/")
                try:
                    with open(absoluto, "r", encoding="utf-8") as arquivo:
                        texto = arquivo.read()
                except (OSError, UnicodeDecodeError):
                    continue
                funcoes_por_arquivo[relativo] = comum.analisar_arquivo_rust(texto, relativo)
    return funcoes_por_arquivo


def _montar_grafo(funcoes_por_arquivo):
    por_chave = {}
    por_crate = {}
    for arquivo, funcoes in funcoes_por_arquivo.items():
        partes = arquivo.split("/")
        crate = partes[1] if len(partes) > 1 else ""
        for funcao in funcoes:
            chave = (funcao.arquivo, funcao.nome_completo)
            por_chave[chave] = funcao
            por_crate.setdefault(crate, []).append(funcao)
    arestas = {}
    for crate, funcoes in por_crate.items():
        por_nome = {}
        for funcao in funcoes:
            por_nome.setdefault(funcao.nome, []).append(funcao)
        for funcao in funcoes:
            chave = (funcao.arquivo, funcao.nome_completo)
            destinos = set()
            for chamada in funcao.chamadas:
                for alvo in por_nome.get(chamada, []):
                    if not alvo.eh_teste:
                        destinos.add((alvo.arquivo, alvo.nome_completo))
            arestas[chave] = destinos
    return por_chave, arestas


def _alcancaveis(inicio, arestas):
    visitados = set()
    pilha = [inicio]
    while pilha:
        atual = pilha.pop()
        for destino in arestas.get(atual, ()):
            if destino not in visitados:
                visitados.add(destino)
                pilha.append(destino)
    return visitados


def atribuir_erros_compilacao(worktree, erros, selecionados):
    funcoes_por_arquivo = listar_funcoes_arvore(worktree)
    por_chave, arestas = _montar_grafo(funcoes_por_arquivo)
    selecionadas_por_crate = {}
    for teste in selecionados:
        selecionadas_por_crate.setdefault(teste.crate, []).append(teste)
    alcance = {}
    for teste in selecionados:
        alcance[teste.chave] = _alcancaveis(teste.chave, arestas)
    atribuidos = {}
    nao_atribuiveis = []
    for erro in erros:
        locais = erro.get("locais") or []
        if not locais:
            nao_atribuiveis.append("<desconhecido>:0")
            continue
        atribuicao_erro = {}
        primeiro_local = None
        for bruto, linha in locais:
            relativo = normalizar_caminho_erro(worktree, bruto)
            local = f"{relativo}:{linha}"
            if primeiro_local is None:
                primeiro_local = local
            funcoes = funcoes_por_arquivo.get(relativo, [])
            contendo = [f for f in funcoes if f.linha_inicio <= linha <= f.linha_fim]
            if not contendo:
                continue
            contendo.sort(key=lambda f: (f.fim - f.inicio))
            funcao = contendo[0]
            if funcao.eh_teste:
                chave = (funcao.arquivo, funcao.nome_completo)
                if any(t.chave == chave for t in selecionados):
                    atribuicao_erro.setdefault(chave, []).append(local)
            else:
                chave_helper = (funcao.arquivo, funcao.nome_completo)
                partes = relativo.split("/")
                crate = partes[1] if len(partes) > 1 else ""
                for teste in selecionadas_por_crate.get(crate, []):
                    if chave_helper in alcance.get(teste.chave, set()):
                        atribuicao_erro.setdefault(teste.chave, []).append(local)
        if atribuicao_erro:
            for chave, locais_teste in atribuicao_erro.items():
                atribuidos.setdefault(chave, []).extend(locais_teste)
        else:
            nao_atribuiveis.append(primeiro_local or "<desconhecido>:0")
    return atribuidos, nao_atribuiveis


def remover_funcoes_da_arvore(worktree, chaves):
    arquivos = sorted({arquivo for arquivo, _ in chaves})
    for relativo in arquivos:
        caminho = os.path.join(worktree, relativo)
        if not os.path.isfile(caminho):
            continue
        with open(caminho, "r", encoding="utf-8") as arquivo:
            texto = arquivo.read()
        funcoes = comum.analisar_arquivo_rust(texto, relativo)
        spans = []
        for funcao in funcoes:
            if (funcao.arquivo, funcao.nome_completo) in chaves:
                spans.append((funcao.inicio, funcao.fim))
        if not spans:
            continue
        spans.sort(reverse=True)
        novo = texto
        for inicio, fim in spans:
            novo = novo[:inicio] + novo[fim:]
        with open(caminho, "w", encoding="utf-8") as arquivo:
            arquivo.write(novo)


def ajudantes_exclusivos(worktree, removidos_compilacao, removidos_ja):
    funcoes_por_arquivo = listar_funcoes_arvore(worktree)
    por_chave, arestas = _montar_grafo(funcoes_por_arquivo)
    removidos_por_alvo = set(removidos_compilacao) | set(removidos_ja)
    alcance_removidos = set()
    for chave in removidos_compilacao:
        if chave in por_chave:
            alcance_removidos |= _alcancaveis(chave, arestas)
    alcance_restantes = set()
    for chave, funcao in por_chave.items():
        if funcao.eh_teste and chave not in removidos_por_alvo:
            alcance_restantes |= _alcancaveis(chave, arestas)
    return alcance_removidos - alcance_restantes


def rodar_prova_na_base(worktree, selecionados, executor=None, timeout="10m"):
    if executor is None:
        executor = executar_cargo_na_base
    passes = [
        ("all-features", True, lambda t: t.executavel_todas),
        ("default-features", False, lambda t: t.cfg_not_nfe_sha1 and t.executavel_padrao),
    ]
    resultados = {}
    removidos = set()

    def registrar(teste, pass_nome, resultado):
        resultados.setdefault(teste.chave, {})[pass_nome] = resultado

    for pass_nome, todas_features, aplicavel in passes:
        aplicaveis = [t for t in selecionados if aplicavel(t)]
        if not aplicaveis:
            continue
        resultados_pass = {}
        while True:
            pendentes = [
                t for t in aplicaveis
                if t.chave not in resultados_pass and t.chave not in removidos
            ]
            if not pendentes:
                break
            teste = pendentes[0]
            resposta = executor(
                worktree,
                teste.pacote,
                teste.alvo,
                teste.nome_completo,
                todas_features,
            )
            saida = resposta.saida
            if resposta.codigo == 124:
                resultado = {"tipo": "timeout"}
            else:
                interpretado = interpretar_saida_teste(resposta.codigo, saida, teste.nome_completo)
                if interpretado.get("tipo") != "compile":
                    resultado = interpretado
                else:
                    erros = interpretado.get("erros") or []
                    atribuidos, nao_atribuiveis = atribuir_erros_compilacao(
                        worktree, erros, selecionados
                    )
                    novos = {chave: locs for chave, locs in atribuidos.items() if chave not in removidos}
                    if novos:
                        for chave, locs in novos.items():
                            alvo = next((t for t in selecionados if t.chave == chave), None)
                            if alvo is not None and alvo in aplicaveis:
                                resultado_teste = {
                                    "tipo": "compile",
                                    "local": locs[0] if locs else "<desconhecido>:0",
                                }
                                resultados_pass[chave] = resultado_teste
                                registrar(alvo, pass_nome, resultado_teste)
                        exclusivos = ajudantes_exclusivos(
                            worktree, set(novos.keys()), removidos
                        )
                        chaves_remover = set(novos.keys()) | exclusivos
                        remover_funcoes_da_arvore(worktree, chaves_remover)
                        removidos |= chaves_remover
                        if nao_atribuiveis:
                            local = nao_atribuiveis[0]
                            for restante in pendentes:
                                if restante.chave in removidos or restante.chave in resultados_pass:
                                    continue
                                resultado_na = {"tipo": "unattributable", "local": local}
                                resultados_pass[restante.chave] = resultado_na
                                registrar(restante, pass_nome, resultado_na)
                            break
                        continue
                    if nao_atribuiveis:
                        local = nao_atribuiveis[0]
                        for restante in pendentes:
                            if restante.chave in resultados_pass:
                                continue
                            resultado_na = {"tipo": "unattributable", "local": local}
                            resultados_pass[restante.chave] = resultado_na
                            registrar(restante, pass_nome, resultado_na)
                        break
                    local = "<desconhecido>:0"
                    for restante in pendentes:
                        if restante.chave in resultados_pass:
                            continue
                        resultado_na = {"tipo": "unattributable", "local": local}
                        resultados_pass[restante.chave] = resultado_na
                        registrar(restante, pass_nome, resultado_na)
                    break
            resultados_pass[teste.chave] = resultado
            registrar(teste, pass_nome, resultado)

    vereditos = []
    for teste in selecionados:
        passos_aplicaveis = []
        if teste.executavel_todas:
            passos_aplicaveis.append("all-features")
        if teste.cfg_not_nfe_sha1 and teste.executavel_padrao:
            passos_aplicaveis.append("default-features")
        if not passos_aplicaveis:
            vereditos.append((teste, f"não executável aqui: {teste.nome_completo}", True))
            continue
        falhas = []
        reds = []
        for pass_nome in passos_aplicaveis:
            res = resultados.get(teste.chave, {}).get(pass_nome)
            if res is None:
                falhas.append(f"passou na base: {teste.nome_completo}")
                continue
            tipo = res.get("tipo")
            if tipo in ("red", "compile", "timeout"):
                reds.append(res)
            elif tipo == "passed":
                falhas.append(f"passou na base: {teste.nome_completo}")
            elif tipo in ("ignored", "absent"):
                falhas.append(f"passou na base: {teste.nome_completo}")
            elif tipo == "unattributable":
                falhas.append(f"vermelho não atribuível: {res.get('local')}")
            else:
                falhas.append(f"vermelho não atribuível: {res.get('local', '<desconhecido>:0')}")
        if falhas:
            vereditos.append((teste, "; ".join(dict.fromkeys(falhas)), False))
            continue
        if any(r.get("tipo") == "timeout" for r in reds):
            vereditos.append((teste, f"teste travou na base: {teste.nome_completo}", True))
        elif any(r.get("tipo") == "compile" for r in reds):
            local = next((r.get("local") for r in reds if r.get("tipo") == "compile"), "")
            vereditos.append(
                (teste, f"vermelho: {teste.nome_completo} (erro de compilação em {local})", True)
            )
        else:
            vereditos.append((teste, f"vermelho: {teste.nome_completo}", True))
    return vereditos


def executar_cli(repo, base_ref, labels, corpo, executor=None):
    base = comum.merge_base(repo, base_ref)
    producao = comum.arquivos_producao_alterados(repo, base)
    isencao_ok, erro_isencao, isento_b, motivo = comum.avaliar_isencao(labels, corpo)
    removidos = testes_removidos(repo, base)
    isento_a = len(producao) == 0
    valvulas = comum.coletar_valvulas(
        repo,
        base,
        labels,
        corpo,
        exempt_a=isento_a,
        removidos=removidos,
    )
    linhas = ["## prova-de-vermelho"]
    if not isencao_ok:
        linhas.append(erro_isencao)
        linhas.extend(comum.criar_bloco_valvulas(valvulas))
        return 1, linhas
    if isento_a:
        linhas.append("isento: PR não altera código de produção")
        linhas.append("testes #[test] removidos pelo PR:")
        if removidos:
            for removido in removidos:
                linhas.append(f"- {removido}")
        else:
            linhas.append("- nenhum")
        linhas.extend(comum.criar_bloco_valvulas(valvulas))
        return 0, linhas
    if isento_b:
        linhas.append(f"isento: rótulo sem-vermelho: {motivo}")
        linhas.extend(comum.criar_bloco_valvulas(valvulas))
        return 0, linhas
    selecionados = selecionar_testes(repo, base)
    if not selecionados:
        linhas.append("nenhum teste prova a mudança")
        linhas.extend(comum.criar_bloco_valvulas(valvulas))
        return 1, linhas
    worktree = preparar_arvore_base(repo, base, selecionados)
    try:
        vereditos = rodar_prova_na_base(worktree, selecionados, executor=executor)
    finally:
        remover_arvore_base(repo, worktree)
    linhas.append("testes selecionados:")
    codigo = 0
    for teste, veredito, ok in vereditos:
        linhas.append(f"- {teste.arquivo} [{teste.alvo}::{teste.nome_completo}]: {veredito}")
        if not ok:
            codigo = 1
    linhas.extend(comum.criar_bloco_valvulas(valvulas))
    return codigo, linhas


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--repo", default=".")
    parser.add_argument("--base", default=os.environ.get("BASE_SHA", "origin/main"))
    args = parser.parse_args(argv)
    labels = comum.ler_labels(os.environ.get("PR_LABELS", ""))
    corpo = os.environ.get("PR_BODY", "")
    try:
        codigo, linhas = executar_cli(args.repo, args.base, labels, corpo)
    except Exception as erro:
        codigo = 1
        linhas = ["## prova-de-vermelho", f"erro: {erro}"]
    comum.escrever_resumo(linhas)
    return codigo


if __name__ == "__main__":
    sys.exit(main())
