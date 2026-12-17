#!/usr/bin/env python3
import json
import os
import posixpath
import re
import subprocess
import sys
import tomllib
from dataclasses import dataclass


@dataclass
class Token:
    valor: str
    inicio: int
    fim: int


@dataclass
class Atributo:
    nome: str
    tokens: list
    inicio: int
    fim: int


@dataclass
class FuncaoRust:
    arquivo: str
    nome: str
    nome_completo: str
    eh_teste: bool
    ignorada: bool
    cfgs: list
    inicio: int
    fim: int
    inicio_corpo: int
    fim_corpo: int
    corpo_tokens: list
    chamadas: set
    caminhos_chamadas: set
    linha_inicio: int
    linha_fim: int
    dentro_proptest: bool

    @property
    def chave(self):
        return (
            self.arquivo,
            self.nome_completo,
            tuple(tuple(cfg) for cfg in self.cfgs),
        )


def rodar_git(repo, args, text=True):
    return subprocess.run(
        ["git", "-C", repo] + args,
        capture_output=True,
        text=text,
        errors="replace" if text else None,
        check=False,
    )


def primeiro_pai_merge(repo, ref="HEAD"):
    resultado = rodar_git(repo, ["rev-list", "--parents", "-n", "1", ref])
    if resultado.returncode != 0:
        raise RuntimeError(resultado.stderr.strip() or "rev-list falhou")
    partes = resultado.stdout.strip().split()
    if len(partes) < 3:
        raise RuntimeError(f"{ref} não é merge commit")
    return partes[1]


def merge_base(repo, base_ref, head="HEAD"):
    resultado = rodar_git(repo, ["merge-base", base_ref, head])
    if resultado.returncode != 0:
        raise RuntimeError(resultado.stderr.strip() or "merge-base falhou")
    return resultado.stdout.strip()


def arquivos_alterados(repo, base_ref, head="HEAD"):
    base = merge_base(repo, base_ref, head)
    resultado = rodar_git(repo, ["diff", "--no-renames", "--name-only", "-z", base, head, "--"], text=False)
    if resultado.returncode != 0:
        raise RuntimeError(resultado.stderr.decode("utf-8", "replace"))
    brutos = resultado.stdout.split(b"\0")
    return sorted(p for p in (b.decode("utf-8", "surrogateescape") for b in brutos) if p)


def git_mostrar_texto(repo, ref, caminho):
    resultado = rodar_git(repo, ["show", f"{ref}:{caminho}"], text=False)
    if resultado.returncode != 0:
        return None
    return resultado.stdout.decode("utf-8", "replace")


def git_mostrar_bytes(repo, ref, caminho):
    resultado = rodar_git(repo, ["show", f"{ref}:{caminho}"], text=False)
    if resultado.returncode != 0:
        return None
    return resultado.stdout


def git_existe(repo, ref, caminho):
    resultado = rodar_git(repo, ["cat-file", "-e", f"{ref}:{caminho}"], text=False)
    return resultado.returncode == 0


def git_listar(repo, ref, filtro):
    resultado = rodar_git(repo, ["ls-tree", "-r", "-z", "--name-only", ref, "--", "crates"], text=False)
    if resultado.returncode != 0:
        return []
    caminhos = [b.decode("utf-8", "surrogateescape") for b in resultado.stdout.split(b"\0") if b]
    return sorted(p for p in caminhos if filtro(p))


def _fim_string_simples(texto, aspas, n):
    j = aspas + 1
    while j < n:
        if texto[j] == "\\":
            j += 2
            continue
        if texto[j] == '"':
            return j + 1
        j += 1
    return n


def _tentar_raw_string(texto, i, n):
    for prefixo in ("br", "cr", "r"):
        if texto.startswith(prefixo, i):
            j = i + len(prefixo)
            while j < n and texto[j] == "#":
                j += 1
            if j < n and texto[j] == '"':
                hashes = j - (i + len(prefixo))
                fechamento = '"' + ("#" * hashes)
                k = texto.find(fechamento, j + 1)
                if k == -1:
                    return n
                return k + len(fechamento)
    return None


def tokenizar_rust(texto):
    tokens = []
    i = 0
    n = len(texto)
    while i < n:
        c = texto[i]
        if c.isspace():
            i += 1
            continue
        if c == "/" and i + 1 < n and texto[i + 1] == "/":
            j = texto.find("\n", i + 2)
            i = n if j == -1 else j + 1
            continue
        if c == "/" and i + 1 < n and texto[i + 1] == "*":
            profundidade = 1
            j = i + 2
            while j < n and profundidade > 0:
                if texto.startswith("/*", j):
                    profundidade += 1
                    j += 2
                elif texto.startswith("*/", j):
                    profundidade -= 1
                    j += 2
                else:
                    j += 1
            i = j
            continue
        inicio = i
        raw_fim = _tentar_raw_string(texto, i, n)
        if raw_fim is not None:
            tokens.append(Token(texto[inicio:raw_fim], inicio, raw_fim))
            i = raw_fim
            continue
        if c in ("b", "c") and i + 1 < n and texto[i + 1] == '"':
            fim = _fim_string_simples(texto, i + 1, n)
            tokens.append(Token(texto[inicio:fim], inicio, fim))
            i = fim
            continue
        if c == '"':
            fim = _fim_string_simples(texto, i, n)
            tokens.append(Token(texto[inicio:fim], inicio, fim))
            i = fim
            continue
        if c in ("b", "c") and i + 1 < n and texto[i + 1] == "'":
            c2 = texto[i + 1]
            j = i + 2
            while j < n:
                if texto[j] == "\\":
                    j += 2
                    continue
                if texto[j] == c2:
                    j += 1
                    break
                j += 1
            tokens.append(Token(texto[inicio:j], inicio, j))
            i = j
            continue
        if c == "'":
            if i + 2 < n and texto[i + 1] != "\\" and texto[i + 2] == "'":
                tokens.append(Token(texto[inicio:i + 3], inicio, i + 3))
                i += 3
                continue
            if i + 1 < n and texto[i + 1] == "\\":
                j = i + 2
                fim = None
                while j < n and j < i + 16:
                    if texto[j] == "\\":
                        j += 2
                        continue
                    if texto[j] == "'":
                        fim = j + 1
                        break
                    j += 1
                if fim is not None:
                    tokens.append(Token(texto[inicio:fim], inicio, fim))
                    i = fim
                    continue
            j = i + 1
            while j < n and (texto[j].isalnum() or texto[j] == "_"):
                j += 1
            if j > i + 1:
                tokens.append(Token(texto[inicio:j], inicio, j))
                i = j
                continue
            tokens.append(Token(c, inicio, i + 1))
            i += 1
            continue
        if c.isalpha() or c == "_" or ord(c) > 127:
            j = i + 1
            while j < n and (texto[j].isalnum() or texto[j] == "_" or ord(texto[j]) > 127):
                j += 1
            tokens.append(Token(texto[inicio:j], inicio, j))
            i = j
            continue
        if c.isdigit():
            j = i + 1
            while j < n and (texto[j].isalnum() or texto[j] == "_"):
                j += 1
            if j < n and texto[j] == "." and j + 1 < n and texto[j + 1].isdigit():
                j += 1
                while j < n and (texto[j].isalnum() or texto[j] == "_"):
                    j += 1
            tokens.append(Token(texto[inicio:j], inicio, j))
            i = j
            continue
        tokens.append(Token(c, inicio, i + 1))
        i += 1
    return tokens


def achar_fechamento(tokens, indice, limite):
    pares = {"(": ")", "[": "]", "{": "}"}
    pilha = []
    k = indice
    while k < limite:
        v = tokens[k].valor
        if v in pares:
            pilha.append(pares[v])
        elif v in (")", "]", "}"):
            if pilha and pilha[-1] == v:
                pilha.pop()
            elif pilha:
                pilha.pop()
            if not pilha:
                return k
        k += 1
    return limite - 1


def ler_atributo(tokens, indice, limite):
    if indice >= limite or tokens[indice].valor != "#":
        return None
    j = indice + 1
    interno = False
    if j < limite and tokens[j].valor == "!":
        interno = True
        j += 1
    if j >= limite or tokens[j].valor != "[":
        return None
    fechamento = achar_fechamento(tokens, j, limite)
    valores = [t.valor for t in tokens[j + 1:fechamento]]
    caminho = []
    k = 0
    while k < len(valores) and valores[k] not in ("(", "=", "!"):
        if valores[k] != "::":
            caminho.append(valores[k])
        k += 1
    nome = caminho[-1] if caminho else ""
    atributo = Atributo(
        nome=nome,
        tokens=valores,
        inicio=tokens[indice].inicio,
        fim=tokens[fechamento].fim,
    )
    return atributo, fechamento + 1, interno


def payload_cfg(atributo):
    valores = atributo.tokens
    if len(valores) >= 3 and valores[1] == "(" and valores[-1] == ")":
        return valores[2:-1]
    if len(valores) >= 2 and valores[0] == "cfg":
        return valores[1:]
    return []


PALAVRAS_RUST = {
    "if", "while", "for", "match", "loop", "return", "let", "fn", "in",
    "as", "where", "move", "async", "await", "unsafe", "const", "mut",
    "pub", "impl", "trait", "struct", "enum", "mod", "use", "type",
    "static", "else", "break", "continue", "ref", "self", "Self", "super",
    "crate",
}


def _eh_identificador(valor):
    return bool(valor) and (valor[0].isalpha() or valor[0] == "_" or ord(valor[0]) > 127)


def extrair_chamadas(valores):
    chamadas = set()
    for k, v in enumerate(valores):
        if not _eh_identificador(v) or v in PALAVRAS_RUST:
            continue
        if k + 1 < len(valores) and valores[k + 1] == "(":
            chamadas.add(v)
        elif k + 1 < len(valores) and valores[k + 1] == "::":
            p = k + 2
            if p < len(valores) and valores[p] == "<":
                nivel = 1
                p += 1
                while p < len(valores) and nivel > 0:
                    if valores[p] == "<":
                        nivel += 1
                    elif valores[p] == ">":
                        nivel -= 1
                    p += 1
            if p < len(valores) and valores[p] == "(":
                chamadas.add(v)
    return chamadas


def extrair_caminhos_chamadas(valores):
    caminhos = set()
    for i, v in enumerate(valores):
        if v != "(":
            continue
        j = i - 1
        if j >= 0 and valores[j] == ">":
            nivel = 1
            j -= 1
            while j >= 0 and nivel > 0:
                if valores[j] == ">":
                    nivel += 1
                elif valores[j] == "<":
                    nivel -= 1
                j -= 1
            if j >= 0 and valores[j] == "::" and j - 1 >= 0 and _eh_identificador(valores[j - 1]):
                j -= 1
        if j < 0 or not _eh_identificador(valores[j]) or valores[j] in PALAVRAS_RUST:
            continue
        segmentos = [valores[j]]
        k = j
        while (
            k - 2 >= 0
            and valores[k - 1] == "::"
            and _eh_identificador(valores[k - 2])
        ):
            segmentos.insert(0, valores[k - 2])
            k -= 2
        caminhos.add("::".join(segmentos))
    return caminhos


def analisar_arquivo_rust(texto, arquivo):
    tokens = tokenizar_rust(texto)
    funcoes = []

    def linha_em(pos):
        return texto.count("\n", 0, pos) + 1

    def ruido_cfg(atributos):
        resultado = []
        for atributo in atributos:
            if atributo.nome == "cfg":
                resultado.append(payload_cfg(atributo))
        return resultado

    def tem_nome(atributos, nome):
        for atributo in atributos:
            if atributo.nome == nome:
                return True
        return False

    def tem_ignore_cfg_attr(atributos):
        for atributo in atributos:
            if atributo.nome == "cfg_attr" and "ignore" in atributo.tokens:
                return True
        return False

    def parse_escopo(indice, limite, mod_path, cfgs_herdado, em_proptest):
        pendentes = []
        cfgs_escopo = list(cfgs_herdado)
        i = indice
        while i < limite:
            v = tokens[i].valor
            if v == "#":
                lido = ler_atributo(tokens, i, limite)
                if lido is not None:
                    atributo, nxt, interno = lido
                    if interno:
                        if atributo.nome == "cfg":
                            cfgs_escopo.append(payload_cfg(atributo))
                    else:
                        pendentes.append(atributo)
                    i = nxt
                    continue
                i += 1
                continue
            if v == "pub":
                j = i + 1
                if j < limite and tokens[j].valor == "(":
                    j = achar_fechamento(tokens, j, limite) + 1
                i = j
                continue
            if v in ("async", "unsafe", "default"):
                i += 1
                continue
            if v == "const" and i + 1 < limite and tokens[i + 1].valor in ("fn", "unsafe", "async", "extern"):
                i += 1
                continue
            if v == "extern":
                j = i + 1
                if j < limite and tokens[j].valor.startswith('"'):
                    j += 1
                if j < limite and tokens[j].valor == "crate":
                    while j < limite and tokens[j].valor != ";":
                        j += 1
                    i = min(j + 1, limite)
                    pendentes = []
                    continue
                i = j
                continue
            if v == "mod" and i + 1 < limite:
                nome_mod = tokens[i + 1].valor
                j = i + 2
                if j < limite and tokens[j].valor == "{":
                    fechamento = achar_fechamento(tokens, j, limite)
                    cfgs_mod = cfgs_escopo + ruido_cfg(pendentes)
                    parse_escopo(j + 1, fechamento, mod_path + [nome_mod], cfgs_mod, em_proptest)
                    i = fechamento + 1
                    pendentes = []
                    continue
                while j < limite and tokens[j].valor != ";":
                    j += 1
                i = min(j + 1, limite)
                pendentes = []
                continue
            if v == "proptest" and i + 2 < limite and tokens[i + 1].valor == "!" and tokens[i + 2].valor in ("{", "(", "["):
                abertura = i + 2
                fechamento = achar_fechamento(tokens, abertura, limite)
                cfgs_prop = cfgs_escopo + ruido_cfg(pendentes)
                parse_escopo(abertura + 1, fechamento, mod_path, cfgs_prop, True)
                i = fechamento + 1
                pendentes = []
                continue
            if v in ("impl", "trait"):
                j = i + 1
                achou = False
                while j < limite:
                    if tokens[j].valor in ("(", "["):
                        j = achar_fechamento(tokens, j, limite) + 1
                        continue
                    if tokens[j].valor == "{":
                        fechamento = achar_fechamento(tokens, j, limite)
                        cfgs_impl = cfgs_escopo + ruido_cfg(pendentes)
                        parse_escopo(j + 1, fechamento, mod_path, cfgs_impl, em_proptest)
                        i = fechamento + 1
                        pendentes = []
                        achou = True
                        break
                    if tokens[j].valor == ";":
                        i = j + 1
                        pendentes = []
                        achou = True
                        break
                    j += 1
                if not achou:
                    i = limite
                continue
            if v in ("struct", "enum", "union"):
                j = i + 1
                while j < limite:
                    if tokens[j].valor == "{":
                        j = achar_fechamento(tokens, j, limite) + 1
                        break
                    if tokens[j].valor == ";":
                        j += 1
                        break
                    if tokens[j].valor == "(":
                        j = achar_fechamento(tokens, j, limite) + 1
                        continue
                    j += 1
                i = j
                pendentes = []
                continue
            if v in ("use", "type", "static"):
                while i < limite and tokens[i].valor != ";":
                    i += 1
                i = min(i + 1, limite)
                pendentes = []
                continue
            if v == "const":
                while i < limite and tokens[i].valor != ";":
                    i += 1
                i = min(i + 1, limite)
                pendentes = []
                continue
            if v in ("macro_rules", "macro"):
                j = i + 1
                while j < limite and tokens[j].valor not in ("{", ";"):
                    j += 1
                if j < limite and tokens[j].valor == "{":
                    j = achar_fechamento(tokens, j, limite) + 1
                else:
                    j = min(j + 1, limite)
                i = j
                pendentes = []
                continue
            if v == "fn" and i + 1 < limite:
                nome = tokens[i + 1].valor
                j = i + 2
                abertura = None
                while j < limite:
                    if tokens[j].valor in ("(", "["):
                        j = achar_fechamento(tokens, j, limite) + 1
                        continue
                    if tokens[j].valor == ";":
                        break
                    if tokens[j].valor == "{":
                        abertura = j
                        break
                    j += 1
                if abertura is None:
                    i = min(j + 1, limite)
                    pendentes = []
                    continue
                fechamento = achar_fechamento(tokens, abertura, limite)
                cfgs = cfgs_escopo + ruido_cfg(pendentes)
                eh_teste = tem_nome(pendentes, "test")
                ignorada = tem_nome(pendentes, "ignore") or tem_ignore_cfg_attr(pendentes)
                corpo_valores = [t.valor for t in tokens[abertura + 1:fechamento]]
                inicio = pendentes[0].inicio if pendentes else tokens[i].inicio
                fim = tokens[fechamento].fim
                nome_completo = "::".join(mod_path + [nome])
                funcao = FuncaoRust(
                    arquivo=arquivo,
                    nome=nome,
                    nome_completo=nome_completo,
                    eh_teste=eh_teste,
                    ignorada=ignorada,
                    cfgs=cfgs,
                    inicio=inicio,
                    fim=fim,
                    inicio_corpo=tokens[abertura].fim,
                    fim_corpo=tokens[fechamento].inicio,
                    corpo_tokens=corpo_valores,
                    chamadas=extrair_chamadas(corpo_valores),
                    caminhos_chamadas=extrair_caminhos_chamadas(corpo_valores),
                    linha_inicio=linha_em(inicio),
                    linha_fim=linha_em(fim),
                    dentro_proptest=em_proptest,
                )
                funcoes.append(funcao)
                i = fechamento + 1
                pendentes = []
                continue
            if (v[0].isalpha() or v[0] == "_") and i + 1 < limite and tokens[i + 1].valor == "!":
                j = i + 2
                if j < limite and tokens[j].valor in ("{", "(", "["):
                    fechamento = achar_fechamento(tokens, j, limite)
                    i = fechamento + 1
                    pendentes = []
                    continue
            i += 1
            pendentes = []

    parse_escopo(0, len(tokens), [], [], False)
    return funcoes


def decodificar_string_rust(bruto):
    m = re.match(r'^(?:b|c)?r(#*)"(.*)"\1$', bruto, re.S)
    if m:
        return m.group(2)
    s = bruto
    if s.startswith('b"') or s.startswith('c"'):
        s = s[2:-1]
    elif s.startswith('"') and s.endswith('"'):
        s = s[1:-1]
    return re.sub(r"\\(.)", r"\1", s)


def arquivos_embutidos(repo, ref="HEAD"):
    embutidos = set()
    fontes = git_listar(
        repo,
        ref,
        lambda p: p.startswith("crates/carimbar/src/") or p.startswith("crates/carimbar-cli/src/"),
    )
    for caminho in fontes:
        if not caminho.endswith(".rs"):
            continue
        texto = git_mostrar_texto(repo, ref, caminho)
        if texto is None:
            continue
        tokens = tokenizar_rust(texto)
        valores = [t.valor for t in tokens]
        for k in range(len(valores) - 4):
            if valores[k] not in ("include_str", "include_bytes"):
                continue
            if valores[k + 1] != "!" or valores[k + 2] != "(":
                continue
            literal = valores[k + 3]
            if not (literal.startswith('"') or "r" in literal[:3]):
                continue
            alvo = decodificar_string_rust(literal)
            resolvido = posixpath.normpath(posixpath.join(posixpath.dirname(caminho), alvo))
            if not resolvido.startswith("../") and not resolvido.startswith("/"):
                embutidos.add(resolvido)
    return sorted(embutidos)


def arquivos_producao_alterados(repo, base_ref, head="HEAD"):
    alterados = set(arquivos_alterados(repo, base_ref, head))
    producao = set()
    for caminho in alterados:
        if re.match(r"^crates/carimbar(?:-cli)?/src/.+\.rs$", caminho):
            producao.add(caminho)
        elif caminho in ("crates/carimbar/Cargo.toml", "crates/carimbar-cli/Cargo.toml"):
            producao.add(caminho)
        elif caminho.startswith("crates/carimbar/raizes/"):
            producao.add(caminho)
    embutidos = set(arquivos_embutidos(repo, head))
    producao |= alterados & embutidos
    producao = {p for p in producao if not p.startswith("crates/carimbar-py/")}
    return sorted(producao)


def ler_labels(valor):
    if valor is None:
        return []
    texto = valor.strip()
    if not texto:
        return []
    if texto.startswith("["):
        try:
            dados = json.loads(texto)
            if isinstance(dados, list):
                return [str(x) for x in dados]
        except json.JSONDecodeError:
            pass
    return [linha.strip() for linha in texto.splitlines() if linha.strip()]


def extrair_motivo_sem_vermelho(corpo):
    if corpo is None:
        return None
    for linha in corpo.splitlines():
        limpa = linha.strip()
        if limpa.startswith("Sem vermelho:"):
            motivo = limpa[len("Sem vermelho:"):].strip()
            if motivo:
                return motivo
    return None


def linhas_relevantes_corpo(corpo):
    if not corpo:
        return ()
    return tuple(
        linha.strip()
        for linha in corpo.splitlines()
        if linha.strip().startswith("Sem vermelho:")
    )


def edicao_relevante(evento):
    if not isinstance(evento, dict):
        return True
    if evento.get("action") != "edited":
        return True
    mudancas = evento.get("changes")
    if not isinstance(mudancas, dict):
        return False
    if "base" in mudancas:
        return True
    if "body" not in mudancas:
        return False
    corpo_mudanca = mudancas.get("body")
    antigo = corpo_mudanca.get("from") if isinstance(corpo_mudanca, dict) else ""
    pull = evento.get("pull_request")
    novo = pull.get("body") if isinstance(pull, dict) else ""
    return linhas_relevantes_corpo(antigo) != linhas_relevantes_corpo(novo)


def avaliar_isencao(labels, corpo):
    tem_rotulo = "sem-vermelho" in labels
    motivo = extrair_motivo_sem_vermelho(corpo)
    if tem_rotulo and not motivo:
        return False, "rótulo sem-vermelho exige linha 'Sem vermelho: <motivo>' no corpo do PR", False, None
    if tem_rotulo and motivo:
        return True, None, True, motivo
    return True, None, False, None


def expandir_features(tabela, nome, vistas):
    if nome in vistas:
        return
    vistas.add(nome)
    for item in tabela.get(nome, []) or []:
        if not isinstance(item, str):
            continue
        if item.startswith("dep:") or "/" in item:
            continue
        expandir_features(tabela, item, vistas)


def ler_features_cargo(repo, crate_dir, ref="HEAD"):
    texto = git_mostrar_texto(repo, ref, f"crates/{crate_dir}/Cargo.toml")
    if texto is None:
        caminho = os.path.join(repo, "crates", crate_dir, "Cargo.toml")
        if os.path.isfile(caminho):
            with open(caminho, "r", encoding="utf-8") as arquivo:
                texto = arquivo.read()
    if texto is None:
        return set(), set()
    try:
        dados = tomllib.loads(texto)
    except tomllib.TOMLDecodeError:
        return set(), set()
    tabela = dados.get("features", {})
    if not isinstance(tabela, dict):
        tabela = {}
    padrao = set()
    for item in tabela.get("default", []) or []:
        if isinstance(item, str) and not item.startswith("dep:") and "/" not in item:
            expandir_features(tabela, item, padrao)
    todas = set(tabela.keys())
    for chave in list(todas):
        if isinstance(tabela.get(chave), list):
            for item in tabela[chave]:
                if isinstance(item, str) and not item.startswith("dep:") and "/" not in item:
                    todas.add(item)
    return padrao, todas


def avaliar_cfg_tokens(valores, features):
    posicao = 0

    def expr():
        nonlocal posicao
        if posicao >= len(valores):
            return True
        v = valores[posicao]
        if v in ("all", "any", "not"):
            posicao += 1
            if posicao < len(valores) and valores[posicao] == "(":
                posicao += 1
            args = []
            while posicao < len(valores) and valores[posicao] != ")":
                if valores[posicao] == ",":
                    posicao += 1
                    continue
                args.append(expr())
            if posicao < len(valores) and valores[posicao] == ")":
                posicao += 1
            if v == "all":
                return all(args)
            if v == "any":
                return any(args)
            return not (args[0] if args else True)
        if v == "feature" and posicao + 2 < len(valores) and valores[posicao + 1] == "=":
            bruto = valores[posicao + 2]
            posicao += 3
            return decodificar_string_rust(bruto) in features
        if v in ("windows",):
            posicao += 1
            if posicao < len(valores) and valores[posicao] == "=":
                posicao += 2
            return False
        if v in ("unix", "debug_assertions", "test"):
            posicao += 1
            return True
        if v in ("target_os", "target_arch", "target_family", "target_env", "target_pointer_width", "target_endian", "panic", "target_feature", "target_has_atomic"):
            posicao += 1
            if posicao < len(valores) and valores[posicao] == "=":
                posicao += 2
            return True
        posicao += 1
        if posicao < len(valores) and valores[posicao] == "=":
            posicao += 2
        return True

    resultado = True
    while posicao < len(valores):
        if valores[posicao] == ",":
            posicao += 1
            continue
        if not expr():
            resultado = False
    return resultado


def funcao_executavel(funcao, features):
    if funcao.ignorada:
        return False
    for cfg in funcao.cfgs:
        if not avaliar_cfg_tokens(cfg, features):
            return False
    return True


def contem_cfg_not_nfe_sha1(funcao):
    sequencia = ["not", "(", "feature", "=", '"nfe-sha1"', ")"]
    for cfg in funcao.cfgs:
        for i in range(len(cfg) - len(sequencia) + 1):
            if cfg[i:i + len(sequencia)] == sequencia:
                return True
    return False


def criar_bloco_valvulas(itens):
    linhas = ["## VÁLVULAS USADAS"]
    if not itens:
        linhas.append("nenhuma")
    else:
        for item in itens:
            linhas.append(f"- {item}")
    return linhas


def escrever_resumo(linhas):
    texto = "\n".join(linhas) + "\n"
    sys.stdout.write(texto)
    sys.stdout.flush()
    destino = os.environ.get("GITHUB_STEP_SUMMARY")
    if destino:
        with open(destino, "a", encoding="utf-8") as arquivo:
            arquivo.write(texto)


def validar_regex_comum(regex):
    i = 0
    n = len(regex)
    em_classe = False
    while i < n:
        c = regex[i]
        if em_classe:
            if c == "\\":
                if i + 1 >= n:
                    return "escape incompleto"
                prox = regex[i + 1]
                if prox in "dDwWsS":
                    i += 2
                    continue
                if prox.isdigit():
                    return "backreference não é comum aos dialetos"
                if prox in "pP":
                    return "classe Unicode não é comum aos dialetos"
                if prox in "xuUN":
                    return "escape Unicode não é comum aos dialetos"
                if prox in "AzZ":
                    return "âncora dentro de classe não é comum aos dialetos"
                if prox.isalnum():
                    return f"escape \\{prox} não é comum aos dialetos"
                i += 2
                continue
            if c == "[" and i + 1 < n and regex[i + 1] == ":":
                return "classe POSIX não é comum aos dialetos"
            if c == "[":
                return "classe aninhada não é comum aos dialetos"
            if c in ("&", "-", "~") and i + 1 < n and regex[i + 1] == c:
                return "operação de classe não é comum aos dialetos"
            if c == "]":
                em_classe = False
            i += 1
            continue
        if c == "\\":
            if i + 1 >= n:
                return "escape incompleto"
            prox = regex[i + 1]
            if prox.isdigit():
                return "backreference não é comum aos dialetos"
            if prox in "dDwWsSbB":
                i += 2
                continue
            if prox in "nrtfv":
                i += 2
                continue
            if prox.isalnum():
                return f"escape \\{prox} não é comum aos dialetos"
            i += 2
            continue
        if c == "[":
            em_classe = True
            i += 1
            continue
        if c in "*+?" and i + 1 < n and regex[i + 1] == "+":
            return "quantificador possessivo não é comum aos dialetos"
        if c == "}" and i + 1 < n and regex[i + 1] == "+":
            return "quantificador possessivo não é comum aos dialetos"
        if c == "(" and i + 1 < n and regex[i + 1] == "?":
            if regex.startswith("(?:", i):
                i += 3
                continue
            return "grupo especial, lookaround, backreference ou flag inline não é comum aos dialetos"
        i += 1
    if em_classe:
        return "classe de caracteres não fechada"
    return None


def _nome_funcao_regex_valido(nome):
    segmento = r"[A-Za-z_][A-Za-z0-9_]*(?:<[A-Za-z0-9_, '&:*]+>)?"
    return re.fullmatch(rf"{segmento}(?:{re.escape('::')}{segmento})*", nome) is not None


def validar_exclusao_por_nome(regex):
    if re.search(r":\d+(?::\d+)?(?::|\b)", regex):
        return "exclusão por número de linha não é permitida; use o nome da função"
    if not regex.endswith("$"):
        return "exclusão deve terminar no nome da função"
    indice = regex.rfind(" in ")
    if indice != -1:
        if _nome_funcao_regex_valido(regex[indice + 4:-1]):
            return None
        return "exclusão deve exigir o nome da função"
    if ".*" in regex:
        sufixo = regex.rsplit(".*", 1)[1][:-1]
        if _nome_funcao_regex_valido(sufixo):
            return None
    return "exclusão deve exigir o nome da função"


def funcao_da_exclusao(regex):
    if not regex.endswith("$"):
        return None
    indice = regex.rfind(" in ")
    if indice != -1:
        nome = regex[indice + 4:-1]
    elif ".*" in regex:
        nome = regex.rsplit(".*", 1)[1][:-1]
    else:
        return None
    if "::" in nome:
        nome = nome.split("::")[-1]
    if _nome_funcao_regex_valido(nome):
        return nome
    return None


def localizar_linhas_itens_exclude_re(texto):
    linhas = texto.splitlines()
    inicio = None
    for i, linha in enumerate(linhas):
        if linha.lstrip().startswith("#"):
            continue
        if re.match(r"^\s*exclude_re\s*=", linha):
            inicio = i
            break
    if inicio is None:
        return []
    base_pos = sum(len(l) + 1 for l in linhas[:inicio])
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
    linhas_itens = []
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
            while j < n:
                if aspa == '"' and texto[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if texto[j] == aspa:
                    j += 1
                    break
                j += 1
            linhas_itens.append(linha_num)
            pos = j
            continue
        pos += 1
    return linhas_itens


def _ler_config_mutantes_bruta(texto):
    try:
        dados = tomllib.loads(texto)
    except tomllib.TOMLDecodeError as erro:
        return None, erro
    if not isinstance(dados, dict):
        return None, None
    valor = dados.get("exclude_re")
    if not isinstance(valor, list) or any(not isinstance(item, str) for item in valor):
        return None, None
    linhas = texto.splitlines()
    itens_localizados = localizar_linhas_itens_exclude_re(texto)
    if len(itens_localizados) != len(valor):
        itens_localizados = [0 for _ in valor]
    contagem_por_linha = {}
    for linha_num in itens_localizados:
        contagem_por_linha[linha_num] = contagem_por_linha.get(linha_num, 0) + 1
    resultado = []
    for idx, regex in enumerate(valor):
        linha_num = itens_localizados[idx]
        motivo = None
        if linha_num >= 2:
            anterior = linhas[linha_num - 2]
            m = re.match(r"^\s*# motivo:\s*(.*?)\s*$", anterior)
            if m and m.group(1).strip():
                motivo = m.group(1).strip()
        if linha_num > 0 and contagem_por_linha.get(linha_num, 0) > 1:
            motivo = None
        resultado.append((linha_num, motivo, regex))
    return resultado, None


def analisar_config_mutantes(texto):
    if texto is None:
        return ["configuração ausente: .cargo/mutants.toml"], []
    try:
        dados = tomllib.loads(texto)
    except tomllib.TOMLDecodeError as erro:
        return [f"configuração inválida em .cargo/mutants.toml: {erro}"], []
    if not isinstance(dados, dict):
        return ["configuração inválida em .cargo/mutants.toml"], []
    erros = []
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
    itens, _ = _ler_config_mutantes_bruta(texto)
    entradas = []
    for _, motivo, regex in itens or []:
        if motivo is None:
            erros.append(f"entrada sem motivo em .cargo/mutants.toml: {regex}")
        else:
            entradas.append((motivo, regex))
    return erros, entradas


def ler_entradas_config_mutantes(texto):
    if texto is None:
        return []
    itens, erro = _ler_config_mutantes_bruta(texto)
    if erro is not None or itens is None:
        return []
    return [(motivo or "", regex) for _, motivo, regex in itens]


def coletar_valvulas(repo, base_ref, labels, corpo, exempt_a=False, removidos=None, head="HEAD"):
    itens = []
    if "sem-vermelho" in labels:
        motivo = extrair_motivo_sem_vermelho(corpo)
        if motivo:
            itens.append(f"rótulo sem-vermelho: {motivo}")
        else:
            itens.append("rótulo sem-vermelho: motivo ausente")
    if exempt_a:
        for removido in removidos or []:
            itens.append(f"teste removido (isenção sem código de produção): {removido}")
    try:
        base_mb = merge_base(repo, base_ref, head)
    except RuntimeError:
        base_mb = base_ref
    base_cfg = git_mostrar_texto(repo, base_mb, ".cargo/mutants.toml")
    head_cfg = git_mostrar_texto(repo, head, ".cargo/mutants.toml")
    entradas_base = set(ler_entradas_config_mutantes(base_cfg))
    for motivo, regex in ler_entradas_config_mutantes(head_cfg):
        if (motivo, regex) not in entradas_base:
            if motivo:
                itens.append(f"entrada nova/alterada em .cargo/mutants.toml: {regex} (motivo: {motivo})")
            else:
                itens.append(f"entrada nova/alterada em .cargo/mutants.toml: {regex}")
    alterados = arquivos_alterados(repo, base_ref, head)
    for caminho in alterados:
        if (
            caminho.startswith(".github/workflows/")
            or caminho.startswith(".cargo/")
            or caminho.startswith("scripts/trava/")
        ):
            itens.append(f"arquivo alterado: {caminho}")
    return itens
