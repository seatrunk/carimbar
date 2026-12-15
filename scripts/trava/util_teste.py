import os
import subprocess


def escrever(repo, relativo, conteudo):
    caminho = os.path.join(repo, relativo)
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    with open(caminho, "w", encoding="utf-8") as arquivo:
        arquivo.write(conteudo)


def remover(repo, relativo):
    caminho = os.path.join(repo, relativo)
    if os.path.exists(caminho):
        os.remove(caminho)


def git(repo, *args):
    resultado = subprocess.run(
        ["git", "-C", repo] + list(args),
        capture_output=True,
        text=True,
        check=False,
    )
    if resultado.returncode != 0:
        raise RuntimeError(resultado.stderr or resultado.stdout)
    return resultado.stdout


def criar_repo(repo, base, head=None, removidos=None):
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "teste@example.com")
    git(repo, "config", "user.name", "Teste")
    for relativo, conteudo in base.items():
        escrever(repo, relativo, conteudo)
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "base")
    base_sha = git(repo, "rev-parse", "HEAD").strip()
    if head or removidos:
        for relativo, conteudo in (head or {}).items():
            escrever(repo, relativo, conteudo)
        for relativo in removidos or []:
            remover(repo, relativo)
        git(repo, "add", "-A")
        git(repo, "commit", "-q", "-m", "head")
    return base_sha
