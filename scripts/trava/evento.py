#!/usr/bin/env python3
import json
import os
import sys

import comum


def main():
    caminho = os.environ.get("GITHUB_EVENT_PATH")
    evento = {}
    if caminho and os.path.isfile(caminho):
        with open(caminho, "r", encoding="utf-8") as arquivo:
            evento = json.load(arquivo)
    relevante = comum.edicao_relevante(evento)
    linha = f"relevante={'true' if relevante else 'false'}\n"
    destino = os.environ.get("GITHUB_OUTPUT")
    if destino:
        with open(destino, "a", encoding="utf-8") as arquivo:
            arquivo.write(linha)
    else:
        sys.stdout.write(linha)
    return 0


if __name__ == "__main__":
    sys.exit(main())
