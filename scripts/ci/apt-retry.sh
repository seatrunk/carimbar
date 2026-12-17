#!/usr/bin/env bash
# Instala pacotes via apt-get com até 3 tentativas para absorver falhas
# transitórias do espelho.
set -euo pipefail

if [[ $# -eq 0 ]]; then
  echo "uso: $0 pacote..." >&2
  exit 2
fi

pausa="${APT_RETRY_DELAY:-2}"

for tentativa in 1 2 3; do
  if apt-get update && apt-get install -y "$@"; then
    exit 0
  fi
  if [[ $tentativa -lt 3 ]]; then
    echo "apt-get falhou (tentativa $tentativa de 3); tentando de novo" >&2
    sleep "$pausa"
  fi
done

echo "apt-get falhou após 3 tentativas" >&2
exit 1
