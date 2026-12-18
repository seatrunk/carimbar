#!/usr/bin/env bash
# Testes do apt-retry.sh com um apt-get falso no PATH.
set -euo pipefail

script="$(cd "$(dirname "$0")" && pwd)/apt-retry.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

mkdir -p "$tmp/bin"
cat >"$tmp/bin/apt-get" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$APT_GET_LOG"
case "$1" in
  update)
    exit 0
    ;;
  install)
    tentativa=$(( $(cat "$APT_GET_COUNT") + 1 ))
    printf '%s\n' "$tentativa" > "$APT_GET_COUNT"
    if (( tentativa <= ${APT_GET_FALHAS:-0} )); then
      echo "falha simulada na tentativa $tentativa" >&2
      exit 100
    fi
    ;;
  *)
    echo "comando inesperado: $1" >&2
    exit 99
    ;;
esac
EOF
chmod +x "$tmp/bin/apt-get"

falhas=0
caso() { # nome falhas_primeiras esperado_exit esperado_tentativas
  local nome=$1 falhas_primeiras=$2 esperado_exit=$3 esperado_tentativas=$4
  local log="$tmp/$nome.log" contagem="$tmp/$nome.count"
  : >"$log"
  echo 0 >"$contagem"
  local obtido=0
  PATH="$tmp/bin:$PATH" APT_GET_LOG="$log" APT_GET_COUNT="$contagem" \
    APT_GET_FALHAS="$falhas_primeiras" APT_RETRY_DELAY=0 \
    "$script" xmlsec1 libssl-dev pkg-config >/dev/null 2>&1 || obtido=$?
  local tentativas instalacoes atualizacoes
  tentativas=$(cat "$contagem")
  instalacoes=$(grep -c '^install -y xmlsec1 libssl-dev pkg-config$' "$log" || true)
  atualizacoes=$(grep -c '^update$' "$log" || true)
  if [[ $obtido == "$esperado_exit" && $tentativas == "$esperado_tentativas" &&
        $instalacoes == "$esperado_tentativas" && $atualizacoes == "$esperado_tentativas" ]]; then
    echo "ok   $nome"
  else
    echo "FAIL $nome (exit $obtido, tentativas $tentativas, instalações $instalacoes, atualizações $atualizacoes)"
    falhas=$((falhas + 1))
  fi
}

caso "sucesso na terceira tentativa" 2 0 3
caso "falha depois de três erros seguidos" 3 1 3

echo "falhas: $falhas"
((falhas == 0))
