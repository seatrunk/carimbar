#!/usr/bin/env bash
# Testes do check-no-certs.sh. Gera material sintético num diretório temporário
# (nunca dentro do repo) e roda o script contra repos git descartáveis.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/check-no-certs.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

falhas=0
caso() { # nome esperado(0|1) arquivo-origem destino
  local nome=$1 esperado=$2 origem=$3 destino=$4 repo
  repo=$(mktemp -d -p "$tmp")
  git -C "$repo" init -q
  mkdir -p "$(dirname "$repo/$destino")"
  cp "$origem" "$repo/$destino"
  git -C "$repo" add -f -- "$destino"
  local obtido=0
  "$script" "$repo" >/dev/null 2>&1 || obtido=1
  if [[ $obtido == "$esperado" ]]; then
    echo "ok   $nome"
  else
    echo "FAIL $nome (esperado exit $esperado, obtido $obtido)"
    falhas=$((falhas + 1))
  fi
}

# PKCS#12 sintético: chave e certificado autoassinado gerados agora, CN fictício.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=carimbar-teste-sintetico" \
  -keyout "$tmp/k.pem" -out "$tmp/c.pem" 2>/dev/null
openssl pkcs12 -export -inkey "$tmp/k.pem" -in "$tmp/c.pem" -passout pass:teste \
  -out "$tmp/sintetico.p12" 2>/dev/null
openssl pkcs12 -export -inkey "$tmp/k.pem" -in "$tmp/c.pem" -passout pass:teste \
  -legacy -out "$tmp/legado.p12" 2>/dev/null || cp "$tmp/sintetico.p12" "$tmp/legado.p12"
openssl pkcs12 -export -inkey "$tmp/k.pem" -in "$tmp/c.pem" -passout pass: \
  -out "$tmp/senha-vazia.p12" 2>/dev/null

# Binários que não são PKCS#12.
head -c 4096 /dev/urandom >"$tmp/aleatorio.bin"
openssl x509 -in "$tmp/c.pem" -outform DER -out "$tmp/cert.der" # SEQUENCE sem version 3
printf '\x30\x82\x01\x00\x02\x01\x03\x30\x00' >"$tmp/quase.bin"   # sem OID pkcs7-data
printf 'texto qualquer\n' >"$tmp/texto.txt"
# Marcador montado em partes para este arquivo não casar com o próprio check.
printf -- '-----%s %s-----\n' BEGIN 'PRIVATE KEY' >"$tmp/pem.txt"

caso "p12 renomeado .bin"            1 "$tmp/sintetico.p12" dado.bin
caso "p12 renomeado .txt"            1 "$tmp/sintetico.p12" notas.txt
caso "p12 legado (RC2/3DES) sem ext" 1 "$tmp/legado.p12"    blob
caso "p12 com extensão .p12"         1 "$tmp/sintetico.p12" a.p12
caso "p12 renomeado .xsd"            1 "$tmp/sintetico.p12" leiaute.xsd
caso "PEM disfarçado .txt"           1 "$tmp/pem.txt"       x.txt
caso "binário aleatório"             0 "$tmp/aleatorio.bin" r.bin
caso "certificado DER como .bin"     0 "$tmp/cert.der"      c.bin
caso "SEQUENCE+v3 sem OID"           0 "$tmp/quase.bin"     q.bin
caso "XSD real do repo"              0 "$(dirname "$script")/../schemas/PL_010b_v1.30/nfe_v4.00.xsd" n.xsd
caso "texto comum"                   0 "$tmp/texto.txt"     t.txt
# Exceção restrita: só certificado X.509 público em DER sob crates/carimbar/raizes/.
caso "DER público em carimbar/raizes" 0 "$tmp/cert.der" crates/carimbar/raizes/raiz-publica.der
caso "DER fora de carimbar/raizes"    1 "$tmp/cert.der" raiz-publica.der
caso "PEM em carimbar/raizes"         1 "$tmp/c.pem"    crates/carimbar/raizes/raiz.pem
caso "p12 em carimbar/raizes"         1 "$tmp/sintetico.p12" crates/carimbar/raizes/raiz.p12
caso "chave em carimbar/raizes"       1 "$tmp/k.pem"    crates/carimbar/raizes/raiz.key
# Chave privada e material não-X.509 em .der: a exceção não pode aceitar nenhum.
openssl pkcs8 -topk8 -nocrypt -in "$tmp/k.pem" -outform DER -out "$tmp/chave-pkcs8.der" 2>/dev/null
openssl pkcs8 -topk8 -in "$tmp/k.pem" -passout pass:teste -outform DER \
  -out "$tmp/chave-pkcs8-enc.der" 2>/dev/null
openssl ecparam -name prime256v1 -genkey -noout -out "$tmp/ec.pem" 2>/dev/null
openssl ec -in "$tmp/ec.pem" -outform DER -out "$tmp/chave-sec1.der" 2>/dev/null

caso "chave PKCS#8 em .der"           1 "$tmp/chave-pkcs8.der" crates/carimbar/raizes/chave-pkcs8.der
caso "chave PKCS#8 cifrada em .der"   1 "$tmp/chave-pkcs8-enc.der" crates/carimbar/raizes/chave-pkcs8-enc.der
caso "chave EC SEC1 em .der"          1 "$tmp/chave-sec1.der"  crates/carimbar/raizes/chave-sec1.der
caso "p12 renomeado .der"             1 "$tmp/sintetico.p12" crates/carimbar/raizes/p12-disfarcado.der
caso "p12 senha vazia renomeado .der" 1 "$tmp/senha-vazia.p12" crates/carimbar/raizes/p12-senha-vazia.der
caso "PEM renomeado .der"             1 "$tmp/c.pem"        crates/carimbar/raizes/pem-disfarcado.der
caso ".der em subpasta de raizes"     1 "$tmp/cert.der"     crates/carimbar/raizes/sub/raiz.der

# Fora do CI, com PTY real (/dev/tty disponível): PKCS#12 com senha renomeado
# para .der deve falhar imediatamente com exit 1, nunca bloquear no prompt
# (exit 124 de timeout) nem passar (exit 0).
repo_pty=$(mktemp -d -p "$tmp")
git -C "$repo_pty" init -q
mkdir -p "$repo_pty/crates/carimbar/raizes"
cp "$tmp/sintetico.p12" "$repo_pty/crates/carimbar/raizes/p12-pty.der"
git -C "$repo_pty" add -f -- crates/carimbar/raizes/p12-pty.der
cmd_pty="env -u CI -u GITHUB_ACTIONS $(printf '%q ' "$script" "$repo_pty")"
set +e
timeout 5 script -qefc "$cmd_pty" /dev/null >/dev/null 2>&1
obtido_pty=$?
set -e
if [[ $obtido_pty == 1 ]]; then
  echo "ok   p12 com senha em .der não bloqueia em PTY real"
else
  echo "FAIL p12 com senha em .der não bloqueia em PTY real (esperado exit 1, obtido $obtido_pty)"
  falhas=$((falhas + 1))
fi

echo "falhas: $falhas"
((falhas == 0))
