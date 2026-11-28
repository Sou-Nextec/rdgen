#!/usr/bin/env bash
# Teste de regressao do patch da janela de aceite (pedido de conexao que nao aparecia na primeira tentativa).
#  1. cmStartWait.diff aplica no RustDesk 1.5.0 (git apply --check);
#  2. o codigo original ainda tem as tres causas (se o upstream mudar, o teste avisa que o patch precisa ser revisto);
#  3. o script dos workflows aplica o patch e as tres causas somem;
#  4. o diff mexe so em src/server/connection.rs;
#  5. o arquivo continua valido para o rustfmt (sem erro de sintaxe);
#  6. aplicar de novo em 1.5.0 falha (patch quebrado nao passa em silencio).
# Nao compila o RustDesk inteiro.
set -euo pipefail

raiz=$(cd "$(dirname "$0")/../.." && pwd)
patches="$raiz/.github/patches"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
rd=${RUSTDESK_SRC:-}
if [ -z "$rd" ]; then
  rd="$tmp/rustdesk"
  git clone --quiet --depth 1 --branch 1.5.0 --no-recurse-submodules https://github.com/rustdesk/rustdesk.git "$rd"
fi
conn="$rd/src/server/connection.rs"

echo "== 1. git apply --check no RustDesk 1.5.0"
git -C "$rd" apply --check "$patches/cmStartWait.diff"

echo "== 2. causas presentes no original"
grep -q 'for _ in 0..20 {' "$conn"
grep -q '&& !crate::hbbs_http::sync::is_pro()' "$conn"
grep -q 'if e != "expected" {' "$conn"

echo "== 3. script de aplicacao dos workflows"
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -File "$raiz/.github/scripts/apply-cm-start-wait.ps1" -Fonte "$patches" -Versao 1.5.0 -Rustdesk "$rd"
else
  echo "pwsh ausente: aplicando com git apply"
  git -C "$rd" apply "$patches/cmStartWait.diff"
fi
grep -q 'for _ in 0..200 {' "$conn"
! grep -q '&& !crate::hbbs_http::sync::is_pro()' "$conn"
grep -q 'if e != "expected" && !conn.authorized {' "$conn"

echo "== 4. diff so em connection.rs"
alterados=$(grep '^diff --git' "$patches/cmStartWait.diff" | sed 's|^diff --git a/\(.*\) b/.*|\1|' | sort | tr '\n' ' ')
[ "$alterados" = "src/server/connection.rs " ] || { echo "arquivos no diff: $alterados"; exit 1; }

echo "== 5. sintaxe (rustfmt)"
if command -v rustfmt >/dev/null 2>&1; then
  if rustfmt --edition 2021 --check "$conn" 2>"$tmp/fmt.err" >/dev/null; then :; fi
  if grep -q '^error' "$tmp/fmt.err"; then cat "$tmp/fmt.err"; exit 1; fi
fi

echo "== 6. patch ja aplicado nao passa em silencio em 1.5.0"
if git -C "$rd" apply --check "$patches/cmStartWait.diff" >/dev/null 2>&1; then
  echo "esperava falha ao reaplicar em 1.5.0"; exit 1
fi
if command -v pwsh >/dev/null 2>&1; then
  if pwsh -NoProfile -File "$raiz/.github/scripts/apply-cm-start-wait.ps1" -Fonte "$patches" -Versao 1.5.0 -Rustdesk "$rd" >/dev/null 2>&1; then
    echo "esperava falha do script ao reaplicar em 1.5.0"; exit 1
  fi
fi

echo "OK"
