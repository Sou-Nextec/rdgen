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
base=${RUSTDESK_SRC:-}
if [ -z "$base" ]; then
  base="$tmp/base"
  git clone --quiet --depth 1 --branch 1.5.0 --no-recurse-submodules https://github.com/rustdesk/rustdesk.git "$base"
fi
# Copia: o teste nunca altera o checkout informado em RUSTDESK_SRC.
rd="$tmp/rustdesk"
cp -r "$base" "$rd"
git -C "$rd" checkout -q -- src
conn="$rd/src/server/connection.rs"

echo "== 1. git apply --check no RustDesk 1.5.0"
git -C "$rd" apply --check "$patches/cmStartWait.diff"

echo "== 2. causas presentes no original"
grep -q 'for _ in 0..20 {' "$conn"
grep -q '&& !crate::hbbs_http::sync::is_pro()' "$conn"
grep -q 'if e != "expected" {' "$conn"
grep -q 'bail!("Failed to connect to connection manager");' "$conn"

echo "== 3. script de aplicacao dos workflows"
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -File "$raiz/.github/scripts/apply-cm-start-wait.ps1" -Fonte "$patches" -Versao 1.5.0 -Rustdesk "$rd"
else
  echo "pwsh ausente: aplicando com git apply"
  git -C "$rd" apply "$patches/cmStartWait.diff"
fi
grep -q 'for _ in 0..200 {' "$conn"
# Sem "! grep": o set -e ignora a falha de um comando invertido, e o teste passaria com a condicao de volta.
if grep -q '&& !crate::hbbs_http::sync::is_pro()' "$conn"; then echo "o erro da janela ainda depende de is_pro()"; exit 1; fi
grep -q 'if conn.authorized && e.contains(NEXTEC_CM_NAO_ABRIU) {' "$conn"
grep -q 'bail!("{}", NEXTEC_CM_NAO_ABRIU);' "$conn"
# Revisao do PR #65: so a falha de ABERTURA poupa a sessao liberada; a queda do canal aberto continua encerrando.
if grep -q 'if e != "expected" && !conn.authorized {' "$conn"; then echo "a sessao liberada ainda engole a queda do canal aberto"; exit 1; fi
grep -q 'conn.on_close(&format!("connection manager error: {}", e), false).await;' "$conn"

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
