#!/usr/bin/env bash
# Teste de regressao do Ctrl+V na tela de login, bloqueio e UAC (senha copiada pelo tecnico nao era colada).
#  1. testes unitarios do modulo (rustc --test, so std, Rust 1.75 como o RustDesk);
#  2. colarDigitando.diff aplica no RustDesk 1.5.0 puro e depois dos outros patches Nextec (dedup e janela de aceite);
#  3. o script dos workflows aplica o patch e liga o modulo em lib.rs e connection.rs;
#  4. o diff mexe so em src/lib.rs e src/server/connection.rs;
#  5. sintaxe pelo rustfmt;
#  6. aplicar de novo em 1.5.0 falha (patch quebrado nao passa em silencio).
# Nao compila o RustDesk inteiro (o codigo ligado e so de Windows; quem compila e o build do gerador).
set -euo pipefail

raiz=$(cd "$(dirname "$0")/../.." && pwd)
patches="$raiz/.github/patches"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
RUSTC=${RUSTC:-rustc}
base=${RUSTDESK_SRC:-}
if [ -z "$base" ]; then
  base="$tmp/base"
  git clone --quiet --depth 1 --branch 1.5.0 --no-recurse-submodules https://github.com/rustdesk/rustdesk.git "$base"
fi
rd="$tmp/rustdesk"
cp -r "$base" "$rd"
git -C "$rd" checkout -q -- src

echo "== 1. testes do modulo"
"$RUSTC" --version
"$RUSTC" --edition 2021 -D warnings --test "$patches/nextec_colar.rs" -o "$tmp/colar_test"
"$tmp/colar_test"

echo "== 2. aplica no 1.5.0 puro e junto dos outros patches"
git -C "$rd" apply --check "$patches/colarDigitando.diff"
cp -r "$rd" "$tmp/todos"
git -C "$tmp/todos" apply "$patches/clipboardDedup.diff"
git -C "$tmp/todos" apply "$patches/cmStartWait.diff"
git -C "$tmp/todos" apply --check "$patches/colarDigitando.diff"

echo "== 3. script de aplicacao dos workflows"
if command -v pwsh >/dev/null 2>&1; then
  pwsh -NoProfile -File "$raiz/.github/scripts/apply-colar-digitando.ps1" -Fonte "$patches" -Versao 1.5.0 -Rustdesk "$rd"
else
  echo "pwsh ausente: aplicando com git apply"
  cp "$patches/nextec_colar.rs" "$rd/src/nextec_colar.rs"
  git -C "$rd" apply "$patches/colarDigitando.diff"
fi
cmp "$patches/nextec_colar.rs" "$rd/src/nextec_colar.rs"
grep -q '^mod nextec_colar;$' "$rd/src/lib.rs"
grep -q 'nextec_colar_tecla(&me)' "$rd/src/server/connection.rs"
grep -q 'nextec_texto_do_clipboard(&_mcb.clipboards)' "$rd/src/server/connection.rs"
grep -q 'nextec_texto_do_clipboard(std::slice::from_ref(&cb))' "$rd/src/server/connection.rs"
# Revisao do PR #65: permissao conferida na hora de colar e texto apagado ao desligar a area de transferencia.
grep -q 'self.nextec_colar.tecla(evento, permitido, ||' "$rd/src/server/connection.rs"
grep -q 'let permitido = self.clipboard_enabled() && self.should_handle_text_clipboard_message();' "$rd/src/server/connection.rs"
[ "$(grep -c 'nextec_colar.esquecer();' "$rd/src/server/connection.rs")" = 2 ] || { echo "esperava esquecer() nos dois pontos que desligam a area de transferencia"; exit 1; }

echo "== 4. diff so em lib.rs e connection.rs"
alterados=$(grep '^diff --git' "$patches/colarDigitando.diff" | sed 's|^diff --git a/\(.*\) b/.*|\1|' | sort | tr '\n' ' ')
[ "$alterados" = "src/lib.rs src/server/connection.rs " ] || { echo "arquivos no diff: $alterados"; exit 1; }

echo "== 5. sintaxe (rustfmt)"
if command -v rustfmt >/dev/null 2>&1; then
  for f in "$rd/src/server/connection.rs" "$rd/src/lib.rs" "$rd/src/nextec_colar.rs"; do
    rustfmt --edition 2021 --check "$f" >/dev/null 2>"$tmp/fmt.err" || true
    if grep -q '^error' "$tmp/fmt.err"; then cat "$tmp/fmt.err"; exit 1; fi
  done
fi

echo "== 6. patch ja aplicado nao passa em silencio em 1.5.0"
if git -C "$rd" apply --check "$patches/colarDigitando.diff" >/dev/null 2>&1; then
  echo "esperava falha ao reaplicar em 1.5.0"; exit 1
fi

echo "OK"
