# Aplica o patch Nextec do Ctrl+V digitando na tela de login, bloqueio e UAC no codigo do RustDesk.
#   -Fonte    pasta com nextec_colar.rs e colarDigitando.diff (em Actions: $RUNNER_TEMP/nextec-clipboard)
#   -Versao   tag do RustDesk em build. O diff foi gerado contra 1.5.0.
#   -Rustdesk raiz do checkout do RustDesk (padrao: pasta atual)
# Em 1.5.0 o diff precisa aplicar, senao falha o build. Em outra versao (ou master) avisa e segue sem o patch.
# Somente ASCII neste arquivo (roda em pwsh e em Windows PowerShell sem depender de BOM).
param(
    [Parameter(Mandatory = $true)][string]$Fonte,
    [string]$Versao = '',
    [string]$Rustdesk = '.'
)
$ErrorActionPreference = 'Stop'

$fonteAbs = (Resolve-Path -LiteralPath $Fonte).Path
$modulo = Join-Path $fonteAbs 'nextec_colar.rs'
$diff = Join-Path $fonteAbs 'colarDigitando.diff'
foreach ($f in @($modulo, $diff)) {
    if (-not (Test-Path -LiteralPath $f)) { throw "Arquivo do patch ausente: $f" }
}

Push-Location -LiteralPath $Rustdesk
try {
    if (-not (Test-Path -LiteralPath 'src/server/connection.rs')) { throw "src/server/connection.rs nao encontrado em $((Get-Location).Path)" }

    # --ignore-whitespace: nos runners Windows o checkout pode vir com CRLF.
    git apply --check --ignore-whitespace $diff 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) {
        if ($Versao -eq '1.5.0') {
            throw "colarDigitando.diff nao aplica no RustDesk 1.5.0 (patch quebrado)."
        }
        Write-Host "::warning::colarDigitando.diff nao aplica no RustDesk '$Versao' (gerado para 1.5.0). Build segue sem o Ctrl+V digitando."
        return
    }

    Copy-Item -LiteralPath $modulo -Destination 'src/nextec_colar.rs' -Force
    git apply --ignore-whitespace $diff 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "git apply falhou depois do --check." }

    $lib = Get-Content -LiteralPath 'src/lib.rs' -Raw
    $conn = Get-Content -LiteralPath 'src/server/connection.rs' -Raw
    if ($lib -notmatch 'mod nextec_colar;') { throw 'src/lib.rs sem o mod nextec_colar.' }
    foreach ($chamada in 'nextec_colar_tecla(&me)', 'nextec_texto_do_clipboard(', 'nextec_colar.tecla(evento, permitido,', 'nextec_colar.esquecer();') {
        if (-not $conn.Contains($chamada)) { throw "connection.rs sem a chamada $chamada." }
    }
    Write-Host 'Patch do Ctrl+V digitando aplicado.'
}
finally {
    Pop-Location
}
