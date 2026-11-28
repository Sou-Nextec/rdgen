# Aplica o patch Nextec da janela de aceite (connection manager) no codigo do RustDesk.
#   -Fonte    pasta com cmStartWait.diff (em Actions: $RUNNER_TEMP/nextec-clipboard)
#   -Versao   tag do RustDesk em build. O diff foi gerado contra 1.5.0.
#   -Rustdesk raiz do checkout do RustDesk (padrao: pasta atual)
# Problema: com o painel Nextec o app se considera "Pro" e descartava o erro de abertura da janela de conexao (--cm), que
# so era esperada por cerca de 6 s. Na primeira conexao o "Aceitar" nao aparecia e o tecnico ficava esperando.
# Em 1.5.0 o diff precisa aplicar, senao falha o build. Em outra versao (ou master) avisa e segue sem o patch.
# Somente ASCII neste arquivo (roda em pwsh e em Windows PowerShell sem depender de BOM).
param(
    [Parameter(Mandatory = $true)][string]$Fonte,
    [string]$Versao = '',
    [string]$Rustdesk = '.'
)
$ErrorActionPreference = 'Stop'

$diff = Join-Path (Resolve-Path -LiteralPath $Fonte).Path 'cmStartWait.diff'
if (-not (Test-Path -LiteralPath $diff)) { throw "Arquivo do patch ausente: $diff" }

Push-Location -LiteralPath $Rustdesk
try {
    if (-not (Test-Path -LiteralPath 'src/server/connection.rs')) { throw "src/server/connection.rs nao encontrado em $((Get-Location).Path)" }

    # --ignore-whitespace: nos runners Windows o checkout pode vir com CRLF.
    git apply --check --ignore-whitespace $diff 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) {
        if ($Versao -eq '1.5.0') {
            throw "cmStartWait.diff nao aplica no RustDesk 1.5.0 (patch quebrado)."
        }
        Write-Host "::warning::cmStartWait.diff nao aplica no RustDesk '$Versao' (gerado para 1.5.0). Build segue sem o patch da janela de aceite."
        return
    }

    git apply --ignore-whitespace $diff 2>&1 | Out-Host
    if ($LASTEXITCODE -ne 0) { throw "git apply falhou depois do --check." }

    $conn = Get-Content -LiteralPath 'src/server/connection.rs' -Raw
    if (-not $conn.Contains('for _ in 0..200 {')) { throw 'connection.rs sem a espera longa da janela de conexao.' }
    if ($conn.Contains('&& !crate::hbbs_http::sync::is_pro()')) { throw 'connection.rs ainda descarta o erro da janela de conexao.' }
    if (-not $conn.Contains('if conn.authorized && e.contains(NEXTEC_CM_NAO_ABRIU) {')) { throw 'connection.rs sem a protecao da sessao ja liberada.' }
    Write-Host 'Patch da janela de aceite aplicado.'
}
finally {
    Pop-Location
}
