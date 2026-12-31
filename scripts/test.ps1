# SOInsight 前后端测试脚本（Windows / PowerShell）
# 用法：powershell -ExecutionPolicy Bypass -File scripts\test.ps1
$ErrorActionPreference = "Stop"

$RootDir = Split-Path -Parent $PSScriptRoot
Push-Location $RootDir
try {
    $VenvPy = Join-Path $RootDir "backend\.venv\Scripts\python.exe"
    if (Test-Path $VenvPy) {
        $Python = $VenvPy
    } else {
        $Python = "python"
    }

    & $Python -c "import pytest" 2>$null
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[test] 未找到 pytest，正在安装 backend[dev] 依赖…"
        & $Python -m pip install -e (Join-Path $RootDir "backend[dev]") --disable-pip-version-check
        if ($LASTEXITCODE -ne 0) {
            throw "安装 backend[dev] 依赖失败，请手动执行：backend\.venv\Scripts\python.exe -m pip install -e `"backend[dev]`""
        }
    }

    $env:PYTHONPATH = Join-Path $RootDir "backend\src"
    & $Python -m pytest backend\tests -q
    if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

    Push-Location (Join-Path $RootDir "frontend")
    try {
        npm test
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        npm run build
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
    } finally {
        Pop-Location
    }
} finally {
    Pop-Location
}
