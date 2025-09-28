param(
  [string]$MallRepo,
  [string]$OutDir = "output"
)

if (-not $MallRepo) {
  Write-Host "Usage: ./run.ps1 -MallRepo <path-to-mall> [-OutDir output]"
  exit 2
}

$script:Root = Split-Path -Parent $MyInvocation.MyCommand.Path
python "$Root/scripts/run_analysis.py" "$MallRepo" "$OutDir"


