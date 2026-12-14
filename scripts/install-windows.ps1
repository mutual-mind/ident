param(
  [string]$Source = "."
)
$ErrorActionPreference = "Stop"
py -m pip install --user $Source
$signer = (Get-Command ident-ssh-signer.exe -ErrorAction Stop).Source
& $signer --install-handler
Write-Host "Installed Ident SSH Signer and registered ident-ssh: for $env:USERNAME"
