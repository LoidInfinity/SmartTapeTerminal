#requires -Version 5.1
$ErrorActionPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$ProgressPreference = 'SilentlyContinue'

function Get-Apps {
    $keys = @(
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    $items = @()
    foreach ($key in $keys) {
        $items += Get-ItemProperty -Path $key | Where-Object { $_.DisplayName } | ForEach-Object {
            [pscustomobject]@{
                Name        = [string]$_.DisplayName
                Version     = [string]$_.DisplayVersion
                Publisher   = [string]$_.Publisher
                InstallDate = [string]$_.InstallDate
                Location    = [string]$_.InstallLocation
            }
        }
    }
    # De-duplicate by name + version, keeping the first entry.
    $seen = @{}
    $unique = @()
    foreach ($item in $items) {
        $id = ($item.Name + '|' + $item.Version).ToLowerInvariant()
        if (-not $seen.ContainsKey($id)) {
            $seen[$id] = $true
            $unique += $item
        }
    }
    return $unique
}

function Get-MissingUpdates {
    $updates = @()
    $errorText = $null
    try {
        $session = New-Object -ComObject Microsoft.Update.Session
        $searcher = $session.CreateUpdateSearcher()
        $searcher.Online = $true
        $result = $searcher.Search("IsInstalled=0 and Type='Software' and IsHidden=0")
        foreach ($update in $result.Updates) {
            $kbs = @()
            foreach ($kb in $update.KBArticleIDs) { $kbs += [string]$kb }
            $updates += [pscustomobject]@{
                Title          = [string]$update.Title
                KBs            = $kbs
                Severity       = [string]$update.MsrcSeverity
                Downloaded     = [bool]$update.IsDownloaded
                RebootRequired = [bool]$update.RebootRequired
                Description    = [string]$update.Description
            }
        }
    } catch {
        $errorText = $_.Exception.Message
    }
    return [pscustomobject]@{ Updates = $updates; Error = $errorText }
}

$os = Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, BuildNumber, OSArchitecture, ProductType
$computer = Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model, Domain

$hotfixes = @()
foreach ($hotfix in (Get-HotFix)) {
    $installed = ''
    if ($hotfix.InstalledOn) { $installed = $hotfix.InstalledOn.ToString('yyyy-MM-dd') }
    $hotfixes += [pscustomobject]@{
        ID          = [string]$hotfix.HotFixID
        Description = [string]$hotfix.Description
        InstalledOn = $installed
    }
}

$missing = Get-MissingUpdates
$apps = @(Get-Apps)

$appx = @()
foreach ($package in (Get-AppxPackage)) {
    $appx += [pscustomobject]@{
        Name            = [string]$package.Name
        Version         = [string]$package.Version
        Publisher       = [string]$package.Publisher
        PackageFullName = [string]$package.PackageFullName
    }
}

$payload = [pscustomobject]@{
    collectedAt    = (Get-Date).ToString('o')
    os             = $os
    computer       = $computer
    hotfixes       = $hotfixes
    apps           = $apps
    appx           = $appx
    missingUpdates = $missing.Updates
    wuaError       = $missing.Error
    isWindows      = $true
}

$payload | ConvertTo-Json -Depth 6 -Compress
