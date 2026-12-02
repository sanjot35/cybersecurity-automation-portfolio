# ============================================================
# WinCollect 10.1.16 Upgrade + QRadar Configuration
# SCCM Deployment
#
# No automatic reboot
# No MSI installation log
# Backup: AgentConfig_backup_yyyyMMdd_HHmmss.xml
# ============================================================

$ErrorActionPreference = "Stop"

# ------------------------------------------------------------
# 1. Configuration
# ------------------------------------------------------------

$MsiFileName = "WinCollect-10.1.16-x.x64.msi"
$MsiPath = Join-Path $PSScriptRoot $MsiFileName

$ConfigFile = "C:\Program Files\IBM\WinCollect\config\AgentConfig.xml"
$ConfigDirectory = Split-Path -Path $ConfigFile -Parent

$RequiredParameters = [ordered]@{
    "Port"               = "514"
    "Protocol"           = "TCP"
    "MaxPayloadSize"     = "32000"
    "HostnameValidation" = "false"
    "MaxEPS"             = "5000"
}

$SystemChannel = "System"
$SystemEnabled = "true"
$SystemEventIds = "107,1,1074"

$BackupFile = $null
$XmlWriter = $null
$WinCollectServices = @()
$ConfigSaved = $false

# ------------------------------------------------------------
# 2. Check Administrator Privileges
# ------------------------------------------------------------

$Identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$Principal = New-Object Security.Principal.WindowsPrincipal($Identity)

if (-not $Principal.IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator
)) {
    Write-Error "Administrator privileges are required."
    exit 1
}

# ------------------------------------------------------------
# 3. Verify MSI and Configuration File
# ------------------------------------------------------------

if (-not (Test-Path -LiteralPath $MsiPath -PathType Leaf)) {
    Write-Error "WinCollect MSI not found: $MsiPath"
    exit 1
}

Write-Host "WinCollect MSI: $MsiPath"

# ------------------------------------------------------------
# 4. Upgrade WinCollect to 10.1.16
#    /norestart prevents Windows Installer from rebooting.
#    No /L option is used; no MSI log is requested.
# ------------------------------------------------------------

Write-Host "Starting WinCollect 10.1.16 upgrade..."

$MsiArguments = @(
    "/qn"
    "/norestart"
    "/i"
    "`"$MsiPath`""
    'ADMIN_GROUP="true"'
) -join " "

try {
    $MsiProcess = Start-Process `
        -FilePath "$env:SystemRoot\System32\msiexec.exe" `
        -ArgumentList $MsiArguments `
        -Wait `
        -PassThru

    $MsiExitCode = $MsiProcess.ExitCode

    switch ($MsiExitCode) {
        0 {
            Write-Host "WinCollect upgrade completed successfully."
        }
        3010 {
            Write-Host "Upgrade succeeded; Windows reports a reboot is required."
            Write-Host "No reboot will be initiated by this script."
        }
        default {
            Write-Error "WinCollect MSI failed. Exit code: $MsiExitCode"
            exit 1
        }
    }
}
catch {
    Write-Error "Unable to run WinCollect MSI: $($_.Exception.Message)"
    exit 1
}

# ------------------------------------------------------------
# 5. Check AgentConfig.xml
# ------------------------------------------------------------

if (-not (Test-Path -LiteralPath $ConfigFile -PathType Leaf)) {
    Write-Error "AgentConfig.xml not found: $ConfigFile"
    exit 1
}

# ------------------------------------------------------------
# 6. Find WinCollect Service(s)
# ------------------------------------------------------------

$WinCollectServices = @(
    Get-Service | Where-Object {
        $_.Name -like "*WinCollect*" -or
        $_.DisplayName -like "*WinCollect*"
    }
)

if ($WinCollectServices.Count -eq 0) {
    Write-Error "No WinCollect service found."
    exit 1
}

# ------------------------------------------------------------
# 7. Stop WinCollect Service(s)
# ------------------------------------------------------------

try {
    foreach ($Service in $WinCollectServices) {
        $CurrentService = Get-Service -Name $Service.Name

        if ($CurrentService.Status -ne "Stopped") {
            Write-Host "Stopping $($Service.Name)..."

            Stop-Service -Name $Service.Name -Force

            (Get-Service -Name $Service.Name).WaitForStatus(
                [System.ServiceProcess.ServiceControllerStatus]::Stopped,
                (New-TimeSpan -Seconds 60)
            )
        }

        Write-Host "Service stopped: $($Service.Name)"
    }
}
catch {
    Write-Error "Unable to stop WinCollect: $($_.Exception.Message)"

    foreach ($Service in $WinCollectServices) {
        try {
            Start-Service -Name $Service.Name -ErrorAction SilentlyContinue
        }
        catch {}
    }

    exit 1
}

# ------------------------------------------------------------
# 8. Load XML and Validate Required Nodes
# ------------------------------------------------------------

try {
    [xml]$Xml = Get-Content -LiteralPath $ConfigFile -Raw

    $NamespaceManager = New-Object System.Xml.XmlNamespaceManager(
        $Xml.NameTable
    )
    $NamespaceManager.AddNamespace("wc", "event_collection/WinCollect")

    $Destination = $Xml.SelectSingleNode(
        "//wc:Destinations/wc:Destination[@Name='QRadar']",
        $NamespaceManager
    )

    $LocalSources = $Xml.SelectSingleNode(
        "//wc:LocalSources[@Name='Local']",
        $NamespaceManager
    )

    if ($null -eq $Destination) {
        throw "QRadar Destination element was not found."
    }

    if ($null -eq $LocalSources) {
        throw "LocalSources element was not found."
    }

    $SystemSource = $LocalSources.SelectSingleNode(
        "wc:Source[@Channel='System']",
        $NamespaceManager
    )

    # --------------------------------------------------------
    # 9. Check Existing Values Before Changing Anything
    # --------------------------------------------------------

    Write-Host ""
    Write-Host "Checking current QRadar destination settings..."
    Write-Host "Address (will remain unchanged): $($Destination.GetAttribute('Address'))"

    foreach ($Parameter in $RequiredParameters.Keys) {
        $CurrentValue = $Destination.GetAttribute($Parameter)
        $RequiredValue = $RequiredParameters[$Parameter]

        if (-not $Destination.HasAttribute($Parameter)) {
            Write-Host "[MISSING] $Parameter -> $RequiredValue"
        }
        elseif ($CurrentValue -ne $RequiredValue) {
            Write-Host "[DIFFERENT] $Parameter = $CurrentValue -> $RequiredValue"
        }
        else {
            Write-Host "[OK] $Parameter = $CurrentValue"
        }
    }

    if ($null -eq $SystemSource) {
        Write-Host "[MISSING] System channel source; will add it."
    }
    else {
        Write-Host "System Enabled: $($SystemSource.GetAttribute('Enabled'))"
        Write-Host "System Filter:  $($SystemSource.GetAttribute('Filter'))"
    }

    # --------------------------------------------------------
    # 10. Create Backup Before Modification
    # --------------------------------------------------------

    $Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

    $BackupFile = Join-Path `
        $ConfigDirectory `
        "AgentConfig_backup_$Timestamp.xml"

    Copy-Item `
        -LiteralPath $ConfigFile `
        -Destination $BackupFile

    if (-not (Test-Path -LiteralPath $BackupFile -PathType Leaf)) {
        throw "Could not verify the configuration backup."
    }

    Write-Host "Backup created: $BackupFile"

    # --------------------------------------------------------
    # 11. Update Only Required QRadar Parameters
    # --------------------------------------------------------

    foreach ($Parameter in $RequiredParameters.Keys) {
        $RequiredValue = $RequiredParameters[$Parameter]
        $CurrentValue = $Destination.GetAttribute($Parameter)

        if (
            -not $Destination.HasAttribute($Parameter) -or
            $CurrentValue -ne $RequiredValue
        ) {
            $Destination.SetAttribute($Parameter, $RequiredValue)
            Write-Host "[UPDATED] $Parameter = $RequiredValue"
        }
        else {
            Write-Host "[UNCHANGED] $Parameter = $CurrentValue"
        }
    }

    # --------------------------------------------------------
    # 12. Enable System Channel and Set Event-ID Filter
    #
    # Validate Filter attribute support on a pilot agent
    # before production deployment.
    # --------------------------------------------------------

    if ($null -eq $SystemSource) {
        $SystemSource = $Xml.CreateElement(
            "Source",
            "event_collection/WinCollect"
        )

        $SystemSource.SetAttribute("Channel", $SystemChannel)
        $LocalSources.AppendChild($SystemSource) | Out-Null
    }

    if ($SystemSource.GetAttribute("Enabled") -ne $SystemEnabled) {
        $SystemSource.SetAttribute("Enabled", $SystemEnabled)
        Write-Host "[UPDATED] System channel Enabled=true"
    }
    else {
        Write-Host "[UNCHANGED] System channel Enabled=true"
    }

    if ($SystemSource.GetAttribute("Filter") -ne $SystemEventIds) {
        $SystemSource.SetAttribute("Filter", $SystemEventIds)
        Write-Host "[UPDATED] System event filter = $SystemEventIds"
    }
    else {
        Write-Host "[UNCHANGED] System event filter = $SystemEventIds"
    }

    # --------------------------------------------------------
    # 13. Save XML
    # --------------------------------------------------------

    $XmlSettings = New-Object System.Xml.XmlWriterSettings
    $XmlSettings.Encoding = New-Object System.Text.UTF8Encoding($false)
    $XmlSettings.Indent = $true
    $XmlSettings.IndentChars = "    "
    $XmlSettings.OmitXmlDeclaration = $false

    $XmlWriter = [System.Xml.XmlWriter]::Create(
        $ConfigFile,
        $XmlSettings
    )

    $Xml.Save($XmlWriter)
    $XmlWriter.Close()
    $XmlWriter = $null

    $ConfigSaved = $true

    Write-Host "AgentConfig.xml saved successfully."
}
catch {
    Write-Error "Configuration update failed: $($_.Exception.Message)"

    if ($null -ne $XmlWriter) {
        try { $XmlWriter.Close() } catch {}
    }

    if (
        $null -ne $BackupFile -and
        (Test-Path -LiteralPath $BackupFile -PathType Leaf)
    ) {
        try {
            Copy-Item -LiteralPath $BackupFile -Destination $ConfigFile -Force
            Write-Host "Original configuration restored from backup."
        }
        catch {
            Write-Error "CRITICAL: Could not restore the configuration backup."
        }
    }

    foreach ($Service in $WinCollectServices) {
        try {
            Start-Service -Name $Service.Name -ErrorAction SilentlyContinue
        }
        catch {}
    }

    exit 1
}

# ------------------------------------------------------------
# 14. Start WinCollect Service(s)
# ------------------------------------------------------------

$ServiceStartFailed = $false

foreach ($Service in $WinCollectServices) {
    try {
        Start-Service -Name $Service.Name

        (Get-Service -Name $Service.Name).WaitForStatus(
            [System.ServiceProcess.ServiceControllerStatus]::Running,
            (New-TimeSpan -Seconds 60)
        )

        Write-Host "[RUNNING] $($Service.Name)"
    }
    catch {
        $ServiceStartFailed = $true
        Write-Error "Failed to start $($Service.Name): $($_.Exception.Message)"
    }
}

# ------------------------------------------------------------
# 15. Final Configuration Verification
# ------------------------------------------------------------

try {
    [xml]$VerifyXml = Get-Content -LiteralPath $ConfigFile -Raw

    $VerifyNS = New-Object System.Xml.XmlNamespaceManager(
        $VerifyXml.NameTable
    )
    $VerifyNS.AddNamespace("wc", "event_collection/WinCollect")

    $VerifyDestination = $VerifyXml.SelectSingleNode(
        "//wc:Destinations/wc:Destination[@Name='QRadar']",
        $VerifyNS
    )

    $VerifyLocalSources = $VerifyXml.SelectSingleNode(
        "//wc:LocalSources[@Name='Local']",
        $VerifyNS
    )

    $VerifySystemSource = $VerifyLocalSources.SelectSingleNode(
        "wc:Source[@Channel='System']",
        $VerifyNS
    )

    $ConfigurationValid = $true

    Write-Host ""
    Write-Host "========== FINAL VERIFICATION =========="

    if ($null -eq $VerifyDestination) {
        $ConfigurationValid = $false
        Write-Host "[FAIL] QRadar Destination not found."
    }
    else {
        Write-Host "Address (preserved): $($VerifyDestination.GetAttribute('Address'))"

        foreach ($Parameter in $RequiredParameters.Keys) {
            $ActualValue = $VerifyDestination.GetAttribute($Parameter)
            $ExpectedValue = $RequiredParameters[$Parameter]

            if (
                $VerifyDestination.HasAttribute($Parameter) -and
                $ActualValue -eq $ExpectedValue
            ) {
                Write-Host "[PASS] $Parameter = $ActualValue"
            }
            else {
                $ConfigurationValid = $false
                Write-Host "[FAIL] $Parameter = $ActualValue"
            }
        }
    }

    if (
        $null -ne $VerifySystemSource -and
        $VerifySystemSource.GetAttribute("Enabled") -eq "true" -and
        $VerifySystemSource.GetAttribute("Filter") -eq $SystemEventIds
    ) {
        Write-Host "[PASS] System channel enabled; filter = $SystemEventIds"
    }
    else {
        $ConfigurationValid = $false
        Write-Host "[FAIL] System channel or event filter does not match."
    }

    Write-Host "Backup file: $BackupFile"

    if ($ConfigurationValid -and -not $ServiceStartFailed) {
        Write-Host "SUCCESS: Upgrade and configuration checks passed."
        exit 0
    }
    else {
        Write-Error "Deployment completed with verification or service failures."
        exit 1
    }
}
catch {
    Write-Error "Final verification failed: $($_.Exception.Message)"
    exit 1
}