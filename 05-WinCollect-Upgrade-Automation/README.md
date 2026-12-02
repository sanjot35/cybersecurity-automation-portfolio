# WinCollect Upgrade and Configuration Automation

## Overview
PowerShell automation for upgrading IBM WinCollect agents and managing QRadar destination configuration on Windows servers.

## Features
- Silent WinCollect MSI upgrade.
- Administrator privilege validation.
- QRadar destination parameter validation and configuration.
- Automatic AgentConfig.xml backup before modification.
- WinCollect service stop and start management.
- Configuration verification after updates.
- No automatic reboot initiated by the script.
- No MSI installation log generated.

## Prerequisites
- Windows Server
- PowerShell
- Administrator privileges
- WinCollect 10.1.16 MSI installer
- Existing WinCollect installation and AgentConfig.xml

## Usage
1. Place the PowerShell script and WinCollect MSI in the same directory.
2. Open PowerShell as Administrator.
3. Execute:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\WinCollect_Upgrade_Config.ps1"
```

## Important Notes
- Test in a non-production environment before deployment.
- Validate XML configuration compatibility with the installed WinCollect version.
- Review SCCM restart policies separately.
- This project is independently developed automation and is not an official IBM product.

## Disclaimer
Use this script at your own risk. Validate all changes in a test environment before production deployment.
