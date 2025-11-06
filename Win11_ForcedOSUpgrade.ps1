<# 
    Windows 11 24H2 In-Place Upgrade Script (One-Shot, Always Logs Failures)
    Run as Computer Startup Script via GPO
    Enforces MoSetup bypass key to allow upgrade on unsupported hardware
    Copies ISO -> Mounts -> Runs setup.exe -> Logs success/failure
    Marker file is refreshed each run, central logs are appended not duplicated
#>

# ==== CONFIG ====
$ErrorActionPreference = 'Stop'

# Toggle to skip ISO hash verification (testing only)
$SkipHashValidation = $true

# Paths & settings
$IsoSharePath  = '\\ac-fileserv1\share_public$\Win11_ISO\Win11.iso'
$ExpectedHash  = '68FDCD17F712F899D636B606105111AA0C91F080A758B728E3382573CEE57E45'  # SHA-256 of Win11.iso
$LocalRoot     = 'C:\DND\Win11_Upgrade'
$LocalIsoPath  = Join-Path $LocalRoot 'Win11.iso'
$LocalLog      = Join-Path $LocalRoot 'Win11_Upgrade.txt'
$Hostname      = $env:COMPUTERNAME
$TargetBuild   = '24H2'
$MarkerStart   = Join-Path $LocalRoot '.upgrade_started'
$MarkerPostReboot = Join-Path $LocalRoot (".upgrade_postreboot_$TargetBuild")
$MarkerPreWU = Join-Path $LocalRoot (".upgrade_preWUreboot_$TargetBuild")
# Admin hold marker: if present, exit immediately and NEVER delete.
$MarkerAdminHold  = Join-Path $LocalRoot ".upgrade_hold_$TargetBuild"

# Central repos
$CentralSuccess = '\\ac-fileserv1\share_public$\Exports\Win11_Upgrade\Successful'
$CentralFailed  = '\\ac-fileserv1\share_public$\Exports\Win11_Upgrade\Failed'
$CentralPreWU   = '\\ac-fileserv1\share_public$\Exports\Win11_Upgrade\PreWUReboot'
$CentralReboot  = '\\ac-fileserv1\share_public$\Exports\Win11_Upgrade\RebootTriggered'

# ==== LOGGING HELPERS (DEFINE BEFORE FIRST USE) ====
function Write-Log {
    param([string]$msg)
    $ts = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $line = "$ts`t$msg"
    try { Add-Content -Path $LocalLog -Value $line -ErrorAction Stop } catch {}
    $line | Out-Host
}

function Copy-ToCentral {
    param([ValidateSet('Successful','Failed','PreWUReboot','RebootTriggered')]$status)

    $destRoot = switch ($status) {
        'Successful'      { $CentralSuccess }
        'Failed'          { $CentralFailed  }
        'PreWUReboot'     { $CentralPreWU   }
        'RebootTriggered' { $CentralReboot  }
    }

    $destDir = Join-Path $destRoot $Hostname
    try {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null

        # Always copy the local run log
        Copy-Item -Path $LocalLog -Destination (Join-Path $destDir (Split-Path $LocalLog -Leaf)) -Force -ErrorAction SilentlyContinue
    } catch {
        Write-Log ("WARNING: Could not copy to central: {0}" -f $_.Exception.Message)
    }
}

function Abort-Upgrade {
    param([string]$reason)
    Write-Log "ABORTED: $reason"
    try { Copy-ToCentral -status 'Failed' } catch {}
    exit 1
}

function Remove-StaleMoSetupRegBackup {
    param()
    $keyProv = 'Registry::HKEY_LOCAL_MACHINE\SYSTEM\Setup\MoSetup\RegBackup'
    if (-not (Test-Path $keyProv)) { return $true }  # nothing to clear

    try {
        Remove-Item $keyProv -Recurse -Force -ErrorAction Stop
        Write-Log "Removed stale MoSetup\RegBackup key."
        return $true
    } catch {
        Write-Log "RegBackup deletion failed; attempting ownership/ACL repair... ($_ )"

        try {
            $acl   = Get-Acl $keyProv
            $admin = New-Object System.Security.Principal.NTAccount('BUILTIN','Administrators')
            $acl.SetOwner($admin)
            Set-Acl $keyProv $acl

            $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
                $admin,
                [System.Security.AccessControl.RegistryRights]::FullControl,
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
                [System.Security.AccessControl.PropagationFlags]::InheritOnly,
                [System.Security.AccessControl.AccessControlType]::Allow)

            # Ensure FullControl on the key itself too
            $rule2 = New-Object System.Security.AccessControl.RegistryAccessRule(
                $admin,
                [System.Security.AccessControl.RegistryRights]::FullControl,
                [System.Security.AccessControl.InheritanceFlags]::None,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow)

            $acl.ResetAccessRule($rule2)
            $acl.AddAccessRule($rule)
            Set-Acl $keyProv $acl

            Remove-Item $keyProv -Recurse -Force -ErrorAction Stop
            Write-Log "Removed MoSetup\RegBackup after ownership/ACL repair."
            return $true
        } catch {
            Write-Log "FATAL: Unable to clear MoSetup\RegBackup. ($_ )"
            return $false
        }
    }
}

function Enable-Privilege {
    param([Parameter(Mandatory)][string]$Name)
    Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public class Tok {
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool OpenProcessToken(IntPtr p, uint a, out IntPtr t);
  [DllImport("advapi32.dll", SetLastError=true, CharSet=CharSet.Unicode)] public static extern bool LookupPrivilegeValue(string host, string name, out LUID luid);
  [DllImport("advapi32.dll", SetLastError=true)] public static extern bool AdjustTokenPrivileges(IntPtr t, bool d, ref TOKEN_PRIVILEGES n, uint b, IntPtr p, IntPtr r);
  [StructLayout(LayoutKind.Sequential)] public struct LUID { public uint LowPart; public int HighPart; }
  [StructLayout(LayoutKind.Sequential)] public struct LUID_AND_ATTRIBUTES { public LUID Luid; public uint Attributes; }
  [StructLayout(LayoutKind.Sequential)] public struct TOKEN_PRIVILEGES { public uint PrivilegeCount; public LUID_AND_ATTRIBUTES Privileges; }
  public const uint TOKEN_ADJUST_PRIVILEGES=0x20, TOKEN_QUERY=0x8, SE_PRIVILEGE_ENABLED=0x2;
}
"@ -ErrorAction SilentlyContinue | Out-Null

    $tok=[IntPtr]::Zero
    [void][Tok]::OpenProcessToken([System.Diagnostics.Process]::GetCurrentProcess().Handle, 0x20 -bor 0x8, [ref]$tok)
    $l=[Tok+LUID]::new()
    [void][Tok]::LookupPrivilegeValue($null,$Name,[ref]$l)
    $tp=[Tok+TOKEN_PRIVILEGES]::new(); $tp.PrivilegeCount=1; $tp.Privileges = New-Object Tok+LUID_AND_ATTRIBUTES
    $tp.Privileges.Luid=$l; $tp.Privileges.Attributes=[Tok]::SE_PRIVILEGE_ENABLED
    [void][Tok]::AdjustTokenPrivileges($tok,$false,[ref]$tp,0,[IntPtr]::Zero,[IntPtr]::Zero)
}

function Grant-MoSetupSafeAcl {
    Write-Log "Setting permissive (safe) ACLs on HKLM:\SYSTEM\Setup\MoSetup for Windows Setup�"

    $key = 'HKLM:\SYSTEM\Setup\MoSetup'
    try {
        if (-not (Test-Path $key)) { New-Item -Path $key -Force | Out-Null }

        # Save current SDDL so we can restore after success if desired
        $sddlPath = Join-Path $LocalRoot 'MoSetup.acl.sddl'
        try {
            (Get-Acl $key).GetSecurityDescriptorSddlForm('All') | Out-File -FilePath $sddlPath -Encoding ASCII -Force
        } catch { }

        # Take ownership -> BUILTIN\Administrators (SYSTEM also ok)
        $acl   = Get-Acl $key
        $admin = New-Object System.Security.Principal.NTAccount('BUILTIN','Administrators')
        $acl.SetOwner($admin); Set-Acl $key $acl

        # Remove any DENY ACEs that could block delete/modify
        $acl = Get-Acl $key
        foreach($ace in @($acl.Access)) {
            if ($ace.AccessControlType -eq 'Deny') { [void]$acl.RemoveAccessRule($ace) }
        }

        # Ensure SYSTEM and Administrators have FullControl; inherit to subkeys
        $rights = [System.Security.AccessControl.RegistryRights]::FullControl
        $iflags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit
        $pflags = [System.Security.AccessControl.PropagationFlags]::None
        $allow  = [System.Security.AccessControl.AccessControlType]::Allow

        $sys = New-Object System.Security.Principal.NTAccount('NT AUTHORITY','SYSTEM')
        $r1  = New-Object System.Security.AccessControl.RegistryAccessRule($sys,   $rights, $iflags, $pflags, $allow)
        $r2  = New-Object System.Security.AccessControl.RegistryAccessRule($admin, $rights, $iflags, $pflags, $allow)

        $acl.ResetAccessRule($r1)
        $acl.ResetAccessRule($r2)
        Set-Acl $key $acl

        Write-Log "MoSetup ACLs set (SYSTEM/Admins FullControl, deny ACEs removed)."
        return $true
    } catch {
        Write-Log "FAILED to adjust MoSetup ACLs: $($_.Exception.Message)"
        return $false
    }
}

# ==== SETUP ACTIVITY MONITOR (volatile key + process) ====
function Wait-ForSetupAndReboot {
    param(
        [int]$TimeoutSec = 5400,   # 90 minutes
        [int]$CheckSec = 10,
        [int]$SettleChecks = 3     # require N consecutive inactive checks
    )
    Write-Log 'Monitoring Setup via volatile key and process to determine reboot point...'
    $deadline = (Get-Date).AddSeconds($TimeoutSec)
    $inactiveStreak = 0
    $everSeenActive = $false
    $lastPct = -1
    $volatileBase = 'HKLM:\SYSTEM\Setup\MoSetup\Volatile'
    $keySetupProgress = Join-Path $volatileBase 'SetupProgress'

    while ((Get-Date) -lt $deadline) {
        # Treat the base Volatile key OR SetupProgress subkey as "active"
        $keyExists = (Test-Path $volatileBase) -or (Test-Path $keySetupProgress)

        # Processes that indicate downlevel setup activity
        $procs = @(Get-Process -Name 'SetupHost','setup' -ErrorAction SilentlyContinue)
        $procCount = $procs.Count
        $active = $keyExists -or ($procCount -gt 0)

        if ($active) {
            $everSeenActive = $true
            $inactiveStreak = 0

            if (Test-Path $keySetupProgress) {
                try {
                    $sp = Get-ItemProperty -Path $keySetupProgress -ErrorAction Stop
                    if ($sp.PSObject.Properties.Name -contains 'PercentComplete') {
                        $pct = [int]$sp.PercentComplete
                        if ($pct -ne $lastPct) {
                            Write-Log ("SetupProgress present; PercentComplete={0}%" -f $pct)
                            $lastPct = $pct
                        }
                    } else {
                        Write-Log 'SetupProgress key present.'
                    }
                } catch {}
            } elseif (Test-Path $volatileBase) {
                Write-Log 'Volatile base key present (no SetupProgress subkey).'
            } else {
                Write-Log ("SetupProgress key not present; processes running: {0}" -f $procCount)
            }
        } else {
            $inactiveStreak++
            if ($inactiveStreak -ge $SettleChecks) {
                if ($everSeenActive) {
                    Write-Log 'Setup no longer active (key absent and processes gone). Forcing reboot now.'
                    try { Copy-ToCentral -status 'RebootTriggered' } catch {}
                    try {
                        Restart-Computer -Force
                    } catch {
                        Write-Log ("Restart-Computer failed: {0}; fallback to shutdown /r /t 5 /f" -f $_.Exception.Message)
                        Start-Process -FilePath 'shutdown.exe' -ArgumentList '/r /t 5 /f'
                    }
                    Start-Sleep -Seconds 60
                    exit 0
                } else {
                    Write-Log 'Setup never became active; not forcing reboot. Check earlier logs.'
                    return
                }
            }
        }

        Start-Sleep -Seconds $CheckSec
    }

    Write-Log 'Timeout waiting for Setup to complete. Forcing reboot as a safeguard.'
    try { Copy-ToCentral -status 'RebootTriggered' } catch {}
    try {
        Restart-Computer -Force
    } catch {
        Write-Log ("Restart-Computer failed (timeout path): {0}; fallback to shutdown /r /t 5 /f" -f $_.Exception.Message)
        Start-Process -FilePath 'shutdown.exe' -ArgumentList '/r /t 5 /f'
    }
}

# ==== PENDING REBOOT CHECK (WU/CBS) ====
function Test-PendingReboot {
    $needs = $false
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') { $needs = $true }
    if (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') { $needs = $true }
    try {
        $sm = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name 'PendingFileRenameOperations' -ErrorAction Stop
        if ($null -ne $sm.PendingFileRenameOperations -and $sm.PendingFileRenameOperations.Length -gt 0) { $needs = $true }
    } catch {}
    try {
        $cbs = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing' -ErrorAction SilentlyContinue
        if ($cbs) {
            if ($cbs.PSObject.Properties.Name -contains 'RebootInProgress' -and $cbs.RebootInProgress) { $needs = $true }
            if ($cbs.PSObject.Properties.Name -contains 'PendingXmlIdentifier') { $needs = $true }
        }
    } catch {}
    return $needs
}

# ==== SERVICING BUSY CHECKS (MSI/WU/CBS processes) ====
function Test-ServicingBusy {
    $busy = $false
    # MSI in-progress?
    try {
        $installer = New-Object -ComObject WindowsInstaller.Installer
        if ($installer.InstallingProductsCount -gt 0) { $busy = $true }
    } catch {}
    # Windows servicing activity?
    if (Get-Process -Name TiWorker,TrustedInstaller,MoUsoCoreWorker,UsoClient -ErrorAction SilentlyContinue) { $busy = $true }
    # Pending reboot indicators also considered "busy"
    if (Test-PendingReboot) { $busy = $true }
    return $busy
}

function Stop-UpdateServices {
    foreach ($s in 'UsoSvc','wuauserv','BITS') {
        try { Stop-Service -Name $s -Force -ErrorAction Stop; Write-Log ("Stopped service {0}" -f $s) }
        catch { Write-Log ("WARNING: could not stop {0}: {1}" -f $s, $_.Exception.Message) }
    }
}

# ==== ENSURE LOCAL FOLDER/LOG EXISTS ====
try {
    New-Item -Path $LocalRoot -ItemType Directory -Force | Out-Null
    if (-not (Test-Path $LocalLog)) { New-Item -Path $LocalLog -ItemType File -Force | Out-Null }
} catch {
    exit 1
}

Write-Log "===== Win11 $TargetBuild upgrade script starting on $Hostname ====="
# Respect manual staging/hold (do nothing if present)
if (Test-Path $MarkerAdminHold) {
    Write-Log ("Admin hold marker present ({0}). Exiting without changes." -f $MarkerAdminHold)
    exit 0
}

# Respect manual staging/hold
if (Test-Path $MarkerAdminHold) {
    Write-Log ("Admin hold marker present ({0}). Exiting without changes." -f $MarkerAdminHold)
    exit 0
}

# ==== POST-REBOOT VERIFICATION ====
if (Test-Path $MarkerPostReboot) {
	# Only markers WE created are �script-owned� (first line starts with 'script:').
    # If the marker is missing that signature, treat it as an admin hold and DO NOT delete it.
    $markerSig = try {
        Get-Content -LiteralPath $MarkerPostReboot -ErrorAction SilentlyContinue | Select-Object -First 1
    } catch { $null }

    if (-not $markerSig -or ($markerSig -notmatch '^script:')) {
        Write-Log ("Post-reboot marker present but not script-owned; treating as admin hold. Exiting.")
        exit 0
    }

    try {
        $cvKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
        $os = Get-ItemProperty -Path $cvKey

        if ($os.ProductName -like 'Windows 11*' -and $os.DisplayVersion -eq $TargetBuild) {
            Write-Log "Upgrade verified: system is on Windows 11 $($os.DisplayVersion)."
            try {
                Copy-ToCentral -status 'Successful'
                $logDrop = Join-Path $LocalRoot 'SetupCopyLogs'
                if (Test-Path $logDrop) {
                    Remove-Item -Recurse -Force $logDrop -ErrorAction SilentlyContinue
                    Write-Log "Deleted SetupCopyLogs folder: $logDrop"
                }
            } catch {
                Write-Log "WARNING: Could not finalize success logging or delete SetupCopyLogs folder: $($_.Exception.Message)"
            }
            exit 0
        } else {
            # Not on target build although marker exists -> failed upgrade attempt
            Write-Log "Upgrade FAILED: system is still on $($os.ProductName) $($os.DisplayVersion). Retrying..."
			Remove-Item -Path $MarkerPostReboot -Force -ErrorAction SilentlyContinue
			Write-Log ("Cleared stale post-reboot marker: {0}" -f $MarkerPostReboot)

            # ==== CLEANUP: Delete old renamed upgrade folders (e.g. $WINDOWS.~BT.old_*) ====
            try {
                $foldersToClean = @('C:\$WINDOWS.~BT.old_*','C:\$WINDOWS.~WS.old_*')
                foreach ($pattern in $foldersToClean) {
                    Get-ChildItem -Path $pattern -Directory -ErrorAction SilentlyContinue | ForEach-Object {
                        try {
                            Remove-Item -Path $_.FullName -Recurse -Force -ErrorAction Stop
                            Write-Log "Deleted old upgrade folder: $($_.FullName)"
                        } catch {
                            Write-Log "WARNING: Failed to delete $($_.FullName): $($_.Exception.Message)"
                        }
                    }
                }
            } catch {
                Write-Log "Cleanup of old upgrade folders failed: $($_.Exception.Message)"
            }

            # ==== CAPTURE WINDOWS SETUP ERROR CODE & RECENT PANTHER LOG LINES ====
            try {
                $logDir  = 'C:\$WINDOWS.~BT\Sources\Panther'
                $setupErr = Join-Path $logDir 'setuperr.log'
                $setupAct = Join-Path $logDir 'setupact.log'

                if (Test-Path $setupErr) {
                    $lastErrLines = Get-Content $setupErr -ErrorAction SilentlyContinue | Select-Object -Last 10
                    foreach ($l in $lastErrLines) { Write-Log "setuperr: $l" }
                } else {
                    Write-Log "setuperr.log not found at $setupErr"
                }

                if (Test-Path $setupAct) {
                    $match = Select-String -Path $setupAct -Pattern '0x[0-9A-Fa-f]{7,8}' | Select-Object -Last 1
                    if ($match) {
                        Write-Log "setupact last error code (approx): $($match.Matches[0].Value)"
                    } else {
                        $lastActLines = Get-Content $setupAct -ErrorAction SilentlyContinue | Select-Object -Last 10
                        foreach ($l in $lastActLines) { Write-Log "setupact: $l" }
                    }
                } else {
                    Write-Log "setupact.log not found at $setupAct"
                }
            } catch {
                Write-Log "Could not parse setup logs for error code: $($_.Exception.Message)"
            }

            try { Copy-ToCentral -status 'Failed' } catch {}
            # Fall through into normal upgrade flow to retry
        }
    } catch {
        Write-Log "Upgrade verification failed: could not read OS version. $($_.Exception.Message)"
        try { Copy-ToCentral -status 'Failed' } catch {}
        # Fall through into normal upgrade flow to retry
    }
} else {
    Write-Log ("No AdminHold marker found{0}. Proceeding with upgrade attempt." -f $(if (Test-Path -LiteralPath $MarkerPostReboot) { ' (non-script marker treated as HOLD)' } else { '' }))
}

# ==== OS CHECK ====
try {
    $cvKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    $os = Get-ItemProperty -Path $cvKey
    if ($os.ProductName -like 'Windows 11*' -and $os.DisplayVersion -eq $TargetBuild) {
        Write-Log "Already on Windows 11 $TargetBuild. Exiting."
        try { Copy-ToCentral -status 'Successful' } catch {}
        exit 0
    }
} catch {
    Write-Log "WARNING: Could not read OS version. Will attempt upgrade anyway. $($_.Exception.Message)"
}

# ==== REFRESH START MARKER ====
try { New-Item -ItemType File -Path $MarkerStart -Force | Out-Null } catch {}

# ==== ENFORCE MOSETUP BYPASS KEY ====
try {
    New-Item -Path 'HKLM:\SYSTEM\Setup\MoSetup' -Force | Out-Null
    New-ItemProperty -Path 'HKLM:\SYSTEM\Setup\MoSetup' -Name 'AllowUpgradesWithUnsupportedTPMOrCPU' -Value 1 -PropertyType DWord -Force | Out-Null
    Write-Log 'MoSetup bypass key created (AllowUpgradesWithUnsupportedTPMOrCPU=1)'
	Write-Log "Pre-flight: clearing stale MoSetup\RegBackup (if present)..."
if (-not (Remove-StaleMoSetupRegBackup)) {
    Abort-Upgrade "Windows Setup cannot clear HKLM\SYSTEM\Setup\MoSetup\RegBackup. Likely EDR/registry protection; place agent in maintenance/allow mode and retry."
    return
}

} catch {
    Abort-Upgrade "Could not set MoSetup bypass key: $($_.Exception.Message)"
}

# ==== ISO COPY & HASH CHECK ====
try {
    if (-not (Test-Path $LocalIsoPath)) {
        Write-Log "Local ISO not found. Copying from $IsoSharePath ..."
        Copy-Item -Path $IsoSharePath -Destination $LocalIsoPath -Force
    } else {
        Write-Log 'Local ISO exists; skipping copy unless hash mismatch.'
    }
} catch {
    Abort-Upgrade "Failed to copy ISO: $($_.Exception.Message)"
}

# Log disk space BEFORE hash check (always)
try {
    $drive = Get-PSDrive -Name C
    $freeGB = [math]::Round($drive.Free / 1GB, 2)
    Write-Log "Pre-verify disk space: $freeGB GB free on C:"
} catch {
    Write-Log "WARNING: Could not read disk space: $($_.Exception.Message)"
}

if (-not $SkipHashValidation) {
    try {
        $hash = (Get-FileHash -Algorithm SHA256 -Path $LocalIsoPath).Hash.ToUpperInvariant()
        if ($hash -ne $ExpectedHash) {
            Write-Log "Hash mismatch for local ISO (got $hash, expected $ExpectedHash). Re-copying from share."
            Copy-Item -Path $IsoSharePath -Destination $LocalIsoPath -Force
            $hash2 = (Get-FileHash -Algorithm SHA256 -Path $LocalIsoPath).Hash.ToUpperInvariant()
            if ($hash2 -ne $ExpectedHash) {
                Abort-Upgrade "Hash still mismatched after re-copy (got $hash2)."
            }
            Write-Log "Hash verified after re-copy."
        } else {
            Write-Log "Hash verified for local ISO."
        }
    } catch {
        Abort-Upgrade "Hash verification failed: $($_.Exception.Message)"
    }
} else {
    Write-Log "SKIPPING hash verification for existing ISO (testing mode). Treating existing ISO as valid."
}

# Log disk space AFTER ISO copy
try {
    $drive = Get-PSDrive -Name C
    $freeGB = [math]::Round($drive.Free / 1GB, 2)
    if ($freeGB -lt 30) {
        Write-Log "WARNING: Post-copy disk space too low: $freeGB GB free on C: (threshold = 30 GB)."
    } else {
        Write-Log "Post-copy disk space check passed: $freeGB GB free on C:."
    }
} catch {
    Write-Log "Post-copy disk space check failed: $($_.Exception.Message)"
}

# ==== MOUNT ISO ====
function Mount-IsoAndGetDriveLetter {
    param([string]$IsoPath)
    Mount-DiskImage -ImagePath $IsoPath -PassThru | Out-Null
    Start-Sleep -Seconds 5
    $img = Get-DiskImage -ImagePath $IsoPath
    $vol = $img | Get-Volume
    return ($vol.DriveLetter + ':')
}
try {
    $isoDrive = Mount-IsoAndGetDriveLetter -IsoPath $LocalIsoPath
    Write-Log "ISO mounted successfully at drive $isoDrive (ready for in-place upgrade)."
} catch {
    Abort-Upgrade "Failed to mount ISO. $($_.Exception.Message)"
}

# Detect media (for logging), and always point /installfrom at the sources DIR
$wimPath = Join-Path $isoDrive 'sources\install.wim'
$esdPath = Join-Path $isoDrive 'sources\install.esd'
if (Test-Path $wimPath) {
    Write-Log ("Detected install.wim at {0}" -f $wimPath)
} elseif (Test-Path $esdPath) {
    Write-Log ("Detected install.esd at {0}" -f $esdPath)
} else {
    Abort-Upgrade "Neither install.wim nor install.esd found on ISO."
}
$installFrom = Join-Path $isoDrive 'sources'   # e.g., E:\sources

# ==== RESOLVE MEDIA & BUILD ARGUMENTS ====
$setupExe = Join-Path $isoDrive 'setup.exe'
if (-not (Test-Path $setupExe)) { Abort-Upgrade "setup.exe not found at $setupExe" }

# Resolve image file (prefer WIM, else ESD). Your UUP media is Pro-only -> index 1
$wimPath = Join-Path $isoDrive 'sources\install.wim'
$esdPath = Join-Path $isoDrive 'sources\install.esd'
if (Test-Path $wimPath) {
    $installFromFile = $wimPath
} elseif (Test-Path $esdPath) {
    $installFromFile = $esdPath
} else {
    Abort-Upgrade "Neither install.wim nor install.esd found on ISO."
}

# Prepare folder for Panther copy
$logDrop = Join-Path $LocalRoot 'SetupCopyLogs'
New-Item -ItemType Directory -Path $logDrop -Force | Out-Null

# FIX: Write SetupConfig.ini to WSUS location (24H2 no longer supports /ConfigFile, and mounted ISOs are read-only)
# Setup auto-discovers SetupConfig.ini from: %SystemDrive%\Users\Default\AppData\Local\Microsoft\Windows\WSUS\
$wsusConfigPath = "$env:SystemDrive\Users\Default\AppData\Local\Microsoft\Windows\WSUS"
New-Item -ItemType Directory -Path $wsusConfigPath -Force -ErrorAction SilentlyContinue | Out-Null
$CfgPath  = Join-Path $wsusConfigPath 'SetupConfig.ini'
$cfgLines = @(
  '[SetupConfig]',
  'Auto=Upgrade',
  'DynamicUpdate=Disable',
  'Compat=IgnoreWarning',
  'Quiet=Yes',
  "InstallFrom=$installFromFile",
  'ImageIndex=1',
  "CopyLogs=$logDrop"
)
Set-Content -Path $CfgPath -Value $cfgLines -Encoding Ascii -Force
if (-not (Test-Path $CfgPath)) {
    Abort-Upgrade "CRITICAL: Failed to write SetupConfig.ini to $CfgPath"
}
Write-Log ("Config written to WSUS location: {0} (InstallFrom={1}, ImageIndex=1)" -f $CfgPath, $installFromFile)

# ==== SERVICING/INSTALLER PREFLIGHT (WU/CBS/MSI + pending reboot) ====

# Resume path after a pre-WU reboot
if (Test-Path $MarkerPreWU) {
    Write-Log 'Resumed after pre-WU reboot; removing marker and continuing.'
    Remove-Item -Path $MarkerPreWU -Force -ErrorAction SilentlyContinue
    try { Copy-ToCentral -status 'PreWUReboot' } catch {}
}

# If Windows reports a pending reboot, do that first
if (Test-PendingReboot) {
    Write-Log 'Pending reboot detected (WU/CBS). Creating marker and rebooting before upgrade.'
    New-Item -ItemType File -Path $MarkerPreWU -Force | Out-Null
    try { Copy-ToCentral -status 'PreWUReboot' } catch {}
    try { Restart-Computer -Force } catch {
        Write-Log ("Restart-Computer failed: {0}; fallback to shutdown /r /t 5 /f" -f $_.Exception.Message)
        Start-Process -FilePath 'shutdown.exe' -ArgumentList '/r /t 5 /f'
    }
    Start-Sleep -Seconds 30
    exit 0
}

# Proactively stop update-related services to avoid races
Stop-UpdateServices

# Wait out servicing/MSI activity
$maxWait = 900   # up to 15 minutes
$interval = 10
$elapsed = 0
while (Test-ServicingBusy -and $elapsed -lt $maxWait) {
    Write-Log ("Servicing/installer activity detected; waiting {0}s..." -f $interval)
    Start-Sleep -Seconds $interval
    $elapsed += $interval
}

# If still busy, reboot to clear state and resume
if (Test-ServicingBusy) {
    Write-Log 'Servicing still busy after wait; rebooting to clear state before upgrade.'
    try { Copy-ToCentral -status 'PreWUReboot' } catch {}
    try { Restart-Computer -Force } catch {
        Write-Log ("Restart-Computer failed: {0}; fallback to shutdown /r /t 5 /f" -f $_.Exception.Message)
        Start-Process -FilePath 'shutdown.exe' -ArgumentList '/r /t 5 /f'
    }
    Start-Sleep -Seconds 30
    exit 0
}

#Launch Setup via .ini
# Create post-reboot marker so next boot can verify success/failure
# Re-validate config and setup.exe path just before launch
if (-not (Test-Path -LiteralPath $CfgPath)) {
    Abort-Upgrade ("SetupConfig.ini not found at: {0}" -f $CfgPath)
}

# Rebuild $setupExe from current mount and fall back to rediscovery if needed
$setupExe = Join-Path $isoDrive 'setup.exe'
if (-not (Test-Path -LiteralPath $setupExe)) {
    # Try to rediscover the mounted ISO (setup.exe + sources\install.wim/esd)
    $candidates = foreach ($d in (Get-PSDrive -PSProvider FileSystem)) {
        $root = $d.Root
        $sx   = Join-Path $root 'setup.exe'
        $wim  = Join-Path $root 'sources\install.wim'
        $esd  = Join-Path $root 'sources\install.esd'
        if ((Test-Path $sx) -and ((Test-Path $wim) -or (Test-Path $esd))) { $sx }
    }
    if ($candidates -and $candidates[0]) {
        $setupExe = $candidates[0]
        Write-Log ("Rediscovered setup.exe at: {0}" -f $setupExe)
    } else {
        Abort-Upgrade "Could not locate setup.exe on any mounted drive."
    }
}

# Enable required privileges on our token; child process (setup.exe) inherits
'SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege','SeSecurityPrivilege' | ForEach-Object {
    Enable-Privilege $_
}
Write-Log 'Enabled backup/restore/take-ownership/security privileges.'

# Loosen ACLs on MoSetup so Setup�s mitigation can delete RegBackup
if (-not (Grant-MoSetupSafeAcl)) {
    Abort-Upgrade "Could not adjust ACLs on HKLM\SYSTEM\Setup\MoSetup. EDR/registry protection may be blocking changes."
    return
}

# FIX: Ensure RegBackup key does NOT exist - Setup360 mitigation needs to delete it, and fails if it has wrong permissions
# Instead of pre-creating it, we DELETE it and ensure the parent key allows unrestricted subkey deletion
Write-Log "Ensuring MoSetup\RegBackup does NOT exist (Setup360 mitigation will fail if present with wrong ACLs)..."
$regBackupPath = 'HKLM:\SYSTEM\Setup\MoSetup\RegBackup'
try {
    # Aggressively remove if exists
    if (Test-Path $regBackupPath) {
        try {
            # Try direct delete first
            Remove-Item $regBackupPath -Recurse -Force -ErrorAction Stop
            Write-Log "Deleted existing RegBackup key."
        } catch {
            # If delete fails, take ownership and try again
            Write-Log "RegBackup delete failed; attempting ownership takeover..."
            $acl = Get-Acl $regBackupPath
            $system = New-Object System.Security.Principal.NTAccount('NT AUTHORITY','SYSTEM')
            $acl.SetOwner($system)
            Set-Acl $regBackupPath $acl

            # Grant full control to SYSTEM
            $acl = Get-Acl $regBackupPath
            $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
                $system,
                [System.Security.AccessControl.RegistryRights]::FullControl,
                [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
                [System.Security.AccessControl.PropagationFlags]::None,
                [System.Security.AccessControl.AccessControlType]::Allow)
            $acl.SetAccessRule($rule)
            Set-Acl $regBackupPath $acl

            Remove-Item $regBackupPath -Recurse -Force -ErrorAction Stop
            Write-Log "Deleted RegBackup after ownership/ACL repair."
        }
    } else {
        Write-Log "RegBackup key does not exist (good - Setup360 will create/delete it as needed)."
    }

    # Ensure parent MoSetup key allows unrestricted subkey creation/deletion by TrustedInstaller
    # This is critical - Setup runs as TrustedInstaller, not SYSTEM
    $moSetupPath = 'HKLM:\SYSTEM\Setup\MoSetup'
    $acl = Get-Acl $moSetupPath

    # Add TrustedInstaller with full control
    $trustedInstaller = New-Object System.Security.Principal.NTAccount('NT SERVICE\TrustedInstaller')
    $rule = New-Object System.Security.AccessControl.RegistryAccessRule(
        $trustedInstaller,
        [System.Security.AccessControl.RegistryRights]::FullControl,
        [System.Security.AccessControl.InheritanceFlags]::ContainerInherit,
        [System.Security.AccessControl.PropagationFlags]::None,
        [System.Security.AccessControl.AccessControlType]::Allow)
    $acl.AddAccessRule($rule)
    Set-Acl $moSetupPath $acl

    Write-Log "MoSetup key configured: RegBackup deleted, TrustedInstaller granted full control on parent."
} catch {
    Write-Log "WARNING: Could not configure RegBackup deletion: $($_.Exception.Message)"
    Write-Log "If upgrade fails with 0x80070522, disable SentinelOne registry protection and retry."
}

Write-Log "Launching setup.exe (SetupConfig.ini will be auto-discovered from WSUS location)"
try {
    # Start WITHOUT -Wait so we can observe Panther and only then create the script-owned marker
    # FIX: Don't use /ConfigFile (deprecated in 24H2) - setup auto-discovers SetupConfig.ini from WSUS path
    $proc = Start-Process -FilePath $setupExe -ArgumentList @('/Auto','Upgrade') -WindowStyle Hidden -PassThru
    Write-Log ("setup.exe started (PID {0}). Watching for Panther..." -f $proc.Id)
	$Setuperr = 'C:\$WINDOWS.~BT\Sources\Panther\setuperr.log'
Start-Sleep -Seconds 5
if (Test-Path $Setuperr) {
    $hit = Select-String -Path $Setuperr -SimpleMatch 'MoSetup\RegBackup','0x80070522' -EA SilentlyContinue
    if ($hit) {
        Abort-Upgrade "Windows Setup privilege error (0x80070522) while touching MoSetup\RegBackup. Clear key or disable EDR registry protection and retry."
        return
    }
}

    $pantherDir = 'C:\$WINDOWS.~BT\Sources\Panther'
    $deadline   = (Get-Date).AddMinutes(5)
    $pantherSeen = $false

    while ((Get-Date) -lt $deadline) {
        if (Test-Path -LiteralPath $pantherDir) {
            $setupAct = Join-Path $pantherDir 'setupact.log'
            if (Test-Path -LiteralPath $setupAct) {
                $pantherSeen = $true
                break
            }
        }
        if ($proc.HasExited) { break }
        Start-Sleep -Seconds 2
    }

    if ($pantherSeen) {
        # Create SCRIPT-OWNED marker (first line begins with 'script:')
        try {
            "script:{0}|{1}" -f $Hostname, (Get-Date).ToString("s") | Set-Content -LiteralPath $MarkerPostReboot -Encoding ASCII
            Write-Log ("Post-reboot marker created (script-owned): {0}" -f $MarkerPostReboot)
        } catch {
            Write-Log ("WARNING: could not create post-reboot marker: {0}" -f $_.Exception.Message)
        }
    } else {
        Write-Log "Panther not detected (setup exited or timed out); not creating post-reboot marker."
    }

    # small handoff delay so setup can continue; then we exit and let setup drive the reboot
    Start-Sleep -Seconds 5
} catch {
    Abort-Upgrade ("Failed to launch setup.exe: {0}" -f $_.Exception.Message)
}

# ==== WAIT FOR SETUP TO FINISH, THEN REBOOT ====
Wait-ForSetupAndReboot -TimeoutSec 5400 -CheckSec 10 -SettleChecks 3