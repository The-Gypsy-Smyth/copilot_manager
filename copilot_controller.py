# Copyright (C) 2026 Dante Blankenship, The Gypsy Smyth
# SPDX-License-Identifier: GPL-3.0-only
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, version 3 of the License.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""
copilot_manager.py — Windows 11 Copilot Feature Scanner & State Synchronizer
=============================================================================


Architecture Overview:
----------------------
1. Polarity Contract (UI vs. OS):
   Windows 11 scatters Copilot controls across processes, MSIX manifests, shell
   blocklists, binary startup flags, and active-low Group Policies (where 1 means
   "Turn Off" and 0/absent means "Active"). This program isolates all inverted OS
   representations inside a backend Polarity Translation Layer so the UI maintains
   one invariant across every row:
       * Checked   (True)  == Feature/module is ENABLED on the system.
       * Unchecked (False) == Feature/module is DISABLED / blocked / deprovisioned.

2. Privilege Tiers:
   * Standard User: Can scan the entire system (read-only access to HKLM/Policies),
     export diagnostic logs, and sync user-space processes, startup tasks,
     taskbar/context-menu hooks, shortcuts, and per-user AppX installations.
   * Administrator: Unlocks write access to HKCU/HKLM Group Policies and enables
     DISM online OS image deprovisioning so removed inbox packages (such as
     Microsoft.MicrosoftOfficeHub) are purged from the Windows image rather than
     merely unlinked from the current user profile.

3. Execution Ordering (Sync Priority):
   * Disabling runs top-down:  (1) Kill Processes -> (2) Apply Config/Policies -> (3) Remove/Deprovision Packages.
   * Enabling runs bottom-up:  (3) Install Packages -> (2) Apply Config/Policies -> (1) Launch Processes.

4. Explicit Diagnostic Surfacing:
   Embedded PowerShell drivers avoid global error suppression; per-cmdlet try/catch
   blocks, DISM warning streams, process stderr, and JSON parser errors are collected
   and surfaced directly in the GUI Activity Log and exported text reports.

Dependencies:
   Python 3.9+ standard library only (tkinter, winreg, ctypes, subprocess, json, datetime).
"""

import ctypes
from datetime import datetime
import json
import os
import subprocess
import sys
import threading
import time
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
import winreg

# Request Per-Monitor DPI awareness so fonts and borders render sharply on
# scaled Windows 11 displays rather than being bitmap-stretched by DWM.
try:
    ctypes.windll.shcore.SetProcessDpiAwareness(1)
except Exception:
    pass


# ===========================================================================
# Windows Registry Paths & Constants
# ===========================================================================

# Per-user MSIX/UWP StartupTask state storage managed by Windows AppModel.
SYSTEM_APPDATA_PATH = (
    r"Software\Classes\Local Settings\Software\Microsoft\Windows"
    r"\CurrentVersion\AppModel\SystemAppData"
)

# Classic Win32 login autostart key and its Task Manager enable/disable companion key.
RUN_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
STARTUP_APPROVED_RUN_PATH = (
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run"
)

# Windows Explorer shell customization paths.
EXPLORER_ADV_PATH = r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced"
SHELL_BLOCKED_PATH = (
    r"Software\Microsoft\Windows\CurrentVersion\Shell Extensions\Blocked"
)

# COM Class ID for the File Explorer "Ask Copilot" right-click context menu handler.
ASK_COPILOT_CLSID = "{CB3B0003-8088-4EDE-8769-8B354AB2FF8C}"

# Dedicated Copilot hardware key / Win+C routing paths (user setting & policy override).
BRANDED_KEY_PATH = r"Software\Microsoft\Windows\Shell\BrandedKey"
POLICY_COPILOT_KEY_PATH = r"Software\Policies\Microsoft\Windows\CopilotKey"

# Group Policy paths controlling Windows Copilot, Windows AI, Edge, and Notepad.
POLICY_COPILOT_PATH = r"Software\Policies\Microsoft\Windows\WindowsCopilot"
POLICY_WINAI_PATH = r"Software\Policies\Microsoft\Windows\WindowsAI"
POLICY_EDGE_PATH = r"SOFTWARE\Policies\Microsoft\Edge"
POLICY_NOTEPAD_PATH = r"SOFTWARE\Policies\WindowsNotepad"

# OS servicing marker path; subkeys named after a PackageFamilyName prevent
# Windows feature updates from silently re-provisioning removed inbox apps.
DEPROVISIONED_PATH = (
    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Deprovisioned"
)

# Win32 process creation flag to suppress flashing console windows during background calls.
CREATE_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


# ===========================================================================
# Section 1: System, Privilege, File I/O & Registry Primitives
# ===========================================================================

def is_admin() -> bool:
    """Returns True if the current Python process holds an elevated Administrator token."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def relaunch_as_admin(root: tk.Tk) -> None:
    """
    Triggers a Windows UAC elevation prompt ('runas') to spawn a new elevated
    instance of this script, then closes the current unprivileged GUI window.
    """
    script = os.path.abspath(sys.argv[0])
    params = " ".join(f'"{arg}"' for arg in sys.argv[1:])
    ret = ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, f'"{script}" {params}', None, 1
    )
    # ShellExecuteW returns an HINSTANCE > 32 if the elevated process launched;
    # values <= 32 indicate an error or that the user declined the UAC prompt.
    if ret > 32:
        root.destroy()


def _as_str_list(val) -> list[str]:
    """
    Normalizes JSON output from PowerShell's ConvertTo-Json into a list of strings.
    PowerShell unwraps 1-element arrays into bare scalars and empty arrays into null;
    this helper guarantees consistent Python list iteration.
    """
    if val is None:
        return []
    if isinstance(val, list):
        return [str(x) for x in val]
    return [str(val)]


def _as_dict_list(val) -> list[dict]:
    """
    Normalizes JSON object arrays from PowerShell's ConvertTo-Json into a list of dicts,
    handling single-object scalar unwrapping safely.
    """
    if val is None:
        return []
    if isinstance(val, list):
        return [x for x in val if isinstance(x, dict)]
    if isinstance(val, dict):
        return [val]
    return []


def _clean_line(text: str) -> str:
    """Collapses multiline PowerShell/DISM exception messages into a single readable log line."""
    return " ".join(str(text).split())


def write_diagnostic_log_file(
    file_path: str,
    log_contents: str,
    admin: bool,
    feature_summary: list[str],
) -> None:
    """
    Writes a structured UTF-8 diagnostic report to `file_path` containing:
      1. Timestamp, privilege level, and Python interpreter metadata.
      2. A snapshot of all Copilot feature states (if a scan has been run).
      3. The verbatim Activity Log transcript.
    """
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    mode_str = "Administrator (Elevated)" if admin else "Standard User"

    lines = [
        "Windows 11 Copilot Feature Manager - Diagnostic Report",
        "=" * 64,
        f"Generated : {timestamp}",
        f"Privilege : {mode_str}",
        f"Python    : {sys.version.split()[0]} ({sys.executable})",
        "",
    ]

    if feature_summary:
        lines.append("Scanned Feature Summary:")
        lines.append("-" * 64)
        lines.extend(feature_summary)
        lines.append("")

    lines.append("Activity Log Transcript:")
    lines.append("-" * 64)
    lines.append(log_contents if log_contents.strip() else "(No log entries recorded)")
    lines.append("")

    with open(file_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines))


def read_reg_value(hive: int, subkey: str, name: str):
    """
    Reads a single registry value from the native 64-bit registry view.
    KEY_WOW64_64KEY prevents transparent redirection to Wow6432Node even if
    the user runs the script under a 32-bit Python interpreter.

    Returns:
        (True, value) if the key and value exist, or (False, None) if absent/inaccessible.
    """
    try:
        with winreg.OpenKey(
            hive, subkey, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        ) as key:
            val, _ = winreg.QueryValueEx(key, name)
            return True, val
    except OSError:
        return False, None


def write_reg_dword(hive: int, subkey: str, name: str, value: int) -> None:
    """Creates the target registry key path if missing and writes a 32-bit REG_DWORD."""
    with winreg.CreateKeyEx(
        hive, subkey, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    ) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_DWORD, int(value))


def write_reg_sz(hive: int, subkey: str, name: str, value: str) -> None:
    """Creates the target registry key path if missing and writes a null-terminated REG_SZ string."""
    with winreg.CreateKeyEx(
        hive, subkey, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    ) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_SZ, str(value))


def write_reg_binary(hive: int, subkey: str, name: str, data: bytes) -> None:
    """Creates the target registry key path if missing and writes raw REG_BINARY bytes."""
    with winreg.CreateKeyEx(
        hive, subkey, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
    ) as key:
        winreg.SetValueEx(key, name, 0, winreg.REG_BINARY, data)


def delete_reg_value(hive: int, subkey: str, name: str) -> None:
    """
    Deletes a named registry value if present. Silently succeeds if the parent key
    or value already does not exist; propagates PermissionError if access is denied.
    """
    try:
        with winreg.OpenKey(
            hive, subkey, 0, winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY
        ) as key:
            winreg.DeleteValue(key, name)
    except FileNotFoundError:
        pass


def set_deprovisioned_marker(pfn: str, deprovisioned: bool) -> None:
    """
    Creates or removes HKLM\\...\\AppxAllUserStore\\Deprovisioned\\{PackageFamilyName}.
    Windows setup and servicing stacks inspect this key during build upgrades;
    its presence stops Windows from re-installing deprovisioned inbox apps.
    """
    if not pfn:
        return
    subkey = f"{DEPROVISIONED_PATH}\\{pfn}"
    try:
        if deprovisioned:
            with winreg.CreateKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                subkey,
                0,
                winreg.KEY_WRITE | winreg.KEY_WOW64_64KEY,
            ):
                pass
        else:
            winreg.DeleteKeyEx(
                winreg.HKEY_LOCAL_MACHINE,
                subkey,
                access=winreg.KEY_WOW64_64KEY,
            )
    except OSError:
        pass


def run_powershell(script: str) -> subprocess.CompletedProcess:
    """
    Executes a headless PowerShell command block without loading user profile scripts
    (faster startup and avoids profile side effects) and captures stdout/stderr.
    """
    return subprocess.run(
        [
            "powershell.exe",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )


def broadcast_shell_refresh() -> None:
    """
    Broadcasts WM_SETTINGCHANGE ('TraySettings') to top-level windows so Explorer
    refreshes taskbar buttons and shell extensions immediately without restarting explorer.exe.
    Uses SendMessageTimeoutW with SMTO_ABORTIFHUNG so an unresponsive third-party app
    cannot deadlock our worker thread.
    """
    HWND_BROADCAST = 0xFFFF
    WM_SETTINGCHANGE = 0x001A
    SMTO_ABORTIFHUNG = 0x0002
    result = ctypes.c_ulong()
    ctypes.windll.user32.SendMessageTimeoutW(
        HWND_BROADCAST,
        WM_SETTINGCHANGE,
        0,
        "TraySettings",
        SMTO_ABORTIFHUNG,
        2000,
        ctypes.byref(result),
    )


# ===========================================================================
# Section 2: Polarity Translation Layer
# (Converts inverted/encoded Windows controls to normalized True == Enabled)
# ===========================================================================

def read_active_low_policy(targets: list[tuple[int, str]], value_name: str) -> bool:
    """
    Reads 'negative-logic' Windows Group Policies (such as TurnOffWindowsCopilot,
    RemoveMicrosoftCopilotApp, and DisableAIFeatures):
        * Raw DWORD == 1        -> Policy is blocking the feature -> returns False (Disabled)
        * Raw DWORD == 0/absent -> Policy allows the feature      -> returns True  (Enabled)
    If multiple hives (HKCU and HKLM) are supplied, any active block disables the feature.
    """
    for hive, subkey in targets:
        exists, val = read_reg_value(hive, subkey, value_name)
        if exists and val == 1:
            return False
    return True


def write_active_low_policy(
    targets: list[tuple[int, str]], value_name: str, enable: bool
) -> None:
    """
    Writes a normalized boolean state to an active-low Group Policy value:
        * enable=True  -> Deletes the blocking policy value (restores enabled default).
        * enable=False -> Writes DWORD 1 to enforce the block.
    """
    for hive, subkey in targets:
        if enable:
            delete_reg_value(hive, subkey, value_name)
        else:
            write_reg_dword(hive, subkey, value_name, 1)


def read_blocked_clsid_enabled(clsid: str) -> tuple[bool, bool]:
    """
    Checks whether a COM Shell Extension (such as 'Ask Copilot') is enabled.
    Explorer disables context menu handlers whose CLSIDs appear as value names under
    Shell Extensions\\Blocked in either HKCU or HKLM.

    Returns:
        (is_enabled, is_blocked_in_hklm) — the second flag tells the UI whether
        Administrator privileges are required to unblock an HKLM-level block.
    """
    hkcu_blocked, _ = read_reg_value(
        winreg.HKEY_CURRENT_USER, SHELL_BLOCKED_PATH, clsid
    )
    hklm_blocked, _ = read_reg_value(
        winreg.HKEY_LOCAL_MACHINE, SHELL_BLOCKED_PATH, clsid
    )
    is_enabled = not (hkcu_blocked or hklm_blocked)
    return is_enabled, hklm_blocked


def write_blocked_clsid_enabled(
    clsid: str, label: str, enable: bool, admin: bool
) -> None:
    """
    Enables or disables a Shell Extension context menu handler by removing its CLSID
    from (or adding it to) Windows' Shell Extensions\\Blocked list.
    """
    if enable:
        delete_reg_value(winreg.HKEY_CURRENT_USER, SHELL_BLOCKED_PATH, clsid)
        hklm_blocked, _ = read_reg_value(
            winreg.HKEY_LOCAL_MACHINE, SHELL_BLOCKED_PATH, clsid
        )
        if hklm_blocked:
            delete_reg_value(winreg.HKEY_LOCAL_MACHINE, SHELL_BLOCKED_PATH, clsid)
    else:
        write_reg_sz(winreg.HKEY_CURRENT_USER, SHELL_BLOCKED_PATH, clsid, label)
        if admin:
            write_reg_sz(winreg.HKEY_LOCAL_MACHINE, SHELL_BLOCKED_PATH, clsid, label)


def is_run_value_enabled(val_name: str) -> bool:
    """
    Inspects Task Manager's 12-byte binary override under StartupApproved\\Run
    for a classic HKCU\\Run autostart entry.
        * Byte 0 bit 0 == 0 (e.g., 0x02, 0x06) -> Entry is Enabled (True).
        * Byte 0 bit 0 == 1 (e.g., 0x03, 0x07) -> Entry is Disabled (False).
        * No StartupApproved record            -> Defaults to Enabled (True).
    """
    exists, data = read_reg_value(
        winreg.HKEY_CURRENT_USER, STARTUP_APPROVED_RUN_PATH, val_name
    )
    if exists and isinstance(data, (bytes, bytearray)) and len(data) >= 1:
        return (data[0] & 1) == 0
    return True


def set_run_value_enabled(val_name: str, enable: bool) -> None:
    """
    Toggles a classic HKCU\\Run entry via StartupApproved\\Run without deleting the
    command path string (matching Windows Task Manager's reversible enable/disable behavior).
    Format: 4-byte status header (0x02=Enabled, 0x03=Disabled) + 8-byte FILETIME (zeroed when enabled).
    """
    payload = (b"\x02" if enable else b"\x03") + (b"\x00" * 11)
    write_reg_binary(
        winreg.HKEY_CURRENT_USER, STARTUP_APPROVED_RUN_PATH, val_name, payload
    )


def find_matching_run_entries(keywords: tuple[str, ...]) -> list[str]:
    """Scans HKCU\\...\\Run and returns value names whose name or command line matches any keyword."""
    matches = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            RUN_PATH,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as key:
            idx = 0
            while True:
                try:
                    name, data, _ = winreg.EnumValue(key, idx)
                    haystack = f"{name} {data}".lower()
                    if any(k in haystack for k in keywords):
                        matches.append(name)
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass
    return matches


def scan_startup_module(
    pkg_installed_for_user: bool,
    pkg_prefix: str,
    pfn: str,
    manifest_tasks: list[dict],
    fallback_task_id: str,
    run_keywords: tuple[str, ...],
) -> tuple[bool, dict]:
    """
    Evaluates whether an application's login autostart is effectively Enabled.

    Combines two Windows autostart mechanisms:
      1. MSIX StartupTask registration under HKCU\\...\\SystemAppData\\{PFN}\\{TaskId}\\State:
         Windows StartupTaskState enum values:
           0 = Disabled, 1 = DisabledByUser, 2 = Enabled,
           3 = DisabledByPolicy, 4 = EnabledByPolicy.
         Note: Before an MSIX app runs for the first time, its State key may not exist yet;
         in that case Windows falls back to the StartupTask's Enabled='true' attribute inside
         AppxManifest.xml (captured in `manifest_tasks`).
      2. Classic HKCU\\Run entries paired with StartupApproved\\Run binary state.

    Returns:
        (is_enabled, metadata_dict_with_write_targets)
    """
    all_registry_tasks: list[tuple[str, str]] = []
    try:
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            SYSTEM_APPDATA_PATH,
            0,
            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
        ) as base_key:
            idx = 0
            while True:
                try:
                    sub_pfn = winreg.EnumKey(base_key, idx)
                    if sub_pfn.lower().startswith(pkg_prefix.lower()):
                        pfn_path = f"{SYSTEM_APPDATA_PATH}\\{sub_pfn}"
                        with winreg.OpenKey(
                            winreg.HKEY_CURRENT_USER,
                            pfn_path,
                            0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY,
                        ) as pfn_key:
                            c_idx = 0
                            while True:
                                try:
                                    child = winreg.EnumKey(pfn_key, c_idx)
                                    has_st, _ = read_reg_value(
                                        winreg.HKEY_CURRENT_USER,
                                        f"{pfn_path}\\{child}",
                                        "State",
                                    )
                                    if has_st:
                                        all_registry_tasks.append((sub_pfn, child))
                                    c_idx += 1
                                except OSError:
                                    break
                    idx += 1
                except OSError:
                    break
    except OSError:
        pass

    appx_enabled = False
    write_targets: list[tuple[str, str]] = list(all_registry_tasks)

    # Orphaned SystemAppData keys left behind by an uninstalled MSIX package cannot launch;
    # only evaluate AppX startup tasks as active when the package is installed for the user.
    if pkg_installed_for_user:
        if manifest_tasks:
            for mt in manifest_tasks:
                tid = str(mt.get("id", ""))
                def_en = bool(mt.get("default_enabled", False))
                if not tid:
                    continue
                if (pfn, tid) not in write_targets:
                    write_targets.append((pfn, tid))
                has_st, st_val = read_reg_value(
                    winreg.HKEY_CURRENT_USER,
                    f"{SYSTEM_APPDATA_PATH}\\{pfn}\\{tid}",
                    "State",
                )
                if has_st:
                    if st_val in (2, 4):
                        appx_enabled = True
                elif def_en:
                    # State not yet written to registry; manifest default governs next login.
                    appx_enabled = True
        else:
            if not write_targets:
                write_targets.append((pfn, fallback_task_id))
            for sub_pfn, tid in write_targets:
                has_st, st_val = read_reg_value(
                    winreg.HKEY_CURRENT_USER,
                    f"{SYSTEM_APPDATA_PATH}\\{sub_pfn}\\{tid}",
                    "State",
                )
                if has_st and st_val in (2, 4):
                    appx_enabled = True

    run_entries = find_matching_run_entries(run_keywords)
    run_enabled = any(is_run_value_enabled(name) for name in run_entries)

    # Ensure Sync always has at least one concrete target key to write if toggled.
    if not write_targets:
        write_targets.append((pfn, fallback_task_id))

    return (appx_enabled or run_enabled), {
        "targets": write_targets,
        "run_entries": run_entries,
    }


# ===========================================================================
# Section 3: AppX & DISM Image Provisioning Drivers (With Explicit Diagnostics)
# ===========================================================================

def query_system_snapshot(admin: bool) -> dict:
    """
    Collects process, AppX package, manifest StartupTask, and (when elevated) DISM
    image provisioning states in a SINGLE batched PowerShell call, surfacing any
    per-cmdlet AppX, DISM, or process warnings in the returned `warnings` list.

    Implementation notes:
      * No global `$ErrorActionPreference = 'SilentlyContinue'` is used. Each subsystem
        uses explicit try/catch (`-ErrorAction Stop`) or `-ErrorVariable` / `-WarningVariable`
        so genuine OS servicing locks or broken cmdlets are reported to the Activity Log
        without aborting healthy checks.
      * `$ProgressPreference = 'SilentlyContinue'` suppresses console progress-bar IPC
        overhead in non-interactive PowerShell 5.1 without hiding errors or warnings.
      * `Test-PresentInAllUsers` ignores SID `S-1-5-18` (Local SYSTEM), where Windows
        temporarily retains Staged/Paused records until reboot after `-AllUsers` removal.
    """
    ps_header = f"$isAdmin = {'$true' if admin else '$false'}\n"
    ps_body = r"""
# Suppress console progress-bar rendering overhead (does NOT suppress errors or warnings).
$ProgressPreference = 'SilentlyContinue'

# Script-scoped diagnostic collector returned in the JSON payload.
$script:warnings = New-Object System.Collections.Generic.List[string]

# Parses AppxManifest.xml to discover StartupTask IDs and their default Enabled attributes.
function Get-ManifestTasks($pkg, [string]$label) {
    if (-not $pkg) { return @() }
    $list = @()
    try {
        $doc = $pkg | Get-AppxPackageManifest -ErrorAction Stop
        if ($doc) {
            $nodes = $doc.SelectNodes("//*[local-name()='StartupTask']")
            foreach ($st in $nodes) {
                $tid = $st.GetAttribute('TaskId')
                if ($tid) {
                    $enAttr = $st.GetAttribute('Enabled')
                    $appNode = $st.SelectSingleNode("ancestor::*[local-name()='Application'][1]")
                    $ep = if ($appNode) { $appNode.GetAttribute('EntryPoint') } else { '' }
                    $defEn = ($ep -eq 'Windows.FullTrustApplication') -and ($enAttr -eq 'true')
                    $list += [PSCustomObject]@{
                        id              = [string]$tid
                        default_enabled = [bool]$defEn
                    }
                }
            }
        }
    } catch {
        $script:warnings.Add("Manifest read ($label): $($_.Exception.Message)")
    }
    return $list
}

# Checks whether a package is installed or staged for any interactive (non-SYSTEM) user SID.
function Test-PresentInAllUsers([string]$pkgName) {
    try {
        $pkgs = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle -Name $pkgName -ErrorAction Stop)
        foreach ($p in $pkgs) {
            foreach ($info in @($p.PackageUserInformation)) {
                $sid = [string]$info.UserSecurityId.Sid
                $state = [string]$info.InstallState
                if ($sid -and ($sid -ne 'S-1-5-18') -and ($state -in @('Installed', 'Staged'))) {
                    return $true
                }
            }
        }
    } catch {
        $script:warnings.Add("AllUsers AppX scan ($pkgName): $($_.Exception.Message)")
    }
    return $false
}

# 1. Query current-user AppX installations (returns $null without error if uninstalled;
#    throws only if AppXSvc or the package database encounters an actual error).
$cPkg = $null
$mPkg = $null

try {
    $cPkg = Get-AppxPackage -Name 'Microsoft.Copilot' -ErrorAction Stop | Select-Object -First 1
} catch {
    $script:warnings.Add("User AppX query (Microsoft.Copilot): $($_.Exception.Message)")
}

try {
    $mPkg = Get-AppxPackage -Name 'Microsoft.MicrosoftOfficeHub' -ErrorAction Stop | Select-Object -First 1
} catch {
    $script:warnings.Add("User AppX query (Microsoft.MicrosoftOfficeHub): $($_.Exception.Message)")
}

$cProv = $false
$mProv = $false
$cAllUsers = $false
$mAllUsers = $false
$cAnyPkg = $cPkg
$mAnyPkg = $mPkg

# 2. When elevated, inspect online Windows image provisioning via DISM and AllUsers staging.
if ($isAdmin) {
    try {
        $dismWarn = $null
        $provList = @(
            Get-AppxProvisionedPackage -Online -ErrorAction Stop `
                -WarningAction SilentlyContinue -WarningVariable dismWarn
        )
        foreach ($dw in @($dismWarn)) {
            if ($dw) { $script:warnings.Add("DISM warning: $dw") }
        }
        $cProv = [bool]($null -ne ($provList | Where-Object {
            $_.DisplayName -eq 'Microsoft.Copilot' -or $_.PackageName -like 'Microsoft.Copilot_*'
        } | Select-Object -First 1))
        $mProv = [bool]($null -ne ($provList | Where-Object {
            $_.DisplayName -eq 'Microsoft.MicrosoftOfficeHub' -or $_.PackageName -like 'Microsoft.MicrosoftOfficeHub_*'
        } | Select-Object -First 1))
    } catch {
        $script:warnings.Add("DISM provisioned package scan: $($_.Exception.Message)")
    }

    $cAllUsers = Test-PresentInAllUsers 'Microsoft.Copilot'
    $mAllUsers = Test-PresentInAllUsers 'Microsoft.MicrosoftOfficeHub'

    if (-not $cAnyPkg) {
        try {
            $cAnyPkg = Get-AppxPackage -AllUsers -Name 'Microsoft.Copilot' -ErrorAction Stop | Select-Object -First 1
        } catch {
            $script:warnings.Add("AllUsers lookup (Microsoft.Copilot): $($_.Exception.Message)")
        }
    }
    if (-not $mAnyPkg) {
        try {
            $mAnyPkg = Get-AppxPackage -AllUsers -Name 'Microsoft.MicrosoftOfficeHub' -ErrorAction Stop | Select-Object -First 1
        } catch {
            $script:warnings.Add("AllUsers lookup (Microsoft.MicrosoftOfficeHub): $($_.Exception.Message)")
        }
    }
}

# 3. Enumerate live processes; capture non-terminating per-process errors via -ErrorVariable
#    so a single transient/exiting PID cannot abort enumeration of remaining processes.
$procErrors = $null
$procs = @(
    Get-Process -ErrorAction SilentlyContinue -ErrorVariable procErrors |
        Select-Object Id, ProcessName, Path
)
foreach ($pe in @($procErrors)) {
    if ($pe) { $script:warnings.Add("Process enumeration: $($pe.Exception.Message)") }
}

$cProcs = @($procs | Where-Object {
    $_.ProcessName -eq 'Copilot' -or ($_.Path -and $_.Path -like '*\Microsoft.Copilot_*')
} | ForEach-Object { "$($_.ProcessName)" })

$mProcs = @($procs | Where-Object {
    $_.Path -and $_.Path -like '*\Microsoft.MicrosoftOfficeHub_*'
} | ForEach-Object { "$($_.ProcessName)" })

[PSCustomObject]@{
    c_user_installed = [bool]($null -ne $cPkg)
    c_all_users      = [bool]$cAllUsers
    c_provisioned    = [bool]$cProv
    c_pfn            = if ($cAnyPkg) { $cAnyPkg.PackageFamilyName } else { 'Microsoft.Copilot_8wekyb3d8bbwe' }
    c_tasks          = @(Get-ManifestTasks $cPkg 'Microsoft.Copilot')
    m_user_installed = [bool]($null -ne $mPkg)
    m_all_users      = [bool]$mAllUsers
    m_provisioned    = [bool]$mProv
    m_pfn            = if ($mAnyPkg) { $mAnyPkg.PackageFamilyName } else { 'Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe' }
    m_tasks          = @(Get-ManifestTasks $mPkg 'Microsoft.MicrosoftOfficeHub')
    c_procs          = $cProcs
    m_procs          = $mProcs
    warnings         = @($script:warnings)
} | ConvertTo-Json -Compress -Depth 4
"""
    res = run_powershell(ps_header + ps_body)
    stderr_clean = _clean_line(res.stderr) if res.stderr and res.stderr.strip() else ""

    if res.returncode == 0 and res.stdout.strip():
        try:
            payload = json.loads(res.stdout.strip())
            warnings = [_clean_line(w) for w in _as_str_list(payload.get("warnings")) if w]
            if stderr_clean:
                warnings.append(f"PowerShell stderr: {stderr_clean}")
            payload["warnings"] = warnings
            return payload
        except json.JSONDecodeError as exc:
            fallback_warnings = [f"Snapshot JSON parse error: {exc}"]
            if stderr_clean:
                fallback_warnings.append(f"PowerShell stderr: {stderr_clean}")
    else:
        detail = stderr_clean or "PowerShell returned empty output."
        fallback_warnings = [
            f"PowerShell snapshot failed (exit code {res.returncode}): {detail}"
        ]

    # Safe empty fallback that preserves failure diagnostics for the Activity Log.
    return {
        "c_user_installed": False,
        "c_all_users": False,
        "c_provisioned": False,
        "c_pfn": "Microsoft.Copilot_8wekyb3d8bbwe",
        "c_tasks": [],
        "m_user_installed": False,
        "m_all_users": False,
        "m_provisioned": False,
        "m_pfn": "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe",
        "m_tasks": [],
        "c_procs": [],
        "m_procs": [],
        "warnings": fallback_warnings,
    }


def remove_appx_module(pkg_name: str, pfn: str, admin: bool) -> tuple[bool, str]:
    """
    Uninstalls an MSIX package (Microsoft.Copilot or Microsoft.MicrosoftOfficeHub).

    When running as Administrator, executes a complete four-stage OS purge:
      Stage 1: Remove-AppxProvisionedPackage -Online removes the package from the
               Windows image so new user accounts and feature updates don't inherit it.
      Stage 2: Removes parent Bundle packages across -AllUsers (PowerShell requires
               targeting the Bundle full name to cleanly destage multi-arch MSIX bundles).
      Stage 3: Sweeps any remaining Main/Resource packages registered to user SIDs.
      Stage 4: Removes current-user registration and writes the HKLM Deprovisioned marker.
    """
    safe_pkg = pkg_name.replace("'", "''")
    ps_header = (
        f"$pkgName = '{safe_pkg}'\n"
        f"$isAdmin = {'$true' if admin else '$false'}\n"
    )
    ps_body = r"""
$ProgressPreference = 'SilentlyContinue'
$deprovCount = 0
$removedAny = $false
$warnings = New-Object System.Collections.Generic.List[string]

if ($isAdmin) {
    # Stage 1: Deprovision from the online Windows 11 image via DISM cmdlets
    try {
        $dismWarn = $null
        $provPkgs = @(
            Get-AppxProvisionedPackage -Online -ErrorAction Stop `
                -WarningAction SilentlyContinue -WarningVariable dismWarn |
                Where-Object {
                    $_.DisplayName -eq $pkgName -or $_.PackageName -like "$($pkgName)_*"
                }
        )
        foreach ($dw in @($dismWarn)) {
            if ($dw) { $warnings.Add("DISM warning: $dw") }
        }
        foreach ($prov in $provPkgs) {
            $rmWarn = $null
            try {
                if ((Get-Command Remove-AppxProvisionedPackage).Parameters.ContainsKey('AllUsers')) {
                    Remove-AppxProvisionedPackage -Online -AllUsers -PackageName $prov.PackageName `
                        -ErrorAction Stop -WarningAction SilentlyContinue -WarningVariable rmWarn | Out-Null
                } else {
                    Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName `
                        -ErrorAction Stop -WarningAction SilentlyContinue -WarningVariable rmWarn | Out-Null
                }
            } catch {
                Remove-AppxProvisionedPackage -Online -PackageName $prov.PackageName `
                    -ErrorAction Stop -WarningAction SilentlyContinue -WarningVariable rmWarn | Out-Null
            }
            foreach ($rw in @($rmWarn)) {
                if ($rw) { $warnings.Add("DISM deprovision warning: $rw") }
            }
            $deprovCount++
        }
    } catch {
        $warnings.Add("Image deprovision: $($_.Exception.Message)")
    }

    # Stage 2: Remove parent MSIX/AppX bundles across AllUsers
    try {
        $bundles = @(Get-AppxPackage -AllUsers -PackageTypeFilter Bundle -Name $pkgName -ErrorAction Stop)
        foreach ($b in $bundles) {
            Remove-AppxPackage -Package $b.PackageFullName -AllUsers -ErrorAction Stop
            $removedAny = $true
        }
    } catch {
        $warnings.Add("AllUsers bundle removal: $($_.Exception.Message)")
    }

    # Stage 3: Sweep remaining Main/Resource packages bound to non-SYSTEM SIDs
    try {
        $allPkgs = @(Get-AppxPackage -AllUsers -PackageTypeFilter Main, Bundle, Resource -Name $pkgName -ErrorAction Stop)
        foreach ($p in $allPkgs) {
            $hasUserRef = $false
            foreach ($info in @($p.PackageUserInformation)) {
                $sid = [string]$info.UserSecurityId.Sid
                if ($sid -and ($sid -ne 'S-1-5-18')) { $hasUserRef = $true }
            }
            if ($hasUserRef) {
                Remove-AppxPackage -Package $p.PackageFullName -AllUsers -ErrorAction Stop
                $removedAny = $true
            }
        }
    } catch {
        $warnings.Add("AllUsers package sweep: $($_.Exception.Message)")
    }
}

# Stage 4: Remove from the current user profile
try {
    $curPkgs = @(Get-AppxPackage -Name $pkgName -ErrorAction Stop)
    foreach ($cp in $curPkgs) {
        Remove-AppxPackage -Package $cp.PackageFullName -ErrorAction Stop
        $removedAny = $true
    }
} catch {
    $warnings.Add("Current user removal: $($_.Exception.Message)")
}

[PSCustomObject]@{
    deprovisioned = $deprovCount
    removed_any   = $removedAny
    warnings      = @($warnings)
} | ConvertTo-Json -Compress
"""
    res = run_powershell(ps_header + ps_body)
    if admin:
        set_deprovisioned_marker(pfn, True)

    if res.returncode == 0 and res.stdout.strip():
        try:
            payload = json.loads(res.stdout.strip())
            warnings = [_clean_line(w) for w in _as_str_list(payload.get("warnings")) if w]
            if res.stderr and res.stderr.strip():
                warnings.append(f"stderr: {_clean_line(res.stderr)}")
            deprov = int(payload.get("deprovisioned", 0))
            if warnings and deprov == 0 and not payload.get("removed_any"):
                return False, "; ".join(warnings)
            if admin:
                detail = (
                    f"Disabled & deprovisioned from Windows image ({deprov} image entry removed)"
                    if deprov > 0
                    else "Disabled across all users & marked deprovisioned"
                )
                if warnings:
                    detail += f" [Note: {'; '.join(warnings)}]"
                return True, detail
            detail = "Disabled for current user (run as Administrator to deprovision from Windows image)"
            if warnings:
                detail += f" [Note: {'; '.join(warnings)}]"
            return True, detail
        except json.JSONDecodeError:
            pass

    err_txt = _clean_line(res.stderr) or "PowerShell removal returned an unexpected response."
    return False, err_txt


def install_appx_module(
    pkg_name: str, pfn: str, store_id: str, admin: bool
) -> tuple[bool, str]:
    """
    Re-enables/reinstalls a previously removed Copilot package if the user checks
    its box again:
      1. Clears the HKLM Deprovisioned block key (if running as Admin).
      2. Re-registers from any locally cached WindowsApps AppxManifest.xml (fastest, offline).
      3. Tries Add-AppxPackage -RegisterByFamilyName.
      4. Falls back to downloading from the Store catalog via `winget` if fully purged.
    """
    if admin:
        set_deprovisioned_marker(pfn, False)

    safe_pkg = pkg_name.replace("'", "''")
    safe_pfn = pfn.replace("'", "''")
    ps_header = (
        f"$pkgName = '{safe_pkg}'\n"
        f"$pfn = '{safe_pfn}'\n"
        f"$isAdmin = {'$true' if admin else '$false'}\n"
    )
    ps_body = r"""
$ProgressPreference = 'SilentlyContinue'

if ($isAdmin) {
    try {
        $pkg = Get-AppxPackage -AllUsers -Name $pkgName -ErrorAction Stop | Select-Object -First 1
        if ($pkg -and $pkg.InstallLocation) {
            $manifest = Join-Path $pkg.InstallLocation 'AppxManifest.xml'
            if (Test-Path $manifest) {
                Add-AppxPackage -DisableDevelopmentMode -Register $manifest -ErrorAction Stop
                Write-Output 'REGISTERED_STAGED'
                exit 0
            }
        }
    } catch {}
}

try {
    Add-AppxPackage -RegisterByFamilyName -MainPackage $pfn -ErrorAction Stop
    Write-Output 'REGISTERED_FAMILY'
    exit 0
} catch {
    Write-Output 'NEED_WINGET'
}
"""
    res = run_powershell(ps_header + ps_body)
    if "REGISTERED_STAGED" in res.stdout or "REGISTERED_FAMILY" in res.stdout:
        return True, "Enabled"

    wg = subprocess.run(
        [
            "winget",
            "install",
            "--id",
            store_id,
            "--accept-package-agreements",
            "--accept-source-agreements",
        ],
        capture_output=True,
        text=True,
        creationflags=CREATE_NO_WINDOW,
    )
    if wg.returncode == 0:
        return True, "Enabled (installed via winget)"
    wg_err = _clean_line(wg.stderr or wg.stdout)
    return (
        False,
        f"Could not automatically reinstall ({wg_err or f'winget exit {wg.returncode}'}); install from Microsoft Store if needed.",
    )


def terminate_package_processes(
    path_wildcard: str, exact_proc_name: str = ""
) -> tuple[bool, list[str]]:
    """
    Stops running background/tray processes matching a package path or process name,
    returning (succeeded, list_of_warnings) rather than silently discarding errors.
    """
    safe_wild = path_wildcard.replace("'", "''")
    safe_name = exact_proc_name.replace("'", "''")
    ps_header = (
        f"$wild = '{safe_wild}'\n"
        f"$exactName = '{safe_name}'\n"
    )
    ps_body = r"""
$warnings = New-Object System.Collections.Generic.List[string]
$procErr = $null
$targets = @(
    Get-Process -ErrorAction SilentlyContinue -ErrorVariable procErr | Where-Object {
        ($exactName -and $_.ProcessName -eq $exactName) -or
        ($_.Path -and $_.Path -like $wild)
    }
)
foreach ($pe in @($procErr)) {
    if ($pe) { $warnings.Add("Process lookup: $($pe.Exception.Message)") }
}
foreach ($t in $targets) {
    try {
        Stop-Process -Id $t.Id -Force -ErrorAction Stop
    } catch {
        $warnings.Add("Stop-Process $($t.ProcessName) (PID $($t.Id)): $($_.Exception.Message)")
    }
}
[PSCustomObject]@{ warnings = @($warnings) } | ConvertTo-Json -Compress
"""
    res = run_powershell(ps_header + ps_body)
    warnings: list[str] = []
    if res.stdout and res.stdout.strip():
        try:
            data = json.loads(res.stdout.strip())
            warnings.extend(_clean_line(w) for w in _as_str_list(data.get("warnings")) if w)
        except json.JSONDecodeError:
            pass
    if res.stderr and res.stderr.strip():
        warnings.append(_clean_line(res.stderr))
    return (len(warnings) == 0), warnings


# ===========================================================================
# Section 4: UI Data Model & Tkinter Presentation Layer
# ===========================================================================

class CopilotFeatureItem:
    """
    Represents a single row in the GUI checklist.

    Attributes:
        key_id:          Internal identifier routing this row to its scan/sync driver.
        title:           User-facing positive name of the Copilot feature or module.
        category:        Badge label grouping the mechanism (Live Process, Startup, etc.).
        requires_admin:  Baseline flag indicating whether OS policy ACLs require elevation.
        sync_priority:   Execution stage (1=Process, 2=Config/Policy, 3=Package).
        description:     Plain-language explanation of what checking/unchecking controls.
        var:             Tkinter BooleanVar bound to the checkbox (True=Enabled, False=Disabled).
        last_scanned:    Baseline boolean recorded during the last scan to compute deltas.
        locked_by_admin: Dynamic lock flag (true if baseline requires admin OR an HKLM
                         override is detected during scan).
        meta:            Driver-specific context captured during scan (PFNs, StartupTask IDs).
    """

    def __init__(
        self,
        key_id: str,
        title: str,
        category: str,
        requires_admin: bool,
        sync_priority: int,
        description: str,
    ):
        self.key_id = key_id
        self.title = title
        self.category = category
        self.requires_admin = requires_admin
        self.sync_priority = sync_priority
        self.description = description

        self.var = tk.BooleanVar(value=False)
        self.last_scanned: bool | None = None
        self.locked_by_admin: bool = requires_admin
        self.meta: dict = {}

        # Widget references populated during UI construction for dynamic badge updates.
        self.checkbox_widget: ttk.Checkbutton | None = None
        self.state_badge: tk.Label | None = None
        self.scope_badge: tk.Label | None = None
        self.desc_label: tk.Label | None = None


class CopilotManagerApp:
    """
    Main Tkinter GUI controller managing layout, background worker threads,
    live pending-change previews, log export, and Scan/Sync orchestration.
    """

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Windows 11 Copilot Feature Manager")
        self.root.geometry("960x800")
        self.root.minsize(820, 580)

        self.admin = is_admin()
        self.has_scanned = False
        self.busy = False
        # Guard flag suppressing trace callbacks while Scan programmatically populates checkboxes.
        self._updating_vars = False

        self.items = self._build_features()
        self._build_ui()

    def _build_features(self) -> list[CopilotFeatureItem]:
        """Defines the catalog of Copilot vectors presented to the user."""
        return [
            CopilotFeatureItem(
                "proc_consumer",
                "Microsoft Copilot System Tray & Background Process",
                "Live Process",
                False,
                1,
                "Runs the consumer Microsoft Copilot application in the background and displays its icon in the Windows system tray.",
            ),
            CopilotFeatureItem(
                "proc_m365",
                "Microsoft 365 Copilot System Tray & Background Process",
                "Live Process",
                False,
                1,
                "Runs the Microsoft 365 Copilot companion host in the background and system tray.",
            ),
            CopilotFeatureItem(
                "startup_consumer",
                "Microsoft Copilot Auto-Start on Sign-In",
                "Startup",
                False,
                2,
                "Automatically starts Microsoft Copilot minimized to the system tray whenever you sign in to Windows.",
            ),
            CopilotFeatureItem(
                "startup_m365",
                "Microsoft 365 Copilot Auto-Start on Sign-In",
                "Startup",
                False,
                2,
                "Automatically starts Microsoft 365 Copilot in the background whenever you sign in to Windows.",
            ),
            CopilotFeatureItem(
                "taskbar_btn",
                "Taskbar Copilot Button",
                "Shell UI",
                False,
                2,
                "Displays the built-in Windows Copilot button on the taskbar.",
            ),
            CopilotFeatureItem(
                "context_menu",
                'File Explorer "Ask Copilot" Right-Click Menu',
                "Shell UI",
                False,
                2,
                'Adds the "Ask Copilot" option when right-clicking files, documents, and images in File Explorer or on the Desktop.',
            ),
            CopilotFeatureItem(
                "copilot_key",
                "Copilot Keyboard Shortcut (Win + C & Copilot Key)",
                "Input",
                False,
                2,
                "Assigns the dedicated Copilot hardware key and Win + C shortcut to launch Copilot rather than Windows Search.",
            ),
            CopilotFeatureItem(
                "policy_user_shell",
                "Windows Copilot Shell Integration (Current User)",
                "System Policy",
                True,
                2,
                "Enables OS-level Windows Copilot shell integration and entry points for your current user account.",
            ),
            CopilotFeatureItem(
                "policy_machine_shell",
                "Windows Copilot Shell Integration (All Users)",
                "System Policy",
                True,
                2,
                "Enables OS-level Windows Copilot shell integration across all user accounts on this computer.",
            ),
            CopilotFeatureItem(
                "policy_app_retention",
                "Microsoft Copilot Automatic App Retention",
                "System Policy",
                True,
                2,
                "Allows Windows AI management to retain the preinstalled Microsoft Copilot app rather than marking it for automatic cleanup.",
            ),
            CopilotFeatureItem(
                "policy_edge",
                "Microsoft Edge Copilot Sidebar & Toolbar Button",
                "Browser Policy",
                True,
                2,
                "Enables the Copilot toolbar button and sidebar assistant inside Microsoft Edge.",
            ),
            CopilotFeatureItem(
                "policy_notepad",
                "Windows Notepad Copilot & AI Writing Tools",
                "App Policy",
                True,
                2,
                "Enables Copilot rewrite, summarize, and AI writing tools inside Windows Notepad.",
            ),
            CopilotFeatureItem(
                "appx_consumer",
                "Microsoft Copilot Desktop Application",
                "Installed Module",
                False,
                3,
                "Keeps the standalone Microsoft Copilot application installed (and provisioned in the Windows image when synced as Administrator).",
            ),
            CopilotFeatureItem(
                "appx_m365",
                "Microsoft 365 Copilot Desktop Application",
                "Installed Module",
                False,
                3,
                "Keeps the Microsoft 365 Copilot application installed (and provisioned in the Windows image when synced as Administrator).",
            ),
        ]

    def _build_ui(self) -> None:
        """Constructs the toolbar, scrollable feature card list, and bottom diagnostic log."""
        style = ttk.Style()
        if "vista" in style.theme_names():
            style.theme_use("vista")

        # --- Top Privilege Banner ---
        header = ttk.Frame(self.root, padding=(14, 10, 14, 6))
        header.pack(fill=tk.X)

        priv_text = (
            "Mode: Administrator (Policies + OS Image Deprovisioning Active)"
            if self.admin
            else "Mode: Standard User (System Policies & OS Image Deprovisioning require Administrator)"
        )
        priv_fg = "#0f6b2f" if self.admin else "#8a4b00"
        tk.Label(
            header, text=priv_text, fg=priv_fg, font=("Segoe UI", 9, "bold")
        ).pack(side=tk.LEFT)

        if not self.admin:
            ttk.Button(
                header,
                text="Relaunch as Administrator",
                command=lambda: relaunch_as_admin(self.root),
            ).pack(side=tk.LEFT, padx=(12, 0))

        # --- Primary Action Toolbar ---
        toolbar = ttk.Frame(self.root, padding=(14, 4, 14, 10))
        toolbar.pack(fill=tk.X)

        self.scan_btn = ttk.Button(
            toolbar, text="Scan System", command=self.start_scan
        )
        self.scan_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.disable_all_btn = ttk.Button(
            toolbar,
            text="Uncheck All",
            command=self.uncheck_all_features,
            state=tk.DISABLED,
        )
        self.disable_all_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.enable_all_btn = ttk.Button(
            toolbar,
            text="Check All",
            command=self.check_all_features,
            state=tk.DISABLED,
        )
        self.enable_all_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.sync_btn = ttk.Button(
            toolbar,
            text="Sync Windows 11",
            command=self.start_sync,
            state=tk.DISABLED,
        )
        self.sync_btn.pack(side=tk.LEFT, padx=(0, 8))

        self.save_log_btn = ttk.Button(
            toolbar,
            text="Save Log...",
            command=self.save_log_to_file,
        )
        self.save_log_btn.pack(side=tk.LEFT)

        tk.Label(
            toolbar,
            text="Checked = Enabled   |   Unchecked = Disabled",
            font=("Segoe UI", 9, "bold"),
            fg="#333333",
        ).pack(side=tk.RIGHT)

        ttk.Separator(self.root, orient=tk.HORIZONTAL).pack(fill=tk.X)

        # --- Scrollable Checklist Canvas ---
        # Tkinter Frames do not scroll natively; embedding an inner Frame inside
        # a Canvas window provides smooth vertical scrolling for arbitrary item counts.
        list_outer = ttk.Frame(self.root)
        list_outer.pack(fill=tk.BOTH, expand=True, padx=14, pady=8)

        self.canvas = tk.Canvas(list_outer, highlightthickness=0)
        scrollbar = ttk.Scrollbar(
            list_outer, orient=tk.VERTICAL, command=self.canvas.yview
        )
        self.list_frame = ttk.Frame(self.canvas)

        self.list_frame.bind(
            "<Configure>",
            lambda _: self.canvas.configure(scrollregion=self.canvas.bbox("all")),
        )
        self.canvas_win = self.canvas.create_window(
            (0, 0), window=self.list_frame, anchor="nw"
        )
        self.canvas.bind("<Configure>", self._on_canvas_resize)
        self.canvas.configure(yscrollcommand=scrollbar.set)

        self.canvas.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        scrollbar.pack(side=tk.RIGHT, fill=tk.Y)

        # Bind mouse-wheel scrolling only when the cursor hovers over the checklist
        # so scrolling inside the bottom Activity Log stays independent.
        self.canvas.bind(
            "<Enter>",
            lambda _: self.canvas.bind_all("<MouseWheel>", self._on_mousewheel),
        )
        self.canvas.bind(
            "<Leave>", lambda _: self.canvas.unbind_all("<MouseWheel>")
        )

        for item in self.items:
            self._create_row(self.list_frame, item)
            item.var.trace_add(
                "write", lambda *_, it=item: self._on_item_toggled(it)
            )

        # --- Bottom Activity Log ---
        log_frame = ttk.LabelFrame(
            self.root, text="Activity Log", padding=(8, 4)
        )
        log_frame.pack(fill=tk.X, padx=14, pady=(0, 12))

        self.log_box = scrolledtext.ScrolledText(
            log_frame, height=7, font=("Consolas", 9), state=tk.DISABLED
        )
        self.log_box.pack(fill=tk.X)
        self.log("Press 'Scan System' to detect which Copilot features are currently enabled.")

    def _create_row(self, parent: ttk.Frame, item: CopilotFeatureItem) -> None:
        """Builds a single bordered feature card with checkbox, status pills, and description."""
        card = tk.Frame(
            parent, bd=1, relief=tk.SOLID, bg="#ffffff", padx=12, pady=8
        )
        card.pack(fill=tk.X, pady=4)

        top = tk.Frame(card, bg="#ffffff")
        top.pack(fill=tk.X)

        cb = ttk.Checkbutton(
            top, text=item.title, variable=item.var, state=tk.DISABLED
        )
        cb.pack(side=tk.LEFT, anchor="w")
        item.checkbox_widget = cb

        scope_lbl = tk.Label(
            top,
            text=item.category,
            bg="#eef3f8",
            fg="#2b579a",
            font=("Segoe UI", 8, "bold"),
            padx=6,
            pady=1,
        )
        scope_lbl.pack(side=tk.RIGHT, padx=(6, 0))
        item.scope_badge = scope_lbl

        state_lbl = tk.Label(
            top,
            text="Not Scanned",
            bg="#eeeeee",
            fg="#666666",
            font=("Segoe UI", 8, "bold"),
            padx=8,
            pady=1,
        )
        state_lbl.pack(side=tk.RIGHT)
        item.state_badge = state_lbl

        desc = tk.Label(
            card,
            text=item.description,
            bg="#ffffff",
            fg="#444444",
            font=("Segoe UI", 9),
            justify=tk.LEFT,
            anchor="w",
            wraplength=860,
        )
        desc.pack(fill=tk.X, pady=(4, 0))
        item.desc_label = desc

    def _on_canvas_resize(self, event) -> None:
        """Stretches feature cards to match window width and reflows description wrapping."""
        self.canvas.itemconfig(self.canvas_win, width=event.width)
        wrap = max(480, event.width - 40)
        for item in self.items:
            if item.desc_label:
                item.desc_label.configure(wraplength=wrap)

    def _on_mousewheel(self, event) -> None:
        """Translates Windows mouse-wheel delta (multiples of 120) into canvas scroll steps."""
        self.canvas.yview_scroll(int(-1 * (event.delta / 120)), "units")

    def _refresh_row_badges(self, item: CopilotFeatureItem) -> None:
        """
        Updates the category/elevation pill and state pill for a single row.
        Shows pending transition states ('Enabled -> Will Disable' / 'Disabled -> Will Enable')
        whenever the user's checkbox selection differs from the last scanned OS state.
        """
        if not item.state_badge or not item.scope_badge:
            return

        if item.locked_by_admin and not self.admin:
            item.scope_badge.configure(
                text=f"{item.category} (Admin Required)",
                bg="#fde7e9",
                fg="#a80000",
            )
        else:
            item.scope_badge.configure(
                text=item.category, bg="#eef3f8", fg="#2b579a"
            )

        if item.last_scanned is None:
            item.state_badge.configure(
                text="Not Scanned", bg="#eeeeee", fg="#666666"
            )
            return

        current = item.var.get()
        if current == item.last_scanned:
            if current:
                item.state_badge.configure(
                    text="Enabled", bg="#e6f4ea", fg="#0f6b2f"
                )
            else:
                item.state_badge.configure(
                    text="Disabled", bg="#f0f0f0", fg="#555555"
                )
        else:
            if current:
                item.state_badge.configure(
                    text="Disabled → Will Enable", bg="#e5f1fb", fg="#005a9e"
                )
            else:
                item.state_badge.configure(
                    text="Enabled → Will Disable", bg="#fff4ce", fg="#8a4b00"
                )

    def _on_item_toggled(self, item: CopilotFeatureItem) -> None:
        """Callback fired whenever a user checks or unchecks a feature box."""
        if self._updating_vars or not self.has_scanned:
            return
        self._refresh_row_badges(item)
        self._update_sync_button_label()

    def _update_sync_button_label(self) -> None:
        """Displays a live count of unsynced changes directly on the Sync button."""
        if not self.has_scanned:
            self.sync_btn.configure(text="Sync Windows 11")
            return
        pending = sum(
            1 for it in self.items if it.var.get() != it.last_scanned
        )
        if pending > 0:
            self.sync_btn.configure(
                text=f"Sync Windows 11 ({pending} Change{'s' if pending != 1 else ''})"
            )
        else:
            self.sync_btn.configure(text="Sync Windows 11")

    def log(self, msg: str) -> None:
        """
        Thread-safe logger: prepends an HH:MM:SS timestamp and schedules text insertion
        onto the main Tkinter event loop via root.after(0, ...) so background Scan/Sync
        threads never touch widgets directly.
        """
        stamped = f"[{datetime.now().strftime('%H:%M:%S')}] {msg}"

        def _append():
            self.log_box.configure(state=tk.NORMAL)
            self.log_box.insert(tk.END, stamped + "\n")
            self.log_box.see(tk.END)
            self.log_box.configure(state=tk.DISABLED)

        self.root.after(0, _append)

    def save_log_to_file(self) -> bool:
        """
        Opens a native Save As dialog and writes the current Activity Log plus a
        structured summary of scanned Copilot feature states to a UTF-8 text file.

        Returns:
            True if the file was written, or False if canceled or an I/O error occurred.
        """
        default_filename = (
            f"copilot_manager_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt"
        )
        file_path = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save Activity Log",
            defaultextension=".txt",
            initialfile=default_filename,
            filetypes=[
                ("Text Files", "*.txt"),
                ("Log Files", "*.log"),
                ("All Files", "*.*"),
            ],
        )
        if not file_path:
            return False

        log_contents = self.log_box.get("1.0", "end-1c")
        summary_lines: list[str] = []
        if self.has_scanned:
            for item in self.items:
                scanned_str = "Enabled" if item.last_scanned else "Disabled"
                ui_str = "Checked" if item.var.get() else "Unchecked"
                pending_note = (
                    ""
                    if item.var.get() == item.last_scanned
                    else f"  [Unsynced UI toggle: {ui_str}]"
                )
                summary_lines.append(
                    f"  [{scanned_str:<8}] {item.title}{pending_note}"
                )

        try:
            write_diagnostic_log_file(
                file_path, log_contents, self.admin, summary_lines
            )
            self.log(f"[OK] Saved activity log to '{file_path}'")
            return True
        except OSError as exc:
            self.log(f"[ERR] Could not save activity log: {exc}")
            messagebox.showerror(
                "Save Log Failed",
                f"Could not write diagnostic log file:\n{file_path}\n\n{exc}",
                parent=self.root,
            )
            return False

    def _set_busy(self, busy: bool) -> None:
        """Locks interactive controls while background Scan or Sync threads are running."""
        self.busy = busy
        btn_state = tk.DISABLED if busy else tk.NORMAL
        self.scan_btn.configure(state=btn_state)
        self.save_log_btn.configure(state=btn_state)
        if self.has_scanned:
            self.sync_btn.configure(state=btn_state)
            self.disable_all_btn.configure(state=btn_state)
            self.enable_all_btn.configure(state=btn_state)
            for item in self.items:
                if item.checkbox_widget:
                    if item.locked_by_admin and not self.admin:
                        item.checkbox_widget.configure(state=tk.DISABLED)
                    else:
                        item.checkbox_widget.configure(state=btn_state)

    def uncheck_all_features(self) -> None:
        """Marks every unlocked Copilot feature (including M365 Copilot) for disabling."""
        for item in self.items:
            if item.locked_by_admin and not self.admin:
                continue
            item.var.set(False)
        self.log("Unchecked all editable Copilot features (including Microsoft 365 Copilot).")

    def check_all_features(self) -> None:
        """Marks every unlocked Copilot feature for enabling."""
        for item in self.items:
            if item.locked_by_admin and not self.admin:
                continue
            item.var.set(True)
        self.log("Checked all editable Copilot features.")

    # -----------------------------------------------------------------------
    # Background Scan Workflow
    # -----------------------------------------------------------------------

    def start_scan(self) -> None:
        """Initiates a non-blocking system inspection on a background daemon thread."""
        if self.busy:
            return
        self._set_busy(True)
        self.log("Scanning Windows 11 Copilot features and provisioned packages...")
        threading.Thread(target=self._scan_worker, daemon=True).start()

    def _scan_worker(self) -> None:
        """
        Queries PowerShell and the Windows Registry, surfaces any PowerShell/DISM
        warnings, normalizes every result to True (Enabled) or False (Disabled),
        and marshals UI updates back to the main thread.
        """
        snap = query_system_snapshot(self.admin)
        scan_warnings = _as_str_list(snap.get("warnings"))
        c_procs = _as_str_list(snap.get("c_procs"))
        m_procs = _as_str_list(snap.get("m_procs"))

        c_user_inst = bool(snap.get("c_user_installed"))
        c_all_users = bool(snap.get("c_all_users"))
        c_prov = bool(snap.get("c_provisioned"))

        m_user_inst = bool(snap.get("m_user_installed"))
        m_all_users = bool(snap.get("m_all_users"))
        m_prov = bool(snap.get("m_provisioned"))

        c_pfn = str(snap.get("c_pfn") or "Microsoft.Copilot_8wekyb3d8bbwe")
        m_pfn = str(snap.get("m_pfn") or "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe")
        c_tasks = _as_dict_list(snap.get("c_tasks"))
        m_tasks = _as_dict_list(snap.get("m_tasks"))

        # When elevated, treat a package as Enabled if it remains provisioned in the OS image
        # or staged for another user, allowing Admin Sync to finish purging it completely.
        c_pkg_present = (
            (c_user_inst or c_all_users or c_prov) if self.admin else c_user_inst
        )
        m_pkg_present = (
            (m_user_inst or m_all_users or m_prov) if self.admin else m_user_inst
        )

        # Map of key_id -> (is_enabled, dynamic_admin_lock, driver_metadata)
        scanned: dict[str, tuple[bool, bool, dict]] = {}

        # 1 & 2: Running System Tray / Background Processes
        scanned["proc_consumer"] = (
            len(c_procs) > 0,
            False,
            {"pfn": c_pfn, "installed": c_user_inst},
        )
        scanned["proc_m365"] = (
            len(m_procs) > 0,
            False,
            {"pfn": m_pfn, "installed": m_user_inst},
        )

        # 3 & 4: Sign-In Auto-Start Tasks
        c_start_en, c_start_meta = scan_startup_module(
            c_user_inst,
            "Microsoft.Copilot_",
            c_pfn,
            c_tasks,
            "Copilot.StartupTaskId",
            ("microsoft.copilot", "copilot.exe"),
        )
        scanned["startup_consumer"] = (c_start_en, False, c_start_meta)

        m_start_en, m_start_meta = scan_startup_module(
            m_user_inst,
            "Microsoft.MicrosoftOfficeHub_",
            m_pfn,
            m_tasks,
            "WebViewHostStartupId",
            ("microsoftofficehub", "officehub"),
        )
        scanned["startup_m365"] = (m_start_en, False, m_start_meta)

        # 5: Taskbar Copilot Button (ShowCopilotButton: 1 or unset = Enabled, 0 = Disabled)
        has_tb, tb_val = read_reg_value(
            winreg.HKEY_CURRENT_USER, EXPLORER_ADV_PATH, "ShowCopilotButton"
        )
        scanned["taskbar_btn"] = ((tb_val != 0) if has_tb else True, False, {})

        # 6: File Explorer "Ask Copilot" Context Menu (CLSID absent from Blocked = Enabled)
        ctx_enabled, ctx_hklm_locked = read_blocked_clsid_enabled(
            ASK_COPILOT_CLSID
        )
        scanned["context_menu"] = (ctx_enabled, ctx_hklm_locked, {})

        # 7: Copilot Hardware Key & Win + C Routing
        # Checks Group Policy override first, then user-level BrandedKey setting.
        has_pol_key, pol_key_val = read_reg_value(
            winreg.HKEY_CURRENT_USER,
            POLICY_COPILOT_KEY_PATH,
            "SetCopilotHardwareKey",
        )
        has_bk, bk_choice = read_reg_value(
            winreg.HKEY_CURRENT_USER, BRANDED_KEY_PATH, "BrandedKeyChoiceType"
        )
        _, bk_aumid = read_reg_value(
            winreg.HKEY_CURRENT_USER, BRANDED_KEY_PATH, "AppAumid"
        )
        if has_pol_key and pol_key_val is not None:
            pol_str = str(pol_key_val).lower()
            key_enabled = ("copilot" in pol_str) or ("officehub" in pol_str)
            key_needs_admin = True
        elif has_bk:
            choice_str = str(bk_choice).lower()
            aumid_str = str(bk_aumid or "").lower()
            if choice_str in ("search", "noneselected"):
                key_enabled = False
            elif choice_str == "app" and aumid_str and (
                "copilot" not in aumid_str and "officehub" not in aumid_str
            ):
                # Remapped by user to a custom non-Copilot application.
                key_enabled = False
            else:
                key_enabled = True
            key_needs_admin = False
        else:
            key_enabled = True
            key_needs_admin = False
        scanned["copilot_key"] = (key_enabled, key_needs_admin, {"pfn": c_pfn})

        # 8, 9, 10: Windows Copilot & Windows AI Group Policies (Active-Low)
        scanned["policy_user_shell"] = (
            read_active_low_policy(
                [(winreg.HKEY_CURRENT_USER, POLICY_COPILOT_PATH)],
                "TurnOffWindowsCopilot",
            ),
            True,
            {},
        )
        scanned["policy_machine_shell"] = (
            read_active_low_policy(
                [(winreg.HKEY_LOCAL_MACHINE, POLICY_COPILOT_PATH)],
                "TurnOffWindowsCopilot",
            ),
            True,
            {},
        )
        scanned["policy_app_retention"] = (
            read_active_low_policy(
                [
                    (winreg.HKEY_CURRENT_USER, POLICY_WINAI_PATH),
                    (winreg.HKEY_LOCAL_MACHINE, POLICY_WINAI_PATH),
                ],
                "RemoveMicrosoftCopilotApp",
            ),
            True,
            {},
        )

        # 11: Microsoft Edge Copilot Policies (Active-High: 0 = Disabled, 1/unset = Enabled)
        edge_disabled = False
        for hive in (winreg.HKEY_LOCAL_MACHINE, winreg.HKEY_CURRENT_USER):
            has_ec, ec_val = read_reg_value(
                hive, POLICY_EDGE_PATH, "EdgeCopilotEnabled"
            )
            has_m365, m365_val = read_reg_value(
                hive, POLICY_EDGE_PATH, "Microsoft365CopilotChatIconEnabled"
            )
            if (has_ec and ec_val == 0) and (has_m365 and m365_val == 0):
                edge_disabled = True
        scanned["policy_edge"] = (not edge_disabled, True, {})

        # 12: Windows Notepad AI Writing Tools Policy (Active-Low)
        scanned["policy_notepad"] = (
            read_active_low_policy(
                [
                    (winreg.HKEY_LOCAL_MACHINE, POLICY_NOTEPAD_PATH),
                    (winreg.HKEY_CURRENT_USER, POLICY_NOTEPAD_PATH),
                ],
                "DisableAIFeatures",
            ),
            True,
            {},
        )

        # 13 & 14: Installed / Provisioned Desktop Application Packages
        scanned["appx_consumer"] = (
            c_pkg_present,
            False,
            {"pfn": c_pfn, "user_installed": c_user_inst, "provisioned": c_prov},
        )
        scanned["appx_m365"] = (
            m_pkg_present,
            False,
            {"pfn": m_pfn, "user_installed": m_user_inst, "provisioned": m_prov},
        )

        def _update_ui():
            self._updating_vars = True
            enabled_total = 0
            for item in self.items:
                is_en, req_adm, meta = scanned[item.key_id]
                item.var.set(is_en)
                item.last_scanned = is_en
                item.locked_by_admin = item.requires_admin or req_adm
                item.meta = meta
                self._refresh_row_badges(item)
                if is_en:
                    enabled_total += 1
            self._updating_vars = False
            self.has_scanned = True
            self._update_sync_button_label()
            self._set_busy(False)

            # Surface any PowerShell, AppX, or DISM scan warnings explicitly.
            for warn_msg in scan_warnings:
                self.log(f"[WARN] Scan diagnostic: {warn_msg}")

            # Explain why an uninstalled user package still scans Checked under Admin
            # if its provisioned payload is still sitting inside the Windows image.
            if self.admin:
                for label_name, u_inst, prov in (
                    ("Microsoft Copilot", c_user_inst, c_prov),
                    ("Microsoft 365 Copilot", m_user_inst, m_prov),
                ):
                    if not u_inst and prov:
                        self.log(
                            f"[Note] {label_name} is uninstalled for your user profile, "
                            "but still provisioned in the Windows image (marked Enabled so Sync can deprovision it)."
                        )

            warn_suffix = (
                f" ({len(scan_warnings)} diagnostic warning{'s' if len(scan_warnings) != 1 else ''})"
                if scan_warnings
                else ""
            )
            self.log(
                f"Scan complete: {enabled_total} enabled, {len(self.items) - enabled_total} disabled{warn_suffix}."
            )

        self.root.after(0, _update_ui)

    # -----------------------------------------------------------------------
    # Background Sync Workflow
    # -----------------------------------------------------------------------

    def start_sync(self) -> None:
        """Computes the delta against `last_scanned` and spawns the background Sync worker."""
        if self.busy or not self.has_scanned:
            return

        changes = [
            it for it in self.items if it.var.get() != it.last_scanned
        ]
        if not changes:
            messagebox.showinfo(
                "No Changes",
                "All checkboxes already match your current Windows 11 state.",
                parent=self.root,
            )
            return

        self._set_busy(True)
        self.log(f"Applying {len(changes)} change(s) to Windows 11...")
        threading.Thread(
            target=self._sync_worker, args=(changes,), daemon=True
        ).start()

    def _sync_worker(self, changes: list[CopilotFeatureItem]) -> None:
        """
        Applies only the modified checkboxes in dependency-safe order, refreshes the
        Windows shell if UI settings changed, and runs a verification scan afterward.
        """
        # Disables execute ascending (1=Kill Process -> 2=Disable Startup/Policy -> 3=Remove Package)
        # so running executables release file locks before package removal runs.
        # Enables execute descending (3=Install Package -> 2=Enable Startup/Policy -> 1=Start Process)
        # so packages exist on disk before attempting to configure or launch them.
        disables = sorted(
            [c for c in changes if not c.var.get()],
            key=lambda x: x.sync_priority,
        )
        enables = sorted(
            [c for c in changes if c.var.get()],
            key=lambda x: -x.sync_priority,
        )
        ordered_changes = disables + enables

        refresh_shell = False
        launched_process = False

        for item in ordered_changes:
            enable = item.var.get()
            kid = item.key_id
            action_word = "Enabled" if enable else "Disabled"

            try:
                # --- Live Background / Tray Processes ---
                if kid == "proc_consumer":
                    if enable:
                        pfn = item.meta.get("pfn", "Microsoft.Copilot_8wekyb3d8bbwe")
                        subprocess.Popen(
                            ["explorer.exe", f"shell:AppsFolder\\{pfn}!App"],
                            creationflags=CREATE_NO_WINDOW,
                        )
                        launched_process = True
                        self.log(f"[OK] {item.title} -> {action_word}")
                    else:
                        ok, p_warns = terminate_package_processes(
                            r"*\Microsoft.Copilot_*", "Copilot"
                        )
                        for pw in p_warns:
                            self.log(f"[WARN] {item.title}: {pw}")
                        prefix = "[OK]" if ok else "[WARN]"
                        self.log(f"{prefix} {item.title} -> {action_word}")

                elif kid == "proc_m365":
                    if enable:
                        pfn = item.meta.get(
                            "pfn", "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe"
                        )
                        subprocess.Popen(
                            [
                                "explorer.exe",
                                f"shell:AppsFolder\\{pfn}!Microsoft.MicrosoftOfficeHub",
                            ],
                            creationflags=CREATE_NO_WINDOW,
                        )
                        launched_process = True
                        self.log(f"[OK] {item.title} -> {action_word}")
                    else:
                        ok, p_warns = terminate_package_processes(
                            r"*\Microsoft.MicrosoftOfficeHub_*"
                        )
                        for pw in p_warns:
                            self.log(f"[WARN] {item.title}: {pw}")
                        prefix = "[OK]" if ok else "[WARN]"
                        self.log(f"{prefix} {item.title} -> {action_word}")

                # --- Sign-In Startup Tasks ---
                elif kid in ("startup_consumer", "startup_m365"):
                    # State=2 (Enabled) vs State=1 (DisabledByUser); setting UserEnabledStartupOnce=1
                    # marks the decision as explicit so MSIX updates respect the user override.
                    new_state = 2 if enable else 1
                    for pfn, tid in item.meta.get("targets", []):
                        sub = f"{SYSTEM_APPDATA_PATH}\\{pfn}\\{tid}"
                        write_reg_dword(
                            winreg.HKEY_CURRENT_USER, sub, "State", new_state
                        )
                        write_reg_dword(
                            winreg.HKEY_CURRENT_USER,
                            sub,
                            "UserEnabledStartupOnce",
                            1,
                        )
                    for run_name in item.meta.get("run_entries", []):
                        set_run_value_enabled(run_name, enable)
                    self.log(f"[OK] {item.title} -> {action_word}")

                # --- Taskbar & Context Menu Shell UI ---
                elif kid == "taskbar_btn":
                    write_reg_dword(
                        winreg.HKEY_CURRENT_USER,
                        EXPLORER_ADV_PATH,
                        "ShowCopilotButton",
                        1 if enable else 0,
                    )
                    refresh_shell = True
                    self.log(f"[OK] {item.title} -> {action_word}")

                elif kid == "context_menu":
                    write_blocked_clsid_enabled(
                        ASK_COPILOT_CLSID, "Ask Copilot", enable, self.admin
                    )
                    refresh_shell = True
                    self.log(f"[OK] {item.title} -> {action_word}")

                # --- Copilot Hardware Key & Win + C ---
                elif kid == "copilot_key":
                    # Note on UCPD.sys: Microsoft's UserChoice Protection Driver sometimes
                    # intercepts third-party writes to BrandedKeyChoiceType with PermissionError.
                    # If elevated, we transparently fall back to the Group Policy key.
                    pfn = item.meta.get("pfn", "Microsoft.Copilot_8wekyb3d8bbwe")
                    if enable:
                        if self.admin:
                            delete_reg_value(
                                winreg.HKEY_CURRENT_USER,
                                POLICY_COPILOT_KEY_PATH,
                                "SetCopilotHardwareKey",
                            )
                        try:
                            write_reg_sz(
                                winreg.HKEY_CURRENT_USER,
                                BRANDED_KEY_PATH,
                                "BrandedKeyChoiceType",
                                "App",
                            )
                            write_reg_sz(
                                winreg.HKEY_CURRENT_USER,
                                BRANDED_KEY_PATH,
                                "AppAumid",
                                f"{pfn}!App",
                            )
                        except PermissionError:
                            if self.admin:
                                write_reg_sz(
                                    winreg.HKEY_CURRENT_USER,
                                    POLICY_COPILOT_KEY_PATH,
                                    "SetCopilotHardwareKey",
                                    f"{pfn}!App",
                                )
                            else:
                                raise
                    else:
                        try:
                            write_reg_sz(
                                winreg.HKEY_CURRENT_USER,
                                BRANDED_KEY_PATH,
                                "BrandedKeyChoiceType",
                                "Search",
                            )
                        except PermissionError:
                            if self.admin:
                                write_reg_sz(
                                    winreg.HKEY_CURRENT_USER,
                                    POLICY_COPILOT_KEY_PATH,
                                    "SetCopilotHardwareKey",
                                    "0",
                                )
                            else:
                                raise
                    self.log(f"[OK] {item.title} -> {action_word}")

                # --- System, Browser & App Group Policies ---
                elif kid == "policy_user_shell":
                    write_active_low_policy(
                        [(winreg.HKEY_CURRENT_USER, POLICY_COPILOT_PATH)],
                        "TurnOffWindowsCopilot",
                        enable,
                    )
                    self.log(f"[OK] {item.title} -> {action_word}")

                elif kid == "policy_machine_shell":
                    write_active_low_policy(
                        [(winreg.HKEY_LOCAL_MACHINE, POLICY_COPILOT_PATH)],
                        "TurnOffWindowsCopilot",
                        enable,
                    )
                    self.log(f"[OK] {item.title} -> {action_word}")

                elif kid == "policy_app_retention":
                    write_active_low_policy(
                        [
                            (winreg.HKEY_CURRENT_USER, POLICY_WINAI_PATH),
                            (winreg.HKEY_LOCAL_MACHINE, POLICY_WINAI_PATH),
                        ],
                        "RemoveMicrosoftCopilotApp",
                        enable,
                    )
                    self.log(f"[OK] {item.title} -> {action_word}")

                elif kid == "policy_edge":
                    for hive in (
                        winreg.HKEY_LOCAL_MACHINE,
                        winreg.HKEY_CURRENT_USER,
                    ):
                        if enable:
                            delete_reg_value(
                                hive, POLICY_EDGE_PATH, "EdgeCopilotEnabled"
                            )
                            delete_reg_value(
                                hive,
                                POLICY_EDGE_PATH,
                                "Microsoft365CopilotChatIconEnabled",
                            )
                        else:
                            write_reg_dword(
                                hive, POLICY_EDGE_PATH, "EdgeCopilotEnabled", 0
                            )
                            write_reg_dword(
                                hive,
                                POLICY_EDGE_PATH,
                                "Microsoft365CopilotChatIconEnabled",
                                0,
                            )
                    self.log(f"[OK] {item.title} -> {action_word}")

                elif kid == "policy_notepad":
                    write_active_low_policy(
                        [(winreg.HKEY_LOCAL_MACHINE, POLICY_NOTEPAD_PATH)],
                        "DisableAIFeatures",
                        enable,
                    )
                    if enable:
                        delete_reg_value(
                            winreg.HKEY_CURRENT_USER,
                            POLICY_NOTEPAD_PATH,
                            "DisableAIFeatures",
                        )
                    self.log(f"[OK] {item.title} -> {action_word}")

                # --- MSIX Package Removal / Deprovisioning / Re-Installation ---
                elif kid in ("appx_consumer", "appx_m365"):
                    pkg_name = (
                        "Microsoft.Copilot"
                        if kid == "appx_consumer"
                        else "Microsoft.MicrosoftOfficeHub"
                    )
                    default_pfn = (
                        "Microsoft.Copilot_8wekyb3d8bbwe"
                        if kid == "appx_consumer"
                        else "Microsoft.MicrosoftOfficeHub_8wekyb3d8bbwe"
                    )
                    pfn = str(item.meta.get("pfn") or default_pfn)
                    store_id = (
                        "9NHT9RB2F4HD"
                        if kid == "appx_consumer"
                        else "9WZDNCRD29V9"
                    )

                    if not enable:
                        mode_desc = (
                            "Removing & deprovisioning"
                            if self.admin
                            else "Removing"
                        )
                        self.log(f"[..] {mode_desc} {item.title}...")
                        ok, detail = remove_appx_module(
                            pkg_name, pfn, self.admin
                        )
                        prefix = "[OK]" if ok else "[ERR]"
                        self.log(f"{prefix} {item.title} -> {detail}")
                    else:
                        self.log(f"[..] Enabling & installing {item.title}...")
                        ok, detail = install_appx_module(
                            pkg_name, pfn, store_id, self.admin
                        )
                        prefix = "[OK]" if ok else "[WARN]"
                        self.log(f"{prefix} {item.title} -> {detail}")

            except PermissionError:
                self.log(
                    f"[DENIED] '{item.title}' requires Administrator privileges to change."
                )
            except Exception as exc:
                self.log(f"[ERR] '{item.title}': {exc}")

        if refresh_shell:
            broadcast_shell_refresh()

        # Brief pause when launching an MSIX app so its process registers before the post-sync scan.
        if launched_process:
            time.sleep(1.5)

        self.log("Verifying system state...")
        self._scan_worker()


if __name__ == "__main__":
    root = tk.Tk()
    app = CopilotManagerApp(root)
    root.mainloop()
