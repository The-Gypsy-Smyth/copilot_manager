# Windows 11 Copilot Feature Manager (`copilot_manager.py`)

## Overview

I work on projects that are proprietary and covered by NDAs. I cannot have AI agents accessing or indexing these projects unless I control what happens with that data. Microsoft wants us to have Copilot on our Windows machines. I simply cannot permit it on mine. I have spent too much time stripping it off of my workstation only to see it return after an update. So, I decided to make a tool to automate this process as much as I can. This is that tool.

I am using Windows 11 Pro, though this should work on a Windows Home system too. I have set this up to check all of the Copilot hooks I know about, which at the time of this are 14. The tool itself runs a GUI, and I think is reasonably self-explanatory once running. In order to run this you will need:

* **Python 3.10 or better** (64-bit is preferred, with standard `tkinter` GUI support included in the default Python for Windows installer)
* **No third-party packages:** This code uses the standard Python modules, so you should not need to `pip` anything
* **Windows PowerShell 5.1 or greater** (built into Windows 11, using the standard `Appx` and `Dism` modules)
* **`winget` (optional):** If for some reason you want to enable Copilot after completely purging it from disk, you will need `winget` installed

---

## Consistent UI Polarity

Windows 11 scatters Copilot settings across live processes, MSIX package manifests, binary startup flags, shell blocklists, and inverted Group Policies (where a registry value of `1` means "Turn Off" and `0` or absent means "Active").

`copilot_manager.py` translates all of those quirks in the background so every checkbox follows one rule:

* **Checked = Enabled** on your system
* **Unchecked = Disabled** (stopped, blocked, unmapped, or uninstalled/deprovisioned)

---

## Quick Start

1. Run the script from a terminal or shortcut:
   ```powershell
   python copilot_manager.py
   ```
   *(Use `pythonw copilot_manager.py` to launch without a background console window.)*
2. Click **Relaunch as Administrator** in the top banner if you want full write access to system Group Policies and permanent OS image deprovisioning.
3. Click **Scan System** to inspect all 14 Copilot hooks. Each row updates with an **Enabled** or **Disabled** badge, and any PowerShell or DISM servicing warnings appear in the **Activity Log**.
4. Toggle individual checkboxes—or click **Uncheck All**—to stage your desired state. Modified rows preview `Enabled → Will Disable` or `Disabled → Will Enable`.
5. Click **Sync Windows 11** to apply only your modified settings, followed by an automatic verification scan.
6. *(Optional)* Click **Save Log...** to export a timestamped UTF-8 `.txt` report containing your scanned feature summary and Activity Log transcript.

---

## Controlled Copilot Hooks (14 Vectors)

| # | Feature / Module | Category | Privileges to Modify | What It Controls |
|---|---|---|---|---|
| 1 | **Microsoft Copilot System Tray & Background Process** | Live Process | Standard User | Terminates or launches live `Microsoft.Copilot` processes (`Copilot.exe`). |
| 2 | **Microsoft 365 Copilot System Tray & Background Process** | Live Process | Standard User | Terminates or launches live `Microsoft.MicrosoftOfficeHub` background/tray hosts. |
| 3 | **Microsoft Copilot Auto-Start on Sign-In** | Startup | Standard User | Toggles `Microsoft.Copilot` MSIX `StartupTask` state and `HKCU\...\Run` / `StartupApproved` entries. |
| 4 | **Microsoft 365 Copilot Auto-Start on Sign-In** | Startup | Standard User | Toggles `Microsoft.MicrosoftOfficeHub` MSIX `StartupTask` state (such as `WebViewHostStartupId`). |
| 5 | **Taskbar Copilot Button** | Shell UI | Standard User | Controls Explorer's `ShowCopilotButton` taskbar flag and refreshes the shell. |
| 6 | **File Explorer "Ask Copilot" Right-Click Menu** | Shell UI | Standard User* | Blocks or unblocks the `Ask Copilot` context-menu CLSID (`{CB3B0003-8088-4EDE-8769-8B354AB2FF8C}`). |
| 7 | **Copilot Keyboard Shortcut (`Win + C` & Copilot Key)** | Input | Standard User* | Routes the Copilot hardware key and `Win + C` to Windows Search when unchecked (with a Group Policy fallback if `UCPD.sys` blocks user writes). |
| 8 | **Windows Copilot Shell Integration (Current User)** | System Policy | Administrator | Manages `HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot\TurnOffWindowsCopilot`. |
| 9 | **Windows Copilot Shell Integration (All Users)** | System Policy | Administrator | Manages `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot\TurnOffWindowsCopilot`. |
| 10 | **Microsoft Copilot Automatic App Retention** | System Policy | Administrator | Manages `WindowsAI\RemoveMicrosoftCopilotApp` across `HKCU` and `HKLM`. |
| 11 | **Microsoft Edge Copilot Sidebar & Toolbar Button** | Browser Policy | Administrator | Manages `EdgeCopilotEnabled` and `Microsoft365CopilotChatIconEnabled` policies. |
| 12 | **Windows Notepad Copilot & AI Writing Tools** | App Policy | Administrator | Manages `WindowsNotepad\DisableAIFeatures` policy. |
| 13 | **Microsoft Copilot Desktop Application** | Installed Module | Standard / Admin | Removes or reinstalls `Microsoft.Copilot` (deprovisions from the Windows OS image when run as Administrator). |
| 14 | **Microsoft 365 Copilot Desktop Application** | Installed Module | Standard / Admin | Removes or reinstalls `Microsoft.MicrosoftOfficeHub` (deprovisions from the Windows OS image when run as Administrator). |

*\*Requires Administrator only if an `HKLM` block or Group Policy override is already active.*

---

## Standard User vs. Administrator Mode

* **Standard User Mode:** Scans all 14 hooks (read-only on `HKLM` and `Policies`) and lets you kill running tray processes, disable sign-in autostart, hide shell/context-menu UI, remap `Win + C`, and uninstall Copilot packages for your current user profile.
* **Administrator Mode (Recommended):** Unlocks all Group Policy keys and upgrades AppX removal into a four-stage OS purge:
  1. Deprovisions `Microsoft.Copilot` and `Microsoft.MicrosoftOfficeHub` from the online Windows 11 image via DISM (`Remove-AppxProvisionedPackage -Online`).
  2. Removes parent MSIX bundles across `-AllUsers`.
  3. Sweeps remaining user SID registrations.
  4. Writes `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Deprovisioned` markers so Windows feature updates do not silently re-stage them.

---

## Known Windows 11 Caveats

* **Windows 11 Home vs. Pro:** Process termination, startup task disabling, taskbar/Explorer tweaks, AppX package removal, and Administrator DISM image deprovisioning work on both Home and Pro. However, Windows 11 Home ignores some local Group Policy (`Software\Policies\...`) registry keys even after they are written.
* **Desktop Microsoft Office Users:** Microsoft rebranded the preinstalled `Microsoft.MicrosoftOfficeHub` inbox stub into **Microsoft 365 Copilot**, which is how it lands on machines that have never installed Office. If you *do* use the desktop Microsoft 365 / Office suite, note that `MicrosoftOfficeHub` doubles as the Office launcher app—you can keep row #14 checked and uncheck its **Live Process** (#2) and **Auto-Start** (#4) rows instead.
* **Microsoft Edge Personal Profiles:** Edge honors `EdgeCopilotEnabled` on managed machines and work/school profiles; unmanaged personal Microsoft Account profiles in Edge may ignore local registry policies and require toggling Copilot off inside `edge://settings/appearance`.
* **Sign-Out / Reboot:** Process kills and taskbar/context-menu changes apply right away, while Group Policy changes and lingering `SYSTEM` (`S-1-5-18`) staged package handles finalize after signing out or rebooting.

---

## License

Copyright (C) 2026 Dante Blankenship, The Gypsy Smyth

This program is licensed under the **GNU General Public License v3.0 only** (`SPDX-License-Identifier: GPL-3.0-only`). See the [`LICENSE`](LICENSE) file for the full license text.
