WINDOWS 11 COPILOT FEATURE MANAGER (copilot_manager.py)
==============================================================================

OVERVIEW
------------------------------------------------------------------------------
    I work on projects that are proprietary and covered by NDAs. I cannot have
AI agents accessing or indexing these projects unless I control what happens
with that data. Microsoft wants us to have Copilot on our Windows machines. I
simply cannot permit it on mine. I have spent too much time stripping it off
of my workstation only to see it return after an update. So, I decided to make
a tool to automate this process as much as I can. This is that tool.

    I am using Windows 11 Pro, though this should work on a Windows Home
system too. I have set this up to check all of the Copilot hooks I know about,
which at the time of this are 14. The tool itself runs a GUI, and I think is
reasonably self-explanatory once running. In order to run this you will need:

  - Python 3.10 or better (64-bit is preferred, with standard tkinter GUI
    support included in the default Python for Windows installer)
  - This code uses the standard Python modules, so you should not need to
    pip anything
  - Windows PowerShell 5.1 or greater (built into Windows 11, using the
    standard Appx and Dism modules)
  - winget (optional): if for some reason you want to enable Copilot after
    completely purging it from disk, you will need winget installed


CONSISTENT UI POLARITY
------------------------------------------------------------------------------
Windows 11 scatters Copilot settings across live processes, MSIX package
manifests, binary startup flags, shell blocklists, and inverted Group Policies
(where a registry value of 1 means "Turn Off" and 0 or absent means "Active").

copilot_manager.py translates all of those quirks in the background so every
checkbox follows one rule:

  [X] Checked   = ENABLED on your system
  [ ] Unchecked = DISABLED (stopped, blocked, unmapped, or deprovisioned)


QUICK START
------------------------------------------------------------------------------
1. Run the script from a terminal or shortcut:

       python copilot_manager.py

   (Use "pythonw copilot_manager.py" to run without a console window.)

2. Click "Relaunch as Administrator" in the top banner if you want write
   access to system Group Policies and permanent OS image deprovisioning.

3. Click "Scan System" to inspect all 14 Copilot hooks. Each row updates with
   an Enabled or Disabled status badge, and any PowerShell or DISM servicing
   warnings appear in the Activity Log.

4. Toggle individual checkboxes -- or click "Uncheck All" -- to stage your
   desired state. Modified rows preview "Enabled -> Will Disable" or
   "Disabled -> Will Enable".

5. Click "Sync Windows 11" to apply only your modified settings, followed by
   an automatic verification scan.

6. (Optional) Click "Save Log..." to export a timestamped UTF-8 .txt report
   containing your scanned feature summary and Activity Log transcript.


CONTROLLED COPILOT HOOKS (14 VECTORS)
------------------------------------------------------------------------------
 1. Microsoft Copilot System Tray & Background Process [Standard User]
    Terminates or launches live Microsoft.Copilot processes (Copilot.exe).

 2. Microsoft 365 Copilot System Tray & Background Process [Standard User]
    Terminates or launches live Microsoft.MicrosoftOfficeHub background and
    system tray host processes.

 3. Microsoft Copilot Auto-Start on Sign-In [Standard User]
    Toggles Microsoft.Copilot MSIX StartupTask state and HKCU\...\Run plus
    StartupApproved binary autostart entries.

 4. Microsoft 365 Copilot Auto-Start on Sign-In [Standard User]
    Toggles Microsoft.MicrosoftOfficeHub MSIX StartupTask state (such as
    WebViewHostStartupId).

 5. Taskbar Copilot Button [Standard User]
    Controls Explorer's ShowCopilotButton taskbar flag and refreshes the
    Windows shell.

 6. File Explorer "Ask Copilot" Right-Click Menu [Standard User*]
    Blocks or unblocks the Ask Copilot context-menu handler CLSID
    ({CB3B0003-8088-4EDE-8769-8B354AB2FF8C}).

 7. Copilot Keyboard Shortcut (Win + C & Copilot Key) [Standard User*]
    Routes the Copilot hardware key and Win + C to Windows Search when
    unchecked, with a Group Policy fallback if UCPD.sys blocks user writes.

 8. Windows Copilot Shell Integration - Current User [Administrator]
    Manages HKCU\Software\Policies\Microsoft\Windows\WindowsCopilot
    (TurnOffWindowsCopilot).

 9. Windows Copilot Shell Integration - All Users [Administrator]
    Manages HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsCopilot
    (TurnOffWindowsCopilot).

10. Microsoft Copilot Automatic App Retention [Administrator]
    Manages WindowsAI\RemoveMicrosoftCopilotApp across HKCU and HKLM.

11. Microsoft Edge Copilot Sidebar & Toolbar Button [Administrator]
    Manages EdgeCopilotEnabled and Microsoft365CopilotChatIconEnabled.

12. Windows Notepad Copilot & AI Writing Tools [Administrator]
    Manages WindowsNotepad\DisableAIFeatures policy.

13. Microsoft Copilot Desktop Application [Standard User / Administrator]
    Removes or reinstalls Microsoft.Copilot. Deprovisions from the online
    Windows 11 OS image when synced as Administrator.

14. Microsoft 365 Copilot Desktop Application [Standard User / Administrator]
    Removes or reinstalls Microsoft.MicrosoftOfficeHub. Deprovisions from the
    online Windows 11 OS image when synced as Administrator.

    * Items 6 and 7 require Administrator only if an HKLM block or Group
      Policy override is already active on the machine.


STANDARD USER VS. ADMINISTRATOR MODE
------------------------------------------------------------------------------
- Standard User Mode:
  Scans all 14 hooks (read-only on HKLM and Policies) and lets you kill
  running tray processes, disable sign-in autostart, hide shell/context-menu
  UI, remap Win + C, and uninstall Copilot packages for your user profile.

- Administrator Mode (Recommended):
  Unlocks all Group Policy keys and upgrades AppX removal into a four-stage
  OS purge:
    1. Deprovisions Microsoft.Copilot and Microsoft.MicrosoftOfficeHub from
       the online Windows 11 image via DISM (Remove-AppxProvisionedPackage).
    2. Removes parent MSIX bundles across -AllUsers.
    3. Sweeps remaining user SID registrations.
    4. Writes HKLM\...\AppxAllUserStore\Deprovisioned markers so Windows
       feature updates do not silently re-stage them.


KNOWN WINDOWS 11 CAVEATS
------------------------------------------------------------------------------
- Windows 11 Home vs. Pro:
  Process termination, startup task disabling, taskbar/Explorer tweaks, AppX
  package removal, and Administrator DISM image deprovisioning work on both
  Home and Pro. However, Windows 11 Home ignores some local Group Policy
  (Software\Policies\...) registry keys even after they are written.

- Desktop Microsoft Office Users:
  Microsoft rebranded the preinstalled Microsoft.MicrosoftOfficeHub inbox stub
  into Microsoft 365 Copilot, which is how it lands on machines that have
  never installed Office. If you do use the desktop Microsoft 365 / Office
  suite, MicrosoftOfficeHub doubles as the Office launcher app -- you can keep
  item #14 checked and uncheck its Live Process (#2) and Auto-Start (#4) items
  instead.

- Microsoft Edge Personal Profiles:
  Edge honors EdgeCopilotEnabled on managed machines and work/school profiles;
  unmanaged personal Microsoft Account profiles in Edge may ignore local
  registry policies and require toggling Copilot off inside
  edge://settings/appearance.

- Sign-Out / Reboot:
  Process kills and taskbar/context-menu changes apply immediately, while
  Group Policy changes and lingering SYSTEM (S-1-5-18) staged package handles
  finalize after signing out or rebooting.


LICENSE
------------------------------------------------------------------------------
Copyright (C) 2026 Dante Blankenship, The Gypsy Smyth
SPDX-License-Identifier: GPL-3.0-only

This program is licensed under the GNU General Public License v3.0 only.
See the LICENSE file for the full license text, or visit:
https://www.gnu.org/licenses/gpl-3.0.html
