# Legacy 1.0.x packaging (not shipped since 1.1.0)

Kraxwire 1.0.0 and 1.0.1 shipped as `Kraxwire-<ver>-setup.zip`: the release folder with these
PowerShell scripts. Since 1.1.0 the installer is one `Kraxwire-<ver>-setup.exe`
(`scripts/installer/kraxwire.nsi`) and updates come from `kraxwire-update.exe`
(`crates/kraxwire-update`). Nothing in the build or the release references this folder.

| File | What it was |
|---|---|
| `install.ps1` / `install.cmd` | the 1.0.x installer (copy, service, logon task, Start menu) |
| `uninstall.ps1` / `uninstall.cmd` | the 1.0.x uninstaller (`-Purge` deleted the data) |
| `kraxwire-update.ps1` | the 1.0.x updater: manifest → zip → SHA-256 → `install.ps1` |
| `vm-install.ps1`, `vm-upgrade.ps1`, `verify-update.ps1` | the 1.0.1 VM checks of the scripts above |

They are kept for the migration story only:

- A 1.0.x machine upgrades by running the 1.1.0 `setup.exe` once by hand. The setup finds the
  install.ps1 installation through the service's ImagePath, upgrades it in place (same folder,
  service, logon task and `%ProgramData%\Kraxwire`), deletes these scripts from the install folder
  and registers the Apps & features entry and the daily `kraxwire-update.exe` task.
- `kraxwire-update.ps1` pointed at a 1.1.0 server exits 1 before it stops anything: the 1.0.x
  installation stays as it was (1.1.0 Windows VM run, step a0 in `.pipeline/v110-plan.md`). It
  fails at the download already: it names the download after the manifest's `file_name`, which
  the update manifests (`updates/<channel>/<arch>.json`) never carried, so `Invoke-WebRequest`
  gets a folder path ("Could not find a part of the path"). The 1.0.x script therefore never
  completed an update against this server; 1.0.x machines were always updated by hand.
