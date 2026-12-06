# 1.2.0 VM proof scripts

Run on the Windows 11 VM from `C:\kraxwire-v120\tools` (pushed with `win push`); results are in
`.pipeline/evidence/v120/` and `.pipeline/verification.md` §11. Check that no other project runs
first (`state.ps1` prints it; `gate.ps1` aborts on its own).

| Script | What it does |
|---|---|
| `state.ps1` | other projects running, installed version, mode, updater.json, the GUI task |
| `inst.ps1 -Setup <exe> -Tag <ver>` | silent install with `/SITE=http://127.0.0.1:18080` (the staging tunnel: `ssh -f -N -R 18080:dind:<port> windows`) |
| `del.ps1` | blocks a curl copy, then `kraxctl delete-app`; counts the app's WFP filters before/after |
| `gate.ps1` | startup gate on → service stop → start → off, counting gate filters; 150 s PID watchdog; adds sshd.exe to the essentials for the test |
| `stopcheck.ps1` | installs a setup and checks that a service stop logs no Application Error |
| `boottime-block-test.ps1` | the M3 spike (needed the temporary `kraxwire-service gate-probe` command, removed after the spike) |
| `kill-demo.ps1` | closes `--demo` GUIs started from `C:\kraxwire-v120` by PID |
| `site-shots.mjs` | Playwright shots of the staged site (home hero, gallery, docs section) at 1920/390 |
