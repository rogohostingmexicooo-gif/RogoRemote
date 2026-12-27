# RogoRemote Universal V1.0.9.3 (pilot)

An independent Win32 x86 selector derived from the existing RogoRemote
architecture/version detector. The production clients are not included in this
source candidate. This stage uses only harmless x86/x64 fixture executables.

The eventual single RogoRemote.exe contains two embedded, SHA256-pinned PE
resources and selects the native x86/x64 engine for eligible workstation
Windows versions. Windows 7 SP1, 8, 8.1, ARM64 and unknown versions remain
blocked pending real compatibility tests. Windows Server remains excluded by
the existing policy. No installer/service/startup or privilege modifications;
the selected portable engine runs as the invoking user. RogoRemote must be
running and authorized for persistent password access. The launcher does not
read or migrate user settings, credentials or IDs.

The launcher uses a new random directory in local AppData, private DACL,
CREATE_NEW, architecture and SHA256 validation of embedded/extracted bytes,
and an explicit absolute CreateProcess application name. No downloads, shell
execution, arguments forwarded, or automatic retry with another engine.
Do not run the source candidate as a distribution release.

After both actual engine builds and their hashes are independently verified,
a separate pilot packaging workflow can embed those exact artifacts. Authenticode
signing, license review, real runtime/upgrade tests, old Windows and ARM64
compatibility validation are still required.
