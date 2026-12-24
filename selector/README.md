# RogoRemote Windows Selector

Status: diagnostic development prototype.

The selector detects the Windows version and
native processor architecture.

It does not contain or launch remote access engines.
It does not install services or request elevation.
It does not initiate network connections.

The x64 engine remains a separate pilot.
The x86 engine is not approved for distribution.

Windows 7, 8, 8.1 and ARM64 compatibility
remain unverified.

Build workflow:
.github/workflows/windows-selector.yml

Runtime testing and license review are required
before integrating remote access engines.

License: AGPL-3.0.
See the repository LICENCE file.
