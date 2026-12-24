# RogoRemote build documentation

## Upstream

Project: RustDesk
License: AGPL-3.0
Upstream version: 1.5.5

Repository:
https://github.com/rustdesk/rustdesk

Pinned upstream revision:
c8fcee54fa301850cbe22190e0c2dc38ba4f67bf

Pinned hbb_common revision:
4aa4ed26519b15ede45ca3fa5b955c687b4cd3ae

## Build process

Preparation scripts retrieve the pinned upstream
source, apply RogoRemote patches and install
the project branding assets.

Workflow:
.github/workflows/windows-x64.yml

The workflow uses manual dispatch and standard
GitHub-hosted runners.

Expected artifact: RogoRemote.exe

The build generates a SHA256 checksum.

## Source availability

Preserve upstream license and copyright notices.

Complete corresponding source availability and
third-party license obligations must be reviewed
before public binary distribution.

## Limitations

The current development build is unsigned.

Runtime compatibility, dependency security,
branding and authorization behavior require
further verification.

The pilot excludes optional upstream driver
and integration components.
