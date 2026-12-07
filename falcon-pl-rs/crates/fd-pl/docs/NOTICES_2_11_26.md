# Notices for Falcon PL 2.11.26

This file accompanies `RELEASE_2_11_26.md`. It is the notices record for the
2.11.26 release and for builds made from this commit.

## Copyright holder

Falcon PL is Copyright (c) 2026 Scott Thomas Reynolds (United Kingdom). All
rights reserved. See `LICENSE` at the repository root. The public visibility of
the repository does not grant any licence.

## Binaries covered

`falcon-pl-node`, `falcon-pl-ctl`, `fpl-gateway` and `fpl-operator`, built from
`falcon-pl-rs/` at version 2.11.26 (`falcon-pl-rs/Cargo.toml`).

## Third-party software

The open-source Rust crates linked into these binaries, with their licences and
copyright notices, are listed in `THIRD-PARTY-NOTICES` at the repository root.
That file is generated from `falcon-pl-rs/Cargo.lock` by
`falcon-pl-rs/scripts/generate-third-party-notices.sh` and must ship with the
2.11.26 release archives and operator kit. A short summary by licence family is
in `NOTICE.md`.

Not compiled into the node (fetched or kept under their own licences): BitVM
(MIT) and the Solidity contracts under `falcon-pl-rs/crates/fd-pl/scripts/`
(MIT headers). See `NOTICE.md`.

## Other projects

Falcon PL is not built on, and does not include, work by OpenZeppelin, rukafe0x
or ZKNox. Their published work was used only in a separate, unrelated
Starknet/Falcon Challenge gas experiment, in a different repository. None of
that code or research is part of Falcon PL, its production builds or its
releases.

## Already published releases

Release archives published before this file existed have not been changed. If
they carry older notice text that names a different copyright holder, re-issue
the notices with the next release or as a corrected asset.
