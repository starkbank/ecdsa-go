# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/)
and this project adheres to the following versioning pattern:

Given a version number MAJOR.MINOR.PATCH, increment:

- MAJOR version when the **API** version is incremented. This may include backwards incompatible changes;
- MINOR version when **breaking changes** are introduced OR **new functionalities** are added in a backwards compatible manner;
- PATCH version when backwards compatible bug **fixes** are implemented.

## Unreleased

## [3.0.0] - 2026-12-09
### Added
- secp384r1 (P-384) curve, signing and verifying with SHA-384 by default

### Changed
- A secp384r1 curve registered by the caller now signs and verifies with SHA-384 when no hash is given; pass SHA-256 explicitly to keep the previous default
- Module path is now `github.com/starkbank/ecdsa-go/v3`; update import paths when upgrading

## [2.1.0] - 2026-04-23
### Changed
- Security changes

## [2.0.0] - 2023-01-20
### Added
- Official release

## [0.1.0] - 2022-03-18
### Added
- 🎉 first release!
