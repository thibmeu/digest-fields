# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.1.1] - 2026-12-17

### Changed

- Use native `Uint8Array.prototype.toBase64` and `Uint8Array.fromBase64` when available, falling back to `btoa`/`atob`.
- Serialize digest fields, preference fields, and Problem Details directly without importing `structured-headers`, reducing tree-shaken bundle sizes (`digest` drops from 1.5 kB to 651 B gzipped).

### Added

- GitHub Actions tag-based npm trusted publishing workflow (`.github/workflows/publish.yml`).

## [0.1.0] - 2026-12-17

### Added

- RFC 9530 (`Content-Digest`, `Repr-Digest`, `Want-Content-Digest`, `Want-Repr-Digest`) and HTTP Unencoded Digest draft-05 (`Unencoded-Digest`, `Want-Unencoded-Digest`) header constants and field helpers.
- `digest` and `verifyDigest` using Web Crypto (`sha-256`, `sha-512`), throwing `DigestError` (`missing`, `malformed`, `unsupported`, `invalid`, `mismatch`) on verification failure.
- RFC 9457 Problem Details helpers (`digestProblem`, `unsupportedAlgorithmsProblem`, `invalidDigestsProblem`, `mismatchedDigestsProblem`) and type URI constants for HTTP Problem Types for Digest Fields draft-06.
- `parseDigest` and `serializeDigest` for Structured Fields digest dictionaries and precomputed hashes.
- `parseWantDigest`, `serializeWantDigest`, and `selectAlgorithm` for digest preference negotiation.
- ESM build with TypeScript declarations for Node.js, Cloudflare Workers, and browsers.
