# Sovereign PQC consolidation plan

Date: 2026-12-04
Status: executing in automode at the owner's request

This is the working checklist for the nine waves agreed on 2026-12-04. The
final state has one `main` branch, no auxiliary worktrees, no `experimental/pqc`
directory and no dependence on third-party cryptography in the production
path. A wave is complete only when its code, tests, documentation and evidence
are present; an unchecked box is not a marketing claim.

## Wave 1 — Core hardening on the trunk

- [x] Bound cumulative tag/CRC work in parser walks.
- [x] Validate HHDM translation, truncation and bounded contexts.
- [x] Harden builder extents, sealing and tag arrays.
- [x] Add table-driven CRC-64/XZ with a reproducible generator.
- [x] Harden Limine, Multiboot2 and UEFI importers and their preflight.
- [x] Port bridge/rollback/envelope fd and Python 3.9 fixes.
- [x] Finish full-host validation.
- [ ] Integrate the hardening branch (tracked in Wave 8).

## Wave 2 — Versioned authenticated PQC envelope

- [x] RFC and exact wire format with algorithm IDs and variable extents.
- [x] ML-DSA-44/65/87 envelope verification and host signing.
- [x] Sovereign Ed25519 + ML-DSA hybrid profile with no downgrade.
- [x] Fragmented signing input without copying large payloads.
- [x] Valid, malformed, truncated, trailing-data and wrong-key vectors.

## Wave 3 — BBP adapter and host tools

- [x] Adapter that authenticates a BBP payload without changing frozen v1.1.
- [x] Host key generation, signing and verification commands.
- [x] Domain separation, safe key-file handling and public-only fixtures.

## Wave 4 — SDK and ports

- [x] C and host package surfaces for PQC and the adapter.
- [ ] Rust package surface for PQC framing (cargo unavailable in this environment).
- [x] Limine, Multiboot2, UEFI and native adapter proof points.
- [x] Package extraction and multi-OS conformance gates.

## Wave 5 — SecureBox / Bear + blibc

- [x] Sync the sovereign library into SecureBox `libs/crypto/pqc`.
- [x] Integrate the SecureBox-specific consumer without exporting secrets.
- [x] Build and run SecureBox and Bear/blibc proofs.

## Wave 6 — Security hardening and fuzzing

- [x] ASan/UBSan and fuzz campaigns for envelope, parser and importers.
- [x] Differential tests against public PQC vectors and negative corpora.
- [ ] Timing review and secret-path hygiene checks.

## Wave 7 — Portability and performance

- [ ] i386, x86-64, AArch64 and RV64 compile/run evidence.
- [x] Freestanding/no-libc builds and bounded-workspace checks.
- [ ] CRC, parser and ML-DSA verify benchmarks with regression budgets.

## Wave 8 — Release candidate and consolidation

- [ ] Move `experimental/pqc` to `crypto/pqc` and update all consumers.
- [ ] Merge hardening and PQC into `main`; remove auxiliary worktrees.
- [ ] Migration guide, release candidate and complete CI gate.

## Wave 9 — Audit packet and release

- [ ] Threat model, source/object manifests, vectors and evidence index.
- [ ] Reproducible release candidate and claim-to-test traceability.
- [ ] Independent-audit handoff. External audit and hardware ceremony are
      explicitly third-party activities, not self-issued claims.

## Final acceptance

- [ ] `main` is the only required checkout.
- [ ] No `experimental/pqc`, `BearBoot-hardening` or PQC feature worktree.
- [ ] `make check` and the PQC gate pass from a clean checkout.
- [ ] No OpenSSL, liboqs, BearSSL or third-party cryptography in production.
- [ ] Public claims match the checked-in evidence.