# BearBoot Phase 2 — ten-wave engineering program

Status: executing. This plan is the durable progress tracker for the OpenCode
session; the harness exposes no writable sidebar TODO API.

## Operating agreement

- BearBoot core, conformance, evidence and the first SecureBox candidate are
  implemented in this workspace.
- SecureBox validation uses the managed BEmu DEV-LAB/KVM harnesses, never QEMU
  as a substitute. Take a clean snapshot before boot/runtime changes and run
  `bmake -C bemu test`. If `/dev/kvm` is unavailable, record the execution as
  blocked; hosted tests and Bear compilation are not a BEmu PASS. The managed
  QEMU/TCG native-session lane may validate the native kernel/Jash/catalog path
  independently, but its evidence never closes the BEmu/KVM gate.
- The owner pulls released BearBoot revisions into TinaLinux, Beyond and
  Sigilos and performs those system-level validations.
- Existing deployments are production regression inputs, not disposable test
  fixtures. BBP v1.1 remains frozen. No ML-KEM or new wire protocol is added.
- A wave closes only with code, tests, documentation and reproducible evidence.
  External audit, third-party hardware qualification and a production key
  ceremony remain external milestones.

## Waves

- [ ] **1. Production compatibility baseline.** Capture/anonymize real
  handoffs, add golden vectors and replay, and compare old/new behavior and
  evidence for TinaLinux, Beyond, SecureBox and Sigilos.
- [ ] **2. Executable specification and conformance.** C/Rust differential
  fuzzing, permanent hostile corpus, boundary vectors, and mutation tests for
  the ABI guard itself.
- [ ] **3. Formal properties and resource budgets.** Parser/builder bounds,
  termination, failure atomicity and evidence determinism; CI budgets for
  stack, work, memory and latency.
- [ ] **4. Real UEFI verify-only PQC path.** Bind canonical BBP evidence to
  policy-pinned PQC verification with no fallback or downgrade.
- [ ] **5. TPM, rollback and key lifecycle.** PCR binding, persistent rollback
  floor, rotation/revocation and power-failure/corruption recovery tests.
- [ ] **6. Fault injection and crypto hardening.** Fail-open resistance,
  redundant decision checks, host signing side-channel and secret hygiene.
- [ ] **7. Real integrations and hardware.** SecureBox first candidate through
  managed BEmu DEV-LAB/KVM snapshots and `bmake -C bemu test`; owner validation
  in TinaLinux, Beyond and Sigilos with raw logs.
- [ ] **8. Supply chain and release.** Hermetic reproducible builds, SBOM,
  provenance, signed artifacts and offline key-ceremony tooling.
- [ ] **9. Conformance and adoption kit.** Independent verifier, versioned
  vectors, SDK/package checks and third-party integration documentation.
- [ ] **10. Release candidate and closure.** Scope freeze, full matrix, audit
  packet, claim-to-evidence traceability and remediation.

## Current gate

PR #9 is merged into `main` with all CI checks green. The next Wave 1 gate is
real TinaLinux/Beyond/SecureBox/Sigilos handoff captures; Wave 2 still needs the
permanent hostile corpus and broader differential coverage. SecureBox managed
QEMU/TCG native-session validation is a separate, passing lane and does not
close the BEmu/KVM gate.

## Evidence log

| Wave | State | Evidence / remaining gate |
|------|-------|---------------------------|
| 1 | in progress | BBPC writer, `capture pack`, deterministic anonymizer, old/new C parser replay and byte-identical builder replay are implemented with synthetic fixtures. Real TinaLinux/Beyond/SecureBox/Sigilos captures remain the closing gate. |
| 2 | in progress | ABI guard mutation tests and C/Rust differential replay over deterministic mutations pass; permanent hostile corpus and broader differential coverage remain. |
| 3 | pending | Formal properties and measured resource budgets. |
| 4 | pending | UEFI verify-only integration and tamper tests. |
| 5 | pending | TPM/power-failure matrix. |
| 6 | pending | Fault-injection and secret-path evidence. |
| 7 | blocked for BEmu/KVM | `/dev/kvm` and `bmake` are unavailable here, so no BEmu PASS is claimed. Managed QEMU/TCG native sessions pass all 18 selected cases (platform, entropy refusal, workers, lifecycle, restart/revoke, quotas, measurement, operator demo and native BBAP/BBP/PQC) with stable source/image identities. The new CPL3 `bbap_pqc` worker signs `BBAP manifest digest || BBP v1.1 evidence` with sovereign ML-DSA-65; a staged host oracle and independent Python reference verify the complete 5,653-byte envelope. The accepted release package passes 14 integrity/extraction contract tests. This separate lane does not close BEmu/KVM. Prepare the SecureBox candidate and run `bmake -C bemu test` on a KVM-capable host; owner validation for TinaLinux, Beyond and Sigilos remains required. |
| 8 | pending | Independent rebuild and provenance verification. |
| 9 | pending | External integrator dry run. |
| 10 | pending | Final release candidate and external-audit handoff. |
