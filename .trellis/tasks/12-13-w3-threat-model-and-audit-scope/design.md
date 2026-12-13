# Technical Design: Workstream W3 — Threat Model & External Audit Scope

- Organizes security analysis around five concrete trust boundaries (`TB-1` secret derivation memory, `TB-2` local WAL counter disk boundary, `TB-3` advisory policy manifest boundary, `TB-4` untrusted P2P/witness C-FFI `libbitagile_verify.a` boundary, and `TB-5` chain-reorg & lifecycle height schedule boundary).
- Cross-links every threat row (`T-01..T-14`) to its exact enforcement module and existing regression test in `agile-primitives`, `agile-p2mr-wallet`, `bitagile-ffi`, and `inquisition/tests/inquisition_consensus_asan_test.cpp`.
