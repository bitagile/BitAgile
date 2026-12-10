# P1b-2: cross-platform reproducible guest builds

## Goal

Make every RISC Zero guest (`mldsa_verify`, `mldsa_verify_accel`, `seed_lift`, `seed_lift_accel`) build to a **byte-identical ELF, and therefore the same image ID**, on aarch64 macOS and x86_64 Linux. This is what Spec 03 §5 rule 4 and Spec 04 §3.2 rule 6 require. Once it works, retire the `BITAGILE_GUEST_ELF_DIR` workaround.

## Background (facts, 2026-12-11)

- P1b's non-Docker "reproducible" build (pinned toolchain, committed locks, `-Z remap-cwd-prefix=/src`, stripped symbols) gives identical image IDs **only on the same platform**. Two checkout paths on the reference Mac matched; Colab (x86_64 Linux, rzup Rust 1.97.0, risc0 3.1.0) produced different IDs for all four guests:

  | guest | Mac (`results/raw/zkvm_image_ids.json`) | Colab x86_64 |
  | :--- | :--- | :--- |
  | mldsa_verify | `4394c5b0…` | `28905354…` |
  | mldsa_verify_accel | `8e80656c…` | `511178d3…` |
  | seed_lift | `28d1a5b2…` | `b934f54a…` |
  | seed_lift_accel | `31ff20e1…` | `4d28e718…` |

- Workaround in use (commit `a12a13c`, branch `fix/prebuilt-guest-elfs`): `host export-elfs <dir>` writes the embedded ELFs. With `BITAGILE_GUEST_ELF_DIR=<dir>` set, the host loads those ELFs and computes their IDs. It sidesteps the problem without fixing it.
- `methods/build.rs` already supports `RISC0_USE_DOCKER=1` (`DockerOptionsBuilder`, tag `r0.1.97.0`), but that path has never been tested, and it gives a *different* ID set from the non-Docker build.
- Colab's container can't run Docker. Docker works on the reference Mac (`docker info` succeeds).

## Requirements

- R1 **Canonical build = RISC Zero Docker build.** On the Mac and on one x86_64 Linux machine with Docker (a GitHub Actions `ubuntu-latest` runner is acceptable), build all four guests with `RISC0_USE_DOCKER=1` at the pinned tag. Record the image IDs from both machines.
- R2 **Find the cause if the IDs differ.** Diff the ELFs section by section (`llvm-objdump -h`, then `-s` on the sections that differ) and fix the root cause. Don't stop at "they differ".
- R3 **Make Docker the only canonical path.**
  - `results/raw/zkvm_image_ids.json` holds the Docker-built IDs.
  - The non-Docker path stays for local iteration only, and `host image-id` must label its output `non-canonical` when built without Docker.
  - Document all of this in `zkvm/README.md`.
- R4 **CI check.** Add `.github/workflows/guest-repro.yml`. It builds the guests with Docker on `ubuntu-latest` and fails if the IDs differ from `results/raw/zkvm_image_ids.json`. A macOS runner job is optional, because Docker on GitHub macOS runners is limited. Document how to check aarch64 by hand.
- R5 **Colab path.** Because Colab can't run Docker, the notebook keeps loading prebuilt ELFs. They must be the **canonical Docker-built ELFs**, published as a CI artifact or committed under `research/stark-spike/zkvm/guest-elfs/` with their SHA-256s (each ELF is < 1 MB). The notebook's image-ID check stays.
- R6 **Re-measure only what depends on the ID.** Results already measured under the old IDs stay in `results.csv`, labeled with their `image_id`. Don't re-run proving in this task.

## Acceptance criteria

- [ ] Docker builds on aarch64 macOS and x86_64 Linux produce identical image IDs for all four guests. Both outputs are in `handoff.md`.
- [ ] The CI workflow passes on a PR and fails if a guest source byte changes without the committed IDs being updated (show that in the PR).
- [ ] `zkvm/README.md` documents the canonical build, the non-canonical local build, and the Colab ELF path.
- [ ] Every commit is DCO signed-off (`git commit -s`). Open the PR on branch `feat/p1b2-repro-guests`, and **do not merge it**.
- [ ] `handoff.md` has all 7 sections.

## Out of scope

- New benchmarks, changes to guest logic, and reproducing the Plonky3 probe.
