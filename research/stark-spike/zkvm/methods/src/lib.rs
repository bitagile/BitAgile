include!(concat!(env!("OUT_DIR"), "/methods.rs"));

/// `true` iff the embedded guest ELFs were built via the canonical RISC Zero Docker container
/// (`RISC0_USE_DOCKER=1`). Local non-Docker builds are `false` (`non-canonical`).
pub const GUEST_BUILD_CANONICAL: bool = match option_env!("BITAGILE_GUEST_BUILD_CANONICAL") {
    Some(s) => matches!(s.as_bytes(), b"1"),
    None => false,
};

/// Pinned `risczero/risc0-guest-builder` tag used for canonical Docker builds, or `None` for
/// non-canonical local builds.
pub const GUEST_DOCKER_TAG: Option<&str> = match option_env!("BITAGILE_GUEST_DOCKER_TAG") {
    Some(s) => match s.as_bytes() {
        b"none" | b"" => None,
        _ => Some(s),
    },
    None => None,
};
