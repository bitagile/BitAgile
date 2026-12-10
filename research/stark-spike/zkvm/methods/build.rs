use std::collections::HashMap;
use std::env;

use risc0_build::{DockerOptionsBuilder, GuestOptionsBuilder};

const DEFAULT_GUEST_DOCKER_TAG: &str = "r0.1.97.0";

fn main() {
    println!("cargo:rerun-if-env-changed=RISC0_USE_DOCKER");
    println!("cargo:rerun-if-env-changed=RISC0_DOCKER_CONTAINER_TAG");
    println!("cargo:rerun-if-env-changed=RISC0_BUILD_LOCKED");

    let use_docker = env::var("RISC0_USE_DOCKER")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    if use_docker {
        let tag = env::var("RISC0_DOCKER_CONTAINER_TAG")
            .unwrap_or_else(|_| DEFAULT_GUEST_DOCKER_TAG.to_string());
        println!("cargo:rustc-env=BITAGILE_GUEST_BUILD_CANONICAL=1");
        println!("cargo:rustc-env=BITAGILE_GUEST_DOCKER_TAG={tag}");
        let docker_opts = DockerOptionsBuilder::default()
            .root_dir("..")
            .docker_container_tag(tag)
            .build()
            .expect("valid DockerOptions");

        let mut opts = HashMap::new();
        for pkg in [
            "mldsa_verify",
            "mldsa_verify_accel",
            "seed_lift",
            "seed_lift_accel",
        ] {
            let guest_opts = GuestOptionsBuilder::default()
                .use_docker(docker_opts.clone())
                .build()
                .expect("valid GuestOptions");
            opts.insert(pkg, guest_opts);
        }
        risc0_build::embed_methods_with_options(opts);
    } else {
        println!("cargo:rustc-env=BITAGILE_GUEST_BUILD_CANONICAL=0");
        println!("cargo:rustc-env=BITAGILE_GUEST_DOCKER_TAG=none");
        risc0_build::embed_methods();
    }
}
