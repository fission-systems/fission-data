//! What a fixture capture records: what the program really printed and how it
//! exited, and the environment the container reports.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;
use std::process::Command;

use fission_data::container::{Invocation, Toolchain};
use fission_data::error::Result;
use fission_data::json::parse;
use fission_data::kb::capture::{environment, run_program};

/// Runs the command on this machine, in the host directory mounted at the
/// working directory.
struct Host;

impl Toolchain for Host {
    fn image(&self) -> &str {
        "host"
    }

    fn platform(&self) -> &str {
        "host"
    }

    fn run(&self, invocation: &Invocation<'_>) -> Result<String> {
        let mount = invocation
            .mounts
            .iter()
            .find(|mount| mount.container == invocation.cwd)
            .expect("the working directory is mounted");
        let output = Command::new(invocation.command[0])
            .args(&invocation.command[1..])
            .current_dir(mount.host)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        Ok(String::from_utf8(output.stdout).unwrap())
    }
}

#[test]
fn a_run_records_the_exit_status_and_both_streams() {
    let work = tempfile::tempdir().unwrap();
    let program = work.path().join("program");
    std::fs::write(
        &program,
        "#!/bin/sh\nprintf 'out\\n'\nprintf 'warning\\n' >&2\nexit 3\n",
    )
    .unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();

    let run = run_program(&Host, work.path(), "/work", "./program").unwrap();

    assert_eq!(run.exit_code, 3);
    assert_eq!(run.stdout, "out\n");
    assert_eq!(run.stderr, "warning\n");
}

/// Answers each command with a fixed line.
struct Answers(&'static [(&'static str, &'static str)]);

impl Toolchain for Answers {
    fn image(&self) -> &str {
        "example.invalid/gcc@sha256:0000"
    }

    fn platform(&self) -> &str {
        "linux/amd64"
    }

    fn run(&self, invocation: &Invocation<'_>) -> Result<String> {
        let command = invocation.command.join(" ");
        let (_, answer) = self
            .0
            .iter()
            .find(|(asked, _)| *asked == command)
            .unwrap_or_else(|| panic!("unexpected command {command}"));
        Ok(format!("{answer}\n"))
    }
}

const X86_64: &[(&str, &str)] = &[
    ("uname -s", "Linux"),
    ("uname -m", "x86_64"),
    ("getconf LONG_BIT", "64"),
    ("getconf GNU_LIBC_VERSION", "glibc 2.36"),
    ("gcc -dumpmachine", "x86_64-linux-gnu"),
];

#[test]
fn the_environment_is_what_the_container_reports() {
    let measured = environment(&Answers(X86_64), &[], "/work").unwrap();

    let expected = parse(
        r#"{"abi": "sysv", "architecture": "x86_64", "libc": "glibc 2.36", "os": "linux", "pointer_bits": 64}"#,
    )
    .unwrap();
    assert_eq!(measured, expected);
}

#[test]
fn an_environment_of_another_target_is_refused() {
    const ARM: &[(&str, &str)] = &[
        ("uname -s", "Linux"),
        ("uname -m", "aarch64"),
        ("getconf LONG_BIT", "64"),
        ("getconf GNU_LIBC_VERSION", "glibc 2.36"),
        ("gcc -dumpmachine", "aarch64-linux-gnu"),
    ];
    let error = environment(&Answers(ARM), &[], "/work").unwrap_err();
    assert!(error.to_string().contains("aarch64-linux-gnu"), "{error}");
}
