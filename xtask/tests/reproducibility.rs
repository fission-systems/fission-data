//! The rebuild steps of the reproducibility workflow, run in a small repository
//! with a `cargo` that stands in for the builders. A step must fail when the
//! builder no longer writes a committed file.

// The workflow runs on Linux, and the stand-in is a shell function.
#![cfg(unix)]

use std::fs;
use std::path::Path;
use std::process::Command;

const STEPS: [&str; 2] = [
    "Rebuild native FunctionDB and verify byte-identical outputs",
    "Rebuild native TypeDB and verify byte-identical outputs",
];

/// The committed files of each dataset. Each holds its own name.
const COMMITTED: [&str; 2] = ["records.jsonl", "records.stats.json"];

/// A shell function in the place of `cargo`, which writes the files that
/// `WRITES` names, as a builder writes its outputs. It is not a file that the
/// test executes: executing a file that was just written can fail while other
/// tests start processes.
const STAND_IN: &str = r#"cargo() {
  case "$2" in
    build-functiondb) dir=databases/functions/zlib ;;
    build-typedb) dir=databases/types/zlib ;;
    generate-catalog) return 0 ;;
    *) return 64 ;;
  esac
  mkdir -p "$dir"
  for file in $WRITES; do printf '%s\n' "$file" > "$dir/$file"; done
}
"#;

/// The `run:` block of a step, without its indentation.
fn script(step: &str) -> String {
    let file =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../.github/workflows/reproducibility.yml");
    let workflow = fs::read_to_string(file).unwrap();
    let after = workflow
        .split_once(&format!("- name: {step}\n"))
        .expect("the step")
        .1;
    let block = after.split_once("run: |\n").expect("a run block").1;
    block
        .lines()
        .map_while(|line| line.strip_prefix("          "))
        .collect::<Vec<_>>()
        .join("\n")
}

fn hermetic(program: &str, root: &Path) -> Command {
    let mut command = Command::new(program);
    command
        .current_dir(root)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_SYSTEM", "/dev/null");
    command
}

fn git(root: &Path, args: &[&str]) {
    let status = hermetic("git", root).args(args).status().unwrap();
    assert!(status.success(), "git {args:?}");
}

/// Whether the step passes when its builder writes only `writes`.
fn passes(step: &str, writes: &[&str]) -> bool {
    let root = tempfile::tempdir().unwrap();
    let root = root.path();
    for directory in ["databases/functions/zlib", "databases/types/zlib"] {
        fs::create_dir_all(root.join(directory)).unwrap();
        for file in COMMITTED {
            fs::write(root.join(directory).join(file), format!("{file}\n")).unwrap();
        }
    }
    fs::create_dir(root.join("catalog")).unwrap();
    fs::write(root.join("catalog/functions.toml"), "").unwrap();
    fs::write(root.join("catalog/types.toml"), "").unwrap();
    git(root, &["init", "-q"]);
    git(root, &["add", "-A"]);
    git(
        root,
        &[
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-qm",
            "committed",
        ],
    );

    // As GitHub runs a `run:` block on Linux.
    hermetic("bash", root)
        .args(["-e", "-c", &format!("{STAND_IN}{}", script(step))])
        .env("WRITES", writes.join(" "))
        .status()
        .unwrap()
        .success()
}

#[test]
fn a_rebuild_of_every_committed_file_passes() {
    for step in STEPS {
        assert!(passes(step, &COMMITTED), "{step}");
    }
}

#[test]
fn a_committed_file_that_the_builder_no_longer_writes_fails() {
    for step in STEPS {
        assert!(!passes(step, &COMMITTED[..1]), "{step}");
    }
}
