//! What `cargo xtask semantics` does: `build`, `cite` and `review-request`,
//! with the results and messages of `tools/build_semanticdb.py`.

mod common;

use std::fs;
use std::path::Path;

use common::semantic::{annotation, Fixture, REQUEST, ZLIB_VERSION, ZUTIL_C};
use common::{repository_root, Repo};
use fission_data::error::Result;
use fission_data::schema;
use fission_data::semantic::line_range_sha256;
use fission_data::semantic_build::{
    render_outputs, render_review_request, review_request_functions,
};
use fission_data::semantic_commands::{build, cite, review_request, Citation, Line, ReviewRequest};
use fission_data::text::{load_json, load_toml};
use fission_data::value::Value;

const OUTPUT_NAMES: [&str; 3] = ["semantics.jsonl", "semantics.fpk", "semantics.stats.json"];
const OUT_DIR: &str = "databases/semantics/zlib/1.3.1";

/// What a command printed on each stream.
#[derive(Default)]
struct Printed {
    out: String,
    err: String,
}

impl Printed {
    fn take(&mut self, line: Line) {
        let (stream, text) = match line {
            Line::Out(text) => (&mut self.out, text),
            Line::Err(text) => (&mut self.err, text),
        };
        stream.push_str(&text);
        stream.push('\n');
    }
}

fn run<T>(command: impl FnOnce(&mut dyn FnMut(Line)) -> Result<T>) -> (Result<T>, Printed) {
    let mut printed = Printed::default();
    let result = command(&mut |line| printed.take(line));
    (result, printed)
}

fn request<'a>(functions: &'a str, inputs: Option<&'a Path>) -> ReviewRequest<'a> {
    ReviewRequest {
        functions,
        round: "r1",
        inputs,
    }
}

fn remove_outputs(repo: &Repo) {
    for name in OUTPUT_NAMES {
        repo.remove(&format!("{OUT_DIR}/{name}"));
    }
}

#[test]
fn build_writes_the_outputs() {
    let fixture = Fixture::new();
    remove_outputs(&fixture.repo);

    let (result, printed) = run(|report| build(fixture.repo.root(), report));

    assert!(result.unwrap());
    assert_eq!(
        printed.out,
        "wrote databases/semantics/zlib/1.3.1: 3 records, 1 facts\n"
    );
    assert_eq!(printed.err, "");
    let dataset = fixture.build();
    for (name, data) in render_outputs(&dataset.records, &dataset.stats).unwrap() {
        let written = fs::read(fixture.repo.path(&format!("{OUT_DIR}/{name}"))).unwrap();
        assert_eq!(written, data, "{name}");
    }
}

#[test]
fn build_reports_every_error_and_writes_nothing() {
    let fixture = Fixture::new();
    remove_outputs(&fixture.repo);
    for name in ["ghost", "other"] {
        fixture.repo.write(
            &format!("source/semantics/annotations/zlib/1.3.1/{name}.toml"),
            annotation("ghost", "uncategorized", "", true),
        );
    }

    let (result, printed) = run(|report| build(fixture.repo.root(), report));

    assert!(!result.unwrap());
    assert_eq!(printed.out, "");
    assert_eq!(
        printed.err,
        "error: semantics/zlib/1.3.1: ghost.toml: ghost has no FunctionDB match and no \
         unresolved reason\n\
         error: semantics/zlib/1.3.1: other.toml: file name must equal symbol 'ghost'\n"
    );
    for name in OUTPUT_NAMES {
        assert!(!fixture.repo.path(&format!("{OUT_DIR}/{name}")).exists());
    }
}

fn citation<'a>(inputs: &'a Path, file: &'a str, start: i128, end: i128) -> Citation<'a> {
    Citation {
        inputs,
        source: "zlib-1.3.1",
        file,
        start,
        end,
        documentation: false,
    }
}

#[test]
fn cite_prints_the_evidence_entry_and_the_cited_lines() {
    let fixture = Fixture::new();
    let inputs = fixture.inputs();
    let sha256 = line_range_sha256(ZUTIL_C.as_bytes(), 2, 4).unwrap();
    for (documentation, kind) in [(false, "source"), (true, "documentation")] {
        let mut cited = citation(&inputs, "zutil.c", 2, 4);
        cited.documentation = documentation;

        let (result, printed) = run(|report| cite(fixture.repo.root(), &cited, report));

        result.unwrap();
        assert_eq!(
            printed.out,
            format!(
                "{{ kind = \"{kind}\", source = \"zlib-1.3.1\", file = \"zutil.c\", \
                 line_start = 2, line_end = 4, sha256 = \"{sha256}\" }}\n"
            )
        );
        assert_eq!(
            printed.err,
            "     2  const char *zlibVersion(void) {\n     3      return ZLIB_VERSION;\n     4  }\n"
        );
    }
}

/// The message `cite` fails with; it prints nothing else.
fn refusal(fixture: &Fixture, cited: &Citation) -> String {
    let (result, printed) = run(|report| cite(fixture.repo.root(), cited, report));
    assert_eq!((printed.out.as_str(), printed.err.as_str()), ("", ""));
    result.unwrap_err().to_string()
}

#[test]
fn cite_refuses_what_is_not_in_a_pinned_source() {
    let fixture = Fixture::new();
    let inputs = fixture.inputs();

    let mut unknown = citation(&inputs, "zutil.c", 2, 4);
    unknown.source = "nope";
    assert_eq!(refusal(&fixture, &unknown), "unknown source 'nope'");
    assert_eq!(
        refusal(&fixture, &citation(&inputs, "gone.c", 1, 1)),
        "gone.c is not in the zlib-1.3.1 archive"
    );
    for (start, end) in [(3, 99), (0, 1), (3, 2), (-1, 1)] {
        assert_eq!(
            refusal(&fixture, &citation(&inputs, "zutil.c", start, end)),
            format!("line range {start}-{end} outside 1-4")
        );
    }

    let elsewhere = fixture.repo.path("elsewhere");
    let message = refusal(&fixture, &citation(&elsewhere, "zutil.c", 2, 4));
    assert!(message.starts_with("missing "), "{message}");
    assert!(
        message.ends_with("zlib-1.3.1.tar.gz; run tools/fetch_sources.py first"),
        "{message}"
    );

    // Another archive than the pinned one.
    fixture.write_archive("#define Z_OK 0\n");
    let message = refusal(&fixture, &citation(&inputs, "zutil.c", 2, 4));
    assert!(
        message.ends_with(": does not match pinned archive digest"),
        "{message}"
    );
}

#[test]
fn review_requests_are_written_and_print_the_cited_lines() {
    let fixture = Fixture::new();
    let inputs = fixture.inputs();
    let functions = "zlibVersion,,deflateInit";

    let (result, printed) = run(|report| {
        review_request(
            fixture.repo.root(),
            &request(functions, Some(&inputs)),
            report,
        )
    });

    assert!(result.unwrap());
    assert_eq!(printed.err, "");
    assert_eq!(
        printed.out,
        "wrote docs/reviews/semanticdb-zlib-1.3.1-r1.md\n\
         \n== semantic:zlib:1.3.1:zlibVersion#return.kind\n\
         -- source zutil.c:2-4\n\
         \x20    2  const char *zlibVersion(void) {\n\
         \x20    3      return ZLIB_VERSION;\n\
         \x20    4  }\n"
    );
    let selected = ["zlibVersion".to_owned(), "deflateInit".to_owned()];
    assert_eq!(
        Some(fixture.repo.read(REQUEST)),
        render_review_request(&fixture.build().records, &selected, "r1").unwrap()
    );

    let (result, printed) =
        run(|report| review_request(fixture.repo.root(), &request(functions, None), report));
    assert!(result.unwrap());
    assert_eq!(
        printed.out,
        "wrote docs/reviews/semanticdb-zlib-1.3.1-r1.md\n"
    );
}

#[test]
fn review_requests_reject_unknown_and_missing_functions() {
    let fixture = Fixture::new();

    let (result, printed) = run(|report| {
        review_request(
            fixture.repo.root(),
            &request("nope,zlibVersion,nix", None),
            report,
        )
    });
    assert!(!result.unwrap());
    assert_eq!(printed.out, "");
    assert_eq!(
        printed.err,
        "error: semantics/zlib/1.3.1: unknown functions ['nope', 'nix']\n"
    );

    let (result, _) =
        run(|report| review_request(fixture.repo.root(), &request(",", None), report));
    assert_eq!(
        result.unwrap_err().to_string(),
        "--functions names no function"
    );
    assert!(!fixture.repo.path(REQUEST).exists());
}

#[test]
fn review_requests_stop_on_build_errors() {
    let fixture = Fixture::new();
    fixture
        .repo
        .replace(ZLIB_VERSION, "\"static_string\"", "\"mystery\"");

    let (result, printed) =
        run(|report| review_request(fixture.repo.root(), &request("zlibVersion", None), report));

    assert!(!result.unwrap());
    assert_eq!(printed.out, "");
    assert!(
        printed
            .err
            .starts_with("error: semantics/zlib/1.3.1: zlibVersion.toml: fact[0]: "),
        "{}",
        printed.err
    );
    assert!(!fixture.repo.path(REQUEST).exists());
}

/// The result of requesting a review of `zlibVersion` when its evidence ends
/// at `line_end`.
fn review_with_evidence_up_to(line_end: usize) -> (bool, Printed) {
    let fixture = Fixture::new();
    fixture.repo.replace(
        ZLIB_VERSION,
        "line_end = 4",
        &format!("line_end = {line_end}"),
    );
    let inputs = fixture.inputs();
    let (result, printed) = run(|report| {
        review_request(
            fixture.repo.root(),
            &request("zlibVersion", Some(&inputs)),
            report,
        )
    });
    (result.unwrap(), printed)
}

#[test]
fn review_requests_report_a_citation_past_the_end_of_the_file() {
    let (ok, printed) = review_with_evidence_up_to(40);
    assert!(!ok);
    assert_eq!(
        printed.err,
        "error: semantic:zlib:1.3.1:zlibVersion#return.kind: evidence zutil.c:2-40 is outside \
         the pinned source\n"
    );
    assert!(!printed.out.contains("-- source"), "{}", printed.out);

    // As in the Python tool, the empty text after the last newline counts as a
    // line here, though not when the evidence is hashed.
    let (ok, printed) = review_with_evidence_up_to(5);
    assert!(ok, "{}", printed.err);
    assert!(
        printed.out.ends_with("     4  }\n     5  \n"),
        "{}",
        printed.out
    );
}

#[test]
fn the_committed_datasets_and_review_request_are_reproduced() {
    let repo = Repo::copy();
    let source = repository_root();

    let (result, printed) = run(|report| build(repo.root(), report));
    assert!(result.unwrap(), "{}", printed.err);
    for name in OUTPUT_NAMES {
        let relative = format!("{OUT_DIR}/{name}");
        assert_eq!(
            fs::read(repo.path(&relative)).unwrap(),
            fs::read(source.join(&relative)).unwrap(),
            "{relative}"
        );
    }

    let committed = fs::read_to_string(source.join(REQUEST)).unwrap();
    let functions = review_request_functions(&committed)
        .unwrap()
        .unwrap()
        .join(",");
    repo.remove(REQUEST);
    let (result, printed) =
        run(|report| review_request(repo.root(), &request(&functions, None), report));
    assert!(result.unwrap(), "{}", printed.err);
    assert_eq!(repo.read(REQUEST), committed);
}

#[test]
fn the_semantic_catalog_of_a_built_fixture_matches_its_schema() {
    let fixture = Fixture::new();
    let document = load_toml(&fixture.repo.path("catalog/semantics.toml")).unwrap();
    let rules = load_json(&repository_root().join("schemas/semantics.schema.json")).unwrap();
    assert_eq!(
        schema::validate(&document, &rules, "$").unwrap(),
        Vec::<String>::new()
    );
    let dataset = document.items_of("dataset").unwrap().remove(0);
    assert_eq!(*dataset.at("fpk_kind").unwrap(), Value::Int(22));
    assert_eq!(*dataset.at("kind").unwrap(), Value::str("fission.semantic"));
}
