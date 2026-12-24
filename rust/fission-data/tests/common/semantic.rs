//! A small repository with three zlib functions and its pinned source archive,
//! for the SemanticDB tests.

use std::fs;
use std::path::PathBuf;

use fission_data::catalog::build_semantic;
use fission_data::fpk::sha256_hex;
use fission_data::json::canonical;
use fission_data::semantic_build::{build_dataset, render_outputs, render_review_request, Dataset};
use fission_data::text::load_toml;
use fission_data::value::{Map, Value};
use fission_data::{validate_semantics, Report};
use flate2::write::GzEncoder;
use flate2::Compression;

use super::{copy_tree, repository_root, Repo};

pub const PLATFORM: &str = "linux-x86_64-gcc-13.3.0";
pub const SOURCES: &str = "catalog/sources.toml";
pub const ZLIB_VERSION: &str = "source/semantics/annotations/zlib/1.3.1/zlibVersion.toml";
pub const DEFLATE_INIT_: &str = "source/semantics/annotations/zlib/1.3.1/deflateInit_.toml";
pub const DEFLATE_INIT: &str = "source/semantics/annotations/zlib/1.3.1/deflateInit.toml";
pub const REQUEST: &str = "docs/reviews/semanticdb-zlib-1.3.1-r1.md";

pub const ZUTIL_C: &str =
    "/* zutil.c */\nconst char *zlibVersion(void) {\n    return ZLIB_VERSION;\n}\n";
pub const ZLIB_H: &str = "\
#define Z_OK            0
#define Z_STREAM_END    1
#define Z_NEED_DICT     2
#define Z_ERRNO        (-1)
#define Z_STREAM_ERROR (-2)
#define Z_DATA_ERROR   (-3)
#define Z_MEM_ERROR    (-4)
#define Z_BUF_ERROR    (-5)
#define Z_VERSION_ERROR (-6)
#define Z_NO_COMPRESSION         0
#define Z_BEST_SPEED             1
#define Z_BEST_COMPRESSION       9
#define Z_DEFAULT_COMPRESSION  (-1)
#define Z_DEFLATED   8
#define Z_NULL  0
ZEXTERN const char * ZEXPORT zlibVersion(void);
ZEXTERN int ZEXPORT deflateInit_(z_streamp strm, int level,
                                 const char *version, int stream_size);
/*
ZEXTERN int ZEXPORT deflateInit(z_streamp strm, int level);
*/
";

/// The hash an annotation cites for `lines` `start..=end` of a source file.
pub fn cited_sha256(text: &str, start: usize, end: usize) -> String {
    let cited: String = text
        .split_inclusive('\n')
        .skip(start - 1)
        .take(end - start + 1)
        .collect();
    sha256_hex(cited.as_bytes())
}

pub fn zlib_version_fact() -> String {
    format!(
        r#"
[[fact]]
predicate = "return.kind"
certainty = "must"
value = "static_string"
scope = {{ inputs = "all", platforms = ["linux-x86_64"], build_conditions = [] }}
author = {{ name = "Claude (Anthropic)", kind = "ai-assisted" }}
evidence = [
  {{ kind = "source", source = "zlib-1.3.1", file = "zutil.c", line_start = 2, line_end = 4, sha256 = "{}" }},
]
"#,
        cited_sha256(ZUTIL_C, 2, 4)
    )
}

pub fn annotation(symbol: &str, category: &str, extra: &str, resolved: bool) -> String {
    let (platforms, architectures) = if resolved {
        (r#"["linux-x86_64"]"#, r#"["x86_64"]"#)
    } else {
        ("[]", "[]")
    };
    format!(
        "schema_version = 1\nsymbol = \"{symbol}\"\ncategory = \"{category}\"\n\n\
         [applicability]\nplatforms = {platforms}\narchitectures = {architectures}\n\
         build_conditions = []\n{extra}"
    )
}

pub const UNRESOLVED_MACRO: &str =
    "\n[unresolved]\nreason = \"macro\"\nmacro_target = \"deflateInit_\"\n";

/// A repository with three zlib functions and its pinned source archive.
pub struct Fixture {
    pub repo: Repo,
}

impl Fixture {
    pub fn new() -> Self {
        let fixture = Self {
            repo: Repo::empty(),
        };
        let (sha256, bytes) = fixture.write_archive(ZLIB_H);
        fixture.write_repository(&sha256, bytes);
        fixture.regenerate();
        fixture
    }

    pub fn inputs(&self) -> PathBuf {
        self.repo.path("upstream/inputs")
    }

    pub fn write_archive(&self, header: &str) -> (String, usize) {
        let mut archive = tar::Builder::new(GzEncoder::new(Vec::new(), Compression::default()));
        for (name, data) in [("zlib.h", header), ("zutil.c", ZUTIL_C)] {
            let mut entry = tar::Header::new_gnu();
            entry.set_size(data.len() as u64);
            entry.set_mode(0o644);
            entry.set_mtime(0);
            archive
                .append_data(&mut entry, format!("zlib-1.3.1/{name}"), data.as_bytes())
                .unwrap();
        }
        let data = archive.into_inner().unwrap().finish().unwrap();
        self.repo.write("upstream/inputs/zlib-1.3.1.tar.gz", &data);
        (sha256_hex(&data), data.len())
    }

    pub fn write_repository(&self, archive_sha256: &str, archive_bytes: usize) {
        let repo = &self.repo;
        copy_tree(&repository_root().join("schemas"), &repo.path("schemas"));
        fs::create_dir_all(repo.path("catalog")).unwrap();
        let mut builds = String::new();
        let mut function_datasets = Vec::new();
        let mut type_datasets = Vec::new();
        for optimization in ["O0", "O2"] {
            let id = format!("functions/zlib/1.3.1/{PLATFORM}/{optimization}");
            let jsonl = format!("databases/{id}/functions.jsonl");
            let lines: String = [("deflateInit_", "deflate.o"), ("zlibVersion", "zutil.o")]
                .map(|(symbol, object)| {
                    format!(
                        "{{\"symbol\":\"{symbol}\",\"function_id\":\
                         \"function:zlib:1.3.1:linux-x86_64:{object}:{symbol}\"}}\n"
                    )
                })
                .concat();
            repo.write(&jsonl, lines);
            builds += &format!("[[function_build]]\nid = \"{id}\"\njsonl = \"{jsonl}\"\n\n");
            function_datasets.push(format!("\"{id}\""));

            let id = format!("types/zlib/1.3.1/{PLATFORM}/{optimization}");
            let jsonl = format!("databases/{id}/types.jsonl");
            let prototypes: [(&str, &[&str]); 2] = [
                ("deflateInit_", &["strm", "level", "version", "stream_size"]),
                ("zlibVersion", &[]),
            ];
            let lines: String = prototypes
                .map(|(symbol, parameters)| {
                    let parameters: Vec<String> = parameters
                        .iter()
                        .map(|name| format!("{{\"name\":\"{name}\"}}"))
                        .collect();
                    format!(
                        "{{\"kind\":\"prototype\",\"qualified_name\":\"{symbol}\",\
                         \"type_id\":\"type:zlib:1.3.1:linux-x86_64:prototype:{symbol}\",\
                         \"parameters\":[{}]}}\n",
                        parameters.join(",")
                    )
                })
                .concat();
            repo.write(&jsonl, lines);
            builds += &format!("[[type_build]]\nid = \"{id}\"\njsonl = \"{jsonl}\"\n\n");
            type_datasets.push(format!("\"{id}\""));
        }
        repo.write(
            SOURCES,
            format!(
                "schema_version = 1\n\n\
                 [[source]]\nid = \"zlib-1.3.1\"\nkind = \"source-archive\"\n\
                 archive_url = \"https://example.invalid/zlib-1.3.1.tar.gz\"\n\
                 archive_sha256 = \"{archive_sha256}\"\narchive_bytes = {archive_bytes}\n\
                 archive_root = \"zlib-1.3.1\"\n\n\
                 {builds}\
                 [[semantic_build]]\nid = \"semantics/zlib/1.3.1\"\nsource = \"zlib-1.3.1\"\n\
                 library = \"zlib\"\nlibrary_version = \"1.3.1\"\n\
                 annotations = \"source/semantics/annotations/zlib/1.3.1\"\n\
                 reviews = \"source/semantics/reviews/zlib/1.3.1\"\n\
                 function_datasets = [{}]\ntype_datasets = [{}]\n\
                 out_dir = \"databases/semantics/zlib/1.3.1\"\n",
                function_datasets.join(", "),
                type_datasets.join(", "),
            ),
        );
        repo.write(
            "catalog/provenance.toml",
            "schema_version = 1\n\n[[provenance]]\nid = \"zlib-1.3.1\"\nlicense = \"Zlib\"\n",
        );
        repo.write(
            ZLIB_VERSION,
            annotation("zlibVersion", "library.version", &zlib_version_fact(), true),
        );
        repo.write(
            DEFLATE_INIT_,
            annotation("deflateInit_", "compression.configure", "", true),
        );
        repo.write(
            DEFLATE_INIT,
            annotation(
                "deflateInit",
                "compression.configure",
                UNRESOLVED_MACRO,
                false,
            ),
        );
    }

    pub fn spec(&self) -> Value {
        let sources = load_toml(&self.repo.path(SOURCES)).unwrap();
        sources.items_of("semantic_build").unwrap().remove(0)
    }

    pub fn build(&self) -> Dataset {
        build_dataset(self.repo.root(), &self.spec()).unwrap()
    }

    /// Rewrites the committed outputs and catalog from the annotations.
    pub fn regenerate(&self) {
        let dataset = self.build();
        for (name, data) in render_outputs(&dataset.records, &dataset.stats).unwrap() {
            self.repo
                .write(&format!("databases/semantics/zlib/1.3.1/{name}"), data);
        }
        let sources = load_toml(&self.repo.path(SOURCES)).unwrap();
        let provenance: Map = load_toml(&self.repo.path("catalog/provenance.toml"))
            .unwrap()
            .items_of("provenance")
            .unwrap()
            .into_iter()
            .map(|record| (record.at("id").unwrap().to_string(), record))
            .collect();
        let catalog = build_semantic(self.repo.root(), &sources, &provenance).unwrap();
        let mut text = "schema_version = 1\n".to_owned();
        for entry in catalog.items_of("dataset").unwrap() {
            text += "\n[[dataset]]\n";
            for (key, value) in entry.as_map().unwrap() {
                // Strings, integers and string lists read the same in TOML.
                text += &format!("{key} = {}\n", canonical(value).unwrap());
            }
        }
        self.repo.write("catalog/semantics.toml", text);
    }

    pub fn check(&self) -> Report {
        validate_semantics(self.repo.root(), None)
    }

    pub fn check_sources(&self) -> Report {
        validate_semantics(self.repo.root(), Some(&self.inputs()))
    }

    /// Pins the archive that now holds `header`.
    pub fn repin(&self, header: &str) {
        let old = load_toml(&self.repo.path(SOURCES))
            .unwrap()
            .items_of("source")
            .unwrap()
            .remove(0);
        let (sha256, bytes) = self.write_archive(header);
        let old_sha256 = old.at("archive_sha256").unwrap().to_string();
        let old_bytes = old.at("archive_bytes").unwrap().to_string();
        self.repo.replace(SOURCES, &old_sha256, &sha256);
        self.repo.replace(
            SOURCES,
            &format!("archive_bytes = {old_bytes}"),
            &format!("archive_bytes = {bytes}"),
        );
    }

    pub fn write_review_request(&self) {
        let records = self.build().records;
        let request = render_review_request(&records, &["zlibVersion".to_owned()], "r1")
            .unwrap()
            .unwrap();
        self.repo.write(REQUEST, request);
    }
}
