//! Canonical identities.

use std::collections::BTreeSet;

use fission_data::kb::common::{canonical_json, jcs_sha256, validate_target_context, VersionAxes};
use fission_data::kb::identity::{
    build_id, compiler_id, declaration_key, fndef_id, fnimpl_id, fninst_id, id_namespace,
    observation_id, runtime_id, symbol_id, typedef_id, typeinst_id, typelayout_id, Plan,
    SymbolName,
};
use fission_data::value::Value;

use crate::support::{rejects, value, with, without};

const RULES: &str = "1.0.0";

fn target() -> Value {
    value(
        r#"{"architecture": "x86_64", "os": "linux", "binary_format": "elf",
            "endianness": "little", "pointer_width": 64, "data_model": "LP64",
            "abi_ref": "abi:sysv-amd64"}"#,
    )
}

fn declaration() -> Value {
    value(
        r#"{"kind": "method", "scope": {"module": "alloc", "type": "Vec"}, "name": "push",
            "params": [{"kind": "type_param", "index": 0}], "return_type": "unit",
            "generic_params": [{"kind": "type", "index": 0}], "qualifiers": [],
            "attributes": []}"#,
    )
}

fn distinct<const N: usize>(ids: [&str; N]) {
    assert_eq!(ids.into_iter().collect::<BTreeSet<_>>().len(), N);
}

fn build(library: &str, version: &str, flag: &str) -> String {
    let compiler = compiler_id(
        "clang",
        &value(r#"{"version": "18.1.0", "vendor": "llvm", "target": "x86_64-linux-gnu"}"#),
    )
    .unwrap();
    let spec = value(&format!(
        r#"{{"compiler_ref": "{compiler}", "flags": ["{flag}"], "abi": "sysv"}}"#
    ));
    build_id(library, version, &with(&spec, "target", target())).unwrap()
}

fn discriminator() -> Value {
    value(&format!(
        r#"{{"object": "a.o", "section": ".text", "symbol": "f", "binding": "global",
            "occurrence": 0, "code_sha256": "{}", "normalized_code_sha256": "{}"}}"#,
        "a".repeat(64),
        "b".repeat(64)
    ))
}

#[test]
fn canonical_json_is_independent_of_key_order_and_rejects_floats() {
    let ordered = value(r#"{"b": 1, "a": [true, 2]}"#);
    assert_eq!(canonical_json(&ordered).unwrap(), r#"{"a":[true,2],"b":1}"#);
    assert_eq!(
        jcs_sha256(&value(r#"{"a": 1, "b": 2}"#)).unwrap(),
        jcs_sha256(&value(r#"{"b": 2, "a": 1}"#)).unwrap()
    );
    assert!(canonical_json(&value(r#"{"x": 1.5}"#)).is_err());
}

#[test]
fn a_target_context_is_a_complete_consistent_tuple() {
    assert!(validate_target_context(&target()).unwrap() == target());
    assert!(validate_target_context(&without(&target(), "abi_ref")).is_err());
    assert!(validate_target_context(&with(&target(), "pointer_width", Value::Int(32))).is_err());
    assert!(
        validate_target_context(&with(&target(), "binary_format", Value::str("coff"))).is_err()
    );
}

fn axes(pack: &str) -> VersionAxes {
    VersionAxes {
        pack_version: pack.into(),
        identity_ruleset_version: "1.0.0".into(),
        schema_version: "2.0.0".into(),
        layout_ruleset_version: "1.0.0".into(),
        trust_policy_version: "1.0.0".into(),
    }
}

#[test]
fn every_version_axis_is_required() {
    axes("1.0.0").validate().unwrap();
    assert!(axes("").validate().is_err());
}

#[test]
fn an_implementation_id_has_a_language_segment() {
    let definition = fndef_id("std", "1.0.0", "rust", RULES, &declaration()).unwrap();
    let instance = fninst_id("std", "1.0.0", "rust", &definition, &value("[]")).unwrap();
    let build = build("std", "1.0.0", "-O2");
    let implementation =
        fnimpl_id("std", "1.0.0", "rust", &instance, &build, &discriminator()).unwrap();
    assert!(implementation.starts_with("fnimpl:std:1.0.0:rust:sha256:"));
    assert_eq!(id_namespace(&implementation).unwrap(), "fnimpl");
    assert!(id_namespace(&implementation.replacen(":rust:", ":sha256:", 1)).is_err());
}

#[test]
fn overloads_and_file_local_declarations_differ() {
    let id = |language: &str, declaration: &Value| {
        fndef_id("lib", "1", language, RULES, declaration).unwrap()
    };
    let primitive = |name: &str| {
        let params = value(&format!(r#"[{{"kind": "primitive", "name": "{name}"}}]"#));
        with(&declaration(), "params", params)
    };
    assert_ne!(id("cpp", &primitive("i32")), id("cpp", &primitive("i64")));
    let in_file = |file: &str| {
        let declaration = with(&declaration(), "generic_params", value("[]"));
        with(&declaration, "file_scope", Value::str(file))
    };
    assert_ne!(id("c", &in_file("a.c")), id("c", &in_file("b.c")));
}

#[test]
fn the_pack_version_takes_no_part_in_identity() {
    rejects(
        declaration_key(
            "c",
            RULES,
            &value(r#"{"name": "f", "pack_version": "2.0.0"}"#),
        ),
        "declaration must not contain version/language fields",
    );
    let id = |rules: &str| fndef_id("lib", "1", "c", rules, &declaration()).unwrap();
    assert_eq!(
        id(&axes("1.0.0").identity_ruleset_version),
        id(&axes("1.1.0").identity_ruleset_version)
    );
    assert_ne!(id(RULES), id("1.0.1"));
}

#[test]
fn const_and_type_arguments_are_distinct() {
    let definition = fndef_id("lib", "1", "rust", RULES, &declaration()).unwrap();
    let instance =
        |arguments: &str| fninst_id("lib", "1", "rust", &definition, &value(arguments)).unwrap();
    let constant = |ty: &str, item: &str| {
        instance(&format!(
            r#"[{{"kind": "const", "type": "{ty}", "value": {item}}}]"#
        ))
    };
    distinct([
        &instance("[]"),
        &constant("usize", "3"),
        &constant("usize", "4"),
        &constant("bool", "true"),
        &constant("bool", "1"),
    ]);
}

#[test]
fn compilers_and_builds_of_one_version_do_not_collide() {
    let compiler = |family: &str, vendor: &str| {
        let descriptor = value(&format!(r#"{{"version": "13.3.0", "vendor": "{vendor}"}}"#));
        compiler_id(family, &descriptor).unwrap()
    };
    let gcc = compiler("gcc", "gnu");
    let clang = compiler("clang", "llvm");
    distinct([&gcc, &clang, &compiler("gcc", "other")]);
    let build = |compiler: &str, flag: &str| {
        let spec = value(&format!(
            r#"{{"compiler_ref": "{compiler}", "flags": ["{flag}"]}}"#
        ));
        build_id("z", "1", &spec).unwrap()
    };
    assert_ne!(build(&gcc, "-O2"), build(&gcc, "-O3"));
    assert_ne!(build(&gcc, "-O2"), build(&clang, "-O2"));
}

#[test]
fn an_implementation_distinguishes_builds_and_duplicate_bodies() {
    let definition = fndef_id("lib", "1", "c", RULES, &declaration()).unwrap();
    let instance = fninst_id("lib", "1", "c", &definition, &value("[]")).unwrap();
    let o2 = build("lib", "1", "-O2");
    let o3 = build("lib", "1", "-O3");
    let id = |build: &str, discriminator: &Value| {
        fnimpl_id("lib", "1", "c", &instance, build, discriminator).unwrap()
    };
    let second = with(&discriminator(), "occurrence", Value::Int(1));
    let other = with(
        &discriminator(),
        "normalized_code_sha256",
        Value::Str("c".repeat(64)),
    );
    distinct([
        &id(&o2, &discriminator()),
        &id(&o3, &discriminator()),
        &id(&o2, &second),
        &id(&o2, &other),
    ]);
}

#[test]
fn file_local_symbols_are_scoped() {
    let symbol = |scheme: &str, linkage_scope: &str, tu_scope: Option<&str>| {
        let name = SymbolName {
            canonical_name: "f",
            linkage_scope,
            tu_scope,
            enclosing_scope: None,
        };
        symbol_id("lib", "1", scheme, name)
    };
    let exported = symbol("c-plain", "exported", None).unwrap();
    let a = symbol("c-plain", "local", Some("a.c")).unwrap();
    let b = symbol("c-plain", "local", Some("b.c")).unwrap();
    distinct([&exported, &a, &b]);
    assert!(a.starts_with("symbol:lib:1:c-plain:sha256:"));
    assert!(symbol("c-plain", "local", None).is_err());
    assert!(symbol("unknown", "exported", None).is_err());
}

#[test]
fn types_are_build_independent_and_layouts_are_not() {
    let declaration = value(r#"{"kind": "struct", "name": "z_stream", "fields": []}"#);
    let definition = typedef_id("zlib", "1.3.1", "c", RULES, &declaration).unwrap();
    assert!(definition.starts_with("typedef:zlib:1.3.1:c:sha256:"));
    let instance = typeinst_id("zlib", "1.3.1", "c", &definition, &value("[]")).unwrap();
    assert_ne!(definition, instance);
    let o0 = build("zlib", "1.3.1", "-O0");
    let o2 = build("zlib", "1.3.1", "-O2");
    let layout = |build: &str, target: &Value| {
        typelayout_id("zlib", "1.3.1", "c", &definition, build, target, RULES).unwrap()
    };
    let aarch64 = with(&target(), "architecture", Value::str("aarch64"));
    let aarch64 = with(&aarch64, "abi_ref", Value::str("abi:aapcs64"));
    let first = layout(&o0, &target());
    assert!(first.starts_with("typelayout:zlib:1.3.1:c:sha256:"));
    distinct([&first, &layout(&o2, &target()), &layout(&o0, &aarch64)]);
}

#[test]
fn runtime_plans_and_observations_are_identified_separately() {
    let build = build("zlib", "1.3.1", "-O2");
    let fixture = "1".repeat(64);
    let environment = "2".repeat(64);
    let plan = |attempt: i64| {
        let plan = Plan {
            contract_id: "crc32-equivalence/1",
            build_ref: &build,
            fixture_digest: &fixture,
            environment_digest: &environment,
            planned_attempt_index: attempt,
        };
        runtime_id("zlib", "1.3.1", "crc32-basic", plan).unwrap()
    };
    let first = plan(0);
    assert_ne!(first, plan(1));
    assert_eq!(first, plan(0));
    assert!(first.starts_with("runtime:zlib:1.3.1:crc32-basic:sha256:"));
    let observation = |digit: &str| observation_id("zlib", "1.3.1", &digit.repeat(64)).unwrap();
    assert_ne!(observation("a"), observation("b"));
    assert_eq!(id_namespace(&observation("a")).unwrap(), "observation");
    assert_eq!(id_namespace(&first).unwrap(), "runtime");
}
