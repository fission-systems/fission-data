from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

from kb_common import (  # noqa: E402
    KBError,
    VersionAxes,
    canonical_json,
    jcs_sha256,
    validate_target_context,
)
from kb_identity import (  # noqa: E402
    build_id,
    compiler_id,
    declaration_key,
    fndef_id,
    fnimpl_id,
    fninst_id,
    id_namespace,
    observation_id,
    runtime_id,
    symbol_id,
    typelayout_id,
    typedef_id,
    typeinst_id,
)

TARGET = {
    "architecture": "x86_64",
    "os": "linux",
    "binary_format": "elf",
    "endianness": "little",
    "pointer_width": 64,
    "data_model": "LP64",
    "abi_ref": "abi:sysv-amd64",
}
RULES = "1.0.0"


def declaration(name="push", params=None, generic_params=None, file_scope=None):
    result = {
        "kind": "method",
        "scope": {"module": "alloc", "type": "Vec"},
        "name": name,
        "params": params if params is not None else [{"kind": "type_param", "index": 0}],
        "return_type": "unit",
        "generic_params": generic_params if generic_params is not None else [{"kind": "type", "index": 0}],
        "qualifiers": [],
        "attributes": [],
    }
    if file_scope is not None:
        result["file_scope"] = file_scope
    return result


def build(library="std", version="1.0.0", flags=("-O2",)):
    compiler = compiler_id(
        "clang",
        {"version": "18.1.0", "vendor": "llvm", "target": "x86_64-linux-gnu"},
    )
    return build_id(
        library,
        version,
        {
            "compiler_ref": compiler,
            "target": TARGET,
            "flags": list(flags),
            "abi": "sysv",
        },
    )


class CanonicalizationAndTargetTests(unittest.TestCase):
    def test_jcs_is_key_order_stable(self):
        self.assertEqual(canonical_json({"b": 1, "a": [True, 2]}), '{"a":[true,2],"b":1}')
        self.assertEqual(jcs_sha256({"a": 1, "b": 2}), jcs_sha256({"b": 2, "a": 1}))
        with self.assertRaises(KBError):
            canonical_json({"x": 1.5})

    def test_target_context_is_complete_tuple(self):
        target = validate_target_context(TARGET)
        self.assertEqual(target, TARGET)
        bad = dict(TARGET)
        del bad["abi_ref"]
        with self.assertRaises(KBError):
            validate_target_context(bad)
        with self.assertRaises(KBError):
            validate_target_context({**TARGET, "pointer_width": 32, "data_model": "LP64"})
        with self.assertRaises(KBError):
            validate_target_context({**TARGET, "binary_format": "coff"})

    def test_version_axes(self):
        axes = VersionAxes("1.0.0", "1.0.0", "2.0.0", "1.0.0", "1.0.0").validate()
        self.assertEqual(axes.schema_version, "2.0.0")
        with self.assertRaises(KBError):
            VersionAxes("", "1.0.0", "1.0.0", "1.0.0", "1.0.0").validate()


class CallableIdentityTests(unittest.TestCase):
    def test_fnimpl_id_has_language_segment(self):
        definition = fndef_id("std", "1.0.0", "rust", RULES, declaration())
        instance = fninst_id("std", "1.0.0", "rust", definition, [])
        build_ref = build()
        impl = fnimpl_id(
            "std",
            "1.0.0",
            "rust",
            instance,
            build_ref,
            {
                "object": "alloc.o",
                "section": ".text",
                "symbol": "_ZN5alloc3vec4push",
                "binding": "global",
                "occurrence": 0,
                "code_sha256": "a" * 64,
                "normalized_code_sha256": "b" * 64,
            },
        )
        self.assertTrue(impl.startswith("fnimpl:std:1.0.0:rust:sha256:"))
        self.assertEqual(id_namespace(impl), "fnimpl")
        with self.assertRaises(KBError):
            id_namespace(impl.replace(":rust:", ":sha256:", 1))

    def test_cpp_overloads_and_file_local_declarations_differ(self):
        params_a = [{"kind": "primitive", "name": "i32"}]
        params_b = [{"kind": "primitive", "name": "i64"}]
        overload_a = fndef_id("lib", "1", "cpp", RULES, declaration(params=params_a))
        overload_b = fndef_id("lib", "1", "cpp", RULES, declaration(params=params_b))
        self.assertNotEqual(overload_a, overload_b)
        file_a = fndef_id(
            "lib", "1", "c", RULES, declaration(file_scope="a.c", generic_params=[])
        )
        file_b = fndef_id(
            "lib", "1", "c", RULES, declaration(file_scope="b.c", generic_params=[])
        )
        self.assertNotEqual(file_a, file_b)

    def test_pack_data_version_does_not_participate_in_identity(self):
        # There is deliberately no pack_version parameter in identity APIs; a
        # declaration cannot smuggle one into the preimage either.
        with self.assertRaises(KBError):
            declaration_key("c", RULES, {"name": "f", "pack_version": "2.0.0"})
        axes_a = VersionAxes("1.0.0", "1.0.0", "1.0.0", "1.0.0", "1.0.0").validate()
        axes_b = VersionAxes("1.1.0", "1.0.0", "1.0.0", "1.0.0", "1.0.0").validate()
        self.assertEqual(axes_a.identity_ruleset_version, axes_b.identity_ruleset_version)
        first = fndef_id("lib", "1", "c", axes_a.identity_ruleset_version, declaration())
        second = fndef_id("lib", "1", "c", axes_b.identity_ruleset_version, declaration())
        self.assertEqual(first, second)
        changed = fndef_id("lib", "1", "c", "1.0.1", declaration())
        self.assertNotEqual(first, changed)

    def test_const_generic_and_type_arguments_are_distinct(self):
        definition = fndef_id("lib", "1", "rust", RULES, declaration())
        plain = fninst_id("lib", "1", "rust", definition, [])
        const_3 = fninst_id(
            "lib",
            "1",
            "rust",
            definition,
            [{"kind": "const", "type": "usize", "value": 3}],
        )
        const_4 = fninst_id(
            "lib",
            "1",
            "rust",
            definition,
            [{"kind": "const", "type": "usize", "value": 4}],
        )
        bool_true = fninst_id(
            "lib",
            "1",
            "rust",
            definition,
            [{"kind": "const", "type": "bool", "value": True}],
        )
        int_one = fninst_id(
            "lib",
            "1",
            "rust",
            definition,
            [{"kind": "const", "type": "bool", "value": 1}],
        )
        self.assertEqual(len({plain, const_3, const_4, bool_true, int_one}), 5)

    def test_same_version_different_compilers_and_builds_do_not_collide(self):
        gcc = compiler_id("gcc", {"version": "13.3.0", "vendor": "gnu"})
        clang = compiler_id("clang", {"version": "13.3.0", "vendor": "llvm"})
        gcc_other = compiler_id("gcc", {"version": "13.3.0", "vendor": "other"})
        self.assertEqual(len({gcc, clang, gcc_other}), 3)
        self.assertNotEqual(
            build_id("z", "1", {"compiler_ref": gcc, "flags": ["-O2"]}),
            build_id("z", "1", {"compiler_ref": gcc, "flags": ["-O3"]}),
        )
        self.assertNotEqual(
            build_id("z", "1", {"compiler_ref": gcc, "flags": ["-O2"]}),
            build_id("z", "1", {"compiler_ref": clang, "flags": ["-O2"]}),
        )

    def test_implementation_distinguishes_builds_and_duplicate_bodies(self):
        definition = fndef_id("lib", "1", "c", RULES, declaration())
        instance = fninst_id("lib", "1", "c", definition, [])
        discr = {
            "object": "a.o",
            "section": ".text",
            "symbol": "f",
            "binding": "global",
            "occurrence": 0,
            "code_sha256": "a" * 64,
            "normalized_code_sha256": "b" * 64,
        }
        build_o2 = build("lib", "1", flags=("-O2",))
        build_o3 = build("lib", "1", flags=("-O3",))
        a = fnimpl_id("lib", "1", "c", instance, build_o2, discr)
        b = fnimpl_id("lib", "1", "c", instance, build_o3, discr)
        c = fnimpl_id("lib", "1", "c", instance, build_o2, {**discr, "occurrence": 1})
        d = fnimpl_id(
            "lib", "1", "c", instance, build_o2, {**discr, "normalized_code_sha256": "c" * 64}
        )
        self.assertEqual(len({a, b, c, d}), 4)

    def test_symbol_ids_scope_file_local_statics(self):
        external = symbol_id(
            "lib", "1", "c-plain", canonical_name="f", linkage_scope="exported"
        )
        static_a = symbol_id(
            "lib",
            "1",
            "c-plain",
            canonical_name="f",
            linkage_scope="local",
            tu_scope="a.c",
        )
        static_b = symbol_id(
            "lib",
            "1",
            "c-plain",
            canonical_name="f",
            linkage_scope="local",
            tu_scope="b.c",
        )
        self.assertEqual(len({external, static_a, static_b}), 3)
        self.assertTrue(static_a.startswith("symbol:lib:1:c-plain:sha256:"))
        with self.assertRaises(KBError):
            symbol_id("lib", "1", "c-plain", canonical_name="f", linkage_scope="local")
        with self.assertRaises(KBError):
            symbol_id("lib", "1", "unknown", canonical_name="f", linkage_scope="exported")


class TypeAndRuntimeIdentityTests(unittest.TestCase):
    def test_structural_types_are_build_independent_and_layouts_are_separate(self):
        decl = {"kind": "struct", "name": "z_stream", "fields": []}
        typedef = typedef_id("zlib", "1.3.1", "c", RULES, decl)
        self.assertTrue(typedef.startswith("typedef:zlib:1.3.1:c:sha256:"))
        instance = typeinst_id("zlib", "1.3.1", "c", typedef, [])
        self.assertNotEqual(typedef, instance)
        build1 = build("zlib", "1.3.1", flags=("-O0",))
        build2 = build("zlib", "1.3.1", flags=("-O2",))
        layout1 = typelayout_id("zlib", "1.3.1", "c", typedef, build1, TARGET, RULES)
        layout2 = typelayout_id("zlib", "1.3.1", "c", typedef, build2, TARGET, RULES)
        aarch = {**TARGET, "architecture": "aarch64", "abi_ref": "abi:aapcs64"}
        layout3 = typelayout_id("zlib", "1.3.1", "c", typedef, build1, aarch, RULES)
        self.assertEqual(len({layout1, layout2, layout3}), 3)
        self.assertTrue(layout1.startswith("typelayout:zlib:1.3.1:c:sha256:"))

    def test_runtime_plan_and_observation_identity_are_separate(self):
        build_ref = build("zlib", "1.3.1")
        plan_args = {
            "contract_id": "crc32-equivalence/1",
            "build_ref": build_ref,
            "fixture_digest": "1" * 64,
            "environment_digest": "2" * 64,
            "planned_attempt_index": 0,
        }
        plan = runtime_id("zlib", "1.3.1", "crc32-basic", **plan_args)
        retry_plan = runtime_id(
            "zlib", "1.3.1", "crc32-basic", **{**plan_args, "planned_attempt_index": 1}
        )
        self.assertNotEqual(plan, retry_plan)
        self.assertTrue(plan.startswith("runtime:zlib:1.3.1:crc32-basic:sha256:"))
        obs1 = observation_id("zlib", "1.3.1", "a" * 64)
        obs2 = observation_id("zlib", "1.3.1", "b" * 64)
        self.assertNotEqual(obs1, obs2)
        # Recomputing a plan identity does not depend on observation hashes.
        self.assertEqual(plan, runtime_id("zlib", "1.3.1", "crc32-basic", **plan_args))
        self.assertEqual(id_namespace(obs1), "observation")
        self.assertEqual(id_namespace(plan), "runtime")


if __name__ == "__main__":
    unittest.main()
