//! Reading what probe programs and binary tools print.

use fission_data::compilerdb::measure;
use fission_data::json::canonical;
use fission_data::value::Value;

fn shown(value: &Value) -> String {
    canonical(value).unwrap()
}

#[test]
fn a_layout_report_becomes_types_records_and_properties() {
    let text = "type int 4 4\n\
                type long_double 16 16\n\
                record char_int 8 4\n\
                member char_int second 4\n\
                record bits_int 4 4\n\
                property little_endian 1\n\
                property char_signed 0\n";
    let layout = measure::layout(text).unwrap();
    assert_eq!(
        shown(&layout),
        r#"{"properties":{"char_signed":0,"little_endian":1},"records":{"bits_int":{"alignment":4,"size":4},"char_int":{"alignment":4,"members":{"second":4},"size":8}},"types":{"int":{"alignment":4,"size":4},"long_double":{"alignment":16,"size":16}}}"#
    );
}

#[test]
fn a_layout_report_with_an_unknown_line_is_rejected() {
    for text in [
        "typo int 4 4\n",
        "type int four 4\n",
        "member missing x 0\n",
        "",
    ] {
        assert!(measure::layout(text).is_err(), "{text:?}");
    }
}

#[test]
fn a_calling_convention_report_lists_locations_in_argument_order() {
    let text = "argument integers 0 rdi\n\
                argument integers 1 rsi\n\
                argument struct_24_bytes 0 stack+0\n\
                fact entry_sp_mod_16 8\n\
                return long rax\n\
                return struct_long_long rax,rdx\n";
    let convention = measure::calling_convention(text).unwrap();
    assert_eq!(
        shown(&convention),
        r#"{"arguments":{"integers":["rdi","rsi"],"struct_24_bytes":["stack+0"]},"facts":{"entry_sp_mod_16":8},"returns":{"long":["rax"],"struct_long_long":["rax","rdx"]}}"#
    );
}

#[test]
fn an_argument_that_was_not_found_fails_the_probe() {
    let error = measure::calling_convention("argument integers 0 not_found\n").unwrap_err();
    assert!(error.message.contains("integers"), "{}", error.message);
}

#[test]
fn a_gap_in_the_argument_indexes_is_rejected() {
    assert!(measure::calling_convention("argument integers 1 rsi\n").is_err());
}

#[test]
fn a_register_report_is_split_by_what_survived_the_call() {
    let text = "register rax clobbered\nregister rbx preserved\nregister r12 preserved\n";
    let registers = measure::registers(text).unwrap();
    assert_eq!(
        shown(&registers),
        r#"{"clobbered":["rax"],"preserved":["rbx","r12"]}"#
    );
}

#[test]
fn predefined_macros_keep_the_selected_names_and_a_digest_of_all() {
    let dump = "#define __SSP__ 1\n#define __GNUC__ 14\n#define __unlisted__ 2\n\
                #define __VERSION__ \"14.4.0\"\n#define __CHAR_UNSIGNED__ 1\n";
    let macros = measure::macros(dump).unwrap();
    assert_eq!(
        shown(macros.at("selected").unwrap()),
        r#"{"__CHAR_UNSIGNED__":"1","__GNUC__":"14","__SSP__":"1","__VERSION__":"\"14.4.0\""}"#
    );
    assert_eq!(macros.at("count").unwrap(), &Value::Int(5));
    // The digest does not depend on the order the compiler lists them in.
    let reordered: Vec<&str> = dump.lines().rev().collect();
    assert_eq!(
        measure::macros(&reordered.join("\n"))
            .unwrap()
            .at("sha256")
            .unwrap(),
        macros.at("sha256").unwrap()
    );
}

const X86_HARDENED: &str = "\
defaults.o:     file format elf64-x86-64

Disassembly of section .text:

0000000000000000 <fkb_string_copy>:
   0:\tendbr64
   4:\tpush   %rbp
   5:\tmov    %rsp,%rbp
   8:\tsub    $0x50,%rsp
  10:\tcall   15 <fkb_string_copy+0x15>
\t\t\t11: R_X86_64_PLT32\t__strcpy_chk-0x4
  20:\tcall   25 <fkb_string_copy+0x25>
\t\t\t21: R_X86_64_PLT32\t__stack_chk_fail-0x4

0000000000000040 <fkb_large_frame>:
  40:\tendbr64
  44:\tlea    -0x10000(%rsp),%r11
  4c:\tsub    $0x1000,%rsp
  53:\torq    $0x0,(%rsp)
  58:\tcmp    %r11,%rsp
  5b:\tjne    4c <fkb_large_frame+0xc>
  60:\tcall   65 <fkb_large_frame+0x25>
\t\t\t61: R_X86_64_PLT32\tfkb_sink-0x4

0000000000000080 <fkb_frame>:
  80:\tendbr64
  84:\tpush   %rbp
  85:\tmov    %rsp,%rbp
  88:\tcall   8d <fkb_frame+0xd>
\t\t\t89: R_X86_64_PLT32\tfkb_sink-0x4
";

const X86_PLAIN: &str = "\
0000000000000000 <fkb_string_copy>:
   0:\tsub    $0x48,%rsp
   a:\tcall   f <fkb_string_copy+0xf>
\t\t\tb: R_X86_64_PLT32\tstrcpy-0x4

0000000000000040 <fkb_large_frame>:
  40:\tsub    $0x10008,%rsp
  4a:\tcall   4f <fkb_large_frame+0xf>
\t\t\t4b: R_X86_64_PLT32\tfkb_sink-0x4

0000000000000060 <fkb_frame>:
  60:\tpush   %rbx
  6b:\tcall   70 <fkb_frame+0x10>
\t\t\t6c: R_X86_64_PLT32\tfkb_sink-0x4
";

#[test]
fn hardened_code_shows_its_protections() {
    let codegen = measure::codegen("x86_64", X86_HARDENED).unwrap();
    assert_eq!(
        shown(&codegen),
        r#"{"entry_instruction":"endbr64","fortified_calls":["__strcpy_chk"],"frame_pointer":true,"stack_probing":true,"stack_protected_functions":["fkb_string_copy"]}"#
    );
}

#[test]
fn plain_code_shows_none() {
    let codegen = measure::codegen("x86_64", X86_PLAIN).unwrap();
    assert_eq!(
        shown(&codegen),
        r#"{"entry_instruction":"none","fortified_calls":[],"frame_pointer":false,"stack_probing":false,"stack_protected_functions":[]}"#
    );
}

#[test]
fn aarch64_landing_pads_probes_and_frame_records_are_recognized() {
    let text = "\
0000000000000000 <fkb_large_frame>:
   0:\tpaciasp
   4:\tstp\tx29, x30, [sp, #-16]!
   8:\tmov\tx29, sp
   c:\tsub\tsp, sp, #0x10, lsl #12
  10:\tstr\txzr, [sp, #1024]
  14:\tbl\t0 <__stack_chk_fail>
\t\t\t14: R_AARCH64_CALL26\t__stack_chk_fail

0000000000000040 <fkb_frame>:
  40:\tpaciasp
  44:\tstp\tx29, x30, [sp, #-64]!
  48:\tmov\tx29, sp
  4c:\tbl\t0 <fkb_sink>
\t\t\t4c: R_AARCH64_CALL26\tfkb_sink
";
    let codegen = measure::codegen("aarch64", text).unwrap();
    assert_eq!(
        shown(&codegen),
        r#"{"entry_instruction":"paciasp","fortified_calls":[],"frame_pointer":true,"stack_probing":true,"stack_protected_functions":["fkb_large_frame"]}"#
    );
}

#[test]
fn disassembly_without_the_probe_functions_is_rejected() {
    assert!(measure::codegen("x86_64", "nothing here\n").is_err());
}

#[test]
fn a_red_zone_is_a_store_below_an_unmoved_stack_pointer() {
    let with = "0000000000000000 <fkb_leaf>:\n   0:\tmov    %rsi,-0x28(%rsp,%rax,8)\n   5:\tret\n";
    let without = "0000000000000000 <fkb_leaf>:\n   0:\tsub\tsp, sp, #0x20\n   4:\tstr\tx1, [sp, x0, lsl #3]\n   8:\tret\n";
    assert!(measure::red_zone("x86_64", with).unwrap());
    assert!(!measure::red_zone("aarch64", without).unwrap());
    assert!(measure::red_zone("x86_64", "").is_err());
}

#[test]
fn the_link_defaults_are_read_from_the_elf_headers() {
    let facts = measure::link_facts(
        "  Type:                              DYN (Position-Independent Executable file)\n",
        "  GNU_STACK      0x000000 0x0000000000000000 0x0000000000000000 0x000000 0x000000 RW  0x10\n\
         \x20 GNU_RELRO      0x002db8 0x0000000000003db8 0x0000000000003db8 0x000248 0x000248 R   0x1\n",
        " 0x000000000000001e (FLAGS)              BIND_NOW\n",
        "  [ 2] .note.gnu.build-id NOTE            0000000000000000 000000\n\
         \x20 [ 4] .gnu.hash         GNU_HASH        0000000000000000 000000\n",
    )
    .unwrap();
    assert_eq!(
        shown(&facts),
        r#"{"bind_now":true,"build_id":true,"gnu_stack":"RW","hash_sections":[".gnu.hash"],"pie":true,"relro":true}"#
    );
}

#[test]
fn tentative_definitions_are_common_symbols_or_not() {
    let common = "     5: 0000000000000004     4 OBJECT  GLOBAL DEFAULT  COM fkb_tentative\n";
    let bss = "     5: 0000000000000000     4 OBJECT  GLOBAL DEFAULT    3 fkb_tentative\n";
    assert!(measure::common_symbol(common, "fkb_tentative").unwrap());
    assert!(!measure::common_symbol(bss, "fkb_tentative").unwrap());
    assert!(measure::common_symbol("", "fkb_tentative").is_err());
}

#[test]
fn the_target_options_that_gcc_passes_to_its_front_end_are_read() {
    let trace = "COLLECT_GCC=gcc\n\
                 \x20/usr/local/libexec/gcc/x86_64-linux-gnu/14.4.0/cc1 -quiet /dev/null -quiet \
                 \"-mtune=generic\" \"-march=x86-64\" -O0 -o /tmp/null.s\n";
    assert_eq!(
        shown(&measure::target_options(trace).unwrap()),
        r#"{"march":"x86-64","mtune":"generic"}"#
    );
}

#[test]
fn a_target_option_that_the_driver_does_not_pass_is_not_recorded() {
    // The upstream AArch64 GCC names no CPU; only the ABI is passed.
    let trace = " /usr/local/libexec/gcc/aarch64-linux-gnu/14.4.0/cc1 -quiet /dev/null \
                 -mlittle-endian \"-mabi=lp64\" -O0\n";
    assert_eq!(
        shown(&measure::target_options(trace).unwrap()),
        r#"{"mabi":"lp64"}"#
    );
}

#[test]
fn the_target_options_that_clang_passes_to_its_front_end_are_read() {
    let trace = " \"/opt/llvm/bin/clang-20\" \"-cc1\" \"-triple\" \"x86_64-unknown-linux-gnu\" \
                 \"-target-cpu\" \"x86-64\" \"-tune-cpu\" \"generic\" \"-o\" \"null.s\"\n";
    assert_eq!(
        shown(&measure::target_options(trace).unwrap()),
        r#"{"march":"x86-64","mtune":"generic"}"#
    );
}

#[test]
fn a_trace_without_a_front_end_command_is_rejected() {
    assert!(measure::target_options("Configured with: -march=x86-64\n").is_err());
}

#[test]
fn the_identification_strings_of_an_executable_are_listed_once() {
    let dump = "\nString dump of section '.comment':\n  [     0]  GCC: (GNU) 14.4.0\n  \
                [    12]  GCC: (Debian 14.2.0-19) 14.2.0\n  [    30]  GCC: (GNU) 14.4.0\n";
    assert_eq!(
        shown(&measure::comments(dump).unwrap()),
        r#"["GCC: (GNU) 14.4.0","GCC: (Debian 14.2.0-19) 14.2.0"]"#
    );
    assert!(measure::comments("").is_err());
}
