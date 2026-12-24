/*
 * Prints the data layout that the compiler under test gives to C types, one
 * fact per line: "type NAME SIZE ALIGN", "record NAME SIZE ALIGN",
 * "member RECORD NAME OFFSET" and "property NAME VALUE".
 */
#include <setjmp.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <uchar.h>
#include <wchar.h>

#define TYPE(name, type) \
    printf("type %s %zu %zu\n", name, sizeof(type), _Alignof(type))
#define RECORD(name, type) \
    printf("record %s %zu %zu\n", name, sizeof(type), _Alignof(type))
#define MEMBER(name, type, member) \
    printf("member %s %s %zu\n", name, #member, offsetof(type, member))
#define PROPERTY(name, value) printf("property %s %d\n", name, (int)(value))

enum small_enum { SMALL_ENUM };
enum negative_enum { NEGATIVE_ENUM = -1 };
struct char_int { char first; int second; };
struct int_char { int first; char second; };
struct char_llong { char first; long long second; };
struct char_double { char first; double second; };
struct char_long_double { char first; long double second; };
struct __attribute__((packed)) packed_char_int { char first; int second; };
struct bits_int { int first : 3; int second : 5; char third; };
struct bits_mixed { char first : 4; int second : 8; short third : 4; };
struct bits_zero { char first; int : 0; char second; };
struct flexible { int count; char data[]; };
union int_double { int first; double second; };

int main(void)
{
    union { uint32_t word; unsigned char bytes[4]; } order = { 0x01020304u };

    TYPE("_Bool", _Bool);
    TYPE("char", char);
    TYPE("short", short);
    TYPE("int", int);
    TYPE("long", long);
    TYPE("long_long", long long);
#ifdef __SIZEOF_INT128__
    TYPE("__int128", __int128);
#endif
    TYPE("float", float);
    TYPE("double", double);
    TYPE("long_double", long double);
#ifdef __FLT16_MANT_DIG__
    TYPE("_Float16", _Float16);
#endif
#ifdef __SIZEOF_FLOAT128__
    TYPE("__float128", __float128);
#endif
    TYPE("pointer", void *);
    TYPE("function_pointer", void (*)(void));
    TYPE("size_t", size_t);
    TYPE("ptrdiff_t", ptrdiff_t);
    TYPE("intmax_t", intmax_t);
    TYPE("max_align_t", max_align_t);
    TYPE("wchar_t", wchar_t);
    TYPE("wint_t", wint_t);
    TYPE("char16_t", char16_t);
    TYPE("char32_t", char32_t);
    TYPE("va_list", va_list);
    TYPE("jmp_buf", jmp_buf);
    TYPE("enum_small", enum small_enum);
    TYPE("enum_negative", enum negative_enum);

    RECORD("char_int", struct char_int);
    MEMBER("char_int", struct char_int, second);
    RECORD("int_char", struct int_char);
    MEMBER("int_char", struct int_char, second);
    RECORD("char_llong", struct char_llong);
    MEMBER("char_llong", struct char_llong, second);
    RECORD("char_double", struct char_double);
    MEMBER("char_double", struct char_double, second);
    RECORD("char_long_double", struct char_long_double);
    MEMBER("char_long_double", struct char_long_double, second);
    RECORD("packed_char_int", struct packed_char_int);
    MEMBER("packed_char_int", struct packed_char_int, second);
    RECORD("bits_int", struct bits_int);
    MEMBER("bits_int", struct bits_int, third);
    RECORD("bits_mixed", struct bits_mixed);
    RECORD("bits_zero", struct bits_zero);
    MEMBER("bits_zero", struct bits_zero, second);
    RECORD("flexible", struct flexible);
    MEMBER("flexible", struct flexible, data);
    RECORD("int_double", union int_double);

    PROPERTY("little_endian", order.bytes[0] == 4);
    PROPERTY("char_signed", (char)-1 < 0);
    PROPERTY("wchar_t_signed", (wchar_t)-1 < 0);
    PROPERTY("enum_small_signed", (enum small_enum)-1 < 0);
    PROPERTY("long_double_mantissa_digits", __LDBL_MANT_DIG__);
    PROPERTY("float_evaluation_method", __FLT_EVAL_METHOD__);
    return 0;
}
