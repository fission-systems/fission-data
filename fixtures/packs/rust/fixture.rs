// Owned Rust vertical-slice fixture for FKB v2 (Apache-2.0).
// Covers structs, an enum with niche optimization, a trait object, a
// monomorphized generic function, Drop and plain functions. The program prints
// the layout it observes, one `layout <type> <size> <align> <field>@<offset>...`
// line per type, which the pack builder compares with the debug information of
// the same binary.

use std::hint::black_box;
use std::mem::{align_of, offset_of, size_of};
use std::num::NonZeroU64;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct Point {
    pub x: i64,
    pub y: i64,
    pub tag: i32,
}

pub trait Shape {
    fn area(&self) -> i64;
}

pub struct Rect {
    pub origin: Point,
    pub w: i64,
    pub h: i64,
}

impl Shape for Rect {
    #[inline(never)]
    fn area(&self) -> i64 {
        self.w * self.h
    }
}

pub struct BoxedVal<T> {
    pub value: T,
}

pub enum MaybeNonZero {
    Some(NonZeroU64),
    None,
}

struct DropGuard<'a> {
    active: &'a mut i32,
}

impl<'a> DropGuard<'a> {
    fn new(active: &'a mut i32) -> Self {
        *active += 1;
        Self { active }
    }
}

impl Drop for DropGuard<'_> {
    fn drop(&mut self) {
        *self.active -= 1;
    }
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn fkb_rust_sum(a: i32, b: i32) -> i32 {
    a + b
}

#[no_mangle]
#[inline(never)]
pub extern "C" fn fkb_rust_make_point(x: i64, y: i64) -> Point {
    Point { x, y, tag: 7 }
}

#[inline(never)]
pub fn fkb_rust_shape_area(shape: &dyn Shape) -> i64 {
    shape.area()
}

#[inline(never)]
pub fn fkb_rust_largest<T: PartialOrd + Copy>(a: T, b: T) -> T {
    if a > b {
        a
    } else {
        b
    }
}

fn main() {
    let mut active = 0i32;
    {
        let guard = DropGuard::new(&mut active);
        let p = fkb_rust_make_point(black_box(3), black_box(4));
        let r = Rect {
            origin: p,
            w: black_box(5),
            h: black_box(6),
        };
        let b = BoxedVal {
            value: fkb_rust_sum(black_box(7), black_box(9)),
        };
        let niche = black_box(NonZeroU64::new(42).map_or(MaybeNonZero::None, MaybeNonZero::Some));
        let niche_ok = matches!(niche, MaybeNonZero::Some(v) if v.get() == 42);
        println!(
            "area={} sum={} box={} active={} niche={} largest={} {}",
            fkb_rust_shape_area(&r),
            fkb_rust_sum(black_box(1), black_box(2)),
            b.value,
            *guard.active,
            niche_ok,
            fkb_rust_largest(black_box(3i32), black_box(8i32)),
            fkb_rust_largest(black_box(9u64), black_box(2u64)),
        );
        println!(
            "layout Point {} {} x@{} y@{} tag@{}",
            size_of::<Point>(),
            align_of::<Point>(),
            offset_of!(Point, x),
            offset_of!(Point, y),
            offset_of!(Point, tag),
        );
        println!(
            "layout Rect {} {} origin@{} w@{} h@{}",
            size_of::<Rect>(),
            align_of::<Rect>(),
            offset_of!(Rect, origin),
            offset_of!(Rect, w),
            offset_of!(Rect, h),
        );
        println!(
            "layout BoxedVal<i32> {} {} value@{}",
            size_of::<BoxedVal<i32>>(),
            align_of::<BoxedVal<i32>>(),
            offset_of!(BoxedVal<i32>, value),
        );
        println!(
            "layout MaybeNonZero {} {}",
            size_of::<MaybeNonZero>(),
            align_of::<MaybeNonZero>(),
        );
    }
    assert_eq!(active, 0);
}
