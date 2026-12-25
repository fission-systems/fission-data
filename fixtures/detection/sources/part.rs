/// Linked into a C program as a static library.
#[no_mangle]
pub extern "C" fn part(value: i32) -> i32 {
    (0..=value).map(|index| index * index).sum()
}
