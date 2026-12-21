//! Fuzz the FPK3 `Deep` validator (FPK3 spec, sections 8.4 and 8.5): no input
//! may panic, hang or allocate without bound.
//!
//! Each input is validated twice:
//! - as is, which mostly exercises the header, directory and digest chain;
//! - resealed, with every page digest, the `PAGE_DIGESTS` extent digest and
//!   both header digests recomputed from the input's own directory, so that
//!   mutations inside segments reach the structural checks.
#![no_main]

use fission_kb::fpk3::deep::{validate_deep, Limits};
use libfuzzer_sys::fuzz_target;
use sha2::{Digest, Sha256};

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<usize> {
    let value = u64::from_le_bytes(bytes.get(at..at.checked_add(8)?)?.try_into().ok()?);
    usize::try_from(value).ok()
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// Recompute the digest chain from the directory the input claims to have.
/// Returns `None` when the directory cannot even be walked.
fn reseal(input: &[u8]) -> Option<Vec<u8>> {
    let mut file = input.to_vec();
    let page = usize::try_from(u32_at(&file, 16)?).ok()?;
    if !page.is_power_of_two() || !(4096..=1 << 20).contains(&page) {
        return None;
    }
    let count = usize::try_from(u32_at(&file, 12)?).ok()?.min(1024);
    let entry = |index: usize| 128 + 64 * index;
    let mut table = None;
    let mut pages = Vec::new();
    for index in 0..count {
        let at = entry(index);
        let segment_type = u16::from_le_bytes(file.get(at..at + 2)?.try_into().ok()?);
        let offset = u64_at(&file, at + 8)?;
        let stored_len = u64_at(&file, at + 16)?;
        let first_page = u64_at(&file, at + 40)?;
        let page_count = u64_at(&file, at + 48)?;
        if segment_type == 2 {
            table = Some((offset, stored_len));
        } else {
            // Only pages wholly inside the input can be resealed; bounding by
            // the input length keeps this helper's memory proportional to it.
            let inside = file.len().saturating_sub(offset) / page;
            for number in 0..page_count.min(inside) {
                pages.push((
                    first_page.checked_add(number)?,
                    offset.checked_add(number.checked_mul(page)?)?,
                ));
            }
        }
    }
    let (table_offset, table_len) = table?;
    for (number, start) in pages {
        let Some(bytes) = file.get(start..start.checked_add(page)?) else {
            continue;
        };
        let digest = sha256(bytes);
        let row = table_offset.checked_add(number.checked_mul(32)?)?;
        if let Some(slot) = file.get_mut(row..row.checked_add(32)?) {
            slot.copy_from_slice(&digest);
        }
    }
    let table_extent = table_len.div_ceil(page).checked_mul(page)?;
    let digest = sha256(file.get(table_offset..table_offset.checked_add(table_extent)?)?);
    file.get_mut(72..104)?.copy_from_slice(&digest);
    let directory_end = (128 + 64 * count).div_ceil(page) * page;
    let digest = sha256(file.get(128..directory_end)?);
    file.get_mut(40..72)?.copy_from_slice(&digest);
    Some(file)
}

fuzz_target!(|data: &[u8]| {
    let limits = Limits::default();
    let _ = validate_deep(data, &limits);
    if let Some(resealed) = reseal(data) {
        let _ = validate_deep(&resealed, &limits);
    }
});
