//! `DIGESTS` order and `DIGEST_INDEX` (spec sections 5.2 and 5.5).

use std::collections::{BTreeSet, HashSet};

use super::container::le_u32;
use super::error::Fpk3Error;
use super::spec::{seg, KeyKind, NONE};
use super::tables::Image;

type Result<T> = std::result::Result<T, Fpk3Error>;

fn index(value: u32) -> usize {
    usize::try_from(value).unwrap_or(usize::MAX)
}

fn position(row: usize) -> u64 {
    u64::try_from(row).unwrap_or(u64::MAX)
}

/// Finds each digest's owner: the first entity, in `EntityIx` order, that
/// refers to it. Entities are visited in that order, so a list or row that
/// was seen before cannot change an owner and is skipped. That keeps the
/// walk linear however often an image shares them.
struct Owners<'i, 'a> {
    image: &'i Image<'a>,
    owners: Vec<u32>,
    lists: HashSet<u32>,
    trust: Vec<bool>,
    claims: Vec<bool>,
}

impl Owners<'_, '_> {
    fn digest(&mut self, entity: u32, digest: u32) {
        if let Some(owner) = self.owners.get_mut(index(digest)) {
            if *owner == NONE {
                *owner = entity;
            }
        }
    }

    fn reference(&mut self, entity: u32, reference: u32) {
        if let Some(row) = self.image.refs.get(index(reference)) {
            self.digest(entity, row.digest);
        }
    }

    fn references(&mut self, entity: u32, list: u32) {
        if list != NONE && self.lists.insert(list) {
            let image = self.image;
            for reference in image.list(list) {
                self.reference(entity, *reference);
            }
        }
    }

    fn trust(&mut self, entity: u32, trust: u32) {
        match self.trust.get_mut(index(trust)) {
            Some(seen) if !*seen => *seen = true,
            _ => return,
        }
        let image = self.image;
        let scopes = image.trust.get(index(trust)).map_or(0, |row| row.scopes);
        if !self.lists.insert(scopes) {
            return;
        }
        for scope in image.list(scopes) {
            if let Some(scope) = image.scopes.get(index(*scope)) {
                self.references(entity, scope.attestation_refs);
                self.references(entity, scope.conflict_refs);
                self.digest(entity, scope.scope_id);
            }
        }
    }

    fn claims(&mut self, entity: u32, list: u32) {
        if !self.lists.insert(list) {
            return;
        }
        let image = self.image;
        for claim in image.list(list) {
            match self.claims.get_mut(index(*claim)) {
                Some(seen) if !*seen => *seen = true,
                _ => continue,
            }
            if let Some(claim) = image.claims.get(index(*claim)) {
                self.reference(entity, claim.record_id);
                self.references(entity, claim.attestation_refs);
                self.digest(entity, claim.claim_sha256);
                self.digest(entity, claim.record_sha256);
            }
        }
    }
}

/// `DIGESTS` rows ascend strictly by `(owner, digest)`, where a digest that
/// no entity refers to has the owner `NONE`, and no digest is stored twice.
fn check_order(image: &Image<'_>) -> Result<()> {
    let mut owners = Owners {
        image,
        owners: vec![NONE; image.digests.len()],
        lists: HashSet::new(),
        trust: vec![false; image.trust.len()],
        claims: vec![false; image.claims.len()],
    };
    for (entity, row) in image.entities.iter().enumerate() {
        let entity = u32::try_from(entity).map_err(|_| Fpk3Error::Overflow { what: "entities" })?;
        for reference in [
            row.reference,
            row.library_ref,
            row.record_id,
            row.definition_ref,
        ] {
            owners.reference(entity, reference);
        }
        for digest in [row.content_sha256, row.claim_sha256, row.record_sha256] {
            owners.digest(entity, digest);
        }
        owners.references(entity, row.evidence_refs);
        owners.references(entity, row.attestation_refs);
        owners.trust(entity, row.trust);
        owners.claims(entity, row.claims);
        let typed_row = index(row.typed_row);
        if row.is_function_implementation() {
            if let Some(implementation) = image.impls.get(typed_row) {
                owners.digest(entity, implementation.code_sha256);
                owners.digest(entity, implementation.normalized_code_sha256);
            }
        } else if row.is_type_layout() {
            if let Some(layout) = image.type_layouts.get(typed_row) {
                owners.digest(entity, layout.layout_sha256);
                owners.digest(entity, layout.structural_sha256);
            }
        }
    }
    let mut previous = None;
    for (row, key) in owners.owners.iter().zip(&image.digests).enumerate() {
        if previous.is_some_and(|previous| previous > key) {
            return Err(Fpk3Error::NotSorted {
                segment: "DIGESTS",
                row: position(row),
            });
        }
        previous = Some(key);
    }
    let mut seen = HashSet::with_capacity(image.digests.len());
    for (row, digest) in image.digests.iter().enumerate() {
        if !seen.insert(digest) {
            return Err(Fpk3Error::InvalidValue {
                segment: "DIGESTS",
                row: position(row),
                field: "digest",
                detail: "is stored twice".into(),
            });
        }
    }
    Ok(())
}

/// `DIGEST_INDEX` lists exactly the digests that a reader looks up by value:
/// those of `REFS` and of the `KEY_INDEX` segments with digest keys.
fn check_index(image: &Image<'_>) -> Result<()> {
    let mut keys = BTreeSet::new();
    let refs = image.refs.iter().map(|row| row.digest);
    let indexed = image
        .indexes
        .iter()
        .filter(|entry| entry.decl.key == KeyKind::Digest)
        .flat_map(|entry| entry.rows.iter().map(|(key, _)| *key));
    for id in refs.chain(indexed) {
        if let Some(digest) = image.digests.get(index(id)) {
            keys.insert((digest, id));
        }
    }
    let container = &image.container;
    let data = container.data(container.single(seg::DIGEST_INDEX)?)?;
    let invalid = |row: usize, detail: String| Fpk3Error::InvalidIndex {
        index: "DIGEST_INDEX".into(),
        row: position(row),
        detail,
    };
    let count = data.len() / 8;
    if count != keys.len() {
        return Err(invalid(
            count.min(keys.len()),
            format!("{count} rows for {} digests used as keys", keys.len()),
        ));
    }
    for (row, (chunk, (digest, id))) in data.chunks_exact(8).zip(&keys).enumerate() {
        let stored = (le_u32(chunk, 0), le_u32(chunk, 4));
        let head = digest
            .iter()
            .take(4)
            .fold(0_u32, |head, byte| head << 8 | u32::from(*byte));
        if stored != (head, *id) {
            return Err(invalid(
                row,
                format!("holds {stored:?}, expected {:?}", (head, *id)),
            ));
        }
    }
    Ok(())
}

pub(crate) fn check(image: &Image<'_>) -> Result<()> {
    check_order(image)?;
    check_index(image)
}
