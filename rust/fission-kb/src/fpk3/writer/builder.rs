//! Builds an image from records given one at a time.
//!
//! Adding a record replaces its strings, digests and references with
//! provisional ids and moves its text to scratch space, so memory grows with
//! the size of the hot tables and not with the size of the records. The
//! final ids follow the sort orders of the specification, which are known
//! only at the end: [`ImageBuilder::finish`] sorts each pool once and maps
//! the provisional ids to the final ones.
//!
//! Provisional ids are local to a pool. In a provisional row, [`NONE`] marks
//! an absent field and [`EMPTY`] an empty list, which becomes `ListId 0`.

use std::collections::BTreeMap;
use std::io::{Seek, Write};
use std::ops::Range;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use serde_json::{json, Value};

use super::container::{self, Segment, SegmentData};
use super::intern::Interner;
use super::project::{self, parse_digest, ApplicabilitySrc, Digest, EntitySrc, ScopeSrc};
use super::scratch::{Scratch, ScratchSpace};
use super::*;

/// An empty list in a provisional row.
const EMPTY: u32 = NONE - 1;
/// Blocks compressed before the results are written out.
const BLOCK_BATCH: usize = 512;
const MAX_THREADS: usize = 8;

/// Item kinds of `LISTS`, in layout order (spec section 5.4).
#[derive(Clone, Copy)]
enum ListKind {
    Str = 0,
    Ref = 1,
    Target = 2,
    Entity = 3,
    Dataset = 4,
    Applicability = 5,
    Scope = 6,
    Claim = 7,
}

const APPLICABILITY_KINDS: [ListKind; 4] = [
    ListKind::Str,
    ListKind::Target,
    ListKind::Entity,
    ListKind::Str,
];

/// What `META.source` and `DATASETS` record about the generation.
#[derive(Debug, Clone)]
pub struct ImageSource {
    pub generation_id: String,
    pub generation_manifest_sha256: String,
    pub entity_index_sha256: String,
    pub alias_index_sha256: String,
    pub shards: Vec<ShardSource>,
}

#[derive(Debug, Clone)]
pub struct ShardSource {
    pub dataset_id: String,
    pub manifest_sha256: String,
    pub locator: Value,
}

/// A record projected onto the hot columns.
///
/// Preparing a record is most of the work of adding it, and can run on
/// another thread.
pub struct PreparedRecord {
    source: EntitySrc,
    line: String,
    /// The payload's canonical JSON within `line`.
    payload: Range<usize>,
}

impl PreparedRecord {
    /// `line` is the canonical JSON of `record`, without a line break.
    pub fn new(record: &Value, line: &str) -> Result<Self, WriteError> {
        let mut source = project::entity(record)?;
        let id = source.entity_id.as_str();
        let payload_jcs = std::mem::take(&mut source.payload_jcs);
        if payload_jcs.len() > MAX_ITEM_BYTES {
            return Err(invalid(format!("{id}: payload exceeds 16 MiB")));
        }
        let start = line.find(&payload_jcs).filter(|_| !line.contains('\n'));
        let start = start.ok_or_else(|| invalid(format!("{id}: the line is not canonical")))?;
        Ok(Self {
            payload: start..start + payload_jcs.len(),
            source,
            line: line.to_owned(),
        })
    }
}

/// `ENTITIES` columns with provisional ids, in file order.
type EntityRow = [u32; 26];
const COLUMN_REF: usize = 0;
const COLUMN_PACKED: usize = 1;
const COLUMN_TYPED_ROW: usize = 14;
const COLUMN_CANONICAL_NAME: usize = 19;
const COLUMN_PAYLOAD_BLOCK: usize = 23;
const COLUMN_QUALIFIED_NAME: usize = 24;
const COLUMN_NAMES: usize = 25;

struct Entity {
    row: EntityRow,
    /// Mentions of `payload.symbol_ref` and `payload.type_ref`.
    anchors: [u32; 2],
    /// `payload.symbol` of a semantic record.
    semantic_symbol: u32,
    line_offset: u64,
    line_len: u32,
    /// Within the line.
    payload_offset: u32,
    payload_len: u32,
}

/// A `FUNCTION_IMPLS` row with provisional ids. The instance, symbol and
/// build are mentions, and `mask_group` is an id in `mask_groups`.
struct Impl {
    row: [u32; 16],
    sample: Option<[u8; 8]>,
}
const IMPL_RELOCATIONS: usize = 7;
const IMPL_MASK_GROUP: usize = 9;

/// Type mention, detail, layout digest and structural digest.
type LayoutRow = [u32; 4];

pub struct ImageBuilder {
    options: WriterOptions,
    space: ScratchSpace,
    records: Scratch,
    strings: Interner,
    digests: Interner,
    /// Digests that a reader looks up by value.
    is_key: Vec<bool>,
    /// `(prefix StrId, DigestId or NONE)`.
    refs: Interner,
    /// Identifiers that matter only if they name an entity of the image:
    /// `(mention prefix, digest)`. They must not add to the pools above.
    mention_prefixes: Interner,
    mentions: Interner,
    dataset_names: Interner,
    lists: [Interner; 8],
    targets: Interner,
    applicability: Interner,
    scopes: Interner,
    trust: Interner,
    claims: Interner,
    /// `size`, then the `(start, len)` intervals of the mask.
    mask_groups: Interner,
    relocations: Vec<[u32; 2]>,
    entities: Vec<Entity>,
    impls: Vec<Impl>,
    layouts: Vec<LayoutRow>,
    /// Dataset name, legacy id and the mention of the target.
    aliases: Vec<[u32; 3]>,
}

fn word_bytes(words: &[u32]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(words.len() * 4);
    put(&mut bytes, words);
    bytes
}

fn words(bytes: &[u8]) -> impl ExactSizeIterator<Item = u32> + '_ {
    bytes
        .chunks_exact(4)
        .map(|word| u32::from_le_bytes([word[0], word[1], word[2], word[3]]))
}

fn row<const N: usize>(pool: &Interner, id: u32) -> [u32; N] {
    let mut row = [0; N];
    for (slot, word) in row.iter_mut().zip(words(pool.get(id))) {
        *slot = word;
    }
    row
}

/// Split an identifier into `(prefix, digest)` (spec section 5.3).
fn split_ref(text: &str) -> (&str, Option<Digest>) {
    if text.len() > 64 {
        let cut = text.len() - 64;
        if text.is_char_boundary(cut) {
            if let Some(digest) = parse_digest(&text[cut..]) {
                return (&text[..cut], Some(digest));
            }
        }
    }
    (text, None)
}

fn is_present(id: u32) -> bool {
    id < EMPTY
}

impl ImageBuilder {
    pub fn new(options: &WriterOptions, space: &ScratchSpace) -> Result<Self, WriteError> {
        if !options.page_size.is_power_of_two() || !(4096..=1_048_576).contains(&options.page_size)
        {
            return Err(invalid(
                "page_size must be a power of two from 4096 to 1048576",
            ));
        }
        for (name, target) in [
            ("payload_block_target", options.payload_block_target),
            ("cold_block_target", options.cold_block_target),
        ] {
            if target == 0 || target as usize > MAX_ITEM_BYTES {
                return Err(invalid(format!("{name} must be 1 byte to 16 MiB")));
            }
        }
        Ok(Self {
            options: *options,
            space: space.clone(),
            records: Scratch::new(space)?,
            strings: Interner::new(),
            digests: Interner::with_width(32),
            is_key: Vec::new(),
            refs: Interner::with_width(8),
            mention_prefixes: Interner::new(),
            mentions: Interner::new(),
            dataset_names: Interner::new(),
            lists: std::array::from_fn(|_| Interner::new()),
            targets: Interner::with_width(32),
            applicability: Interner::with_width(16),
            scopes: Interner::with_width(36),
            trust: Interner::with_width(12),
            claims: Interner::with_width(24),
            mask_groups: Interner::new(),
            relocations: Vec::new(),
            entities: Vec::new(),
            impls: Vec::new(),
            layouts: Vec::new(),
            aliases: Vec::new(),
        })
    }

    fn string(&mut self, text: &str) -> Result<u32, WriteError> {
        if text.len() > MAX_ITEM_BYTES {
            return Err(invalid("a string exceeds 16 MiB"));
        }
        self.strings.intern(text.as_bytes())
    }

    fn opt_string(&mut self, text: Option<&String>) -> Result<u32, WriteError> {
        text.map_or(Ok(NONE), |text| self.string(text))
    }

    fn digest(&mut self, digest: Option<&Digest>) -> Result<u32, WriteError> {
        let Some(digest) = digest else {
            return Ok(NONE);
        };
        let id = self.digests.intern(digest)?;
        self.is_key.resize(self.digests.len(), false);
        Ok(id)
    }

    fn key_digest(&mut self, digest: Option<&Digest>) -> Result<u32, WriteError> {
        let id = self.digest(digest)?;
        if id != NONE {
            self.is_key[id as usize] = true;
        }
        Ok(id)
    }

    fn reference(&mut self, text: &str) -> Result<u32, WriteError> {
        let (prefix, digest) = split_ref(text);
        let key = [self.string(prefix)?, self.key_digest(digest.as_ref())?];
        self.refs.intern(&word_bytes(&key))
    }

    fn opt_reference(&mut self, text: Option<&String>) -> Result<u32, WriteError> {
        text.map_or(Ok(NONE), |text| self.reference(text))
    }

    fn mention(&mut self, text: Option<&String>) -> Result<u32, WriteError> {
        let Some(text) = text else {
            return Ok(NONE);
        };
        let (prefix, digest) = split_ref(text);
        let prefix = self.mention_prefixes.intern(prefix.as_bytes())?;
        let mut key = prefix.to_le_bytes().to_vec();
        key.extend(digest.iter().flatten());
        self.mentions.intern(&key)
    }

    fn dataset(&mut self, dataset_id: &str) -> Result<u32, WriteError> {
        self.dataset_names.intern(dataset_id.as_bytes())
    }

    fn list(&mut self, kind: ListKind, items: &[u32]) -> Result<u32, WriteError> {
        if items.is_empty() {
            return Ok(EMPTY);
        }
        self.lists[kind as usize].intern(&word_bytes(items))
    }

    fn opt_list(
        &mut self,
        kind: ListKind,
        items: Option<&Vec<String>>,
        id: impl Fn(&mut Self, &str) -> Result<u32, WriteError>,
    ) -> Result<u32, WriteError> {
        let Some(items) = items else {
            return Ok(NONE);
        };
        let items = items
            .iter()
            .map(|item| id(self, item))
            .collect::<Result<Vec<_>, _>>()?;
        self.list(kind, &items)
    }

    fn string_list(&mut self, items: &Vec<String>) -> Result<u32, WriteError> {
        self.opt_list(ListKind::Str, Some(items), Self::string)
    }

    fn ref_list(&mut self, items: Option<&Vec<String>>) -> Result<u32, WriteError> {
        self.opt_list(ListKind::Ref, items, Self::reference)
    }

    fn applicability_lists(&mut self, source: &ApplicabilitySrc) -> Result<[u32; 4], WriteError> {
        let targets = match &source.targets {
            None => NONE,
            Some(targets) => {
                let mut items = Vec::with_capacity(targets.len());
                for target in targets {
                    let row = [
                        self.string(&target.architecture)?,
                        self.string(&target.os)?,
                        self.string(&target.binary_format)?,
                        self.string(&target.abi_ref)?,
                        self.string(&target.data_model)?,
                        self.string(&target.endianness)?,
                        target.pointer_width,
                        0,
                    ];
                    items.push(self.targets.intern(&word_bytes(&row))?);
                }
                self.list(ListKind::Target, &items)?
            }
        };
        Ok([
            self.opt_list(ListKind::Str, source.languages.as_ref(), Self::string)?,
            targets,
            self.opt_list(
                ListKind::Entity,
                source.build_refs.as_ref(),
                |this, text| this.mention(Some(&text.to_owned())),
            )?,
            self.opt_list(ListKind::Str, source.conditions.as_ref(), Self::string)?,
        ])
    }

    fn applicability(&mut self, source: &ApplicabilitySrc) -> Result<u32, WriteError> {
        let lists = self.applicability_lists(source)?;
        self.applicability.intern(&word_bytes(&lists))
    }

    fn scope(&mut self, scope: &ScopeSrc) -> Result<u32, WriteError> {
        let [languages, targets, build_refs, conditions] =
            self.applicability_lists(&scope.applicability)?;
        let row = [
            self.opt_string(scope.verification.as_ref())?,
            self.opt_string(scope.consumer_policy.as_ref())?,
            languages,
            targets,
            build_refs,
            conditions,
            self.ref_list(scope.attestation_refs.as_ref())?,
            self.ref_list(scope.conflict_refs.as_ref())?,
            self.digest(scope.scope_id.as_ref())?,
        ];
        self.scopes.intern(&word_bytes(&row))
    }

    /// Add one entity of the generation, in any order.
    pub fn add(&mut self, record: PreparedRecord) -> Result<(), WriteError> {
        let PreparedRecord {
            source,
            line,
            payload,
        } = record;
        let reference = self.reference(&source.entity_id)?;
        let applicability = match &source.applicability {
            Some(applicability) => self.applicability(applicability)?,
            None => NONE,
        };
        let mut applicability_scopes = Vec::new();
        for scope in source.applicability_scopes.iter().flatten() {
            applicability_scopes.push(self.applicability(scope)?);
        }
        let trust = match &source.trust {
            None => NONE,
            Some(trust) => {
                let mut scopes = Vec::with_capacity(trust.scopes.len());
                for scope in &trust.scopes {
                    scopes.push(self.scope(scope)?);
                }
                let row = [
                    self.opt_string(trust.origin.as_ref())?,
                    self.opt_string(trust.derivation.as_ref())?,
                    self.list(ListKind::Scope, &scopes)?,
                ];
                self.trust.intern(&word_bytes(&row))?
            }
        };
        let mut claims = Vec::with_capacity(source.claims.len());
        for claim in &source.claims {
            let row = [
                match &claim.dataset_id {
                    Some(dataset_id) => self.dataset(dataset_id)?,
                    None => NONE,
                },
                self.opt_reference(claim.record_id.as_ref())?,
                self.digest(claim.claim_sha256.as_ref())?,
                self.digest(claim.record_sha256.as_ref())?,
                match &claim.attestation_refs {
                    Some(refs) => self.ref_list(Some(refs))?,
                    None => EMPTY,
                },
                u32::from(claim.attestation_refs.is_some()),
            ];
            claims.push(self.claims.intern(&word_bytes(&row))?);
        }
        let typed_row = if let Some(implementation) = &source.implementation {
            self.implementation(implementation)?
        } else if let Some(layout) = &source.layout {
            let row = [
                self.mention(layout.type_ref.as_ref())?,
                self.string(&layout.detail)?,
                self.digest(layout.layout_sha256.as_ref())?,
                self.digest(layout.structural_sha256.as_ref())?,
            ];
            self.layouts.push(row);
            u32_len(self.layouts.len() - 1, "TYPE_LAYOUTS")?
        } else {
            NONE
        };
        let flags = u32::from(source.applicability_scopes.is_some());
        let row = [
            reference,
            u32::from(source.domain)
                | (u32::from(source.record_kind) << 8)
                | (u32::from(source.sharing) << 16)
                | (flags << 24),
            self.opt_string(source.language.as_ref())?,
            self.opt_reference(source.library_ref.as_ref())?,
            applicability,
            self.list(ListKind::Applicability, &applicability_scopes)?,
            trust,
            self.opt_list(ListKind::Dataset, Some(&source.dataset_ids), Self::dataset)?,
            self.digest(source.content_sha256.as_ref())?,
            self.digest(source.claim_sha256.as_ref())?,
            self.digest(source.record_sha256.as_ref())?,
            self.ref_list(Some(&source.evidence_refs))?,
            self.ref_list(Some(&source.attestation_refs))?,
            self.string_list(&source.legacy_ids)?,
            typed_row,
            self.opt_string(source.schema.as_ref())?,
            self.opt_reference(source.record_id.as_ref())?,
            match &source.dataset_id {
                Some(dataset_id) => self.dataset(dataset_id)?,
                None => NONE,
            },
            self.list(ListKind::Claim, &claims)?,
            self.opt_string(source.canonical_name.as_ref())?,
            self.opt_string(source.mangled.as_ref())?,
            self.opt_reference(source.definition_ref.as_ref())?,
            self.opt_string(source.kind.as_ref())?,
            NONE, // payload block, known once the order is
            self.opt_string(source.qualified_name.as_ref())?,
            self.string_list(&source.names)?,
        ];
        let [symbol_ref, type_ref] = &source.anchor_refs;
        let entity = Entity {
            row,
            anchors: [
                self.mention(symbol_ref.as_ref())?,
                self.mention(type_ref.as_ref())?,
            ],
            semantic_symbol: self.opt_string(source.semantic_symbol.as_ref())?,
            line_offset: self.records.append(line.as_bytes())?,
            line_len: u32_len(line.len(), "a record")?,
            payload_offset: u32_len(payload.start, "a record")?,
            payload_len: u32_len(payload.len(), "a payload")?,
        };
        self.entities.push(entity);
        Ok(())
    }

    fn implementation(&mut self, source: &project::ImplSrc) -> Result<u32, WriteError> {
        let mask_group = match (&source.mask, &source.normalized_code_sha256) {
            (Some(mask), Some(_)) => {
                let mut key = vec![source.size];
                key.extend(mask.iter().flat_map(|(start, len)| [*start, *len]));
                self.mask_groups.intern(&word_bytes(&key))?
            }
            _ => NONE,
        };
        let first_relocation = u32_len(self.relocations.len(), "RELOCATIONS")?;
        for relocation in &source.relocations {
            self.relocations.push([
                relocation.offset,
                u32::from(relocation.width) | (u32::from(relocation.kind) << 16),
            ]);
        }
        let row = [
            NONE, // entity
            self.mention(source.instance_ref.as_ref())?,
            self.mention(source.symbol_ref.as_ref())?,
            self.mention(source.build_ref.as_ref())?,
            source.size,
            self.key_digest(source.code_sha256.as_ref())?,
            self.key_digest(source.normalized_code_sha256.as_ref())?,
            first_relocation,
            u32_len(source.relocations.len(), "RELOCATIONS")?,
            mask_group,
            self.opt_string(source.object.as_ref())?,
            self.opt_string(source.binding.as_ref())?,
            source.address as u32,
            (source.address >> 32) as u32,
            self.opt_string(source.source_file.as_ref())?,
            source.source_line,
        ];
        self.impls.push(Impl {
            row,
            sample: source.sample,
        });
        u32_len(self.impls.len() - 1, "FUNCTION_IMPLS")
    }

    /// Add one entry of the generation's alias index.
    pub fn alias(
        &mut self,
        dataset_id: &str,
        legacy_id: &str,
        target: &str,
    ) -> Result<(), WriteError> {
        let row = [
            self.dataset(dataset_id)?,
            self.string(legacy_id)?,
            self.mention(Some(&target.to_owned()))?,
        ];
        self.aliases.push(row);
        Ok(())
    }

    /// Write the image to `out` and return its root digest.
    pub fn finish<W: Write + Seek>(
        mut self,
        source: &ImageSource,
        out: &mut W,
    ) -> Result<Digest, WriteError> {
        self.records.flush()?;
        u32_len(self.entities.len(), "ENTITIES")?;

        // What follows belongs to no entity.
        let mut shards: Vec<&ShardSource> = source.shards.iter().collect();
        shards.sort_by(|left, right| left.dataset_id.cmp(&right.dataset_id));
        let mut dataset_rows = Vec::with_capacity(shards.len());
        for shard in &shards {
            let digest = parse_digest(&shard.manifest_sha256)
                .ok_or_else(|| invalid(format!("shard {} manifest digest", shard.dataset_id)))?;
            let locator = canonical_json(&shard.locator).map_err(crate::Error::from)?;
            dataset_rows.push([
                self.string(&shard.dataset_id)?,
                self.digest(Some(&digest))?,
                self.string(&locator)?,
            ]);
        }
        let index_names = INDEXES
            .iter()
            .map(|(name, _, _)| self.string(name))
            .collect::<Result<Vec<_>, _>>()?;
        let datasets = self.dataset_map(&shards)?;

        // Entities, in the order of spec section 6.1.
        let mut string_order: Vec<u32> = (0..self.strings.len() as u32).collect();
        string_order
            .sort_unstable_by(|left, right| self.strings.get(*left).cmp(self.strings.get(*right)));
        let strings = inverse(&string_order);
        let entity_of_ref = self.entity_of_ref()?;
        let mentioned = self.resolve_mentions(&entity_of_ref);
        self.check_mentions(&mentioned)?;
        self.mentions = Interner::new();
        for pool in [&mut self.strings, &mut self.digests, &mut self.refs] {
            pool.freeze();
        }
        let order = self.entity_order(&strings, &mentioned);
        let entity_ix = inverse(&order);
        let mentioned: Vec<u32> = mentioned
            .iter()
            .map(|entity| map(&entity_ix, *entity))
            .collect();

        // Digests by owner, and references.
        let digest_order = self.digest_order(&order);
        let digests = inverse(&digest_order);
        let ref_key = |id: u32| {
            let [prefix, digest] = row::<2>(&self.refs, id);
            [strings[prefix as usize], map(&digests, digest)]
        };
        let mut ref_order: Vec<u32> = (0..self.refs.len() as u32).collect();
        ref_order.sort_unstable_by_key(|id| ref_key(*id));
        let refs = inverse(&ref_order);
        let mut refs_data = Vec::with_capacity(ref_order.len() * 16);
        for id in &ref_order {
            let [prefix, digest] = ref_key(*id);
            let entity = map(&entity_ix, entity_of_ref[*id as usize]);
            put(&mut refs_data, &[prefix, digest, entity, 0]);
        }
        let mut digest_index: Vec<u32> = (0..self.digests.len() as u32)
            .filter(|id| self.is_key[*id as usize])
            .collect();
        digest_index
            .sort_unstable_by(|left, right| self.digests.get(*left).cmp(self.digests.get(*right)));
        let mut digest_index_data = Vec::with_capacity(digest_index.len() * 8);
        for id in &digest_index {
            let digest = self.digests.get(*id);
            let head = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]);
            put(&mut digest_index_data, &[head, digests[*id as usize]]);
        }

        // Lists and the rows they refer to, in stages (spec section 5.4).
        let mut lists = Lists::default();
        let targets = SortedRows::<8>::new(&self.targets, |mut row| {
            for text in &mut row[..6] {
                *text = strings[*text as usize];
            }
            row
        });
        lists.add(ListKind::Str, &self.lists, &strings)?;
        lists.add(ListKind::Ref, &self.lists, &refs)?;
        lists.add(ListKind::Target, &self.lists, &targets.ids)?;
        lists.add(ListKind::Entity, &self.lists, &mentioned)?;
        lists.add(ListKind::Dataset, &self.lists, &datasets)?;
        let applicability_lists = |row: [u32; 4]| {
            let mut index = 0;
            row.map(|list| {
                index += 1;
                lists.id(APPLICABILITY_KINDS[index - 1], list)
            })
        };
        let applicability = SortedRows::<4>::new(&self.applicability, applicability_lists);
        let scopes = SortedRows::<9>::new(&self.scopes, |row| {
            let constraints = applicability_lists([row[2], row[3], row[4], row[5]]);
            [
                map(&strings, row[0]),
                map(&strings, row[1]),
                constraints[0],
                constraints[1],
                constraints[2],
                constraints[3],
                lists.id(ListKind::Ref, row[6]),
                lists.id(ListKind::Ref, row[7]),
                map(&digests, row[8]),
            ]
        });
        let claims = SortedRows::<6>::new(&self.claims, |row| {
            [
                map(&datasets, row[0]),
                map(&refs, row[1]),
                map(&digests, row[2]),
                map(&digests, row[3]),
                lists.id(ListKind::Ref, row[4]),
                row[5],
            ]
        });
        lists.add(ListKind::Applicability, &self.lists, &applicability.ids)?;
        lists.add(ListKind::Scope, &self.lists, &scopes.ids)?;
        lists.add(ListKind::Claim, &self.lists, &claims.ids)?;
        let trust = SortedRows::<4>::new(&self.trust, |row| {
            [
                map(&strings, row[0]),
                map(&strings, row[1]),
                lists.id(ListKind::Scope, row[2]),
                0,
            ]
        });

        // Typed tables, in entity order.
        let mut typed_rows = vec![NONE; self.entities.len()];
        let mut impl_rows: Vec<[u32; 16]> = Vec::with_capacity(self.impls.len());
        let mut samples = Vec::with_capacity(self.impls.len());
        let mut layout_rows: Vec<[u32; 5]> = Vec::with_capacity(self.layouts.len());
        let mut relocations_data = Vec::with_capacity(self.relocations.len() * 8);
        for (index, id) in order.iter().enumerate() {
            let entity = &self.entities[*id as usize].row;
            let typed_row = entity[COLUMN_TYPED_ROW];
            if typed_row == NONE {
                continue;
            }
            if entity[COLUMN_PACKED] & 0xff == u32::from(project::DOMAIN_FUNCTION) {
                typed_rows[index] = impl_rows.len() as u32;
                let Impl { row, sample } = self.impls[typed_row as usize];
                samples.push(sample);
                let first = row[IMPL_RELOCATIONS] as usize;
                let relocations = &self.relocations[first..first + row[8] as usize];
                impl_rows.push([
                    index as u32,
                    map(&mentioned, row[1]),
                    map(&mentioned, row[2]),
                    map(&mentioned, row[3]),
                    row[4],
                    map(&digests, row[5]),
                    map(&digests, row[6]),
                    (relocations_data.len() / 8) as u32,
                    row[8],
                    row[IMPL_MASK_GROUP],
                    map(&strings, row[10]),
                    map(&strings, row[11]),
                    row[12],
                    row[13],
                    map(&strings, row[14]),
                    row[15],
                ]);
                relocations
                    .iter()
                    .for_each(|relocation| put(&mut relocations_data, relocation));
            } else {
                typed_rows[index] = layout_rows.len() as u32;
                let row = self.layouts[typed_row as usize];
                layout_rows.push([
                    index as u32,
                    map(&mentioned, row[0]),
                    strings[row[1] as usize],
                    map(&digests, row[2]),
                    map(&digests, row[3]),
                ]);
            }
        }
        let masks = self.mask_tables(&mut impl_rows, &samples)?;

        // Payloads and records, compressed in entity order.
        let payloads = self.compressed_blocks(
            &order,
            4,
            self.options.payload_block_target,
            |entity| 4 + entity.payload_len as usize,
            |entities| self.payload_block(entities),
        )?;
        let cold = self.compressed_blocks(
            &order,
            0,
            self.options.cold_block_target,
            |entity| entity.line_len as usize + 1,
            |entities| self.record_block(entities),
        )?;

        let mut entities_data = Vec::with_capacity(order.len() * 128);
        let mut indexes: BTreeMap<&str, Vec<[u32; 2]>> = INDEXES
            .iter()
            .map(|(name, _, _)| (*name, Vec::new()))
            .collect();
        let mut index = |name: &str, key: u32, value: u32| {
            if key != NONE {
                indexes.get_mut(name).expect("declared").push([key, value]);
            }
        };
        let mut payload_blocks = payloads.ranges.iter().enumerate().peekable();
        for (entity_ix, id) in order.iter().enumerate() {
            let entity = &self.entities[*id as usize];
            while payload_blocks
                .peek()
                .is_some_and(|(_, range)| range.end <= entity_ix)
            {
                payload_blocks.next();
            }
            let row = entity.row;
            let text = |column: usize| map(&strings, row[column]);
            let list = |kind, column: usize| lists.id(kind, row[column]);
            let final_row: EntityRow = [
                refs[row[COLUMN_REF] as usize],
                row[COLUMN_PACKED],
                text(2),
                map(&refs, row[3]),
                map(&applicability.ids, row[4]),
                list(ListKind::Applicability, 5),
                map(&trust.ids, row[6]),
                list(ListKind::Dataset, 7),
                map(&digests, row[8]),
                map(&digests, row[9]),
                map(&digests, row[10]),
                list(ListKind::Ref, 11),
                list(ListKind::Ref, 12),
                list(ListKind::Str, 13),
                typed_rows[entity_ix],
                text(15),
                map(&refs, row[16]),
                map(&datasets, row[17]),
                list(ListKind::Claim, 18),
                text(COLUMN_CANONICAL_NAME),
                text(20),
                map(&refs, row[21]),
                text(22),
                match payload_blocks.peek() {
                    Some((block, _)) if entity.payload_len > 0 => *block as u32,
                    _ => NONE,
                },
                text(COLUMN_QUALIFIED_NAME),
                list(ListKind::Str, COLUMN_NAMES),
            ];
            debug_assert_eq!(row[COLUMN_PAYLOAD_BLOCK], NONE);
            put(&mut entities_data, &final_row);
            entities_data.resize((entity_ix + 1) * 128, 0);

            let entity_ix = entity_ix as u32;
            let kind = row[COLUMN_PACKED];
            let (domain, record_kind) = (kind as u8, (kind >> 8) as u8);
            index(
                "entity.kind",
                (u32::from(domain) << 8) | u32::from(record_kind),
                entity_ix,
            );
            match (domain, record_kind) {
                (project::DOMAIN_TYPE, 1) => {
                    if is_present(row[COLUMN_NAMES]) {
                        let names = self.lists[ListKind::Str as usize].get(row[COLUMN_NAMES]);
                        for name in words(names) {
                            index("type.name", strings[name as usize], entity_ix);
                        }
                    }
                    let name = row[COLUMN_QUALIFIED_NAME];
                    if name != NONE && !self.strings.get(name).is_empty() {
                        index("type.name", strings[name as usize], entity_ix);
                    }
                }
                (project::DOMAIN_SYMBOL, 1) => {
                    index("symbol.name", text(COLUMN_CANONICAL_NAME), entity_ix);
                }
                _ => {}
            }
            index(
                "semantic.symbol",
                map(&strings, entity.semantic_symbol),
                entity_ix,
            );
        }
        for (row, implementation) in impl_rows.iter().enumerate() {
            index("function.code_sha256", implementation[5], row as u32);
            index(
                "function.normalized_code_sha256",
                implementation[6],
                row as u32,
            );
        }
        for [entity, type_ix, ..] in &layout_rows {
            index("type.layout_by_type", *type_ix, *entity);
        }

        let mut alias_rows = Vec::with_capacity(self.aliases.len());
        for [dataset, legacy_id, target] in &self.aliases {
            let dataset = dataset_rows[datasets[*dataset as usize] as usize][0];
            alias_rows.push([
                strings[dataset as usize],
                strings[*legacy_id as usize],
                mentioned[*target as usize],
                0,
            ]);
        }
        alias_rows.sort_unstable();
        alias_rows.dedup();

        let counts = json!({
            "entities": order.len(),
            "strings": self.strings.len(),
            "digests": self.digests.len(),
            "digest_index": digest_index.len(),
            "refs": self.refs.len(),
            "targets": targets.rows.len(),
            "datasets": dataset_rows.len(),
            "applicability": applicability.rows.len(),
            "trust": trust.rows.len(),
            "trust_scopes": scopes.rows.len(),
            "claims": claims.rows.len(),
            "function_impls": impl_rows.len(),
            "relocations": relocations_data.len() / 8,
            "mask_groups": masks.groups.len(),
            "type_layouts": layout_rows.len(),
            "aliases": alias_rows.len(),
            "payload_blocks": payloads.ranges.len(),
            "cold_blocks": cold.ranges.len(),
        });
        let meta = meta(source, &shards, &self.options, &counts)?;

        let mut digests_data = Vec::with_capacity(digest_order.len() * 32);
        for id in &digest_order {
            digests_data.extend_from_slice(self.digests.get(*id));
        }
        let dataset_rows: Vec<[u32; 4]> = dataset_rows
            .iter()
            .map(|[name, digest, locator]| {
                [
                    strings[*name as usize],
                    digests[*digest as usize],
                    strings[*locator as usize],
                    0,
                ]
            })
            .collect();
        let mut segments = vec![
            Segment::raw(SEGMENT_META, meta),
            Segment::raw(SEGMENT_STRINGS, self.string_pool(&string_order)),
            Segment::rows(SEGMENT_DIGESTS, 32, digests_data),
            Segment::rows(SEGMENT_REFS, 16, refs_data),
            Segment::raw(SEGMENT_LISTS, word_bytes(&lists.words)),
            Segment::rows(SEGMENT_TARGETS, 32, row_bytes(&targets.rows, 32)),
            Segment::rows(SEGMENT_DATASETS, 16, row_bytes(&dataset_rows, 16)),
            Segment::rows(SEGMENT_DIGEST_INDEX, 8, digest_index_data),
            Segment::rows(SEGMENT_ENTITIES, 128, entities_data),
            Segment::rows(
                SEGMENT_APPLICABILITY,
                16,
                row_bytes(&applicability.rows, 16),
            ),
            Segment::rows(SEGMENT_TRUST, 16, row_bytes(&trust.rows, 16)),
            Segment::rows(SEGMENT_TRUST_SCOPES, 64, row_bytes(&scopes.rows, 64)),
            Segment::rows(SEGMENT_CLAIMS, 32, row_bytes(&claims.rows, 32)),
            Segment::rows(SEGMENT_FUNCTION_IMPLS, 64, row_bytes(&impl_rows, 64)),
            Segment::rows(SEGMENT_RELOCATIONS, 8, relocations_data),
            Segment::rows(SEGMENT_MASK_GROUPS, 32, row_bytes(&masks.groups, 32)),
            Segment::rows(SEGMENT_MASK_MEMBERS, 16, row_bytes(&masks.members, 16)),
            Segment::rows(SEGMENT_MASK_INTERVALS, 8, row_bytes(&masks.intervals, 8)),
            Segment::rows(SEGMENT_TYPE_LAYOUTS, 32, row_bytes(&layout_rows, 32)),
            Segment::rows(SEGMENT_ALIASES, 16, row_bytes(&alias_rows, 16)),
            Segment {
                codec: CODEC_ZLIB_BLOCKS,
                ..Segment::with_data(SEGMENT_PAYLOADS, payloads.data)
            },
            Segment {
                codec: CODEC_ZLIB_BLOCKS,
                flags: FLAG_REQUIRED | FLAG_COLD,
                ..Segment::with_data(SEGMENT_COLD_RECORDS, cold.data)
            },
        ];
        for ((_, mut entries), name) in indexes.into_iter().zip(index_names) {
            entries.sort_unstable();
            entries.dedup();
            let mut segment = Segment::rows(SEGMENT_KEY_INDEX, 8, row_bytes(&entries, 8));
            segment.name = Some(strings[name as usize]);
            segments.push(segment);
        }
        container::write(segments, self.options.page_size, order.len() as u64, out)
    }

    /// Row in `DATASETS` of each dataset name.
    fn dataset_map(&self, shards: &[&ShardSource]) -> Result<Vec<u32>, WriteError> {
        (0..self.dataset_names.len() as u32)
            .map(|id| {
                let name = self.dataset_names.get(id);
                shards
                    .iter()
                    .position(|shard| shard.dataset_id.as_bytes() == name)
                    .map(|index| index as u32)
                    .ok_or_else(|| {
                        invalid(format!(
                            "dataset {} is not in DATASETS",
                            String::from_utf8_lossy(name)
                        ))
                    })
            })
            .collect()
    }

    /// The entity that each reference names, or `NONE`.
    fn entity_of_ref(&self) -> Result<Vec<u32>, WriteError> {
        let mut entity_of_ref = vec![NONE; self.refs.len()];
        for (index, entity) in self.entities.iter().enumerate() {
            let slot = &mut entity_of_ref[entity.row[COLUMN_REF] as usize];
            if *slot != NONE {
                return Err(invalid("entity ids are not unique"));
            }
            *slot = index as u32;
        }
        Ok(entity_of_ref)
    }

    /// The entity that each mention names, or `NONE`.
    fn resolve_mentions(&self, entity_of_ref: &[u32]) -> Vec<u32> {
        let prefixes: Vec<Option<u32>> = (0..self.mention_prefixes.len() as u32)
            .map(|id| self.strings.find(self.mention_prefixes.get(id)))
            .collect();
        (0..self.mentions.len() as u32)
            .map(|id| {
                let (prefix, digest) = self.mentions.get(id).split_at(4);
                let prefix = words(prefix).next()?;
                let digest = if digest.is_empty() {
                    NONE
                } else {
                    self.digests.find(digest)?
                };
                let key = [prefixes[prefix as usize]?, digest];
                let reference = self.refs.find(&word_bytes(&key))?;
                Some(entity_of_ref[reference as usize])
            })
            .map(|entity: Option<u32>| entity.unwrap_or(NONE))
            .collect()
    }

    /// Build references and alias targets must name an entity of the image.
    fn check_mentions(&self, mentioned: &[u32]) -> Result<(), WriteError> {
        let builds = &self.lists[ListKind::Entity as usize];
        let builds = (0..builds.len() as u32)
            .flat_map(|id| words(builds.get(id)))
            .map(|mention| ("build_ref", mention));
        let targets = self
            .aliases
            .iter()
            .map(|[_, _, target]| ("alias target", *target));
        match builds
            .chain(targets)
            .find(|(_, mention)| mentioned[*mention as usize] == NONE)
        {
            None => Ok(()),
            Some((what, mention)) => {
                let (prefix, digest) = self.mentions.get(mention).split_at(4);
                let prefix = words(prefix).next().unwrap_or_default();
                Err(invalid(format!(
                    "{what} {}{} is not an entity of the image",
                    String::from_utf8_lossy(self.mention_prefixes.get(prefix)),
                    digest
                        .iter()
                        .map(|byte| format!("{byte:02x}"))
                        .collect::<String>()
                )))
            }
        }
    }

    /// Entities grouped by the symbol or type they describe, so that a query
    /// finds its rows close together.
    fn entity_order(&self, strings: &[u32], mentioned: &[u32]) -> Vec<u32> {
        // Ids compare by prefix, then by digest value, "no digest" last.
        let id_key = |entity: u32| {
            let reference = self.entities[entity as usize].row[COLUMN_REF];
            let [prefix, digest] = row::<2>(&self.refs, reference);
            let bytes = (digest != NONE).then(|| self.digests.get(digest));
            (strings[prefix as usize], bytes.is_none(), bytes)
        };
        let anchors: Vec<u32> = self
            .entities
            .iter()
            .enumerate()
            .map(|(index, entity)| {
                entity
                    .anchors
                    .iter()
                    .map(|mention| map(mentioned, *mention))
                    .find(|anchor| *anchor != NONE)
                    .unwrap_or(index as u32)
            })
            .collect();
        let mut order: Vec<u32> = (0..self.entities.len() as u32).collect();
        order.sort_unstable_by(|left, right| {
            let (left_anchor, right_anchor) = (anchors[*left as usize], anchors[*right as usize]);
            if left_anchor == right_anchor {
                id_key(*left).cmp(&id_key(*right))
            } else {
                id_key(left_anchor).cmp(&id_key(right_anchor))
            }
        });
        order
    }

    /// Digests by the first entity that refers to them, then by value (spec
    /// section 5.2). Those of no entity come last.
    fn digest_order(&self, order: &[u32]) -> Vec<u32> {
        struct Owned<'a> {
            builder: &'a ImageBuilder,
            seen: Vec<bool>,
            order: Vec<u32>,
        }
        impl Owned<'_> {
            fn digest(&mut self, digest: u32) {
                if digest != NONE && !std::mem::replace(&mut self.seen[digest as usize], true) {
                    self.order.push(digest);
                }
            }
            fn reference(&mut self, reference: u32) {
                if reference != NONE {
                    self.digest(row::<2>(&self.builder.refs, reference)[1]);
                }
            }
            fn refs(&mut self, list: u32) {
                if is_present(list) {
                    words(self.builder.lists[ListKind::Ref as usize].get(list))
                        .for_each(|reference| self.reference(reference));
                }
            }
        }
        let by_value = |ids: &mut [u32]| {
            ids.sort_unstable_by(|left, right| {
                self.digests.get(*left).cmp(self.digests.get(*right))
            });
        };
        let mut owned = Owned {
            builder: self,
            seen: vec![false; self.digests.len()],
            order: Vec::with_capacity(self.digests.len()),
        };
        for id in order {
            let first = owned.order.len();
            let entity = &self.entities[*id as usize].row;
            for column in [0, 3, 16, 21] {
                owned.reference(entity[column]);
            }
            for column in [8, 9, 10] {
                owned.digest(entity[column]);
            }
            for column in [11, 12] {
                owned.refs(entity[column]);
            }
            if entity[6] != NONE {
                let [_, _, scopes] = row::<3>(&self.trust, entity[6]);
                if is_present(scopes) {
                    for scope in words(self.lists[ListKind::Scope as usize].get(scopes)) {
                        let scope = row::<9>(&self.scopes, scope);
                        owned.refs(scope[6]);
                        owned.refs(scope[7]);
                        owned.digest(scope[8]);
                    }
                }
            }
            if is_present(entity[18]) {
                for claim in words(self.lists[ListKind::Claim as usize].get(entity[18])) {
                    let claim = row::<6>(&self.claims, claim);
                    owned.reference(claim[1]);
                    owned.digest(claim[2]);
                    owned.digest(claim[3]);
                    owned.refs(claim[4]);
                }
            }
            let typed_row = entity[COLUMN_TYPED_ROW] as usize;
            if entity[COLUMN_TYPED_ROW] != NONE {
                let digests = if entity[COLUMN_PACKED] & 0xff == u32::from(project::DOMAIN_FUNCTION)
                {
                    let row = &self.impls[typed_row].row;
                    [row[5], row[6]]
                } else {
                    let row = &self.layouts[typed_row];
                    [row[2], row[3]]
                };
                for digest in digests {
                    owned.digest(digest);
                }
            }
            by_value(&mut owned.order[first..]);
        }
        let first = owned.order.len();
        (0..self.digests.len() as u32).for_each(|digest| owned.digest(digest));
        by_value(&mut owned.order[first..]);
        owned.order
    }

    /// `MASK_GROUPS` and its pools (spec section 10.2). Replaces the
    /// provisional group ids in `impl_rows`.
    fn mask_tables(
        &self,
        impl_rows: &mut [[u32; 16]],
        samples: &[Option<[u8; 8]>],
    ) -> Result<MaskTables, WriteError> {
        let keys = &self.mask_groups;
        let mut order: Vec<u32> = (0..keys.len() as u32).collect();
        order.sort_unstable_by(|left, right| words(keys.get(*left)).cmp(words(keys.get(*right))));
        let groups = inverse(&order);
        // A group is sampled when all of its members are.
        let mut sampled = vec![true; order.len()];
        let mut grouped = Vec::new();
        for (row, implementation) in impl_rows.iter_mut().enumerate() {
            let group = map(&groups, implementation[IMPL_MASK_GROUP]);
            implementation[IMPL_MASK_GROUP] = group;
            if group != NONE {
                sampled[group as usize] &= samples[row].is_some();
                grouped.push((group, [0; 8], implementation[6], row as u32));
            }
        }
        for (group, sample, _, row) in &mut grouped {
            if sampled[*group as usize] {
                *sample = samples[*row as usize].unwrap_or_default();
            }
        }
        grouped.sort_unstable_by_key(|(group, _, digest, _)| (*group, *digest));
        if let Some(pair) = grouped
            .windows(2)
            .find(|pair| (pair[0].0, pair[0].2) == (pair[1].0, pair[1].2) && pair[0].1 != pair[1].1)
        {
            let [left, right] = [pair[0].3, pair[1].3];
            return Err(invalid(format!(
                "implementations {left} and {right} have the same normalized code but \
                 different normalized_code_sample values"
            )));
        }
        grouped.sort_unstable();
        let mut tables = MaskTables {
            groups: Vec::with_capacity(order.len()),
            intervals: Vec::new(),
            members: grouped
                .iter()
                .map(|(_, sample, digest, row)| {
                    let word = |at: usize| {
                        u32::from_le_bytes([
                            sample[at],
                            sample[at + 1],
                            sample[at + 2],
                            sample[at + 3],
                        ])
                    };
                    [word(0), word(4), *digest, *row]
                })
                .collect(),
        };
        let mut members = grouped.chunk_by(|left, right| left.0 == right.0);
        let mut first_member = 0;
        for (id, sampled) in order.into_iter().zip(sampled) {
            let mut key = words(keys.get(id));
            let size = key.next().unwrap_or_default();
            let first_interval = u32_len(tables.intervals.len(), "MASK_INTERVALS")?;
            while let (Some(start), Some(len)) = (key.next(), key.next()) {
                tables.intervals.push([start, len]);
            }
            let count = u32_len(members.next().map_or(0, <[_]>::len), "MASK_MEMBERS")?;
            tables.groups.push([
                size,
                first_interval,
                u32_len(tables.intervals.len(), "MASK_INTERVALS")? - first_interval,
                first_member,
                count,
                u32::from(sampled),
            ]);
            first_member += count;
        }
        Ok(tables)
    }

    /// One raw `PAYLOADS` block: `u32` end offsets with a leading zero, then
    /// the payload bytes (spec section 12).
    fn payload_block(&self, entities: &[u32]) -> Result<Vec<u8>, WriteError> {
        let mut raw = Vec::new();
        let mut end = 0_u32;
        put(&mut raw, &[end]);
        for id in entities {
            // A payload is at most 16 MiB and the first one that goes over
            // the target ends the block, so the sum fits.
            end += self.entities[*id as usize].payload_len;
            put(&mut raw, &[end]);
        }
        for id in entities {
            let entity = &self.entities[*id as usize];
            self.records.read(
                entity.line_offset + u64::from(entity.payload_offset),
                entity.payload_len as usize,
                &mut raw,
            )?;
        }
        Ok(raw)
    }

    fn record_block(&self, entities: &[u32]) -> Result<Vec<u8>, WriteError> {
        let mut raw = Vec::new();
        for id in entities {
            let entity = &self.entities[*id as usize];
            self.records
                .read(entity.line_offset, entity.line_len as usize, &mut raw)?;
            raw.push(b'\n');
        }
        Ok(raw)
    }

    /// A block table followed by the compressed blocks (spec section 5.6).
    fn compressed_blocks(
        &self,
        order: &[u32],
        header: usize,
        target: u32,
        cost: impl Fn(&Entity) -> usize,
        raw: impl Fn(&[u32]) -> Result<Vec<u8>, WriteError> + Sync,
    ) -> Result<Blocks, WriteError> {
        let costs = order.iter().map(|id| cost(&self.entities[*id as usize]));
        let ranges = block_ranges(costs, header, target as usize);
        let mut table = Vec::with_capacity(8 + 32 * ranges.len());
        table.extend_from_slice(&(ranges.len() as u64).to_le_bytes());
        let base = 8 + 32 * ranges.len() as u64;
        let mut blocks = Scratch::new(&self.space)?;
        for batch in ranges.chunks(BLOCK_BATCH) {
            let compressed = parallel(batch, |range| {
                let raw = raw(&order[range.clone()])?;
                if raw.len() > MAX_ITEM_BYTES {
                    return Err(invalid("a compressed block exceeds 16 MiB"));
                }
                Ok((raw.len(), compress(&raw)))
            });
            for (range, block) in batch.iter().zip(compressed) {
                let (raw_len, stored) = block?;
                let offset = base + blocks.append(&stored)?;
                table.extend_from_slice(&offset.to_le_bytes());
                put(
                    &mut table,
                    &[
                        u32_len(stored.len(), "compressed block")?,
                        u32_len(raw_len, "compressed block")?,
                        range.start as u32,
                        range.len() as u32,
                        0,
                        0,
                    ],
                );
            }
        }
        blocks.flush()?;
        Ok(Blocks {
            ranges,
            data: SegmentData::Blocks { table, blocks },
        })
    }

    /// `STRINGS`: the item count, the end offsets and the bytes.
    fn string_pool(&self, order: &[u32]) -> Vec<u8> {
        let mut data = Vec::new();
        data.extend_from_slice(&(order.len() as u64).to_le_bytes());
        let mut end = 0_u64;
        data.extend_from_slice(&end.to_le_bytes());
        for id in order {
            end += self.strings.get(*id).len() as u64;
            data.extend_from_slice(&end.to_le_bytes());
        }
        data.reserve_exact(end as usize);
        for id in order {
            data.extend_from_slice(self.strings.get(*id));
        }
        data
    }
}

struct MaskTables {
    groups: Vec<[u32; 6]>,
    intervals: Vec<[u32; 2]>,
    /// The sample in two words, the digest and the implementation.
    members: Vec<[u32; 4]>,
}

struct Blocks {
    /// Entities of each block.
    ranges: Vec<Range<usize>>,
    data: SegmentData,
}

/// Rows of an interned table in their final order.
struct SortedRows<const N: usize> {
    rows: Vec<[u32; N]>,
    /// Final row of each provisional id.
    ids: Vec<u32>,
}

impl<const N: usize> SortedRows<N> {
    fn new(pool: &Interner, resolve: impl Fn([u32; N]) -> [u32; N]) -> Self {
        let mut keyed: Vec<([u32; N], u32)> = (0..pool.len() as u32)
            .map(|id| (resolve(row(pool, id)), id))
            .collect();
        keyed.sort_unstable();
        let order: Vec<u32> = keyed.iter().map(|(_, id)| *id).collect();
        Self {
            rows: keyed.into_iter().map(|(row, _)| row).collect(),
            ids: inverse(&order),
        }
    }
}

/// `LISTS` under construction. Groups are added in layout order, so a list's
/// word offset depends only on lists of earlier stages.
struct Lists {
    words: Vec<u32>,
    /// Final `ListId` of each provisional id, by kind.
    ids: [Vec<u32>; 8],
}

impl Default for Lists {
    fn default() -> Self {
        Self {
            words: vec![0],
            ids: Default::default(),
        }
    }
}

impl Lists {
    fn add(
        &mut self,
        kind: ListKind,
        pools: &[Interner; 8],
        items: &[u32],
    ) -> Result<(), WriteError> {
        let pool = &pools[kind as usize];
        let mut order: Vec<u32> = (0..pool.len() as u32).collect();
        let resolved = |id: u32| words(pool.get(id)).map(|item| items[item as usize]);
        order.sort_unstable_by(|left, right| resolved(*left).cmp(resolved(*right)));
        let mut ids = vec![0; order.len()];
        for id in order {
            ids[id as usize] = u32_len(self.words.len(), "LISTS")?;
            self.words.push(resolved(id).len() as u32);
            self.words.extend(resolved(id));
        }
        u32_len(self.words.len(), "LISTS")?;
        self.ids[kind as usize] = ids;
        Ok(())
    }

    fn id(&self, kind: ListKind, list: u32) -> u32 {
        match list {
            NONE => NONE,
            EMPTY => 0,
            list => self.ids[kind as usize][list as usize],
        }
    }
}

/// Position of each id in `order`.
fn inverse(order: &[u32]) -> Vec<u32> {
    let mut positions = vec![NONE; order.len()];
    for (position, id) in order.iter().enumerate() {
        positions[*id as usize] = position as u32;
    }
    positions
}

/// The final id, keeping `NONE`.
fn map(ids: &[u32], id: u32) -> u32 {
    if id == NONE {
        NONE
    } else {
        ids[id as usize]
    }
}

fn row_bytes<const N: usize>(rows: &[[u32; N]], row_size: usize) -> Vec<u8> {
    let mut data = Vec::with_capacity(rows.len() * row_size);
    for row in rows {
        let start = data.len();
        put(&mut data, row);
        data.resize(start + row_size, 0);
    }
    data
}

/// Greedy blocks of consecutive items: a block takes the next item while its
/// raw length, `header` included, stays within `target`. An item that does
/// not fit in an empty block gets one of its own.
fn block_ranges(
    costs: impl Iterator<Item = usize>,
    header: usize,
    target: usize,
) -> Vec<Range<usize>> {
    let mut ranges: Vec<Range<usize>> = Vec::new();
    let mut raw_len = 0;
    for (index, cost) in costs.enumerate() {
        match ranges.last_mut() {
            Some(range) if raw_len + cost <= target => {
                range.end = index + 1;
                raw_len += cost;
            }
            _ => {
                ranges.push(index..index + 1);
                raw_len = header + cost;
            }
        }
    }
    ranges
}

/// Calls `miniz_oxide` directly rather than through `flate2`, whose backend a
/// downstream crate can switch by enabling another `flate2` feature.
fn compress(raw: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(raw, ZLIB_LEVEL)
}

/// `work` applied to every item, in item order.
fn parallel<T: Sync, R: Send>(items: &[T], work: impl Fn(&T) -> R + Sync) -> Vec<R> {
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(MAX_THREADS)
        .min(items.len());
    if threads <= 1 {
        return items.iter().map(work).collect();
    }
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(items.len()));
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(item) = items.get(index) else {
                    break;
                };
                let result = work(item);
                done.lock().expect("no worker panics").push((index, result));
            });
        }
    });
    let mut done = done.into_inner().expect("no worker panics");
    done.sort_unstable_by_key(|(index, _)| *index);
    done.into_iter().map(|(_, result)| result).collect()
}

fn meta(
    source: &ImageSource,
    shards: &[&ShardSource],
    options: &WriterOptions,
    counts: &Value,
) -> Result<Vec<u8>, WriteError> {
    let shards: Vec<Value> = shards
        .iter()
        .map(|shard| {
            json!({"dataset_id": shard.dataset_id, "manifest_sha256": shard.manifest_sha256})
        })
        .collect();
    let meta = json!({
        "schema": "fission-kb/fpk3-meta/1",
        "generation_id": source.generation_id,
        "source": {
            "generation_manifest_sha256": source.generation_manifest_sha256,
            "entity_index_sha256": source.entity_index_sha256,
            "alias_index_sha256": source.alias_index_sha256,
            "shards": shards,
        },
        "enums": enums_value(),
        // Index segments sort by name StrId, which is name order.
        "indexes": INDEXES.iter().map(|(name, key, value)| json!({"name": name, "key": key, "value": value})).collect::<Vec<_>>(),
        "writer": {
            "name": WRITER_NAME,
            "version": env!("CARGO_PKG_VERSION"),
            "compressor": {"name": "miniz_oxide", "version": COMPRESSOR_VERSION, "level": ZLIB_LEVEL, "strategy": "default"},
            "page_size": options.page_size,
            "payload_block_target": options.payload_block_target,
            "cold_block_target": options.cold_block_target,
        },
        "counts": counts,
    });
    let bytes = canonical_json(&meta)
        .map_err(crate::Error::from)?
        .into_bytes();
    if bytes.len() > MAX_META_BYTES {
        return Err(invalid("META exceeds 1 MiB"));
    }
    Ok(bytes)
}
