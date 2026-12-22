//! JSON objects rebuilt from hot rows, and payload parsing.
//!
//! Applicability and trust scopes are few and shared by many entities, so
//! the resolver builds their JSON once, runs it through the same validation
//! as a canonical record, and keeps the result. Everything else is read
//! field by field from the rows.
//!
//! Absent and empty lists stay distinct: a `NONE` list leaves its key out.

use serde_json::{Map, Value};

use crate::canonical::parse_strict_json;
use crate::fpk3::deep::Fpk3Error;

use super::tables::present;
use super::Fpk3Reader;

type Result<T> = std::result::Result<T, Fpk3Error>;

impl Fpk3Reader {
    fn strings(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.string(id).map(Value::String))
            .collect()
    }

    fn entity_ids(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.entity_id(id).map(Value::String))
            .collect()
    }

    fn target_object(&self, index: u32) -> Result<Value> {
        let (strings, pointer_width) = self.target(index)?;
        let names = [
            "architecture",
            "os",
            "binary_format",
            "abi_ref",
            "data_model",
            "endianness",
        ];
        let mut object = Map::new();
        for (name, id) in names.into_iter().zip(strings) {
            object.insert(name.to_owned(), Value::String(self.string(id)?));
        }
        object.insert("pointer_width".to_owned(), Value::from(pointer_width));
        Ok(Value::Object(object))
    }

    fn targets(&self, list: u32) -> Result<Value> {
        self.list(list)?
            .into_iter()
            .map(|id| self.target_object(id))
            .collect()
    }

    /// Insert a list field of an `APPLICABILITY` or `TRUST_SCOPES` row,
    /// where `NONE` means the key is absent.
    fn insert_constraint(
        &self,
        object: &mut Map<String, Value>,
        key: &str,
        list: u32,
        build: impl Fn(&Self, u32) -> Result<Value>,
    ) -> Result<()> {
        if let Some(list) = present(list) {
            object.insert(key.to_owned(), build(self, list)?);
        }
        Ok(())
    }

    /// `[languages, targets, build_refs, conditions]` list ids as an object.
    pub(crate) fn scope_object(
        &self,
        [languages, targets, build_refs, conditions]: [u32; 4],
    ) -> Result<Value> {
        let mut object = Map::new();
        self.insert_constraint(&mut object, "languages", languages, Self::strings)?;
        self.insert_constraint(&mut object, "targets", targets, Self::targets)?;
        self.insert_constraint(&mut object, "build_refs", build_refs, Self::entity_ids)?;
        self.insert_constraint(&mut object, "conditions", conditions, Self::strings)?;
        Ok(Value::Object(object))
    }

    /// The payload of entity `index`, parsed; `None` when it has none.
    pub(crate) fn payload_value(&self, index: u32) -> Result<Option<Value>> {
        let payload = self.payload(index)?;
        if payload.is_empty() {
            return Ok(None);
        }
        // The JSONL backend's parser, so numbers and strings come back as
        // identical `Value`s. The bytes being in canonical form is checked
        // when the image is built, not on every read.
        parse_strict_json(&payload)
            .map(Some)
            .map_err(|error| Fpk3Error::InvalidValue {
                segment: "PAYLOADS",
                row: u64::from(index),
                field: "payload",
                detail: error.to_string(),
            })
    }
}
