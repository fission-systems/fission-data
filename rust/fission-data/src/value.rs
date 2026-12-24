//! A dynamically typed document value shared by the TOML and JSON inputs.
//!
//! The rules compare, sort, hash and print values whose types are only as good
//! as the file they came from. Each operation here either has one defined
//! result or fails with [`Kind::Type`](crate::error::Kind::Type); nothing is
//! coerced silently.

use std::cmp::Ordering;

use indexmap::IndexMap;

use crate::error::{Error, Result};
use crate::repr::{repr_float, repr_str};

/// A table. Keys keep their document order, which messages show.
pub type Map = IndexMap<String, Value>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Date {
    pub year: u16,
    pub month: u8,
    pub day: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Time {
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub microsecond: u32,
}

/// A TOML date, time or date-time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DateTime {
    pub date: Option<Date>,
    pub time: Option<Time>,
    /// Offset from UTC in minutes.
    pub offset: Option<i16>,
}

#[derive(Debug, Clone, Default)]
pub enum Value {
    #[default]
    None,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    List(Vec<Value>),
    Dict(Map),
    DateTime(DateTime),
}

/// The identity of a hashable value: `1`, `1.0` and `true` are one key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    None,
    Int(i128),
    Float(u64),
    Str(String),
    DateTime(String),
}

static NONE: Value = Value::None;

fn float_as_int(value: f64) -> Option<i128> {
    (value.fract() == 0.0 && value.abs() < 1.7e38).then_some(value as i128)
}

enum Number {
    Int(i128),
    Float(f64),
}

impl Value {
    pub fn str(text: impl Into<String>) -> Self {
        Self::Str(text.into())
    }

    /// A table from literal keys.
    pub fn table<const N: usize>(entries: [(&str, Value); N]) -> Self {
        Self::Dict(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value))
                .collect(),
        )
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Self::None => "NoneType",
            Self::Bool(_) => "bool",
            Self::Int(_) => "int",
            Self::Float(_) => "float",
            Self::Str(_) => "str",
            Self::List(_) => "list",
            Self::Dict(_) => "dict",
            Self::DateTime(value) => match (value.date, value.time) {
                (Some(_), Some(_)) => "datetime",
                (Some(_), None) => "date",
                _ => "time",
            },
        }
    }

    fn wrong(&self, expected: &str) -> Error {
        Error::type_error(format!("expected {expected}, got {}", self.type_name()))
    }

    pub fn as_str(&self) -> Result<&str> {
        match self {
            Self::Str(text) => Ok(text),
            _ => Err(self.wrong("a string")),
        }
    }

    pub fn as_map(&self) -> Result<&Map> {
        match self {
            Self::Dict(map) => Ok(map),
            _ => Err(self.wrong("a table")),
        }
    }

    pub fn as_map_mut(&mut self) -> Result<&mut Map> {
        match self {
            Self::Dict(map) => Ok(map),
            _ => Err(self.wrong("a table")),
        }
    }

    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// The entry of a table, or `None` when the key is absent.
    pub fn entry(&self, key: &str) -> Result<Option<&Value>> {
        Ok(self.as_map()?.get(key))
    }

    /// The entry of a table; an absent key reads as [`Value::None`].
    pub fn get(&self, key: &str) -> Result<&Value> {
        Ok(self.entry(key)?.unwrap_or(&NONE))
    }

    /// The entry of a table that must be there.
    pub fn at(&self, key: &str) -> Result<&Value> {
        self.entry(key)?.ok_or_else(|| Error::key(key))
    }

    /// Whether `item` is in this value: an element of a list, a key of a table
    /// or a substring of a string.
    pub fn contains(&self, item: &Value) -> Result<bool> {
        Ok(match self {
            Self::List(items) => items.contains(item),
            Self::Dict(map) => {
                item.key()?;
                item.as_str().is_ok_and(|key| map.contains_key(key))
            }
            Self::Str(text) => text.contains(item.as_str()?),
            _ => return Err(self.wrong("a container")),
        })
    }

    /// Whether [`contains`](Self::contains) holds for the string `key`.
    pub fn has(&self, key: &str) -> Result<bool> {
        self.contains(&Value::str(key))
    }

    /// The elements of a list, the characters of a string or the keys of a table.
    pub fn items(&self) -> Result<Vec<Value>> {
        match self {
            Self::List(items) => Ok(items.clone()),
            Self::Str(text) => Ok(text.chars().map(Value::str).collect()),
            Self::Dict(map) => Ok(map.keys().map(Value::str).collect()),
            _ => Err(self.wrong("a list")),
        }
    }

    /// The elements of the list stored under `key`; none when the key is absent.
    pub fn items_of(&self, key: &str) -> Result<Vec<Value>> {
        self.entry(key)?.map_or(Ok(Vec::new()), Value::items)
    }

    pub fn length(&self) -> Result<usize> {
        match self {
            Self::List(items) => Ok(items.len()),
            Self::Str(text) => Ok(text.chars().count()),
            Self::Dict(map) => Ok(map.len()),
            _ => Err(self.wrong("a sized value")),
        }
    }

    pub fn truthy(&self) -> bool {
        match self {
            Self::None => false,
            Self::Bool(value) => *value,
            Self::Int(value) => *value != 0,
            Self::Float(value) => *value != 0.0,
            Self::Str(text) => !text.is_empty(),
            Self::List(items) => !items.is_empty(),
            Self::Dict(map) => !map.is_empty(),
            Self::DateTime(_) => true,
        }
    }

    pub fn key(&self) -> Result<Key> {
        Ok(match self {
            Self::None => Key::None,
            Self::Bool(value) => Key::Int(i128::from(*value)),
            Self::Int(value) => Key::Int(*value),
            Self::Float(value) => {
                float_as_int(*value).map_or(Key::Float(value.to_bits()), Key::Int)
            }
            Self::Str(text) => Key::Str(text.clone()),
            Self::DateTime(_) => Key::DateTime(self.repr()),
            Self::List(_) | Self::Dict(_) => return Err(self.wrong("a hashable value")),
        })
    }

    fn number(&self) -> Option<Number> {
        match self {
            Self::Bool(value) => Some(Number::Int(i128::from(*value))),
            Self::Int(value) => Some(Number::Int(*value)),
            Self::Float(value) => Some(Number::Float(*value)),
            _ => None,
        }
    }

    /// Ordering comparison: numbers with numbers, strings with strings, lists
    /// element by element. `None` when the values are unordered (NaN).
    pub fn compare(&self, other: &Value) -> Result<Option<Ordering>> {
        if let (Some(a), Some(b)) = (self.number(), other.number()) {
            return Ok(match (a, b) {
                (Number::Int(a), Number::Int(b)) => Some(a.cmp(&b)),
                (Number::Float(a), Number::Float(b)) => a.partial_cmp(&b),
                (Number::Int(a), Number::Float(b)) => (a as f64).partial_cmp(&b),
                (Number::Float(a), Number::Int(b)) => a.partial_cmp(&(b as f64)),
            });
        }
        match (self, other) {
            (Self::Str(a), Self::Str(b)) => Ok(Some(a.cmp(b))),
            (Self::List(a), Self::List(b)) => {
                for (x, y) in a.iter().zip(b) {
                    if x != y {
                        return x.compare(y);
                    }
                }
                Ok(Some(a.len().cmp(&b.len())))
            }
            _ => Err(Error::type_error(format!(
                "cannot order {} and {}",
                self.type_name(),
                other.type_name()
            ))),
        }
    }

    pub fn lt(&self, other: &Value) -> Result<bool> {
        Ok(self.compare(other)? == Some(Ordering::Less))
    }

    pub fn gt(&self, other: &Value) -> Result<bool> {
        Ok(self.compare(other)? == Some(Ordering::Greater))
    }

    pub fn add(&self, other: &Value) -> Result<Value> {
        if let (Some(a), Some(b)) = (self.number(), other.number()) {
            return Ok(match (a, b) {
                (Number::Int(a), Number::Int(b)) => Self::Int(a.saturating_add(b)),
                (Number::Float(a), Number::Float(b)) => Self::Float(a + b),
                (Number::Int(a), Number::Float(b)) => Self::Float(a as f64 + b),
                (Number::Float(a), Number::Int(b)) => Self::Float(a + b as f64),
            });
        }
        match (self, other) {
            (Self::Str(a), Self::Str(b)) => Ok(Self::str(format!("{a}{b}"))),
            (Self::List(a), Self::List(b)) => Ok(Self::List([a.clone(), b.clone()].concat())),
            _ => Err(Error::type_error(format!(
                "cannot add {} and {}",
                self.type_name(),
                other.type_name()
            ))),
        }
    }

    /// The source-like spelling used in messages.
    pub fn repr(&self) -> String {
        match self {
            Self::None => "None".to_owned(),
            Self::Bool(true) => "True".to_owned(),
            Self::Bool(false) => "False".to_owned(),
            Self::Int(value) => value.to_string(),
            Self::Float(value) => repr_float(*value),
            Self::Str(text) => repr_str(text),
            Self::List(items) => repr_list(items),
            Self::Dict(map) => {
                let entries: Vec<String> = map
                    .iter()
                    .map(|(key, value)| format!("{}: {}", repr_str(key), value.repr()))
                    .collect();
                format!("{{{}}}", entries.join(", "))
            }
            Self::DateTime(value) => repr_datetime(*value),
        }
    }
}

/// Plain interpolation: strings unquoted, dates in ISO form.
impl std::fmt::Display for Value {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Str(text) => formatter.write_str(text),
            Self::DateTime(value) => formatter.write_str(&iso_datetime(*value)),
            _ => formatter.write_str(&self.repr()),
        }
    }
}

/// Deep equality; numbers compare by value across `int`, `float` and `bool`.
impl PartialEq for Value {
    fn eq(&self, other: &Value) -> bool {
        if let (Some(a), Some(b)) = (self.number(), other.number()) {
            return match (a, b) {
                (Number::Int(a), Number::Int(b)) => a == b,
                (Number::Float(a), Number::Float(b)) => a == b,
                (Number::Int(a), Number::Float(b)) | (Number::Float(b), Number::Int(a)) => {
                    float_as_int(b) == Some(a)
                }
            };
        }
        match (self, other) {
            (Self::None, Self::None) => true,
            (Self::Str(a), Self::Str(b)) => a == b,
            (Self::List(a), Self::List(b)) => a == b,
            (Self::Dict(a), Self::Dict(b)) => a == b,
            (Self::DateTime(a), Self::DateTime(b)) => a == b,
            _ => false,
        }
    }
}

pub fn repr_list(items: &[Value]) -> String {
    let items: Vec<String> = items.iter().map(Value::repr).collect();
    format!("[{}]", items.join(", "))
}

pub fn repr_tuple(items: &[&Value]) -> String {
    let items: Vec<String> = items.iter().map(|item| item.repr()).collect();
    match items.as_slice() {
        [one] => format!("({one},)"),
        _ => format!("({})", items.join(", ")),
    }
}

/// Sorts numbers or strings; other mixtures of two or more values have no order.
pub fn sorted(mut items: Vec<Value>) -> Result<Vec<Value>> {
    if items.len() > 1 {
        let numbers = items.iter().all(|item| item.number().is_some());
        let strings = items.iter().all(|item| matches!(item, Value::Str(_)));
        if !numbers && !strings {
            return Err(Error::type_error("cannot sort values of mixed types"));
        }
        items.sort_by(|a, b| a.compare(b).ok().flatten().unwrap_or(Ordering::Equal));
    }
    Ok(items)
}

/// The distinct values, in first-seen order.
pub fn distinct(items: Vec<Value>) -> Result<IndexMap<Key, Value>> {
    let mut set = IndexMap::new();
    for item in items {
        set.entry(item.key()?).or_insert(item);
    }
    Ok(set)
}

/// Whether `items` is already sorted and free of duplicates.
pub fn is_sorted_unique(items: &Value) -> Result<bool> {
    let unique = sorted(distinct(items.items()?)?.into_values().collect())?;
    Ok(*items == Value::List(unique))
}

fn offset_parts(offset: i16) -> (char, i16, i16) {
    let sign = if offset < 0 { '-' } else { '+' };
    (sign, offset.abs() / 60, offset.abs() % 60)
}

fn iso_time(time: Time) -> String {
    let mut out = format!("{:02}:{:02}:{:02}", time.hour, time.minute, time.second);
    if time.microsecond != 0 {
        out.push_str(&format!(".{:06}", time.microsecond));
    }
    out
}

fn iso_datetime(value: DateTime) -> String {
    let date = value
        .date
        .map(|date| format!("{:04}-{:02}-{:02}", date.year, date.month, date.day));
    let mut time = value.time.map(iso_time);
    if let (Some(time), Some(offset)) = (&mut time, value.offset) {
        let (sign, hours, minutes) = offset_parts(offset);
        time.push_str(&format!("{sign}{hours:02}:{minutes:02}"));
    }
    match (date, time) {
        (Some(date), Some(time)) => format!("{date} {time}"),
        (date, time) => date.or(time).unwrap_or_default(),
    }
}

fn repr_datetime(value: DateTime) -> String {
    let date = value
        .date
        .map(|date| format!("{}, {}, {}", date.year, date.month, date.day));
    let time = value.time.map(|time| {
        let mut out = format!("{}, {}", time.hour, time.minute);
        if time.microsecond != 0 {
            out.push_str(&format!(", {}, {}", time.second, time.microsecond));
        } else if time.second != 0 {
            out.push_str(&format!(", {}", time.second));
        }
        out
    });
    match (date, time) {
        (Some(date), Some(time)) => {
            let zone = match value.offset {
                None => String::new(),
                Some(0) => ", tzinfo=datetime.timezone.utc".to_owned(),
                Some(minutes) => {
                    let seconds = i32::from(minutes) * 60;
                    let delta = if seconds < 0 {
                        format!("days=-1, seconds={}", 86_400 + seconds)
                    } else {
                        format!("seconds={seconds}")
                    };
                    format!(", tzinfo=datetime.timezone(datetime.timedelta({delta}))")
                }
            };
            format!("datetime.datetime({date}, {time}{zone})")
        }
        (Some(date), None) => format!("datetime.date({date})"),
        (None, time) => format!("datetime.time({})", time.unwrap_or_default()),
    }
}
