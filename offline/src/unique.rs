use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt;
// Reject duplicate JSON keys before serde_json's map representation could hide one.
pub(crate) struct Unique(pub Value);
impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(Tree)
    }
}
struct Tree;
impl<'de> Visitor<'de> for Tree {
    type Value = Unique;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("one JSON document")
    }
    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Unique, M::Error> {
        let mut result = serde_json::Map::new();
        while let Some(k) = map.next_key::<String>()? {
            if result.contains_key(&k) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            result.insert(k, map.next_value::<Unique>()?.0);
        }
        Ok(Unique(Value::Object(result)))
    }
    fn visit_seq<S: SeqAccess<'de>>(self, mut seq: S) -> Result<Unique, S::Error> {
        let mut a = Vec::new();
        while let Some(v) = seq.next_element::<Unique>()? {
            a.push(v.0)
        }
        Ok(Unique(Value::Array(a)))
    }
    fn visit_unit<E>(self) -> Result<Unique, E> {
        Ok(Unique(Value::Null))
    }
    fn visit_bool<E>(self, b: bool) -> Result<Unique, E> {
        Ok(Unique(b.into()))
    }
    fn visit_str<E>(self, s: &str) -> Result<Unique, E> {
        Ok(Unique(s.into()))
    }
    fn visit_u64<E>(self, x: u64) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_i64<E>(self, x: i64) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
    fn visit_f64<E>(self, x: f64) -> Result<Unique, E> {
        Ok(Unique(x.into()))
    }
}
