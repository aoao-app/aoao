//! Deterministic CBOR (RFC 8949 §4.2) for protocol structures.
//!
//! The decoder is strict: it rejects non-preferred argument encodings,
//! indefinite-length items, map keys not sorted bytewise by their encoded
//! form, duplicate keys, tags and floats. A structure that is not
//! deterministically encoded is rejected outright (protocol-00 §4.1), never
//! re-encoded and accepted.
//!
//! Unknown map keys are preserved, because signatures cover the structure as
//! received (protocol-00 §4.2, §4.3).

use std::fmt;

/// A CBOR data item.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Uint(u64),
    /// Negative integer; stores the CBOR argument n, where the value is -1-n.
    Nint(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    /// Map entries in the order decoded (strictly ascending by encoded key).
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// Input ended before the item was complete.
    Truncated,
    /// One item was decoded but bytes remain.
    TrailingBytes,
    /// Argument not encoded in its preferred (shortest) form.
    NonPreferred,
    /// Indefinite-length item; forbidden by §4.1.
    IndefiniteLength,
    /// Map keys not strictly ascending bytewise.
    MapKeyOrder,
    /// Two map keys with identical encoding.
    DuplicateKey,
    /// Tags and floats are not part of the protocol.
    UnsupportedType(&'static str),
    /// Invalid UTF-8 in a text string.
    InvalidUtf8,
    /// Nesting deeper than `MAX_DEPTH`.
    DepthLimit,
    /// Reserved additional-information value.
    Reserved(u8),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Truncated => write!(f, "truncated input"),
            Error::TrailingBytes => write!(f, "trailing bytes"),
            Error::NonPreferred => write!(f, "non-preferred argument encoding"),
            Error::IndefiniteLength => write!(f, "indefinite-length item"),
            Error::MapKeyOrder => write!(f, "map keys not in bytewise order"),
            Error::DuplicateKey => write!(f, "duplicate map key"),
            Error::UnsupportedType(t) => write!(f, "unsupported type: {t}"),
            Error::InvalidUtf8 => write!(f, "invalid utf-8"),
            Error::DepthLimit => write!(f, "depth limit"),
            Error::Reserved(v) => write!(f, "reserved additional info {v}"),
        }
    }
}

impl std::error::Error for Error {}

/// Maximum nesting depth accepted by the decoder.
pub const MAX_DEPTH: usize = 64;

/// Encode `value` deterministically into `out`.
///
/// Map keys are sorted by their encoded bytes; duplicate keys are an error.
pub fn encode(value: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    encode_inner(value, out)
}

/// Deterministic encoding of `value`.
pub fn to_bytes(value: &Value) -> Result<Vec<u8>, Error> {
    let mut out = Vec::new();
    encode(value, &mut out)?;
    Ok(out)
}

fn encode_inner(value: &Value, out: &mut Vec<u8>) -> Result<(), Error> {
    match value {
        Value::Uint(n) => write_head(0, *n, out),
        Value::Nint(n) => write_head(1, *n, out),
        Value::Bytes(b) => {
            write_head(2, b.len() as u64, out);
            out.extend_from_slice(b);
        }
        Value::Text(t) => {
            write_head(3, t.len() as u64, out);
            out.extend_from_slice(t.as_bytes());
        }
        Value::Array(items) => {
            write_head(4, items.len() as u64, out);
            for item in items {
                encode_inner(item, out)?;
            }
        }
        Value::Map(entries) => {
            let mut encoded: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(entries.len());
            for (k, v) in entries {
                let mut kb = Vec::new();
                encode_inner(k, &mut kb)?;
                let mut vb = Vec::new();
                encode_inner(v, &mut vb)?;
                encoded.push((kb, vb));
            }
            encoded.sort_by(|a, b| a.0.cmp(&b.0));
            for pair in encoded.windows(2) {
                if pair[0].0 == pair[1].0 {
                    return Err(Error::DuplicateKey);
                }
            }
            write_head(5, encoded.len() as u64, out);
            for (kb, vb) in encoded {
                out.extend_from_slice(&kb);
                out.extend_from_slice(&vb);
            }
        }
        Value::Bool(b) => out.push(if *b { 0xf5 } else { 0xf4 }),
        Value::Null => out.push(0xf6),
    }
    Ok(())
}

fn write_head(major: u8, arg: u64, out: &mut Vec<u8>) {
    let m = major << 5;
    if arg < 24 {
        out.push(m | arg as u8);
    } else if arg <= u8::MAX as u64 {
        out.push(m | 24);
        out.push(arg as u8);
    } else if arg <= u16::MAX as u64 {
        out.push(m | 25);
        out.extend_from_slice(&(arg as u16).to_be_bytes());
    } else if arg <= u32::MAX as u64 {
        out.push(m | 26);
        out.extend_from_slice(&(arg as u32).to_be_bytes());
    } else {
        out.push(m | 27);
        out.extend_from_slice(&arg.to_be_bytes());
    }
}

/// Decode exactly one item, rejecting trailing bytes.
pub fn decode(bytes: &[u8]) -> Result<Value, Error> {
    let mut d = Decoder { buf: bytes, pos: 0 };
    let v = d.item(0)?;
    if d.pos != bytes.len() {
        return Err(Error::TrailingBytes);
    }
    Ok(v)
}

struct Decoder<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Decoder<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let b = *self.buf.get(self.pos).ok_or(Error::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Truncated)?;
        let slice = self.buf.get(self.pos..end).ok_or(Error::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    /// Read the argument of a head byte, enforcing preferred serialization.
    fn arg(&mut self, ai: u8) -> Result<u64, Error> {
        match ai {
            0..=23 => Ok(ai as u64),
            24 => {
                let v = self.byte()? as u64;
                if v < 24 {
                    return Err(Error::NonPreferred);
                }
                Ok(v)
            }
            25 => {
                let b = self.take(2)?;
                let v = u16::from_be_bytes([b[0], b[1]]) as u64;
                if v <= u8::MAX as u64 {
                    return Err(Error::NonPreferred);
                }
                Ok(v)
            }
            26 => {
                let b = self.take(4)?;
                let v = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as u64;
                if v <= u16::MAX as u64 {
                    return Err(Error::NonPreferred);
                }
                Ok(v)
            }
            27 => {
                let b = self.take(8)?;
                let v = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
                if v <= u32::MAX as u64 {
                    return Err(Error::NonPreferred);
                }
                Ok(v)
            }
            28..=30 => Err(Error::Reserved(ai)),
            31 => Err(Error::IndefiniteLength),
            _ => unreachable!(),
        }
    }

    fn item(&mut self, depth: usize) -> Result<Value, Error> {
        if depth > MAX_DEPTH {
            return Err(Error::DepthLimit);
        }
        let head = self.byte()?;
        let major = head >> 5;
        let ai = head & 0x1f;
        match major {
            0 => Ok(Value::Uint(self.arg(ai)?)),
            1 => Ok(Value::Nint(self.arg(ai)?)),
            2 => {
                let len = self.arg(ai)?;
                Ok(Value::Bytes(self.take(usize_of(len)?)?.to_vec()))
            }
            3 => {
                let len = self.arg(ai)?;
                let raw = self.take(usize_of(len)?)?;
                let text = std::str::from_utf8(raw).map_err(|_| Error::InvalidUtf8)?;
                Ok(Value::Text(text.to_string()))
            }
            4 => {
                let len = self.arg(ai)?;
                let mut items = Vec::new();
                for _ in 0..len {
                    items.push(self.item(depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = self.arg(ai)?;
                let mut entries: Vec<(Value, Value)> = Vec::new();
                let mut prev: Option<(usize, usize)> = None;
                for _ in 0..len {
                    let kstart = self.pos;
                    let key = self.item(depth + 1)?;
                    let kend = self.pos;
                    if let Some((pstart, pend)) = prev {
                        let ordering = self.buf[pstart..pend].cmp(&self.buf[kstart..kend]);
                        match ordering {
                            std::cmp::Ordering::Less => {}
                            std::cmp::Ordering::Equal => return Err(Error::DuplicateKey),
                            std::cmp::Ordering::Greater => return Err(Error::MapKeyOrder),
                        }
                    }
                    prev = Some((kstart, kend));
                    let value = self.item(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(Value::Map(entries))
            }
            6 => Err(Error::UnsupportedType("tag")),
            7 => match ai {
                20 => Ok(Value::Bool(false)),
                21 => Ok(Value::Bool(true)),
                22 => Ok(Value::Null),
                25..=27 => Err(Error::UnsupportedType("float")),
                31 => Err(Error::IndefiniteLength),
                _ => Err(Error::UnsupportedType("simple value")),
            },
            _ => unreachable!(),
        }
    }
}

fn usize_of(v: u64) -> Result<usize, Error> {
    usize::try_from(v).map_err(|_| Error::Truncated)
}

impl Value {
    /// Look up an integer key in a map.
    pub fn get(&self, key: u64) -> Option<&Value> {
        match self {
            Value::Map(entries) => entries
                .iter()
                .find(|(k, _)| matches!(k, Value::Uint(n) if *n == key))
                .map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_uint(&self) -> Option<u64> {
        match self {
            Value::Uint(n) => Some(*n),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_map(&self) -> Option<&[(Value, Value)]> {
        match self {
            Value::Map(entries) => Some(entries),
            _ => None,
        }
    }

    /// Build an integer-keyed map.
    pub fn int_map(entries: Vec<(u64, Value)>) -> Value {
        Value::Map(
            entries
                .into_iter()
                .map(|(k, v)| (Value::Uint(k), v))
                .collect(),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn enc(v: &Value) -> String {
        to_bytes(v)
            .unwrap()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    #[test]
    fn integers_use_shortest_form() {
        assert_eq!(enc(&Value::Uint(0)), "00");
        assert_eq!(enc(&Value::Uint(23)), "17");
        assert_eq!(enc(&Value::Uint(24)), "1818");
        assert_eq!(enc(&Value::Uint(255)), "18ff");
        assert_eq!(enc(&Value::Uint(256)), "190100");
        assert_eq!(enc(&Value::Uint(65535)), "19ffff");
        assert_eq!(enc(&Value::Uint(65536)), "1a00010000");
        assert_eq!(enc(&Value::Nint(0)), "20"); // -1
        assert_eq!(enc(&Value::Nint(23)), "37"); // -24
        assert_eq!(enc(&Value::Nint(24)), "3818"); // -25
    }

    #[test]
    fn map_keys_are_sorted_regardless_of_insertion_order() {
        let a = Value::int_map(vec![(3, Value::Uint(1)), (0, Value::Uint(2))]);
        let b = Value::int_map(vec![(0, Value::Uint(2)), (3, Value::Uint(1))]);
        assert_eq!(to_bytes(&a).unwrap(), to_bytes(&b).unwrap());
        assert_eq!(enc(&a), "a200020301");
    }

    #[test]
    fn decoder_rejects_non_preferred_integers() {
        // 0 encoded with an extra byte.
        assert_eq!(decode(&hex("1800")), Err(Error::NonPreferred));
        // 23 encoded as uint16.
        assert_eq!(decode(&hex("190017")), Err(Error::NonPreferred));
        // length 1 encoded as uint8.
        assert_eq!(decode(&hex("580141")), Err(Error::NonPreferred));
    }

    #[test]
    fn decoder_rejects_unsorted_and_duplicate_keys() {
        // {1: 0, 0: 0}
        assert_eq!(decode(&hex("a201000000")), Err(Error::MapKeyOrder));
        assert_eq!(decode(&hex("a200000000")), Err(Error::DuplicateKey));
    }

    #[test]
    fn decoder_rejects_indefinite_and_floats_and_tags() {
        assert_eq!(decode(&hex("5f4101ff")), Err(Error::IndefiniteLength));
        assert_eq!(decode(&hex("f93e00")), Err(Error::UnsupportedType("float")));
        assert_eq!(decode(&hex("c001")), Err(Error::UnsupportedType("tag")));
    }

    #[test]
    fn decoder_rejects_trailing_bytes() {
        assert_eq!(decode(&hex("0000")), Err(Error::TrailingBytes));
    }

    #[test]
    fn roundtrip_preserves_unknown_keys() {
        // {0:1, 1:2, 2:3, 100:4}
        let raw = hex("a4000101020203186404");
        let v = decode(&raw).unwrap();
        assert_eq!(to_bytes(&v).unwrap(), raw);
    }

    #[test]
    fn depth_limit_stops_deep_nesting() {
        let mut raw = vec![0x81; MAX_DEPTH + 2];
        raw.push(0x00);
        assert_eq!(decode(&raw), Err(Error::DepthLimit));
    }
}
