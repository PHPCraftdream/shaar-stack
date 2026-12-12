//! Strict bounded JSON subset parser for the compiler-emitted catalog.

use std::collections::HashMap;

use super::reader::CatalogError;

pub(super) const MAX_DEPTH: usize = 16;
pub(super) const MAX_PROFILES: usize = 10_000;

#[derive(Clone, Debug)]
pub(super) enum Value {
    Null,
    Number(u64),
    String(String),
    Array(Vec<Value>),
    Object(HashMap<String, Value>),
}

pub(super) struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Parser<'a> {
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    pub(super) fn parse(mut self) -> Result<Value, CatalogError> {
        let value = self.value(0)?;
        self.space();
        if self.at != self.bytes.len() {
            return Err(CatalogError);
        }
        Ok(value)
    }

    fn value(&mut self, depth: usize) -> Result<Value, CatalogError> {
        self.space();
        if depth > MAX_DEPTH {
            return Err(CatalogError);
        }
        match self.peek().ok_or(CatalogError)? {
            b'{' if depth < MAX_DEPTH => self.object(depth + 1),
            b'[' if depth < MAX_DEPTH => self.array(depth + 1),
            b'{' | b'[' => Err(CatalogError),
            b'"' => self.string().map(Value::String),
            b'n' => {
                self.literal(b"null")?;
                Ok(Value::Null)
            }
            b'0'..=b'9' => self.number().map(Value::Number),
            _ => Err(CatalogError),
        }
    }

    fn object(&mut self, depth: usize) -> Result<Value, CatalogError> {
        self.expect(b'{')?;
        self.space();
        let mut fields = HashMap::new();
        if self.take(b'}') {
            return Ok(Value::Object(fields));
        }
        loop {
            self.space();
            let key = self.string()?;
            self.space();
            self.expect(b':')?;
            let value = self.value(depth)?;
            if fields.insert(key, value).is_some() {
                return Err(CatalogError);
            }
            self.space();
            if self.take(b'}') {
                return Ok(Value::Object(fields));
            }
            self.expect(b',')?;
        }
    }

    fn array(&mut self, depth: usize) -> Result<Value, CatalogError> {
        self.expect(b'[')?;
        self.space();
        let mut items = Vec::new();
        if self.take(b']') {
            return Ok(Value::Array(items));
        }
        loop {
            if items.len() == MAX_PROFILES {
                return Err(CatalogError);
            }
            items.push(self.value(depth)?);
            self.space();
            if self.take(b']') {
                return Ok(Value::Array(items));
            }
            self.expect(b',')?;
        }
    }

    fn string(&mut self) -> Result<String, CatalogError> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let byte = self.peek().ok_or(CatalogError)?;
            self.at += 1;
            match byte {
                b'"' => return Ok(out),
                b'\\' => self.escape(&mut out)?,
                0..=31 => return Err(CatalogError),
                32..=127 => out.push(char::from(byte)),
                _ => {
                    self.at -= 1;
                    let text =
                        std::str::from_utf8(&self.bytes[self.at..]).map_err(|_| CatalogError)?;
                    let ch = text.chars().next().ok_or(CatalogError)?;
                    out.push(ch);
                    self.at += ch.len_utf8();
                }
            }
        }
    }

    fn escape(&mut self, out: &mut String) -> Result<(), CatalogError> {
        let byte = self.next()?;
        match byte {
            b'"' => out.push('"'),
            b'\\' => out.push('\\'),
            b'/' => out.push('/'),
            b'b' => out.push('\u{0008}'),
            b'f' => out.push('\u{000c}'),
            b'n' => out.push('\n'),
            b'r' => out.push('\r'),
            b't' => out.push('\t'),
            b'u' => {
                let first = self.hex4()?;
                let scalar = if (0xd800..=0xdbff).contains(&first) {
                    if self.next()? != b'\\' || self.next()? != b'u' {
                        return Err(CatalogError);
                    }
                    let second = self.hex4()?;
                    if !(0xdc00..=0xdfff).contains(&second) {
                        return Err(CatalogError);
                    }
                    0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00)
                } else if (0xdc00..=0xdfff).contains(&first) {
                    return Err(CatalogError);
                } else {
                    first
                };
                out.push(char::from_u32(scalar).ok_or(CatalogError)?);
            }
            _ => return Err(CatalogError),
        }
        Ok(())
    }

    fn hex4(&mut self) -> Result<u32, CatalogError> {
        let mut value = 0;
        for _ in 0..4 {
            value = value * 16 + u32::from(hex(self.next()?).ok_or(CatalogError)?);
        }
        Ok(value)
    }

    fn number(&mut self) -> Result<u64, CatalogError> {
        let start = self.at;
        if self.take(b'0') {
            if self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                return Err(CatalogError);
            }
        } else {
            while self.peek().is_some_and(|byte| byte.is_ascii_digit()) {
                self.at += 1;
            }
        }
        std::str::from_utf8(&self.bytes[start..self.at])
            .map_err(|_| CatalogError)?
            .parse()
            .map_err(|_| CatalogError)
    }

    fn literal(&mut self, literal: &[u8]) -> Result<(), CatalogError> {
        for expected in literal {
            if self.next()? != *expected {
                return Err(CatalogError);
            }
        }
        Ok(())
    }

    fn expect(&mut self, expected: u8) -> Result<(), CatalogError> {
        if self.next()? == expected {
            Ok(())
        } else {
            Err(CatalogError)
        }
    }

    fn next(&mut self) -> Result<u8, CatalogError> {
        let byte = self.peek().ok_or(CatalogError)?;
        self.at += 1;
        Ok(byte)
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn take(&mut self, byte: u8) -> bool {
        if self.peek() == Some(byte) {
            self.at += 1;
            true
        } else {
            false
        }
    }

    fn space(&mut self) {
        while self
            .peek()
            .is_some_and(|byte| matches!(byte, b' ' | b'\n' | b'\r' | b'\t'))
        {
            self.at += 1;
        }
    }
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}
