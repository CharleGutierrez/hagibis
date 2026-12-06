//! Zero-dependency RFC 8259 JSON parser for `wasm32-unknown-unknown`.

#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(f64),
    String(String),
    Array(Vec<JsonValue>),
    Object(Vec<(String, JsonValue)>),
}

impl JsonValue {
    pub fn parse(input: &str) -> Result<Self, &'static str> {
        let mut p = Parser {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        };
        p.skip_ws();
        let val = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err("trailing characters after JSON value");
        }
        Ok(val)
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            JsonValue::Object(entries) => entries.iter().rev().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn as_f64(&self) -> Option<f64> {
        match self {
            JsonValue::Number(n) if n.is_finite() => Some(*n),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        self.as_f64().and_then(|n| {
            if n >= 0.0 && n <= (u64::MAX as f64) {
                Some(n as u64)
            } else {
                None
            }
        })
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            JsonValue::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            JsonValue::Array(arr) => Some(arr.as_slice()),
            _ => None,
        }
    }

    pub fn as_object(&self) -> Option<&[(String, JsonValue)]> {
        match self {
            JsonValue::Object(obj) => Some(obj.as_slice()),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(JsonValue::as_str)
    }

    pub fn get_f64(&self, key: &str) -> Option<f64> {
        self.get(key).and_then(JsonValue::as_f64)
    }

    pub fn get_u64(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(JsonValue::as_u64)
    }

    pub fn get_bool(&self, key: &str) -> Option<bool> {
        self.get(key).and_then(JsonValue::as_bool)
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\n' | b'\r' | b'\t') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue, &'static str> {
        if self.depth >= 64 {
            return Err("JSON nesting depth exceeded");
        }
        self.skip_ws();
        let b = self.peek().ok_or("unexpected EOF")?;
        match b {
            b'n' => self.parse_null(),
            b't' | b'f' => self.parse_bool(),
            b'"' => self.parse_string().map(JsonValue::String),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err("unexpected token in JSON"),
        }
    }

    fn parse_null(&mut self) -> Result<JsonValue, &'static str> {
        if self.bytes[self.pos..].starts_with(b"null") {
            self.pos += 4;
            Ok(JsonValue::Null)
        } else {
            Err("invalid null literal")
        }
    }

    fn parse_bool(&mut self) -> Result<JsonValue, &'static str> {
        if self.bytes[self.pos..].starts_with(b"true") {
            self.pos += 4;
            Ok(JsonValue::Bool(true))
        } else if self.bytes[self.pos..].starts_with(b"false") {
            self.pos += 5;
            Ok(JsonValue::Bool(false))
        } else {
            Err("invalid boolean literal")
        }
    }

    fn parse_string(&mut self) -> Result<String, &'static str> {
        if self.peek() != Some(b'"') {
            return Err("expected opening quote");
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = self.peek().ok_or("unterminated string escape")?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\x08'),
                    b'f' => out.push('\x0c'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) == Some(b"\\u") {
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let combined = 0x10000
                                        + (((code as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                    if let Some(ch) = char::from_u32(combined) {
                                        out.push(ch);
                                        continue;
                                    }
                                }
                            }
                            out.push('\u{FFFD}');
                        } else if let Some(ch) = char::from_u32(code as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{FFFD}');
                        }
                    }
                    _ => return Err("invalid escape sequence"),
                }
            } else {
                let start = self.pos;
                while self.pos < self.bytes.len()
                    && self.bytes[self.pos] != b'"'
                    && self.bytes[self.pos] != b'\\'
                {
                    if self.bytes[self.pos] < 0x20 {
                        return Err("unescaped control character in string");
                    }
                    self.pos += 1;
                }
                let slice = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid utf-8 in string")?;
                out.push_str(slice);
            }
        }
        Err("unterminated string literal")
    }

    fn parse_hex4(&mut self) -> Result<u16, &'static str> {
        if self.pos + 4 > self.bytes.len() {
            return Err("incomplete unicode escape");
        }
        let hex_str = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| "invalid unicode escape")?;
        let val = u16::from_str_radix(hex_str, 16).map_err(|_| "invalid hex in unicode escape")?;
        self.pos += 4;
        Ok(val)
    }

    fn parse_number(&mut self) -> Result<JsonValue, &'static str> {
        let mut neg = false;
        if self.peek() == Some(b'-') {
            neg = true;
            self.pos += 1;
        }
        let mut mantissa: u64 = 0;
        let mut frac_digits: i32 = 0;
        let mut sig_digits: u32 = 0;

        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while let Some(b @ b'0'..=b'9') = self.peek() {
                    if sig_digits < 18 {
                        mantissa = mantissa * 10 + (b - b'0') as u64;
                        if mantissa > 0 {
                            sig_digits += 1;
                        }
                    } else {
                        frac_digits -= 1;
                    }
                    self.pos += 1;
                }
            }
            _ => return Err("invalid JSON number"),
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid decimal fraction");
            }
            while let Some(b @ b'0'..=b'9') = self.peek() {
                if sig_digits < 18 {
                    mantissa = mantissa * 10 + (b - b'0') as u64;
                    frac_digits += 1;
                    if mantissa > 0 {
                        sig_digits += 1;
                    }
                }
                self.pos += 1;
            }
        }
        let mut exp: i32 = 0;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            let mut exp_neg = false;
            if self.peek() == Some(b'+') {
                self.pos += 1;
            } else if self.peek() == Some(b'-') {
                exp_neg = true;
                self.pos += 1;
            }
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("invalid exponent");
            }
            while let Some(b @ b'0'..=b'9') = self.peek() {
                if exp < 10_000 {
                    exp = exp * 10 + (b - b'0') as i32;
                }
                self.pos += 1;
            }
            if exp_neg {
                exp = -exp;
            }
        }

        let total_exp = exp - frac_digits;
        let mut num = mantissa as f64;
        if total_exp > 0 {
            for _ in 0..total_exp.min(308) {
                num *= 10.0;
            }
        } else if total_exp < 0 {
            for _ in 0..(-total_exp).min(308) {
                num /= 10.0;
            }
        }
        if neg {
            num = -num;
        }
        if !num.is_finite() {
            return Err("non-finite number");
        }
        Ok(JsonValue::Number(num))
    }

    fn parse_array(&mut self) -> Result<JsonValue, &'static str> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Array(items));
                }
                _ => {
                    self.depth -= 1;
                    return Err("expected ',' or ']' in array");
                }
            }
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue, &'static str> {
        self.pos += 1;
        self.depth += 1;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonValue::Object(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                self.depth -= 1;
                return Err("expected ':' after object key");
            }
            self.pos += 1;
            let val = self.parse_value()?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonValue::Object(entries));
                }
                _ => {
                    self.depth -= 1;
                    return Err("expected ',' or '}' in object");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_json_parser_roundtrip() {
        let raw = r#"{"ok":true,"n":-42.5e1,"arr":[null,false,"hi\n\"x\"\u0041"]}"#;
        let v = JsonValue::parse(raw).expect("valid json");
        assert_eq!(v.get_bool("ok"), Some(true));
        assert_eq!(v.get_f64("n"), Some(-425.0));
        let arr = v.get("arr").and_then(JsonValue::as_array).unwrap();
        assert_eq!(arr[0], JsonValue::Null);
        assert_eq!(arr[1], JsonValue::Bool(false));
        assert_eq!(arr[2].as_str(), Some("hi\n\"x\"A"));
    }
}
