//! Streaming RFC-4180-style CSV reader/writer matching Python's `csv` module
//! (`csv.reader` defaults and `csv.writer(..., quoting=QUOTE_MINIMAL)`).
//!
//! The reader is byte-oriented: the delimiter, quote and line terminators are all
//! ASCII, so multi-byte UTF-8 sequences pass through untouched and each finished
//! field is validated as UTF-8.

use std::io::{self, BufRead, Write};

/// Error raised while reading a CSV stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CsvError {
    /// A field was not valid UTF-8 (message style follows Python's UnicodeDecodeError).
    Utf8 {
        position: usize,
        byte: u8,
        reason: &'static str,
    },
}

impl std::fmt::Display for CsvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CsvError::Utf8 {
                position,
                byte,
                reason,
            } => write!(
                f,
                "'utf-8' codec can't decode byte 0x{:02x} in position {}: {}",
                byte, position, reason
            ),
        }
    }
}

impl std::error::Error for CsvError {}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvRecord {
    /// Physical line number (1-based) where the record ends — Python's `reader.line_num`.
    pub line_num: usize,
    /// Fields of the record; a blank line yields an empty `fields` vector.
    pub fields: Vec<String>,
}

struct ByteSource<R: BufRead> {
    reader: R,
    peeked: Option<u8>,
    eof: bool,
    /// Number of bytes handed out by `take`.
    taken: usize,
}

impl<R: BufRead> ByteSource<R> {
    fn new(reader: R) -> Self {
        ByteSource {
            reader,
            peeked: None,
            eof: false,
            taken: 0,
        }
    }

    fn refill(&mut self) {
        if self.peeked.is_some() || self.eof {
            return;
        }
        loop {
            match self.reader.fill_buf() {
                Ok(buf) => {
                    if buf.is_empty() {
                        self.eof = true;
                        return;
                    }
                    self.peeked = Some(buf[0]);
                    self.reader.consume(1);
                    return;
                }
                Err(ref e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    self.eof = true;
                    return;
                }
            }
        }
    }

    fn peek(&mut self) -> Option<u8> {
        self.refill();
        self.peeked
    }

    fn take(&mut self) -> Option<u8> {
        self.refill();
        let byte = self.peeked.take();
        if byte.is_some() {
            self.taken += 1;
        }
        byte
    }
}

/// Streaming CSV reader with Python `csv.reader` semantics.
pub struct CsvReader<R: BufRead> {
    src: ByteSource<R>,
    delimiter: u8,
    line_num: usize,
}

impl<R: BufRead> CsvReader<R> {
    pub fn new(reader: R, delimiter: u8) -> Self {
        CsvReader {
            src: ByteSource::new(reader),
            delimiter,
            line_num: 0,
        }
    }

    /// Physical line number of the record most recently returned.
    pub fn line_num(&self) -> usize {
        self.line_num
    }

    fn finish_field(bytes: Vec<u8>, start: usize) -> Result<String, CsvError> {
        match String::from_utf8(bytes) {
            Ok(text) => Ok(text),
            Err(err) => {
                let utf8 = err.utf8_error();
                let bad_index = utf8.valid_up_to();
                let bad = *err.as_bytes().get(bad_index).unwrap_or(&0);
                let reason = if utf8.error_len().is_none() {
                    "unexpected end of data"
                } else if bad < 0x80 || (0xc2..=0xf4).contains(&bad) {
                    "invalid continuation byte"
                } else {
                    "invalid start byte"
                };
                Err(CsvError::Utf8 {
                    position: start + bad_index,
                    byte: bad,
                    reason,
                })
            }
        }
    }

    fn is_newline_byte(b: u8) -> bool {
        b == b'\n' || b == b'\r'
    }

    /// Consume one line terminator at the current position (CRLF, LF or CR) and count it.
    fn consume_newline(&mut self) {
        if let Some(b) = self.src.take() {
            if b == b'\r' && self.src.peek() == Some(b'\n') {
                self.src.take();
            }
        }
        self.line_num += 1;
    }

    pub fn next_record(&mut self) -> Result<Option<CsvRecord>, CsvError> {
        let Some(first) = self.src.peek() else {
            return Ok(None);
        };
        let mut fields: Vec<String> = Vec::new();
        // A blank line yields an empty record (`[]`), not `[""]`.
        if Self::is_newline_byte(first) {
            self.consume_newline();
            return Ok(Some(CsvRecord {
                line_num: self.line_num,
                fields,
            }));
        }
        loop {
            let start = self.src.taken;
            let mut bytes: Vec<u8> = Vec::new();
            let mut end_record = false;
            if self.src.peek() == Some(b'"') {
                self.src.take();
                // Quoted field.
                loop {
                    match self.src.take() {
                        None => break,
                        Some(b'"') => {
                            if self.src.peek() == Some(b'"') {
                                self.src.take();
                                bytes.push(b'"');
                            } else {
                                break;
                            }
                        }
                        Some(b'\n') => {
                            self.line_num += 1;
                            bytes.push(b'\n');
                        }
                        Some(b'\r') => {
                            if self.src.peek() == Some(b'\n') {
                                self.src.take();
                                bytes.push(b'\r');
                                bytes.push(b'\n');
                            } else {
                                bytes.push(b'\r');
                            }
                            self.line_num += 1;
                        }
                        Some(c) => bytes.push(c),
                    }
                }
                // Non-strict tail after the closing quote: literal characters until
                // the delimiter or line terminator.
                loop {
                    match self.src.peek() {
                        None => {
                            end_record = true;
                            break;
                        }
                        Some(c) if c == self.delimiter => {
                            self.src.take();
                            break;
                        }
                        Some(b'\n') | Some(b'\r') => {
                            self.consume_newline();
                            end_record = true;
                            break;
                        }
                        Some(_) => {
                            bytes.push(self.src.take().unwrap());
                        }
                    }
                }
            } else {
                // Unquoted field: quotes are literal.
                loop {
                    match self.src.peek() {
                        None => {
                            end_record = true;
                            break;
                        }
                        Some(c) if c == self.delimiter => {
                            self.src.take();
                            break;
                        }
                        Some(b'\n') | Some(b'\r') => {
                            self.consume_newline();
                            end_record = true;
                            break;
                        }
                        Some(_) => {
                            bytes.push(self.src.take().unwrap());
                        }
                    }
                }
            }
            fields.push(Self::finish_field(bytes, start)?);
            if end_record {
                break;
            }
        }
        Ok(Some(CsvRecord {
            line_num: self.line_num,
            fields,
        }))
    }
}

/// Encode one CSV record with Python `csv.writer(..., quoting=QUOTE_MINIMAL)` rules.
/// The output bytes are appended to `out` (which is cleared first).
pub fn encode_record(fields: &[String], delimiter: u8, lineterminator: &str, out: &mut Vec<u8>) {
    out.clear();
    let single_empty = fields.len() == 1 && fields[0].is_empty();
    for (i, field) in fields.iter().enumerate() {
        if i > 0 {
            out.push(delimiter);
        }
        let needs_quote = single_empty
            || field
                .bytes()
                .any(|b| b == delimiter || b == b'"' || b == b'\r' || b == b'\n');
        if needs_quote {
            out.push(b'"');
            for b in field.bytes() {
                if b == b'"' {
                    out.push(b'"');
                }
                out.push(b);
            }
            out.push(b'"');
        } else {
            out.extend_from_slice(field.as_bytes());
        }
    }
    out.extend_from_slice(lineterminator.as_bytes());
}

/// Write one CSV record to `writer`.
pub fn write_record<W: Write>(
    writer: &mut W,
    fields: &[String],
    delimiter: u8,
    lineterminator: &str,
    scratch: &mut Vec<u8>,
) -> io::Result<()> {
    encode_record(fields, delimiter, lineterminator, scratch);
    writer.write_all(scratch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn parse(text: &str, delim: u8) -> Vec<(usize, Vec<String>)> {
        let mut reader = CsvReader::new(Cursor::new(text.as_bytes()), delim);
        let mut out = Vec::new();
        while let Some(rec) = reader.next_record().unwrap() {
            out.push((rec.line_num, rec.fields));
        }
        out
    }

    #[test]
    fn basic_and_blank_lines() {
        assert_eq!(
            parse("a,b\n1,2\n", b','),
            vec![
                (1, vec!["a".to_string(), "b".to_string()]),
                (2, vec!["1".to_string(), "2".to_string()])
            ]
        );
        let rows = parse("a,b\n\n1,2\n\n\n3,4\n", b',');
        assert_eq!(rows.len(), 6);
        assert_eq!(rows[1], (2, vec![]));
        assert_eq!(rows[2], (3, vec!["1".to_string(), "2".to_string()]));
        assert_eq!(rows[3], (4, vec![]));
        assert_eq!(rows[4], (5, vec![]));
        assert_eq!(rows[5], (6, vec!["3".to_string(), "4".to_string()]));
    }

    #[test]
    fn crlf_and_cr_line_endings() {
        assert_eq!(
            parse("a,b\r\n1,2\r\n", b','),
            vec![
                (1, vec!["a".to_string(), "b".to_string()]),
                (2, vec!["1".to_string(), "2".to_string()])
            ]
        );
        assert_eq!(
            parse("a,b\r1,2\r", b','),
            vec![
                (1, vec!["a".to_string(), "b".to_string()]),
                (2, vec!["1".to_string(), "2".to_string()])
            ]
        );
    }

    #[test]
    fn quoting_and_multiline() {
        assert_eq!(
            parse("a,b\n1,\"x\ny\"\n2,z\n", b','),
            vec![
                (1, vec!["a".to_string(), "b".to_string()]),
                (3, vec!["1".to_string(), "x\ny".to_string()]),
                (4, vec!["2".to_string(), "z".to_string()])
            ]
        );
        assert_eq!(
            parse("a,b\r\n1,\"x\r\ny\"\r\n2,z\r\n", b','),
            vec![
                (1, vec!["a".to_string(), "b".to_string()]),
                (3, vec!["1".to_string(), "x\r\ny".to_string()]),
                (4, vec!["2".to_string(), "z".to_string()])
            ]
        );
        assert_eq!(
            parse("a,b\n1,\"ab\"cd\n", b',')[1].1,
            vec!["1".to_string(), "abcd".to_string()]
        );
        assert_eq!(
            parse("a,b\n1,a\"b\n", b',')[1].1,
            vec!["1".to_string(), "a\"b".to_string()]
        );
        assert_eq!(
            parse("a,b\n1,\"\"\n2,\n", b',')[1].1,
            vec!["1".to_string(), "".to_string()]
        );
        assert_eq!(
            parse("a,b\n1,\"\"\"x\"\"\"\n", b',')[1].1,
            vec!["1".to_string(), "\"x\"".to_string()]
        );
        assert_eq!(
            parse("a,b\n1, \"x\",y\n", b',')[1].1,
            vec!["1".to_string(), " \"x\"".to_string(), "y".to_string()]
        );
        assert_eq!(
            parse("a,b\n\"a\" \"b\",c\n", b',')[1].1,
            vec!["a \"b\"".to_string(), "c".to_string()]
        );
        assert_eq!(
            parse("a,b\n1,\"abc\n", b',')[1].1,
            vec!["1".to_string(), "abc\n".to_string()]
        );
    }

    #[test]
    fn no_trailing_newline_and_empty() {
        assert_eq!(parse("a,b\n1,2", b',').len(), 2);
        assert_eq!(parse("a,b", b',').len(), 1);
        assert!(parse("", b',').is_empty());
        assert_eq!(
            parse("a\n\n", b','),
            vec![(1, vec!["a".to_string()]), (2, vec![])]
        );
        assert_eq!(parse("a,b\n  \n1,2\n", b',')[1].1, vec!["  ".to_string()]);
    }

    #[test]
    fn tsv_delimiter() {
        assert_eq!(
            parse("id\temail\n1\ta@b.com\n", b'\t')[1].1,
            vec!["1".to_string(), "a@b.com".to_string()]
        );
    }

    #[test]
    fn invalid_utf8_is_reported() {
        let mut reader = CsvReader::new(
            Cursor::new(b"id,email\n1,\xff\xfe@bad.com\n".to_vec()),
            b',',
        );
        reader.next_record().unwrap();
        let err = reader.next_record().unwrap_err();
        match err {
            CsvError::Utf8 { position, byte, .. } => {
                assert_eq!(byte, 0xff);
                assert_eq!(position, 11);
            }
        }
    }

    #[test]
    fn writer_quotes_like_python() {
        let rec = |fields: &[&str], delim: u8, lt: &str| -> String {
            let owned: Vec<String> = fields.iter().map(|s| s.to_string()).collect();
            let mut out = Vec::new();
            encode_record(&owned, delim, lt, &mut out);
            String::from_utf8(out).unwrap()
        };
        assert_eq!(rec(&["a", "b"], b',', "\n"), "a,b\n");
        assert_eq!(rec(&["1", "a,b"], b',', "\n"), "1,\"a,b\"\n");
        assert_eq!(rec(&["2", "a\"b"], b',', "\n"), "2,\"a\"\"b\"\n");
        assert_eq!(rec(&["3", "a\nb"], b',', "\n"), "3,\"a\nb\"\n");
        assert_eq!(rec(&["4", "a\rb"], b',', "\n"), "4,\"a\rb\"\n");
        assert_eq!(rec(&["5", " a "], b',', "\n"), "5, a \n");
        assert_eq!(rec(&[""], b',', "\n"), "\"\"\n");
        assert_eq!(rec(&[""], b',', "\r\n"), "\"\"\r\n");
        assert_eq!(rec(&["", ""], b',', "\n"), ",\n");
        assert_eq!(
            rec(&["a\tb", "c", "d\ne"], b'\t', "\n"),
            "\"a\tb\"\tc\t\"d\ne\"\n"
        );
    }
}
