// Copied verbatim from coraza/src/operators/pattern.rs lines 107-430 at 90cbc81 (experiment only).
/// Stand-in for the crate-private `coraza::utils::x2c`: two hex digits to a byte.
fn x2c(input: &[u8]) -> Option<u8> {
    u8::from_str_radix(std::str::from_utf8(input).ok()?, 16).ok()
}
/// Rewrite Go's ASCII-only Perl classes as Unicode-disabled inline groups.
///
/// Go defines `\b`, `\B`, `\w`, `\W`, `\d`, `\D`, `\s` and `\S` in terms of
/// ASCII. Escaped literals such as `\\w` and `\b` inside a character class
/// (a backspace there) are left alone.
pub fn ascii_perl_classes(pattern: &str) -> std::borrow::Cow<'_, str> {
    let mut result = String::with_capacity(pattern.len());
    let mut changed = false;
    let mut offset = 0;

    while let Some(rest) = pattern.get(offset..) {
        let Some(character) = rest.chars().next() else {
            break;
        };
        let length = character.len_utf8();

        if character == '['
            && let Some(end) = class_end(pattern, offset)
        {
            let class = pattern.get(offset..end).unwrap_or_default();
            if let Some(rewritten) = rewrite_class(class) {
                result.push_str(&rewritten);
                changed = true;
            } else {
                result.push_str(class);
            }
            offset = end;
            continue;
        }

        if character == '\\' {
            if let Some(escaped) = rest.get(length..).and_then(|tail| tail.chars().next()) {
                let escaped_length = escaped.len_utf8();
                match escaped {
                    '<' => result.push_str(r"\x3c"),
                    '>' => result.push_str(r"\x3e"),
                    'b' | 'B' => {
                        result.push_str("(?-u:\\");
                        result.push(escaped);
                        result.push(')');
                    },
                    // A class, not `(?-u:\w)`: under `(?i)` Go folds the ASCII
                    // word class to `ſ` and Kelvin sign, as the class does.
                    'w' => result.push_str("[0-9A-Za-z_]"),
                    'W' => result.push_str("[^0-9A-Za-z_]"),
                    'd' => result.push_str("[0-9]"),
                    'D' => result.push_str("[^0-9]"),
                    // Rust's ASCII `\s` includes vertical tab; Go's does not.
                    's' => result.push_str(r"[\t\n\x0c\r ]"),
                    'S' => result.push_str(r"[^\t\n\x0c\r ]"),
                    _ => {
                        result.push('\\');
                        result.push(escaped);
                    },
                }
                changed |= matches!(escaped, '<' | '>' | 'b' | 'B' | 'w' | 'W' | 'd' | 'D' | 's' | 'S');
                offset += length + escaped_length;
                continue;
            }
            result.push('\\');
            offset += length;
            continue;
        }

        result.push(character);
        offset += length;
    }

    if changed {
        std::borrow::Cow::Owned(result)
    } else {
        std::borrow::Cow::Borrowed(pattern)
    }
}

/// The byte offset just past a `[:name:]` POSIX class, or `None` if it is not one.
fn posix_class_end(bytes: &[u8], start: usize) -> Option<usize> {
    if bytes.get(start) != Some(&b'[') || bytes.get(start + 1) != Some(&b':') {
        return None;
    }
    let mut offset = start + 2;
    while offset + 1 < bytes.len() {
        if bytes.get(offset) == Some(&b':') && bytes.get(offset + 1) == Some(&b']') {
            return Some(offset + 2);
        }
        offset += 1;
    }
    None
}

/// The byte offset just past the character class starting at `start`.
fn class_end(pattern: &str, start: usize) -> Option<usize> {
    let bytes = pattern.as_bytes();
    let mut offset = start.checked_add(1)?;
    if bytes.get(offset) == Some(&b'^') {
        offset += 1;
    }
    let mut first = true;
    while let Some(&byte) = bytes.get(offset) {
        match byte {
            b'\\' => {
                offset = offset.saturating_add(2);
                first = false;
            },
            b'[' if bytes.get(offset + 1) == Some(&b':') => {
                // Only `[:name:]` is a POSIX class; `[.` and `[=` are literal
                // brackets in Go. An unterminated `[:` stays a literal `[` so a
                // later `]` still closes the class.
                if let Some(end) = posix_class_end(bytes, offset) {
                    offset = end;
                } else {
                    offset += 1;
                }
                first = false;
            },
            b']' if first => {
                offset += 1;
                first = false;
            },
            b']' => return Some(offset + 1),
            _ => {
                offset += 1;
                first = false;
            },
        }
    }
    None
}

/// Rewrite one character class containing a Perl class or Rust-only class syntax.
///
/// Rust's regex supports class nesting, so `[\s\S]` becomes
/// `[[\t\n\x0c\r ][^\t\n\x0c\r ]]`, which is exhaustive, and `[^\W]` becomes
/// `[^[^0-9A-Za-z_]]`, the ASCII word class. Rust's class-set operators and nested
/// `[` syntax are escaped so Go's literal reading survives. This preserves Go's
/// positive and negative semantics without lookaround (which the regex crate does
/// not support).
fn rewrite_class(class: &str) -> Option<String> {
    let inner = class.strip_prefix('[')?.strip_suffix(']')?;
    // Go treats `--` as a range/literal run while Rust reads it as class
    // difference. Leave those classes alone rather than guess; ordinary ranges
    // and the exhaustive `[\s\S]`/`[\w\W]` forms are handled below.
    //
    // shortcut: a class containing `--` keeps its pre-existing Rust parsing;
    // a full Go class parser is needed before rewriting hyphen runs.
    if inner.contains("--") {
        return None;
    }
    let mut rewritten = String::with_capacity(class.len());
    rewritten.push('[');
    let mut offset = 0;
    if inner.as_bytes().first() == Some(&b'^') {
        rewritten.push('^');
        offset = 1;
    }
    let mut changed = false;

    while let Some(&byte) = inner.as_bytes().get(offset) {
        if byte == b'\\' {
            let Some(escaped) = inner.get(offset + 1..).and_then(|tail| tail.chars().next()) else {
                rewritten.push('\\');
                offset += 1;
                continue;
            };
            let replacement = match escaped {
                '<' => Some(r"\x3c"),
                '>' => Some(r"\x3e"),
                'w' => Some("[0-9A-Za-z_]"),
                'W' => Some("[^0-9A-Za-z_]"),
                'd' => Some("[0-9]"),
                'D' => Some("[^0-9]"),
                's' => Some(r"[\t\n\x0c\r ]"),
                'S' => Some(r"[^\t\n\x0c\r ]"),
                _ => None,
            };
            if let Some(replacement) = replacement {
                rewritten.push_str(replacement);
                changed = true;
            } else {
                rewritten.push('\\');
                rewritten.push(escaped);
            }
            offset += 1 + escaped.len_utf8();
            continue;
        }

        // Rust treats `&&`, `--` and `~~` as class-set operators; Go treats
        // those bytes literally. A raw `[` starts a nested class in Rust, and
        // `]`/`^` are only literal in specific class positions. Escape them so
        // the nested-class wrapper does not change the original set.
        if byte == b'['
            && let Some(end) = posix_class_end(inner.as_bytes(), offset)
        {
            rewritten.push_str(inner.get(offset..end).unwrap_or_default());
            offset = end;
            continue;
        }
        match byte {
            b'&' => {
                rewritten.push_str(r"\x26");
                changed = true;
            },
            b'~' => {
                rewritten.push_str(r"\x7e");
                changed = true;
            },
            b'[' => {
                rewritten.push_str(r"\x5b");
                changed = true;
            },
            b']' => {
                rewritten.push_str(r"\x5d");
                changed = true;
            },
            b'^' => {
                rewritten.push_str(r"\x5e");
                changed = true;
            },
            _ => {
                let length = inner
                    .get(offset..)
                    .and_then(|tail| tail.chars().next())
                    .map_or(1, char::len_utf8);
                rewritten.push_str(inner.get(offset..offset.saturating_add(length)).unwrap_or_default());
                offset += length;
                continue;
            },
        }
        offset += 1;
    }

    rewritten.push(']');
    changed.then_some(rewritten)
}

/// Whether escaped bytes in `pattern` form invalid UTF-8.
pub fn spells_non_utf8_bytes(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut spelled = Vec::with_capacity(bytes.len());
    let mut offset = 0;
    while let Some(rest) = bytes.get(offset..) {
        if rest.is_empty() {
            break;
        }
        if let Some((byte, length)) = byte_escape(rest) {
            spelled.push(byte);
            offset += length;
        } else {
            let Some(byte) = rest.first().copied() else {
                break;
            };
            spelled.push(byte);
            offset += 1;
            if byte == b'\\'
                && let Some(escaped) = rest.get(1).copied()
            {
                spelled.push(escaped);
                offset += 1;
            }
        }
    }
    std::str::from_utf8(&spelled).is_err()
}

/// Convert braced byte escapes to the syntax accepted by the byte regex engine.
pub fn unbrace_byte_escapes(pattern: &str) -> String {
    let mut result = String::with_capacity(pattern.len());
    let mut rest = pattern;
    while !rest.is_empty() {
        if let Some((byte, length)) = byte_escape(rest.as_bytes()) {
            result.push_str("\\x");
            result.push(hex_digit(byte >> 4));
            result.push(hex_digit(byte & 0x0F));
            let Some(tail) = rest.get(length..) else {
                result.push_str(rest);
                break;
            };
            rest = tail;
            continue;
        }

        let Some(character) = rest.chars().next() else {
            break;
        };
        let escaped_length = if character == '\\' {
            rest.get(1..)
                .and_then(|tail| tail.chars().next())
                .map_or(0, char::len_utf8)
        } else {
            0
        };
        let length = character.len_utf8() + escaped_length;
        let Some(segment) = rest.get(..length) else {
            result.push_str(rest);
            break;
        };
        result.push_str(segment);
        let Some(tail) = rest.get(length..) else {
            break;
        };
        rest = tail;
    }
    result
}

/// Convert one hexadecimal nibble to a lowercase ASCII digit.
fn hex_digit(nibble: u8) -> char {
    if nibble < 10 {
        char::from(b'0' + nibble)
    } else {
        char::from(b'a' + nibble - 10)
    }
}

/// Decode an ASCII `\\xHH` or `\\x{HH}` escape at the start of `pattern`.
fn byte_escape(pattern: &[u8]) -> Option<(u8, usize)> {
    let decode = |digits: &[u8]| digits.iter().all(u8::is_ascii_hexdigit).then(|| x2c(digits))?;
    match pattern {
        [b'\\', b'x', b'{', high, low, b'}', ..] => Some((decode(&[*high, *low])?, 6)),
        [b'\\', b'x', b'{', digit, b'}', ..] => Some((decode(&[b'0', *digit])?, 5)),
        [b'\\', b'x', high, low, ..] => Some((decode(&[*high, *low])?, 4)),
        _ => None,
    }
}
