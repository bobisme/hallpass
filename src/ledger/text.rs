use super::*;

/// The Unicode format characters (general category Cf in Unicode 16.0), as
/// inclusive ranges of code points. They include the zero-width space,
/// joiners and word joiner, the soft hyphen, the byte order mark, the
/// bidirectional controls, the interlinear annotation controls and the tag
/// characters: most are invisible, and the others change how the text around
/// them is shown.
pub(super) const FORMAT_CHARACTERS: [(u32, u32); 21] = [
    (0x00ad, 0x00ad),
    (0x0600, 0x0605),
    (0x061c, 0x061c),
    (0x06dd, 0x06dd),
    (0x070f, 0x070f),
    (0x0890, 0x0891),
    (0x08e2, 0x08e2),
    (0x180e, 0x180e),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x2064),
    (0x2066, 0x206f),
    (0xfeff, 0xfeff),
    (0xfff9, 0xfffb),
    (0x110bd, 0x110bd),
    (0x110cd, 0x110cd),
    (0x13430, 0x1343f),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0001, 0xe0001),
    (0xe0020, 0xe007f),
];

/// The default-ignorable code points (`Default_Ignorable_Code_Point` in
/// `DerivedCoreProperties.txt` of Unicode 16.0), as inclusive ranges. A
/// viewer that does not support one shows nothing for it. Most are also
/// format characters; the others are the combining grapheme joiner (U+034F),
/// the Hangul fillers (U+115F, U+1160, U+3164, U+FFA0), two Khmer inherent
/// vowels (U+17B4, U+17B5), the variation selectors (U+180B to U+180F,
/// U+FE00 to U+FE0F, U+E0100 to U+E01EF) and code points reserved as
/// ignorable (U+2065, U+FFF0 to U+FFF8 and the rest of U+E0000 to U+E0FFF).
pub(super) const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0x00ad, 0x00ad),
    (0x034f, 0x034f),
    (0x061c, 0x061c),
    (0x115f, 0x1160),
    (0x17b4, 0x17b5),
    (0x180b, 0x180f),
    (0x200b, 0x200f),
    (0x202a, 0x202e),
    (0x2060, 0x206f),
    (0x3164, 0x3164),
    (0xfe00, 0xfe0f),
    (0xfeff, 0xfeff),
    (0xffa0, 0xffa0),
    (0xfff0, 0xfff8),
    (0x1bca0, 0x1bca3),
    (0x1d173, 0x1d17a),
    (0xe0000, 0xe0fff),
];

/// The space separators (general category Zs in Unicode 16.0) other than
/// the ASCII space U+0020, as inclusive ranges: the no-break space, the
/// Ogham space mark, the en, em and other fixed-width spaces, the narrow
/// no-break space, the medium mathematical space and the ideographic space.
/// Each looks like a plain space, or like nothing.
pub(super) const SPACE_SEPARATORS: [(u32, u32); 6] = [
    (0x00a0, 0x00a0),
    (0x1680, 0x1680),
    (0x2000, 0x200a),
    (0x202f, 0x202f),
    (0x205f, 0x205f),
    (0x3000, 0x3000),
];

/// Whether code point `c` is in one of the inclusive ranges of `table`.
pub(super) fn in_table(table: &[(u32, u32)], c: u32) -> bool {
    table
        .iter()
        .any(|&(first, last)| (first..=last).contains(&c))
}

/// Characters that can make text display as something other than its
/// characters, beyond control characters: the Unicode line and paragraph
/// separators (some viewers break lines at them), every Unicode format
/// character ([`FORMAT_CHARACTERS`]), every default-ignorable code point
/// ([`DEFAULT_IGNORABLE`]) and every space other than the ASCII space
/// ([`SPACE_SEPARATORS`]). A bidirectional control reorders the text around
/// it; a zero-width, tag or other ignorable character is invisible, and a
/// no-break or em space looks like a plain space, so text that holds one
/// looks like text that does not. New notes, reasons and caller references
/// and pass text may not contain them, and text output escapes them.
pub fn is_disguising(c: char) -> bool {
    let c = u32::from(c);
    c >= 0xa0
        && (c == 0x2028
            || c == 0x2029
            || in_table(&FORMAT_CHARACTERS, c)
            || in_table(&DEFAULT_IGNORABLE, c)
            || in_table(&SPACE_SEPARATORS, c))
}

/// The disguising characters refused before every format character was: the
/// line and paragraph separators and the bidirectional controls. Reading a
/// ledger checks a recorded caller reference or reason against this set
/// only, so a line written earlier, which may hold another format character,
/// stays readable.
pub(super) const fn is_line_or_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{2028}'
            | '\u{2029}'
            | '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// A disguising character for a message: what it is and its code point, as
/// in "a bidirectional text control (U+202E)" or "a look-alike space
/// (U+00A0)".
pub fn describe_disguising(c: char) -> String {
    let n = u32::from(c);
    let kind = match c {
        '\u{2028}' => "a line separator",
        '\u{2029}' => "a paragraph separator",
        c if is_line_or_bidi_control(c) => "a bidirectional text control",
        _ if in_table(&FORMAT_CHARACTERS, n) => "a Unicode format character",
        _ if in_table(&SPACE_SEPARATORS, n) => "a look-alike space",
        _ => "an invisible character",
    };
    format!("{kind} (U+{n:04X})")
}

/// The non-ASCII characters of `text` for a message, each once, in order:
/// `ü (U+00FC)`. A control or disguising character is named by its kind, as
/// [`describe_disguising`] names it, so a message never shows an invisible
/// character as itself.
#[must_use]
pub fn describe_non_ascii(text: &str) -> String {
    let mut seen: Vec<char> = Vec::new();
    for c in text.chars().filter(|c| !c.is_ascii()) {
        if !seen.contains(&c) {
            seen.push(c);
        }
    }
    seen.into_iter()
        .map(|c| {
            if c.is_control() {
                format!("a control character (U+{:04X})", u32::from(c))
            } else if is_disguising(c) {
                describe_disguising(c)
            } else {
                format!("{c} (U+{:04X})", u32::from(c))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// `text` made safe to print on a terminal as part of one line.
///
/// Control characters, line and paragraph separators, Unicode format
/// characters (bidirectional controls, zero-width and tag characters, the
/// soft hyphen), the other invisible characters (variation selectors, the
/// Hangul fillers) and the spaces other than the ASCII space (the others of
/// [`is_disguising`]) are written as `\u{…}`, and a backslash as `\\`, so
/// the escaping cannot be forged either. Other text is unchanged.
#[must_use]
pub fn display_safe(text: &str) -> std::borrow::Cow<'_, str> {
    if !text.chars().any(|c| c == '\\' || needs_escape(c)) {
        return std::borrow::Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    push_escaped(&mut out, text, false);
    std::borrow::Cow::Owned(out)
}

/// `text` as one quoted value in a line of text output, escaped once.
///
/// The value is in double quotes. A double quote inside is written as `\"`,
/// and everything else is escaped as [`display_safe`] escapes it. Each
/// character is escaped once, so the value cannot end its quotes early or
/// pass for more than one value, and undoing the escapes (`\"`, `\\` and
/// `\u{…}`) gives `text` back.
#[must_use]
pub fn display_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    push_escaped(&mut out, text, true);
    out.push('"');
    out
}

/// Whether [`display_safe`] writes `c` as `\u{…}`.
pub(super) fn needs_escape(c: char) -> bool {
    c.is_control() || is_disguising(c)
}

/// Append `text` to `out` escaped once: a backslash as `\\`, with `quote` a
/// double quote as `\"`, and each character of [`needs_escape`] as `\u{…}`.
pub(super) fn push_escaped(out: &mut String, text: &str, quote: bool) {
    for c in text.chars() {
        if c == '\\' {
            out.push_str("\\\\");
        } else if quote && c == '"' {
            out.push_str("\\\"");
        } else if needs_escape(c) {
            let _ = write!(out, "\\u{{{:04x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
}

/// Whether `text` has a control character (`char::is_control`). ASCII text,
/// the usual case, is checked byte by byte without decoding characters: its
/// control characters are the bytes below 0x20 and 0x7f. Every byte is
/// checked, without stopping early, so that the loop runs on many at once.
pub(super) fn has_control(text: &str) -> bool {
    if text.is_ascii() {
        text.bytes().fold(0, |found, b| {
            found | u8::from(b < 0x20) | u8::from(b == 0x7f)
        }) != 0
    } else {
        text.chars().any(char::is_control)
    }
}

/// Whether `text` has more than `max` characters. A text of at most `max`
/// bytes has at most `max` characters, so only a longer one is counted.
pub(super) fn longer_than(text: &str, max: usize) -> bool {
    text.len() > max && text.chars().count() > max
}

/// Check a note before it is recorded: one plain line, at most
/// [`MAX_NOTE`] characters, without control characters or the disguising
/// characters of [`is_disguising`] (line separators, Unicode format
/// characters such as bidirectional controls and zero-width characters,
/// other invisible characters and look-alike spaces).
pub(super) fn check_new_note(note: &str) -> Result<(), String> {
    if let Some(c) = note.chars().find(|c| is_disguising(*c)) {
        return Err(format!(
            "the note contains {}, which can make it display as something else; write one plain line without it",
            describe_disguising(c)
        ));
    }
    check_note(note)
}

/// Check a recorded note: printable, at most [`MAX_NOTE`] characters. This is
/// the rule hallpass 0.1 wrote notes under, so older ledgers stay readable;
/// new notes must also pass [`check_new_note`].
pub(super) fn check_note(note: &str) -> Result<(), String> {
    if has_control(note) {
        return Err(
            "the note contains a control character (such as a newline); write one plain line"
                .to_owned(),
        );
    }
    if longer_than(note, MAX_NOTE) {
        return Err(format!(
            "the note is longer than {MAX_NOTE} characters; shorten it"
        ));
    }
    Ok(())
}

/// The escape list of `display_safe` against the Unicode tables the
/// integration tests share.
#[cfg(test)]
#[path = "../../tests/unicode_lists/mod.rs"]
mod unicode_lists;

#[cfg(test)]
mod display_safe_tests {
    use super::unicode_lists::must_escape;

    fn code_point(c: char) -> String {
        format!("U+{:04X}", u32::from(c))
    }

    #[test]
    fn the_escaped_characters_are_exactly_the_known_list() {
        for c in (0..=0x10_ffff_u32).filter_map(char::from_u32) {
            if c == '\\' {
                continue;
            }
            let text = c.to_string();
            let shown = super::display_safe(&text);
            let escaped = format!("\\u{{{:04x}}}", u32::from(c));
            if must_escape(c) {
                assert_eq!(shown, escaped, "{}", code_point(c));
                // Rust's own Unicode tables agree that it is not printable, but
                // for the Hangul fillers: letters (Lo) to Rust, which show
                // nothing or a blank.
                if !matches!(c, '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}') {
                    assert_ne!(c.escape_debug().to_string(), text, "{}", code_point(c));
                }
            } else {
                assert_eq!(shown, text, "{}", code_point(c));
            }
        }
    }
}
