//! The characters text output must escape, from the Unicode 16.0 tables:
//! the format characters, the invisible characters and the look-alike
//! spaces. `tests/pass_file_rules.rs` checks that a pass refuses exactly
//! these in a comment.

/// Every code point of general category Cf in Unicode 16.0 outside the Tags
/// block, one by one, from `UnicodeData.txt`.
const FORMAT_OUTSIDE_TAGS: [u32; 73] = [
    0x00ad, 0x0600, 0x0601, 0x0602, 0x0603, 0x0604, 0x0605, 0x061c, //
    0x06dd, 0x070f, 0x0890, 0x0891, 0x08e2, 0x180e, 0x200b, 0x200c, //
    0x200d, 0x200e, 0x200f, 0x202a, 0x202b, 0x202c, 0x202d, 0x202e, //
    0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0x2066, 0x2067, 0x2068, //
    0x2069, 0x206a, 0x206b, 0x206c, 0x206d, 0x206e, 0x206f, 0xfeff, //
    0xfff9, 0xfffa, 0xfffb, 0x110bd, 0x110cd, 0x13430, 0x13431, 0x13432, //
    0x13433, 0x13434, 0x13435, 0x13436, 0x13437, 0x13438, 0x13439, 0x1343a, //
    0x1343b, 0x1343c, 0x1343d, 0x1343e, 0x1343f, 0x1bca0, 0x1bca1, 0x1bca2, //
    0x1bca3, 0x1d173, 0x1d174, 0x1d175, 0x1d176, 0x1d177, 0x1d178, 0x1d179, //
    0x1d17a,
];

/// Every `Default_Ignorable_Code_Point` of Unicode 16.0, as the inclusive
/// ranges of `DerivedCoreProperties.txt` (4174 code points; Perl's
/// `\p{Default_Ignorable_Code_Point}` of Unicode 16.0 gives the same).
/// Python's `unicodedata` has no such property.
const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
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

/// Every code point of general category Zs in Unicode 16.0, one by one,
/// from Python's `unicodedata` (`unidata_version` 16.0.0).
const SPACE_SEPARATORS: [u32; 17] = [
    0x0020, 0x00a0, 0x1680, 0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, //
    0x2007, 0x2008, 0x2009, 0x200a, 0x202f, 0x205f, 0x3000,
];

/// What text output must escape: control characters, the line and
/// paragraph separators, every format character and the whole Tags block
/// (U+E0001 and U+E0020 to U+E007F are format characters; the rest of it is
/// reserved for more tags), every default-ignorable code point (bn-2gh) and
/// every space separator but the ASCII space (bn-2gh).
pub fn must_escape(c: char) -> bool {
    let n = u32::from(c);
    c.is_control()
        || n == 0x2028
        || n == 0x2029
        || FORMAT_OUTSIDE_TAGS.contains(&n)
        || (0xe0000..=0xe007f).contains(&n)
        || DEFAULT_IGNORABLE
            .iter()
            .any(|&(first, last)| (first..=last).contains(&n))
        || (n != 0x20 && SPACE_SEPARATORS.contains(&n))
}
