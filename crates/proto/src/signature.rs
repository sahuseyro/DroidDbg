//! Signatures the way people write them: bytes in hexadecimal, with a
//! question mark for each half of a byte that may be anything.
//!
//! ```text
//! fd 7b ?? a9 ?? ?? 00 9?
//! ```
//!
//! A signature finds the same code in another build of a program, where
//! the addresses and offsets inside the instructions have changed but the
//! instructions have not.

/// A pattern and, for each of its bytes, the bits of it that count.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    pub pattern: Vec<u8>,
    pub mask: Vec<u8>,
}

impl Signature {
    /// A signature of which every bit counts: plain bytes.
    pub fn exact(bytes: &[u8]) -> Self {
        Signature {
            pattern: bytes.to_vec(),
            mask: vec![0xff; bytes.len()],
        }
    }

    /// Reads a signature. Bytes are two hexadecimal digits each and may
    /// stand apart or run together, with blanks or commas between them; a
    /// `?` in place of a digit leaves those four bits open, and a `?`
    /// standing alone leaves a whole byte open. `0x` before a byte is
    /// allowed for.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut pattern = Vec::new();
        let mut mask = Vec::new();
        let words = text
            .split(|c: char| c.is_whitespace() || c == ',')
            .filter(|word| !word.is_empty());
        for word in words {
            if word == "?" {
                pattern.push(0);
                mask.push(0);
                continue;
            }
            let digits = word
                .strip_prefix("0x")
                .or_else(|| word.strip_prefix("0X"))
                .unwrap_or(word);
            if !digits.is_ascii() || digits.is_empty() || digits.len() % 2 != 0 {
                return Err(format!(
                    "\"{word}\" is not whole bytes: a byte is two hex digits, or ?? for any"
                ));
            }
            for pair in digits.as_bytes().chunks(2) {
                let (mut byte, mut bits) = (0u8, 0u8);
                for &digit in pair {
                    let (value, open) = match digit {
                        b'?' => (0, true),
                        _ => match (digit as char).to_digit(16) {
                            Some(value) => (value as u8, false),
                            None => {
                                return Err(format!(
                                    "\"{}\" in \"{word}\" is neither a hex digit nor ?",
                                    digit as char
                                ))
                            }
                        },
                    };
                    byte = byte << 4 | value;
                    bits = bits << 4 | if open { 0 } else { 0xf };
                }
                pattern.push(byte);
                mask.push(bits);
            }
        }
        if pattern.is_empty() {
            return Err("no bytes were given".into());
        }
        if !mask.contains(&0xff) {
            return Err(
                "at least one byte must be given whole: with every byte open there is nothing \
                 to look for"
                    .into(),
            );
        }
        Ok(Signature { pattern, mask })
    }

    /// Whether every bit counts, which makes it a plain run of bytes.
    pub fn is_exact(&self) -> bool {
        self.mask.iter().all(|&bits| bits == 0xff)
    }

    pub fn len(&self) -> usize {
        self.pattern.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pattern.is_empty()
    }

    /// What goes in the frame of a `find_signature` request: the pattern,
    /// and after it the mask.
    pub fn payload(&self) -> Vec<u8> {
        let mut bytes = self.pattern.clone();
        bytes.extend_from_slice(&self.mask);
        bytes
    }

    /// Takes such a payload apart again.
    pub fn from_payload(payload: &[u8]) -> Result<Self, String> {
        if payload.is_empty() || payload.len() % 2 != 0 {
            return Err(
                "the payload of a signature is its pattern and then a mask of the same length"
                    .into(),
            );
        }
        let (pattern, mask) = payload.split_at(payload.len() / 2);
        Ok(Signature {
            pattern: pattern.to_vec(),
            mask: mask.to_vec(),
        })
    }
}

impl std::fmt::Display for Signature {
    /// The signature as it is written, which `parse` reads back.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        for (nth, (byte, bits)) in self.pattern.iter().zip(&self.mask).enumerate() {
            if nth > 0 {
                f.write_str(" ")?;
            }
            for (value, open) in [(byte >> 4, bits >> 4 == 0), (byte & 0xf, bits & 0xf == 0)] {
                match open {
                    true => f.write_str("?")?,
                    false => write!(f, "{value:x}")?,
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_signature_is_read_the_ways_it_is_written() {
        let spaced = Signature::parse("fd 7b ?? a9 4? ?f").unwrap();
        assert_eq!(spaced.pattern, [0xfd, 0x7b, 0x00, 0xa9, 0x40, 0x0f]);
        assert_eq!(spaced.mask, [0xff, 0xff, 0x00, 0xff, 0xf0, 0x0f]);
        assert!(!spaced.is_exact());
        // Run together, with single marks, commas, capitals and 0x.
        for same in [
            "fd7b??a94??f",
            "FD 7B ? A9 4? ?F",
            "0xfd, 0x7b, ??, 0xa9, 0x4?, 0x?f",
            "  fd7b ??a9\n4??f ",
        ] {
            assert_eq!(Signature::parse(same).unwrap(), spaced, "{same}");
        }
        assert_eq!(spaced.to_string(), "fd 7b ?? a9 4? ?f");
        assert_eq!(Signature::parse(&spaced.to_string()).unwrap(), spaced);

        let plain = Signature::parse("de ad be ef").unwrap();
        assert!(plain.is_exact());
        assert_eq!(plain, Signature::exact(&[0xde, 0xad, 0xbe, 0xef]));
    }

    #[test]
    fn what_is_no_signature_is_said_to_be_none() {
        for (bad, why) in [
            ("", "no bytes"),
            (" , ", "no bytes"),
            ("abc", "not whole bytes"),
            ("4", "not whole bytes"),
            ("12 3g", "neither a hex digit nor ?"),
            ("?? ?? 4? ?1", "at least one byte must be given whole"),
            ("0x", "not whole bytes"),
            ("d\u{e9}", "not whole bytes"),
        ] {
            let error = Signature::parse(bad).unwrap_err();
            assert!(error.contains(why), "{bad:?} gave {error:?}");
        }
    }

    #[test]
    fn a_payload_is_the_pattern_and_then_its_mask() {
        let signature = Signature::parse("12 ?? 5?").unwrap();
        let payload = signature.payload();
        assert_eq!(payload, [0x12, 0x00, 0x50, 0xff, 0x00, 0xf0]);
        assert_eq!(Signature::from_payload(&payload).unwrap(), signature);
        assert!(Signature::from_payload(&payload[..5]).is_err());
        assert!(Signature::from_payload(&[]).is_err());
    }
}
