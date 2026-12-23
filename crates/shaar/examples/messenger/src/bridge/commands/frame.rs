//! One camera frame as the page sends it: the gray pixels of a square, in base64.

use std::fmt;

use crate::bridge::ErrorCode;

/// Pixels per side of a camera frame.
pub const FRAME_SIDE: usize = 200;
/// Pixels of a camera frame, one byte each.
pub const FRAME_PIXELS: usize = FRAME_SIDE * FRAME_SIDE;
/// Characters of a frame: base64 with padding.
const TEXT_BYTES: usize = FRAME_PIXELS.div_ceil(3) * 4;
/// Padding characters: the pixels missing from the last group of three.
const PADDING: usize = (3 - FRAME_PIXELS % 3) % 3;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// A frame of exactly [`FRAME_PIXELS`] gray pixels in canonical base64.
#[derive(Clone, Eq, PartialEq)]
pub struct ScanFrame(String);

impl ScanFrame {
    /// Takes a text of the one length and form a frame has.
    pub fn from_string(text: String) -> Result<Self, ErrorCode> {
        if text.len() != TEXT_BYTES {
            return Err(ErrorCode::InvalidField);
        }
        let (body, padding) = text.as_bytes().split_at(TEXT_BYTES - PADDING);
        if padding.iter().any(|byte| *byte != b'=') {
            return Err(ErrorCode::InvalidField);
        }
        // The bits of the last character that reach no pixel are zero.
        let unused = (1u8 << (2 * PADDING)) - 1;
        let tail_clear = body
            .last()
            .and_then(|byte| sextet(*byte))
            .is_some_and(|value| value & unused == 0);
        if !tail_clear || body.iter().any(|byte| sextet(*byte).is_none()) {
            return Err(ErrorCode::InvalidField);
        }
        Ok(Self(text))
    }

    /// The frame of these pixels, row by row; `None` when their number is not that of a frame.
    pub fn from_gray(gray: &[u8]) -> Option<Self> {
        if gray.len() != FRAME_PIXELS {
            return None;
        }
        let mut text = String::with_capacity(TEXT_BYTES);
        for group in gray.chunks(3) {
            let byte = |at: usize| u32::from(group.get(at).copied().unwrap_or(0));
            let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
            for at in 0..4 {
                if at <= group.len() {
                    let sextet = (bits >> (18 - 6 * at)) & 63;
                    text.push(char::from(ALPHABET[sextet as usize]));
                } else {
                    text.push('=');
                }
            }
        }
        Some(Self(text))
    }

    /// The text of the frame.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The pixels, row by row.
    pub fn gray(&self) -> Vec<u8> {
        let mut gray = Vec::with_capacity(FRAME_PIXELS);
        let (mut bits, mut count) = (0u32, 0u32);
        for value in self.0.bytes().filter_map(sextet) {
            bits = (bits << 6 | u32::from(value)) & 0x3FFF;
            count += 6;
            if count >= 8 {
                count -= 8;
                gray.push((bits >> count) as u8);
            }
        }
        gray
    }
}

/// The pixels are a picture of the user's room: none is printed.
impl fmt::Debug for ScanFrame {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("ScanFrame(..)")
    }
}

fn sextet(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
