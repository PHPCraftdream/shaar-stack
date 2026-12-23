//! The camera frame at the boundary: its one length and form, and no pixel in a debug text.

use crate::bridge::{
    Action, Command, ErrorCode, FRAME_PIXELS, FRAME_SIDE, MAX_MESSAGE_BYTES, RequestId, ScanFrame,
    decode_command, encode_command,
};

/// Every byte value, so that the whole alphabet is used.
fn gray() -> Vec<u8> {
    (0..FRAME_PIXELS).map(|at| (at % 251) as u8).collect()
}

fn wire(pixels: &str) -> String {
    format!(r#"{{"id":"r1","cmd":"share_scan_frame","pixels":"{pixels}"}}"#)
}

#[test]
fn a_frame_round_trips_within_the_message_bound() {
    assert_eq!(FRAME_PIXELS, FRAME_SIDE * FRAME_SIDE);
    for pixels in [gray(), vec![0; FRAME_PIXELS], vec![255; FRAME_PIXELS]] {
        let frame = ScanFrame::from_gray(&pixels).expect("a whole frame");
        assert_eq!(frame.gray(), pixels);
        assert_eq!(frame.as_str().len(), 53_336);
        assert!(frame.as_str().ends_with("=="));
        let command = Command {
            request_id: RequestId::new("r1").expect("a short id"),
            action: Action::ShareScanFrame { frame },
        };
        let text = encode_command(&command).expect("the command encodes");
        assert_eq!(text, wire(ScanFrame::from_gray(&pixels).unwrap().as_str()));
        assert!(text.len() < MAX_MESSAGE_BYTES);
        assert_eq!(decode_command(&text), Ok(command));
    }
}

/// The pixel 255 is the sextets 63 and 48; the four unused bits of the second are zero.
#[test]
fn the_encoding_is_the_standard_one() {
    let frame = ScanFrame::from_gray(&vec![255; FRAME_PIXELS]).expect("a whole frame");
    assert!(frame.as_str().starts_with("////"));
    assert!(frame.as_str().ends_with("/w=="));
}

#[test]
fn every_other_text_is_refused() {
    for length in [0, FRAME_PIXELS - 1, FRAME_PIXELS + 1] {
        assert!(ScanFrame::from_gray(&vec![0; length]).is_none(), "{length}");
    }
    let good = ScanFrame::from_gray(&gray()).expect("a whole frame");
    let good = good.as_str();
    let end = good.len();
    let changed = |at: usize, with: &str| {
        let mut text = good.to_owned();
        text.replace_range(at..at + with.len(), with);
        text
    };
    let zero = ScanFrame::from_gray(&vec![0; FRAME_PIXELS]).expect("a whole frame");
    let mut unused_bits = zero.as_str().to_owned();
    unused_bits.replace_range(end - 3..end - 2, "B");
    let bad = [
        String::new(),
        good[..end - 4].to_owned(),
        format!("{good}AAAA"),
        changed(0, "-"),
        changed(100, "="),
        changed(end - 1, "A"),
        changed(end - 2, "AA"),
        changed(end - 3, "="),
        unused_bits,
    ];
    for (case, text) in bad.into_iter().enumerate() {
        let refused = ScanFrame::from_string(text.clone());
        assert_eq!(refused, Err(ErrorCode::InvalidField), "case {case}");
        let refused = decode_command(&wire(&text));
        assert_eq!(refused, Err(ErrorCode::InvalidField), "case {case}");
    }
}

#[test]
fn a_command_without_its_frame_or_with_more_is_refused() {
    let missing = r#"{"id":"r1","cmd":"share_scan_frame"}"#;
    assert_eq!(decode_command(missing), Err(ErrorCode::MissingField));
    let number = r#"{"id":"r1","cmd":"share_scan_frame","pixels":1}"#;
    assert_eq!(decode_command(number), Err(ErrorCode::WrongType));
    let extra = r#"{"id":"r1","cmd":"share_scan_frame","pixels":"","side":200}"#;
    assert_eq!(decode_command(extra), Err(ErrorCode::UnknownField));
}

#[test]
fn a_debug_text_holds_no_pixel() {
    let frame = ScanFrame::from_gray(&gray()).expect("a whole frame");
    assert_eq!(format!("{frame:?}"), "ScanFrame(..)");
}
