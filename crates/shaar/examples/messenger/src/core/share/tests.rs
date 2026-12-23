use png::ColorType;
use shaar::identity::Identity;
use shaar::{PeerKey, ShareCodeError};

use super::picture::{draw, encode, read};
use super::{
    MAX_PICTURE_BYTES, MAX_PICTURE_SIDE, PictureError, from_gray, from_picture, to_picture,
};

fn key(tag: u8) -> PeerKey {
    let mut seed = [tag; 32];
    seed[..4].copy_from_slice(b"aShr");
    PeerKey::of(&Identity::from_seed(seed))
}

/// The gray pixels and the side of a picture this module drew.
fn pixels(file: &[u8]) -> (usize, Vec<u8>) {
    let mut reader = png::Decoder::new(std::io::Cursor::new(file))
        .read_info()
        .expect("our picture opens");
    let mut gray = vec![0; reader.output_buffer_size().expect("a small picture")];
    reader.next_frame(&mut gray).expect("our picture decodes");
    (reader.info().width as usize, gray)
}

fn gray_file(width: usize, height: usize, gray: &[u8]) -> Vec<u8> {
    let side = |length| u32::try_from(length).expect("a small side");
    encode(side(width), side(height), ColorType::Grayscale, gray).expect("the picture encodes")
}

#[test]
fn every_address_survives_its_picture() {
    for tag in 0..32 {
        let file = to_picture(key(tag)).expect("the picture is drawn");
        assert_eq!(from_picture(&file), Ok(key(tag)), "tag {tag}");
    }
}

/// A share code has 58 characters at most. Level M holds 62 bytes in version 4, which has
/// 33 modules: with 4 white modules on both sides and 8 pixels a module, 328 pixels.
#[test]
fn the_picture_has_the_quiet_zone_of_the_standard() {
    let (side, gray) = pixels(&to_picture(key(1)).expect("the picture is drawn"));
    assert_eq!(side, 328);
    for (at, value) in gray.iter().enumerate() {
        let (x, y) = (at % side, at / side);
        let inside = (32..296).contains(&x) && (32..296).contains(&y);
        assert!(inside || *value == 255, "the frame is white at {x} {y}");
    }
    assert_eq!(gray[32 * side + 32], 0, "the finder pattern starts here");
}

#[test]
fn turned_and_coloured_pictures_are_read() {
    let (side, gray) = pixels(&to_picture(key(2)).expect("the picture is drawn"));
    let turned: Vec<u8> = (0..side * side)
        .map(|at| gray[(side - 1 - at % side) * side + at / side])
        .collect();
    assert_eq!(from_picture(&gray_file(side, side, &turned)), Ok(key(2)));

    let size = u32::try_from(side).expect("a small side");
    let rgb: Vec<u8> = gray
        .iter()
        .flat_map(|value| {
            if *value == 0 {
                [20, 30, 120]
            } else {
                [250, 240, 200]
            }
        })
        .collect();
    let file = encode(size, size, ColorType::Rgb, &rgb).expect("the picture encodes");
    assert_eq!(from_picture(&file), Ok(key(2)));

    // Only the opacity differs: a transparent pixel is the white page.
    let rgba: Vec<u8> = gray
        .iter()
        .flat_map(|value| [0, 0, 0, 255 - *value])
        .collect();
    let file = encode(size, size, ColorType::Rgba, &rgba).expect("the picture encodes");
    assert_eq!(from_picture(&file), Ok(key(2)));
}

#[test]
fn other_contents_are_typed_refusals() {
    let white = gray_file(200, 100, &[255; 20_000]);
    assert_eq!(from_picture(&white), Err(PictureError::NoCode));
    let foreign = draw("https://example.invalid/").expect("the picture is drawn");
    assert_eq!(
        from_picture(&foreign),
        Err(PictureError::NotAnAddress(ShareCodeError::MissingPrefix))
    );
    let mut damaged = key(3).to_share_code();
    let last = damaged.pop().expect("a share code is not empty");
    damaged.push(if last == '2' { '3' } else { '2' });
    let damaged = draw(&damaged).expect("the picture is drawn");
    assert!(matches!(
        from_picture(&damaged),
        Err(PictureError::NotAnAddress(_))
    ));
}

#[test]
fn two_addresses_in_one_picture_are_not_guessed() {
    let (side, left) = pixels(&to_picture(key(4)).expect("the picture is drawn"));
    for (other, expected) in [(5, Err(PictureError::SeveralCodes)), (4, Ok(key(4)))] {
        let (other_side, right) = pixels(&to_picture(key(other)).expect("the picture is drawn"));
        assert_eq!(side, other_side);
        let mut both = Vec::with_capacity(2 * side * side);
        for (left, right) in left.chunks(side).zip(right.chunks(side)) {
            both.extend_from_slice(left);
            both.extend_from_slice(right);
        }
        let file = gray_file(2 * side, side, &both);
        assert_eq!(from_picture(&file), expected);
    }
}

#[test]
fn gray_pixels_give_their_address_or_a_typed_refusal() {
    let (side, gray) = pixels(&to_picture(key(8)).expect("the picture is drawn"));
    assert_eq!(from_gray(side, side, &gray), Ok(key(8)));
    let white = vec![255; side * side];
    assert_eq!(from_gray(side, side, &white), Err(PictureError::NoCode));
    for length in [0, side * side - 1, side * side + 1] {
        let wrong = from_gray(side, side, &vec![255; length]);
        assert_eq!(wrong, Err(PictureError::NotAPicture), "{length} bytes");
    }
    let long = MAX_PICTURE_SIDE as usize + 1;
    assert_eq!(from_gray(long, 1, &[]), Err(PictureError::TooLarge));
    assert_eq!(from_gray(usize::MAX, 2, &[]), Err(PictureError::TooLarge));
}

#[test]
fn an_oversized_picture_is_refused_before_its_pixels() {
    let long = vec![0; MAX_PICTURE_BYTES + 1];
    assert_eq!(from_picture(&long), Err(PictureError::TooLarge));

    // One row more than allowed: every pixel row is present and small.
    let height = MAX_PICTURE_SIDE as usize + 1;
    let file = gray_file(1, height, &vec![255; height]);
    assert_eq!(from_picture(&file), Err(PictureError::TooLarge));
    let height = MAX_PICTURE_SIDE as usize;
    let file = gray_file(1, height, &vec![255; height]);
    assert_ne!(from_picture(&file), Err(PictureError::TooLarge));

    // 8192 by 8192 is inside both sides but holds eight times the allowed pixels.
    let mut header = file;
    header[16..20].copy_from_slice(&MAX_PICTURE_SIDE.to_be_bytes());
    let checksum = crc32(&header[12..29]);
    header[29..33].copy_from_slice(&checksum.to_be_bytes());
    assert_eq!(from_picture(&header), Err(PictureError::TooLarge));
}

/// The checksum of a PNG chunk (ISO 3309), bit by bit.
fn crc32(bytes: &[u8]) -> u32 {
    let mut state = u32::MAX;
    for byte in bytes {
        state ^= u32::from(*byte);
        for _ in 0..8 {
            state = (state >> 1) ^ (0xEDB8_8320 & (state & 1).wrapping_neg());
        }
    }
    !state
}

#[test]
fn a_cut_or_changed_file_is_contained() {
    let file = to_picture(key(6)).expect("the picture is drawn");
    let whole = read(&file).expect("the picture is read");
    for end in 0..file.len() {
        // The last bytes are checksums and the closing chunk: without them the pixels may
        // already be complete, but never different.
        if let Ok(codes) = read(&file[..end]) {
            assert_eq!(codes, whole, "cut at {end}");
        }
    }
    for at in 0..file.len() {
        let mut changed = file.clone();
        changed[at] ^= 0x55;
        let _ = read(&changed);
    }
}

/// Noise and broken codes reach the QR reader itself, whose tables they index.
#[test]
fn damaged_codes_and_noise_are_contained() {
    let (side, clean) = pixels(&to_picture(key(7)).expect("the picture is drawn"));
    let mut state = 0x2545_F491_4F6C_DD1D_u64;
    let mut random = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for round in 0..40_u64 {
        let mut gray = clean.clone();
        for block in gray.chunks_mut(8) {
            if random() % 40 < round {
                block.fill((random() >> 56) as u8);
            }
        }
        match from_picture(&gray_file(side, side, &gray)) {
            Ok(found) => assert_eq!(found, key(7), "round {round}"),
            Err(PictureError::NoCode | PictureError::NotAnAddress(_)) => {}
            Err(other) => panic!("round {round}: {other:?}"),
        }
    }
}
