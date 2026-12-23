//! QR codes in PNG pictures: drawing with `qrcodegen`, reading with `quircs`.

use std::io::Cursor;
use std::panic::{AssertUnwindSafe, catch_unwind};

use png::{BitDepth, ColorType, Decoder, Encoder, Limits, Transformations};
use qrcodegen::{QrCode, QrCodeEcc};
use quircs::Quirc;

use super::PictureError;

/// Longest accepted picture file: 16 MiB.
pub const MAX_PICTURE_BYTES: usize = 16 * 1024 * 1024;
/// Longest accepted side of a picture in pixels.
pub const MAX_PICTURE_SIDE: u32 = 8192;
/// Most accepted pixels of a picture. `quircs` sums the brightness in an `i32`: 8 Mi white
/// pixels are 2 139 095 040, just below its limit.
pub const MAX_PICTURE_PIXELS: usize = 8 * 1024 * 1024;

/// Pixels per side of one drawn module.
const MODULE: usize = 8;
/// White modules around the code, as the QR standard asks.
const QUIET: usize = 4;

pub(super) fn draw(text: &str) -> Result<Vec<u8>, PictureError> {
    let code = QrCode::encode_text(text, QrCodeEcc::Medium).map_err(|_| PictureError::NotDrawn)?;
    let modules = usize::try_from(code.size()).map_err(|_| PictureError::NotDrawn)?;
    let side = (modules + 2 * QUIET) * MODULE;
    let mut pixels = vec![u8::MAX; side * side];
    for (at, pixel) in pixels.iter_mut().enumerate() {
        // Outside the code `get_module` answers false, which is the quiet zone.
        let module = |pixel: usize| (pixel / MODULE) as i32 - QUIET as i32;
        if code.get_module(module(at % side), module(at / side)) {
            *pixel = 0;
        }
    }
    let side = u32::try_from(side).map_err(|_| PictureError::NotDrawn)?;
    encode(side, side, ColorType::Grayscale, &pixels).map_err(|_| PictureError::NotDrawn)
}

pub(super) fn encode(
    width: u32,
    height: u32,
    color: ColorType,
    pixels: &[u8],
) -> Result<Vec<u8>, png::EncodingError> {
    let mut file = Vec::new();
    let mut encoder = Encoder::new(&mut file, width, height);
    encoder.set_color(color);
    encoder.set_depth(BitDepth::Eight);
    let mut writer = encoder.write_header()?;
    writer.write_image_data(pixels)?;
    writer.finish()?;
    Ok(file)
}

/// The payloads of all QR codes in a picture.
pub(super) fn read(file: &[u8]) -> Result<Vec<Vec<u8>>, PictureError> {
    if file.len() > MAX_PICTURE_BYTES {
        return Err(PictureError::TooLarge);
    }
    // Both libraries index into tables computed from the picture; a panic on a crafted one
    // is contained here. Nothing outside the closure is shared with it.
    contained(|| {
        let (width, height, gray) = decode(file)?;
        Ok(identify(width, height, &gray))
    })
}

/// The payloads of all QR codes in 8-bit gray pixels, row by row.
pub(super) fn read_gray(
    width: usize,
    height: usize,
    gray: &[u8],
) -> Result<Vec<Vec<u8>>, PictureError> {
    let pixels = width.checked_mul(height).ok_or(PictureError::TooLarge)?;
    let side = MAX_PICTURE_SIDE as usize;
    if width > side || height > side || pixels > MAX_PICTURE_PIXELS {
        return Err(PictureError::TooLarge);
    }
    if gray.len() != pixels {
        return Err(PictureError::NotAPicture);
    }
    contained(|| Ok(identify(width, height, gray)))
}

/// Turns a panic of a picture library into a refusal.
fn contained<T>(work: impl FnOnce() -> Result<T, PictureError>) -> Result<T, PictureError> {
    catch_unwind(AssertUnwindSafe(work)).unwrap_or(Err(PictureError::NotAPicture))
}

fn identify(width: usize, height: usize, gray: &[u8]) -> Vec<Vec<u8>> {
    Quirc::new()
        .identify(width, height, gray)
        .filter_map(|code| code.ok()?.decode().ok())
        .map(|data| data.payload)
        .collect()
}

/// Decodes a PNG file into 8-bit gray, transparent parts over white.
fn decode(file: &[u8]) -> Result<(usize, usize, Vec<u8>), PictureError> {
    let limits = Limits {
        bytes: 4 * MAX_PICTURE_PIXELS,
    };
    let mut decoder = Decoder::new_with_limits(Cursor::new(file), limits);
    decoder.set_transformations(Transformations::EXPAND | Transformations::STRIP_16);
    let header = decoder
        .read_header_info()
        .map_err(|_| PictureError::NotAPicture)?;
    let (width, height) = header.size();
    let (columns, rows) = (width as usize, height as usize);
    if width > MAX_PICTURE_SIDE || height > MAX_PICTURE_SIDE || columns * rows > MAX_PICTURE_PIXELS
    {
        return Err(PictureError::TooLarge);
    }
    let mut reader = decoder.read_info().map_err(|_| PictureError::NotAPicture)?;
    let length = reader.output_buffer_size().ok_or(PictureError::TooLarge)?;
    let mut pixels = vec![0; length];
    let frame = reader
        .next_frame(&mut pixels)
        .map_err(|_| PictureError::NotAPicture)?;
    let gray: Vec<u8> = match frame.color_type {
        ColorType::Grayscale => pixels,
        ColorType::GrayscaleAlpha => pixels
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| over(p[0], p[1]))
            .collect(),
        ColorType::Rgb => pixels.as_chunks::<3>().0.iter().map(|p| luma(p)).collect(),
        ColorType::Rgba => pixels
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| over(luma(p), p[3]))
            .collect(),
        ColorType::Indexed => return Err(PictureError::NotAPicture),
    };
    if gray.len() != columns * rows {
        return Err(PictureError::NotAPicture);
    }
    Ok((columns, rows, gray))
}

/// The brightness of a pixel with integer weights of ITU-R BT.601 that sum to 256.
fn luma(pixel: &[u8]) -> u8 {
    let sum = 77 * u32::from(pixel[0]) + 150 * u32::from(pixel[1]) + 29 * u32::from(pixel[2]);
    (sum / 256) as u8
}

/// A gray value with this opacity over a white page.
fn over(gray: u8, alpha: u8) -> u8 {
    let (gray, alpha) = (u32::from(gray), u32::from(alpha));
    ((gray * alpha + 255 * (255 - alpha)) / 255) as u8
}
