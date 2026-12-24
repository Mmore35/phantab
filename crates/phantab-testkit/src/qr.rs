//! Pictures of a two-factor setup page: QR codes as a PNG the size Chrome's screenshot of them would be,
//! and the made-up authenticator links the setup-key tests use (`fixtures/setup/qr.html` draws the same
//! two).

use std::io::Cursor;

/// What the fixture site's setup page shows. Made up: no account has either key.
pub const SETUP_LINK: &str =
    "otpauth://totp/Example:ana?secret=JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP&issuer=Example";
/// The key in [`SETUP_LINK`].
pub const SETUP_KEY: &str = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
/// A second account's, on the same page.
pub const OTHER_LINK: &str =
    "otpauth://totp/Example:bo?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&issuer=Example";

/// Pixels a module of a drawn code has, and modules of blank around it, as a code needs.
const SCALE: usize = 4;
const MARGIN: usize = 4;

/// The codes side by side as a PNG, coloured with alpha as Chrome writes a screenshot. No code: an empty
/// page.
///
/// # Panics
/// When a text is too long for a QR code.
#[must_use]
#[expect(clippy::expect_used, reason = "a test's own made-up text; the panic is the test's failure")]
pub fn picture(codes: &[&str], light_on_dark: bool) -> Vec<u8> {
    let codes: Vec<qrcode::QrCode> =
        codes.iter().map(|c| qrcode::QrCode::new(c.as_bytes()).expect("the text fits a code")).collect();
    let side = |c: &qrcode::QrCode| (c.width() + 2 * MARGIN) * SCALE;
    let width = codes.iter().map(side).sum::<usize>().max(160);
    let height = codes.iter().map(side).max().unwrap_or(160);
    let (ink, paper) = if light_on_dark { (255, 0) } else { (0, 255) };
    let mut grey = vec![paper; width * height];
    let mut left = 0;
    for code in &codes {
        let modules = code.to_colors();
        for y in 0..code.width() * SCALE {
            for x in 0..code.width() * SCALE {
                if modules[y / SCALE * code.width() + x / SCALE] == qrcode::Color::Dark {
                    grey[(y + MARGIN * SCALE) * width + left + MARGIN * SCALE + x] = ink;
                }
            }
        }
        left += side(code);
    }
    let pixels: Vec<u8> = grey.iter().flat_map(|g| [*g, *g, *g, 255]).collect();
    let mut out = Cursor::new(Vec::new());
    let pixels_of = |n: usize| u32::try_from(n).expect("a small picture");
    let mut encoder = png::Encoder::new(&mut out, pixels_of(width), pixels_of(height));
    encoder.set_color(png::ColorType::Rgba);
    encoder.set_depth(png::BitDepth::Eight);
    encoder.write_header().and_then(|mut w| w.write_image_data(&pixels)).expect("written to memory");
    out.into_inner()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fixture page draws the codes of these two links: their modules, row by row, as hex.
    #[test]
    fn the_setup_page_draws_the_links_the_tests_look_for() {
        let page = crate::fixture_source("setup/qr").unwrap();
        for link in [SETUP_LINK, OTHER_LINK, "https://example.com/app"] {
            let code = qrcode::QrCode::new(link.as_bytes()).unwrap();
            let mut bits: Vec<u8> =
                code.to_colors().iter().map(|c| u8::from(*c == qrcode::Color::Dark)).collect();
            while !bits.len().is_multiple_of(4) {
                bits.push(0);
            }
            let hex: String = bits
                .chunks(4)
                .map(|b| char::from_digit(b.iter().fold(0, |n, b| n * 2 + u32::from(*b)), 16).unwrap())
                .collect();
            assert!(page.contains(&format!("[{},'{hex}']", code.width())), "[{},'{hex}']", code.width());
        }
    }
}
