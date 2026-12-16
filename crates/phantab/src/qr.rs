//! `phantab read-qr`: reads the authenticator QR codes in one picture (THREAT-MODEL SR-99). The picture is
//! whatever a web page drew, and the decoder checks its own arithmetic by panicking, which in a release
//! build ends the process. So the service never decodes in its own process: it starts this short-lived
//! child of the same program, gives it the PNG on stdin and reads the `otpauth://` texts it found, one a
//! line. The child has no environment, touches no file and no network, and a picture that breaks the
//! decoder ends only it. Nothing of the picture, and no other QR code's text, is ever written anywhere.

use std::ffi::OsString;
use std::io::{Cursor, Read as _, Write as _};
use std::path::PathBuf;
use std::process::{ExitCode, Stdio};

use process_wrap::tokio::{ChildWrapper, CommandWrap, KillOnDrop};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::time::Instant;
use zeroize::Zeroizing;

use crate::signin::Secret;

/// The first argument that starts the child. Not a command for people, so the help does not list it.
pub const ARG: &str = "read-qr";
/// The largest PNG the child reads, and the most pixels it decodes: a full-page picture at twice the
/// usual scale, with room.
const MOST_BYTES: u64 = 64 << 20;
const MOST_PIXELS: u64 = 64_000_000;
/// The most text a picture's codes are read from: far more than one setup page holds.
const MOST_TEXT: usize = 64 << 10;
const SCHEME: &str = "otpauth://";

/// The child: the PNG on stdin, its authenticator links on stdout.
#[must_use]
pub fn run() -> ExitCode {
    // The decoder's panics are expected here. Leaving from the hook keeps an abort, and the crash report
    // the system would write for it, out of a page's reach.
    std::panic::set_hook(Box::new(|_| std::process::exit(1)));
    let mut png = Zeroizing::new(Vec::new());
    if std::io::stdin().lock().take(MOST_BYTES + 1).read_to_end(&mut png).is_err()
        || png.len() as u64 > MOST_BYTES
    {
        return ExitCode::FAILURE;
    }
    let Some(links) = links_in(&png) else { return ExitCode::FAILURE };
    let mut out = std::io::stdout().lock();
    for link in &links {
        if out.write_all(link.as_bytes()).and_then(|()| out.write_all(b"\n")).is_err() {
            return ExitCode::FAILURE;
        }
    }
    if out.flush().is_ok() { ExitCode::SUCCESS } else { ExitCode::FAILURE }
}

/// The picture's authenticator links, each once; `None` when it is not a picture this reads.
fn links_in(png: &[u8]) -> Option<Vec<Zeroizing<String>>> {
    let (width, height, mut grey) = grey_of(png)?;
    let mut links = codes_in(width, height, &grey);
    if links.is_empty() {
        // A dark page may draw its code light on dark, which the decoder does not look for.
        grey.iter_mut().for_each(|p| *p = 255 - *p);
        links = codes_in(width, height, &grey);
    }
    Some(links)
}

fn codes_in(width: usize, height: usize, grey: &[u8]) -> Vec<Zeroizing<String>> {
    let pixel = |x: usize, y: usize| grey.get(y * width + x).copied().unwrap_or(255);
    let mut picture = rqrr::PreparedImage::prepare_from_greyscale(width, height, pixel);
    let mut links: Vec<Zeroizing<String>> = Vec::new();
    for grid in picture.detect_grids() {
        let Ok((_, text)) = grid.decode() else { continue };
        let text = Zeroizing::new(text);
        let ours = text.get(..SCHEME.len()).is_some_and(|s| s.eq_ignore_ascii_case(SCHEME))
            && !text.chars().any(char::is_control);
        if ours && !links.contains(&text) {
            links.push(text);
        }
    }
    links
}

/// The picture as one byte of brightness a pixel, with its width and height.
fn grey_of(png: &[u8]) -> Option<(usize, usize, Zeroizing<Vec<u8>>)> {
    let limits = png::Limits { bytes: usize::try_from(MOST_PIXELS * 4).ok()? };
    let mut decoder = png::Decoder::new_with_limits(Cursor::new(png), limits);
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().ok()?;
    let (width, height) = (reader.info().width, reader.info().height);
    if u64::from(width) * u64::from(height) > MOST_PIXELS {
        return None;
    }
    let mut pixels = Zeroizing::new(vec![0; reader.output_buffer_size()?]);
    let frame = reader.next_frame(&mut pixels).ok()?;
    let channels = frame.color_type.samples();
    let grey = pixels
        .get(..frame.buffer_size())?
        .chunks_exact(channels)
        .map(|p| match p {
            // The usual weights of red, green and blue, in 256ths.
            [r, g, b, ..] => {
                let sum = 77 * u32::from(*r) + 150 * u32::from(*g) + 29 * u32::from(*b);
                u8::try_from(sum >> 8).unwrap_or(255)
            }
            [grey, ..] => *grey,
            [] => 255,
        })
        .collect();
    Some((usize::try_from(width).ok()?, usize::try_from(height).ok()?, Zeroizing::new(grey)))
}

#[cfg(feature = "test-seams")]
tokio::task_local! {
    /// Test builds only: the program a test's child is, since a test's own program is not phantab.
    pub static PROGRAM_FOR_TEST: PathBuf;
}

fn program() -> Option<PathBuf> {
    #[cfg(feature = "test-seams")]
    if let Ok(program) = PROGRAM_FOR_TEST.try_with(Clone::clone) {
        return Some(program);
    }
    std::env::current_exe().ok()
}

/// One picture is decoded at a time: a large one takes hundreds of megabytes, and any number of pages may
/// ask at once.
static ONE: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(1);

/// The authenticator links in a PNG, read by the child until `deadline`. `None` when the child could not
/// answer: the picture broke it, or it ran out of time, waiting for another's included.
pub(crate) async fn read(png: &[u8], deadline: Instant) -> Option<Vec<Secret>> {
    let _one = tokio::time::timeout_at(deadline, ONE.acquire()).await.ok()?.ok()?;
    let mut child = spawn().ok()?;
    let read = tokio::time::timeout_at(deadline, finish(child.as_mut(), png)).await.ok().flatten();
    let _ = child.start_kill();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(2), child.wait()).await;
    read
}

fn spawn() -> std::io::Result<Box<dyn ChildWrapper>> {
    let program = program().ok_or(std::io::ErrorKind::NotFound)?;
    // Windows programs expect to find the system folder; nothing else of the service's is passed on.
    let system: Option<OsString> = if cfg!(windows) { std::env::var_os("SystemRoot") } else { None };
    let mut cmd = CommandWrap::with_new(program, |c| {
        c.arg(ARG).env_clear().stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        if let Some(root) = system {
            c.env("SystemRoot", root);
        }
    });
    #[cfg(windows)]
    {
        use process_wrap::tokio::{CreationFlags, JobObject};
        cmd.wrap(CreationFlags(windows::Win32::System::Threading::CREATE_NO_WINDOW));
        cmd.wrap(JobObject);
    }
    #[cfg(unix)]
    cmd.wrap(process_wrap::tokio::ProcessGroup::leader());
    cmd.wrap(KillOnDrop);
    let _no_pipe_ends = phantab_cdp::spawn_guard();
    cmd.spawn()
}

async fn finish(child: &mut dyn ChildWrapper, png: &[u8]) -> Option<Vec<Secret>> {
    let mut stdin = child.stdin().take()?;
    stdin.write_all(png).await.ok()?;
    stdin.shutdown().await.ok()?;
    drop(stdin);
    // One allocation at its final size, so no shorter copy of a key is left behind.
    let mut out = Zeroizing::new(Vec::with_capacity(MOST_TEXT + 1));
    child.stdout().take()?.take(MOST_TEXT as u64 + 1).read_to_end(&mut out).await.ok()?;
    if out.len() > MOST_TEXT || !child.wait().await.ok()?.success() {
        return None;
    }
    let text = std::str::from_utf8(&out).ok()?;
    Some(text.lines().filter(|l| !l.is_empty()).map(|l| Secret::new(l.to_owned())).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use phantab_testkit::qr::{OTHER_LINK as OTHER, SETUP_LINK as LINK, picture};

    fn found(png: &[u8]) -> Option<Vec<String>> {
        links_in(png).map(|l| l.iter().map(|t| t.to_string()).collect())
    }

    #[test]
    fn reads_a_code_dark_on_light_and_light_on_dark() {
        assert_eq!(found(&picture(&[LINK], false)), Some(vec![LINK.to_owned()]));
        assert_eq!(found(&picture(&[LINK], true)), Some(vec![LINK.to_owned()]));
    }

    #[test]
    fn reads_every_different_code_and_each_once() {
        let mut two = found(&picture(&[LINK, OTHER], false)).unwrap();
        two.sort();
        assert_eq!(two, [LINK, OTHER]);
        assert_eq!(found(&picture(&[LINK, LINK], false)), Some(vec![LINK.to_owned()]));
    }

    #[test]
    fn another_qr_code_s_text_never_leaves() {
        assert_eq!(found(&picture(&["https://example.com/app"], false)), Some(Vec::new()));
        assert_eq!(found(&picture(&["otpauth://totp/a\nb?secret=JBSWY3DPEHPK3PXP"], false)), Some(vec![]));
        assert_eq!(found(&picture(&[], false)), Some(Vec::new()));
    }

    #[test]
    fn what_is_not_a_png_is_not_read() {
        assert_eq!(found(b"not a picture"), None);
        let whole = picture(&[LINK], false);
        assert_eq!(found(&whole[..whole.len() / 2]), None);
    }
}
