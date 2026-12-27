//! Random bytes from the kernel, for CHAP challenges (ADR-0130).

use std::io;

use riscsi_iscsi::{CHALLENGE_LEN, ChapChallenge};

/// Fill `buf` from `getrandom(2)`, which blocks only until the kernel's
/// pool is first seeded.
pub fn fill(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = &mut buf[filled..];
        // SAFETY: `rest` is a live, writable buffer of `rest.len()` bytes,
        // and getrandom writes at most that many.
        let got = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        match usize::try_from(got) {
            Ok(count) => filled += count,
            Err(_) => {
                let error = io::Error::last_os_error();
                if error.kind() != io::ErrorKind::Interrupted {
                    return Err(error);
                }
            }
        }
    }
    Ok(())
}

/// A fresh `CHAP_I` and `CHAP_C` for one login.
pub fn chap_challenge() -> io::Result<ChapChallenge> {
    let mut bytes = [0_u8; CHALLENGE_LEN + 1];
    fill(&mut bytes)?;
    let (identifier, challenge) = bytes.split_first().expect("not empty");
    Ok(ChapChallenge {
        identifier: *identifier,
        challenge: challenge.try_into().expect("CHALLENGE_LEN bytes"),
    })
}

/// A random UUID (version 4, RFC 9562 5.4) in its 8-4-4-4-12 lowercase
/// hexadecimal form, which names the Block Device of an Export (ADR-0149).
pub fn uuid_v4() -> io::Result<String> {
    let mut bytes = [0_u8; 16];
    fill(&mut bytes)?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    ))
}

#[cfg(test)]
mod tests;
