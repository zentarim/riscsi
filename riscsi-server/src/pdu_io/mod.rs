//! Ad hoc PDU read/write for Main-runtime Login and Discovery I/O.

use std::io::{self, ErrorKind};

use std::fmt;

use riscsi_iscsi::{
    BHS_LENGTH, DIGEST_LENGTH, Digest, Pdu, bhs_opcode, data_segment_padded_len, decode_pdu,
    digest_trailer, encode_pdu, total_ahs_length,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::connection_close::HeaderFault;

/// Digests negotiated for Full Feature Phase. Login PDUs carry none.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PduDigests {
    pub header: Digest,
    pub data: Digest,
}

impl PduDigests {
    pub const NONE: Self = Self {
        header: Digest::None,
        data: Digest::None,
    };
}

/// One Full Feature Phase PDU off the wire: decoded, or as its frame, the BHS
/// then the data segment without padding or digest.
#[derive(Debug)]
pub enum FfpRead<T = Pdu> {
    Pdu(T),
    /// The Data-Digest failed. Holds the BHS of the PDU to reject.
    BadDataDigest(Box<[u8; BHS_LENGTH]>),
}

/// Why a PDU could not be read off the wire.
#[derive(Debug)]
pub enum FrameError {
    /// A header the Connection cannot take. The length that frames the next
    /// PDU can no longer be trusted, so the Connection ends.
    Header(HeaderFault),
    /// The socket failed.
    Io(io::Error),
}

impl From<io::Error> for FrameError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<FrameError> for io::Error {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::Header(fault) => Self::new(ErrorKind::InvalidData, fault),
            FrameError::Io(error) => error,
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(fault) => write!(formatter, "{fault}"),
            Self::Io(error) => write!(formatter, "{error}"),
        }
    }
}

#[cfg(test)]
pub async fn read_pdu(stream: &mut TcpStream) -> io::Result<Option<Pdu>> {
    read_pdu_max(stream, usize::MAX).await
}

pub async fn read_pdu_max(stream: &mut TcpStream, max_data: usize) -> io::Result<Option<Pdu>> {
    match read_framed(stream, max_data, PduDigests::NONE)
        .await
        .map_err(io::Error::from)?
    {
        None => Ok(None),
        Some(FfpRead::Pdu(wire)) => decode(&wire).map(Some),
        Some(FfpRead::BadDataDigest(_)) => Err(proto_err("digest failure without a digest")),
    }
}

/// Reads one PDU as `read_ffp_frame` does, and decodes it.
#[cfg(test)]
pub async fn read_ffp_pdu(
    stream: &mut TcpStream,
    digests: PduDigests,
) -> io::Result<Option<FfpRead>> {
    Ok(match read_ffp_frame(stream, usize::MAX, digests).await? {
        None => None,
        Some(FfpRead::Pdu(wire)) => Some(FfpRead::Pdu(decode(&wire)?)),
        Some(FfpRead::BadDataDigest(bhs)) => Some(FfpRead::BadDataDigest(bhs)),
    })
}

/// Reads one PDU and checks its digests, leaving it undecoded so that a PDU of
/// any opcode can be answered. A bad Header-Digest is an error, because the
/// length that frames the next PDU can no longer be trusted, and so is a data
/// segment longer than `max_data`, which is not read (RFC 7143 11.10, 13.12).
pub async fn read_ffp_frame(
    stream: &mut TcpStream,
    max_data: usize,
    digests: PduDigests,
) -> Result<Option<FfpRead<Vec<u8>>>, FrameError> {
    read_framed(stream, max_data, digests).await
}

async fn read_framed(
    stream: &mut TcpStream,
    max_data: usize,
    digests: PduDigests,
) -> Result<Option<FfpRead<Vec<u8>>>, FrameError> {
    let mut bhs = [0u8; BHS_LENGTH];
    match stream.read_exact(&mut bhs).await {
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    if digests.header == Digest::Crc32c {
        let trailer = read_trailer(stream).await?;
        if digest_trailer(&bhs) != trailer {
            return Err(FrameError::Header(HeaderFault::Digest));
        }
    }
    if total_ahs_length(&bhs) != 0 {
        return Err(FrameError::Header(HeaderFault::Unsupported {
            opcode: bhs_opcode(&bhs),
            reason: riscsi_iscsi::UNSUPPORTED_AHS,
        }));
    }
    let data_len = ((bhs[5] as usize) << 16) | ((bhs[6] as usize) << 8) | (bhs[7] as usize);
    if data_len > max_data {
        return Err(FrameError::Header(HeaderFault::OverLimit {
            length: data_len,
            limit: max_data,
        }));
    }
    let padded = data_segment_padded_len(data_len);
    let mut body = vec![0u8; padded];
    if padded > 0 {
        stream.read_exact(&mut body).await?;
    }
    if digests.data == Digest::Crc32c && data_len > 0 {
        let trailer = read_trailer(stream).await?;
        if digest_trailer(&body) != trailer {
            return Ok(Some(FfpRead::BadDataDigest(Box::new(bhs))));
        }
    }
    let mut wire = Vec::with_capacity(BHS_LENGTH + data_len);
    wire.extend_from_slice(&bhs);
    if data_len > 0 {
        wire.extend_from_slice(&body[..data_len]);
    }
    Ok(Some(FfpRead::Pdu(wire)))
}

fn decode(wire: &[u8]) -> io::Result<Pdu> {
    decode_pdu(wire).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))
}

async fn read_trailer(stream: &mut TcpStream) -> io::Result<[u8; DIGEST_LENGTH]> {
    let mut trailer = [0u8; DIGEST_LENGTH];
    stream.read_exact(&mut trailer).await?;
    Ok(trailer)
}

pub async fn write_pdu(stream: &mut TcpStream, pdu: &Pdu) -> io::Result<()> {
    write_ffp_pdu(stream, pdu, PduDigests::NONE).await
}

pub async fn write_ffp_pdu(
    stream: &mut TcpStream,
    pdu: &Pdu,
    digests: PduDigests,
) -> io::Result<()> {
    let wire = encode_pdu(pdu).map_err(|error| io::Error::new(ErrorKind::InvalidData, error))?;
    write_wire(stream, &wire, digests).await
}

/// Writes an encoded PDU (BHS plus padded data segment), adding its digests.
pub async fn write_wire(
    stream: &mut TcpStream,
    wire: &[u8],
    digests: PduDigests,
) -> io::Result<()> {
    let sealed = seal_wire(wire, digests);
    stream.write_all(&sealed).await?;
    stream.flush().await
}

fn seal_wire(wire: &[u8], digests: PduDigests) -> Vec<u8> {
    let (bhs, body) = wire.split_at(BHS_LENGTH);
    let mut sealed = Vec::with_capacity(wire.len() + 2 * DIGEST_LENGTH);
    sealed.extend_from_slice(bhs);
    if digests.header == Digest::Crc32c {
        sealed.extend_from_slice(&digest_trailer(bhs));
    }
    sealed.extend_from_slice(body);
    if digests.data == Digest::Crc32c && !body.is_empty() {
        sealed.extend_from_slice(&digest_trailer(body));
    }
    sealed
}

fn proto_err(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests;
