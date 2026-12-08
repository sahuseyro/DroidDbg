use std::io::{Read, Write};

use serde::{de::DeserializeOwned, Serialize};

use crate::ProtoError;

pub const MAX_JSON_LEN: usize = 4 * 1024 * 1024;
pub const MAX_PAYLOAD_LEN: usize = 64 * 1024 * 1024;

/// A decoded frame: the typed message plus its raw byte payload.
#[derive(Debug, Clone, PartialEq)]
pub struct Frame<T> {
    pub msg: T,
    pub payload: Vec<u8>,
}

pub fn write_frame<W: Write, T: Serialize>(
    w: &mut W,
    msg: &T,
    payload: &[u8],
) -> Result<(), ProtoError> {
    let json = serde_json::to_vec(msg)?;
    if json.len() > MAX_JSON_LEN {
        return Err(ProtoError::TooLarge {
            what: "json",
            len: json.len(),
        });
    }
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(ProtoError::TooLarge {
            what: "payload",
            len: payload.len(),
        });
    }
    let mut buf = Vec::with_capacity(8 + json.len() + payload.len());
    buf.extend_from_slice(&(json.len() as u32).to_le_bytes());
    buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    buf.extend_from_slice(&json);
    buf.extend_from_slice(payload);
    w.write_all(&buf)?;
    w.flush()?;
    Ok(())
}

/// Reads one frame. Returns `ProtoError::Closed` on a clean end of stream.
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> Result<Frame<T>, ProtoError> {
    let mut header = [0u8; 8];
    match r.read_exact(&mut header) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Err(ProtoError::Closed),
        Err(e) => return Err(e.into()),
    }
    let json_len = u32::from_le_bytes(header[0..4].try_into().unwrap()) as usize;
    let payload_len = u32::from_le_bytes(header[4..8].try_into().unwrap()) as usize;
    if json_len > MAX_JSON_LEN {
        return Err(ProtoError::TooLarge {
            what: "json",
            len: json_len,
        });
    }
    if payload_len > MAX_PAYLOAD_LEN {
        return Err(ProtoError::TooLarge {
            what: "payload",
            len: payload_len,
        });
    }
    let mut json = vec![0u8; json_len];
    r.read_exact(&mut json)?;
    let mut payload = vec![0u8; payload_len];
    r.read_exact(&mut payload)?;
    Ok(Frame {
        msg: serde_json::from_slice(&json)?,
        payload,
    })
}
