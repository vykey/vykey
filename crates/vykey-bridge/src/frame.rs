//! Framing shared by native messaging and the local socket: a 32-bit
//! length in native byte order (little-endian on every supported
//! platform), then that many bytes of UTF-8 JSON.

use std::io::{self, Read, Write};

/// Largest message accepted. Browsers refuse host → extension messages
/// over 1 MiB, and no request comes near it.
pub const MAX_FRAME: usize = 1024 * 1024;

/// Reads one frame; `Ok(None)` on a clean end of stream.
pub fn read(r: &mut impl Read) -> io::Result<Option<Vec<u8>>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes is over the limit"),
        ));
    }
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

pub fn write(w: &mut impl Write, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "frame over the limit",
        ));
    }
    w.write_all(&(data.len() as u32).to_ne_bytes())?;
    w.write_all(data)?;
    w.flush()
}

/// Serialises `msg` and writes it as one frame.
pub fn write_json(w: &mut impl Write, msg: &impl serde::Serialize) -> io::Result<()> {
    let data = serde_json::to_vec(msg).map_err(io::Error::other)?;
    write(w, &data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_eof() {
        let mut buf = Vec::new();
        write(&mut buf, b"{\"a\":1}").unwrap();
        write(&mut buf, b"").unwrap();
        let mut r = buf.as_slice();
        assert_eq!(read(&mut r).unwrap().unwrap(), b"{\"a\":1}");
        assert_eq!(read(&mut r).unwrap().unwrap(), b"");
        assert!(read(&mut r).unwrap().is_none());
    }

    #[test]
    fn rejects_oversized() {
        let len = (MAX_FRAME as u32 + 1).to_ne_bytes();
        assert!(read(&mut len.as_slice()).is_err());
        // Truncated body.
        let mut buf = 10u32.to_ne_bytes().to_vec();
        buf.extend_from_slice(b"abc");
        assert!(read(&mut buf.as_slice()).is_err());
    }
}
