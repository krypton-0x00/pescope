//! Bounds-checked, little-endian reader.
//!
//! All PE parsing goes through this type. It never panics: out-of-range
//! reads produce [`PeError::Truncated`], which is what makes it safe to
//! point the tool at hostile or corrupted samples.

use crate::error::{PeError, Result};

#[derive(Clone, Copy)]
pub struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub fn data(&self) -> &'a [u8] {
        self.data
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    /// Return a sub-slice, or a descriptive error if it does not fit.
    pub fn bytes(&self, offset: usize, len: usize) -> Result<&'a [u8]> {
        let end = offset
            .checked_add(len)
            .ok_or_else(|| PeError::parse("offset overflow"))?;
        self.data.get(offset..end).ok_or(PeError::Truncated {
            offset,
            needed: len,
            available: self.data.len().saturating_sub(offset),
        })
    }

    pub fn u8(&self, offset: usize) -> Result<u8> {
        Ok(self.bytes(offset, 1)?[0])
    }

    pub fn u16(&self, offset: usize) -> Result<u16> {
        let b = self.bytes(offset, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn u32(&self, offset: usize) -> Result<u32> {
        let b = self.bytes(offset, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn u64(&self, offset: usize) -> Result<u64> {
        let b = self.bytes(offset, 8)?;
        let mut raw = [0u8; 8];
        raw.copy_from_slice(b);
        Ok(u64::from_le_bytes(raw))
    }

    /// Read a NUL-terminated, UTF-8 (lossy) string.
    ///
    /// `max_len` is a hard cap so a hostile file cannot make us scan
    /// megabytes looking for a missing terminator. Returns `None` for
    /// empty strings and unmapped offsets.
    pub fn cstring(&self, offset: usize, max_len: usize) -> Option<String> {
        let tail = self.data.get(offset..)?;
        let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        let end = end.min(max_len);
        if end == 0 {
            return None;
        }
        Some(String::from_utf8_lossy(&tail[..end]).trim_end().to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_little_endian_values() {
        let data = [0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00];
        let reader = Reader::new(&data);
        assert_eq!(reader.u16(0).unwrap(), 0x5a4d);
        assert_eq!(reader.u32(4).unwrap(), 3);
        assert_eq!(reader.u64(0).unwrap(), 0x0000_0003_0090_5a4d);
    }

    #[test]
    fn out_of_range_read_is_an_error() {
        let data = [1, 2, 3];
        let reader = Reader::new(&data);
        assert!(reader.u32(1).is_err());
        assert!(reader.bytes(usize::MAX, 2).is_err());
    }

    #[test]
    fn cstring_stops_at_nul_and_honours_cap() {
        let data = b"hello\0world\0";
        let reader = Reader::new(data);
        assert_eq!(reader.cstring(0, 64).unwrap(), "hello");
        assert_eq!(reader.cstring(6, 2).unwrap(), "wo");
        assert_eq!(reader.cstring(0, 512).unwrap().len(), 5);
        assert!(reader.cstring(100, 512).is_none());
    }
}
