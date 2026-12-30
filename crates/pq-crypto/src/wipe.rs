//! Buffers that do not leave copies of secrets behind when they grow.

use std::io::{self, Write};

use serde::Serialize;
use zeroize::Zeroizing;

use crate::error::{Result, VaultError};

/// A growable byte sink for secret data.
///
/// A plain `Vec` frees its old allocation without wiping it when it grows, which leaves
/// partial copies in RAM. This buffer wipes every allocation it outgrows.
#[derive(Default)]
pub struct WipingBuffer(Zeroizing<Vec<u8>>);

impl WipingBuffer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn into_inner(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl Write for WipingBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        let needed = self.0.len() + data.len();
        if needed > self.0.capacity() {
            let capacity = needed.max(self.0.capacity() * 2).max(4096);
            let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
            grown.extend_from_slice(&self.0);
            self.0 = grown; // the outgrown buffer is wiped on drop
        }
        self.0.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Serializes a value that contains secrets to JSON without leaving partial copies behind.
pub fn to_secret_json<T: Serialize + ?Sized>(value: &T, pretty: bool) -> Result<Zeroizing<String>> {
    let mut buf = WipingBuffer::new();
    if pretty {
        serde_json::to_writer_pretty(&mut buf, value)
    } else {
        serde_json::to_writer(&mut buf, value)
    }
    .map_err(|e| VaultError::InvalidFormat(format!("failed to serialize JSON: {e}")))?;

    let bytes = std::mem::take(&mut *buf.into_inner());
    Ok(Zeroizing::new(
        String::from_utf8(bytes).expect("serde_json writes valid UTF-8"),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wiping_buffer_keeps_content_while_growing() {
        let mut buf = WipingBuffer::new();
        let mut expected = Vec::new();
        for i in 0..2000u32 {
            let chunk = vec![i as u8; (i % 37) as usize];
            buf.write_all(&chunk).unwrap();
            expected.extend_from_slice(&chunk);
        }
        assert_eq!(*buf.into_inner(), expected);
    }
}
