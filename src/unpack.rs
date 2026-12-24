//! Unpacks a zstd stream (or one that is not packed at all) piece by piece.

use anyhow::{Result, ensure};
use bytes::{Buf, Bytes};
use zstd::stream::raw::{DParameter, Decoder, Operation};

pub struct Unpacker {
    /// `None`: nothing to unpack.
    zstd: Option<Decoder<'static>>,
    input: Bytes,
    /// The last piece filled its buffer, so there may be more without new input.
    full: bool,
}

impl Unpacker {
    pub fn plain() -> Self {
        Self { zstd: None, input: Bytes::new(), full: false }
    }

    /// `window_log`: how much memory the sender may make us use, as a power of two.
    pub fn zstd(window_log: u32) -> Result<Self> {
        let mut zstd = Decoder::new()?;
        zstd.set_parameter(DParameter::WindowLogMax(window_log))?;
        Ok(Self { zstd: Some(zstd), ..Self::plain() })
    }

    /// Only after [`Self::next`] returned `None`.
    pub fn feed(&mut self, input: Bytes) {
        self.input = input;
    }

    /// The next piece. `None`: feed me.
    pub fn next(&mut self) -> Result<Option<Bytes>> {
        let Some(zstd) = &mut self.zstd else {
            return Ok(Some(std::mem::take(&mut self.input)).filter(|piece| !piece.is_empty()));
        };
        while self.full || !self.input.is_empty() {
            let mut out = vec![0; 128 * 1024];
            let status = zstd.run_on_buffers(&self.input, &mut out)?;
            self.input.advance(status.bytes_read);
            self.full = status.bytes_written == out.len();
            if status.bytes_written > 0 {
                out.truncate(status.bytes_written);
                return Ok(Some(out.into()));
            }
            ensure!(status.bytes_read > 0 || self.input.is_empty(), "stuck in broken zstd data");
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unpack(mut unpacker: Unpacker, packed: &[u8], chunk: usize) -> Result<Vec<u8>> {
        let mut all = vec![];
        for input in packed.chunks(chunk) {
            unpacker.feed(Bytes::copy_from_slice(input));
            while let Some(piece) = unpacker.next()? {
                assert!(!piece.is_empty());
                all.extend(piece);
            }
        }
        Ok(all)
    }

    #[test]
    fn gives_back_what_was_packed() {
        // half of it hard to pack, half of it easy
        let mut data: Vec<u8> =
            (0..300_000u32).flat_map(|n| blake3::hash(&n.to_le_bytes()).as_bytes()[..2].to_vec()).collect();
        data.extend(vec![7; 3_000_000]);
        let packed = zstd::encode_all(&data[..], 3).unwrap();
        for chunk in [1000, 70_000, packed.len()] {
            assert!(unpack(Unpacker::zstd(23).unwrap(), &packed, chunk).unwrap() == data);
            assert!(unpack(Unpacker::plain(), &data, chunk).unwrap() == data);
        }
        assert!(unpack(Unpacker::zstd(23).unwrap(), &packed, 1).unwrap() == data);
    }

    #[test]
    fn survives_bad_input() {
        assert!(unpack(Unpacker::zstd(23).unwrap(), &[42; 5000], 100).is_err(), "not zstd at all");

        let mut packed = zstd::encode_all(&[9; 100_000][..], 3).unwrap();
        packed.truncate(packed.len() / 2);
        assert!(unpack(Unpacker::zstd(23).unwrap(), &packed, 10).is_ok_and(|data| data.len() < 100_000), "cut off");

        // wants 2 GB of memory
        let mut greedy = zstd::Encoder::new(vec![], 1).unwrap();
        greedy.long_distance_matching(true).unwrap();
        greedy.window_log(31).unwrap();
        std::io::copy(&mut &vec![1; 1_000_000][..], &mut greedy).unwrap();
        let greedy = greedy.finish().unwrap();
        assert!(unpack(Unpacker::zstd(23).unwrap(), &greedy, 5000).is_err(), "too greedy");
    }
}
