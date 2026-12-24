//! Nix's own base32: its own alphabet, and the bits run backwards.

const ALPHABET: &[u8; 32] = b"0123456789abcdfghijklmnpqrsvwxyz";

fn digit(c: u8) -> Option<u8> {
    ALPHABET.iter().position(|a| *a == c).map(|i| i as u8)
}

pub fn encode(bytes: &[u8]) -> String {
    let len = (bytes.len() * 8).div_ceil(5);
    (0..len)
        .rev()
        .map(|n| {
            let (i, shift) = (n * 5 / 8, n * 5 % 8);
            let high = bytes.get(i + 1).copied().unwrap_or(0);
            let pair = u16::from_le_bytes([bytes[i], high]);
            ALPHABET[(pair >> shift & 0x1f) as usize] as char
        })
        .collect()
}

pub fn decode<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != (N * 8).div_ceil(5) {
        return None;
    }
    let mut bytes = [0; N];
    for (n, c) in text.bytes().rev().enumerate() {
        let (i, shift) = (n * 5 / 8, n * 5 % 8);
        let [low, high] = (u16::from(digit(c)?) << shift).to_le_bytes();
        bytes[i] |= low;
        match bytes.get_mut(i + 1) {
            Some(next) => *next |= high,
            None if high != 0 => return None,
            None => {}
        }
    }
    Some(bytes)
}

/// Is this the hash part of a store path (`/nix/store/<this>-name`)?
pub fn is_store_hash(text: &str) -> bool {
    text.len() == 32 && text.bytes().all(|c| digit(c).is_some())
}

/// The first 60 bits of a store hash. Short enough to send a whole store's list to every peer,
/// long enough to never collide in practice. A collision would only cost a wasted question.
pub fn short(store_hash: &str) -> u64 {
    store_hash.bytes().take(12).fold(0, |n, c| n << 5 | u64::from(digit(c).unwrap_or(0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_nix() {
        // nix hash convert --hash-algo sha256 --to nix32 e3b0c442...
        let empty = data_encoding::HEXLOWER
            .decode(b"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap();
        let text = "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
        assert_eq!(encode(&empty), text);
        assert_eq!(decode::<32>(text).unwrap().as_slice(), empty);
    }

    #[test]
    fn refuses_garbage() {
        let good = "0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
        assert!(decode::<32>(&good[1..]).is_none(), "too short");
        assert!(decode::<32>(&good.replace('0', "e")).is_none(), "not in the alphabet");
        assert!(decode::<32>(&good.replacen('0', "z", 1)).is_none(), "does not fit 32 bytes");
        assert!(!is_store_hash("../../../../etc/passwd/aaaaaaaaa"));
    }
}
