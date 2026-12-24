//! Writes a store path as a NAR, nix's archive format, straight from the files on disk.

use std::{
    fs::{self, File},
    io::{self, Read, Seek, SeekFrom, Write},
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::Path,
};

/// Writes `path` to `out`, leaving out the first `skip` bytes. That is how a transfer which broke
/// off continues with another peer: the same path gives the same bytes on every machine.
pub fn write(path: &Path, skip: u64, out: &mut impl Write) -> io::Result<()> {
    let mut nar = Nar { out, skip };
    nar.string(b"nix-archive-1")?;
    nar.node(path)
}

struct Nar<'a, W> {
    out: &'a mut W,
    skip: u64,
}

impl<W: Write> Nar<'_, W> {
    fn bytes(&mut self, bytes: &[u8]) -> io::Result<()> {
        let skipped = self.skip.min(bytes.len() as u64);
        self.skip -= skipped;
        self.out.write_all(&bytes[skipped as usize..])
    }

    /// Everything is padded with zeros to a multiple of 8.
    fn padding(&mut self, len: u64) -> io::Result<()> {
        self.bytes(&[0; 8][..(len.wrapping_neg() % 8) as usize])
    }

    fn string(&mut self, text: &[u8]) -> io::Result<()> {
        self.bytes(&(text.len() as u64).to_le_bytes())?;
        self.bytes(text)?;
        self.padding(text.len() as u64)
    }

    fn strings(&mut self, texts: &[&[u8]]) -> io::Result<()> {
        texts.iter().try_for_each(|text| self.string(text))
    }

    fn node(&mut self, path: &Path) -> io::Result<()> {
        let meta = fs::symlink_metadata(path)?;
        self.strings(&[b"(", b"type"])?;
        if meta.is_symlink() {
            let target = fs::read_link(path)?;
            self.strings(&[b"symlink", b"target", target.as_os_str().as_bytes()])?;
        } else if meta.is_dir() {
            self.string(b"directory")?;
            let mut names = fs::read_dir(path)?
                .map(|entry| entry.map(|entry| entry.file_name()))
                .collect::<io::Result<Vec<_>>>()?;
            names.sort();
            for name in names {
                self.strings(&[b"entry", b"(", b"name", name.as_bytes(), b"node"])?;
                self.node(&path.join(name))?;
                self.string(b")")?;
            }
        } else {
            self.string(b"regular")?;
            if meta.permissions().mode() & 0o100 != 0 {
                self.strings(&[b"executable", b""])?;
            }
            self.string(b"contents")?;
            self.file(path, meta.len())?;
        }
        self.string(b")")
    }

    fn file(&mut self, path: &Path, len: u64) -> io::Result<()> {
        self.bytes(&len.to_le_bytes())?;
        let mut file = File::open(path)?;
        let skipped = self.skip.min(len);
        self.skip -= skipped;
        file.seek(SeekFrom::Start(skipped))?;

        let mut left = len - skipped;
        let mut buf = vec![0; 256 * 1024];
        while left > 0 {
            let want = left.min(buf.len() as u64) as usize;
            file.read_exact(&mut buf[..want])?;
            self.out.write_all(&buf[..want])?;
            left -= want as u64;
        }
        self.padding(len)
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// A tree with every kind of thing a store path can contain.
    pub fn sample(root: &Path) {
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::create_dir_all(root.join("empty dir")).unwrap();
        fs::write(root.join("bin/tool"), "#!/bin/sh\necho hi\n").unwrap();
        fs::set_permissions(root.join("bin/tool"), PermissionsExt::from_mode(0o555)).unwrap();
        fs::write(root.join("empty"), "").unwrap();
        fs::write(root.join("eight ch"), "12345678").unwrap();
        fs::write(root.join("bin.txt"), vec![7; 700_001]).unwrap();
        std::os::unix::fs::symlink("bin/tool", root.join("link")).unwrap();
        std::os::unix::fs::symlink("/nowhere", root.join("dangling")).unwrap();
    }

    fn dump(path: &Path, skip: u64) -> Vec<u8> {
        let mut out = vec![];
        write(path, skip, &mut out).unwrap();
        out
    }

    #[test]
    fn continues_at_any_byte() {
        let root = std::env::temp_dir().join(format!("irohix-nar-{}", std::process::id()));
        sample(&root);
        let whole = dump(&root, 0);
        let len = whole.len();
        for skip in (0..3000).chain((3000..len).step_by(9973)).chain(len - 200..=len) {
            assert!(dump(&root, skip as u64) == whole[skip..], "skip {skip}");
        }
        fs::remove_dir_all(root).unwrap();
    }

    /// Compares with `nix-store --dump` where nix is around, so not in the build sandbox.
    #[test]
    fn same_bytes_as_nix() {
        let root = std::env::temp_dir().join(format!("irohix-dump-{}", std::process::id()));
        sample(&root);
        let nix = std::process::Command::new("nix-store").arg("--dump").arg(&root).output();
        let ours = dump(&root, 0);
        fs::remove_dir_all(root).unwrap();
        match nix {
            Ok(nix) if nix.status.success() => assert!(nix.stdout == ours),
            _ => eprintln!("skipped: no nix here"),
        }
    }
}
