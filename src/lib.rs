//! Shared helpers for `cargo-fuzz` targets.
//!
//! A target feeds untrusted bytes into one of these helpers. A helper panics
//! only when an invariant fails. It does not interpret the bytes as instructions.

use std::fmt::Debug;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// One fuzz input split into a chunk size and a byte stream.
///
/// The first byte is the chunk size. Zero becomes 1. An empty input is rejected.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChunkedInput<'a> {
    size: usize,
    stream: &'a [u8],
}

impl<'a> ChunkedInput<'a> {
    /// Split `data` into a chunk size and the remaining stream.
    pub fn split(data: &'a [u8]) -> Option<Self> {
        let (&size, stream) = data.split_first()?;
        Some(Self {
            size: usize::from(size).max(1),
            stream,
        })
    }

    /// Chunk size in bytes. The value is at least 1.
    pub fn size(self) -> usize {
        self.size
    }

    /// Bytes after the size prefix.
    pub fn stream(self) -> &'a [u8] {
        self.stream
    }

    /// Successive chunks of [`Self::stream`].
    pub fn chunks(self) -> std::slice::Chunks<'a, u8> {
        self.stream.chunks(self.size)
    }
}

/// Assert that `parse` returns the same value for one buffer and for `size` chunks.
pub fn assert_chunked_matches_whole<T, F>(stream: &[u8], size: usize, mut parse: F)
where
    T: Debug + PartialEq,
    F: FnMut(&[&[u8]]) -> T,
{
    let size = size.max(1);
    let whole = parse(&[stream]);
    let chunks: Vec<&[u8]> = stream.chunks(size).collect();
    let split = parse(&chunks);
    assert_eq!(whole, split);
}

/// Assert that `decode(encode(value))` restores `value`.
pub fn assert_round_trip<T, E, Enc, Dec>(value: &T, encode: Enc, decode: Dec)
where
    T: Debug + PartialEq,
    E: Debug,
    Enc: FnOnce(&T) -> Result<Vec<u8>, E>,
    Dec: FnOnce(&[u8]) -> Result<T, E>,
{
    let encoded = encode(value);
    assert!(
        encoded.is_ok(),
        "encode failed: {:?}",
        encoded.as_ref().err()
    );
    let Ok(encoded) = encoded else {
        return;
    };
    let decoded = decode(&encoded);
    assert!(
        decoded.is_ok(),
        "decode failed: {:?}",
        decoded.as_ref().err()
    );
    let Ok(decoded) = decoded else {
        return;
    };
    assert_eq!(&decoded, value);
}

/// Cursor over fuzz bytes.
#[derive(Clone, Debug)]
pub struct Input<'a> {
    bytes: &'a [u8],
}

impl<'a> Input<'a> {
    /// Start at the first byte of `bytes`.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// Remaining unread bytes.
    pub fn rest(&self) -> &'a [u8] {
        self.bytes
    }

    /// Take the next byte, when one remains.
    pub fn next_u8(&mut self) -> Option<u8> {
        let (&byte, rest) = self.bytes.split_first()?;
        self.bytes = rest;
        Some(byte)
    }

    /// Choose one entry from `choices`. An empty slice returns `None`.
    pub fn choose<T: Copy>(&mut self, choices: &[T]) -> Option<T> {
        if choices.is_empty() {
            return None;
        }
        let index = usize::from(self.next_u8()?) % choices.len();
        choices.get(index).copied()
    }

    /// Take at most `max` remaining bytes.
    pub fn take(&mut self, max: usize) -> &'a [u8] {
        let n = self.bytes.len().min(max);
        let (head, rest) = self.bytes.split_at(n);
        self.bytes = rest;
        head
    }
}

/// One canonical temporary directory for the whole fuzz process.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScratchDir {
    path: PathBuf,
}

impl ScratchDir {
    /// Return the process scratch directory. Create it on the first call.
    pub fn global() -> Self {
        static DIR: OnceLock<PathBuf> = OnceLock::new();
        let path = DIR.get_or_init(|| {
            let path = std::env::temp_dir().join(format!("fuzzkit-{}", std::process::id()));
            let created = std::fs::create_dir_all(&path);
            assert!(created.is_ok(), "scratch dir: {:?}", created.as_ref().err());
            let canon = path.canonicalize();
            assert!(
                canon.is_ok(),
                "canonical scratch dir: {:?}",
                canon.as_ref().err()
            );
            let Ok(path) = canon else {
                return path;
            };
            path
        });
        Self { path: path.clone() }
    }

    /// Canonical directory path.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[cfg(test)]
mod tests {
    use super::{ChunkedInput, Input, ScratchDir, assert_chunked_matches_whole, assert_round_trip};

    #[test]
    fn chunked_input_uses_the_first_byte_as_size() {
        let input = match ChunkedInput::split(&[3, 1, 2, 3, 4]) {
            Some(input) => input,
            None => panic!("input"),
        };
        assert_eq!(input.size(), 3);
        assert_eq!(input.stream(), &[1, 2, 3, 4]);
        let chunks: Vec<&[u8]> = input.chunks().collect();
        assert_eq!(chunks, vec![&[1, 2, 3][..], &[4][..]]);
    }

    #[test]
    fn chunked_input_treats_zero_as_one() {
        let input = match ChunkedInput::split(&[0, 9]) {
            Some(input) => input,
            None => panic!("input"),
        };
        assert_eq!(input.size(), 1);
        assert!(ChunkedInput::split(&[]).is_none());
    }

    #[test]
    fn chunked_parse_matches_the_whole_stream() {
        assert_chunked_matches_whole(&[1, 2, 3, 4, 5], 2, |chunks| {
            chunks.iter().map(|chunk| chunk.len()).sum::<usize>()
        });
    }

    #[test]
    fn round_trip_restores_the_value() {
        assert_round_trip(
            &7u8,
            |value| Ok::<_, ()>(vec![*value]),
            |bytes| bytes.first().copied().ok_or(()),
        );
    }

    #[test]
    fn input_reads_choices_and_bytes() {
        let mut input = Input::new(&[2, b'a', b'b', b'c']);
        assert_eq!(input.choose(&[10, 20, 30]), Some(30));
        assert_eq!(input.take(2), b"ab");
        assert_eq!(input.rest(), b"c");
        assert_eq!(input.choose::<u8>(&[]), None);
    }

    #[test]
    fn scratch_dir_is_canonical_and_stable() {
        let first = ScratchDir::global();
        let second = ScratchDir::global();
        assert_eq!(first, second);
        assert!(first.path().is_absolute());
        assert!(first.path().is_dir());
        let canon = match first.path().canonicalize() {
            Ok(path) => path,
            Err(err) => panic!("canonicalize: {err}"),
        };
        assert_eq!(canon, first.path());
    }
}
