//! A file/data request represented as independent encoded segments.

use crate::source::Source;
use crate::{Pool, Stream};
use std::io;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Codec {
    Stored,
    Zlib,
    Deflate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Padding {
    Exact,
    Align16,
}

#[derive(Clone, Debug)]
pub struct Segment {
    pub offset: u64,
    pub stored_size: u64,
    pub decoded_size: u64,
    pub codec: Codec,
    pub padding: Padding,
}

#[derive(Clone)]
pub struct Entry {
    pub name: String,
    pub source: Source,
    pub segments: Vec<Segment>,
}

impl Entry {
    pub fn len(&self) -> u64 {
        self.segments
            .iter()
            .fold(0u64, |total, s| total.saturating_add(s.decoded_size))
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn stream(&self) -> io::Result<Stream> {
        Pool::global()?.stream(self)
    }

    pub fn stored(name: impl Into<String>, source: Source, offset: u64, length: u64) -> Self {
        Self {
            name: name.into(),
            source,
            segments: vec![Segment {
                offset,
                stored_size: length,
                decoded_size: length,
                codec: Codec::Stored,
                padding: Padding::Exact,
            }],
        }
    }
}
