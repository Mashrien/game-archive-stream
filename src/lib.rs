//! Native container readers with a process-wide four-worker pool and twelve leased output buffers.

pub mod engine;
pub mod ntfs;
pub mod plan;
pub mod processor;
pub mod rpf9;
pub mod source;
pub mod xvd;

pub use engine::{BufferInfo, Chunk, Decoder, Pool, PoolOptions, Stream};
pub use plan::{Codec, Entry, Padding, Segment};
pub use source::{FileSource, ReadAt, Source};
