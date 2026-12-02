//! Optional typed output conversion, executed on the same four pool workers.
//!
//! Processors consume ordered archive-decoded bytes and publish the final data
//! through the existing twelve-buffer bank. No helper thread or second pool is
//! created. Private processor workspace is retained by each worker between jobs.
use std::io::{self, Write};

#[derive(Default)]
pub struct ProcessorScratch {
    pub storage: Vec<u8>,
    pub row: Vec<u8>,
    /// Reusable row workspace for optional texture reduction.
    pub reduction: Vec<u8>,
}

/// Output transformation for a known resource format. Push may write output
/// incrementally; finish may emit buffered data after validating the input.
/// Implementations should reuse scratch and bound allocations from metadata.
pub trait OutputProcessor: Send {
    fn output_size(&self) -> u64;
    fn begin(&mut self, scratch: &mut ProcessorScratch) -> io::Result<()>;
    fn push(
        &mut self,
        offset: u64,
        input: &[u8],
        scratch: &mut ProcessorScratch,
        output: &mut dyn Write,
    ) -> io::Result<()>;
    fn finish(&mut self, scratch: &mut ProcessorScratch, output: &mut dyn Write) -> io::Result<()>;
}
