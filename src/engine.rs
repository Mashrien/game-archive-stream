//! Shared bounded streaming engine.

use crate::plan::{Codec, Entry, Padding, Segment};
use crate::processor::{OutputProcessor, ProcessorScratch};
use crate::source::{ReadAt, read_exact_at};
use flate2::{Decompress, FlushDecompress, Status};
use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PoolOptions {
    pub workers: usize,
    pub output_buffers: usize,
    pub buffer_size: usize,
    pub buffered_chunks_per_stream: usize,
    pub pending_requests: usize,
    pub max_decoded_bytes_per_entry: u64,
}

impl Default for PoolOptions {
    fn default() -> Self {
        Self {
            workers: 4,
            output_buffers: 12,
            buffer_size: 256 * 1024,
            buffered_chunks_per_stream: 2,
            pending_requests: 4,
            max_decoded_bytes_per_entry: 16 * 1024 * 1024 * 1024,
        }
    }
}

impl PoolOptions {
    fn validate(self) -> io::Result<()> {
        if !(1..=4).contains(&self.workers)
            || !(1..=12).contains(&self.output_buffers)
            || !(4096..=1024 * 1024).contains(&self.buffer_size)
            || !(1..=12).contains(&self.buffered_chunks_per_stream)
            || !(1..=64).contains(&self.pending_requests)
            || self.max_decoded_bytes_per_entry == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid pool limits: max4 workers, max12 buffers,4KiB..1MiB each",
            ));
        }
        Ok(())
    }
}

struct Slot {
    id: usize,
    bytes: Box<[u8]>,
}

/// Stable allocation metadata for registering the pool's host buffers with a
/// graphics API. Access contents only while holding that buffer's Chunk lease.
#[derive(Clone, Copy, Debug)]
pub struct BufferInfo {
    pub id: usize,
    pub capacity: usize,
    address: usize,
}

impl BufferInfo {
    pub fn as_ptr(&self) -> *const u8 {
        self.address as *const u8
    }
}

struct BufferBank {
    free: Mutex<VecDeque<Slot>>,
    returned: Condvar,
}

impl BufferBank {
    fn acquire(self: &Arc<Self>, cancel: &AtomicBool, offset: u64) -> io::Result<Chunk> {
        let mut free = self.free.lock().unwrap_or_else(|error| error.into_inner());
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            if let Some(slot) = free.pop_front() {
                return Ok(Chunk {
                    slot: Some(slot),
                    bank: Arc::clone(self),
                    begin: 0,
                    end: 0,
                    offset,
                });
            }
            let (guard, _) = self
                .returned
                .wait_timeout(free, Duration::from_millis(25))
                .unwrap_or_else(|error| error.into_inner());
            free = guard;
        }
    }
}

/// Exclusive lease on one preallocated output slot. No slot is reused until its
/// Chunk is dropped, including when a caller retains it for an asynchronous GPU copy.
pub struct Chunk {
    slot: Option<Slot>,
    bank: Arc<BufferBank>,
    begin: usize,
    end: usize,
    offset: u64,
}

impl Chunk {
    pub fn buffer_id(&self) -> usize {
        self.slot.as_ref().expect("live lease").id
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.slot.as_ref().expect("live lease").bytes[self.begin..self.end]
    }
    pub fn as_ptr(&self) -> *const u8 {
        self.as_bytes().as_ptr()
    }
    pub fn len(&self) -> usize {
        self.end - self.begin
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn offset(&self) -> u64 {
        self.offset + self.begin as u64
    }
}

impl AsRef<[u8]> for Chunk {
    fn as_ref(&self) -> &[u8] {
        self.as_bytes()
    }
}

impl Drop for Chunk {
    fn drop(&mut self) {
        if let Some(slot) = self.slot.take() {
            self.bank
                .free
                .lock()
                .unwrap_or_else(|error| error.into_inner())
                .push_back(slot);
            self.bank.returned.notify_one();
        }
    }
}

enum Message {
    Data(Chunk),
    Done(io::Result<()>),
}
struct Job {
    entry: Entry,
    processor: Option<Box<dyn OutputProcessor>>,
    reply: mpsc::SyncSender<Message>,
    cancel: Arc<AtomicBool>,
}

struct PoolInner {
    sender: Option<mpsc::SyncSender<Job>>,
    workers: Vec<JoinHandle<()>>,
    bank: Arc<BufferBank>,
    options: PoolOptions,
    layout: Vec<BufferInfo>,
    active: AtomicUsize,
}

impl Drop for PoolInner {
    fn drop(&mut self) {
        self.sender.take();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

/// Handle to the process-wide pool. Initialize once before the first request to
/// select limits; subsequent calls reuse the same workers and output addresses.
pub struct Pool {
    inner: Arc<PoolInner>,
}
static GLOBAL: OnceLock<Result<Pool, String>> = OnceLock::new();

impl Pool {
    pub fn global() -> io::Result<&'static Self> {
        match GLOBAL
            .get_or_init(|| Self::build(PoolOptions::default()).map_err(|error| error.to_string()))
        {
            Ok(pool) => Ok(pool),
            Err(message) => Err(io::Error::other(message.clone())),
        }
    }

    pub fn initialize(options: PoolOptions) -> io::Result<&'static Self> {
        options.validate()?;
        let result = GLOBAL.get_or_init(|| Self::build(options).map_err(|error| error.to_string()));
        match result {
            Ok(pool) if pool.inner.options == options => Ok(pool),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "global pool already initialized with different limits",
            )),
            Err(message) => Err(io::Error::other(message.clone())),
        }
    }

    fn build(options: PoolOptions) -> io::Result<Self> {
        options.validate()?;
        let mut slots = VecDeque::with_capacity(options.output_buffers);
        let mut layout = Vec::with_capacity(options.output_buffers);
        for id in 0..options.output_buffers {
            let bytes = vec![0; options.buffer_size].into_boxed_slice();
            layout.push(BufferInfo {
                id,
                capacity: bytes.len(),
                address: bytes.as_ptr() as usize,
            });
            slots.push_back(Slot { id, bytes });
        }
        let bank = Arc::new(BufferBank {
            free: Mutex::new(slots),
            returned: Condvar::new(),
        });
        let (sender, receiver) = mpsc::sync_channel::<Job>(options.pending_requests);
        let receiver = Arc::new(Mutex::new(receiver));
        let mut inner = PoolInner {
            sender: Some(sender),
            workers: Vec::new(),
            bank,
            options,
            layout,
            active: AtomicUsize::new(0),
        };
        for index in 0..options.workers {
            let receiver = Arc::clone(&receiver);
            let bank = Arc::clone(&inner.bank);
            let handle = thread::Builder::new()
                .name(format!("archive-stream-{index}"))
                .spawn(move || {
                    // Decoder and private scratch memory are retained across every job.
                    let mut state = WorkerState::new(options.buffer_size);
                    loop {
                        let mut job = {
                            let guard = receiver.lock().unwrap_or_else(|error| error.into_inner());
                            match guard.recv() {
                                Ok(job) => job,
                                Err(_) => break,
                            }
                        };
                        if job.cancel.load(Ordering::Acquire) {
                            continue;
                        }
                        let mut output = QueueWriter {
                            reply: &job.reply,
                            bank: Arc::clone(&bank),
                            cancel: &job.cancel,
                            chunk: None,
                            published: 0,
                            expected: 0,
                        };
                        let expected = job
                            .processor
                            .as_ref()
                            .map_or_else(|| job.entry.len(), |processor| processor.output_size());
                        output.expected = expected;
                        let result = state
                            .run_job(
                                &job.entry,
                                job.processor.as_deref_mut(),
                                &mut output,
                                &job.cancel,
                            )
                            .and_then(|()| {
                                let buffered =
                                    output.chunk.as_ref().map_or(0, |chunk| chunk.len() as u64);
                                if output.published.checked_add(buffered) != Some(expected) {
                                    return Err(invalid("processor output length mismatch"));
                                }
                                output.flush()
                            });
                        drop(output);
                        let _ = job.reply.send(Message::Done(result));
                    }
                })?;
            inner.workers.push(handle);
        }
        Ok(Self {
            inner: Arc::new(inner),
        })
    }

    pub fn options(&self) -> PoolOptions {
        self.inner.options
    }

    /// Every output allocation, including currently leased slots. Addresses and
    /// capacities never change for the lifetime of this pool.
    pub fn buffer_layout(&self) -> &[BufferInfo] {
        &self.inner.layout
    }

    pub fn available_buffers(&self) -> usize {
        self.inner
            .bank
            .free
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .len()
    }

    /// Nonblocking submission. At most one active stream per worker is accepted,
    /// so an unread stream cannot strand accepted requests behind busy workers.
    /// WouldBlock means drain, cancel or drop an existing stream before retrying.
    pub fn stream(&self, entry: &Entry) -> io::Result<Stream> {
        self.submit(entry, None)
    }

    /// Convert a known resource on its existing decoder worker before any final
    /// bytes are published to the same static output buffer bank.
    pub fn stream_processed(
        &self,
        entry: &Entry,
        processor: Box<dyn OutputProcessor>,
    ) -> io::Result<Stream> {
        if processor.output_size() > self.inner.options.max_decoded_bytes_per_entry {
            return Err(invalid("processed entry exceeds output limit"));
        }
        self.submit(entry, Some(processor))
    }

    fn submit(
        &self,
        entry: &Entry,
        processor: Option<Box<dyn OutputProcessor>>,
    ) -> io::Result<Stream> {
        validate(entry, self.inner.options.max_decoded_bytes_per_entry)?;
        let mut active = self.inner.active.load(Ordering::Acquire);
        loop {
            if active >= self.inner.options.workers {
                return Err(io::Error::new(
                    io::ErrorKind::WouldBlock,
                    "all archive stream slots in use; consume, cancel or drop a stream",
                ));
            }
            match self.inner.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(observed) => active = observed,
            }
        }
        let (reply, receiver) = mpsc::sync_channel(self.inner.options.buffered_chunks_per_stream);
        let cancel = Arc::new(AtomicBool::new(false));
        let job = Job {
            entry: entry.clone(),
            processor,
            reply,
            cancel: Arc::clone(&cancel),
        };
        match self.inner.sender.as_ref().expect("live pool").try_send(job) {
            Ok(()) => Ok(Stream {
                receiver: Some(receiver),
                cancel,
                current: None,
                pending_error: None,
                ended: false,
                reserved: true,
                pool: Arc::clone(&self.inner),
            }),
            Err(error) => {
                self.inner.active.fetch_sub(1, Ordering::AcqRel);
                Err(match error {
                    mpsc::TrySendError::Full(_) => io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "archive request queue full; consume or cancel a stream",
                    ),
                    mpsc::TrySendError::Disconnected(_) => {
                        io::Error::new(io::ErrorKind::BrokenPipe, "archive workers unavailable")
                    }
                })
            }
        }
    }
}

fn validate(entry: &Entry, limit: u64) -> io::Result<()> {
    if entry.segments.len() > 1_000_000 {
        return Err(invalid("too many segments"));
    }
    let mut total = 0u64;
    for segment in &entry.segments {
        if segment
            .offset
            .checked_add(segment.stored_size)
            .is_none_or(|end| end > entry.source.len())
        {
            return Err(invalid("segment outside source"));
        }
        total = total
            .checked_add(segment.decoded_size)
            .filter(|&size| size <= limit)
            .ok_or_else(|| invalid("decoded entry exceeds limit"))?;
        if segment.codec == Codec::Stored && segment.stored_size != segment.decoded_size {
            return Err(invalid("stored segment sizes differ"));
        }
        if segment.padding == Padding::Align16 && segment.codec != Codec::Deflate {
            return Err(invalid(
                "16-byte padding is supported only for raw DEFLATE segments",
            ));
        }
    }
    Ok(())
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
fn cancelled() -> io::Error {
    io::Error::new(io::ErrorKind::ConnectionAborted, "archive stream cancelled")
}

/// Reusable synchronous decoder for callers that already own worker threads.
/// Each instance retains its inflater, input/output buffers, and processor scratch;
/// constructing or using it never initializes the global pool or output bank.
pub struct Decoder {
    state: WorkerState,
    max_decoded_bytes_per_entry: u64,
}

impl Decoder {
    /// Buffer size must be 4 KiB through 1 MiB, and the entry limit must be nonzero.
    pub fn new(buffer_size: usize, max_decoded_bytes_per_entry: u64) -> io::Result<Self> {
        if !(4096..=1024 * 1024).contains(&buffer_size) || max_decoded_bytes_per_entry == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid decoder limits: 4KiB..1MiB buffers and a nonzero entry limit required",
            ));
        }
        Ok(Self {
            state: WorkerState::new(buffer_size),
            max_decoded_bytes_per_entry,
        })
    }

    /// Decode and process an entry on the calling thread into the caller's writer.
    /// Validates archive ranges, decoded sizes, and the processor's declared output
    /// size. Errors may leave a written prefix; decoder scratch remains reusable.
    pub fn decode_processed(
        &mut self,
        entry: &Entry,
        processor: &mut dyn OutputProcessor,
        output: &mut dyn Write,
    ) -> io::Result<()> {
        validate(entry, self.max_decoded_bytes_per_entry)?;
        let expected = processor.output_size();
        if expected > self.max_decoded_bytes_per_entry {
            return Err(invalid("processed entry exceeds output limit"));
        }
        let mut output = CountingWriter {
            output,
            expected,
            written: 0,
        };
        self.state
            .run_job(entry, Some(processor), &mut output, &AtomicBool::new(false))?;
        if output.written != expected {
            return Err(invalid("processor output length mismatch"));
        }
        output.flush()
    }
}

struct CountingWriter<'a> {
    output: &'a mut dyn Write,
    expected: u64,
    written: u64,
}

impl Write for CountingWriter<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        if self
            .written
            .checked_add(input.len() as u64)
            .is_none_or(|size| size > self.expected)
        {
            return Err(invalid("processor produced more than its declared output"));
        }
        let count = self.output.write(input)?;
        self.written += count as u64;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.output.flush()
    }
}

struct QueueWriter<'a> {
    reply: &'a mpsc::SyncSender<Message>,
    bank: Arc<BufferBank>,
    cancel: &'a AtomicBool,
    chunk: Option<Chunk>,
    published: u64,
    expected: u64,
}

impl Write for QueueWriter<'_> {
    fn write(&mut self, mut input: &[u8]) -> io::Result<usize> {
        let requested = input.len();
        let buffered = self.chunk.as_ref().map_or(0, |chunk| chunk.len() as u64);
        if self
            .published
            .checked_add(buffered)
            .and_then(|n| n.checked_add(requested as u64))
            .is_none_or(|n| n > self.expected)
        {
            return Err(invalid("processor produced more than its declared output"));
        }
        while !input.is_empty() {
            if self.cancel.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            if self.chunk.is_none() {
                self.chunk = Some(self.bank.acquire(self.cancel, self.published)?);
            }
            let chunk = self.chunk.as_mut().expect("acquired chunk");
            let bytes = &mut chunk.slot.as_mut().expect("leased slot").bytes;
            let count = input.len().min(bytes.len() - chunk.end);
            bytes[chunk.end..chunk.end + count].copy_from_slice(&input[..count]);
            chunk.end += count;
            input = &input[count..];
            if chunk.end == bytes.len() {
                self.flush()?;
            }
        }
        Ok(requested)
    }

    fn flush(&mut self) -> io::Result<()> {
        if let Some(chunk) = self.chunk.take() {
            self.published += chunk.len() as u64;
            self.reply
                .send(Message::Data(chunk))
                .map_err(|_| cancelled())?;
        }
        Ok(())
    }
}

struct ProcessorWriter<'a> {
    processor: &'a mut dyn OutputProcessor,
    scratch: &'a mut ProcessorScratch,
    output: &'a mut dyn Write,
    offset: u64,
}
impl Write for ProcessorWriter<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.processor
            .push(self.offset, bytes, self.scratch, self.output)?;
        self.offset = self
            .offset
            .checked_add(bytes.len() as u64)
            .ok_or_else(|| invalid("processor input overflow"))?;
        Ok(bytes.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct WorkerState {
    input: Vec<u8>,
    output: Vec<u8>,
    decoder: Decompress,
    scratch: ProcessorScratch,
}

impl WorkerState {
    fn new(size: usize) -> Self {
        crate::acceleration::acceleration();
        Self {
            input: vec![0; size],
            output: vec![0; size],
            decoder: Decompress::new(true),
            scratch: ProcessorScratch::default(),
        }
    }

    fn run_job<'processor>(
        &mut self,
        entry: &Entry,
        processor: Option<&mut (dyn OutputProcessor + 'processor)>,
        output: &mut dyn Write,
        cancel: &AtomicBool,
    ) -> io::Result<()> {
        if let Some(processor) = processor {
            let mut scratch = std::mem::take(&mut self.scratch);
            let result = (|| {
                processor.begin(&mut scratch)?;
                {
                    let mut conversion = ProcessorWriter {
                        processor,
                        scratch: &mut scratch,
                        output,
                        offset: 0,
                    };
                    self.run(entry, &mut conversion, cancel)?;
                }
                processor.finish(&mut scratch, output)
            })();
            self.scratch = scratch;
            result
        } else {
            self.run(entry, output, cancel)
        }
    }

    fn run(
        &mut self,
        entry: &Entry,
        output: &mut dyn Write,
        cancel: &AtomicBool,
    ) -> io::Result<()> {
        for segment in &entry.segments {
            if cancel.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            if segment.codec == Codec::Stored {
                self.copy(entry.source.as_ref(), segment, output, cancel)?;
            } else {
                self.inflate(entry.source.as_ref(), segment, output, cancel)?;
            }
        }
        Ok(())
    }

    fn copy(
        &mut self,
        source: &dyn ReadAt,
        segment: &Segment,
        output: &mut dyn Write,
        cancel: &AtomicBool,
    ) -> io::Result<()> {
        let mut cursor = 0u64;
        while cursor < segment.stored_size {
            if cancel.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            let count = (segment.stored_size - cursor).min(self.input.len() as u64) as usize;
            read_exact_at(source, segment.offset + cursor, &mut self.input[..count])?;
            output.write_all(&self.input[..count])?;
            cursor += count as u64;
        }
        Ok(())
    }

    fn inflate(
        &mut self,
        source: &dyn ReadAt,
        segment: &Segment,
        output: &mut dyn Write,
        cancel: &AtomicBool,
    ) -> io::Result<()> {
        self.decoder.reset(segment.codec == Codec::Zlib);
        let mut read = 0u64;
        let mut begin = 0usize;
        let mut end = 0usize;
        loop {
            if cancel.load(Ordering::Acquire) {
                return Err(cancelled());
            }
            if begin == end && read < segment.stored_size {
                let count = (segment.stored_size - read).min(self.input.len() as u64) as usize;
                read_exact_at(source, segment.offset + read, &mut self.input[..count])?;
                begin = 0;
                end = count;
                read += count as u64;
            }
            let before_in = self.decoder.total_in();
            let before_out = self.decoder.total_out();
            let status = self
                .decoder
                .decompress(
                    &self.input[begin..end],
                    &mut self.output,
                    FlushDecompress::None,
                )
                .map_err(|error| invalid(&format!("invalid compressed segment: {error}")))?;
            let consumed = (self.decoder.total_in() - before_in) as usize;
            let produced = (self.decoder.total_out() - before_out) as usize;
            begin += consumed;
            if self.decoder.total_out() > segment.decoded_size {
                return Err(invalid("segment expands beyond declared size"));
            }
            output.write_all(&self.output[..produced])?;
            if status == Status::StreamEnd {
                let actual = self.decoder.total_in();
                let stored = match segment.padding {
                    Padding::Exact => actual,
                    Padding::Align16 => {
                        actual
                            .checked_add(15)
                            .ok_or_else(|| invalid("padding overflow"))?
                            / 16
                            * 16
                    }
                };
                if stored != segment.stored_size || self.decoder.total_out() != segment.decoded_size
                {
                    return Err(invalid("compressed or decoded segment size mismatch"));
                }
                return Ok(());
            }
            if consumed == 0 && produced == 0 {
                return Err(if read == segment.stored_size && begin == end {
                    io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "compressed segment has no end marker",
                    )
                } else {
                    invalid("decompressor made no progress")
                });
            }
        }
    }
}

/// Ordered decoded bytes. Read copies into the caller's slice; next_chunk lends
/// the actual shared output slot without copying. Drop cancels outstanding work.
pub struct Stream {
    receiver: Option<mpsc::Receiver<Message>>,
    cancel: Arc<AtomicBool>,
    current: Option<Chunk>,
    pending_error: Option<io::Error>,
    ended: bool,
    reserved: bool,
    pool: Arc<PoolInner>,
}

impl Stream {
    fn release_slot(&mut self) {
        if self.reserved {
            self.reserved = false;
            self.pool.active.fetch_sub(1, Ordering::AcqRel);
        }
    }

    pub fn cancel(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.receiver.take();
        self.current.take();
        self.pending_error = Some(cancelled());
        self.ended = true;
        self.release_slot();
        self.pool.bank.returned.notify_all();
    }

    pub fn next_chunk(&mut self) -> io::Result<Option<Chunk>> {
        if let Some(chunk) = self.current.take()
            && !chunk.is_empty()
        {
            return Ok(Some(chunk));
        }
        if let Some(error) = self.pending_error.take() {
            return Err(error);
        }
        if self.ended {
            return Ok(None);
        }
        let message = self
            .receiver
            .as_ref()
            .expect("active stream")
            .recv()
            .map_err(|_| {
                io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "worker ended without completion",
                )
            })?;
        self.accept(message)
    }

    pub fn try_next_chunk(&mut self) -> io::Result<Option<Chunk>> {
        if let Some(chunk) = self.current.take()
            && !chunk.is_empty()
        {
            return Ok(Some(chunk));
        }
        if let Some(error) = self.pending_error.take() {
            return Err(error);
        }
        if self.ended {
            return Ok(None);
        }
        let message = self
            .receiver
            .as_ref()
            .expect("active stream")
            .try_recv()
            .map_err(|error| match error {
                mpsc::TryRecvError::Empty => {
                    io::Error::new(io::ErrorKind::WouldBlock, "no decoded chunk ready")
                }
                mpsc::TryRecvError::Disconnected => io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "worker ended without completion",
                ),
            })?;
        self.accept(message)
    }

    fn accept(&mut self, message: Message) -> io::Result<Option<Chunk>> {
        match message {
            Message::Data(chunk) => Ok(Some(chunk)),
            Message::Done(result) => {
                self.ended = true;
                self.release_slot();
                result.map(|()| None)
            }
        }
    }
}

impl Read for Stream {
    fn read(&mut self, destination: &mut [u8]) -> io::Result<usize> {
        let mut copied = 0;
        while copied < destination.len() {
            if self.current.as_ref().is_none_or(Chunk::is_empty) {
                self.current.take();
                match self.next_chunk() {
                    Ok(Some(chunk)) => self.current = Some(chunk),
                    Ok(None) => break,
                    Err(error) if copied > 0 => {
                        self.pending_error = Some(error);
                        break;
                    }
                    Err(error) => return Err(error),
                }
            }
            let chunk = self.current.as_mut().expect("decoded chunk");
            let count = chunk.len().min(destination.len() - copied);
            destination[copied..copied + count].copy_from_slice(&chunk.as_bytes()[..count]);
            chunk.begin += count;
            copied += count;
        }
        Ok(copied)
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        self.receiver.take();
        self.current.take();
        self.release_slot();
        self.pool.bank.returned.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Codec, Entry, Padding, ReadAt, Segment};
    use std::io::{self, Read, Write};
    use std::sync::Arc;

    struct Bytes(Vec<u8>);
    impl ReadAt for Bytes {
        fn len(&self) -> u64 {
            self.0.len() as u64
        }
        fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
            let offset = (offset.min(self.len())) as usize;
            let count = buffer.len().min(self.0.len() - offset);
            buffer[..count].copy_from_slice(&self.0[offset..offset + count]);
            Ok(count)
        }
    }

    fn entry(data: Vec<u8>, decoded: u64, codec: Codec) -> Entry {
        let length = data.len() as u64;
        Entry {
            name: "test".into(),
            source: Arc::new(Bytes(data)),
            segments: vec![Segment {
                offset: 0,
                stored_size: length,
                decoded_size: decoded,
                codec,
                padding: Padding::Exact,
            }],
        }
    }

    fn pool() -> Pool {
        Pool::build(PoolOptions {
            workers: 2,
            buffer_size: 4096,
            output_buffers: 4,
            ..PoolOptions::default()
        })
        .unwrap()
    }

    struct CopyProcessor<'a> {
        expected: u64,
        suffix: &'a [u8],
        allocations: &'a mut Vec<(usize, usize)>,
        fail: bool,
        thread: thread::ThreadId,
    }

    impl OutputProcessor for CopyProcessor<'_> {
        fn output_size(&self) -> u64 {
            self.expected
        }
        fn begin(&mut self, scratch: &mut ProcessorScratch) -> io::Result<()> {
            assert_eq!(thread::current().id(), self.thread);
            scratch.storage.resize(8192, 0);
            scratch.row.resize(256, 0);
            self.allocations.push((
                scratch.storage.as_ptr() as usize,
                scratch.row.as_ptr() as usize,
            ));
            Ok(())
        }
        fn push(
            &mut self,
            _offset: u64,
            input: &[u8],
            _scratch: &mut ProcessorScratch,
            output: &mut dyn Write,
        ) -> io::Result<()> {
            assert_eq!(thread::current().id(), self.thread);
            output.write_all(input)?;
            if self.fail {
                return Err(io::Error::other("processor failed"));
            }
            Ok(())
        }
        fn finish(
            &mut self,
            _scratch: &mut ProcessorScratch,
            output: &mut dyn Write,
        ) -> io::Result<()> {
            assert_eq!(thread::current().id(), self.thread);
            output.write_all(self.suffix)
        }
    }

    fn copy_processor(expected: u64, allocations: &mut Vec<(usize, usize)>) -> CopyProcessor<'_> {
        CopyProcessor {
            expected,
            suffix: &[],
            allocations,
            fail: false,
            thread: thread::current().id(),
        }
    }

    #[test]
    fn synchronous_decoder_runs_borrowed_processor_on_caller_and_recovers_with_same_scratch() {
        let request = entry(b"decoded".to_vec(), 7, Codec::Stored);
        let mut decoder = Decoder::new(4096, 8192).unwrap();
        let mut allocations = Vec::new();
        let mut processor = copy_processor(7, &mut allocations);
        processor.fail = true;
        assert!(
            decoder
                .decode_processed(&request, &mut processor, &mut Vec::new())
                .is_err()
        );
        processor.fail = false;
        let mut output = Vec::new();
        decoder
            .decode_processed(&request, &mut processor, &mut output)
            .unwrap();
        assert_eq!(output, b"decoded");
        assert_eq!(allocations.len(), 2);
        assert_eq!(allocations[0], allocations[1]);
    }

    #[test]
    fn synchronous_decoder_rejects_short_and_long_processor_output() {
        let request = entry(b"abc".to_vec(), 3, Codec::Stored);
        let mut decoder = Decoder::new(4096, 8192).unwrap();
        let mut allocations = Vec::new();
        for (expected, suffix, expected_output) in [
            (4, &b""[..], &b"abc"[..]),
            (2, &b""[..], &b""[..]),
            (3, &b"!"[..], &b"abc"[..]),
        ] {
            let mut processor = copy_processor(expected, &mut allocations);
            processor.suffix = suffix;
            let mut output = Vec::new();
            let error = decoder
                .decode_processed(&request, &mut processor, &mut output)
                .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidData);
            assert_eq!(output, expected_output);
        }
    }

    #[test]
    fn synchronous_decoder_validates_limits_before_processing() {
        for (size, limit) in [(0, 100), (4095, 100), (1024 * 1024 + 1, 100), (4096, 0)] {
            assert!(
                matches!(Decoder::new(size, limit), Err(error) if error.kind() == io::ErrorKind::InvalidInput)
            );
        }
        let mut decoder = Decoder::new(4096, 10).unwrap();
        let mut allocations = Vec::new();
        let mut processor = copy_processor(11, &mut allocations);
        let valid = entry(vec![0; 10], 10, Codec::Stored);
        assert!(
            decoder
                .decode_processed(&valid, &mut processor, &mut Vec::new())
                .is_err()
        );
        processor.expected = 10;
        let oversized = entry(vec![0; 11], 11, Codec::Stored);
        assert!(
            decoder
                .decode_processed(&oversized, &mut processor, &mut Vec::new())
                .is_err()
        );
        let mut invalid = valid;
        invalid.segments[0].offset = u64::MAX;
        assert!(
            decoder
                .decode_processed(&invalid, &mut processor, &mut Vec::new())
                .is_err()
        );
        assert!(allocations.is_empty());
    }

    #[test]
    fn synchronous_decoder_reuses_inflater_after_corruption() {
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![53; 9000]).unwrap();
        let compressed = encoder.finish().unwrap();
        let request = entry(compressed.clone(), 9000, Codec::Zlib);
        let truncated = entry(
            compressed[..compressed.len() - 2].to_vec(),
            9000,
            Codec::Zlib,
        );
        let mut decoder = Decoder::new(4096, 16384).unwrap();
        let mut allocations = Vec::new();
        let mut processor = copy_processor(9000, &mut allocations);
        assert!(
            decoder
                .decode_processed(&truncated, &mut processor, &mut Vec::new())
                .is_err()
        );
        let mut output = Vec::new();
        decoder
            .decode_processed(&request, &mut processor, &mut output)
            .unwrap();
        assert_eq!(output, vec![53; 9000]);
    }

    #[test]
    fn processor_publishes_final_bytes_on_existing_slots_and_reuses_worker_scratch() {
        use crate::processor::{OutputProcessor, ProcessorScratch};
        struct Double;
        impl OutputProcessor for Double {
            fn output_size(&self) -> u64 {
                18000
            }
            fn begin(&mut self, scratch: &mut ProcessorScratch) -> io::Result<()> {
                scratch.storage.resize(4096, 0);
                Ok(())
            }
            fn push(
                &mut self,
                _offset: u64,
                input: &[u8],
                _scratch: &mut ProcessorScratch,
                output: &mut dyn Write,
            ) -> io::Result<()> {
                for byte in input {
                    output.write_all(&[*byte, *byte])?;
                }
                Ok(())
            }
            fn finish(
                &mut self,
                _scratch: &mut ProcessorScratch,
                _output: &mut dyn Write,
            ) -> io::Result<()> {
                Ok(())
            }
        }
        let pool = pool();
        let request = entry(vec![51; 9000], 9000, Codec::Stored);
        for _ in 0..3 {
            let mut stream = pool.stream_processed(&request, Box::new(Double)).unwrap();
            let mut actual = Vec::new();
            while let Some(chunk) = stream.next_chunk().unwrap() {
                assert_eq!(
                    chunk.as_ptr(),
                    pool.buffer_layout()[chunk.buffer_id()].as_ptr()
                );
                actual.extend_from_slice(chunk.as_bytes());
            }
            assert_eq!(actual, vec![51; 18000]);
        }
    }

    #[test]
    fn streams_concatenated_stored_zlib_and_deflate_segments_in_order() {
        let expected: Vec<u8> = (0..90013).map(|i| (i * 17 % 251) as u8).collect();
        let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        zlib.write_all(&expected[12000..60000]).unwrap();
        let zlib = zlib.finish().unwrap();
        let mut deflate =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        deflate.write_all(&expected[60000..]).unwrap();
        let deflate = deflate.finish().unwrap();
        let mut input = expected[..12000].to_vec();
        input.extend_from_slice(&zlib);
        input.extend_from_slice(&deflate);
        let request = Entry {
            name: "mixed".into(),
            source: Arc::new(Bytes(input)),
            segments: vec![
                Segment {
                    offset: 0,
                    stored_size: 12000,
                    decoded_size: 12000,
                    codec: Codec::Stored,
                    padding: Padding::Exact,
                },
                Segment {
                    offset: 12000,
                    stored_size: zlib.len() as u64,
                    decoded_size: 48000,
                    codec: Codec::Zlib,
                    padding: Padding::Exact,
                },
                Segment {
                    offset: 12000 + zlib.len() as u64,
                    stored_size: deflate.len() as u64,
                    decoded_size: 30013,
                    codec: Codec::Deflate,
                    padding: Padding::Exact,
                },
            ],
        };
        let mut output = Vec::new();
        pool()
            .stream(&request)
            .unwrap()
            .read_to_end(&mut output)
            .unwrap();
        assert_eq!(output, expected);
    }

    #[test]
    fn output_leases_keep_addresses_and_contents_until_released() {
        let pool = pool();
        let request = entry(vec![23; 32768], 32768, Codec::Stored);
        let mut stream = pool.stream(&request).unwrap();
        let first = stream.next_chunk().unwrap().unwrap();
        let address = first.as_ptr();
        let id = first.buffer_id();
        let second = stream.next_chunk().unwrap().unwrap();
        assert_ne!(second.buffer_id(), id);
        assert!(first.as_bytes().iter().all(|&b| b == 23));
        assert_eq!(first.as_ptr(), address);
        drop(first);
        drop(second);
        drop(stream);
        let mut next = pool
            .stream(&entry(vec![87; 32768], 32768, Codec::Stored))
            .unwrap();
        let mut reused = false;
        while let Some(chunk) = next.next_chunk().unwrap() {
            assert_eq!(chunk.len(), 4096);
            if chunk.buffer_id() == id {
                assert_eq!(chunk.as_ptr(), address);
                reused = true;
            }
            assert!(chunk.as_bytes().iter().all(|&b| b == 87));
        }
        assert!(reused);
    }

    #[test]
    fn corruption_and_truncation_are_errors_instead_of_clean_eof() {
        let pool = pool();
        let mut encoder =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&vec![19; 30000]).unwrap();
        let compressed = encoder.finish().unwrap();
        for mut damaged in [
            compressed[..compressed.len() - 2].to_vec(),
            compressed.clone(),
        ] {
            if damaged.len() == compressed.len() {
                let last = damaged.len() - 1;
                damaged[last] ^= 1;
            }
            let mut output = Vec::new();
            assert!(
                pool.stream(&entry(damaged, 30000, Codec::Zlib))
                    .unwrap()
                    .read_to_end(&mut output)
                    .is_err()
            );
        }
        let mut output = Vec::new();
        assert!(
            pool.stream(&entry(compressed, 30001, Codec::Zlib))
                .unwrap()
                .read_to_end(&mut output)
                .is_err()
        );
    }

    #[test]
    fn invalid_limits_and_ranges_are_rejected_before_queueing() {
        assert!(
            Pool::build(PoolOptions {
                workers: 5,
                ..PoolOptions::default()
            })
            .is_err()
        );
        assert!(
            Pool::build(PoolOptions {
                output_buffers: 13,
                ..PoolOptions::default()
            })
            .is_err()
        );
        let pool = pool();
        let mut request = entry(vec![1; 10], 10, Codec::Stored);
        request.segments[0].offset = u64::MAX;
        assert!(pool.stream(&request).is_err());
        let oversized = entry(vec![1; 10], u64::MAX, Codec::Zlib);
        assert!(pool.stream(&oversized).is_err());
    }

    #[test]
    fn unread_streams_cannot_hide_accepted_requests_behind_busy_workers() {
        let pool = Pool::build(PoolOptions {
            workers: 1,
            output_buffers: 4,
            buffer_size: 4096,
            ..PoolOptions::default()
        })
        .unwrap();
        let request = entry(vec![1; 100000], 100000, Codec::Stored);
        let unread = pool.stream(&request).unwrap();
        assert!(
            matches!(pool.stream(&request), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        drop(unread);
        let mut next = pool
            .stream(&entry(b"available".to_vec(), 9, Codec::Stored))
            .unwrap();
        let mut output = Vec::new();
        next.read_to_end(&mut output).unwrap();
        assert_eq!(output, b"available");
    }

    #[test]
    fn twelve_output_slots_are_a_hard_limit_and_have_registered_addresses() {
        let pool = Pool::build(PoolOptions {
            workers: 1,
            output_buffers: 12,
            buffer_size: 4096,
            ..PoolOptions::default()
        })
        .unwrap();
        let mut stream = pool
            .stream(&entry(vec![42; 20 * 4096], 20 * 4096, Codec::Stored))
            .unwrap();
        let mut held = Vec::new();
        for _ in 0..12 {
            let chunk = stream.next_chunk().unwrap().unwrap();
            let info = &pool.buffer_layout()[chunk.buffer_id()];
            assert_eq!(info.as_ptr(), chunk.as_ptr());
            assert_eq!(info.capacity, 4096);
            held.push(chunk);
        }
        assert_eq!(pool.available_buffers(), 0);
        assert!(
            matches!(stream.try_next_chunk(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        assert!(
            held.iter()
                .all(|chunk| chunk.as_bytes().iter().all(|&byte| byte == 42))
        );
        drop(held.pop());
        let resumed = stream.next_chunk().unwrap().unwrap();
        assert_eq!(resumed.offset(), 12 * 4096);
        drop(resumed);
        drop(held);
        while stream.next_chunk().unwrap().is_some() {}
        assert_eq!(pool.available_buffers(), 12);
    }

    #[test]
    fn independent_requests_execute_concurrently_and_submission_never_blocks() {
        use std::sync::{Condvar, Mutex, mpsc};
        use std::time::Duration;
        struct Gate {
            release: Arc<(Mutex<bool>, Condvar)>,
            entered: mpsc::Sender<std::thread::ThreadId>,
        }
        impl ReadAt for Gate {
            fn len(&self) -> u64 {
                4096
            }
            fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
                self.entered.send(std::thread::current().id()).unwrap();
                let (guard, timed) = self
                    .release
                    .1
                    .wait_timeout_while(
                        self.release.0.lock().unwrap(),
                        Duration::from_secs(3),
                        |ready| !*ready,
                    )
                    .unwrap();
                if timed.timed_out() {
                    return Err(io::Error::other("workers did not execute concurrently"));
                }
                drop(guard);
                let count = buffer.len().min((4096 - offset.min(4096)) as usize);
                buffer[..count].fill(92);
                Ok(count)
            }
        }
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let (entered, observed) = mpsc::channel();
        let request = Entry::stored(
            "gate",
            Arc::new(Gate {
                release: release.clone(),
                entered,
            }),
            0,
            4096,
        );
        let pool = Pool::build(PoolOptions {
            workers: 2,
            pending_requests: 1,
            output_buffers: 4,
            buffer_size: 4096,
            ..PoolOptions::default()
        })
        .unwrap();
        let mut first = pool.stream(&request).unwrap();
        let first_worker = observed.recv_timeout(Duration::from_secs(3)).unwrap();
        let mut second = pool.stream(&request).unwrap();
        let second_worker = observed.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_ne!(first_worker, second_worker);
        assert!(
            matches!(pool.stream(&request), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
        );
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
        for stream in [&mut first, &mut second] {
            let mut data = Vec::new();
            stream.read_to_end(&mut data).unwrap();
            assert_eq!(data, vec![92; 4096]);
        }
        let mut queued = pool.stream(&request).unwrap();
        let mut data = Vec::new();
        queued.read_to_end(&mut data).unwrap();
        assert_eq!(data, vec![92; 4096]);
        let third_worker = observed.recv_timeout(Duration::from_secs(3)).unwrap();
        assert!([first_worker, second_worker].contains(&third_worker));
    }

    #[test]
    fn dropped_streams_release_backpressure_and_workers() {
        let pool = pool();
        let request = entry(vec![1; 100000], 100000, Codec::Stored);
        for _ in 0..10 {
            let mut stream = pool.stream(&request).unwrap();
            let first = stream.next_chunk().unwrap().unwrap();
            drop(stream);
            drop(first);
        }
        let mut output = Vec::new();
        pool.stream(&entry(b"still alive".to_vec(), 11, Codec::Stored))
            .unwrap()
            .read_to_end(&mut output)
            .unwrap();
        assert_eq!(output, b"still alive");
    }
}
