use anyhow::{Context, Result, ensure};
use game_archive_stream::processor::{OutputProcessor, ProcessorScratch};
use game_archive_stream::{Entry, Pool, PoolOptions, ReadAt, Source, Stream, TextureOptions};
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use texture_stream_bench::{
    dataset, pixels,
    vulkan::{Completion, TextureHandle, Uploader},
};

#[derive(Default)]
struct Counters {
    reads: AtomicU64,
    bytes: AtomicU64,
    read_ns: AtomicU64,
    threads: Mutex<BTreeSet<String>>,
}
struct CountedSource {
    source: Source,
    counters: Arc<Counters>,
}
impl ReadAt for CountedSource {
    fn len(&self) -> u64 {
        self.source.len()
    }
    fn read_at(&self, offset: u64, bytes: &mut [u8]) -> io::Result<usize> {
        let started = Instant::now();
        let result = self.source.read_at(offset, bytes);
        self.counters
            .read_ns
            .fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        self.counters.reads.fetch_add(1, Ordering::Relaxed);
        if let Ok(count) = result {
            self.counters
                .bytes
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        self.counters.threads.lock().unwrap().insert(
            std::thread::current()
                .name()
                .unwrap_or("unnamed")
                .to_string(),
        );
        result
    }
}

#[derive(Default)]
struct StageStats {
    input_ready_ns: AtomicU64,
    conversion_cpu_ns: AtomicU64,
}
struct MeasuredProcessor {
    inner: Box<dyn OutputProcessor>,
    stats: Arc<StageStats>,
    batch_start: Instant,
}
impl OutputProcessor for MeasuredProcessor {
    fn output_size(&self) -> u64 {
        self.inner.output_size()
    }
    fn begin(&mut self, scratch: &mut ProcessorScratch) -> io::Result<()> {
        self.inner.begin(scratch)
    }
    fn push(
        &mut self,
        offset: u64,
        bytes: &[u8],
        scratch: &mut ProcessorScratch,
        output: &mut dyn Write,
    ) -> io::Result<()> {
        self.inner.push(offset, bytes, scratch, output)
    }
    fn finish(&mut self, scratch: &mut ProcessorScratch, output: &mut dyn Write) -> io::Result<()> {
        self.stats.input_ready_ns.store(
            self.batch_start.elapsed().as_nanos() as u64,
            Ordering::Relaxed,
        );
        let cpu = thread_cpu_ns();
        let result = self.inner.finish(scratch, output);
        self.stats
            .conversion_cpu_ns
            .store(thread_cpu_ns().saturating_sub(cpu), Ordering::Relaxed);
        result
    }
}

fn thread_cpu_ns() -> u64 {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: writable timespec and a valid current-thread clock identifier.
    if unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut time) } == 0 {
        time.tv_sec as u64 * 1_000_000_000 + time.tv_nsec as u64
    } else {
        0
    }
}

#[derive(Serialize)]
struct TextureResult {
    id: String,
    width: u32,
    height: u32,
    source_dxgi: u32,
    output_dxgi: u32,
    stored_bytes: u64,
    archive_decoded_bytes: u64,
    flat_bytes: u64,
    request_ms: f64,
    source_decoded_ms: f64,
    first_flat_chunk_ms: Option<f64>,
    output_complete_ms: Option<f64>,
    gpu_complete_ms: Option<f64>,
    conversion_cpu_ms: f64,
    sha256: Option<String>,
}

#[derive(Serialize)]
struct PassResult {
    name: String,
    textures: usize,
    batch_ms: f64,
    first_flat_chunk_ms: f64,
    output_mib_per_second: f64,
    request_to_output_p50_ms: f64,
    request_to_output_p95_ms: f64,
    request_to_output_max_ms: f64,
    source_read_calls: u64,
    source_requested_bytes: u64,
    physical_read_bytes: u64,
    summed_source_read_ms: f64,
    summed_conversion_cpu_ms: f64,
    consumer_sha_cpu_ms: f64,
    gpu_submission_count: usize,
    gpu_observed_fence_latency_p50_ms: f64,
    gpu_observed_fence_latency_p95_ms: f64,
    worker_names: Vec<String>,
    output_buffer_ids: Vec<usize>,
    gpu_readback_verified: usize,
    gpu_readback_ms: f64,
    per_texture: Vec<TextureResult>,
}

struct Active {
    index: usize,
    stream: Stream,
    received: u64,
    hash: Option<Sha256>,
    stage: Arc<StageStats>,
}

fn proc_read_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .unwrap_or_default()
        .lines()
        .find_map(|line| {
            line.strip_prefix("read_bytes:")
                .and_then(|value| value.trim().parse().ok())
        })
        .unwrap_or(0)
}
fn ms(duration: Duration) -> f64 {
    duration.as_secs_f64() * 1000.0
}
fn elapsed(start: Instant) -> f64 {
    ms(start.elapsed())
}
fn percentile(values: &[f64], fraction: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut values = values.to_vec();
    values.sort_by(f64::total_cmp);
    values[((values.len() as f64 * fraction).ceil() as usize)
        .saturating_sub(1)
        .min(values.len() - 1)]
}

fn evict_selected_ranges(data: &dataset::Dataset) -> Result<usize> {
    let mut files = BTreeMap::<PathBuf, Vec<(u64, u64)>>::new();
    for request in &data.textures {
        for segment in &request.entry.segments {
            files
                .entry(request.source_file.clone())
                .or_default()
                .push((segment.offset, segment.stored_size));
        }
    }
    let mut calls = 0;
    for (path, mut ranges) in files {
        let file = File::open(&path)?;
        ranges.sort_unstable();
        ranges.dedup();
        for (offset, length) in ranges {
            let start = offset / 4096 * 4096;
            let end = offset
                .checked_add(length)
                .context("source extent overflow")?
                .next_multiple_of(4096);
            // SAFETY: valid descriptor, checked nonnegative bounded offsets;
            // DONTNEED is a per-file cache hint and never writes file contents.
            let result = unsafe {
                libc::posix_fadvise(
                    file.as_raw_fd(),
                    start.try_into()?,
                    (end - start).try_into()?,
                    libc::POSIX_FADV_DONTNEED,
                )
            };
            ensure!(
                result == 0,
                "cache hint rejected for {}: {}",
                path.display(),
                io::Error::from_raw_os_error(result)
            );
            calls += 1;
        }
    }
    Ok(calls)
}

fn note_completions(
    events: Vec<Completion>,
    started: Instant,
    metrics: &mut [TextureResult],
    latencies: &mut Vec<f64>,
) {
    for event in events {
        latencies.push(ms(event.completed_at.duration_since(event.submitted_at)));
        if event.final_chunk {
            metrics[event.texture.0].gpu_complete_ms =
                Some(ms(event.completed_at.duration_since(started)));
        }
    }
}

fn run_pass(
    data: &dataset::Dataset,
    pool: &Pool,
    name: &str,
    mut gpu: Option<&mut Uploader>,
    texture_options: TextureOptions,
) -> Result<PassResult> {
    let counters = Arc::new(Counters::default());
    let mut active = Vec::<Active>::new();
    let mut next = 0usize;
    let mut done = 0usize;
    let mut addresses = BTreeMap::new();
    let mut used_ids = BTreeSet::new();
    let mut source_decoded_bytes = 0u64;
    let mut submissions = 0usize;
    let mut fence_latencies = Vec::new();
    let mut sha_cpu_ns = 0u64;
    let mut metrics: Vec<_> = data
        .textures
        .iter()
        .map(|request| -> Result<TextureResult> {
            let dimensions = pixels::flat_dimensions(request, texture_options)?;
            Ok(TextureResult {
                id: request.id.clone(),
                width: dimensions.width,
                height: dimensions.height,
                source_dxgi: request.dxgi,
                output_dxgi: pixels::flat_format(request),
                stored_bytes: request.stored_bytes,
                archive_decoded_bytes: request.decoded_bytes,
                flat_bytes: pixels::flat_size_with_options(request, texture_options)? as u64,
                request_ms: 0.0,
                source_decoded_ms: 0.0,
                first_flat_chunk_ms: None,
                output_complete_ms: None,
                gpu_complete_ms: None,
                conversion_cpu_ms: 0.0,
                sha256: None,
            })
        })
        .collect::<Result<_>>()?;
    if let Some(gpu) = &mut gpu {
        for (index, request) in data.textures.iter().enumerate() {
            let handle = gpu.create_texture(
                metrics[index].width,
                metrics[index].height,
                pixels::flat_format(request),
            )?;
            ensure!(handle.0 == index, "image identity mismatch");
        }
    }
    let physical_before = proc_read_bytes();
    let started = Instant::now();
    while done < data.textures.len() {
        while active.len() < pool.options().workers && next < data.textures.len() {
            let request = &data.textures[next];
            let source: Source = Arc::new(CountedSource {
                source: request.entry.source.clone(),
                counters: counters.clone(),
            });
            let entry = Entry {
                source,
                ..request.entry.clone()
            };
            let stage = Arc::new(StageStats::default());
            let processor = Box::new(MeasuredProcessor {
                inner: pixels::processor_with_options(request, texture_options)?,
                stats: stage.clone(),
                batch_start: started,
            });
            metrics[next].request_ms = elapsed(started);
            match pool.stream_processed(&entry, processor) {
                Ok(stream) => {
                    active.push(Active {
                        index: next,
                        stream,
                        received: 0,
                        hash: gpu.as_ref().map(|_| Sha256::new()),
                        stage,
                    });
                    next += 1;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
                Err(error) => return Err(error.into()),
            }
        }
        let mut progress = false;
        let mut cursor = 0;
        while cursor < active.len() {
            match active[cursor].stream.try_next_chunk() {
                Ok(Some(chunk)) => {
                    progress = true;
                    let slot = &mut active[cursor];
                    let index = slot.index;
                    ensure!(chunk.offset() == slot.received, "unordered final texels");
                    ensure!(
                        chunk.len() <= pool.options().buffer_size,
                        "oversize output chunk"
                    );
                    ensure!(
                        chunk.as_ptr() == pool.buffer_layout()[chunk.buffer_id()].as_ptr(),
                        "output address differs from registration"
                    );
                    if let Some(previous) =
                        addresses.insert(chunk.buffer_id(), chunk.as_ptr() as usize)
                    {
                        ensure!(previous == chunk.as_ptr() as usize, "output buffer moved");
                    }
                    used_ids.insert(chunk.buffer_id());
                    metrics[index]
                        .first_flat_chunk_ms
                        .get_or_insert_with(|| elapsed(started));
                    if let Some(gpu) = &mut gpu {
                        loop {
                            note_completions(
                                gpu.poll_completed()?,
                                started,
                                &mut metrics,
                                &mut fence_latencies,
                            );
                            if gpu
                                .upload_chunk(
                                    TextureHandle(index),
                                    slot.received as usize,
                                    chunk.as_bytes(),
                                )?
                                .is_some()
                            {
                                submissions += 1;
                                break;
                            }
                            std::thread::sleep(Duration::from_micros(50));
                        }
                    }
                    if let Some(hash) = &mut slot.hash {
                        let clock = thread_cpu_ns();
                        hash.update(chunk.as_bytes());
                        sha_cpu_ns += thread_cpu_ns().saturating_sub(clock);
                    }
                    slot.received += chunk.len() as u64;
                }
                Ok(None) => {
                    progress = true;
                    let slot = active.swap_remove(cursor);
                    let metric = &mut metrics[slot.index];
                    ensure!(
                        slot.received == metric.flat_bytes,
                        "flat texture size mismatch"
                    );
                    metric.output_complete_ms = Some(elapsed(started));
                    metric.source_decoded_ms =
                        slot.stage.input_ready_ns.load(Ordering::Relaxed) as f64 / 1e6;
                    metric.conversion_cpu_ms =
                        slot.stage.conversion_cpu_ns.load(Ordering::Relaxed) as f64 / 1e6;
                    if let Some(hash) = slot.hash {
                        metric.sha256 = Some(format!("{:x}", hash.finalize()));
                    }
                    source_decoded_bytes += metric.flat_bytes;
                    done += 1;
                    continue;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                Err(error) => {
                    return Err(error)
                        .with_context(|| format!("stream {}", metrics[active[cursor].index].id));
                }
            }
            cursor += 1;
        }
        if let Some(gpu) = &mut gpu {
            note_completions(
                gpu.poll_completed()?,
                started,
                &mut metrics,
                &mut fence_latencies,
            );
        }
        if !progress {
            std::thread::sleep(Duration::from_micros(50));
        }
    }
    if let Some(gpu) = &mut gpu {
        note_completions(gpu.finish()?, started, &mut metrics, &mut fence_latencies);
    }
    let batch_ms = elapsed(started);
    let physical = proc_read_bytes().saturating_sub(physical_before);
    let ready_latencies: Vec<_> = metrics
        .iter()
        .map(|metric| metric.output_complete_ms.unwrap() - metric.request_ms)
        .collect();
    let mut verified = 0;
    let mut readback_ms = 0.0;
    if let Some(gpu) = &mut gpu {
        let validate_started = Instant::now();
        for (index, metric) in metrics.iter().enumerate() {
            let bytes = gpu.read_texture(TextureHandle(index))?;
            ensure!(
                bytes.len() as u64 == metric.flat_bytes,
                "GPU readback length mismatch"
            );
            let hash = format!("{:x}", Sha256::digest(&bytes));
            ensure!(
                metric.sha256.as_ref() == Some(&hash),
                "GPU byte mismatch for {}",
                metric.id
            );
            verified += 1;
        }
        readback_ms = elapsed(validate_started);
    }
    let first = metrics
        .iter()
        .filter_map(|metric| metric.first_flat_chunk_ms)
        .min_by(f64::total_cmp)
        .unwrap_or(0.0);
    let cpu_conversion: f64 = metrics.iter().map(|metric| metric.conversion_cpu_ms).sum();
    Ok(PassResult {
        name: name.into(),
        textures: done,
        batch_ms,
        first_flat_chunk_ms: first,
        output_mib_per_second: source_decoded_bytes as f64
            / (1024.0 * 1024.0)
            / (batch_ms / 1000.0),
        request_to_output_p50_ms: percentile(&ready_latencies, 0.5),
        request_to_output_p95_ms: percentile(&ready_latencies, 0.95),
        request_to_output_max_ms: percentile(&ready_latencies, 1.0),
        source_read_calls: counters.reads.load(Ordering::Relaxed),
        source_requested_bytes: counters.bytes.load(Ordering::Relaxed),
        physical_read_bytes: physical,
        summed_source_read_ms: counters.read_ns.load(Ordering::Relaxed) as f64 / 1e6,
        summed_conversion_cpu_ms: cpu_conversion,
        consumer_sha_cpu_ms: sha_cpu_ns as f64 / 1e6,
        gpu_submission_count: submissions,
        gpu_observed_fence_latency_p50_ms: percentile(&fence_latencies, 0.5),
        gpu_observed_fence_latency_p95_ms: percentile(&fence_latencies, 0.95),
        worker_names: counters.threads.lock().unwrap().iter().cloned().collect(),
        output_buffer_ids: used_ids.into_iter().collect(),
        gpu_readback_verified: verified,
        gpu_readback_ms: readback_ms,
        per_texture: metrics,
    })
}

fn main() -> Result<()> {
    let mut arguments: Vec<_> = std::env::args_os().skip(1).collect();
    let mut texture_options = TextureOptions::default();
    if let Some(at) = arguments.iter().position(|arg| arg == "--half-above") {
        let threshold = arguments
            .get(at + 1)
            .context("--half-above requires WxH, integer pixels, or floating megapixels")?
            .to_str()
            .context("texture threshold must be UTF-8")?;
        texture_options = if let Some((w, h)) = threshold.split_once(['x', 'X']) {
            TextureOptions::new(game_archive_stream::TextureSize::new(
                w.parse()?,
                h.parse()?,
            ))?
        } else if threshold.contains(['.', 'e', 'E']) {
            TextureOptions::new(threshold.parse::<f64>()?)?
        } else {
            TextureOptions::new(threshold.parse::<i32>()?)?
        };
        arguments.drain(at..at + 2);
    }
    let validate_only = arguments.iter().any(|arg| arg == "--validate-only");
    arguments.retain(|arg| arg != "--validate-only");
    ensure!(
        (2..=4).contains(&arguments.len()),
        "usage: texture-stream-bench <source-root> <private-manifest.json> [results-dir] [gpu-name] [--validate-only] [--half-above WxH|pixels|megapixels]"
    );
    let source_root = PathBuf::from(&arguments[0]);
    let manifest = PathBuf::from(&arguments[1]);
    let destination = arguments
        .get(2)
        .map(PathBuf::from)
        .unwrap_or_else(|| "results".into());
    let data = dataset::load(&source_root, &manifest)?;
    if validate_only {
        let bytes: usize = data
            .textures
            .iter()
            .map(|r| pixels::flat_size_with_options(r, texture_options))
            .collect::<io::Result<Vec<_>>>()?
            .into_iter()
            .sum();
        println!(
            "manifest_valid=true textures={} flat_bytes={bytes}",
            data.textures.len()
        );
        return Ok(());
    }
    let gpu_name = arguments
        .get(3)
        .cloned()
        .or_else(|| std::env::var_os("ARCHIVE_STREAM_GPU"))
        .context("supply a GPU name argument or set ARCHIVE_STREAM_GPU")?;
    let gpu_name = gpu_name.to_str().context("GPU name must be UTF-8")?;
    std::fs::create_dir_all(&destination)?;
    let pool = Pool::initialize(PoolOptions::default())?;
    let flat_bytes: usize = data
        .textures
        .iter()
        .map(|r| pixels::flat_size_with_options(r, texture_options))
        .collect::<io::Result<Vec<_>>>()?
        .into_iter()
        .sum();
    ensure!(
        flat_bytes <= 1024 * 1024 * 1024,
        "texture data exceeds GPU budget"
    );
    println!(
        "selected={} flat_mib={:.3} workers={} output_buffers={} capacity={}",
        data.textures.len(),
        flat_bytes as f64 / 1048576.0,
        pool.options().workers,
        pool.options().output_buffers,
        pool.options().buffer_size
    );
    let mut passes = Vec::new();
    let hints = evict_selected_ranges(&data)?;
    println!("starting=cache-advised-output-only cache_hint_ranges={hints}");
    passes.push(run_pass(
        &data,
        pool,
        "cache-advised-output-only",
        None,
        texture_options,
    )?);
    println!("starting=warm-output-only");
    passes.push(run_pass(
        &data,
        pool,
        "warm-output-only",
        None,
        texture_options,
    )?);
    println!("initializing=headless-vulkan device={gpu_name}");
    let mut gpu = Uploader::new(gpu_name, 12, pool.options().buffer_size)?;
    println!("starting=warm-output-plus-vram device={}", gpu.device_name);
    passes.push(run_pass(
        &data,
        pool,
        "warm-output-plus-vram",
        Some(&mut gpu),
        texture_options,
    )?);
    let result = serde_json::json!({
        "workers":pool.options().workers,"output_buffers":pool.options().output_buffers,
        "output_buffer_capacity":pool.options().buffer_size,"gpu":gpu.device_name,
        "gpu_image_allocation_bytes":gpu.allocated_image_bytes(),"flat_bytes":flat_bytes,
        "source_stored_bytes":data.textures.iter().map(|t|t.stored_bytes).sum::<u64>(),
        "source_unpacked_bc_bytes":data.textures.iter().map(|t|t.decoded_bytes).sum::<u64>(),
        "source":"external TTPF stored/zlib chunks; does not measure RPF9 or BCPack decoding",
        "cache_note":"per-file per-range DONTNEED advice; physical_read_bytes observed from /proc/self/io",
        "gpu_note":"uncompressed sampled device-local images; CPU-observed Vulkan fence completions; readback verification excluded from timings",
        "passes":passes,
    });
    std::fs::write(
        destination.join("results.json"),
        serde_json::to_vec_pretty(&result)?,
    )?;
    for pass in &passes {
        println!(
            "{} total_ms={:.3} first_chunk_ms={:.3} mib_s={:.3} physical_read_mib={:.3} conversion_cpu_ms={:.3} readback={}",
            pass.name,
            pass.batch_ms,
            pass.first_flat_chunk_ms,
            pass.output_mib_per_second,
            pass.physical_read_bytes as f64 / 1048576.0,
            pass.summed_conversion_cpu_ms,
            pass.gpu_readback_verified
        );
    }
    println!("saved={}", destination.join("results.json").display());
    Ok(())
}
