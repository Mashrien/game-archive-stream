//! Stream a named member (or @slot) to a hash, optionally writing a new file.
use game_archive_stream::Pool;
use game_archive_stream::rpf9::{Rpf9Archive, Rpf9Keys};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::PathBuf,
    time::Instant,
};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if !(3..=4).contains(&args.len()) {
        return Err(
            "usage: stream_rpf <archive.rpf> <game.exe> <name|@slot> [new-output-file]".into(),
        );
    }
    let keys = Rpf9Keys::from_executable(&args[1])?;
    let archive = Rpf9Archive::open(&args[0], &keys)?;
    let name = args[2].to_str().ok_or("member name must be UTF-8")?;
    let entry = match name.strip_prefix('@') {
        Some(slot) => archive.entry(slot.parse()?)?,
        None => archive.find(name)?,
    };
    let pool = Pool::global()?;
    let started = Instant::now();
    let mut stream = pool.stream(&entry)?;
    let destination = args.get(3).map(PathBuf::from);
    let mut output = destination
        .as_ref()
        .map(|path| OpenOptions::new().write(true).create_new(true).open(path))
        .transpose()?;
    let result = (|| -> io::Result<_> {
        let mut hash = Sha256::new();
        let mut bytes = 0u64;
        let mut first_chunk_ms = None;
        while let Some(chunk) = stream.next_chunk()? {
            first_chunk_ms.get_or_insert_with(|| started.elapsed().as_secs_f64() * 1000.0);
            hash.update(chunk.as_bytes());
            if let Some(output) = &mut output {
                output.write_all(chunk.as_bytes())?;
            }
            bytes += chunk.len() as u64;
            // Dropping the chunk releases its fixed slot. Keep it alive instead
            // if an asynchronous GPU transfer still reads its pointer.
        }
        if let Some(output) = &mut output {
            output.flush()?;
        }
        Ok((bytes, hash.finalize(), first_chunk_ms))
    })();
    drop(output);
    match result {
        Ok((bytes, hash, first_chunk_ms)) => {
            println!(
                "bytes={bytes} sha256={hash:x} first_chunk_ms={:.3} total_ms={:.3}",
                first_chunk_ms.unwrap_or(0.0),
                started.elapsed().as_secs_f64() * 1000.0
            );
            println!(
                "workers={} output_buffers={} buffer_capacity={}",
                pool.options().workers,
                pool.options().output_buffers,
                pool.options().buffer_size
            );
            Ok(())
        }
        Err(error) => {
            if let Some(path) = destination {
                let _ = std::fs::remove_file(path);
            }
            Err(error.into())
        }
    }
}
