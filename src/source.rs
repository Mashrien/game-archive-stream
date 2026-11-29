//! Positional I/O, independent of a shared stream cursor.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;
use std::sync::Arc;

pub trait ReadAt: Send + Sync {
    fn len(&self) -> u64;
    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize>;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub type Source = Arc<dyn ReadAt>;

pub struct FileSource {
    #[cfg(unix)]
    file: File,
    length: u64,
    #[cfg(not(unix))]
    path: PathBuf,
    #[cfg(not(unix))]
    handles: std::sync::Mutex<Vec<(std::thread::ThreadId, Arc<File>)>>,
}

impl FileSource {
    pub fn open(path: impl AsRef<Path>) -> io::Result<Self> {
        let path = path.as_ref();
        let file = File::open(path)?;
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "source must be a regular file",
            ));
        }
        Ok(Self {
            #[cfg(unix)]
            file,
            length: metadata.len(),
            #[cfg(not(unix))]
            path: path.to_path_buf(),
            #[cfg(not(unix))]
            handles: std::sync::Mutex::new(vec![(std::thread::current().id(), Arc::new(file))]),
        })
    }
}

impl ReadAt for FileSource {
    fn len(&self) -> u64 {
        self.length
    }

    fn read_at(&self, offset: u64, buffer: &mut [u8]) -> io::Result<usize> {
        if offset >= self.length {
            return Ok(0);
        }
        let count = buffer
            .len()
            .min((self.length - offset).min(usize::MAX as u64) as usize);
        #[cfg(unix)]
        {
            std::os::unix::fs::FileExt::read_at(&self.file, &mut buffer[..count], offset)
        }
        #[cfg(not(unix))]
        {
            // Each permanent worker reuses its own file object. Bound the cache
            // even if outside callers also read from many transient threads.
            let id = std::thread::current().id();
            let input = {
                let mut handles = self
                    .handles
                    .lock()
                    .map_err(|_| io::Error::other("source handle cache poisoned"))?;
                if let Some((_, file)) = handles.iter().find(|(thread, _)| *thread == id) {
                    Arc::clone(file)
                } else {
                    let file = Arc::new(File::open(&self.path)?);
                    if handles.len() == 8 {
                        handles.remove(0);
                    }
                    handles.push((id, Arc::clone(&file)));
                    file
                }
            };
            #[cfg(windows)]
            {
                std::os::windows::fs::FileExt::seek_read(
                    input.as_ref(),
                    &mut buffer[..count],
                    offset,
                )
            }
            #[cfg(not(windows))]
            {
                use std::io::{Seek, SeekFrom};
                let mut input = input.as_ref();
                input.seek(SeekFrom::Start(offset))?;
                input.read(&mut buffer[..count])
            }
        }
    }
}

pub fn read_exact_at(
    source: &dyn ReadAt,
    mut offset: u64,
    mut buffer: &mut [u8],
) -> io::Result<()> {
    while !buffer.is_empty() {
        match source.read_at(offset, buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "source ended inside a requested range",
                ));
            }
            Ok(count) if count <= buffer.len() => {
                offset = offset
                    .checked_add(count as u64)
                    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "offset overflow"))?;
                buffer = &mut buffer[count..];
            }
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "source returned an invalid read length",
                ));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// A bounded seekable adapter, useful for a native filesystem parser.
pub struct Cursor {
    source: Source,
    position: u64,
}

impl Cursor {
    pub fn new(source: Source) -> Self {
        Self {
            source,
            position: 0,
        }
    }
}

impl Read for Cursor {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read_at(self.position, buffer)?;
        self.position = self
            .position
            .checked_add(count as u64)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "cursor overflow"))?;
        Ok(count)
    }
}

impl std::io::Seek for Cursor {
    fn seek(&mut self, from: std::io::SeekFrom) -> io::Result<u64> {
        let next = match from {
            std::io::SeekFrom::Start(position) => position as i128,
            std::io::SeekFrom::Current(delta) => self.position as i128 + delta as i128,
            std::io::SeekFrom::End(delta) => self.source.len() as i128 + delta as i128,
        };
        if !(0..=u64::MAX as i128).contains(&next) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid seek position",
            ));
        }
        self.position = next as u64;
        Ok(self.position)
    }
}
