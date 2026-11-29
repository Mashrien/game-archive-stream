use game_archive_stream::rpf9::{Rpf9Archive, Rpf9Keys};
use game_archive_stream::source::{FileSource, Source, read_exact_at};
use game_archive_stream::xvd::{Xvd, XvdKeys};
use std::{io, sync::Arc};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let path = args
        .first()
        .ok_or("usage: inspect <archive.rpf|disk.xvd|package.xvc> [game.exe]")?;
    let source: Source = Arc::new(FileSource::open(path)?);
    let mut signature = [0; 4];
    read_exact_at(source.as_ref(), 0, &mut signature)?;
    if &signature == b"9FPR" {
        let keys = args.get(1).map(Rpf9Keys::from_executable).transpose()?;
        let archive = Rpf9Archive::from_source(source, keys.as_ref())?;
        println!("format=RPF9 native_entries={}", archive.entries().len());
        for entry in archive.entries().iter().take(12) {
            println!(
                "slot={} decoded={} stored={} type={} hash32={:?} hash64={:?}",
                entry.slot,
                entry.size,
                entry.stored,
                entry.type_id,
                entry.name_hash32,
                entry.name_hash64
            );
        }
    } else {
        let xbox = Xvd::from_source(source, XvdKeys::default())?;
        println!(
            "format={} header={:#?}",
            if xbox.header().is_xvc() { "XVC" } else { "XVD" },
            xbox.header()
        );
        println!(
            "layout={:#?} top_hash_matches={:?}",
            xbox.layout(),
            xbox.verify_top_hash()?
        );
        for region in xbox.regions() {
            println!("region={region:#?}");
        }
        match xbox.virtual_disk() {
            Ok(disk) => println!("virtual_disk_bytes={}", disk.len()),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::PermissionDenied | io::ErrorKind::Unsupported
                ) =>
            {
                println!("virtual_disk_status={error}");
            }
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}
