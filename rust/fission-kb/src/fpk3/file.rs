//! Reads at an offset, which threads can do on one open file.

use std::fs::File;
use std::io;

/// Fill `buffer` from the bytes of `file` at `offset`.
#[cfg(unix)]
pub(crate) fn read_exact_at(file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    std::os::unix::fs::FileExt::read_exact_at(file, buffer, offset)
}

/// Fill `buffer` from the bytes of `file` at `offset`.
///
/// This moves the file position, so it must not be mixed with plain reads and
/// writes of the same file.
#[cfg(windows)]
pub(crate) fn read_exact_at(file: &File, mut buffer: &mut [u8], mut offset: u64) -> io::Result<()> {
    use std::os::windows::fs::FileExt;
    while !buffer.is_empty() {
        match file.seek_read(buffer, offset) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(read) => {
                buffer = &mut buffer[read..];
                offset += read as u64;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Fill `buffer` from the bytes of `file` at `offset`.
///
/// Targets such as WebAssembly have no stable read at an offset. This moves the
/// file position, so it must not be mixed with plain reads and writes of the
/// same file.
#[cfg(not(any(unix, windows)))]
pub(crate) use seek_and_read as read_exact_at;

#[cfg(any(test, not(any(unix, windows))))]
pub(crate) fn seek_and_read(mut file: &File, buffer: &mut [u8], offset: u64) -> io::Result<()> {
    use std::io::{Read, Seek, SeekFrom};
    use std::sync::{Mutex, PoisonError};
    // All threads share the position of the file, so another read must not
    // come between the two steps.
    static POSITION: Mutex<()> = Mutex::new(());
    let _guard = POSITION.lock().unwrap_or_else(PoisonError::into_inner);
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(buffer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn concurrent_reads_get_the_bytes_at_their_own_offset() {
        let path = std::env::temp_dir().join(format!("fission-kb-file-{}", std::process::id()));
        let content: Vec<u8> = (0..64 * 1024_u32).flat_map(u32::to_le_bytes).collect();
        std::fs::write(&path, &content).unwrap();
        let file = File::open(&path).unwrap();
        for read in [read_exact_at, seek_and_read] {
            std::thread::scope(|scope| {
                for thread in 0..4 {
                    let (file, content) = (&file, &content);
                    scope.spawn(move || {
                        for step in 0..500 {
                            let offset = (thread * 7919 + step * 4801) % (content.len() - 512);
                            let mut buffer = [0; 512];
                            read(file, &mut buffer, offset as u64).unwrap();
                            assert_eq!(buffer[..], content[offset..offset + 512]);
                        }
                    });
                }
            });
            let past_the_end = read(&file, &mut [0; 8], content.len() as u64 - 4);
            assert_eq!(
                past_the_end.unwrap_err().kind(),
                io::ErrorKind::UnexpectedEof
            );
        }
        std::fs::remove_file(&path).unwrap();
    }
}
