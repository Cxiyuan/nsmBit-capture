use std::fs::File;
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};

use crate::error::{internal, io as io_error, ProbeError};

const BLOCK_SHB: u32 = 0x0A0D_0D0A;
const BLOCK_IDB: u32 = 1;
const BLOCK_EPB: u32 = 6;

const LINKTYPE_ETHERNET: u16 = 1;

const OPT_ENDOFOPT: u16 = 0;
const SHB_HARDWARE: u16 = 2;
const SHB_OS: u16 = 3;
const SHB_USERAPPL: u16 = 4;
const IF_NAME: u16 = 2;
const IF_TSRESOL: u16 = 9;
const IF_OS: u16 = 12;
const EPB_FLAGS: u16 = 2;

/// Minimal streaming pcapng writer.
///
/// Only the blocks needed by Wireshark/tcpdump readers are emitted: a Section
/// Header Block, one Interface Description Block (Ethernet, microsecond
/// timestamps) and one Enhanced Packet Block per captured frame. The raw L2
/// frame is stored verbatim, so VLAN tags survive unchanged.
///
/// Packets are written to a temporary sibling file and renamed into place on
/// `finish()`. A failed capture therefore does not leave a half-written
/// `.pcapng` under the user's requested name. Both the temporary and the final
/// file are owner-only (0600); `rename(2)` keeps the inode and its mode, so the
/// final file is never more permissive than the temporary one.
///
/// If finalisation itself fails (for example the disk fills during `flush` or
/// the rename cannot be completed), the temporary file is kept: it already
/// holds captured traffic and the product contract forbids discarding existing
/// capture data on a disk-full or shutdown failure. The returned error names
/// the surviving partial file so an operator can recover it; only `abort()`,
/// used for sessions that never published user-visible data, removes it.
///
/// A packet write failure at runtime is similar but stricter:
/// `preserve_partial()` keeps the file under its `.partial` name and never
/// renames it, because the tail may contain a truncated block. The caller
/// reports the partial path in the metadata/stats error.
pub struct PcapNgWriter {
    out: Option<BufWriter<File>>,
    temp_path: PathBuf,
    final_path: PathBuf,
    snaplen: u32,
    written_bytes: u64,
    finished: bool,
}

impl PcapNgWriter {
    pub fn create(
        path: &Path,
        iface: &str,
        snaplen: u32,
        app_version: &str,
    ) -> Result<Self, ProbeError> {
        let (file, temp_path) =
            crate::private_file::create_private_temp(path).map_err(|error| {
                let message = format!("cannot create output file {}: {error}", path.display());
                io_error(message)
            })?;
        let mut out = BufWriter::new(file);

        let app = format!("nsmbit-probe {app_version}");
        let initialised = write_section_header(&mut out, &app)
            .and_then(|shb_len| {
                write_interface_description(&mut out, iface, snaplen)
                    .map(|idb_len| shb_len + idb_len)
            })
            .and_then(|written| out.flush().map(|()| written));
        let written_bytes = match initialised {
            Ok(written) => written,
            Err(error) => {
                drop(out);
                let _ = std::fs::remove_file(&temp_path);
                return Err(io_error(format!(
                    "cannot initialise pcapng file {}: {error}",
                    path.display()
                )));
            }
        };

        Ok(Self {
            out: Some(out),
            temp_path,
            final_path: path.to_path_buf(),
            snaplen,
            written_bytes,
            finished: false,
        })
    }

    /// Bytes already handed to the kernel for this file (section header,
    /// interface description and every packet block). Buffered bytes that have
    /// not been flushed yet are included, so the value is an upper bound on the
    /// current on-disk size and is suitable for enforcing `--max-file-size`.
    pub fn written_bytes(&self) -> u64 {
        self.written_bytes
    }

    /// Total block size that writing one packet with `captured_len` payload
    /// bytes will add. The caller uses it to stop *before* the configured file
    /// size limit is exceeded instead of overshooting by one packet.
    pub fn next_packet_bytes(&self, captured_len: u32) -> u64 {
        let cap_len = captured_len.min(self.snaplen) as u64;
        let padded_body = 20 + cap_len;
        let padded_body = padded_body.div_ceil(4) * 4;
        let body = padded_body + 8 /* EPB_FLAGS option */ + 4 /* opt_endofopt */;
        body + 12 /* block type + two length fields */
    }

    pub fn write_packet(
        &mut self,
        timestamp_unix_ns: i64,
        original_len: u32,
        data: &[u8],
    ) -> Result<(), ProbeError> {
        let captured_len = data.len().min(self.snaplen as usize);
        let data = &data[..captured_len];
        let original_len = original_len.max(captured_len as u32);
        let timestamp_us = (timestamp_unix_ns.max(0) as u64) / 1_000;

        let mut body = Vec::with_capacity(20 + data.len() + 16);
        body.extend_from_slice(&0u32.to_le_bytes()); // interface id
        body.extend_from_slice(&((timestamp_us >> 32) as u32).to_le_bytes());
        body.extend_from_slice(&((timestamp_us & 0xffff_ffff) as u32).to_le_bytes());
        body.extend_from_slice(&(captured_len as u32).to_le_bytes());
        body.extend_from_slice(&original_len.to_le_bytes());
        body.extend_from_slice(data);
        while !body.len().is_multiple_of(4) {
            body.push(0);
        }

        let flags = 0u32; // no direction information is claimed
        push_option(&mut body, EPB_FLAGS, &flags.to_le_bytes());
        push_option(&mut body, OPT_ENDOFOPT, &[]);

        let block_bytes = self.next_packet_bytes(captured_len as u32);
        let out = self
            .out
            .as_mut()
            .ok_or_else(|| internal("pcapng writer is already closed"))?;
        write_block(out, BLOCK_EPB, &body).map_err(|error| {
            io_error(format!(
                "failed to write packet to {}: {error}",
                self.final_path.display()
            ))
        })?;
        self.written_bytes = self.written_bytes.saturating_add(block_bytes);
        Ok(())
    }

    /// Flushes, syncs and renames the temporary file into place.
    ///
    /// On failure the temporary file is deliberately preserved: the bytes
    /// already written to it are the only copy of the captured traffic, and a
    /// disk-full or shutdown failure must not destroy captured data. The
    /// returned error carries the partial file path so the operator can
    /// recover it. `Drop` must not remove it either, hence `finished = true`.
    pub fn finish(mut self) -> Result<(), ProbeError> {
        match self.finish_inner() {
            Ok(()) => Ok(()),
            Err(error) => {
                self.finished = true;
                let message = format!(
                    "{error}; capture file finalisation failed, so the captured data was kept in \
                     the partial file {} for recovery and was not published as {}",
                    self.temp_path.display(),
                    self.final_path.display()
                );
                eprintln!("warning: {message}");
                // Preserve the original class (internal vs. I/O) so the exit
                // code still reflects the real failure.
                if matches!(error, ProbeError::Internal(_)) {
                    Err(internal(message))
                } else {
                    Err(io_error(message))
                }
            }
        }
    }

    fn finish_inner(&mut self) -> Result<(), ProbeError> {
        let mut out = self
            .out
            .take()
            .ok_or_else(|| internal("pcapng writer is already closed"))?;
        out.flush()
            .map_err(|error| io_error(format!("failed to flush pcapng: {error}")))?;
        out.get_ref()
            .sync_all()
            .map_err(|error| io_error(format!("failed to sync pcapng: {error}")))?;
        drop(out);

        // The temporary file was created 0600 and rename(2) preserves the
        // inode, so the final pcapng is 0600 as well. No wider mode is ever
        // applied before or after the rename.
        std::fs::rename(&self.temp_path, &self.final_path).map_err(|error| {
            io_error(format!(
                "failed to move pcapng into place at {}: {error}",
                self.final_path.display()
            ))
        })?;
        self.finished = true;
        Ok(())
    }

    /// Keeps the temporary file as the recoverable `.partial` capture without
    /// renaming it to the requested final path.
    ///
    /// Used when a packet write failed at runtime (for example ENOSPC): the
    /// bytes already in the file are the only copy of the captured traffic,
    /// but the file may end in a truncated block, so it must not be published
    /// under the requested name. The remaining buffered bytes are flushed and
    /// synced on a best-effort basis; any flush/sync failure is returned so
    /// the caller can report it. `finished = true` makes `Drop` leave the
    /// partial file in place.
    pub fn preserve_partial(mut self) -> (PathBuf, Option<ProbeError>) {
        let mut failure = None;
        if let Some(mut out) = self.out.take() {
            if let Err(error) = out.flush() {
                failure = Some(io_error(format!(
                    "failed to flush partial pcapng {}: {error}",
                    self.temp_path.display()
                )));
            } else if let Err(error) = out.get_ref().sync_all() {
                failure = Some(io_error(format!(
                    "failed to sync partial pcapng {}: {error}",
                    self.temp_path.display()
                )));
            }
            drop(out);
        }
        self.finished = true;
        (self.temp_path.clone(), failure)
    }

    pub fn abort(mut self) {
        self.out.take();
        if let Err(error) = std::fs::remove_file(&self.temp_path) {
            if error.kind() != io::ErrorKind::NotFound {
                eprintln!(
                    "warning: failed to remove partial pcapng {}: {error}",
                    self.temp_path.display()
                );
            }
        }
        self.finished = true;
    }
}

impl Drop for PcapNgWriter {
    fn drop(&mut self) {
        if !self.finished {
            self.out.take();
            if let Err(error) = std::fs::remove_file(&self.temp_path) {
                if error.kind() != io::ErrorKind::NotFound {
                    eprintln!(
                        "warning: failed to remove partial pcapng {}: {error}",
                        self.temp_path.display()
                    );
                }
            }
        }
    }
}

fn write_section_header(out: &mut impl Write, app: &str) -> io::Result<u64> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // byte-order magic
    body.extend_from_slice(&1u16.to_le_bytes()); // major
    body.extend_from_slice(&0u16.to_le_bytes()); // minor
    body.extend_from_slice(&u64::MAX.to_le_bytes()); // section length: unspecified
    push_option(&mut body, SHB_HARDWARE, b"x86_64/Linux");
    push_option(&mut body, SHB_OS, b"Linux");
    push_option(&mut body, SHB_USERAPPL, app.as_bytes());
    push_option(&mut body, OPT_ENDOFOPT, &[]);
    write_block(out, BLOCK_SHB, &body)
}

fn write_interface_description(out: &mut impl Write, iface: &str, snaplen: u32) -> io::Result<u64> {
    let mut body = Vec::new();
    body.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes()); // reserved
    body.extend_from_slice(&snaplen.to_le_bytes());
    push_option(&mut body, IF_NAME, iface.as_bytes());
    // 10^-6 seconds, matching the microsecond EPB timestamps.
    push_option(&mut body, IF_TSRESOL, &[6u8]);
    push_option(&mut body, IF_OS, b"Linux");
    push_option(&mut body, OPT_ENDOFOPT, &[]);
    write_block(out, BLOCK_IDB, &body)
}

fn push_option(body: &mut Vec<u8>, code: u16, value: &[u8]) {
    body.extend_from_slice(&code.to_le_bytes());
    body.extend_from_slice(&(value.len() as u16).to_le_bytes());
    body.extend_from_slice(value);
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
}

fn write_block(out: &mut impl Write, block_type: u32, body: &[u8]) -> io::Result<u64> {
    if !body.len().is_multiple_of(4) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "pcapng block body must be a multiple of 4 bytes",
        ));
    }
    let total_length = body
        .len()
        .checked_add(12)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "pcapng block is too large"))?;

    out.write_all(&block_type.to_le_bytes())?;
    out.write_all(&total_length.to_le_bytes())?;
    out.write_all(body)?;
    out.write_all(&total_length.to_le_bytes())?;
    Ok(u64::from(total_length))
}
