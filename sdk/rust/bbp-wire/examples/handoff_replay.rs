//! Differential replay of a normalized BBP handoff image.
//!
//! This example is a host-side conformance tool. It uses the same normalized
//! replay container as tests/handoff_replay.c and emits the same metadata and
//! canonical evidence, allowing C and Rust validation to be compared.

use bbp_wire::{InfoRef, TagRef, ValidationError, INFO_SIZE, TAG_HEADER_SIZE};
use std::env;
use std::fs;
use std::io::Write;
use std::process;

const REPLAY_MAGIC: &[u8; 8] = b"BBPRPL01";
const REPLAY_HEADER_SIZE: usize = 80;
const REPLAY_ENTRY_SIZE: usize = 32;
const MAX_TAGS: u32 = 1024;
const MAX_TAG_SIZE: usize = 16 * 1024 * 1024;
const MAX_WALK_TAG_BYTES: usize = 64 * 1024 * 1024;
const MAX_REPLAY_FILE: usize = 64 * 1024 * 1024;
const TAG_HHDM: u64 = (0x0002_u64 << 48) | 0x0002;
const EVIDENCE_DOMAIN: &[u8; 16] = b"BBP-EVIDENCE\0\x01\0\0";

fn u32_at(bytes: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        bytes.get(offset..offset + 4)?.try_into().ok()?,
    ))
}

fn u64_at(bytes: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        bytes.get(offset..offset + 8)?.try_into().ok()?,
    ))
}

fn status_for(error: ValidationError) -> i32 {
    match error {
        ValidationError::BadMagic => 2,
        ValidationError::UnsupportedMajor { .. } => 3,
        ValidationError::InvalidInfoSize { .. } => 4,
        ValidationError::InvalidHeaderSize { .. } => 4,
        ValidationError::InvalidTagSize { .. } => 4,
        ValidationError::Truncated { .. } => 4,
        ValidationError::ChecksumMismatch { .. } => 5,
        ValidationError::EmptyBlob
        | ValidationError::BlobTooLarge { .. }
        | ValidationError::MissingBlobChecksum => 4,
    }
}

fn tag_at(mapped: &[u8], mapping_base: u64, mapping_size: u64, physical: u64) -> Option<&[u8]> {
    if physical == 0 || physical & 7 != 0 {
        return None;
    }
    let offset = physical.checked_sub(mapping_base)?;
    if offset >= mapping_size {
        return None;
    }
    let offset = usize::try_from(offset).ok()?;
    let header = mapped.get(offset..offset + TAG_HEADER_SIZE)?;
    let size = u32::from_le_bytes(header.get(8..12)?.try_into().ok()?) as usize;
    if !(TAG_HEADER_SIZE..=MAX_TAG_SIZE).contains(&size) {
        return None;
    }
    let end = offset.checked_add(size)?;
    if end > mapped.len() {
        return None;
    }
    mapped.get(offset..end)
}

fn hhdm_valid(offset: u64) -> bool {
    if offset & 0xfff != 0 {
        return false;
    }
    let top = offset >> 48;
    if top == 0 {
        offset & (1_u64 << 47) == 0
    } else if top == 0xffff {
        offset & (1_u64 << 47) != 0
    } else {
        false
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        return Err("usage: handoff_replay REPLAY_IMAGE EVIDENCE_OUT".into());
    }
    let file = fs::read(&args[1]).map_err(|error| error.to_string())?;
    if file.len() < REPLAY_HEADER_SIZE
        || file.get(..8) != Some(REPLAY_MAGIC.as_slice())
        || u32_at(&file, 8) != Some(1)
        || u32_at(&file, 12) != Some(REPLAY_HEADER_SIZE as u32)
    {
        return Err("invalid replay header".into());
    }
    let tag_count = u32_at(&file, 16).ok_or("truncated header")?;
    let info_size = u32_at(&file, 20).ok_or("truncated header")? as usize;
    let info_phys = u64_at(&file, 24).ok_or("truncated header")?;
    let info_offset = u64_at(&file, 32).ok_or("truncated header")?;
    let mapping_base = u64_at(&file, 40).ok_or("truncated header")?;
    let mapping_size = u64_at(&file, 48).ok_or("truncated header")?;
    let declared_size = u64_at(&file, 56).ok_or("truncated header")?;
    let entries_offset = u64_at(&file, 64).ok_or("truncated header")?;
    let mapping_size_usize = match usize::try_from(mapping_size) {
        Ok(value) if value <= MAX_REPLAY_FILE => value,
        _ => return Err("replay mapping too large".into()),
    };
    let info_offset_usize = match usize::try_from(info_offset) {
        Ok(value) => value,
        Err(_) => return Err("INFO offset too large".into()),
    };
    if info_size != INFO_SIZE
        || tag_count > MAX_TAGS
        || declared_size as usize != file.len()
        || entries_offset as usize != REPLAY_HEADER_SIZE
        || REPLAY_HEADER_SIZE + tag_count as usize * REPLAY_ENTRY_SIZE > file.len()
        || info_offset_usize > file.len()
        || info_size > file.len() - info_offset_usize
        || mapping_base == 0
        || mapping_size_usize == 0
        || info_phys != mapping_base.checked_add(info_offset).unwrap_or(0)
    {
        return Err("inconsistent replay extents".into());
    }

    let mut mapped = vec![0_u8; mapping_size_usize];
    let copy_len = file.len().min(mapped.len());
    mapped[..copy_len].copy_from_slice(&file[..copy_len]);
    let info_bytes = mapped
        .get(info_offset_usize..info_offset_usize + info_size)
        .ok_or("INFO outside replay mapping")?;
    let info = match InfoRef::validate(info_bytes) {
        Ok(info) => info,
        Err(error) => {
            println!("INIT {}", status_for(error));
            return Ok(());
        }
    };

    let mut hhdm_offset = 0_u64;
    let mut cursor = info.first_tag().get();
    let mut steps = 0_u32;
    while cursor != 0 && steps < MAX_TAGS {
        steps += 1;
        let tag_bytes = match tag_at(&mapped, mapping_base, mapping_size, cursor) {
            Some(bytes) => bytes,
            None => break,
        };
        let tag = match TagRef::validate(tag_bytes) {
            Ok(tag) => tag,
            Err(ValidationError::ChecksumMismatch { .. }) => {
                cursor = u64_at(tag_bytes, 16).ok_or("truncated tag")?;
                continue;
            }
            Err(_) => break,
        };
        if tag.tag_id() == TAG_HHDM && tag.as_bytes().len() >= 40 {
            hhdm_offset = u64_at(tag.as_bytes(), 32).ok_or("truncated HHDM")?;
            if !hhdm_valid(hhdm_offset) {
                println!("INIT 6");
                return Ok(());
            }
            break;
        }
        cursor = tag.next_tag().get();
    }
    if hhdm_offset != 0 {
        // The normalized replay contract is identity mapped. A nonzero HHDM is
        // rejected here rather than pretending the host mapping is real.
        println!("INIT 6");
        return Ok(());
    }

    println!("INIT 0");
    println!("HHDM {hhdm_offset:016x}");

    let mut walked = 0_u32;
    let mut steps = 0_u32;
    let mut tag_bytes_total = 0_usize;
    let mut cursor = info.first_tag().get();
    let mut evidence = Vec::new();
    evidence.extend_from_slice(EVIDENCE_DOMAIN);
    evidence.extend_from_slice(info.as_bytes());
    while cursor != 0 && steps < MAX_TAGS {
        steps += 1;
        let tag_bytes = match tag_at(&mapped, mapping_base, mapping_size, cursor) {
            Some(bytes) => bytes,
            None => break,
        };
        let size = u32_at(tag_bytes, 8).ok_or("truncated tag")? as usize;
        if size > MAX_WALK_TAG_BYTES - tag_bytes_total {
            break;
        }
        tag_bytes_total += size;
        let tag = match TagRef::validate(tag_bytes) {
            Ok(tag) => tag,
            Err(ValidationError::ChecksumMismatch { .. }) => {
                cursor = u64_at(tag_bytes, 16).ok_or("truncated tag")?;
                continue;
            }
            Err(_) => break,
        };
        walked += 1;
        println!(
            "TAG {:016x} {} {} {} {:016x}",
            tag.tag_id(),
            tag.tag_size(),
            tag.tag_version(),
            tag.flags(),
            tag.checksum()
        );
        evidence.extend_from_slice(tag.as_bytes());
        cursor = tag.next_tag().get();
    }
    println!("WALK {walked}");
    println!("FED {walked}");
    println!("EVIDENCE {}", evidence.len());
    let mut output = fs::File::create(&args[2]).map_err(|error| error.to_string())?;
    output
        .write_all(&evidence)
        .map_err(|error| error.to_string())?;
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("replay: {error}");
        process::exit(2);
    }
}
