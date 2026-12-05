//! Experimental RFC 0005 PQC envelope framing.
//!
//! This module validates exact extents and exposes the bytes that a caller
//! must authenticate. It does not implement ML-DSA, Ed25519, SHA-3, key-ID
//! hashing, policy or rollback storage. Successful parsing is therefore not
//! an authenticity claim.

pub const PQC_MAGIC: [u8; 8] = *b"BBP2PQC\0";
pub const PQC_VERSION: u16 = 1;
pub const PQC_HEADER_SIZE: usize = 64;
pub const PQC_KEY_ENTRY_SIZE: usize = 48;
pub const PQC_SIGNATURE_ENTRY_SIZE: usize = 16;
pub const PQC_KEY_ID_SIZE: usize = 32;
pub const PQC_MAX_PAYLOAD: usize = 64 * 1024 * 1024;
pub const PQC_MAX_CONTEXT: usize = 255;

pub const PQC_SUITE_ML_DSA_44: u16 = 1;
pub const PQC_SUITE_ML_DSA_65: u16 = 2;
pub const PQC_SUITE_ML_DSA_87: u16 = 3;
pub const PQC_SUITE_ED25519_ML_DSA_44: u16 = 257;
pub const PQC_SUITE_ED25519_ML_DSA_65: u16 = 258;
pub const PQC_SUITE_ED25519_ML_DSA_87: u16 = 259;

pub const PQC_ALG_ML_DSA_44: u16 = 1;
pub const PQC_ALG_ML_DSA_65: u16 = 2;
pub const PQC_ALG_ML_DSA_87: u16 = 3;
pub const PQC_ALG_ED25519: u16 = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PqcError {
    Truncated,
    BadMagic,
    UnsupportedVersion,
    UnknownSuite,
    InvalidFormat,
    InvalidExtent,
    PayloadTooLarge,
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

fn suite_description(suite: u16) -> Option<(usize, [u16; 2])> {
    match suite {
        PQC_SUITE_ML_DSA_44 => Some((1, [PQC_ALG_ML_DSA_44, 0])),
        PQC_SUITE_ML_DSA_65 => Some((1, [PQC_ALG_ML_DSA_65, 0])),
        PQC_SUITE_ML_DSA_87 => Some((1, [PQC_ALG_ML_DSA_87, 0])),
        PQC_SUITE_ED25519_ML_DSA_44 => Some((2, [PQC_ALG_ED25519, PQC_ALG_ML_DSA_44])),
        PQC_SUITE_ED25519_ML_DSA_65 => Some((2, [PQC_ALG_ED25519, PQC_ALG_ML_DSA_65])),
        PQC_SUITE_ED25519_ML_DSA_87 => Some((2, [PQC_ALG_ED25519, PQC_ALG_ML_DSA_87])),
        _ => None,
    }
}

fn key_size(algorithm: u16) -> Option<usize> {
    match algorithm {
        PQC_ALG_ML_DSA_44 => Some(1312),
        PQC_ALG_ML_DSA_65 => Some(1952),
        PQC_ALG_ML_DSA_87 => Some(2592),
        PQC_ALG_ED25519 => Some(32),
        _ => None,
    }
}

fn signature_size(algorithm: u16) -> Option<usize> {
    match algorithm {
        PQC_ALG_ML_DSA_44 => Some(2420),
        PQC_ALG_ML_DSA_65 => Some(3309),
        PQC_ALG_ML_DSA_87 => Some(4627),
        PQC_ALG_ED25519 => Some(64),
        _ => None,
    }
}

fn add_extent(total: &mut usize, amount: usize) -> Result<(), PqcError> {
    *total = total.checked_add(amount).ok_or(PqcError::InvalidExtent)?;
    Ok(())
}

#[derive(Clone, Copy, Debug)]
pub struct PqcKeyRef<'a> {
    algorithm: u16,
    key_id: &'a [u8; PQC_KEY_ID_SIZE],
    key: &'a [u8],
}

impl<'a> PqcKeyRef<'a> {
    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub fn key_id(&self) -> &'a [u8; PQC_KEY_ID_SIZE] {
        self.key_id
    }

    pub fn key(&self) -> &'a [u8] {
        self.key
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PqcSignatureRef<'a> {
    algorithm: u16,
    signature: &'a [u8],
}

impl<'a> PqcSignatureRef<'a> {
    pub fn algorithm(&self) -> u16 {
        self.algorithm
    }

    pub fn signature(&self) -> &'a [u8] {
        self.signature
    }
}

#[derive(Clone, Copy, Debug)]
pub struct PqcEnvelopeRef<'a> {
    bytes: &'a [u8],
    suite: u16,
    key_count: usize,
    signature_count: usize,
    key_directory_offset: usize,
    signature_directory_offset: usize,
    context_offset: usize,
    context_size: usize,
    payload_offset: usize,
    payload_size: usize,
}

impl<'a> PqcEnvelopeRef<'a> {
    pub fn parse(bytes: &'a [u8]) -> Result<Self, PqcError> {
        if bytes.len() < PQC_HEADER_SIZE {
            return Err(PqcError::Truncated);
        }
        if bytes[..8] != PQC_MAGIC {
            return Err(PqcError::BadMagic);
        }
        if read_u16(bytes, 8) != PQC_VERSION {
            return Err(PqcError::UnsupportedVersion);
        }
        if read_u16(bytes, 10) != PQC_HEADER_SIZE as u16 {
            return Err(PqcError::InvalidFormat);
        }
        let suite = read_u16(bytes, 12);
        let (key_count, algorithms) = suite_description(suite).ok_or(PqcError::UnknownSuite)?;
        let signature_count = key_count;
        if bytes[14] as usize != key_count
            || bytes[15] as usize != signature_count
            || read_u32(bytes, 16) != 0
            || read_u16(bytes, 22) != 0
        {
            return Err(PqcError::InvalidFormat);
        }
        let context_size = read_u16(bytes, 20) as usize;
        if context_size > PQC_MAX_CONTEXT {
            return Err(PqcError::InvalidFormat);
        }
        let payload_size_u64 = read_u64(bytes, 32);
        if payload_size_u64 > PQC_MAX_PAYLOAD as u64 {
            return Err(PqcError::PayloadTooLarge);
        }
        let payload_size =
            usize::try_from(payload_size_u64).map_err(|_| PqcError::InvalidExtent)?;
        if read_u64(bytes, 56) != bytes.len() as u64 {
            return Err(PqcError::InvalidExtent);
        }
        if read_u32(bytes, 40) as usize != PQC_HEADER_SIZE {
            return Err(PqcError::InvalidFormat);
        }

        let mut expected_total = PQC_HEADER_SIZE;
        add_extent(&mut expected_total, key_count * PQC_KEY_ENTRY_SIZE)?;
        for algorithm in algorithms.iter().take(key_count) {
            add_extent(
                &mut expected_total,
                key_size(*algorithm).ok_or(PqcError::UnknownSuite)?,
            )?;
        }
        add_extent(&mut expected_total, context_size)?;
        add_extent(&mut expected_total, payload_size)?;
        add_extent(
            &mut expected_total,
            signature_count * PQC_SIGNATURE_ENTRY_SIZE,
        )?;
        for algorithm in algorithms.iter().take(signature_count) {
            add_extent(
                &mut expected_total,
                signature_size(*algorithm).ok_or(PqcError::UnknownSuite)?,
            )?;
        }
        if expected_total != bytes.len() {
            return Err(PqcError::InvalidExtent);
        }

        let key_directory_offset = PQC_HEADER_SIZE;
        let key_directory_end = key_directory_offset + key_count * PQC_KEY_ENTRY_SIZE;
        let mut key_data_offset = key_directory_end;
        for (index, expected_algorithm) in algorithms.iter().take(key_count).enumerate() {
            let entry = key_directory_offset + index * PQC_KEY_ENTRY_SIZE;
            let algorithm = read_u16(bytes, entry);
            let offset = read_u32(bytes, entry + 4) as usize;
            let size = read_u32(bytes, entry + 8) as usize;
            let expected_size = key_size(*expected_algorithm).ok_or(PqcError::UnknownSuite)?;
            if algorithm != *expected_algorithm
                || read_u16(bytes, entry + 2) != 0
                || read_u32(bytes, entry + 12) != 0
                || offset != key_data_offset
                || size != expected_size
                || size > bytes.len().saturating_sub(offset)
            {
                return Err(PqcError::InvalidFormat);
            }
            key_data_offset += size;
        }

        let context_offset = read_u32(bytes, 48) as usize;
        let payload_offset = read_u32(bytes, 52) as usize;
        let signature_directory_offset = read_u32(bytes, 44) as usize;
        if context_offset != key_data_offset
            || context_offset > bytes.len()
            || context_size > bytes.len() - context_offset
            || payload_offset != context_offset + context_size
            || payload_offset > bytes.len()
            || payload_size > bytes.len() - payload_offset
            || signature_directory_offset != payload_offset + payload_size
            || signature_directory_offset > bytes.len()
        {
            return Err(PqcError::InvalidFormat);
        }
        let signature_directory_end = signature_directory_offset
            .checked_add(signature_count * PQC_SIGNATURE_ENTRY_SIZE)
            .ok_or(PqcError::InvalidExtent)?;
        if signature_directory_end > bytes.len() {
            return Err(PqcError::InvalidExtent);
        }
        let mut signature_data_offset = signature_directory_end;
        for (index, expected_algorithm) in algorithms.iter().take(signature_count).enumerate() {
            let entry = signature_directory_offset + index * PQC_SIGNATURE_ENTRY_SIZE;
            let algorithm = read_u16(bytes, entry);
            let offset = read_u32(bytes, entry + 4) as usize;
            let size = read_u32(bytes, entry + 8) as usize;
            let expected_size =
                signature_size(*expected_algorithm).ok_or(PqcError::UnknownSuite)?;
            if algorithm != *expected_algorithm
                || read_u16(bytes, entry + 2) != 0
                || read_u32(bytes, entry + 12) != 0
                || offset != signature_data_offset
                || size != expected_size
                || size > bytes.len().saturating_sub(offset)
            {
                return Err(PqcError::InvalidFormat);
            }
            signature_data_offset += size;
        }
        if signature_data_offset != bytes.len() {
            return Err(PqcError::InvalidExtent);
        }

        Ok(Self {
            bytes,
            suite,
            key_count,
            signature_count,
            key_directory_offset,
            signature_directory_offset,
            context_offset,
            context_size,
            payload_offset,
            payload_size,
        })
    }

    pub fn suite(&self) -> u16 {
        self.suite
    }

    pub fn rollback_index(&self) -> u64 {
        read_u64(self.bytes, 24)
    }

    pub fn key_count(&self) -> usize {
        self.key_count
    }

    pub fn signature_count(&self) -> usize {
        self.signature_count
    }

    pub fn context(&self) -> &'a [u8] {
        &self.bytes[self.context_offset..self.context_offset + self.context_size]
    }

    pub fn payload(&self) -> &'a [u8] {
        &self.bytes[self.payload_offset..self.payload_offset + self.payload_size]
    }

    pub fn key(&self, index: usize) -> Option<PqcKeyRef<'a>> {
        if index >= self.key_count {
            return None;
        }
        let entry = self.key_directory_offset + index * PQC_KEY_ENTRY_SIZE;
        let algorithm = read_u16(self.bytes, entry);
        let offset = read_u32(self.bytes, entry + 4) as usize;
        let size = read_u32(self.bytes, entry + 8) as usize;
        let key_id = self.bytes[entry + 16..entry + PQC_KEY_ENTRY_SIZE]
            .try_into()
            .ok()?;
        Some(PqcKeyRef {
            algorithm,
            key_id,
            key: &self.bytes[offset..offset + size],
        })
    }

    pub fn signature(&self, index: usize) -> Option<PqcSignatureRef<'a>> {
        if index >= self.signature_count {
            return None;
        }
        let entry = self.signature_directory_offset + index * PQC_SIGNATURE_ENTRY_SIZE;
        let algorithm = read_u16(self.bytes, entry);
        let offset = read_u32(self.bytes, entry + 4) as usize;
        let size = read_u32(self.bytes, entry + 8) as usize;
        Some(PqcSignatureRef {
            algorithm,
            signature: &self.bytes[offset..offset + size],
        })
    }

    /// Feed the exact RFC 0005 signed message to a caller-owned hash/signature
    /// implementation. The first part ends at the signature directory; the
    /// second is the complete signature directory. Signature bytes are not
    /// included.
    pub fn for_each_signed_part(&self, mut update: impl FnMut(&[u8])) {
        update(&self.bytes[..self.signature_directory_offset]);
        update(
            &self.bytes[self.signature_directory_offset
                ..self.signature_directory_offset
                    + self.signature_count * PQC_SIGNATURE_ENTRY_SIZE],
        );
    }
}
