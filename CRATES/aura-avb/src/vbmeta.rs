//! Pure-Rust AOSP `AVB0` VBMeta parser, descriptor codec, and strict `flags = 0` rebuilder/signer.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};

use crate::key::{AvbAlgorithm, AvbKeyPair};
use crate::pkmd::encode_pkmd;
use crate::{AvbError, AvbResult};

pub const AVB_MAGIC: &[u8; 4] = b"AVB0";
pub const AVB_HEADER_SIZE: usize = 256;
pub const AVB_DESC_TAG_PROPERTY: u64 = 0;
pub const AVB_DESC_TAG_HASHTREE: u64 = 1;
pub const AVB_DESC_TAG_HASH: u64 = 2;
pub const AVB_DESC_TAG_KERNEL_CMDLINE: u64 = 3;
pub const AVB_DESC_TAG_CHAIN_PARTITION: u64 = 4;

/// Parsed 256-byte `AvbVBMetaImageHeader`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VbMetaHeader {
    pub required_libavb_version_major: u32,
    pub required_libavb_version_minor: u32,
    pub authentication_data_block_size: u64,
    pub auxiliary_data_block_size: u64,
    pub algorithm_type: u32,
    pub hash_offset: u64,
    pub hash_size: u64,
    pub signature_offset: u64,
    pub signature_size: u64,
    pub public_key_offset: u64,
    pub public_key_size: u64,
    pub public_key_metadata_offset: u64,
    pub public_key_metadata_size: u64,
    pub descriptors_offset: u64,
    pub descriptors_size: u64,
    pub rollback_index: u64,
    pub flags: u32,
    pub rollback_index_location: u32,
    pub release_string: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyDescriptor {
    pub key: String,
    pub value: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashtreeDescriptor {
    pub dm_verity_version: u32,
    pub image_size: u64,
    pub tree_offset: u64,
    pub tree_size: u64,
    pub data_block_size: u32,
    pub hash_block_size: u32,
    pub fec_num_roots: u32,
    pub fec_offset: u64,
    pub fec_size: u64,
    pub hash_algorithm: String,
    pub flags: u32,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub root_digest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KernelCmdlineDescriptor {
    pub flags: u32,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HashDescriptor {
    pub image_size: u64,
    pub hash_algorithm: String,
    pub flags: u32,
    pub partition_name: String,
    pub salt: Vec<u8>,
    pub digest: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainPartitionDescriptor {
    pub rollback_index_location: u32,
    pub flags: u32,
    pub partition_name: String,
    pub public_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AvbDescriptor {
    Property(PropertyDescriptor),
    Hashtree(HashtreeDescriptor),
    Hash(HashDescriptor),
    KernelCmdline(KernelCmdlineDescriptor),
    ChainPartition(ChainPartitionDescriptor),
    /// Preserves unknown or OEM-extended descriptors byte-for-byte.
    Raw {
        tag: u64,
        body: Vec<u8>,
    },
}

/// Complete parsed `AVB0` VBMeta image with authentication & auxiliary slices.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ParsedVbMeta {
    pub header: VbMetaHeader,
    pub hash_bytes: Vec<u8>,
    pub signature_bytes: Vec<u8>,
    pub public_key_bytes: Vec<u8>,
    pub descriptors: Vec<AvbDescriptor>,
    /// Exact bytes signed/hashed (`header[0..256] || auxiliary_data_block`).
    pub signed_data: Vec<u8>,
}

/// Build options enforcing AURA Vault's invariant `flags == 0` (full `dm-verity`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VbMetaBuildOptions {
    pub flags: u32,
    pub rollback_index: u64,
    pub rollback_index_location: u32,
    pub release_string: String,
    pub min_size: usize,
    pub required_libavb_version_minor: u32,
}

impl Default for VbMetaBuildOptions {
    fn default() -> Self {
        Self {
            flags: 0,
            rollback_index: 0,
            rollback_index_location: 0,
            release_string: "aura-avb 1.0".to_string(),
            min_size: 4096,
            required_libavb_version_minor: 0,
        }
    }
}

fn read_be_u32(buf: &[u8], off: usize) -> AvbResult<u32> {
    let slice = buf
        .get(off..off + 4)
        .ok_or_else(|| AvbError::InvalidFormat(format!("truncated u32 at {off}")))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_be_u64(buf: &[u8], off: usize) -> AvbResult<u64> {
    let slice = buf
        .get(off..off + 8)
        .ok_or_else(|| AvbError::InvalidFormat(format!("truncated u64 at {off}")))?;
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn align_up(v: usize, align: usize) -> usize {
    if align == 0 {
        return v;
    }
    (v + align - 1) & !(align - 1)
}

/// Parses an `AVB0` VBMeta image into header, auth/aux slices, and descriptors.
pub fn parse_vbmeta(bytes: &[u8]) -> AvbResult<ParsedVbMeta> {
    if bytes.len() < AVB_HEADER_SIZE {
        return Err(AvbError::InvalidFormat(
            "vbmeta shorter than 256 bytes".into(),
        ));
    }
    if &bytes[0..4] != AVB_MAGIC {
        return Err(AvbError::InvalidFormat("missing AVB0 magic".into()));
    }

    let rel_slice = &bytes[128..176];
    let rel_end = rel_slice
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(rel_slice.len());
    let header = VbMetaHeader {
        required_libavb_version_major: read_be_u32(bytes, 4)?,
        required_libavb_version_minor: read_be_u32(bytes, 8)?,
        authentication_data_block_size: read_be_u64(bytes, 12)?,
        auxiliary_data_block_size: read_be_u64(bytes, 20)?,
        algorithm_type: read_be_u32(bytes, 28)?,
        hash_offset: read_be_u64(bytes, 32)?,
        hash_size: read_be_u64(bytes, 40)?,
        signature_offset: read_be_u64(bytes, 48)?,
        signature_size: read_be_u64(bytes, 56)?,
        public_key_offset: read_be_u64(bytes, 64)?,
        public_key_size: read_be_u64(bytes, 72)?,
        public_key_metadata_offset: read_be_u64(bytes, 80)?,
        public_key_metadata_size: read_be_u64(bytes, 88)?,
        descriptors_offset: read_be_u64(bytes, 96)?,
        descriptors_size: read_be_u64(bytes, 104)?,
        rollback_index: read_be_u64(bytes, 112)?,
        flags: read_be_u32(bytes, 120)?,
        rollback_index_location: read_be_u32(bytes, 124)?,
        release_string: String::from_utf8_lossy(&rel_slice[..rel_end]).to_string(),
    };

    let auth_len = usize::try_from(header.authentication_data_block_size)
        .map_err(|_| AvbError::InvalidFormat("auth block size overflow".into()))?;
    let aux_len = usize::try_from(header.auxiliary_data_block_size)
        .map_err(|_| AvbError::InvalidFormat("aux block size overflow".into()))?;
    if !auth_len.is_multiple_of(64) || !aux_len.is_multiple_of(64) {
        return Err(AvbError::InvalidFormat(
            "vbmeta auth/aux block sizes must be multiples of 64".into(),
        ));
    }
    let aux_start = AVB_HEADER_SIZE
        .checked_add(auth_len)
        .ok_or_else(|| AvbError::InvalidFormat("auth offset overflow".into()))?;
    let aux_end = aux_start
        .checked_add(aux_len)
        .ok_or_else(|| AvbError::InvalidFormat("aux end overflow".into()))?;
    if aux_end > bytes.len() {
        return Err(AvbError::InvalidFormat(format!(
            "vbmeta truncated: need {aux_end} bytes, got {}",
            bytes.len()
        )));
    }

    let auth = &bytes[AVB_HEADER_SIZE..aux_start];
    let aux = &bytes[aux_start..aux_end];

    let slice_checked = |base: &[u8], off: u64, sz: u64, label: &str| -> AvbResult<Vec<u8>> {
        let o = usize::try_from(off)
            .map_err(|_| AvbError::InvalidFormat(format!("{label} offset overflow")))?;
        let s = usize::try_from(sz)
            .map_err(|_| AvbError::InvalidFormat(format!("{label} size overflow")))?;
        let e = o
            .checked_add(s)
            .ok_or_else(|| AvbError::InvalidFormat(format!("{label} end overflow")))?;
        base.get(o..e)
            .map(|b| b.to_vec())
            .ok_or_else(|| AvbError::InvalidFormat(format!("{label} out of bounds")))
    };

    let hash_bytes = slice_checked(auth, header.hash_offset, header.hash_size, "hash")?;
    let signature_bytes = slice_checked(
        auth,
        header.signature_offset,
        header.signature_size,
        "signature",
    )?;
    let public_key_bytes = slice_checked(
        aux,
        header.public_key_offset,
        header.public_key_size,
        "public_key",
    )?;
    let desc_bytes = slice_checked(
        aux,
        header.descriptors_offset,
        header.descriptors_size,
        "descriptors",
    )?;

    let descriptors = parse_descriptors(&desc_bytes)?;
    let mut signed_data = Vec::with_capacity(AVB_HEADER_SIZE + aux.len());
    signed_data.extend_from_slice(&bytes[0..AVB_HEADER_SIZE]);
    signed_data.extend_from_slice(aux);

    Ok(ParsedVbMeta {
        header,
        hash_bytes,
        signature_bytes,
        public_key_bytes,
        descriptors,
        signed_data,
    })
}

fn parse_descriptors(desc_bytes: &[u8]) -> AvbResult<Vec<AvbDescriptor>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 16 <= desc_bytes.len() {
        let tag = read_be_u64(desc_bytes, pos)?;
        let nb = usize::try_from(read_be_u64(desc_bytes, pos + 8)?)
            .map_err(|_| AvbError::InvalidFormat("descriptor length overflow".into()))?;
        let body_start = pos + 16;
        let body_end = body_start
            .checked_add(nb)
            .ok_or_else(|| AvbError::InvalidFormat("descriptor body overflow".into()))?;
        if body_end > desc_bytes.len() {
            return Err(AvbError::InvalidFormat("truncated descriptor body".into()));
        }
        let body = &desc_bytes[body_start..body_end];
        let parsed = match tag {
            AVB_DESC_TAG_PROPERTY if body.len() >= 16 => {
                let klen = usize::try_from(read_be_u64(body, 0)?)
                    .map_err(|_| AvbError::InvalidFormat("prop key len overflow".into()))?;
                let vlen = usize::try_from(read_be_u64(body, 8)?)
                    .map_err(|_| AvbError::InvalidFormat("prop val len overflow".into()))?;
                let k_end = 16usize
                    .checked_add(klen)
                    .ok_or_else(|| AvbError::InvalidFormat("prop key overflow".into()))?;
                let v_start = k_end
                    .checked_add(1)
                    .ok_or_else(|| AvbError::InvalidFormat("prop val start overflow".into()))?;
                let v_end = v_start
                    .checked_add(vlen)
                    .ok_or_else(|| AvbError::InvalidFormat("prop val end overflow".into()))?;
                if v_end <= body.len() {
                    AvbDescriptor::Property(PropertyDescriptor {
                        key: String::from_utf8_lossy(&body[16..k_end]).to_string(),
                        value: body[v_start..v_end].to_vec(),
                    })
                } else {
                    AvbDescriptor::Raw {
                        tag,
                        body: body.to_vec(),
                    }
                }
            }
            AVB_DESC_TAG_HASHTREE if body.len() >= 164 => {
                let dm_verity_version = read_be_u32(body, 0)?;
                let image_size = read_be_u64(body, 4)?;
                let tree_offset = read_be_u64(body, 12)?;
                let tree_size = read_be_u64(body, 20)?;
                let data_block_size = read_be_u32(body, 28)?;
                let hash_block_size = read_be_u32(body, 32)?;
                let fec_num_roots = read_be_u32(body, 36)?;
                let fec_offset = read_be_u64(body, 40)?;
                let fec_size = read_be_u64(body, 48)?;
                let alg_raw = &body[56..88];
                let alg_end = alg_raw
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(alg_raw.len());
                let hash_algorithm = String::from_utf8_lossy(&alg_raw[..alg_end]).to_string();
                let pn_len = read_be_u32(body, 88)? as usize;
                let salt_len = read_be_u32(body, 92)? as usize;
                let root_len = read_be_u32(body, 96)? as usize;
                let flags = read_be_u32(body, 100)?;
                let reserved_zero = body[104..164].iter().all(|&b| b == 0);
                let pn_start = 164usize;
                let pn_end = pn_start.saturating_add(pn_len);
                let salt_end = pn_end.saturating_add(salt_len);
                let root_end = salt_end.saturating_add(root_len);
                let padded_end = align_up(root_end, 8);
                let alg_clean = alg_raw[alg_end..].iter().all(|&b| b == 0)
                    && core::str::from_utf8(&alg_raw[..alg_end]).is_ok();
                let pn_utf8 = body
                    .get(pn_start..pn_end)
                    .is_some_and(|b| core::str::from_utf8(b).is_ok());
                if reserved_zero
                    && alg_clean
                    && pn_utf8
                    && padded_end == body.len()
                    && root_end <= body.len()
                    && body[root_end..].iter().all(|&b| b == 0)
                {
                    AvbDescriptor::Hashtree(HashtreeDescriptor {
                        dm_verity_version,
                        image_size,
                        tree_offset,
                        tree_size,
                        data_block_size,
                        hash_block_size,
                        fec_num_roots,
                        fec_offset,
                        fec_size,
                        hash_algorithm,
                        flags,
                        partition_name: String::from_utf8_lossy(&body[pn_start..pn_end])
                            .to_string(),
                        salt: body[pn_end..salt_end].to_vec(),
                        root_digest: body[salt_end..root_end].to_vec(),
                    })
                } else {
                    AvbDescriptor::Raw {
                        tag,
                        body: body.to_vec(),
                    }
                }
            }
            AVB_DESC_TAG_KERNEL_CMDLINE if body.len() >= 8 => {
                let flags = read_be_u32(body, 0)?;
                let cmd_len = read_be_u32(body, 4)? as usize;
                let cmd_end = 8usize.saturating_add(cmd_len);
                let padded_end = align_up(cmd_end, 8);
                if cmd_end <= body.len()
                    && padded_end == body.len()
                    && body[cmd_end..].iter().all(|&b| b == 0)
                    && let Ok(cmdline) = core::str::from_utf8(&body[8..cmd_end])
                {
                    AvbDescriptor::KernelCmdline(KernelCmdlineDescriptor {
                        flags,
                        cmdline: cmdline.to_string(),
                    })
                } else {
                    AvbDescriptor::Raw {
                        tag,
                        body: body.to_vec(),
                    }
                }
            }
            AVB_DESC_TAG_HASH if body.len() >= 116 => {
                let image_size = read_be_u64(body, 0)?;
                let alg_raw = &body[8..40];
                let alg_end = alg_raw
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(alg_raw.len());
                let hash_algorithm = String::from_utf8_lossy(&alg_raw[..alg_end]).to_string();
                let pn_len = read_be_u32(body, 40)? as usize;
                let salt_len = read_be_u32(body, 44)? as usize;
                let dig_len = read_be_u32(body, 48)? as usize;
                let flags = read_be_u32(body, 52)?;
                let pn_start = 116usize;
                let pn_end = pn_start.saturating_add(pn_len);
                let salt_end = pn_end.saturating_add(salt_len);
                let dig_end = salt_end.saturating_add(dig_len);
                if dig_end <= body.len() {
                    AvbDescriptor::Hash(HashDescriptor {
                        image_size,
                        hash_algorithm,
                        flags,
                        partition_name: String::from_utf8_lossy(&body[pn_start..pn_end])
                            .to_string(),
                        salt: body[pn_end..salt_end].to_vec(),
                        digest: body[salt_end..dig_end].to_vec(),
                    })
                } else {
                    AvbDescriptor::Raw {
                        tag,
                        body: body.to_vec(),
                    }
                }
            }
            AVB_DESC_TAG_CHAIN_PARTITION if body.len() >= 76 => {
                let rollback_index_location = read_be_u32(body, 0)?;
                let pn_len = read_be_u32(body, 4)? as usize;
                let pk_len = read_be_u32(body, 8)? as usize;
                let flags = read_be_u32(body, 12)?;
                let pn_start = 76usize;
                let pn_end = pn_start.saturating_add(pn_len);
                let pk_end = pn_end.saturating_add(pk_len);
                if pk_end <= body.len() {
                    AvbDescriptor::ChainPartition(ChainPartitionDescriptor {
                        rollback_index_location,
                        flags,
                        partition_name: String::from_utf8_lossy(&body[pn_start..pn_end])
                            .to_string(),
                        public_key: body[pn_end..pk_end].to_vec(),
                    })
                } else {
                    AvbDescriptor::Raw {
                        tag,
                        body: body.to_vec(),
                    }
                }
            }
            _ => AvbDescriptor::Raw {
                tag,
                body: body.to_vec(),
            },
        };
        out.push(parsed);
        pos = body_end;
    }
    Ok(out)
}

fn encode_descriptor(desc: &AvbDescriptor) -> Vec<u8> {
    let (tag, mut body) = match desc {
        AvbDescriptor::Property(p) => {
            let kb = p.key.as_bytes();
            let mut b = Vec::with_capacity(16 + kb.len() + 1 + p.value.len() + 1);
            b.extend_from_slice(&(kb.len() as u64).to_be_bytes());
            b.extend_from_slice(&(p.value.len() as u64).to_be_bytes());
            b.extend_from_slice(kb);
            b.push(0);
            b.extend_from_slice(&p.value);
            b.push(0);
            (AVB_DESC_TAG_PROPERTY, b)
        }
        AvbDescriptor::Hashtree(h) => {
            let pn = h.partition_name.as_bytes();
            let mut alg = [0u8; 32];
            let ab = h.hash_algorithm.as_bytes();
            let copy_len = ab.len().min(31);
            alg[..copy_len].copy_from_slice(&ab[..copy_len]);
            let mut b = Vec::with_capacity(164 + pn.len() + h.salt.len() + h.root_digest.len());
            b.extend_from_slice(&h.dm_verity_version.to_be_bytes());
            b.extend_from_slice(&h.image_size.to_be_bytes());
            b.extend_from_slice(&h.tree_offset.to_be_bytes());
            b.extend_from_slice(&h.tree_size.to_be_bytes());
            b.extend_from_slice(&h.data_block_size.to_be_bytes());
            b.extend_from_slice(&h.hash_block_size.to_be_bytes());
            b.extend_from_slice(&h.fec_num_roots.to_be_bytes());
            b.extend_from_slice(&h.fec_offset.to_be_bytes());
            b.extend_from_slice(&h.fec_size.to_be_bytes());
            b.extend_from_slice(&alg);
            b.extend_from_slice(&(pn.len() as u32).to_be_bytes());
            b.extend_from_slice(&(h.salt.len() as u32).to_be_bytes());
            b.extend_from_slice(&(h.root_digest.len() as u32).to_be_bytes());
            b.extend_from_slice(&h.flags.to_be_bytes());
            b.extend_from_slice(&[0u8; 60]);
            b.extend_from_slice(pn);
            b.extend_from_slice(&h.salt);
            b.extend_from_slice(&h.root_digest);
            (AVB_DESC_TAG_HASHTREE, b)
        }
        AvbDescriptor::KernelCmdline(k) => {
            let cb = k.cmdline.as_bytes();
            let mut b = Vec::with_capacity(8 + cb.len());
            b.extend_from_slice(&k.flags.to_be_bytes());
            b.extend_from_slice(&(cb.len() as u32).to_be_bytes());
            b.extend_from_slice(cb);
            (AVB_DESC_TAG_KERNEL_CMDLINE, b)
        }
        AvbDescriptor::Hash(h) => {
            let pn = h.partition_name.as_bytes();
            let mut alg = [0u8; 32];
            let ab = h.hash_algorithm.as_bytes();
            let copy_len = ab.len().min(31);
            alg[..copy_len].copy_from_slice(&ab[..copy_len]);
            let mut b = Vec::with_capacity(116 + pn.len() + h.salt.len() + h.digest.len());
            b.extend_from_slice(&h.image_size.to_be_bytes());
            b.extend_from_slice(&alg);
            b.extend_from_slice(&(pn.len() as u32).to_be_bytes());
            b.extend_from_slice(&(h.salt.len() as u32).to_be_bytes());
            b.extend_from_slice(&(h.digest.len() as u32).to_be_bytes());
            b.extend_from_slice(&h.flags.to_be_bytes());
            b.extend_from_slice(&[0u8; 60]);
            b.extend_from_slice(pn);
            b.extend_from_slice(&h.salt);
            b.extend_from_slice(&h.digest);
            (AVB_DESC_TAG_HASH, b)
        }
        AvbDescriptor::ChainPartition(c) => {
            let pn = c.partition_name.as_bytes();
            let mut b = Vec::with_capacity(76 + pn.len() + c.public_key.len());
            b.extend_from_slice(&c.rollback_index_location.to_be_bytes());
            b.extend_from_slice(&(pn.len() as u32).to_be_bytes());
            b.extend_from_slice(&(c.public_key.len() as u32).to_be_bytes());
            b.extend_from_slice(&c.flags.to_be_bytes());
            b.extend_from_slice(&[0u8; 60]);
            b.extend_from_slice(pn);
            b.extend_from_slice(&c.public_key);
            (AVB_DESC_TAG_CHAIN_PARTITION, b)
        }
        AvbDescriptor::Raw { tag, body } => (*tag, body.clone()),
    };
    while !body.len().is_multiple_of(8) {
        body.push(0);
    }
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&tag.to_be_bytes());
    out.extend_from_slice(&(body.len() as u64).to_be_bytes());
    out.extend_from_slice(&body);
    out
}

/// Builds a signed `AVB0` VBMeta image while strictly enforcing `flags == 0`.
pub fn build_signed_vbmeta(
    descriptors: &[AvbDescriptor],
    key: &AvbKeyPair,
    algo: AvbAlgorithm,
    opts: &VbMetaBuildOptions,
) -> AvbResult<Vec<u8>> {
    if opts.flags != 0 {
        return Err(AvbError::VerificationDisableForbidden(opts.flags));
    }
    if algo == AvbAlgorithm::None {
        return Err(AvbError::UnsupportedAlgorithm(0));
    }
    if algo.key_bits() != key.key_bits() {
        return Err(AvbError::Crypto(format!(
            "algorithm {:?} requires {}-bit key, got {}-bit key",
            algo,
            algo.key_bits(),
            key.key_bits()
        )));
    }

    let mut desc_buf = Vec::new();
    for d in descriptors {
        desc_buf.extend_from_slice(&encode_descriptor(d));
    }
    let pkmd = encode_pkmd(&key.public_key())?;

    let desc_size = desc_buf.len();
    let pub_key_offset = desc_size;
    let pub_key_size = pkmd.len();
    let aux_raw_len = desc_size + pub_key_size;
    let aux_size = align_up(aux_raw_len, 64);

    let hash_len = algo.hash_len();
    let sig_len = algo.signature_len();
    let auth_size = align_up(hash_len + sig_len, 64);

    let mut required_minor = opts.required_libavb_version_minor;
    for d in descriptors {
        match d {
            AvbDescriptor::Hash(h) if h.flags != 0 || h.digest.is_empty() => {
                required_minor = required_minor.max(1);
            }
            AvbDescriptor::Hashtree(ht) if ht.flags != 0 || ht.root_digest.is_empty() => {
                required_minor = required_minor.max(1);
            }
            AvbDescriptor::ChainPartition(c) if c.flags != 0 => {
                required_minor = required_minor.max(3);
            }
            _ => {}
        }
    }
    if opts.rollback_index_location > 0 {
        required_minor = required_minor.max(2);
    }

    let mut header = [0u8; AVB_HEADER_SIZE];
    header[0..4].copy_from_slice(AVB_MAGIC);
    header[4..8].copy_from_slice(&1u32.to_be_bytes());
    header[8..12].copy_from_slice(&required_minor.to_be_bytes());
    header[12..20].copy_from_slice(&(auth_size as u64).to_be_bytes());
    header[20..28].copy_from_slice(&(aux_size as u64).to_be_bytes());
    header[28..32].copy_from_slice(&algo.as_u32().to_be_bytes());
    header[32..40].copy_from_slice(&0u64.to_be_bytes()); // hash_offset
    header[40..48].copy_from_slice(&(hash_len as u64).to_be_bytes());
    header[48..56].copy_from_slice(&(hash_len as u64).to_be_bytes()); // signature_offset
    header[56..64].copy_from_slice(&(sig_len as u64).to_be_bytes());
    header[64..72].copy_from_slice(&(pub_key_offset as u64).to_be_bytes());
    header[72..80].copy_from_slice(&(pub_key_size as u64).to_be_bytes());
    header[80..88].copy_from_slice(&((pub_key_offset + pub_key_size) as u64).to_be_bytes()); // pub_key_metadata_offset
    header[88..96].copy_from_slice(&0u64.to_be_bytes()); // pub_key_metadata_size
    header[96..104].copy_from_slice(&0u64.to_be_bytes()); // descriptors_offset
    header[104..112].copy_from_slice(&(desc_size as u64).to_be_bytes());
    header[112..120].copy_from_slice(&opts.rollback_index.to_be_bytes());
    header[120..124].copy_from_slice(&0u32.to_be_bytes()); // strictly flags = 0
    header[124..128].copy_from_slice(&opts.rollback_index_location.to_be_bytes());
    let rel_bytes = opts.release_string.as_bytes();
    let rel_copy = rel_bytes.len().min(47);
    header[128..128 + rel_copy].copy_from_slice(&rel_bytes[..rel_copy]);

    let mut aux_block = vec![0u8; aux_size];
    aux_block[..desc_size].copy_from_slice(&desc_buf);
    aux_block[pub_key_offset..pub_key_offset + pub_key_size].copy_from_slice(&pkmd);

    let mut signed_data = Vec::with_capacity(AVB_HEADER_SIZE + aux_size);
    signed_data.extend_from_slice(&header);
    signed_data.extend_from_slice(&aux_block);

    let (hash_bytes, sig_bytes) = match algo {
        AvbAlgorithm::Sha256Rsa2048 | AvbAlgorithm::Sha256Rsa4096 => (
            Sha256::digest(&signed_data).to_vec(),
            key.sign_pkcs1v15_sha256(&signed_data)?,
        ),
        AvbAlgorithm::Sha512Rsa4096 => (
            Sha512::digest(&signed_data).to_vec(),
            key.sign_pkcs1v15_sha512(&signed_data)?,
        ),
        AvbAlgorithm::None => return Err(AvbError::UnsupportedAlgorithm(0)),
    };

    let mut auth_block = vec![0u8; auth_size];
    auth_block[..hash_bytes.len()].copy_from_slice(&hash_bytes);
    auth_block[hash_bytes.len()..hash_bytes.len() + sig_bytes.len()].copy_from_slice(&sig_bytes);

    let raw_len = AVB_HEADER_SIZE + auth_size + aux_size;
    let final_len = if opts.min_size == 0 {
        raw_len
    } else {
        align_up(raw_len, 4096).max(opts.min_size)
    };
    let mut out = vec![0u8; final_len];
    out[..AVB_HEADER_SIZE].copy_from_slice(&header);
    out[AVB_HEADER_SIZE..AVB_HEADER_SIZE + auth_size].copy_from_slice(&auth_block);
    out[AVB_HEADER_SIZE + auth_size..raw_len].copy_from_slice(&aux_block);
    Ok(out)
}

/// Rebuilds `stock_vbmeta` updating ONLY `partition_name` (supports both Hash and ChainPartition
/// descriptors automatically), preserving every other descriptor verbatim and enforcing `flags = 0`.
pub fn rebuild_vbmeta_updating_partition(
    stock_vbmeta: &[u8],
    partition_name: &str,
    new_hash_desc: Option<&HashDescriptor>,
    new_chain_pkmd: Option<&[u8]>,
    key: &AvbKeyPair,
    algo: AvbAlgorithm,
) -> AvbResult<Vec<u8>> {
    let parsed = parse_vbmeta(stock_vbmeta)?;
    let mut updated = false;
    let mut new_descs = Vec::with_capacity(parsed.descriptors.len());

    for desc in parsed.descriptors {
        match desc {
            AvbDescriptor::Hash(ref h) if h.partition_name == partition_name => {
                if let Some(replacement) = new_hash_desc {
                    new_descs.push(AvbDescriptor::Hash(replacement.clone()));
                    updated = true;
                } else {
                    new_descs.push(desc);
                }
            }
            AvbDescriptor::ChainPartition(mut c) if c.partition_name == partition_name => {
                if let Some(pkmd) = new_chain_pkmd {
                    c.public_key = pkmd.to_vec();
                    new_descs.push(AvbDescriptor::ChainPartition(c));
                    updated = true;
                } else {
                    new_descs.push(AvbDescriptor::ChainPartition(c));
                }
            }
            other => new_descs.push(other),
        }
    }

    if !updated {
        return Err(AvbError::PartitionNotFound(partition_name.to_string()));
    }

    build_signed_vbmeta(
        &new_descs,
        key,
        algo,
        &VbMetaBuildOptions {
            flags: 0,
            rollback_index: parsed.header.rollback_index,
            rollback_index_location: parsed.header.rollback_index_location,
            release_string: "aura-avb 1.0".to_string(),
            min_size: stock_vbmeta.len().max(4096),
            required_libavb_version_minor: parsed.header.required_libavb_version_minor,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vbmeta_rebuilds_hash_and_chain_preserving_other_descriptors_with_flags_zero() {
        let kp_stock = AvbKeyPair::generate_with_seed(2048, [1u8; 32]).unwrap();
        let kp_vault = AvbKeyPair::generate_with_seed(2048, [2u8; 32]).unwrap();
        let vault_pkmd = encode_pkmd(&kp_vault.public_key()).unwrap();

        let boot_desc = AvbDescriptor::Hash(HashDescriptor {
            image_size: 65536,
            hash_algorithm: "sha256".into(),
            flags: 0,
            partition_name: "boot".into(),
            salt: vec![0xAA; 32],
            digest: vec![0xBB; 32],
        });
        let raw_hashtree = AvbDescriptor::Raw {
            tag: AVB_DESC_TAG_HASHTREE,
            body: vec![0x11; 64],
        };
        let init_boot_hash = AvbDescriptor::Hash(HashDescriptor {
            image_size: 4096,
            hash_algorithm: "sha256".into(),
            flags: 0,
            partition_name: "init_boot".into(),
            salt: vec![0x01; 32],
            digest: vec![0x02; 32],
        });

        let stock_vb = build_signed_vbmeta(
            &[boot_desc.clone(), raw_hashtree.clone(), init_boot_hash],
            &kp_stock,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();

        // Non-zero flags must be rejected.
        let bad_opts = VbMetaBuildOptions {
            flags: 2,
            ..Default::default()
        };
        assert!(matches!(
            build_signed_vbmeta(&[], &kp_vault, AvbAlgorithm::Sha256Rsa2048, &bad_opts),
            Err(AvbError::VerificationDisableForbidden(2))
        ));

        let new_ib = HashDescriptor {
            image_size: 8192,
            hash_algorithm: "sha256".into(),
            flags: 0,
            partition_name: "init_boot".into(),
            salt: vec![0xCC; 32],
            digest: vec![0xDD; 32],
        };
        let rebuilt = rebuild_vbmeta_updating_partition(
            &stock_vb,
            "init_boot",
            Some(&new_ib),
            Some(&vault_pkmd),
            &kp_vault,
            AvbAlgorithm::Sha256Rsa2048,
        )
        .unwrap();
        let parsed = parse_vbmeta(&rebuilt).unwrap();
        assert_eq!(parsed.header.flags, 0);
        assert!(parsed.descriptors.contains(&boot_desc));
        assert!(parsed.descriptors.contains(&raw_hashtree));
        assert!(parsed.descriptors.contains(&AvbDescriptor::Hash(new_ib)));

        // Chain partition replacement also works cleanly.
        let chain_stock = build_signed_vbmeta(
            &[
                boot_desc.clone(),
                AvbDescriptor::ChainPartition(ChainPartitionDescriptor {
                    rollback_index_location: 4,
                    flags: 0,
                    partition_name: "init_boot".into(),
                    public_key: encode_pkmd(&kp_stock.public_key()).unwrap(),
                }),
            ],
            &kp_stock,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions::default(),
        )
        .unwrap();
        let chain_rebuilt = rebuild_vbmeta_updating_partition(
            &chain_stock,
            "init_boot",
            None,
            Some(&vault_pkmd),
            &kp_vault,
            AvbAlgorithm::Sha256Rsa2048,
        )
        .unwrap();
        let chain_parsed = parse_vbmeta(&chain_rebuilt).unwrap();
        assert!(chain_parsed.descriptors.iter().any(|d| matches!(
            d,
            AvbDescriptor::ChainPartition(c) if c.partition_name == "init_boot" && c.public_key == vault_pkmd
        )));
    }

    #[test]
    fn hashtree_and_kernel_cmdline_descriptors_roundtrip_and_bump_version_minor() {
        let kp = AvbKeyPair::generate_with_seed(2048, [9u8; 32]).unwrap();
        let ht = AvbDescriptor::Hashtree(HashtreeDescriptor {
            dm_verity_version: 1,
            image_size: 1_048_576,
            tree_offset: 1_048_576,
            tree_size: 16_384,
            data_block_size: 4096,
            hash_block_size: 4096,
            fec_num_roots: 2,
            fec_offset: 1_064_960,
            fec_size: 8192,
            hash_algorithm: "sha256".into(),
            flags: 2, // CHECK_AT_MOST_ONCE
            partition_name: "system".into(),
            salt: vec![0x33; 32],
            root_digest: vec![0x44; 32],
        });
        let kc = AvbDescriptor::KernelCmdline(KernelCmdlineDescriptor {
            flags: 1,
            cmdline: "dm=\"1 vroot none ro 1,0 2048 verity\"".into(),
        });
        let cp = AvbDescriptor::ChainPartition(ChainPartitionDescriptor {
            rollback_index_location: 5,
            flags: 1, // DO_NOT_USE_AB => minor >= 3
            partition_name: "vendor_boot".into(),
            public_key: encode_pkmd(&kp.public_key()).unwrap(),
        });
        let vb = build_signed_vbmeta(
            &[ht.clone(), kc.clone(), cp.clone()],
            &kp,
            AvbAlgorithm::Sha256Rsa2048,
            &VbMetaBuildOptions {
                rollback_index: 42,
                ..Default::default()
            },
        )
        .unwrap();
        let parsed = parse_vbmeta(&vb).unwrap();
        assert_eq!(parsed.header.required_libavb_version_minor, 3);
        assert_eq!(parsed.header.rollback_index, 42);
        assert!(parsed.descriptors.contains(&ht));
        assert!(parsed.descriptors.contains(&kc));
        assert!(parsed.descriptors.contains(&cp));

        // Ensure rebuild preserves rollback_index and required minor.
        let kp2 = AvbKeyPair::generate_with_seed(2048, [10u8; 32]).unwrap();
        let pk2 = encode_pkmd(&kp2.public_key()).unwrap();
        let rebuilt = rebuild_vbmeta_updating_partition(
            &vb,
            "vendor_boot",
            None,
            Some(&pk2),
            &kp2,
            AvbAlgorithm::Sha256Rsa2048,
        )
        .unwrap();
        let reparsed = parse_vbmeta(&rebuilt).unwrap();
        assert_eq!(reparsed.header.rollback_index, 42);
        assert_eq!(reparsed.header.required_libavb_version_minor, 3);
        assert!(reparsed.descriptors.contains(&ht));
        assert!(reparsed.descriptors.contains(&kc));
    }
}
