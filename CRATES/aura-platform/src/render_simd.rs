//! Encapsulated ARM64 NEON SIMD pixel swizzle & allocation-free `64×64` dirty-tile scheduler.
//!
//! Per `AGENTS.md` §1.3, optional `aarch64` NEON intrinsics live exclusively inside
//! `CRATES/aura-platform` with a 100% bit-identical safe scalar fallback.

use aura_core::{DEFAULT_TILE_SIZE, DamageRect, Rotation};

/// Safe scalar RGBA8888 → XRGB8888/BGRA8888 (R↔B swap) row converter.
///
/// Serves both non-ARM64 targets and the tail pixels of NEON chunks.
#[inline]
pub fn copy_row_rgba_scalar(src_row: &[u8], dst_row: &mut [u8], swap_rb: bool) {
    let n = src_row.len().min(dst_row.len()) & !3;
    if !swap_rb {
        dst_row[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    let (s_px, _) = src_row[..n].as_chunks::<4>();
    let (d_px, _) = dst_row[..n].as_chunks_mut::<4>();
    for (sp, dp) in s_px.iter().zip(d_px.iter_mut()) {
        dp[0] = sp[2];
        dp[1] = sp[1];
        dp[2] = sp[0];
        dp[3] = sp[3];
    }
}

/// RGBA8888 row copy with optional R↔B swap, accelerated via ARM64 NEON (`vld4q_u8`/`vst4q_u8`)
/// when compiled for `aarch64`, otherwise using the bit-identical scalar fallback.
#[inline]
pub fn copy_row_rgba_fast(src_row: &[u8], dst_row: &mut [u8], swap_rb: bool) {
    let n = src_row.len().min(dst_row.len()) & !3;
    if !swap_rb {
        dst_row[..n].copy_from_slice(&src_row[..n]);
        return;
    }
    #[cfg(target_arch = "aarch64")]
    {
        copy_row_swap_rb_neon(&src_row[..n], &mut dst_row[..n]);
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        copy_row_rgba_scalar(&src_row[..n], &mut dst_row[..n], true);
    }
}

#[cfg(target_arch = "aarch64")]
fn copy_row_swap_rb_neon(src: &[u8], dst: &mut [u8]) {
    use std::arch::aarch64::{uint8x16x4_t, vld4q_u8, vst4q_u8};

    let pixels = src.len().min(dst.len()) / 4;
    let simd_pixels = pixels & !15;
    let mut i = 0usize;
    while i < simd_pixels {
        let byte_off = i * 4;
        // SAFETY: `byte_off + 64 <= src.len()` and `dst.len()` by construction of `simd_pixels`.
        unsafe {
            let v = vld4q_u8(src.as_ptr().add(byte_off));
            let swapped = uint8x16x4_t(v.2, v.1, v.0, v.3);
            vst4q_u8(dst.as_mut_ptr().add(byte_off), swapped);
        }
        i += 16;
    }
    let tail_off = simd_pixels * 4;
    if tail_off < src.len() && tail_off < dst.len() {
        copy_row_rgba_scalar(&src[tail_off..], &mut dst[tail_off..], true);
    }
}

/// Persistent, allocation-free dirty-tile blitting scheduler (`64×64` px tiles by default).
///
/// Reuses its internal tile queue across frames so 120-FPS scanout produces zero heap churn.
#[derive(Debug, Clone)]
pub struct TileScheduler {
    tile_size: u32,
    tile_scratch: Vec<DamageRect>,
    worker_threads: usize,
}

impl Default for TileScheduler {
    fn default() -> Self {
        Self::new(DEFAULT_TILE_SIZE, 1)
    }
}

impl TileScheduler {
    /// Creates a scheduler with reusable scratch capacity for `tile_size × tile_size` tiles.
    pub fn new(tile_size: u32, worker_threads: usize) -> Self {
        Self {
            tile_size: tile_size.max(16),
            tile_scratch: Vec::with_capacity(512),
            worker_threads: worker_threads.clamp(1, 8),
        }
    }

    pub fn tile_size(&self) -> u32 {
        self.tile_size
    }

    pub fn worker_threads(&self) -> usize {
        self.worker_threads
    }

    /// Blits only the pixels covered by `damage` (in logical coordinates) into `dst`,
    /// preserving bit-exact parity with [`crate::rotation::blit_rotated_rgba_strided`].
    ///
    /// Returns the number of dirty tiles processed.
    #[allow(clippy::too_many_arguments)]
    pub fn blit_damaged_rotated(
        &mut self,
        src: &[u8],
        log_w: u32,
        log_h: u32,
        dst: &mut [u8],
        phys_w: u32,
        phys_h: u32,
        dst_pitch: usize,
        rot: Rotation,
        swap_rb: bool,
        damage: DamageRect,
    ) -> usize {
        let lw = log_w as usize;
        let lh = log_h as usize;
        let pw = phys_w as usize;
        let ph = phys_h as usize;
        let row_bytes = pw * 4;
        if src.len() < lw * lh * 4 || dst_pitch < row_bytes || dst.len() < ph * dst_pitch {
            return 0;
        }
        let clamped = damage.clamp_to(log_w, log_h);
        let Some((tx0, ty0, tx1, ty1)) = clamped.tile_bounds(self.tile_size) else {
            return 0;
        };

        self.tile_scratch.clear();
        for ty in ty0..=ty1 {
            let y = ty * self.tile_size;
            let h = self.tile_size.min(log_h.saturating_sub(y));
            for tx in tx0..=tx1 {
                let x = tx * self.tile_size;
                let w = self.tile_size.min(log_w.saturating_sub(x));
                let tile = DamageRect::new(x, y, w, h).intersect(clamped);
                if !tile.is_empty() {
                    self.tile_scratch.push(tile);
                }
            }
        }

        let tiles_count = self.tile_scratch.len();
        // For Deg0 with matching dims, fast SIMD/memcpy horizontal spans per dirty tile.
        if rot == Rotation::Deg0 && lw == pw && lh == ph {
            for tile in &self.tile_scratch {
                let x0 = tile.x as usize;
                let x1 = tile.right() as usize;
                for ly in tile.y..tile.bottom() {
                    let y = ly as usize;
                    let s_off = (y * lw + x0) * 4;
                    let d_off = y * dst_pitch + x0 * 4;
                    let len = (x1 - x0) * 4;
                    copy_row_rgba_fast(
                        &src[s_off..s_off + len],
                        &mut dst[d_off..d_off + len],
                        swap_rb,
                    );
                }
            }
            return tiles_count;
        }

        // Rotated tile blit across all 4 orientations (bit-identical to `blit_rotated_rgba_strided`).
        for tile in &self.tile_scratch {
            blit_tile_rotated(src, lw, dst, pw, ph, dst_pitch, rot, swap_rb, *tile);
        }
        tiles_count
    }
}

#[allow(clippy::too_many_arguments)]
#[inline]
fn blit_tile_rotated(
    src: &[u8],
    lw: usize,
    dst: &mut [u8],
    pw: usize,
    ph: usize,
    dst_pitch: usize,
    rot: Rotation,
    swap_rb: bool,
    tile: DamageRect,
) {
    #[inline(always)]
    fn write_px(dst: &mut [u8], d: usize, src: &[u8], s: usize, swap_rb: bool) {
        if !swap_rb {
            dst[d..d + 4].copy_from_slice(&src[s..s + 4]);
        } else {
            dst[d] = src[s + 2];
            dst[d + 1] = src[s + 1];
            dst[d + 2] = src[s];
            dst[d + 3] = src[s + 3];
        }
    }

    let x0 = tile.x as usize;
    let x1 = tile.right() as usize;
    let y0 = tile.y as usize;
    let y1 = tile.bottom() as usize;

    match rot {
        Rotation::Deg0 => {
            for ly in y0..y1 {
                if ly >= ph {
                    break;
                }
                let s_off = (ly * lw + x0) * 4;
                let d_off = ly * dst_pitch + x0 * 4;
                let max_x = x1.min(pw);
                if max_x > x0 {
                    let len = (max_x - x0) * 4;
                    copy_row_rgba_fast(
                        &src[s_off..s_off + len],
                        &mut dst[d_off..d_off + len],
                        swap_rb,
                    );
                }
            }
        }
        Rotation::Deg90 => {
            for ly in y0..y1 {
                let px = pw - 1 - ly;
                let row_off = ly * lw;
                for lx in x0..x1 {
                    let s = (row_off + lx) * 4;
                    let d = lx * dst_pitch + px * 4;
                    write_px(dst, d, src, s, swap_rb);
                }
            }
        }
        Rotation::Deg180 => {
            for ly in y0..y1 {
                let py = ph - 1 - ly;
                let s_row = ly * lw;
                let d_base = py * dst_pitch;
                for lx in x0..x1 {
                    let s = (s_row + lx) * 4;
                    let d = d_base + (pw - 1 - lx) * 4;
                    write_px(dst, d, src, s, swap_rb);
                }
            }
        }
        Rotation::Deg270 => {
            for ly in y0..y1 {
                let px = ly;
                let row_off = ly * lw;
                for lx in x0..x1 {
                    let py = ph - 1 - lx;
                    let s = (row_off + lx) * 4;
                    let d = py * dst_pitch + px * 4;
                    write_px(dst, d, src, s, swap_rb);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rotation::{blit_rotated_rgba_strided, logical_dimensions};

    #[test]
    fn fast_row_swap_matches_scalar_for_arbitrary_lengths() {
        for pixels in [0usize, 1, 7, 15, 16, 17, 33, 64, 130] {
            let src: Vec<u8> = (0..pixels * 4)
                .map(|i| (i as u8).wrapping_mul(37))
                .collect();
            let mut scalar = vec![0u8; pixels * 4];
            let mut fast = vec![0u8; pixels * 4];
            for swap_rb in [false, true] {
                copy_row_rgba_scalar(&src, &mut scalar, swap_rb);
                copy_row_rgba_fast(&src, &mut fast, swap_rb);
                assert_eq!(fast, scalar, "pixels={pixels} swap_rb={swap_rb}");
            }
        }
    }

    #[test]
    fn tile_scheduler_is_bit_identical_to_full_blit_across_all_rotations() {
        let (pw, ph) = (72u32, 96u32);
        let pitch = (pw as usize + 8) * 4;
        let mut sched = TileScheduler::new(64, 2);

        for rot in Rotation::ALL {
            let (lw, lh) = logical_dimensions(pw, ph, rot);
            let mut src = vec![0u8; (lw * lh * 4) as usize];
            for (i, b) in src.iter_mut().enumerate() {
                *b = ((i * 29 + 13) & 0xFF) as u8;
            }
            for swap_rb in [false, true] {
                let mut expected = vec![0x5Au8; ph as usize * pitch];
                let mut actual = vec![0x5Au8; ph as usize * pitch];
                blit_rotated_rgba_strided(&src, lw, lh, &mut expected, pw, ph, pitch, rot, swap_rb);
                let tiles = sched.blit_damaged_rotated(
                    &src,
                    lw,
                    lh,
                    &mut actual,
                    pw,
                    ph,
                    pitch,
                    rot,
                    swap_rb,
                    DamageRect::full(lw, lh),
                );
                assert!(tiles >= 2);
                assert_eq!(actual, expected, "rot={rot:?} swap_rb={swap_rb}");
            }
        }
    }

    #[test]
    fn partial_damage_leaves_untouched_pixels_intact() {
        let (w, h) = (128u32, 128u32);
        let pitch = (w * 4) as usize;
        let src = vec![0xAAu8; (w * h * 4) as usize];
        let mut dst = vec![0x11u8; (w * h * 4) as usize];
        let mut sched = TileScheduler::new(64, 1);

        let dirty = DamageRect::new(64, 64, 16, 16);
        let count = sched.blit_damaged_rotated(
            &src,
            w,
            h,
            &mut dst,
            w,
            h,
            pitch,
            Rotation::Deg0,
            false,
            dirty,
        );
        assert_eq!(count, 1);
        // Top-left pixel untouched
        assert_eq!(&dst[0..4], &[0x11, 0x11, 0x11, 0x11]);
        // Pixel inside dirty rect updated
        let off = (64 * w as usize + 64) * 4;
        assert_eq!(&dst[off..off + 4], &[0xAA, 0xAA, 0xAA, 0xAA]);
    }
}
