//! Exact framebuffer & touch coordinate rotation math shared across Android, Recovery, and tests.

use aura_core::Rotation;

/// Logical canvas dimensions `(w, h)` for a physical panel `(phys_w, phys_h)` at `rot`.
pub fn logical_dimensions(phys_w: u32, phys_h: u32, rot: Rotation) -> (u32, u32) {
    if rot.is_swapped() {
        (phys_h, phys_w)
    } else {
        (phys_w, phys_h)
    }
}

/// Map a physical touchscreen coordinate `(px, py)` in `0..phys_w × 0..phys_h`
/// into logical canvas coordinates matching [`blit_rotated_rgba`].
pub fn map_touch_rotation(px: i32, py: i32, phys_w: u32, phys_h: u32, rot: Rotation) -> (i32, i32) {
    let pw = phys_w.max(1) as i32;
    let ph = phys_h.max(1) as i32;
    let x = px.clamp(0, pw - 1);
    let y = py.clamp(0, ph - 1);
    match rot {
        Rotation::Deg0 => (x, y),
        // Display 90° CW: phys(pw-1-ly, lx) <- logical(lx, ly)
        Rotation::Deg90 => (y, pw - 1 - x),
        Rotation::Deg180 => (pw - 1 - x, ph - 1 - y),
        // Display 270° CW: phys(ly, ph-1-lx) <- logical(lx, ly)
        Rotation::Deg270 => (ph - 1 - y, x),
    }
}

/// Blit a logical RGBA8888 buffer `(log_w × log_h)` into a physical RGBA8888 buffer `(phys_w × phys_h)`
/// at the requested display orientation.
pub fn blit_rotated_rgba(
    src: &[u8],
    log_w: u32,
    log_h: u32,
    dst: &mut [u8],
    phys_w: u32,
    phys_h: u32,
    rot: Rotation,
) {
    blit_rotated_rgba_strided(
        src,
        log_w,
        log_h,
        dst,
        phys_w,
        phys_h,
        (phys_w as usize) * 4,
        rot,
        false,
    );
}

/// Blit a logical RGBA8888 buffer into a physical framebuffer with arbitrary row stride (`dst_pitch`)
/// and optional R↔B channel swap (`swap_rb = true` for DRM `XRGB8888`/`ARGB8888`).
#[allow(clippy::too_many_arguments)]
pub fn blit_rotated_rgba_strided(
    src: &[u8],
    log_w: u32,
    log_h: u32,
    dst: &mut [u8],
    phys_w: u32,
    phys_h: u32,
    dst_pitch: usize,
    rot: Rotation,
    swap_rb: bool,
) {
    let lw = log_w as usize;
    let lh = log_h as usize;
    let pw = phys_w as usize;
    let ph = phys_h as usize;
    let row_bytes = pw * 4;
    if src.len() < lw * lh * 4 || dst_pitch < row_bytes || dst.len() < ph * dst_pitch {
        return;
    }

    if rot == Rotation::Deg0 && lw == pw && lh == ph {
        if !swap_rb && dst_pitch == row_bytes {
            dst[..ph * row_bytes].copy_from_slice(&src[..ph * row_bytes]);
            return;
        }
        for y in 0..ph {
            let s_row = &src[y * row_bytes..(y + 1) * row_bytes];
            let d_row = &mut dst[y * dst_pitch..y * dst_pitch + row_bytes];
            if !swap_rb {
                d_row.copy_from_slice(s_row);
            } else {
                let (s_px, _) = s_row.as_chunks::<4>();
                let (d_px, _) = d_row.as_chunks_mut::<4>();
                for (sp, dp) in s_px.iter().zip(d_px.iter_mut()) {
                    dp[0] = sp[2];
                    dp[1] = sp[1];
                    dp[2] = sp[0];
                    dp[3] = sp[3];
                }
            }
        }
        return;
    }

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

    match rot {
        Rotation::Deg0 => {}
        Rotation::Deg90 => {
            for ly in 0..lh {
                let px = pw - 1 - ly;
                let row_off = ly * lw;
                for lx in 0..lw {
                    let s = (row_off + lx) * 4;
                    let d = lx * dst_pitch + px * 4;
                    write_px(dst, d, src, s, swap_rb);
                }
            }
        }
        Rotation::Deg180 => {
            for ly in 0..lh {
                let py = ph - 1 - ly;
                let s_row = ly * lw;
                let d_base = py * dst_pitch;
                for lx in 0..lw {
                    let s = (s_row + lx) * 4;
                    let d = d_base + (pw - 1 - lx) * 4;
                    write_px(dst, d, src, s, swap_rb);
                }
            }
        }
        Rotation::Deg270 => {
            for ly in 0..lh {
                let px = ly;
                let row_off = ly * lw;
                for lx in 0..lw {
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

    #[test]
    fn touch_and_framebuffer_rotations_are_exact_inverses() {
        let (pw, ph) = (4u32, 6u32);
        for rot in Rotation::ALL {
            let (lw, lh) = logical_dimensions(pw, ph, rot);
            let mut src = vec![0u8; (lw * lh * 4) as usize];
            for ly in 0..lh {
                for lx in 0..lw {
                    let i = ((ly * lw + lx) * 4) as usize;
                    src[i] = lx as u8;
                    src[i + 1] = ly as u8;
                    src[i + 2] = 0xAA;
                    src[i + 3] = 0xFF;
                }
            }
            let mut dst = vec![0u8; (pw * ph * 4) as usize];
            blit_rotated_rgba(&src, lw, lh, &mut dst, pw, ph, rot);

            // Every physical pixel (px, py) must carry the exact logical coordinate map_touch_rotation(px, py)
            for py in 0..ph {
                for px in 0..pw {
                    let (lx, ly) = map_touch_rotation(px as i32, py as i32, pw, ph, rot);
                    let di = ((py * pw + px) * 4) as usize;
                    assert_eq!(dst[di] as i32, lx, "rot={rot:?} px={px} py={py}");
                    assert_eq!(dst[di + 1] as i32, ly, "rot={rot:?} px={px} py={py}");
                }
            }
        }
    }
}
