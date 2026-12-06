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
    let expected = (phys_w as usize) * (phys_h as usize) * 4;
    if src.len() < expected || dst.len() < expected {
        return;
    }
    if rot == Rotation::Deg0 && log_w == phys_w && log_h == phys_h {
        dst[..expected].copy_from_slice(&src[..expected]);
        return;
    }

    let lw = log_w as usize;
    let lh = log_h as usize;
    let pw = phys_w as usize;
    let ph = phys_h as usize;

    match rot {
        Rotation::Deg0 => dst[..expected].copy_from_slice(&src[..expected]),
        Rotation::Deg90 => {
            for ly in 0..lh {
                let px = pw - 1 - ly;
                let row_off = ly * lw;
                for lx in 0..lw {
                    let s = (row_off + lx) * 4;
                    let d = (lx * pw + px) * 4;
                    dst[d..d + 4].copy_from_slice(&src[s..s + 4]);
                }
            }
        }
        Rotation::Deg180 => {
            for ly in 0..lh {
                let py = ph - 1 - ly;
                let s_row = ly * lw;
                let d_row = py * pw;
                for lx in 0..lw {
                    let s = (s_row + lx) * 4;
                    let d = (d_row + (pw - 1 - lx)) * 4;
                    dst[d..d + 4].copy_from_slice(&src[s..s + 4]);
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
                    let d = (py * pw + px) * 4;
                    dst[d..d + 4].copy_from_slice(&src[s..s + 4]);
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
