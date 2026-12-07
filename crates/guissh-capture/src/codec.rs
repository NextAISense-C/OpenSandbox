use anyhow::{Context, Result};
use guissh_proto::{DirtyTile, VideoCodec, VideoPacket};
use std::io::{Read, Write};

const TILE_SIZE: u32 = 64;

/// Stateful dirty-tile encoder that compares the current BGRA frame against the previous frame
/// and emits only changed 64x64 Zstd-compressed tiles (4:4:4 lossless, crisp for CAD lines).
pub struct DirtyTileEncoder {
    prev_frame: Vec<u8>,
    width: u32,
    height: u32,
    seq: u64,
}

impl DirtyTileEncoder {
    pub fn new() -> Self {
        Self {
            prev_frame: Vec::new(),
            width: 0,
            height: 0,
            seq: 0,
        }
    }

    pub fn force_keyframe(&mut self) {
        self.prev_frame.clear();
    }

    pub fn encode(&mut self, bgra: &[u8], width: u32, height: u32, timestamp_us: u64) -> Result<Option<VideoPacket>> {
        if bgra.is_empty() {
            return Ok(None);
        }
        let expected_len = (width as usize) * (height as usize) * 4;
        if bgra.len() != expected_len {
            anyhow::bail!("frame size mismatch: got {}, expected {expected_len}", bgra.len());
        }

        self.seq += 1;

        // First frame or resolution change -> emit KeyFrame
        if self.prev_frame.len() != expected_len || self.width != width || self.height != height {
            self.width = width;
            self.height = height;
            self.prev_frame = bgra.to_vec();

            let mut encoder = zstd::Encoder::new(Vec::new(), 3)?;
            encoder.write_all(bgra)?;
            let compressed = encoder.finish()?;

            return Ok(Some(VideoPacket::KeyFrame {
                seq: self.seq,
                timestamp_us,
                width,
                height,
                codec: VideoCodec::DirtyTilesZstd,
                payload: compressed,
            }));
        }

        let mut tiles = Vec::new();
        let stride = (width as usize) * 4;

        let mut ty = 0;
        while ty < height {
            let th = TILE_SIZE.min(height - ty);
            let mut tx = 0;
            while tx < width {
                let tw = TILE_SIZE.min(width - tx);

                if tile_changed(&self.prev_frame, bgra, stride, tx, ty, tw, th) {
                    let mut raw_tile = Vec::with_capacity((tw as usize) * (th as usize) * 4);
                    for row in 0..th {
                        let start = ((ty + row) as usize) * stride + (tx as usize) * 4;
                        let end = start + (tw as usize) * 4;
                        raw_tile.extend_from_slice(&bgra[start..end]);
                        self.prev_frame[start..end].copy_from_slice(&bgra[start..end]);
                    }

                    let mut enc = zstd::Encoder::new(Vec::new(), 1)?;
                    enc.write_all(&raw_tile)?;
                    let zstd_bgra = enc.finish()?;

                    tiles.push(DirtyTile {
                        x: tx,
                        y: ty,
                        width: tw,
                        height: th,
                        zstd_bgra,
                    });
                }

                tx += TILE_SIZE;
            }
            ty += TILE_SIZE;
        }

        if tiles.is_empty() {
            return Ok(None);
        }

        Ok(Some(VideoPacket::DeltaTiles {
            seq: self.seq,
            timestamp_us,
            width,
            height,
            tiles,
        }))
    }
}

fn tile_changed(prev: &[u8], curr: &[u8], stride: usize, tx: u32, ty: u32, tw: u32, th: u32) -> bool {
    for row in 0..th {
        let start = ((ty + row) as usize) * stride + (tx as usize) * 4;
        let end = start + (tw as usize) * 4;
        if prev[start..end] != curr[start..end] {
            return true;
        }
    }
    false
}

/// Client-side decoder for `DirtyTilesZstd` frames into an RGBA8 framebuffer for `egui`/`wgpu`.
pub struct DirtyTileDecoder {
    pub rgba: Vec<u8>,
    pub width: u32,
    pub height: u32,
}

impl DirtyTileDecoder {
    pub fn new() -> Self {
        Self {
            rgba: Vec::new(),
            width: 0,
            height: 0,
        }
    }

    pub fn apply(&mut self, packet: &VideoPacket) -> Result<bool> {
        match packet {
            VideoPacket::KeyFrame {
                width,
                height,
                codec: VideoCodec::DirtyTilesZstd,
                payload,
                ..
            } => {
                let mut dec = zstd::Decoder::new(payload.as_slice())?;
                let mut bgra = Vec::with_capacity((*width as usize) * (*height as usize) * 4);
                dec.read_to_end(&mut bgra).context("decompress keyframe")?;
                bgra_to_rgba_in_place(&mut bgra);
                self.width = *width;
                self.height = *height;
                self.rgba = bgra;
                Ok(true)
            }
            VideoPacket::DeltaTiles {
                width,
                height,
                tiles,
                ..
            } => {
                if self.width != *width || self.height != *height || self.rgba.is_empty() {
                    return Ok(false);
                }
                let stride = (*width as usize) * 4;
                for tile in tiles {
                    let mut dec = zstd::Decoder::new(tile.zstd_bgra.as_slice())?;
                    let mut raw =
                        Vec::with_capacity((tile.width as usize) * (tile.height as usize) * 4);
                    dec.read_to_end(&mut raw).context("decompress tile")?;
                    bgra_to_rgba_in_place(&mut raw);

                    let tile_stride = (tile.width as usize) * 4;
                    for row in 0..tile.height {
                        let dst_start =
                            ((tile.y + row) as usize) * stride + (tile.x as usize) * 4;
                        let src_start = (row as usize) * tile_stride;
                        self.rgba[dst_start..dst_start + tile_stride]
                            .copy_from_slice(&raw[src_start..src_start + tile_stride]);
                    }
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    }
}

#[inline]
fn bgra_to_rgba_in_place(buf: &mut [u8]) {
    for px in buf.chunks_exact_mut(4) {
        px.swap(0, 2);
        px[3] = 255;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dirty_tile_roundtrip() {
        let w = 128u32;
        let h = 128u32;
        let mut frame1 = vec![0u8; (w * h * 4) as usize];
        // Fill BGRA (10, 20, 30, 255)
        for px in frame1.chunks_exact_mut(4) {
            px.copy_from_slice(&[10, 20, 30, 255]);
        }

        let mut enc = DirtyTileEncoder::new();
        let mut dec = DirtyTileDecoder::new();

        // 1. First frame produces KeyFrame
        let pkt1 = enc.encode(&frame1, w, h, 100).unwrap().unwrap();
        assert!(matches!(pkt1, VideoPacket::KeyFrame { .. }));
        assert!(dec.apply(&pkt1).unwrap());
        assert_eq!(&dec.rgba[0..4], &[30, 20, 10, 255]); // RGBA

        // 2. Identical frame produces None
        assert!(enc.encode(&frame1, w, h, 200).unwrap().is_none());

        // 3. Modify 1 pixel in tile (0,0) -> DeltaTiles
        let mut frame2 = frame1.clone();
        frame2[0..4].copy_from_slice(&[255, 128, 64, 255]);
        let pkt2 = enc.encode(&frame2, w, h, 300).unwrap().unwrap();
        assert!(matches!(pkt2, VideoPacket::DeltaTiles { .. }));
        assert!(dec.apply(&pkt2).unwrap());
        assert_eq!(&dec.rgba[0..4], &[64, 128, 255, 255]);
    }
}

