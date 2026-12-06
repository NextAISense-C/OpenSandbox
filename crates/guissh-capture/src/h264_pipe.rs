use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use tracing::{info, warn};

/// Detects the best available hardware H.264 encoder on this machine via `ffmpeg -encoders`.
pub fn detect_best_h264_encoder() -> Option<&'static str> {
    let out = Command::new("ffmpeg")
        .args(["-hide_banner", "-encoders"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    // Prefer GPU hardware encoders so SolidWorks / 3D CAD rendering is never starved of CPU
    for candidate in ["h264_nvenc", "h264_qsv", "h264_amf", "h264_vaapi", "libx264"] {
        if text.contains(candidate) {
            return Some(candidate);
        }
    }
    None
}

/// Persistent low-latency H.264 Annex-B pipe encoder for 60 FPS CAD/SolidWorks streaming.
pub struct H264PipeEncoder {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<Vec<u8>>,
    width: u32,
    height: u32,
    encoder_name: &'static str,
}

impl H264PipeEncoder {
    pub fn spawn(width: u32, height: u32, fps: u32) -> Result<Self> {
        let encoder_name = detect_best_h264_encoder()
            .context("no H.264 encoder found in ffmpeg")?;
        info!("starting H.264 stream encoder: {} ({}x{} @ {}fps)", encoder_name, width, height, fps);

        let size_arg = format!("{width}x{height}");
        let fps_arg = fps.to_string();

        let mut args = vec![
            "-hide_banner",
            "-loglevel",
            "error",
            "-f",
            "rawvideo",
            "-pixel_format",
            "bgra",
            "-video_size",
            &size_arg,
            "-framerate",
            &fps_arg,
            "-i",
            "pipe:0",
            "-an",
            "-c:v",
            encoder_name,
        ];

        match encoder_name {
            "h264_nvenc" => {
                args.extend_from_slice(&[
                    "-preset", "p1",
                    "-tune", "ull",
                    "-zerolatency", "1",
                    "-rc", "cbr",
                    "-b:v", "25M",
                    "-pix_fmt", "yuv420p",
                ]);
            }
            "h264_qsv" | "h264_amf" | "h264_vaapi" => {
                args.extend_from_slice(&[
                    "-b:v", "25M",
                    "-pix_fmt", "yuv420p",
                ]);
            }
            _ => {
                args.extend_from_slice(&[
                    "-preset", "ultrafast",
                    "-tune", "zerolatency",
                    "-b:v", "20M",
                    "-pix_fmt", "yuv420p",
                ]);
            }
        }

        args.extend_from_slice(&["-f", "h264", "pipe:1"]);

        let mut child = Command::new("ffmpeg")
            .args(&args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawn ffmpeg h264 encoder")?;

        let stdin = child.stdin.take().context("take ffmpeg stdin")?;
        let mut stdout: ChildStdout = child.stdout.take().context("take ffmpeg stdout")?;

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = vec![0u8; 256 * 1024];
            loop {
                match stdout.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        if tx.send(buf[..n].to_vec()).is_err() {
                            break;
                        }
                    }
                    Err(e) => {
                        warn!("h264 encoder stdout read error: {e}");
                        break;
                    }
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            rx,
            width,
            height,
            encoder_name,
        })
    }

    pub fn push_bgra(&mut self, bgra: &[u8]) -> Result<Vec<u8>> {
        let expected = (self.width as usize) * (self.height as usize) * 4;
        if bgra.len() != expected {
            anyhow::bail!("unexpected frame size {}", bgra.len());
        }
        self.stdin.write_all(bgra)?;
        self.stdin.flush()?;

        let mut out = Vec::new();
        while let Ok(chunk) = self.rx.try_recv() {
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    pub fn encoder_name(&self) -> &'static str {
        self.encoder_name
    }
}

impl Drop for H264PipeEncoder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

