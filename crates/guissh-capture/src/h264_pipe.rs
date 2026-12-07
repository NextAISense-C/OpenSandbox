use anyhow::{Context, Result};
use std::io::{Read, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::mpsc;
use tracing::{info, warn};

/// Detects the best H.264 encoder that ACTUALLY initializes on this machine's hardware.
/// (Checking `ffmpeg -encoders` alone is insufficient because `h264_nvenc` is compiled into
/// Windows ffmpeg builds even when no NVIDIA GPU is present.)
pub fn detect_best_h264_encoder() -> Option<&'static str> {
    static CACHED: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *CACHED.get_or_init(|| {
        let out = Command::new("ffmpeg")
            .args(["-hide_banner", "-encoders"])
            .output()
            .ok()?;
        let text = String::from_utf8_lossy(&out.stdout);

        for candidate in ["h264_nvenc", "h264_qsv", "h264_amf", "h264_vaapi", "libx264"] {
            if !text.contains(candidate) {
                continue;
            }
            // Probe with a tiny 128x128 black frame to verify the GPU/encoder actually works
            let ok = Command::new("ffmpeg")
                .args([
                    "-hide_banner",
                    "-loglevel",
                    "error",
                    "-f",
                    "lavfi",
                    "-i",
                    "color=c=black:s=128x128:r=30:d=0.05",
                    "-frames:v",
                    "1",
                    "-c:v",
                    candidate,
                    "-f",
                    "null",
                    "-",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .map(|s| s.success())
                .unwrap_or(false);

            if ok {
                info!("probed working H.264 encoder: {}", candidate);
                return Some(candidate);
            }
        }
        None
    })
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
                    "-bf", "0",
                    "-g", &fps_arg,
                    "-rc", "cbr",
                    "-b:v", "6M",
                    "-maxrate", "8M",
                    "-bufsize", "2M",
                    "-pix_fmt", "yuv420p",
                ]);
            }
            "h264_qsv" | "h264_amf" | "h264_vaapi" => {
                args.extend_from_slice(&[
                    "-bf", "0",
                    "-g", &fps_arg,
                    "-b:v", "6M",
                    "-maxrate", "8M",
                    "-bufsize", "2M",
                    "-pix_fmt", "yuv420p",
                ]);
            }
            _ => {
                args.extend_from_slice(&[
                    "-preset", "ultrafast",
                    "-tune", "zerolatency",
                    "-bf", "0",
                    "-g", &fps_arg,
                    "-b:v", "6M",
                    "-maxrate", "8M",
                    "-bufsize", "2M",
                    "-pix_fmt", "yuv420p",
                ]);
            }
        }

        args.extend_from_slice(&["-flush_packets", "1", "-f", "h264", "pipe:1"]);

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

/// Checks whether `ffmpeg` is available on PATH for H.264 decoding.
pub fn has_ffmpeg() -> bool {
    Command::new("ffmpeg")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok()
}

/// Persistent zero-delay H.264 Annex-B decoder via `ffmpeg` pipe -> RGBA8 frames.
pub struct H264PipeDecoder {
    child: Child,
    stdin: ChildStdin,
    rx: mpsc::Receiver<Vec<u8>>,
    pub width: u32,
    pub height: u32,
}

impl H264PipeDecoder {
    pub fn spawn(width: u32, height: u32) -> Result<Self> {
        info!("starting H.264 stream decoder ({}x{})", width, height);
        let mut child = Command::new("ffmpeg")
            .args([
                "-hide_banner",
                "-loglevel",
                "error",
                "-fflags",
                "nobuffer",
                "-flags",
                "low_delay",
                "-avioflags",
                "direct",
                "-probesize",
                "32",
                "-analyzeduration",
                "0",
                "-f",
                "h264",
                "-i",
                "pipe:0",
                "-f",
                "rawvideo",
                "-pix_fmt",
                "rgba",
                "pipe:1",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .context("spawn ffmpeg h264 decoder")?;

        let stdin = child.stdin.take().context("take ffmpeg decoder stdin")?;
        let mut stdout: ChildStdout = child.stdout.take().context("take ffmpeg decoder stdout")?;
        let frame_bytes = (width as usize) * (height as usize) * 4;

        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut frame = vec![0u8; frame_bytes];
            loop {
                match stdout.read_exact(&mut frame) {
                    Ok(()) => {
                        if tx.send(frame.clone()).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            child,
            stdin,
            rx,
            width,
            height,
        })
    }

    /// Feeds H.264 Annex-B NALUs and returns the newest decoded RGBA8 frame (if ready).
    pub fn push_annex_b(&mut self, annex_b: &[u8]) -> Result<Option<Vec<u8>>> {
        self.stdin.write_all(annex_b)?;
        self.stdin.flush()?;
        let mut latest = None;
        while let Ok(frame) = self.rx.try_recv() {
            latest = Some(frame);
        }
        Ok(latest)
    }
}

impl Drop for H264PipeDecoder {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

