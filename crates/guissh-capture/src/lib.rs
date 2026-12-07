pub mod codec;
pub mod h264_pipe;

#[cfg(target_os = "linux")]
pub mod linux;
#[cfg(target_os = "windows")]
pub mod windows;

pub use codec::{DirtyTileDecoder, DirtyTileEncoder};
pub use h264_pipe::{detect_best_h264_encoder, has_ffmpeg, H264PipeDecoder, H264PipeEncoder};

#[cfg(target_os = "linux")]
pub use linux::{LinuxCapturer as PlatformCapturer, LinuxInputInjector as PlatformInputInjector};
#[cfg(target_os = "windows")]
pub use windows::{
    WindowsCapturer as PlatformCapturer, WindowsInputInjector as PlatformInputInjector,
};

