//! 结构化日志初始化（JSON / 文本）与全局自动脱敏 Writer。

use std::io::{self, Write};

use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::EnvFilter;
use xh_domain::redact::redact;

use crate::config::LoggingConfig;

/// 包装任意 `io::Write`，在写入前逐条通过 [`xh_domain::redact::redact`] 遮蔽敏感字段。
pub struct RedactingWriter<W: Write> {
    inner: W,
    enabled: bool,
}

impl<W: Write> RedactingWriter<W> {
    pub fn new(inner: W, enabled: bool) -> Self {
        Self { inner, enabled }
    }
}

impl<W: Write> Write for RedactingWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if !self.enabled {
            return self.inner.write(buf);
        }
        let text = String::from_utf8_lossy(buf);
        let safe = redact(&text);
        self.inner.write_all(safe.as_bytes())?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

#[derive(Clone, Copy)]
struct StderrRedactingMakeWriter {
    redact: bool,
}

impl<'a> MakeWriter<'a> for StderrRedactingMakeWriter {
    type Writer = RedactingWriter<io::Stderr>;

    fn make_writer(&'a self) -> Self::Writer {
        RedactingWriter::new(io::stderr(), self.redact)
    }
}

/// 初始化全局 `tracing` 订阅器。重复调用时忽略二次初始化错误。
pub fn init(cfg: &LoggingConfig) {
    let filter = EnvFilter::try_new(&cfg.filter).unwrap_or_else(|_| EnvFilter::new("info"));
    let writer = StderrRedactingMakeWriter { redact: cfg.redact };

    if cfg.json {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .json()
            .flatten_event(true)
            .with_current_span(true)
            .try_init();
    } else {
        let _ = tracing_subscriber::fmt()
            .with_env_filter(filter)
            .with_writer(writer)
            .with_target(true)
            .try_init();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacting_writer_masks_secrets() {
        let mut sink = Vec::new();
        {
            let mut w = RedactingWriter::new(&mut sink, true);
            writeln!(
                w,
                r#"{{"level":"INFO","cookie":"cookie2=abc123; unb=999","proxy":"socks5://u:pw@1.2.3.4:1080"}}"#
            )
            .unwrap();
        }
        let output = String::from_utf8(sink).unwrap();
        assert!(!output.contains("abc123"), "{output}");
        assert!(!output.contains(":pw@"), "{output}");
        assert!(output.contains("***"), "{output}");
    }
}
