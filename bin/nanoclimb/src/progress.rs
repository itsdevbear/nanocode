//! Where progress lines go, and how a host stops a run.
//!
//! The command line writes progress to stderr and is stopped with a signal. A host that runs
//! [`crate::dispatch`] on a thread of its own process, such as nanocode's `/climb`, cannot use
//! either: it sets a sink to get each progress line, and asks for a stop with [`request_stop`].
//! One run at a time: the sink and the stop request belong to the whole process.

use std::{
    io::{self, Write},
    sync::{
        Arc, RwLock,
        atomic::{AtomicBool, Ordering},
    },
};

/// Receives each progress line, without its line ending.
pub type Sink = Arc<dyn Fn(&str) + Send + Sync>;

static SINK: RwLock<Option<Sink>> = RwLock::new(None);
static STOP: AtomicBool = AtomicBool::new(false);

/// Sends progress lines to `sink` in place of stderr. `None` restores stderr.
///
/// With a sink set, the run also never reads stdin to ask for a confirmation.
pub fn set_sink(sink: Option<Sink>) {
    *SINK
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = sink;
}

fn sink() -> Option<Sink> {
    SINK.read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// Whether a host took the progress lines, so the terminal is not this run's to use.
pub(crate) fn captured() -> bool {
    sink().is_some()
}

/// Asks the run in this process to stop. Each worker's process group is ended within one poll of
/// its event stream and [`crate::dispatch`] returns [`crate::Error::Stopped`].
pub fn request_stop() {
    STOP.store(true, Ordering::Release);
}

/// Clears a stop request. A host calls it before it starts a run.
pub fn clear_stop() {
    STOP.store(false, Ordering::Release);
}

pub(crate) fn stopping() -> bool {
    STOP.load(Ordering::Acquire)
}

/// A writer for progress lines: the sink when one is set, stderr when not.
pub(crate) const fn stderr() -> ProgressWriter {
    ProgressWriter { line: Vec::new() }
}

pub(crate) struct ProgressWriter {
    line: Vec<u8>,
}

impl ProgressWriter {
    fn emit(&mut self) {
        if self.line.is_empty() {
            return;
        }
        let line = std::mem::take(&mut self.line);
        match sink() {
            Some(sink) => sink(String::from_utf8_lossy(&line).trim_end_matches(['\r', '\n'])),
            None => drop(io::stderr().write_all(&line)),
        }
    }
}

impl Write for ProgressWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        for byte in bytes {
            self.line.push(*byte);
            if *byte == b'\n' {
                self.emit();
            }
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for ProgressWriter {
    fn drop(&mut self) {
        self.emit();
    }
}
