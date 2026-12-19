//! `/climb`: the `nanoclimb` optimization runner.
//!
//! `nanoclimb` runs `nanocode exec` workers in a loop against one number and keeps the best
//! result. `/climb <arguments>` runs it inside this session: the runner is a thread of this
//! process, its progress lines fill a transcript cell, and escape asks it to stop, which ends its
//! workers.
//!
//! A worker is a process of its own and scores a candidate by starting an executable. That is
//! this one, with the internal first argument [`EVAL_CALLBACK`]. Nothing else of `nanoclimb` is a
//! command: there is no `nanocode climb`.

use std::{
    io::{self, Write},
    process::ExitCode,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use nanocode_sync::mpsc::UnboundedSender;
use nanocode_tui::transcript::NoticeLevel;

use crate::app::{App, AppEvent};

/// The first argument with which a worker's scoring shim starts this executable. It is internal
/// and `--help` does not list it.
pub(crate) const EVAL_CALLBACK: &str = "__climb-eval";

/// The transcript cell keeps this much of a run's output.
const OUTPUT_BYTES: usize = 1024 * 1024;

const USAGE: &str = "usage: /climb init --keep FILE --eval \"COMMAND\" --min|--max GOAL, then \
/climb run --budget-usd USD; /climb status shows the best result and /climb --help every option";

/// One run at a time: the library's progress sink and stop request belong to the process.
static RUNNING: AtomicBool = AtomicBool::new(false);

/// Answers a worker's scoring shim: `<this executable> __climb-eval --ipc-dir DIR [candidate]`.
pub(crate) fn eval_callback() -> ExitCode {
    let arguments = std::iter::once("worker-eval".to_owned()).chain(std::env::args().skip(2));
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    match nanoclimb::dispatch(arguments, &mut stdout, &mut stderr) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nanoclimb-eval: {error}");
            ExitCode::FAILURE
        }
    }
}

/// Splits a command's argument text into words as a shell does: spaces separate, single and
/// double quotes group, and a backslash keeps the next character.
fn words(text: &str) -> Result<Vec<String>, &'static str> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut open = false;
    let mut quote = None;
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match (quote, character) {
            (Some(end), character) if character == end => quote = None,
            (Some('\''), character) => word.push(character),
            (None, '\'' | '"') => {
                quote = Some(character);
                open = true;
            }
            (_, '\\') => match characters.next() {
                Some(next) => {
                    word.push(next);
                    open = true;
                }
                None => return Err("the arguments end with a backslash"),
            },
            (None, character) if character.is_whitespace() => {
                if open {
                    words.push(std::mem::take(&mut word));
                    open = false;
                }
            }
            (_, character) => {
                word.push(character);
                open = true;
            }
        }
    }
    if quote.is_some() {
        return Err("the arguments have a quote that is not closed");
    }
    if open {
        words.push(word);
    }
    Ok(words)
}

/// Sends the run's output to its transcript cell, up to [`OUTPUT_BYTES`].
struct CellOutput {
    index: usize,
    tx: UnboundedSender<AppEvent>,
    sent: AtomicUsize,
}

impl CellOutput {
    fn send(&self, bytes: &[u8]) {
        let sent = self.sent.fetch_add(bytes.len(), Ordering::Relaxed);
        let room = OUTPUT_BYTES.saturating_sub(sent).min(bytes.len());
        if room > 0 {
            drop(self.tx.send(AppEvent::ShellOutput {
                index: self.index,
                bytes: bytes[..room].to_vec(),
            }));
        }
    }
}

impl Write for &CellOutput {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.send(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Asks the runner to stop when the task that waits for it is aborted, which is what an
/// interrupt does to a shell cell.
struct StopOnDrop;

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        nanoclimb::progress::request_stop();
    }
}

/// The runner thread: `nanoclimb`'s command line with this cell as its terminal.
fn run(arguments: Vec<String>, output: &std::sync::Arc<CellOutput>) -> Result<(i32, bool), String> {
    nanoclimb::embed(EVAL_CALLBACK);
    nanoclimb::progress::clear_stop();
    let lines = output.clone();
    nanoclimb::progress::set_sink(Some(std::sync::Arc::new(move |line: &str| {
        lines.send(line.as_bytes());
        lines.send(b"\n");
    })));
    let result = nanoclimb::dispatch(arguments, &mut &**output, &mut &**output);
    nanoclimb::progress::set_sink(None);
    RUNNING.store(false, Ordering::Release);
    let cut = output.sent.load(Ordering::Relaxed) > OUTPUT_BYTES;
    match result {
        Ok(()) => Ok((0, cut)),
        Err(error) => Err(error.to_string()),
    }
}

impl App {
    pub(crate) fn climb(&mut self, arguments: &str) {
        let arguments = arguments.trim();
        if arguments.is_empty() {
            self.notice(NoticeLevel::Info, USAGE);
            return;
        }
        let mut list = match words(arguments) {
            Ok(list) => list,
            Err(error) => {
                self.notice(NoticeLevel::Error, format!("/climb: {error}"));
                return;
            }
        };
        if RUNNING.swap(true, Ordering::AcqRel) {
            self.notice(
                NoticeLevel::Warning,
                "a climb is running in this window; escape stops it",
            );
            return;
        }
        // The runner works on the session's workspace, not on the directory nanocode started in.
        if !list
            .iter()
            .any(|word| word == "-C" || word == "--cd" || word.starts_with("--cd="))
        {
            list.push("--cd".to_owned());
            list.push(self.host.config.workspace.to_string_lossy().into_owned());
        }
        let index = self.open_shell_cell(format!("climb {arguments}"));
        let output = std::sync::Arc::new(CellOutput {
            index,
            tx: self.tx.clone(),
            sent: AtomicUsize::new(0),
        });
        let tx = self.tx.clone();
        let task = nanocode_platform::spawn_task(async move {
            let stop = StopOnDrop;
            let (done_tx, mut done_rx) = nanocode_sync::mpsc::unbounded_channel();
            let spawned = std::thread::Builder::new()
                .name("climb".to_owned())
                .spawn(move || drop(done_tx.send(run(list, &output))));
            let result = match spawned {
                Ok(_) => done_rx
                    .recv()
                    .await
                    .unwrap_or_else(|| Err("the climb stopped without a result".to_owned())),
                Err(error) => {
                    RUNNING.store(false, Ordering::Release);
                    Err(format!("cannot start the climb: {error}"))
                }
            };
            std::mem::forget(stop);
            drop(tx.send(AppEvent::ShellDone { index, result }));
        });
        self.track_shell_cell(index, task.abort_handle());
    }
}

#[cfg(test)]
mod tests {
    use super::words;

    #[test]
    fn words_split_as_a_shell_does() {
        assert_eq!(
            words(r#"init --keep a.py --eval "python3 eval.py" --min 'make it "fast"'  x\ y"#),
            Ok(vec![
                "init",
                "--keep",
                "a.py",
                "--eval",
                "python3 eval.py",
                "--min",
                "make it \"fast\"",
                "x y",
            ]
            .into_iter()
            .map(str::to_owned)
            .collect())
        );
        assert_eq!(
            words(r#"--unit """#),
            Ok(vec!["--unit".to_owned(), String::new()])
        );
        assert!(words("--eval \"python3").is_err());
        assert!(words("run \\").is_err());
    }
}
