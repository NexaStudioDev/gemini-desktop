//! Spike 2: panic=unwind vs panic=abort and destructor guarantees.
//!
//! A worker thread owns a `DropGuard` that simulates `ZeroizeOnDrop` + closing
//! secret state. It writes a marker file and a log line when dropped. The
//! worker then panics; `main` catches the unwind at the thread boundary via
//! `JoinHandle::join()`.
//!
//! * `--profile spike-unwind` / `--profile spike-thin`: the guard is dropped
//!   while unwinding, the marker file exists, and main logs the caught panic.
//! * `--profile spike-abort`: the process terminates at the panic without
//!   running destructors, so the marker file is never created and main never
//!   logs the post-join lines.
//!
//! Diagnostics are written next to the executable (`spike2-panic.log`,
//! `spike2-drop.marker`).

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread;

const LOG_FILE: &str = "spike2-panic.log";
const MARKER_FILE: &str = "spike2-drop.marker";

fn log(log_path: &Path, message: impl AsRef<str>) {
    let message = message.as_ref();
    match OpenOptions::new().create(true).append(true).open(log_path) {
        Ok(mut file) => {
            let _ = writeln!(file, "{message}");
            let _ = file.flush();
        }
        Err(error) => eprintln!("spike2: cannot write log {}: {error}", log_path.display()),
    }
    println!("{message}");
}

/// Simulates a secret container with `ZeroizeOnDrop` plus a state handle whose
/// `Drop` closes resources. Never panics: it runs during unwinding.
struct DropGuard {
    marker_path: PathBuf,
    log_path: PathBuf,
}

impl Drop for DropGuard {
    fn drop(&mut self) {
        let _ = fs::write(&self.marker_path, b"drop-ran\n");
        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let _ = writeln!(
                file,
                "drop: DropGuard::drop RAN on thread {:?} (simulated ZeroizeOnDrop + state close); wrote {}",
                thread::current().name(),
                self.marker_path.display()
            );
            let _ = file.flush();
        }
    }
}

fn main() {
    let exe = env::current_exe().expect("current_exe failed");
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let log_path = dir.join(LOG_FILE);
    let marker_path = dir.join(MARKER_FILE);

    // Each run starts from a clean slate so stale files cannot fake a result.
    let _ = fs::remove_file(&log_path);
    let _ = fs::remove_file(&marker_path);

    let panic_strategy = if cfg!(panic = "abort") {
        "abort"
    } else {
        "unwind"
    };

    log(&log_path, format!("spike2: exe={}", exe.display()));
    log(
        &log_path,
        format!("spike2: compile-time panic_strategy={panic_strategy}"),
    );
    log(
        &log_path,
        "main: spawning worker thread that owns DropGuard(ZeroizeOnDrop + state close sim)",
    );

    let worker_log = log_path.clone();
    let worker_marker = marker_path.clone();
    let handle = thread::Builder::new()
        .name("spike2-worker".into())
        .spawn(move || {
            let _guard = DropGuard {
                marker_path: worker_marker,
                log_path: worker_log.clone(),
            };
            log(&worker_log, "worker: DropGuard armed; about to panic!");
            panic!("spike2: simulated worker panic (deliberate)");
        })
        .expect("failed to spawn worker thread");

    log(
        &log_path,
        "main: worker spawned; joining (panic caught at the thread boundary)",
    );

    let join_result = handle.join();
    match join_result {
        Ok(()) => {
            log(
                &log_path,
                "main: UNEXPECTED: worker returned Ok(()); expected a panic",
            );
        }
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "<non-string panic payload>".to_owned());
            log(
                &log_path,
                format!("main: join()=Err => panic caught at thread boundary; payload={message:?}"),
            );
        }
    }

    if marker_path.exists() {
        log(
            &log_path,
            "main: drop_marker_present=true => DropGuard::drop ran before join() returned",
        );
    } else {
        log(
            &log_path,
            "main: drop_marker_present=false => DropGuard::drop did NOT run",
        );
    }
    log(&log_path, "main: reached end normally (exit code 0)");
}
