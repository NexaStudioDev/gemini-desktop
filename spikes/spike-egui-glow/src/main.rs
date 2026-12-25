//! Spike 1 candidate B: egui/eframe (Glow/OpenGL renderer, CPU tessellation).
//!
//! Same scene and identical CLI flags as `spike-gpui`:
//! a 1000x700 window with a virtualized 500-message list (Spanish + long +
//! Unicode text), a single-line text input that accepts Spanish IME input, and
//! a simulated streaming toggle (incremental chunks only while active, zero
//! repaint scheduling at rest).
//!
//! Diagnostics go to `spike1-egui-glow.log` next to the executable (truncated
//! at startup, flushed after every line) because the release build is a
//! Windows GUI-subsystem binary without a console.
//!
//! CLI flags:
//!   --font-disable   SetProcessMitigationPolicy(ProcessFontDisablePolicy, DisableNonSystemFonts=1)
//!   --ext-disable    SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, 1)
//!   --no-dyn-code    SetProcessMitigationPolicy(ProcessDynamicCodePolicy, ProhibitDynamicCode=1)
//!
//! Build with the shared `spike` profile (never dev) so both candidates use
//! identical compiler settings.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::RefCell;
use std::env;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use eframe::egui::{self, Color32, RichText, ScrollArea, TextEdit};
use eframe::{App, Frame, NativeOptions, Renderer};

const LOG_FILE: &str = "spike1-egui-glow.log";
const WINDOW_WIDTH: f32 = 1000.0;
const WINDOW_HEIGHT: f32 = 700.0;
const MESSAGE_COUNT: usize = 500;
const ROW_HEIGHT: f32 = 30.0;
const STREAM_INTERVAL: Duration = Duration::from_millis(50);
const STREAM_INTERVAL_MS: u64 = 50;
const STREAM_TOTAL_CHUNKS: usize = 60;
const PLACEHOLDER: &str = "Escribe aquí (IME español)…";

// ---------------------------------------------------------------------------
// Logging + CLI + mitigations
// ---------------------------------------------------------------------------

#[derive(Clone)]
struct Log {
    file: Rc<RefCell<Option<File>>>,
    path: PathBuf,
}

impl Log {
    fn new(path: PathBuf) -> Self {
        let file = match File::create(&path) {
            Ok(file) => Some(file),
            Err(error) => {
                eprintln!("spike-egui-glow: cannot create {}: {error}", path.display());
                None
            }
        };
        Self {
            file: Rc::new(RefCell::new(file)),
            path,
        }
    }

    fn line(&self, message: impl AsRef<str>) {
        let message = message.as_ref();
        if let Some(file) = self.file.borrow_mut().as_mut() {
            let _ = writeln!(file, "{message}");
            let _ = file.flush();
        }
        eprintln!("{message}");
    }
}

#[derive(Default)]
struct Cli {
    font_disable: bool,
    ext_disable: bool,
    no_dyn_code: bool,
    unknown: Vec<String>,
}

fn parse_cli() -> (Cli, Vec<String>) {
    let raw: Vec<String> = env::args().skip(1).collect();
    let mut cli = Cli::default();
    for arg in &raw {
        match arg.as_str() {
            "--font-disable" => cli.font_disable = true,
            "--ext-disable" => cli.ext_disable = true,
            "--no-dyn-code" => cli.no_dyn_code = true,
            other => cli.unknown.push(other.to_owned()),
        }
    }
    (cli, raw)
}

struct MitigationResults {
    font_disable: Option<spike_win_mitigations::PolicyResult>,
    ext_disable: Option<spike_win_mitigations::PolicyResult>,
    no_dyn_code: Option<spike_win_mitigations::PolicyResult>,
}

fn apply_mitigations(cli: &Cli) -> MitigationResults {
    MitigationResults {
        font_disable: cli.font_disable.then(spike_win_mitigations::font_disable),
        ext_disable: cli
            .ext_disable
            .then(spike_win_mitigations::extension_point_disable),
        no_dyn_code: cli
            .no_dyn_code
            .then(spike_win_mitigations::dynamic_code_disable),
    }
}

fn log_mitigation(
    log: &Log,
    arg: &str,
    requested: bool,
    result: Option<spike_win_mitigations::PolicyResult>,
) {
    match result {
        Some(result) => log.line(format!("mitigation: {arg} requested=true {result}")),
        None => log.line(format!(
            "mitigation: {arg} requested={requested} -> NOT applied (flag absent)"
        )),
    }
}

// ---------------------------------------------------------------------------
// Deterministic message corpus (identical generator in both candidates)
// ---------------------------------------------------------------------------

fn build_messages() -> Vec<String> {
    const BODIES: [&str; 5] = [
        "Hola, ¿cómo estás? Esta es una conversación larga en español con acentos: ñ á é í ó ú ü, signos de apertura ¿¡ y emoji 🙂.",
        "Resumen del hilo: el usuario pide una respuesta detallada sobre configuración de red, certificados TLS y bases de datos cifradas.",
        "Mensaje con caracteres Unicode mezclados: 漢字かなカナ 한글 Привет مرحبا こんにちは — prueba de shaping y fallback de fuentes del sistema.",
        "Nota larga para forzar el truncado de la fila: lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua.",
        "Streaming simulado: fragmento incremental de la respuesta del asistente. El texto crece en trozos pequeños para medir repintados.",
    ];
    let mut messages = Vec::with_capacity(MESSAGE_COUNT);
    for i in 0..MESSAGE_COUNT {
        let body = BODIES[i % BODIES.len()];
        let repeat = 1 + (i % 3);
        let mut text = format!("Mensaje #{i:03} · ");
        for _ in 0..repeat {
            text.push_str(body);
            text.push(' ');
        }
        messages.push(text);
    }
    messages
}

fn total_chars(messages: &[String]) -> usize {
    messages.iter().map(|m| m.chars().count()).sum()
}

fn append_stream_chunk(messages: &mut [String], run: u64, chunk_no: usize) {
    const STREAM_BODY: &str =
        "Fragmento incremental en español con Unicode: ñ á é í ó ú ü, 漢字, 🙂 — ";
    if let Some(last) = messages.last_mut() {
        last.push_str(STREAM_BODY);
        last.push_str(&format!(
            "[run {run} chunk {chunk_no:02}/{STREAM_TOTAL_CHUNKS}] "
        ));
    }
}

// ---------------------------------------------------------------------------
// eframe application
// ---------------------------------------------------------------------------

struct SpikeApp {
    log: Log,
    messages: Vec<String>,
    input: String,
    streaming: bool,
    chunks_sent: usize,
    stream_runs: u64,
    next_chunk_at: Option<Instant>,
    render_count: u64,
    started: Instant,
}

impl SpikeApp {
    fn new(cc: &eframe::CreationContext<'_>, log: Log, messages: Vec<String>) -> Self {
        cc.egui_ctx.set_visuals(egui::Visuals::dark());
        Self {
            log,
            messages,
            input: String::new(),
            streaming: false,
            chunks_sent: 0,
            stream_runs: 0,
            next_chunk_at: None,
            render_count: 0,
            started: Instant::now(),
        }
    }

    fn elapsed_ms(&self) -> u128 {
        self.started.elapsed().as_millis()
    }

    fn on_toggle_stream(&mut self, ui: &mut egui::Ui) {
        if self.streaming {
            self.streaming = false;
            self.next_chunk_at = None;
            self.log.line(format!(
                "t={}ms stream: stop requested run={} chunks_sent={} streaming=false (no repaint scheduling at rest)",
                self.elapsed_ms(),
                self.stream_runs,
                self.chunks_sent
            ));
            return;
        }

        self.streaming = true;
        self.chunks_sent = 0;
        self.stream_runs += 1;
        let run = self.stream_runs;
        self.messages
            .push(format!("Asistente (streaming run {run}): "));
        self.log.line(format!(
            "t={}ms stream: start run={run} interval_ms={STREAM_INTERVAL_MS} total_chunks={STREAM_TOTAL_CHUNKS} messages={} (appended assistant slot)",
            self.elapsed_ms(),
            self.messages.len()
        ));
        self.next_chunk_at = Some(Instant::now() + STREAM_INTERVAL);
        ui.ctx().request_repaint_after(STREAM_INTERVAL);
        self.log.line(format!(
            "t={}ms repaint: request_repaint_after({STREAM_INTERVAL_MS}ms) streaming=true",
            self.elapsed_ms()
        ));
    }

    /// Advance simulated streaming; only schedules repaints while streaming.
    fn poll_streaming(&mut self, ui: &mut egui::Ui) {
        if !self.streaming {
            return;
        }
        let now = Instant::now();
        let Some(next) = self.next_chunk_at else {
            return;
        };
        if now < next {
            ui.ctx().request_repaint_after(next - now);
            return;
        }

        let run = self.stream_runs;
        self.chunks_sent += 1;
        let chunk_no = self.chunks_sent;
        append_stream_chunk(&mut self.messages, run, chunk_no);
        self.log.line(format!(
            "t={}ms stream: chunk run={run} chunk={chunk_no}/{STREAM_TOTAL_CHUNKS} chunks_sent={chunk_no} last_message_chars={}",
            self.elapsed_ms(),
            self.messages.last().map(|m| m.chars().count()).unwrap_or(0)
        ));

        if self.chunks_sent >= STREAM_TOTAL_CHUNKS {
            self.streaming = false;
            self.next_chunk_at = None;
            self.log.line(format!(
                "t={}ms stream: completed run={run} chunks_sent={chunk_no} streaming=false (no repaint scheduled at rest)",
                self.elapsed_ms()
            ));
        } else {
            let next_at = now + STREAM_INTERVAL;
            self.next_chunk_at = Some(next_at);
            ui.ctx()
                .request_repaint_after(next_at.saturating_duration_since(now));
        }
    }

    fn log_ime_events(&self, ctx: &egui::Context) {
        let mut events = Vec::new();
        ctx.input(|input| {
            for event in &input.events {
                if let egui::Event::Ime(ime_event) = event {
                    events.push(format!("{ime_event:?}"));
                }
            }
        });
        for event in events {
            self.log
                .line(format!("t={}ms input: ime {event}", self.elapsed_ms()));
        }
    }
}

impl App for SpikeApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut Frame) {
        self.log_ime_events(ui.ctx());
        self.poll_streaming(ui);

        self.render_count += 1;
        let render_n = self.render_count;
        let frame_nr = ui.ctx().cumulative_frame_nr();
        let pass_nr = ui.ctx().cumulative_pass_nr();
        let streaming = self.streaming;
        let chunks_sent = self.chunks_sent;
        let message_count = self.messages.len();
        self.log.line(format!(
            "t={}ms frame: n={render_n} frame_nr={frame_nr} pass_nr={pass_nr} streaming={streaming} chunks_sent={chunks_sent} messages={message_count}",
            self.elapsed_ms()
        ));

        let header_color = Color32::from_rgb(0x11, 0x18, 0x27);
        let border_color = Color32::from_rgb(0x37, 0x41, 0x51);
        let row_separator = Color32::from_rgb(0x1f, 0x29, 0x37);
        let text_color = Color32::from_rgb(0xe5, 0xe7, 0xeb);
        let muted_color = Color32::from_rgb(0x9c, 0xa3, 0xaf);

        egui::Panel::top("header")
            .frame(egui::Frame::new().fill(header_color).inner_margin(8.0))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Spike 1 · egui/eframe Glow (ventana 1000×700)")
                            .size(18.0)
                            .strong()
                            .color(text_color),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("{MESSAGE_COUNT} mensajes · frames={render_n}"))
                                .size(12.0)
                                .color(muted_color),
                        );
                    });
                });
            });

        egui::Panel::bottom("status")
            .frame(
                egui::Frame::new()
                    .fill(header_color)
                    .inner_margin(8.0)
                    .stroke(egui::Stroke::new(1.0, border_color)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!(
                            "streaming={streaming} · chunks={chunks_sent}/{STREAM_TOTAL_CHUNKS} · runs={} · intervalo={STREAM_INTERVAL_MS} ms",
                            self.stream_runs
                        ))
                        .size(12.0)
                        .color(muted_color),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!(
                                "frames={render_n} · frame_nr={frame_nr} · filas virtualizadas={message_count}",
                            ))
                            .size(12.0)
                            .color(muted_color),
                        );
                    });
                });
            });

        egui::Panel::top("composer")
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x0b, 0x12, 0x20))
                    .inner_margin(8.0),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let toggle_label = if streaming {
                        "Detener streaming"
                    } else {
                        "Iniciar streaming"
                    };
                    let button = egui::Button::new(
                        RichText::new(toggle_label).color(Color32::WHITE),
                    )
                    .fill(if streaming {
                        Color32::from_rgb(0xb9, 0x1c, 0x1c)
                    } else {
                        Color32::from_rgb(0x25, 0x63, 0xeb)
                    });
                    let input = TextEdit::singleline(&mut self.input)
                        .hint_text(PLACEHOLDER)
                        .desired_width(f32::INFINITY);
                    // Button on the right, input takes the remaining width.
                    let mut toggle_stream = false;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui.add(button).clicked() {
                            toggle_stream = true;
                        }
                        ui.add(input);
                    });
                    if toggle_stream {
                        self.on_toggle_stream(ui);
                    }
                });
            });

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(Color32::from_rgb(0x0b, 0x12, 0x20))
                    .inner_margin(0.0),
            )
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .id_salt("messages")
                    .auto_shrink([false; 2])
                    .show_rows(ui, ROW_HEIGHT, self.messages.len(), |ui, row_range| {
                        for ix in row_range {
                            let row = egui::Label::new(
                                RichText::new(self.messages[ix].as_str())
                                    .size(13.0)
                                    .color(Color32::from_rgb(0xd1, 0xd5, 0xdb)),
                            )
                            .truncate()
                            .extend();
                            let (rect, _response) = ui.allocate_exact_size(
                                egui::vec2(ui.available_width(), ROW_HEIGHT),
                                egui::Sense::hover(),
                            );
                            let mut row_ui = ui.new_child(
                                egui::UiBuilder::new()
                                    .max_rect(rect.shrink2(egui::vec2(8.0, 0.0)))
                                    .layout(egui::Layout::left_to_right(egui::Align::Center)),
                            );
                            row_ui.add(row);
                            ui.painter().hline(
                                rect.x_range(),
                                rect.bottom(),
                                egui::Stroke::new(1.0, row_separator),
                            );
                        }
                    });
            });
    }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

fn main() {
    // 1) CLI + mitigation policies first, before any UI/GPU/font work.
    let (cli, raw_args) = parse_cli();
    let mitigations = apply_mitigations(&cli);

    // 2) Logger next to the executable.
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("spike-egui-glow.exe"));
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let log = Log::new(dir.join(LOG_FILE));

    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    log.line("=== Spike 1: candidate egui/eframe (eframe 0.38.1 + egui 0.38.1, renderer Glow/OpenGL, Windows) ===");
    log.line(format!("exe={}", exe.display()));
    log.line(format!("log={}", log.path.display()));
    log.line(format!(
        "profile={} debug_assertions={}",
        if cfg!(debug_assertions) {
            "dev/custom-debug"
        } else {
            "release-family (spike)"
        },
        cfg!(debug_assertions)
    ));
    log.line(format!("pid={}", std::process::id()));
    log.line(format!("unix_seconds={unix_seconds}"));
    log.line(format!("window={WINDOW_WIDTH}x{WINDOW_HEIGHT} logical px"));
    log.line(format!("messages={MESSAGE_COUNT}"));
    log.line(format!("args={raw_args:?}"));
    if !cli.unknown.is_empty() {
        log.line(format!("args_unknown={:?} (ignored)", cli.unknown));
    }
    log.line("ui=egui 0.38.1 tessellated on CPU + eframe Glow (OpenGL) renderer; IME handled by egui-winit");
    log.line(format!(
        "stream_config=interval_ms:{STREAM_INTERVAL_MS} total_chunks:{STREAM_TOTAL_CHUNKS} (repaint requested only while streaming and for 0.5 s text cursor blink after focusing the input; nothing scheduled at rest)"
    ));
    log_mitigation(
        &log,
        "--font-disable",
        cli.font_disable,
        mitigations.font_disable,
    );
    log_mitigation(
        &log,
        "--ext-disable",
        cli.ext_disable,
        mitigations.ext_disable,
    );
    log_mitigation(
        &log,
        "--no-dyn-code",
        cli.no_dyn_code,
        mitigations.no_dyn_code,
    );

    let messages = build_messages();
    log.line(format!(
        "messages_chars_total={} (Spanish + long + Unicode corpus, deterministic)",
        total_chars(&messages)
    ));

    let options = NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([WINDOW_WIDTH, WINDOW_HEIGHT])
            .with_min_inner_size([640.0, 480.0])
            .with_title("Spike 1 — egui/eframe Glow"),
        renderer: Renderer::Glow,
        ..Default::default()
    };
    log.line("ui: calling eframe::run_native(renderer=Glow, 1000x700)");

    let app_log = log.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        eframe::run_native(
            "spike-egui-glow",
            options,
            Box::new(move |cc| {
                app_log.line("ui: app creator entered");
                Ok(Box::new(SpikeApp::new(cc, app_log.clone(), messages)))
            }),
        )
    }));

    match result {
        Ok(Ok(())) => log.line("ui: event loop returned; application exited normally"),
        Ok(Err(error)) => {
            log.line(format!("ui: eframe::run_native failed: {error}"));
            std::process::exit(1);
        }
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .map(|text| (*text).to_owned())
                .or_else(|| payload.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "<non-string panic payload>".to_owned());
            log.line(format!("ui: event loop panicked: {message}"));
            std::process::exit(101);
        }
    }
}
