//! Spike 1 candidate A: GPUI (Zed's UI framework, native GPU rendering + DirectWrite).
//!
//! Scene: a 1000x700 window with a virtualized 500-message list (Spanish + long
//! + Unicode text), a single-line text input that accepts Spanish IME input
//! through the `EntityInputHandler` protocol, and a simulated streaming toggle
//! (incremental chunks only while active, zero repaint scheduling at rest).
//!
//! Diagnostics go to `spike1-gpui.log` next to the executable (truncated at
//! startup, flushed after every line) because the release build is a Windows
//! GUI-subsystem binary without a console.
//!
//! CLI flags (both Spike 1 candidates accept the same ones):
//!   --font-disable   SetProcessMitigationPolicy(ProcessFontDisablePolicy, DisableNonSystemFonts=1)
//!   --ext-disable    SetProcessMitigationPolicy(ProcessExtensionPointDisablePolicy, 1)
//!   --no-dyn-code    SetProcessMitigationPolicy(ProcessDynamicCodePolicy, ProhibitDynamicCode=1)
//!
//! Build with the shared `spike` profile (never dev) so both candidates use
//! identical compiler settings.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::cell::{Cell, RefCell};
use std::env;
use std::fs::File;
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use gpui::{
    App, Bounds, ClipboardItem, Context, CursorStyle, Element, ElementId, ElementInputHandler,
    Entity, EntityInputHandler, FocusHandle, Focusable, GlobalElementId, KeyBinding, LayoutId,
    MouseButton, MouseDownEvent, MouseMoveEvent, MouseUpEvent, PaintQuad, Pixels, Point,
    ShapedLine, SharedString, Style, TextRun, UTF16Selection, UnderlineStyle, Window, WindowBounds,
    WindowOptions, actions, div, fill, hsla, point, prelude::*, px, relative, rgb, rgba, size,
    uniform_list,
};
use gpui_platform::application;
use unicode_segmentation::UnicodeSegmentation;

const LOG_FILE: &str = "spike1-gpui.log";
const WINDOW_WIDTH: f32 = 1000.0;
const WINDOW_HEIGHT: f32 = 700.0;
const MESSAGE_COUNT: usize = 500;
const ROW_HEIGHT: f32 = 30.0;
const STREAM_INTERVAL_MS: u64 = 50;
const STREAM_TOTAL_CHUNKS: usize = 60;
const PLACEHOLDER: &str = "Escribe aquí (IME español)…";

actions!(
    spike1_gpui_input,
    [
        Backspace,
        Delete,
        Left,
        Right,
        SelectLeft,
        SelectRight,
        SelectAll,
        Home,
        End,
        Paste,
        Cut,
        Copy,
        Quit,
    ]
);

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
                eprintln!("spike-gpui: cannot create {}: {error}", path.display());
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

// ---------------------------------------------------------------------------
// Custom element: counts and logs every real paint (frame) pass
// ---------------------------------------------------------------------------

struct PaintProbe {
    paints: Rc<Cell<u64>>,
    log: Log,
}

impl Element for PaintProbe {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = px(1.0).into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _window: &mut Window,
        _cx: &mut App,
    ) -> Self::PrepaintState {
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        _bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        _prepaint: &mut Self::PrepaintState,
        _window: &mut Window,
        _cx: &mut App,
    ) {
        let n = self.paints.get() + 1;
        self.paints.set(n);
        self.log.line(format!("paint: n={n}"));
    }
}

// ---------------------------------------------------------------------------
// Single-line text input with full Windows IME / UTF-16 handling.
// Ported from gpui 0.3.0 `examples/input.rs` (minus the keystroke debug list).
// ---------------------------------------------------------------------------

struct TextInput {
    focus_handle: FocusHandle,
    content: SharedString,
    placeholder: SharedString,
    selected_range: Range<usize>,
    selection_reversed: bool,
    marked_range: Option<Range<usize>>,
    last_layout: Option<ShapedLine>,
    last_bounds: Option<Bounds<Pixels>>,
    is_selecting: bool,
    log: Log,
}

impl TextInput {
    fn new(cx: &mut Context<Self>, placeholder: SharedString, log: Log) -> Self {
        Self {
            focus_handle: cx.focus_handle(),
            content: "".into(),
            placeholder,
            selected_range: 0..0,
            selection_reversed: false,
            marked_range: None,
            last_layout: None,
            last_bounds: None,
            is_selecting: false,
            log,
        }
    }

    fn left(&mut self, _: &Left, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.previous_boundary(self.cursor_offset()), window, cx);
        } else {
            self.move_to(self.selected_range.start, window, cx)
        }
    }

    fn right(&mut self, _: &Right, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            self.move_to(self.next_boundary(self.selected_range.end), window, cx);
        } else {
            self.move_to(self.selected_range.end, window, cx)
        }
    }

    fn select_left(&mut self, _: &SelectLeft, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.previous_boundary(self.cursor_offset()), window, cx);
    }

    fn select_right(&mut self, _: &SelectRight, window: &mut Window, cx: &mut Context<Self>) {
        self.select_to(self.next_boundary(self.cursor_offset()), window, cx);
    }

    fn select_all(&mut self, _: &SelectAll, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
        self.select_to(self.content.len(), window, cx)
    }

    fn home(&mut self, _: &Home, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(0, window, cx);
    }

    fn end(&mut self, _: &End, window: &mut Window, cx: &mut Context<Self>) {
        self.move_to(self.content.len(), window, cx);
    }

    fn backspace(&mut self, _: &Backspace, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let prev = self.previous_boundary(self.cursor_offset());
            if self.cursor_offset() == prev {
                window.play_system_bell();
                return;
            }
            self.select_to(prev, window, cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn delete(&mut self, _: &Delete, window: &mut Window, cx: &mut Context<Self>) {
        if self.selected_range.is_empty() {
            let next = self.next_boundary(self.cursor_offset());
            if self.cursor_offset() == next {
                window.play_system_bell();
                return;
            }
            self.select_to(next, window, cx)
        }
        self.replace_text_in_range(None, "", window, cx)
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.is_selecting = true;
        window.request_virtual_keyboard();

        if event.modifiers.shift {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        } else {
            self.move_to(self.index_for_mouse_position(event.position), window, cx)
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _window: &mut Window, _cx: &mut Context<Self>) {
        self.is_selecting = false;
    }

    fn on_mouse_move(
        &mut self,
        event: &MouseMoveEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.is_selecting {
            self.select_to(self.index_for_mouse_position(event.position), window, cx);
        }
    }

    fn paste(&mut self, _: &Paste, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) {
            self.replace_text_in_range(None, &text.replace('\n', " "), window, cx);
        }
    }

    fn copy(&mut self, _: &Copy, _: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
        }
    }

    fn cut(&mut self, _: &Cut, window: &mut Window, cx: &mut Context<Self>) {
        if !self.selected_range.is_empty() {
            cx.write_to_clipboard(ClipboardItem::new_string(
                self.content[self.selected_range.clone()].to_string(),
            ));
            self.replace_text_in_range(None, "", window, cx)
        }
    }

    fn move_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        self.selected_range = offset..offset;
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify()
    }

    fn cursor_offset(&self) -> usize {
        if self.selection_reversed {
            self.selected_range.start
        } else {
            self.selected_range.end
        }
    }

    fn index_for_mouse_position(&self, position: Point<Pixels>) -> usize {
        if self.content.is_empty() {
            return 0;
        }

        let (Some(bounds), Some(line)) = (self.last_bounds.as_ref(), self.last_layout.as_ref())
        else {
            return 0;
        };
        if position.y < bounds.top() {
            return 0;
        }
        if position.y > bounds.bottom() {
            return self.content.len();
        }
        line.closest_index_for_x(position.x - bounds.left())
    }

    fn select_to(&mut self, offset: usize, window: &Window, cx: &mut Context<Self>) {
        if self.selection_reversed {
            self.selected_range.start = offset
        } else {
            self.selected_range.end = offset
        };
        if self.selected_range.end < self.selected_range.start {
            self.selection_reversed = !self.selection_reversed;
            self.selected_range = self.selected_range.end..self.selected_range.start;
        }
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify()
    }

    fn offset_from_utf16(&self, offset: usize) -> usize {
        let mut utf8_offset = 0;
        let mut utf16_count = 0;

        for ch in self.content.chars() {
            if utf16_count >= offset {
                break;
            }
            utf16_count += ch.len_utf16();
            utf8_offset += ch.len_utf8();
        }

        utf8_offset
    }

    fn offset_to_utf16(&self, offset: usize) -> usize {
        let mut utf16_offset = 0;
        let mut utf8_count = 0;

        for ch in self.content.chars() {
            if utf8_count >= offset {
                break;
            }
            utf8_count += ch.len_utf8();
            utf16_offset += ch.len_utf16();
        }

        utf16_offset
    }

    fn range_to_utf16(&self, range: &Range<usize>) -> Range<usize> {
        self.offset_to_utf16(range.start)..self.offset_to_utf16(range.end)
    }

    fn range_from_utf16(&self, range_utf16: &Range<usize>) -> Range<usize> {
        self.offset_from_utf16(range_utf16.start)..self.offset_from_utf16(range_utf16.end)
    }

    fn previous_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .rev()
            .find_map(|(idx, _)| (idx < offset).then_some(idx))
            .unwrap_or(0)
    }

    fn next_boundary(&self, offset: usize) -> usize {
        self.content
            .grapheme_indices(true)
            .find_map(|(idx, _)| (idx > offset).then_some(idx))
            .unwrap_or(self.content.len())
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range_utf16: Range<usize>,
        actual_range: &mut Option<Range<usize>>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let range = self.range_from_utf16(&range_utf16);
        actual_range.replace(self.range_to_utf16(&range));
        Some(self.content[range].to_string())
    }

    fn selected_text_range(
        &mut self,
        _ignore_disabled_input: bool,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        Some(UTF16Selection {
            range: self.range_to_utf16(&self.selected_range),
            reversed: self.selection_reversed,
        })
    }

    fn set_selected_text_range(
        &mut self,
        range_utf16: Range<usize>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.selected_range = self.range_from_utf16(&range_utf16);
        self.selection_reversed = false;
        window.notify_text_selection_changed(&self.focus_handle);
        cx.notify();
    }

    fn text_length_utf16(
        &mut self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        Some(self.content.encode_utf16().count())
    }

    fn marked_text_range(
        &self,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Range<usize>> {
        self.marked_range
            .as_ref()
            .map(|range| self.range_to_utf16(range))
    }

    fn unmark_text(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.log.line("input: ime_unmark");
        self.marked_range = None;
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        self.selected_range = range.start + new_text.len()..range.start + new_text.len();
        self.selection_reversed = false;
        self.marked_range.take();
        window.notify_text_input_changed(&self.focus_handle);
        self.log.line(format!(
            "input: replace_text range_utf8={range:?} inserted_chars={} content_chars={}",
            new_text.chars().count(),
            self.content.chars().count()
        ));
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range_utf16: Option<Range<usize>>,
        new_text: &str,
        new_selected_range_utf16: Option<Range<usize>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let range = range_utf16
            .as_ref()
            .map(|range_utf16| self.range_from_utf16(range_utf16))
            .or(self.marked_range.clone())
            .unwrap_or(self.selected_range.clone());

        self.content =
            (self.content[0..range.start].to_owned() + new_text + &self.content[range.end..])
                .into();
        if !new_text.is_empty() {
            self.marked_range = Some(range.start..range.start + new_text.len());
        } else {
            self.marked_range = None;
        }
        let insertion_start_utf16 = self.offset_to_utf16(range.start);
        let inserted_length_utf16 = new_text.encode_utf16().count();
        self.selected_range = new_selected_range_utf16
            .map(|selected| {
                self.range_from_utf16(
                    &(insertion_start_utf16 + selected.start.min(inserted_length_utf16)
                        ..insertion_start_utf16 + selected.end.min(inserted_length_utf16)),
                )
            })
            .unwrap_or_else(|| range.start + new_text.len()..range.start + new_text.len());
        self.selection_reversed = false;

        self.log.line(format!(
            "input: ime_mark range_utf8={range:?} new_chars={} content_chars={}",
            new_text.chars().count(),
            self.content.chars().count()
        ));
        window.notify_text_input_changed(&self.focus_handle);
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let last_layout = self.last_layout.as_ref()?;
        if last_layout.text != self.content {
            return None;
        }
        let range = self.range_from_utf16(&range_utf16);
        Some(Bounds::from_corners(
            point(
                bounds.left() + last_layout.x_for_index(range.start),
                bounds.top(),
            ),
            point(
                bounds.left() + last_layout.x_for_index(range.end),
                bounds.bottom(),
            ),
        ))
    }

    fn selection_bounds_for_range(
        &mut self,
        range_utf16: Range<usize>,
        bounds: Bounds<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Bounds<Pixels>> {
        self.bounds_for_range(range_utf16, bounds, window, cx)
            .into_iter()
            .collect()
    }

    fn character_index_for_point(
        &mut self,
        point: gpui::Point<Pixels>,
        _window: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        let line_point = self.last_bounds?.localize(&point)?;
        let last_layout = self.last_layout.as_ref()?;

        if last_layout.text != self.content {
            return None;
        }
        let utf8_index = last_layout.closest_index_for_x(line_point.x);
        Some(self.offset_to_utf16(utf8_index))
    }
}

struct TextElement {
    input: Entity<TextInput>,
}

struct PrepaintState {
    line: Option<ShapedLine>,
    cursor: Option<PaintQuad>,
    selection: Option<PaintQuad>,
}

impl Element for TextElement {
    type RequestLayoutState = ();
    type PrepaintState = PrepaintState;

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static core::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        window: &mut Window,
        cx: &mut App,
    ) -> (LayoutId, Self::RequestLayoutState) {
        let mut style = Style::default();
        style.size.width = relative(1.0).into();
        style.size.height = window.line_height().into();
        (window.request_layout(style, [], cx), ())
    }

    fn prepaint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        window: &mut Window,
        cx: &mut App,
    ) -> Self::PrepaintState {
        let input = self.input.read(cx);
        let content = input.content.clone();
        let selected_range = input.selected_range.clone();
        let cursor = input.cursor_offset();
        let style = window.text_style();

        let (display_text, text_color) = if content.is_empty() {
            (input.placeholder.clone(), hsla(0., 0., 0.2, 0.55))
        } else {
            (content, style.color)
        };

        let run = TextRun {
            len: display_text.len(),
            font: style.font(),
            color: text_color,
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let runs = if let Some(marked_range) = input.marked_range.as_ref() {
            vec![
                TextRun {
                    len: marked_range.start,
                    ..run.clone()
                },
                TextRun {
                    len: marked_range.end - marked_range.start,
                    underline: Some(UnderlineStyle {
                        color: Some(run.color),
                        thickness: px(1.0),
                        wavy: false,
                    }),
                    ..run.clone()
                },
                TextRun {
                    len: display_text.len() - marked_range.end,
                    ..run
                },
            ]
            .into_iter()
            .filter(|run| run.len > 0)
            .collect()
        } else {
            vec![run]
        };

        let font_size = style.font_size.to_pixels(window.rem_size());
        let line = window
            .text_system()
            .shape_line(display_text, font_size, &runs, None);

        let cursor_pos = line.x_for_index(cursor);
        let (selection, cursor) = if selected_range.is_empty() {
            (
                None,
                Some(fill(
                    Bounds::new(
                        point(bounds.left() + cursor_pos, bounds.top()),
                        size(px(2.), bounds.bottom() - bounds.top()),
                    ),
                    rgb(0x2563eb),
                )),
            )
        } else {
            (
                Some(fill(
                    Bounds::from_corners(
                        point(
                            bounds.left() + line.x_for_index(selected_range.start),
                            bounds.top(),
                        ),
                        point(
                            bounds.left() + line.x_for_index(selected_range.end),
                            bounds.bottom(),
                        ),
                    ),
                    rgba(0x3b82f666),
                )),
                None,
            )
        };
        PrepaintState {
            line: Some(line),
            cursor,
            selection,
        }
    }

    fn paint(
        &mut self,
        _id: Option<&GlobalElementId>,
        _inspector_id: Option<&gpui::InspectorElementId>,
        bounds: Bounds<Pixels>,
        _request_layout: &mut Self::RequestLayoutState,
        prepaint: &mut Self::PrepaintState,
        window: &mut Window,
        cx: &mut App,
    ) {
        let focus_handle = self.input.read(cx).focus_handle.clone();
        window.handle_input(
            &focus_handle,
            ElementInputHandler::new(bounds, self.input.clone()),
            cx,
        );
        if let Some(selection) = prepaint.selection.take() {
            window.paint_quad(selection)
        }
        let line = prepaint.line.take().unwrap();
        line.paint(
            bounds.origin,
            window.line_height(),
            gpui::TextAlign::Left,
            None,
            window,
            cx,
        )
        .unwrap();

        if focus_handle.is_focused(window)
            && let Some(cursor) = prepaint.cursor.take()
        {
            window.paint_quad(cursor);
        }

        self.input.update(cx, |input, _cx| {
            input.last_layout = Some(line);
            input.last_bounds = Some(bounds);
        });
    }
}

impl Render for TextInput {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex()
            .flex_1()
            .min_w_0()
            .key_context("TextInput")
            .track_focus(&self.focus_handle(cx))
            .cursor(CursorStyle::IBeam)
            .on_action(cx.listener(Self::backspace))
            .on_action(cx.listener(Self::delete))
            .on_action(cx.listener(Self::left))
            .on_action(cx.listener(Self::right))
            .on_action(cx.listener(Self::select_left))
            .on_action(cx.listener(Self::select_right))
            .on_action(cx.listener(Self::select_all))
            .on_action(cx.listener(Self::home))
            .on_action(cx.listener(Self::end))
            .on_action(cx.listener(Self::paste))
            .on_action(cx.listener(Self::cut))
            .on_action(cx.listener(Self::copy))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .bg(rgb(0x0b1220))
            .rounded_md()
            .border_1()
            .border_color(rgb(0x4b5563))
            .line_height(px(24.))
            .text_size(px(16.))
            .child(
                div()
                    .h(px(24. + 4. * 2.))
                    .w_full()
                    .p(px(4.))
                    .child(TextElement { input: cx.entity() }),
            )
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

// ---------------------------------------------------------------------------
// Root view: header, input + stream toggle, virtualized list, status bar
// ---------------------------------------------------------------------------

struct SpikeView {
    log: Log,
    messages: Vec<String>,
    text_input: Entity<TextInput>,
    focus_handle: FocusHandle,
    streaming: bool,
    chunks_sent: usize,
    stream_runs: u64,
    stream_task: Option<gpui::Task<()>>,
    render_count: u64,
    paint_frames: Rc<Cell<u64>>,
}

impl Focusable for SpikeView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus_handle.clone()
    }
}

impl SpikeView {
    fn append_stream_chunk(&mut self, run: u64, chunk_no: usize) {
        const STREAM_BODY: &str =
            "Fragmento incremental en español con Unicode: ñ á é í ó ú ü, 漢字, 🙂 — ";
        if let Some(last) = self.messages.last_mut() {
            last.push_str(STREAM_BODY);
            last.push_str(&format!(
                "[run {run} chunk {chunk_no:02}/{STREAM_TOTAL_CHUNKS}] "
            ));
        }
        self.log.line(format!(
            "stream: chunk run={run} chunk={chunk_no}/{STREAM_TOTAL_CHUNKS} chunks_sent={} last_message_chars={}",
            self.chunks_sent,
            self.messages.last().map(|m| m.chars().count()).unwrap_or(0)
        ));
    }

    fn on_toggle_stream(
        &mut self,
        _event: &gpui::ClickEvent,
        _window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.streaming {
            self.streaming = false;
            self.stream_task = None;
            self.log.line(format!(
                "stream: stop requested run={} chunks_sent={} streaming=false (task dropped, no further repaint at rest)",
                self.stream_runs, self.chunks_sent
            ));
            cx.notify();
            return;
        }

        self.streaming = true;
        self.chunks_sent = 0;
        self.stream_runs += 1;
        let run = self.stream_runs;
        self.messages
            .push(format!("Asistente (streaming run {run}): "));
        self.log.line(format!(
            "stream: start run={run} interval_ms={STREAM_INTERVAL_MS} total_chunks={STREAM_TOTAL_CHUNKS} messages={} (appended assistant slot)",
            self.messages.len()
        ));
        cx.notify();

        let task_log = self.log.clone();
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(STREAM_INTERVAL_MS))
                    .await;
                let step = this.update(cx, |view, cx| {
                    if !view.streaming {
                        return false;
                    }
                    view.chunks_sent += 1;
                    view.append_stream_chunk(run, view.chunks_sent);
                    if view.chunks_sent >= STREAM_TOTAL_CHUNKS {
                        view.streaming = false;
                        view.log.line(format!(
                            "stream: completed run={run} chunks_sent={} streaming=false (timer loop exits, no repaint scheduled)",
                            view.chunks_sent
                        ));
                    }
                    cx.notify();
                    view.streaming
                });
                match step {
                    Ok(true) => {}
                    Ok(false) => break,
                    Err(error) => {
                        task_log.line(format!("stream: task error run={run}: {error}"));
                        break;
                    }
                }
            }
        });
        self.stream_task = Some(task);
    }
}

impl Render for SpikeView {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.render_count += 1;
        let render_n = self.render_count;
        let paints = self.paint_frames.get();
        let streaming = self.streaming;
        let chunks_sent = self.chunks_sent;
        self.log.line(format!(
            "render: n={render_n} streaming={streaming} chunks_sent={chunks_sent} messages={} paints={paints}",
            self.messages.len()
        ));

        let toggle_label = if streaming {
            "Detener streaming"
        } else {
            "Iniciar streaming"
        };
        let toggle_bg = if streaming {
            rgb(0xb91c1c)
        } else {
            rgb(0x2563eb)
        };

        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(rgb(0x0b1220))
            .text_color(rgb(0xe5e7eb))
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .w_full()
                    .px_3()
                    .py_2()
                    .bg(rgb(0x111827))
                    .border_b_1()
                    .border_color(rgb(0x374151))
                    .child(
                        div()
                            .text_lg()
                            .font_weight(gpui::FontWeight::BOLD)
                            .child("Spike 1 · gpui (ventana 1000×700)"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(rgb(0x9ca3af))
                            .child(format!(
                                "{} mensajes · paints={paints}",
                                MESSAGE_COUNT
                            )),
                    ),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .gap_2()
                    .w_full()
                    .px_3()
                    .py_2()
                    .child(self.text_input.clone())
                    .child(
                        div()
                            .id("toggle-stream")
                            .flex_none()
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(toggle_bg)
                            .text_color(gpui::white())
                            .on_click(cx.listener(Self::on_toggle_stream))
                            .child(toggle_label),
                    ),
            )
            .child(
                uniform_list(
                    "messages",
                    self.messages.len(),
                    cx.processor(|this, range: Range<usize>, _window, _cx| {
                        let mut items = Vec::with_capacity(range.len());
                        for ix in range {
                            let text = this.messages[ix].clone();
                            items.push(
                                div()
                                    .id(ix)
                                    .h(px(ROW_HEIGHT))
                                    .w_full()
                                    .flex()
                                    .flex_row()
                                    .items_center()
                                    .px_3()
                                    .truncate()
                                    .whitespace_nowrap()
                                    .text_sm()
                                    .text_color(rgb(0xd1d5db))
                                    .border_b_1()
                                    .border_color(rgb(0x1f2937))
                                    .child(text),
                            );
                        }
                        items
                    }),
                )
                .flex_1()
                .min_h_0()
                .w_full(),
            )
            .child(
                div()
                    .flex()
                    .flex_row()
                    .items_center()
                    .justify_between()
                    .w_full()
                    .px_3()
                    .py_2()
                    .bg(rgb(0x111827))
                    .border_t_1()
                    .border_color(rgb(0x374151))
                    .text_sm()
                    .text_color(rgb(0x9ca3af))
                    .child(format!(
                        "streaming={streaming} · chunks={chunks_sent}/{STREAM_TOTAL_CHUNKS} · runs={} · intervalo={STREAM_INTERVAL_MS} ms",
                        self.stream_runs
                    ))
                    .child(format!(
                        "renders={render_n} · paints={paints} · filas virtualizadas={}",
                        self.messages.len()
                    )),
            )
            .child(PaintProbe {
                paints: self.paint_frames.clone(),
                log: self.log.clone(),
            })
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
    let exe = env::current_exe().unwrap_or_else(|_| PathBuf::from("spike-gpui.exe"));
    let dir = exe
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    let log = Log::new(dir.join(LOG_FILE));

    let unix_seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    log.line("=== Spike 1: candidate gpui (gpui 0.3.0 + gpui_platform 0.3.0, Windows) ===");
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
    log.line("ui=gpui 0.3.0 / gpui_platform 0.3.0 (backend nativo de Windows, texto DirectWrite)");
    log.line(format!(
        "stream_config=interval_ms:{STREAM_INTERVAL_MS} total_chunks:{STREAM_TOTAL_CHUNKS} (timer only while streaming; nothing scheduled at rest)"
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
    log.line("ui: calling gpui_platform::application().with_quit_mode(LastWindowClosed).run(...)");

    let log_for_run = log.clone();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        application()
            .with_quit_mode(gpui::QuitMode::LastWindowClosed)
            .run(move |cx: &mut App| {
                log_for_run.line("ui: application closure entered; binding keys");
                cx.bind_keys([
                    KeyBinding::new("backspace", Backspace, None),
                    KeyBinding::new("delete", Delete, None),
                    KeyBinding::new("left", Left, None),
                    KeyBinding::new("right", Right, None),
                    KeyBinding::new("shift-left", SelectLeft, None),
                    KeyBinding::new("shift-right", SelectRight, None),
                    KeyBinding::new("secondary-a", SelectAll, None),
                    KeyBinding::new("secondary-v", Paste, None),
                    KeyBinding::new("secondary-c", Copy, None),
                    KeyBinding::new("secondary-x", Cut, None),
                    KeyBinding::new("home", Home, None),
                    KeyBinding::new("end", End, None),
                    KeyBinding::new("secondary-q", Quit, None),
                ]);
                cx.on_action(|_: &Quit, cx| {
                    cx.quit();
                });

                let bounds = Bounds::centered(None, size(px(WINDOW_WIDTH), px(WINDOW_HEIGHT)), cx);
                let log_for_window = log_for_run.clone();
                let opening = cx.open_window(
                    WindowOptions {
                        window_bounds: Some(WindowBounds::Windowed(bounds)),
                        window_min_size: Some(size(px(640.0), px(480.0))),
                        titlebar: Some(gpui::TitlebarOptions {
                            title: Some("Spike 1 — gpui".into()),
                            ..Default::default()
                        }),
                        ..Default::default()
                    },
                    move |_window, cx| {
                        let view_log = log_for_window.clone();
                        let input_log = log_for_window.clone();
                        cx.new(move |cx| {
                            let text_input = cx.new(|cx| {
                                TextInput::new(cx, SharedString::from(PLACEHOLDER), input_log)
                            });
                            SpikeView {
                                log: view_log,
                                messages,
                                text_input,
                                focus_handle: cx.focus_handle(),
                                streaming: false,
                                chunks_sent: 0,
                                stream_runs: 0,
                                stream_task: None,
                                render_count: 0,
                                paint_frames: Rc::new(Cell::new(0)),
                            }
                        })
                    },
                );
                log_for_run.line("ui: open_window requested");

                let log_for_focus = log_for_run.clone();
                cx.spawn(async move |cx| match opening.await {
                    Ok(window) => {
                        log_for_focus.line("ui: window opened");
                        let focus_result = cx.update(|cx| {
                            window.update(cx, |view, window, cx| {
                                window.focus(&view.text_input.focus_handle(cx), cx);
                                cx.activate(true);
                            })
                        });
                        match focus_result {
                            Ok(()) => log_for_focus.line(
                                "ui: window activated; text input focus requested (IME listo)",
                            ),
                            Err(error) => {
                                log_for_focus.line(format!("ui: focus/activate failed: {error}"))
                            }
                        }
                    }
                    Err(error) => {
                        log_for_focus.line(format!("ui: open_window failed: {error}"));
                        cx.update(|cx| {
                            cx.quit();
                        });
                    }
                })
                .detach();
            });
    }));

    match result {
        Ok(()) => log.line("ui: event loop returned; application exited normally"),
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
