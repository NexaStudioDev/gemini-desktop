use crate::url::is_bidi_control;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CopySafetyReport {
    pub has_escape_sequences: bool,
    pub has_control_chars: bool,
    pub has_bidi_controls: bool,
}

impl CopySafetyReport {
    pub fn is_clean(&self) -> bool {
        !self.has_escape_sequences && !self.has_control_chars && !self.has_bidi_controls
    }
}

pub fn strip_bidi_controls(input: &str) -> String {
    input.chars().filter(|&c| !is_bidi_control(c)).collect()
}

pub fn inspect_terminal_copy(code: &str) -> CopySafetyReport {
    let mut report = CopySafetyReport {
        has_escape_sequences: false,
        has_control_chars: false,
        has_bidi_controls: false,
    };

    let mut chars = code.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{001B}' {
            report.has_escape_sequences = true;
        } else if is_bidi_control(c) {
            report.has_bidi_controls = true;
        } else if c == '\r' {
            if chars.peek() != Some(&'\n') {
                report.has_control_chars = true;
            }
        } else if c != '\n' && c != '\t' && c.is_control() {
            report.has_control_chars = true;
        }
    }

    report
}

/// Elimina secuencias ANSI/OSC, caracteres de control C0/C1/DEL (salvo `\n`,
/// `\r\n` y `\t`) y controles BiDi para copia segura hacia terminales.
pub fn sanitize_terminal_copy(code: &str) -> String {
    let mut out = String::with_capacity(code.len());
    let mut chars = code.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '\u{001B}' {
            match chars.peek() {
                Some('[') => {
                    let _ = chars.next();
                    for c2 in chars.by_ref() {
                        if ('@'..='~').contains(&c2) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    let _ = chars.next();
                    let mut prev_esc = false;
                    for c2 in chars.by_ref() {
                        if c2 == '\u{0007}' || (prev_esc && c2 == '\\') {
                            break;
                        }
                        prev_esc = c2 == '\u{001B}';
                    }
                }
                _ => {}
            }
        } else if is_bidi_control(c) {
            continue;
        } else if c == '\r' {
            if chars.peek() == Some(&'\n') {
                out.push('\r');
            }
        } else if c == '\n' || c == '\t' || !c.is_control() {
            out.push(c);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn sanitizes_csi_osc_bare_cr_and_bidi() {
        let dirty = "\x1b[31mecho\x1b[0m \x1b]52;c;abcd\x07hi\r\n\rmal\u{202E}!\t";
        assert!(!inspect_terminal_copy(dirty).is_clean());
        let clean = sanitize_terminal_copy(dirty);
        assert_eq!(clean, "echo hi\r\nmal!\t");
        assert!(inspect_terminal_copy(&clean).is_clean());
    }

    proptest! {
        #[test]
        fn sanitized_output_is_always_clean(s in ".*") {
            let clean = sanitize_terminal_copy(&s);
            prop_assert!(inspect_terminal_copy(&clean).is_clean());
        }
    }
}
