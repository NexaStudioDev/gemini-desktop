#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    pub event: Option<String>,
    pub data: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SseError {
    EventTooLarge,
    InvalidUtf8,
}

/// Parser SSE incremental operando sobre bytes crudos para tolerar chunks TCP
/// partidos en mitad de secuencias UTF-8 o de `\r\n`.
#[derive(Debug)]
pub struct SseParser {
    max_event_bytes: usize,
    pending_bytes: Vec<u8>,
    data_lines: Vec<String>,
    event_type: Option<String>,
    current_event_bytes: usize,
}

impl SseParser {
    pub fn new(max_event_bytes: usize) -> Self {
        Self {
            max_event_bytes,
            pending_bytes: Vec::new(),
            data_lines: Vec::new(),
            event_type: None,
            current_event_bytes: 0,
        }
    }

    fn reset(&mut self) {
        self.pending_bytes.clear();
        self.data_lines.clear();
        self.event_type = None;
        self.current_event_bytes = 0;
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<SseEvent>, SseError> {
        if self
            .pending_bytes
            .len()
            .checked_add(chunk.len())
            .is_none_or(|n| n > self.max_event_bytes)
        {
            self.reset();
            return Err(SseError::EventTooLarge);
        }
        self.pending_bytes.extend_from_slice(chunk);

        let mut events = Vec::new();
        while let Some(pos) = self
            .pending_bytes
            .iter()
            .position(|&b| b == b'\n' || b == b'\r')
        {
            let consume = if self.pending_bytes[pos] == b'\r' {
                if pos + 1 == self.pending_bytes.len() {
                    // Esperar al siguiente chunk por si llega '\n'.
                    break;
                }
                if self.pending_bytes[pos + 1] == b'\n' {
                    pos + 2
                } else {
                    pos + 1
                }
            } else {
                pos + 1
            };

            let line_bytes: Vec<u8> = self.pending_bytes[..pos].to_vec();
            self.pending_bytes.drain(..consume);

            if let Some(ev) = self.process_line(&line_bytes)? {
                events.push(ev);
            }
        }

        Ok(events)
    }

    /// Cierra el stream y valida bytes residuales. Un evento sin línea vacía final
    /// no se despacha (se descarta si estaba incompleto tras validar UTF-8).
    pub fn finish(&mut self) -> Result<(), SseError> {
        if !self.pending_bytes.is_empty() {
            let mut tail = std::mem::take(&mut self.pending_bytes);
            if tail.last() == Some(&b'\r') {
                tail.pop();
            }
            let _ = self.process_line(&tail)?;
        }
        self.reset();
        Ok(())
    }

    fn process_line(&mut self, line_bytes: &[u8]) -> Result<Option<SseEvent>, SseError> {
        let line = std::str::from_utf8(line_bytes).map_err(|_| {
            self.reset();
            SseError::InvalidUtf8
        })?;

        if line.is_empty() {
            let event = if !self.data_lines.is_empty() {
                let data = self.data_lines.join("\n");
                let ev_type = self.event_type.take();
                self.data_lines.clear();
                self.current_event_bytes = 0;
                Some(SseEvent {
                    event: ev_type,
                    data,
                })
            } else {
                self.event_type = None;
                self.current_event_bytes = 0;
                None
            };
            return Ok(event);
        }

        if line.starts_with(':') {
            return Ok(None);
        }

        let (field, value) = match line.split_once(':') {
            Some((f, rest)) => (f, rest.strip_prefix(' ').unwrap_or(rest)),
            None => (line, ""),
        };

        match field {
            "data" => {
                let added = value.len().saturating_add(1);
                let next_total = self
                    .current_event_bytes
                    .checked_add(added)
                    .filter(|&n| n <= self.max_event_bytes)
                    .ok_or_else(|| {
                        self.reset();
                        SseError::EventTooLarge
                    })?;
                self.current_event_bytes = next_total;
                self.data_lines.push(value.to_owned());
            }
            "event" => {
                if value.len() > self.max_event_bytes {
                    self.reset();
                    return Err(SseError::EventTooLarge);
                }
                self.event_type = Some(value.to_owned());
            }
            _ => {}
        }

        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reassembles_utf8_and_crlf_split_across_chunks() {
        let mut parser = SseParser::new(1024);
        let payload = "data: hola \u{1F600}\r\ndata: mundo\r\n\r\n".as_bytes();

        let mut events = Vec::new();
        for b in payload {
            events.extend(parser.push(std::slice::from_ref(b)).unwrap());
        }
        parser.finish().unwrap();

        assert_eq!(
            events,
            vec![SseEvent {
                event: None,
                data: "hola \u{1F600}\nmundo".to_owned(),
            }]
        );
    }

    #[test]
    fn enforces_max_event_bytes() {
        let mut parser = SseParser::new(16);
        let res = parser.push(b"data: 0123456789abcdef012345\n\n");
        assert_eq!(res, Err(SseError::EventTooLarge));
    }

    proptest! {
        #[test]
        fn parser_never_panics_on_arbitrary_chunk_bytes(chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..32), 0..16)) {
            let mut parser = SseParser::new(256);
            for chunk in chunks {
                if parser.push(&chunk).is_err() {
                    return Ok(());
                }
            }
            let _ = parser.finish();
        }
    }
}
