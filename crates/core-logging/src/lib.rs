#![forbid(unsafe_code)]

use std::collections::VecDeque;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogPathScope {
    LocalAppData,
    PortableDir,
    UserHome,
    System32,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Win32Api {
    OpenClipboard,
    CreateNamedPipeW,
    CryptProtectData,
    CryptUnprotectData,
    OcrEngine,
    SetProcessMitigationPolicy,
    VirtualLock,
    WerSetFlags,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetHostClass {
    GeminiApi,
    Updater,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageOp {
    Open,
    Checkpoint,
    Migrate,
    Vacuum,
    Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateSigResult {
    Valid,
    InvalidSignature,
    WeakKey,
    RollbackRejected,
    Expired,
    ClockBehindIssuedAt,
}

/// Taxonomía cerrada sin campos `&str` / `String` libres para evitar fugas
/// accidentales de prompts, respuestas, URLs con parámetros o credenciales.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEvent {
    NetRequest {
        host_class: NetHostClass,
        http_status: Option<u16>,
        latency_ms: u32,
    },
    StorageError {
        op: StorageOp,
        sqlite_err_code: i32,
        extended_err_code: i32,
    },
    Win32Error {
        api: Win32Api,
        win32_err: u32,
        scope: LogPathScope,
    },
    UpdaterCheck {
        sig_result: UpdateSigResult,
        rollback_triggered: bool,
    },
    MitigationSkipped {
        mitigation_id: u8,
        win32_err: u32,
    },
}

/// Buffer circular acotado en memoria. En modo efímero descarta todo evento
/// para no retener marcas temporales ni metadatos de actividad.
#[derive(Debug)]
pub struct LogRingBuffer {
    capacity: usize,
    entries: VecDeque<LogEvent>,
}

impl LogRingBuffer {
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            entries: VecDeque::with_capacity(capacity),
        }
    }

    pub fn record(&mut self, event: LogEvent, ephemeral: bool) {
        if ephemeral || self.capacity == 0 {
            return;
        }
        if self.entries.len() == self.capacity {
            self.entries.pop_front();
        }
        self.entries.push_back(event);
    }

    pub fn snapshot(&self) -> Vec<LogEvent> {
        self.entries.iter().copied().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// Emite el evento hacia `tracing` respetando la exclusión en modo efímero.
pub fn emit_event(event: LogEvent, ephemeral: bool) {
    if ephemeral {
        return;
    }
    match event {
        LogEvent::NetRequest {
            host_class,
            http_status,
            latency_ms,
        } => {
            tracing::info!(
                host_class = ?host_class,
                http_status = ?http_status,
                latency_ms,
                "net_request"
            );
        }
        LogEvent::StorageError {
            op,
            sqlite_err_code,
            extended_err_code,
        } => {
            tracing::warn!(
                op = ?op,
                sqlite_err_code,
                extended_err_code,
                "storage_error"
            );
        }
        LogEvent::Win32Error {
            api,
            win32_err,
            scope,
        } => {
            tracing::warn!(
                api = ?api,
                win32_err,
                scope = ?scope,
                "win32_op_failed"
            );
        }
        LogEvent::UpdaterCheck {
            sig_result,
            rollback_triggered,
        } => {
            tracing::info!(
                sig_result = ?sig_result,
                rollback_triggered,
                "updater_check"
            );
        }
        LogEvent::MitigationSkipped {
            mitigation_id,
            win32_err,
        } => {
            tracing::warn!(mitigation_id, win32_err, "mitigation_skipped");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ring_buffer_evicts_oldest_when_full() {
        let mut buf = LogRingBuffer::new(2);
        let e1 = LogEvent::MitigationSkipped {
            mitigation_id: 1,
            win32_err: 50,
        };
        let e2 = LogEvent::MitigationSkipped {
            mitigation_id: 2,
            win32_err: 87,
        };
        let e3 = LogEvent::MitigationSkipped {
            mitigation_id: 3,
            win32_err: 5,
        };

        buf.record(e1, false);
        buf.record(e2, false);
        buf.record(e3, false);

        assert_eq!(buf.snapshot(), vec![e2, e3]);
    }

    #[test]
    fn ephemeral_mode_records_nothing() {
        let mut buf = LogRingBuffer::new(4);
        buf.record(
            LogEvent::Win32Error {
                api: Win32Api::VirtualLock,
                win32_err: 1453,
                scope: LogPathScope::Unknown,
            },
            true,
        );
        assert!(buf.is_empty());
    }

    #[test]
    fn zero_capacity_buffer_is_noop() {
        let mut buf = LogRingBuffer::new(0);
        buf.record(
            LogEvent::UpdaterCheck {
                sig_result: UpdateSigResult::Valid,
                rollback_triggered: false,
            },
            false,
        );
        assert!(buf.is_empty());
    }
}
