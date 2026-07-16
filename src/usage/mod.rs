pub mod anthropic;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Usage {
    pub provider: String,
    pub model: Option<String>,
    pub tokens_in: Option<u64>,
    pub tokens_out: Option<u64>,
    pub cache_creation: Option<u64>,
    pub cache_read: Option<u64>,
}

/// Reads token usage off a response stream. One implementation per format.
pub trait UsageParser: Send {
    fn feed(&mut self, chunk: &[u8]);
    fn usage(&self) -> Option<Usage>;
}

const BUFFER_CAP: usize = 16 * 1024 * 1024;

/// Shared helper: append to a bounded buffer (drops overflow, never panics).
pub(crate) fn push_bounded(buf: &mut Vec<u8>, chunk: &[u8]) {
    if buf.len() + chunk.len() > BUFFER_CAP {
        let room = BUFFER_CAP.saturating_sub(buf.len());
        buf.extend_from_slice(&chunk[..room.min(chunk.len())]);
    } else {
        buf.extend_from_slice(chunk);
    }
}
