use crate::usage::{Usage, UsageParser};
use bytes::Bytes;
use futures::Stream;

const RESPONSE_CAP: usize = 128 * 1024 * 1024; // decompression-bomb guard

/// Wraps an upstream byte stream: each chunk is yielded to the client immediately
/// AND fed to the usage parser. `on_ready` fires exactly once — at normal end,
/// or on Drop if the client disconnects early — so early tokens are never lost.
pub fn relay<S, F>(
    upstream: S,
    parser: Box<dyn UsageParser>,
    on_ready: F,
) -> impl Stream<Item = reqwest::Result<Bytes>>
where
    S: Stream<Item = reqwest::Result<Bytes>> + Send + 'static,
    F: FnOnce(Option<Usage>) + Send + 'static,
{
    let state = TeeState {
        parser,
        on_ready: Some(Box::new(on_ready)),
        total: 0,
    };
    futures::stream::unfold((Box::pin(upstream), state), |(mut up, mut st)| async move {
        use futures::StreamExt;
        match up.next().await {
            Some(Ok(chunk)) => {
                if st.total + chunk.len() <= RESPONSE_CAP {
                    st.parser.feed(&chunk);
                    st.total += chunk.len();
                }
                Some((Ok(chunk), (up, st)))
            }
            Some(Err(e)) => Some((Err(e), (up, st))),
            None => {
                st.fire();
                None
            }
        }
    })
}

struct TeeState {
    parser: Box<dyn UsageParser>,
    on_ready: Option<Box<dyn FnOnce(Option<Usage>) + Send>>,
    total: usize,
}

impl TeeState {
    fn fire(&mut self) {
        if let Some(cb) = self.on_ready.take() {
            cb(self.parser.usage());
        }
    }
}

impl Drop for TeeState {
    fn drop(&mut self) {
        self.fire(); // deliver even on early client disconnect
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::usage::{Usage, UsageParser};
    use bytes::Bytes;
    use futures::{stream, StreamExt};
    use std::sync::{Arc, Mutex};

    struct CountingParser {
        seen: usize,
    }
    impl UsageParser for CountingParser {
        fn feed(&mut self, chunk: &[u8]) {
            self.seen += chunk.len();
        }
        fn usage(&self) -> Option<Usage> {
            if self.seen > 0 {
                Some(Usage {
                    provider: "t".into(),
                    tokens_in: Some(self.seen as u64),
                    ..Default::default()
                })
            } else {
                None
            }
        }
    }

    #[tokio::test]
    async fn passes_chunks_through_and_reports_once() {
        let got: Arc<Mutex<Option<Option<Usage>>>> = Arc::new(Mutex::new(None));
        let g = got.clone();
        let upstream = stream::iter(vec![
            Ok(Bytes::from_static(b"ab")),
            Ok(Bytes::from_static(b"cd")),
        ]);
        let teed = relay(upstream, Box::new(CountingParser { seen: 0 }), move |u| {
            *g.lock().unwrap() = Some(u);
        });
        let mut out = Vec::new();
        let mut s = Box::pin(teed);
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c.unwrap());
        }
        drop(s);
        assert_eq!(out, b"abcd");
        let reported = got.lock().unwrap().clone().unwrap();
        assert_eq!(reported.unwrap().tokens_in, Some(4));
    }
}
