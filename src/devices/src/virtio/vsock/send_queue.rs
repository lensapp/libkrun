//! A bounded queue of the guest's bytes that a host socket did not take yet.
//!
//! A proxy keeps its host socket non-blocking. When a write takes only part
//! of a packet, the rest waits here, and the proxy polls for `OUT` until the
//! queue drains. Each queue claims its bytes from a budget that the device
//! shares, so the queues of all connections stay within one limit.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

pub(super) struct SendQueue {
    buf: VecDeque<u8>,
    limit: usize,
    /// Bytes this queue may still claim from the shared device budget.
    budget: Arc<AtomicUsize>,
}

#[derive(Debug)]
pub(super) enum EnqueueError {
    Capacity,
    Budget,
    Alloc,
}

impl SendQueue {
    pub(super) fn new(limit: usize, budget: Arc<AtomicUsize>) -> Self {
        SendQueue {
            buf: VecDeque::new(),
            limit,
            budget,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    pub(super) fn remaining(&self) -> usize {
        self.limit - self.buf.len()
    }

    pub(super) fn push(&mut self, data: &[u8]) -> Result<(), EnqueueError> {
        if data.len() > self.remaining() {
            return Err(EnqueueError::Capacity);
        }
        // Claim from the budget before touching the queue, so a failed push
        // never leaks accounting. The claim is a compare-and-swap: subtracting
        // first and rolling back on refusal would transiently wrap the
        // counter, letting a concurrent claim read it as unlimited budget.
        let claimed = self
            .budget
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                (data.len() <= left).then(|| left - data.len())
            })
            .is_ok();
        if !claimed {
            return Err(EnqueueError::Budget);
        }
        if let Err(error) = self.reserve(data.len()) {
            self.budget.fetch_add(data.len(), Ordering::Relaxed);
            return Err(error);
        }
        self.buf.extend(data);
        Ok(())
    }

    fn reserve(&mut self, incoming: usize) -> Result<(), EnqueueError> {
        let required = self.buf.len() + incoming;
        if required > self.buf.capacity() {
            let capacity = required.max(self.buf.capacity() * 2).min(self.limit);
            self.buf
                .try_reserve_exact(capacity - self.buf.len())
                .map_err(|_| EnqueueError::Alloc)?;
        }
        Ok(())
    }

    pub(super) fn front(&self, max: usize) -> &[u8] {
        let (front, _) = self.buf.as_slices();
        &front[..front.len().min(max)]
    }

    pub(super) fn consume(&mut self, count: usize) {
        self.buf.drain(..count);
        self.budget.fetch_add(count, Ordering::Relaxed);
    }

    pub(super) fn clear(&mut self) {
        self.budget.fetch_add(self.buf.len(), Ordering::Relaxed);
        self.buf = VecDeque::new();
    }
}

impl Drop for SendQueue {
    fn drop(&mut self) {
        self.budget.fetch_add(self.buf.len(), Ordering::Relaxed);
    }
}
