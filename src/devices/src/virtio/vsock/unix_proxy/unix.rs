use std::fs;
use std::num::Wrapping;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::io::{AsRawFd, RawFd};
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, OFlag, fcntl};
use nix::sys::socket::{
    AddressFamily, Backlog, MsgFlags, Shutdown, SockFlag, SockType, UnixAddr, accept, bind,
    connect, listen, recv, send, shutdown, socket,
};

use super::super::muxer::{MuxerRx, push_packet};
use super::super::packet::VsockPacket;
use super::super::proxy::{
    NewProxyType, ProxyError, ProxyRemoval, ProxyStatus, ProxyUpdate, RecvPkt,
};
use utils::epoll::EventSet;

pub type PlatformHandle = OwnedFd;

pub(crate) fn create_socket(id: u64) -> Result<PlatformHandle, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;

    // macOS forces us to do this here instead of just using SockFlag::SOCK_NONBLOCK above.
    set_nonblocking(&fd, id);

    #[cfg(target_os = "macos")]
    set_nosigpipe(&fd);

    Ok(fd)
}

/// Makes a socket non-blocking: the device thread must never wait on it.
fn set_nonblocking(fd: &OwnedFd, id: u64) {
    match fcntl(fd, FcntlArg::F_GETFL) {
        Ok(flags) => match OFlag::from_bits(flags) {
            Some(flags) => {
                if let Err(e) = fcntl(fd, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)) {
                    warn!("error switching to non-blocking: id={id}, err={e}");
                }
            }
            None => error!("invalid fd flags id={id}"),
        },
        Err(e) => error!("couldn't obtain fd flags id={id}, err={e}"),
    };
}

#[cfg(target_os = "macos")]
fn set_nosigpipe(fd: &OwnedFd) {
    // nix doesn't provide an abstraction for SO_NOSIGPIPE, fall back to libc.
    let option_value: libc::c_int = 1;
    unsafe {
        libc::setsockopt(
            fd.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            &option_value as *const _ as *const libc::c_void,
            std::mem::size_of_val(&option_value) as libc::socklen_t,
        )
    };
}

pub(crate) fn switch_to_connected(proxy: &mut super::UnixProxy) {
    // The socket stays non-blocking: this thread serves every device, so a
    // send must never wait for a host peer that does not read.
    proxy.status = ProxyStatus::Connected;
}

pub(crate) fn recv_to_pkt(
    proxy: &super::UnixProxy,
    pkt: &mut VsockPacket,
) -> std::io::Result<RecvPkt> {
    if let Some(buf) = pkt.buf_mut() {
        let peer_credit = proxy.peer_avail_credit();
        let max_len = std::cmp::min(buf.len(), peer_credit);

        debug!(
            "recv_to_pkt: peer_avail_credit={}, buf.len={}, max_len={}",
            proxy.peer_avail_credit(),
            buf.len(),
            max_len
        );

        if max_len == 0 {
            return Ok(RecvPkt::WaitForCredit);
        }

        match recv(
            proxy.fd.as_raw_fd(),
            &mut buf[..max_len],
            MsgFlags::MSG_DONTWAIT,
        ) {
            Ok(cnt) => {
                debug!("recv cnt={cnt}");
                if cnt > 0 {
                    debug!("recv rx_cnt={}", proxy.rx_cnt);
                    Ok(RecvPkt::Read(cnt))
                } else {
                    Ok(RecvPkt::Close)
                }
            }
            Err(Errno::EAGAIN | Errno::EINTR) => Ok(RecvPkt::Error),
            Err(e) => Err(e.into()),
        }
    } else {
        debug!("recv_pkt: pkt without buf");
        Ok(RecvPkt::BadBuffer)
    }
}

pub(crate) fn do_connect(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    let addr = UnixAddr::new(&proxy.path).unwrap();

    match connect(proxy.fd.as_raw_fd(), &addr) {
        Ok(()) => {
            debug!("connect: Connected");
            switch_to_connected(proxy);
        }
        Err(nix::errno::Errno::EINPROGRESS) => {
            debug!("connect: Connecting");
            proxy.status = ProxyStatus::Connecting;
        }
        Err(e) => {
            debug!("Error connecting: {e}");
        }
    }

    if proxy.status == ProxyStatus::Connecting {
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN | EventSet::OUT));
    } else {
        if proxy.status == ProxyStatus::Connected {
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN));
            proxy.push_op_response();
        }
    }
    update
}

pub(crate) fn confirm_connect(
    proxy: &mut super::UnixProxy,
    pkt: &VsockPacket,
) -> Option<ProxyUpdate> {
    debug!(
        "confirm_connect: local_port={} peer_port={}, src_port={}, dst_port={}",
        pkt.dst_port(),
        pkt.src_port(),
        proxy.local_port,
        proxy.peer_port,
    );

    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    proxy.local_port = pkt.dst_port();
    proxy.peer_port = pkt.src_port();

    // This response goes to the connection.
    let rx = MuxerRx::OpResponse {
        local_port: pkt.dst_port(),
        peer_port: pkt.src_port(),
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);

    None
}

/// Writes as much of `data` as the host socket takes now, without waiting.
fn write_host(fd: &OwnedFd, data: &[u8]) -> Result<usize, Errno> {
    #[cfg(target_os = "macos")]
    let flags = MsgFlags::MSG_DONTWAIT;
    #[cfg(target_os = "linux")]
    let flags = MsgFlags::MSG_NOSIGNAL | MsgFlags::MSG_DONTWAIT;

    match send(fd.as_raw_fd(), data, flags) {
        Err(Errno::EAGAIN | Errno::EINTR) => Ok(0),
        result => result,
    }
}

/// Counts `count` bytes that the host took, and gives the guest its credit
/// back once half of its buffer went. Whether a packet was pushed.
fn count_written(proxy: &mut super::UnixProxy, count: usize) -> bool {
    proxy.tx_cnt += Wrapping(count as u32);
    if count == 0 || (proxy.tx_cnt - proxy.last_tx_cnt_sent).0 < proxy.peer_buf_alloc / 2 {
        return false;
    }
    debug!(
        "sending credit update: id={}, tx_cnt={}, last_tx_cnt={}",
        proxy.id, proxy.tx_cnt, proxy.last_tx_cnt_sent
    );
    proxy.last_tx_cnt_sent = proxy.tx_cnt;
    let rx = MuxerRx::CreditUpdate {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
        fwd_cnt: proxy.tx_cnt.0,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem);
    true
}

/// Resets the connection after the host side failed or the queue overflowed.
fn reset_after_error(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    proxy.send_queue.clear();
    proxy.push_reset();
    proxy.status = ProxyStatus::Closed;
    ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty())),
        remove_proxy: ProxyRemoval::Deferred,
        signal_queue: true,
        ..Default::default()
    }
}

/// The polling change when the interest moved from `previous`.
fn polling_change(proxy: &super::UnixProxy, previous: EventSet) -> Option<(u64, RawFd, EventSet)> {
    let interest = proxy.event_interest();
    (interest != previous).then(|| (proxy.id, proxy.fd.as_raw_fd(), interest))
}

pub(crate) fn sendmsg(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    let Some(buf) = pkt.buf() else {
        return ProxyUpdate::default();
    };
    if buf.is_empty() {
        return ProxyUpdate::default();
    }

    let previous = proxy.event_interest();
    // Bytes already queued go first, so a new packet only queues behind them.
    let mut written = 0;
    if proxy.send_queue.is_empty() {
        written = match write_host(&proxy.fd, buf) {
            Ok(count) => count,
            Err(err) => {
                // The host side is gone (e.g. the peer fully closed): reset the
                // connection instead of silently dropping the guest's writes, or
                // the guest blocks once its send window fills.
                warn!("unix proxy send error: id={}, err={}", proxy.id, err);
                return reset_after_error(proxy);
            }
        };
    }
    if written < buf.len()
        && let Err(err) = proxy.send_queue.push(&buf[written..])
    {
        warn!(
            "unix proxy send queue refused bytes: id={}, err={:?}",
            proxy.id, err
        );
        return reset_after_error(proxy);
    }

    let signal_queue = count_written(proxy, written);
    debug!("sendmsg: wrote {written} of {} bytes", buf.len());
    ProxyUpdate {
        signal_queue,
        polling: polling_change(proxy, previous),
        ..Default::default()
    }
}

/// Writes the queued bytes that the host socket takes now. Whether a packet
/// was pushed.
fn drain(proxy: &mut super::UnixProxy) -> Result<bool, Errno> {
    let mut written = 0;
    while !proxy.send_queue.is_empty() {
        let count = write_host(&proxy.fd, proxy.send_queue.front(usize::MAX))?;
        if count == 0 {
            break;
        }
        proxy.send_queue.consume(count);
        written += count;
    }
    Ok(count_written(proxy, written))
}

pub(crate) fn push_op_request(proxy: &super::UnixProxy) -> bool {
    debug!(
        "push_op_request: id={}, local_port={} peer_port={}",
        proxy.id, proxy.local_port, proxy.peer_port
    );

    // This packet goes to the connection.
    let rx = MuxerRx::OpRequest {
        local_port: proxy.local_port,
        peer_port: proxy.peer_port,
    };
    push_packet(proxy.cid, rx, &proxy.rxq, &proxy.queue, &proxy.mem)
}

pub(crate) fn process_op_response(proxy: &mut super::UnixProxy, pkt: &VsockPacket) -> ProxyUpdate {
    debug!(
        "process_op_response: id={} src_port={} dst_port={}",
        proxy.id,
        pkt.src_port(),
        pkt.dst_port()
    );

    proxy.peer_buf_alloc = pkt.buf_alloc();
    proxy.peer_fwd_cnt = Wrapping(pkt.fwd_cnt());

    switch_to_connected(proxy);

    ProxyUpdate {
        polling: Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN)),
        ..Default::default()
    }
}

pub(crate) fn do_shutdown(proxy: &mut super::UnixProxy, flags: u32) {
    let recv_off = flags & super::uapi::VSOCK_FLAGS_SHUTDOWN_RCV != 0;
    let send_off = flags & super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND != 0;

    // Shutdown each direction independently: on macOS, shutdown(SHUT_RDWR) on
    // a socket whose peer already shut down its write side returns ENOTCONN,
    // and the host never sees EOF until the proxy is reaped.
    if send_off && let Err(e) = shutdown(proxy.fd.as_raw_fd(), Shutdown::Write) {
        debug!("error sending shutdown(Write) to socket: {e}");
    }
    if recv_off && let Err(e) = shutdown(proxy.fd.as_raw_fd(), Shutdown::Read) {
        debug!("error sending shutdown(Read) to socket: {e}");
    }
}

pub(crate) fn release(proxy: &mut super::UnixProxy) -> ProxyUpdate {
    debug!(
        "release: id={}, tx_cnt={}, last_tx_cnt={}",
        proxy.id, proxy.tx_cnt, proxy.last_tx_cnt_sent
    );

    // A connection that never reached Connected carries no data and is not
    // registered for polling yet, so there is nothing to reserve its id for.
    // Keeping it would leave the accepted host socket open, and its peer
    // blocked, until the reaper reclaims the proxy.
    let remove_proxy = match proxy.status {
        ProxyStatus::ReverseInit | ProxyStatus::Connecting => ProxyRemoval::Immediate,
        _ => ProxyRemoval::Deferred,
    };

    ProxyUpdate {
        remove_proxy,
        ..Default::default()
    }
}

pub(crate) fn process_event(proxy: &mut super::UnixProxy, evset: EventSet) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    // A hung-up stream can still contain data, including more than the guest
    // currently has buffers or credit for. Only recv() can establish EOF.
    if evset.contains(EventSet::HANG_UP)
        && !matches!(
            proxy.status,
            ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate
        )
    {
        debug!("process_event: HANG_UP");

        proxy.push_reset();

        proxy.status = ProxyStatus::Closed;
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;

        return update;
    }

    if evset.intersects(EventSet::IN | EventSet::HANG_UP) {
        debug!("process_event: IN");
        if proxy.status == ProxyStatus::Connected && !proxy.rx_starved {
            let (signal_queue, wait_credit) = proxy.recv_pkt();
            update.signal_queue = signal_queue;
            update.rx_starved = proxy.rx_starved;

            if wait_credit && proxy.status != ProxyStatus::WaitingCreditUpdate {
                proxy.status = ProxyStatus::WaitingCreditUpdate;
                let rx = MuxerRx::CreditRequest {
                    local_port: proxy.local_port,
                    peer_port: proxy.peer_port,
                    fwd_cnt: proxy.tx_cnt.0,
                };
                update.push_credit_req = Some(rx);
            }

            if proxy.status == ProxyStatus::Closed {
                debug!(
                    "process_event: endpoint closed, sending reset: id={}",
                    proxy.id
                );

                proxy.push_reset();
                update.signal_queue = true;
                update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
                update.remove_proxy = ProxyRemoval::Deferred;
                return update;
            } else if proxy.host_read_closed
                || proxy.status == ProxyStatus::WaitingCreditUpdate
                || proxy.rx_starved
            {
                debug!("process_event: disabling read polling");
                update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
            }
        } else {
            debug!("EventSet::IN while not connected: {:?}", proxy.status);
        }
    }

    if evset.contains(EventSet::OUT) {
        debug!("process_event: OUT");
        if proxy.status == ProxyStatus::Connecting {
            switch_to_connected(proxy);
            proxy.push_op_response();
            update.signal_queue = true;
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::IN));
        } else if !proxy.send_queue.is_empty()
            && matches!(
                proxy.status,
                ProxyStatus::Connected | ProxyStatus::WaitingCreditUpdate
            )
        {
            match drain(proxy) {
                Ok(signal_queue) => update.signal_queue |= signal_queue,
                Err(err) => {
                    warn!("unix proxy send error: id={}, err={}", proxy.id, err);
                    return reset_after_error(proxy);
                }
            }
            if proxy.send_queue.is_empty() && proxy.peer_shutdown != 0 {
                let shut = proxy.apply_shutdown();
                if proxy.status == ProxyStatus::Closed {
                    return shut;
                }
            }
            update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), proxy.event_interest()));
        } else {
            debug!("EventSet::OUT with nothing to write: {:?}", proxy.status);
        }
    }

    // The read side may have changed its polling: keep OUT while bytes wait.
    if let Some((_, _, events)) = update.polling.as_mut()
        && proxy.status != ProxyStatus::Closed
    {
        *events = proxy.event_interest();
    }

    update
}

pub(crate) fn as_raw_fd(proxy: &super::UnixProxy) -> RawFd {
    proxy.fd.as_raw_fd()
}

pub(crate) fn new_acceptor_proxy(
    id: u64,
    path: &Path,
    peer_port: u32,
) -> Result<super::UnixAcceptorProxy, ProxyError> {
    let fd = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    let addr = UnixAddr::new(path)
        .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    let bound = bind(fd.as_raw_fd(), &addr);
    let bound = if bound == Err(Errno::EADDRINUSE) && remove_stale_socket(path) {
        bind(fd.as_raw_fd(), &addr)
    } else {
        bound
    };
    bound.map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    let metadata = fs::symlink_metadata(path).map_err(ProxyError::CreatingSocket)?;
    let proxy = super::UnixAcceptorProxy {
        id,
        fd,
        peer_port,
        path: path.to_path_buf(),
        identity: (metadata.dev(), metadata.ino()),
    };
    listen(
        &proxy.fd,
        Backlog::new(5)
            .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?,
    )
    .map_err(|e| ProxyError::CreatingSocket(std::io::Error::from_raw_os_error(e as i32)))?;
    Ok(proxy)
}

fn remove_stale_socket(path: &Path) -> bool {
    let Ok(original) = fs::symlink_metadata(path) else {
        return false;
    };
    if !original.file_type().is_socket() {
        return false;
    }
    let Ok(probe) = socket(
        AddressFamily::Unix,
        SockType::Stream,
        SockFlag::empty(),
        None,
    ) else {
        return false;
    };
    let Ok(flags) = fcntl(&probe, FcntlArg::F_GETFL) else {
        return false;
    };
    let Some(flags) = OFlag::from_bits(flags) else {
        return false;
    };
    if fcntl(&probe, FcntlArg::F_SETFL(flags | OFlag::O_NONBLOCK)).is_err() {
        return false;
    }
    let Ok(addr) = UnixAddr::new(path) else {
        return false;
    };
    if connect(probe.as_raw_fd(), &addr) != Err(Errno::ECONNREFUSED) {
        return false;
    }
    let Ok(current) = fs::symlink_metadata(path) else {
        return false;
    };
    original.dev() == current.dev()
        && original.ino() == current.ino()
        && fs::remove_file(path).is_ok()
}

impl Drop for super::UnixAcceptorProxy {
    fn drop(&mut self) {
        if let Ok(current) = fs::symlink_metadata(&self.path)
            && current.dev() == self.identity.0
            && current.ino() == self.identity.1
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(crate) fn process_acceptor_event(
    proxy: &mut super::UnixAcceptorProxy,
    evset: EventSet,
) -> ProxyUpdate {
    let mut update = ProxyUpdate::default();

    if evset.contains(EventSet::HANG_UP) {
        debug!("process_event: HANG_UP");
        update.polling = Some((proxy.id, proxy.fd.as_raw_fd(), EventSet::empty()));
        update.signal_queue = true;
        update.remove_proxy = ProxyRemoval::Deferred;
        return update;
    }
    if evset.contains(EventSet::IN) {
        match accept(proxy.fd.as_raw_fd()) {
            Ok(accept_fd) => {
                // Safe because we've just obtained the FD from the `accept` call above.
                let new_fd = unsafe { OwnedFd::from_raw_fd(accept_fd) };
                set_nonblocking(&new_fd, proxy.id);
                // The guest can keep writing after the host side stops, and the
                // host side may be gone by then: report EPIPE, don't raise SIGPIPE.
                #[cfg(target_os = "macos")]
                set_nosigpipe(&new_fd);
                update.new_proxy = Some((
                    proxy.peer_port,
                    new_fd,
                    AddressFamily::Unix,
                    NewProxyType::Unix,
                ));
            }
            Err(e) => warn!("error accepting connection: id={}, err={}", proxy.id, e),
        };
        update.signal_queue = true;
    }
    update
}

pub(crate) fn as_raw_acceptor_fd(proxy: &super::UnixAcceptorProxy) -> RawFd {
    proxy.fd.as_raw_fd()
}

#[cfg(test)]
mod tests {
    use std::io::Write;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::sync::mpsc;
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::Duration;
    use std::time::{SystemTime, UNIX_EPOCH};

    use vm_memory::{Bytes, GuestAddress, GuestMemoryMmap};

    use super::super::UnixProxy;
    use super::*;
    use crate::virtio::descriptor_utils::{DescriptorType, create_descriptor_chain};
    use crate::virtio::queue::VIRTQ_DESC_F_WRITE;
    use crate::virtio::queue::tests::VirtQueue;
    use crate::virtio::vsock::muxer_rxq::MuxerRxQ;
    use crate::virtio::vsock::packet::VSOCK_PKT_HDR_SIZE;
    use crate::virtio::vsock::proxy::Proxy;

    fn socket_path(label: &str) -> std::path::PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!("krun-{label}-{}-{nonce}", std::process::id()))
    }

    /// A proxy whose host socket has a small send buffer, and the host peer.
    fn stalled_pair(mem: &GuestMemoryMmap) -> (UnixProxy, UnixStream) {
        let (socket, peer) = UnixStream::pair().unwrap();
        nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::SndBuf, &4096).unwrap();
        let socket: OwnedFd = socket.into();
        set_nonblocking(&socket, 1);
        peer.set_nonblocking(true).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), mem, 2);
        let mut proxy = UnixProxy::new_reverse(
            1,
            3,
            620,
            1024,
            socket,
            mem.clone(),
            Arc::new(Mutex::new(ring.create_queue())),
            Arc::new(Mutex::new(MuxerRxQ::new())),
        );
        proxy.status = ProxyStatus::Connected;
        proxy.peer_buf_alloc = 64 * 1024;
        (proxy, peer)
    }

    /// A guest packet that carries `data` to the host.
    fn tx_packet(mem: &GuestMemoryMmap, data: &[u8]) -> VsockPacket {
        let mut header = [0u8; VSOCK_PKT_HDR_SIZE];
        header[24..28].copy_from_slice(&(data.len() as u32).to_le_bytes());
        header[28..30].copy_from_slice(&super::super::uapi::VSOCK_TYPE_STREAM.to_le_bytes());
        header[30..32].copy_from_slice(&super::super::uapi::VSOCK_OP_RW.to_le_bytes());
        let addr = GuestAddress(0x8000);
        mem.write_slice(&header, addr).unwrap();
        mem.write_slice(data, GuestAddress(0x8000 + VSOCK_PKT_HDR_SIZE as u64))
            .unwrap();
        let chain = create_descriptor_chain(
            mem,
            GuestAddress(0x7000),
            addr,
            vec![
                (DescriptorType::Readable, VSOCK_PKT_HDR_SIZE as u32),
                (DescriptorType::Readable, data.len() as u32),
            ],
            0,
        )
        .unwrap();
        VsockPacket::from_tx_virtq_head(&chain).unwrap()
    }

    /// A guest packet that shuts down the guest's sending side.
    fn shutdown_packet(mem: &GuestMemoryMmap) -> VsockPacket {
        let mut pkt = tx_packet(mem, &[]);
        pkt.set_flags(super::super::uapi::VSOCK_FLAGS_SHUTDOWN_SEND);
        pkt
    }

    /// Sends `count` chunks of `size` bytes from the guest, on another thread,
    /// and gives the proxy back unless a send blocks for 5 s.
    fn send_chunks(
        mut proxy: UnixProxy,
        mem: &GuestMemoryMmap,
        size: usize,
        count: u8,
    ) -> UnixProxy {
        let mem = mem.clone();
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            for chunk in 0..count {
                proxy.sendmsg(&tx_packet(&mem, &vec![chunk; size]));
            }
            done.send(proxy).unwrap();
        });
        finished
            .recv_timeout(Duration::from_secs(5))
            .expect("a send blocked on a host peer that does not read")
    }

    /// Reads everything the host peer gets, draining the proxy's queue as the
    /// peer makes room.
    fn read_all(proxy: &mut UnixProxy, peer: &mut UnixStream) -> Vec<u8> {
        use std::io::Read;
        let mut received = Vec::new();
        let mut buf = [0u8; 8192];
        for _ in 0..10_000 {
            match peer.read(&mut buf) {
                Ok(0) => break,
                Ok(count) => received.extend_from_slice(&buf[..count]),
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if proxy.send_queue.is_empty() {
                        break;
                    }
                    proxy.process_event(EventSet::OUT);
                }
                Err(err) => panic!("reading the host peer: {err}"),
            }
        }
        received
    }

    fn chunks(size: usize, count: u8) -> Vec<u8> {
        (0..count).flat_map(|chunk| vec![chunk; size]).collect()
    }

    #[test]
    fn a_connected_proxy_keeps_its_host_socket_non_blocking() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (mut proxy, _peer) = stalled_pair(&mem);
        proxy.status = ProxyStatus::ReverseInit;
        proxy.process_op_response(&tx_packet(&mem, &[]));
        let flags = OFlag::from_bits_truncate(fcntl(&proxy.fd, FcntlArg::F_GETFL).unwrap());
        assert!(flags.contains(OFlag::O_NONBLOCK));
    }

    #[test]
    fn a_host_peer_that_does_not_read_does_not_block_a_send() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (proxy, _peer) = stalled_pair(&mem);
        let proxy = send_chunks(proxy, &mem, 4096, 8);
        assert!(!proxy.send_queue.is_empty());
        assert!(proxy.event_interest().contains(EventSet::OUT));
    }

    #[test]
    fn queued_bytes_reach_the_host_in_order_when_it_reads_again() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (proxy, mut peer) = stalled_pair(&mem);
        let mut proxy = send_chunks(proxy, &mem, 4096, 8);
        assert_eq!(read_all(&mut proxy, &mut peer), chunks(4096, 8));
        assert!(!proxy.event_interest().contains(EventSet::OUT));
    }

    #[test]
    fn the_guest_credit_counts_only_the_bytes_that_the_host_took() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (proxy, _peer) = stalled_pair(&mem);
        let proxy = send_chunks(proxy, &mem, 4096, 8);
        let queued = proxy.send_queue.front(usize::MAX).len();
        assert_eq!(proxy.tx_cnt.0 as usize, 8 * 4096 - queued);
    }

    #[test]
    fn a_shutdown_of_the_guest_waits_for_its_queued_bytes() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x40000)]).unwrap();
        let (proxy, mut peer) = stalled_pair(&mem);
        let mut proxy = send_chunks(proxy, &mem, 4096, 8);
        proxy.shutdown(&shutdown_packet(&mem));
        let received = read_all(&mut proxy, &mut peer);
        assert_eq!(received, chunks(4096, 8));
        assert_eq!(std::io::Read::read(&mut peer, &mut [0]).unwrap(), 0);
    }

    #[test]
    fn rx_queue_refill_resumes_pending_stream_reads() {
        let (socket, mut peer) = UnixStream::pair().unwrap();
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x4000)]).unwrap();
        let ring = VirtQueue::new(GuestAddress(0), &mem, 2);
        let mut proxy = UnixProxy::new_reverse(
            1,
            3,
            620,
            1024,
            socket.into(),
            mem.clone(),
            Arc::new(Mutex::new(ring.create_queue())),
            Arc::new(Mutex::new(MuxerRxQ::new())),
        );
        proxy.status = ProxyStatus::Connected;
        proxy.peer_buf_alloc = 256;
        peer.write_all(b"payload").unwrap();

        ring.dtable[0].set(0x1000, VSOCK_PKT_HDR_SIZE as u32 + 3, VIRTQ_DESC_F_WRITE, 0);
        ring.avail.ring[0].set(0);
        ring.avail.idx.set(1);
        let update = proxy.process_event(EventSet::IN);
        assert!(update.rx_starved);
        assert!(update.signal_queue);
        assert_eq!(update.polling.unwrap().2, EventSet::empty());
        assert_eq!(ring.used.idx.get(), 1);

        ring.dtable[1].set(
            0x2000,
            VSOCK_PKT_HDR_SIZE as u32 + 32,
            VIRTQ_DESC_F_WRITE,
            0,
        );
        ring.avail.ring[1].set(1);
        ring.avail.idx.set(2);
        assert_eq!(proxy.resume_rx().unwrap().2, EventSet::IN);
        assert!(proxy.process_event(EventSet::IN).signal_queue);
        assert_eq!(ring.used.idx.get(), 2);
        let mut payload = [0; 4];
        mem.read_slice(
            &mut payload,
            GuestAddress(0x2000 + VSOCK_PKT_HDR_SIZE as u64),
        )
        .unwrap();
        assert_eq!(&payload, b"load");
    }

    #[test]
    fn acceptor_replaces_stale_socket_and_cleans_up_on_drop() {
        let path = socket_path("stale");
        drop(UnixListener::bind(&path).unwrap());
        let proxy = new_acceptor_proxy(1, &path, 1234).unwrap();
        assert!(UnixStream::connect(&path).is_ok());
        drop(proxy);
        assert!(!path.exists());
    }

    #[test]
    fn acceptor_preserves_live_listener() {
        let path = socket_path("live");
        let listener = UnixListener::bind(&path).unwrap();
        assert!(new_acceptor_proxy(1, &path, 1234).is_err());
        assert!(UnixStream::connect(&path).is_ok());
        drop(listener);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn acceptor_drop_preserves_replacement_file() {
        let path = socket_path("replaced");
        let proxy = new_acceptor_proxy(1, &path, 1234).unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement").unwrap();
        drop(proxy);
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::remove_file(path).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn full_live_backlog_does_not_block_acceptor_startup() {
        let path = socket_path("full-backlog");
        let listener = UnixListener::bind(&path).unwrap();
        listen(&listener, Backlog::new(1).unwrap()).unwrap();
        let addr = UnixAddr::new(&path).unwrap();
        let mut clients = Vec::new();
        let mut backlog_full = false;
        for _ in 0..16 {
            let client = socket(
                AddressFamily::Unix,
                SockType::Stream,
                SockFlag::SOCK_NONBLOCK,
                None,
            )
            .unwrap();
            match connect(client.as_raw_fd(), &addr) {
                Ok(()) => clients.push(client),
                Err(Errno::EAGAIN) => {
                    backlog_full = true;
                    break;
                }
                Err(e) => panic!("unexpected connect error: {e}"),
            }
        }
        assert!(backlog_full);

        let (tx, rx) = mpsc::channel();
        let probe_path = path.clone();
        let probe = thread::spawn(move || {
            tx.send(new_acceptor_proxy(1, &probe_path, 1234).is_err())
                .unwrap();
        });
        assert!(rx.recv_timeout(Duration::from_secs(1)).unwrap());
        probe.join().unwrap();
        assert!(path.exists());
        drop(clients);
        drop(listener);
        fs::remove_file(path).unwrap();
    }
}
