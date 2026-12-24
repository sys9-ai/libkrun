use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;
use std::{io, mem, thread};

use vm_memory::GuestMemoryMmap;

use crate::virtio::console::console_control::ConsoleControl;
use crate::virtio::console::port_io::{PortInput, PortOutput};
use crate::virtio::console::process_rx::process_rx;
use crate::virtio::console::process_tx::process_tx;
use crate::virtio::port_io::PortTerminalProperties;
use crate::virtio::worker_thread::{wait_finished, HOLD_LIMIT};
use crate::virtio::{InterruptTransport, Queue};

pub struct PortDescription {
    pub name: Cow<'static, str>,
    pub input: Option<Box<dyn PortInput + Send>>,
    pub output: Option<Box<dyn PortOutput + Send>>,
    pub terminal: Option<Box<dyn PortTerminalProperties>>,
}

impl PortDescription {
    pub fn console(
        input: Option<Box<dyn PortInput + Send>>,
        output: Option<Box<dyn PortOutput + Send>>,
        terminal: Box<dyn PortTerminalProperties>,
    ) -> Self {
        Self {
            name: "".into(),
            input,
            output,
            terminal: Some(terminal),
        }
    }

    pub fn output_pipe(
        name: impl Into<Cow<'static, str>>,
        output: Box<dyn PortOutput + Send>,
    ) -> Self {
        Self {
            name: name.into(),
            input: None,
            output: Some(output),
            terminal: None,
        }
    }

    pub fn input_pipe(
        name: impl Into<Cow<'static, str>>,
        input: Box<dyn PortInput + Send>,
    ) -> Self {
        Self {
            name: name.into(),
            input: Some(input),
            output: None,
            terminal: None,
        }
    }
}

enum PortState {
    Inactive,
    Active {
        /// Told to stop, but it had not when the limit passed.
        stopping: bool,
        stopfd: utils::eventfd::EventFd,
        stop: Arc<AtomicBool>,
        rx_thread: Option<JoinHandle<Queue>>,
        idle_rx: Option<Queue>,
        tx_thread: Option<JoinHandle<Queue>>,
        idle_tx: Option<Queue>,
    },
}

/// A queue of a port, or the thread that still has it.
pub(crate) enum PortQueue {
    Free(Queue),
    Stopping(JoinHandle<Queue>),
}

impl PortQueue {
    fn wait(self) -> Queue {
        match self {
            Self::Free(queue) => queue,
            Self::Stopping(thread) => thread.join().unwrap(),
        }
    }
}

pub(crate) struct Port {
    port_id: u32,
    /// Empty if no name given
    name: Cow<'static, str>,
    state: PortState,
    input: Option<Arc<Mutex<Box<dyn PortInput + Send>>>>,
    output: Option<Arc<Mutex<Box<dyn PortOutput + Send>>>>,
    terminal: Option<Box<dyn PortTerminalProperties>>,
}

impl Port {
    pub(crate) fn new(port_id: u32, description: PortDescription) -> Self {
        Self {
            port_id,
            name: description.name,
            state: PortState::Inactive,
            input: description.input.map(|input| Arc::new(Mutex::new(input))),
            output: description
                .output
                .map(|output| Arc::new(Mutex::new(output))),
            terminal: description.terminal,
        }
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn terminal(&self) -> Option<&dyn PortTerminalProperties> {
        self.terminal.as_deref()
    }

    pub fn notify_rx(&self) {
        if let PortState::Active {
            rx_thread: Some(handle),
            ..
        } = &self.state
        {
            handle.thread().unpark()
        }
    }

    pub fn notify_tx(&self) {
        if let PortState::Active {
            tx_thread: Some(handle),
            ..
        } = &self.state
        {
            handle.thread().unpark()
        }
    }

    pub fn start(
        &mut self,
        mem: GuestMemoryMmap,
        rx_queue: PortQueue,
        tx_queue: PortQueue,
        interrupt: InterruptTransport,
        control: Arc<ConsoleControl>,
    ) {
        if let PortState::Active { .. } = &mut self.state {
            self.shutdown();
        };

        let input = self.input.as_ref().cloned();
        let output = self.output.as_ref().cloned();

        let stopfd = utils::eventfd::EventFd::new(utils::eventfd::EFD_NONBLOCK)
            .expect("Failed to create EventFd for interrupt_evt");
        let stop = Arc::new(AtomicBool::new(false));

        let mut idle_rx = Some(rx_queue);
        let mut idle_tx = Some(tx_queue);
        let rx_thread = input.map(|input| {
            let rx_queue = idle_rx.take().unwrap();
            let mem = mem.clone();
            let interrupt = interrupt.clone();
            let port_id = self.port_id;
            let stopfd = stopfd.try_clone().unwrap();
            let stop = stop.clone();
            thread::Builder::new()
                .name("console port".into())
                .spawn(move || {
                    process_rx(
                        mem,
                        rx_queue.wait(),
                        interrupt,
                        input,
                        control,
                        port_id,
                        stopfd,
                        stop,
                    )
                })
                .unwrap()
        });

        let tx_thread = output.map(|output| {
            let tx_queue = idle_tx.take().unwrap();
            let stop = stop.clone();
            thread::spawn(move || process_tx(mem, tx_queue.wait(), interrupt, output, stop))
        });

        self.state = PortState::Active {
            stopping: false,
            stopfd,
            stop,
            rx_thread,
            tx_thread,
            idle_rx: idle_rx.map(PortQueue::wait),
            idle_tx: idle_tx.map(PortQueue::wait),
        }
    }

    /// Undoes a `quiesce` that did not end in time: the port goes on as soon as
    /// its threads have stopped.
    pub fn restart_if_stopping(
        &mut self,
        mem: GuestMemoryMmap,
        interrupt: InterruptTransport,
        control: Arc<ConsoleControl>,
    ) {
        match mem::replace(&mut self.state, PortState::Inactive) {
            PortState::Active {
                stopping: true,
                rx_thread,
                tx_thread,
                idle_rx,
                idle_tx,
                ..
            } => {
                let rx = rx_thread
                    .map(PortQueue::Stopping)
                    .or(idle_rx.map(PortQueue::Free))
                    .unwrap();
                let tx = tx_thread
                    .map(PortQueue::Stopping)
                    .or(idle_tx.map(PortQueue::Free))
                    .unwrap();
                self.start(mem, rx, tx, interrupt, control);
            }
            other => self.state = other,
        }
    }

    /// Stops the port and returns its queues, or None if it is inactive. If its
    /// threads do not stop within `HOLD_LIMIT`, `restart_if_stopping` undoes it.
    pub fn quiesce(&mut self) -> io::Result<Option<(Queue, Queue)>> {
        self.tell_to_stop()?;
        if let PortState::Active {
            rx_thread,
            tx_thread,
            ..
        } = &self.state
        {
            let deadline = Instant::now() + HOLD_LIMIT;
            for thread in rx_thread.iter().chain(tx_thread) {
                wait_finished(thread, deadline)?;
            }
        }
        self.join()
    }

    /// Stops the port, however long its threads take.
    pub fn shutdown(&mut self) {
        if let Err(error) = self.tell_to_stop().and_then(|()| self.join()) {
            log::error!("console shutdown failed: {error}");
        }
    }

    fn tell_to_stop(&mut self) -> io::Result<()> {
        if let PortState::Active {
            stopping,
            stopfd,
            stop,
            rx_thread,
            tx_thread,
            ..
        } = &mut self.state
        {
            *stopping = true;
            stop.store(true, Ordering::Release);
            stopfd.write(1)?;
            for thread in rx_thread.iter().chain(tx_thread.iter()) {
                thread.thread().unpark();
            }
        }
        Ok(())
    }

    fn join(&mut self) -> io::Result<Option<(Queue, Queue)>> {
        let PortState::Active {
            rx_thread,
            tx_thread,
            idle_rx,
            idle_tx,
            ..
        } = mem::replace(&mut self.state, PortState::Inactive)
        else {
            return Ok(None);
        };
        let queue = |thread: Option<JoinHandle<Queue>>, idle: Option<Queue>| match thread {
            Some(thread) => thread
                .join()
                .map_err(|_| io::Error::other("a console worker panicked")),
            None => Ok(idle.unwrap()),
        };
        Ok(Some((
            queue(rx_thread, idle_rx)?,
            queue(tx_thread, idle_tx)?,
        )))
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::time::Duration;

    use utils::eventfd::{EventFd, EFD_NONBLOCK};
    use vm_memory::{Bytes, GuestAddress, VolatileSlice};

    use super::*;
    use crate::legacy::DummyIrqChip;
    use crate::virtio::queue::tests::VirtQueue;

    /// An output whose reader takes nothing until `open` is written.
    struct BlockedOutput {
        open: Arc<EventFd>,
        written: Arc<Mutex<Vec<u8>>>,
    }

    impl PortOutput for BlockedOutput {
        fn write_volatile(&mut self, buf: &VolatileSlice) -> io::Result<usize> {
            if self.open.read().is_err() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            self.open.write(1)?;
            let mut data = vec![0; buf.len()];
            buf.copy_to(&mut data[..]);
            self.written.lock().unwrap().extend(data);
            Ok(buf.len())
        }

        fn wait_until_writable(&self) {
            let mut event = libc::pollfd {
                fd: self.open.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            unsafe { libc::poll(&mut event, 1, -1) };
        }
    }

    #[test]
    fn a_port_whose_output_is_stuck_fails_its_pause_and_goes_on() {
        let mem = GuestMemoryMmap::from_ranges(&[(GuestAddress(0), 0x10000)]).unwrap();
        let rx = VirtQueue::new(GuestAddress(0), &mem, 4);
        let tx = VirtQueue::new(GuestAddress(0x1000), &mem, 4);
        mem.write_slice(b"line", GuestAddress(0x4000)).unwrap();
        tx.dtable[0].set(0x4000, 4, 0, 0);
        tx.avail.ring[0].set(0);
        tx.avail.idx.set(1);
        let open = Arc::new(EventFd::new(EFD_NONBLOCK).unwrap());
        let written = Arc::new(Mutex::new(Vec::new()));
        let mut port = Port::new(
            0,
            PortDescription {
                name: "".into(),
                input: None,
                output: Some(Box::new(BlockedOutput {
                    open: open.clone(),
                    written: written.clone(),
                })),
                terminal: None,
            },
        );
        let interrupt = InterruptTransport::new(DummyIrqChip::new().into(), "port".into()).unwrap();
        let control = ConsoleControl::new();
        port.start(
            mem.clone(),
            PortQueue::Free(rx.create_queue()),
            PortQueue::Free(tx.create_queue()),
            interrupt.clone(),
            control.clone(),
        );

        assert!(port.quiesce().is_err());
        port.restart_if_stopping(mem.clone(), interrupt, control);
        open.write(1).unwrap();
        while tx.used.idx.get() == 0 {
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(*written.lock().unwrap(), b"line");
        assert!(port.quiesce().unwrap().is_some());
    }
}
