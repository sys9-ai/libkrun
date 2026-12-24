// SPDX-License-Identifier: Apache-2.0
//! The thread of a device, which a move stops and starts again.

use std::io;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use utils::eventfd::EventFd;

/// How long a pause waits for the requests that a device has already taken and
/// cannot give back, because the whole VM stands still meanwhile.
pub(super) const HOLD_LIMIT: Duration = Duration::from_secs(2);

/// What the thread of a device does until its stop descriptor is written.
pub(super) trait Work: Send + Sized + 'static {
    const THREAD_NAME: &'static str;

    /// Returns between two requests, and can be called again to go on.
    fn work(self) -> Self;
}

/// The one thread of a device, and what it works with.
pub(super) enum WorkerThread<W> {
    /// The device is inactive, or its thread panicked.
    None,
    Running(JoinHandle<W>),
    /// Told to stop, but it had not when the limit passed.
    Stopping(JoinHandle<W>),
    Stopped(W),
}

impl<W: Work> WorkerThread<W> {
    pub fn start(work: W) -> Self {
        Self::spawn(move || work.work())
    }

    fn spawn(run: impl FnOnce() -> W + Send + 'static) -> Self {
        let thread = thread::Builder::new()
            .name(W::THREAD_NAME.into())
            .spawn(run)
            .unwrap();
        Self::Running(thread)
    }

    /// Stops the thread within `HOLD_LIMIT`. `resume` undoes it, also after an
    /// error.
    pub fn stop(&mut self, stop_fd: &EventFd) -> io::Result<()> {
        match std::mem::replace(self, Self::None) {
            Self::Running(thread) => {
                stop_fd.write(1)?;
                if let Err(error) = wait_finished(&thread, Instant::now() + HOLD_LIMIT) {
                    *self = Self::Stopping(thread);
                    return Err(error);
                }
                *self = Self::Stopped(join(thread)?);
                Ok(())
            }
            other => {
                *self = other;
                Err(io::Error::other("the device has no running worker"))
            }
        }
    }

    pub fn stopped(&self) -> io::Result<&W> {
        match self {
            Self::Stopped(work) => Ok(work),
            _ => Err(io::Error::other("the device is not paused")),
        }
    }

    pub fn resume(&mut self, stop_fd: &EventFd) -> io::Result<()> {
        *self = match std::mem::replace(self, Self::None) {
            Self::None => return Err(io::Error::other("the device has no worker")),
            Self::Running(thread) => Self::Running(thread),
            // Taking the signal back tells whether the thread has seen it. If
            // it has, it stops some time, and another one goes on from there.
            Self::Stopping(thread) => match stop_fd.read() {
                Ok(_) => Self::Running(thread),
                Err(_) => Self::spawn(move || thread.join().unwrap().work()),
            },
            Self::Stopped(work) => Self::start(work),
        };
        Ok(())
    }

    /// Ends the thread however long its last requests take, for a guest that
    /// resets the device and then uses their memory for something else.
    pub fn end(&mut self, stop_fd: &EventFd) -> io::Result<()> {
        match std::mem::replace(self, Self::None) {
            Self::Running(thread) | Self::Stopping(thread) => {
                stop_fd.write(1)?;
                join(thread).map(drop)
            }
            Self::None | Self::Stopped(_) => Ok(()),
        }
    }
}

fn join<T>(thread: JoinHandle<T>) -> io::Result<T> {
    thread
        .join()
        .map_err(|_| io::Error::other("a device worker panicked"))
}

/// Waits for a thread that was told to stop.
pub(super) fn wait_finished<T>(thread: &JoinHandle<T>, deadline: Instant) -> io::Result<()> {
    while !thread.is_finished() {
        if Instant::now() >= deadline {
            return Err(io::Error::other("a device still waits for this host"));
        }
        thread::sleep(Duration::from_micros(50));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::{channel, Receiver, Sender};
    use std::sync::Arc;
    use utils::eventfd::EFD_NONBLOCK;

    /// Announces each run. It looks for the stop signal only between two
    /// requests, and a request lasts until the test ends it.
    struct Requests {
        started: Sender<()>,
        request: Receiver<()>,
        stop_fd: Arc<EventFd>,
        /// Whether a request is taken after the stop signal was seen.
        last_request_after_stop: bool,
    }

    impl Work for Requests {
        const THREAD_NAME: &'static str = "requests";

        fn work(self) -> Self {
            self.started.send(()).unwrap();
            loop {
                if !self.last_request_after_stop {
                    self.request.recv().unwrap();
                }
                if self.stop_fd.read().is_ok() {
                    if self.last_request_after_stop {
                        self.request.recv().unwrap();
                    }
                    return self;
                }
            }
        }
    }

    #[test]
    fn a_worker_that_never_saw_the_stop_signal_runs_on() {
        let stop_fd = Arc::new(EventFd::new(EFD_NONBLOCK).unwrap());
        let (started, starts) = channel();
        let (end_request, request) = channel();
        let mut worker = WorkerThread::start(Requests {
            started,
            request,
            stop_fd: stop_fd.clone(),
            last_request_after_stop: false,
        });
        starts.recv().unwrap();

        worker.stop(&stop_fd).unwrap_err();
        worker.resume(&stop_fd).unwrap();
        end_request.send(()).unwrap();
        assert!(starts.recv_timeout(Duration::from_millis(100)).is_err());

        // The next pause stops it.
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(100));
            end_request.send(()).unwrap();
        });
        worker.stop(&stop_fd).unwrap();
        worker.stopped().unwrap();
    }

    #[test]
    fn a_worker_that_stops_after_the_limit_goes_on_by_itself() {
        let stop_fd = Arc::new(EventFd::new(EFD_NONBLOCK).unwrap());
        let (started, starts) = channel();
        let (end_request, request) = channel();
        let mut worker = WorkerThread::start(Requests {
            started,
            request,
            stop_fd: stop_fd.clone(),
            last_request_after_stop: true,
        });
        starts.recv().unwrap();

        worker.stop(&stop_fd).unwrap_err();
        worker.resume(&stop_fd).unwrap();
        assert!(starts.recv_timeout(Duration::from_millis(100)).is_err());
        end_request.send(()).unwrap();
        starts.recv_timeout(Duration::from_secs(5)).unwrap();

        end_request.send(()).unwrap();
        worker.stop(&stop_fd).unwrap();
        worker.stopped().unwrap();
    }
}
