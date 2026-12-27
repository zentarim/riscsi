//! A Ring task: its slab entry, its [`JoinHandle`], and its [`Waker`].

use std::cell::RefCell;
use std::future::Future;
use std::pin::Pin;
use std::rc::{Rc, Weak};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

use super::{DRIVING, Shared, enqueue};

/// Handle for a task started with
/// [`IORing::spawn_local`](super::IORing::spawn_local).
///
/// `.await` yields the task's output. [`JoinHandle::abort`] requests abort of
/// every operation that task has in flight; the task resumes and finishes the
/// future itself. Dropping a handle whose task is still running panics.
#[must_use]
pub struct JoinHandle<T> {
    shared: Weak<Shared>,
    join: Rc<RefCell<JoinInner<T>>>,
    task_id: usize,
}

struct JoinInner<T> {
    result: Option<T>,
    waker: Option<Waker>,
    finished: bool,
}

pub(super) struct Task {
    /// `None` while it is polled, and always for the root of `block_on`, which
    /// lives on that stack.
    pub(super) future: Option<Pin<Box<dyn Future<Output = ()> + 'static>>>,
    pub(super) aborted: bool,
}

impl Task {
    pub(super) fn root() -> Self {
        Self {
            future: None,
            aborted: false,
        }
    }
}

struct Spawned<F: Future> {
    future: F,
    join: Rc<RefCell<JoinInner<F::Output>>>,
}

impl<F: Future> Future for Spawned<F> {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        // Safety: `future` is pinned for as long as `self` is pinned, and this
        // method does not move it.
        let this = unsafe { self.get_unchecked_mut() };
        let future = unsafe { Pin::new_unchecked(&mut this.future) };
        match future.poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(value) => {
                let waker = {
                    let mut join = this.join.borrow_mut();
                    join.result = Some(value);
                    join.finished = true;
                    join.waker.take()
                };
                if let Some(waker) = waker {
                    waker.wake();
                }
                Poll::Ready(())
            }
        }
    }
}

impl<T> Future for JoinHandle<T> {
    type Output = T;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<T> {
        let mut join = self.join.borrow_mut();
        if let Some(value) = join.result.take() {
            return Poll::Ready(value);
        }
        if join.finished {
            panic!("finished JoinHandle polled with no stored output");
        }
        join.waker = Some(cx.waker().clone());
        Poll::Pending
    }
}

impl<T> JoinHandle<T> {
    /// Queue `future` as a new task. It is not polled inside this call.
    pub(super) fn spawn<F>(shared: &Rc<Shared>, future: F) -> Self
    where
        F: Future<Output = T> + 'static,
        T: 'static,
    {
        let join = Rc::new(RefCell::new(JoinInner {
            result: None,
            waker: None,
            finished: false,
        }));
        let wrapped = Spawned {
            future,
            join: Rc::clone(&join),
        };
        let mut inner = shared.inner.borrow_mut();
        let task_id = inner.tasks.insert(Task {
            future: Some(Box::pin(wrapped)),
            aborted: false,
        });
        drop(inner);
        enqueue(&shared.ready, task_id);
        Self {
            shared: Rc::downgrade(shared),
            join,
            task_id,
        }
    }

    /// Stop this task's in-flight ring operations. The task is queued to run
    /// again; its op futures complete with the Ring event, including
    /// `ECANCELED`.
    pub fn abort(&self) {
        if self.join.borrow().finished {
            return;
        }
        let Some(shared) = self.shared.upgrade() else {
            return;
        };
        {
            let mut inner = shared.inner.borrow_mut();
            if inner.tasks.get(self.task_id).is_none() {
                return;
            }
            inner
                .tasks
                .get_mut(self.task_id)
                .expect("task present")
                .aborted = true;
            inner.ring.abort_for_waiter(self.task_id);
        }
        enqueue(&shared.ready, self.task_id);
    }
}

impl<T> Drop for JoinHandle<T> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            return;
        }
        if !self.join.borrow().finished {
            panic!("dropped running JoinHandle");
        }
    }
}

/// The data word is the Ring task's id, not a pointer, so `clone` and `drop`
/// touch nothing and are safe on any thread. Only a wake needs [`DRIVING`].
pub(super) fn task_waker(task_id: usize) -> Waker {
    let data = std::ptr::without_provenance(task_id);
    // Safety: no vtable function dereferences `data`.
    unsafe { Waker::from_raw(RawWaker::new(data, &TASK_WAKER_VTABLE)) }
}

const TASK_WAKER_VTABLE: RawWakerVTable =
    RawWakerVTable::new(wake_clone, wake_task, wake_task, wake_drop);

unsafe fn wake_clone(data: *const ()) -> RawWaker {
    RawWaker::new(data, &TASK_WAKER_VTABLE)
}

unsafe fn wake_task(data: *const ()) {
    DRIVING.with_borrow(|ready| {
        let ready = ready
            .as_ref()
            .expect("Ring task woken with no IORing driving on this thread");
        enqueue(ready, data.addr());
    });
}

unsafe fn wake_drop(_data: *const ()) {}

#[cfg(test)]
mod tests;
