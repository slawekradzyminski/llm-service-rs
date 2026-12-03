//! Planted defects for manual-testing training, all behind one switch (`APP_BUG_MODE`).
//! Off unless the switch is on; production refuses to start with it.

use std::sync::OnceLock;

/// The planted defects of this service; the answer key names each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bug {
    B50,
    B51,
    B52,
}

static MODE: OnceLock<bool> = OnceLock::new();

/// Sets the switch once, at start-up.
pub fn init(on: bool) {
    let _ = MODE.set(on);
}

/// Whether `bug` is planted. All bugs share the one switch; the argument labels the injection
/// point so `grep 'bugs::on(Bug::'` lists every one.
#[must_use]
pub fn on(_bug: Bug) -> bool {
    #[cfg(test)]
    if let Some(mode) = TEST_MODE.with(std::cell::Cell::get) {
        return mode;
    }
    MODE.get().copied().unwrap_or(false)
}

#[cfg(test)]
thread_local! {
    static TEST_MODE: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

/// Runs `f` with bug mode forced on or off on this thread; restores the previous value.
#[cfg(test)]
pub fn with_mode<T>(on: bool, f: impl FnOnce() -> T) -> T {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_MODE.with(|mode| mode.set(self.0));
        }
    }
    let _restore = Restore(TEST_MODE.with(|mode| mode.replace(Some(on))));
    f()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn off_unless_forced_on() {
        assert!(!on(Bug::B50));
        assert!(with_mode(true, || on(Bug::B50)));
        assert!(!with_mode(false, || on(Bug::B51)));
        assert!(with_mode(true, || with_mode(false, || !on(Bug::B52)) && on(Bug::B52)));
        assert!(!on(Bug::B52));
    }
}
