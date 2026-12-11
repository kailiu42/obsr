//! Kani harnesses for the conditional state machine and line scanning.
//!
//! Proven, within the stated input bounds:
//! - For well-formed `%if`/`%elif`/`%else`/`%endif` sequences (up to 6 events),
//!   the `Skip` counter marks a line active exactly when an explicit stack
//!   model of the conditionals makes it visible.
//! - For arbitrary sequences (up to 8 events), the counter does not panic and
//!   enough `%endif` lines return it to the active state.
//! - `pull_line` consumes between one byte and the whole input and returns a
//!   line without LF (8 bytes).
//! - When `directive` reports an `%elif` variant, the two-byte drain in
//!   `Preprocessor::next` stays in bounds (8 bytes).
//! - `Balance::add` counts no more openers than input bytes (6 bytes).
//!
//! Not proven here: the counter encoding itself (after `%else` leaves an
//! active branch it is 2, not 1, so only the visible state is compared), the
//! meaning of malformed sequences beyond panic freedom, macro expansion within
//! directives, and includes.

use super::{Balance, Skip, directive, pull_line, trim_start};

fn bytes<const N: usize>(array: &[u8; N]) -> &[u8] {
    let len: usize = kani::any_where(|&len| len <= N);
    &array[..len]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Event {
    If(bool),
    Elif(bool),
    Else,
    Endif,
}

fn any_event() -> Event {
    match kani::any_where(|&kind: &u8| kind < 4) {
        0 => Event::If(kani::any()),
        1 => Event::Elif(kani::any()),
        2 => Event::Else,
        _ => Event::Endif,
    }
}

/// Applies an event as `Preprocessor::next` and `open_conditional` do.
fn apply(skip: &mut Skip, event: Event) {
    match event {
        Event::If(condition) => {
            if skip.is_active() {
                *skip = Skip::opened(condition);
            } else {
                skip.on_skipped_if();
            }
        }
        Event::Elif(condition) => {
            if skip.on_elif() {
                *skip = Skip::opened(condition);
            }
        }
        Event::Else => skip.on_else(),
        Event::Endif => skip.on_endif(),
    }
}

/// The state of one open conditional in the reference model.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Frame {
    /// The current branch is shown.
    Active,
    /// An earlier branch was shown.
    Taken,
    /// No branch has been shown yet.
    Pending,
    /// The whole conditional is inside a hidden region.
    Ignored,
}

const DEPTH: usize = 6;

struct Model {
    frames: [(Frame, bool); DEPTH],
    len: usize,
}

impl Model {
    fn visible(&self) -> bool {
        self.len == 0 || self.frames[self.len - 1].0 == Frame::Active
    }

    /// Applies a well-formed event, or returns `false` if it is malformed.
    fn apply(&mut self, event: Event) -> bool {
        if let Event::If(condition) = event {
            let frame = if !self.visible() {
                Frame::Ignored
            } else if condition {
                Frame::Active
            } else {
                Frame::Pending
            };
            self.frames[self.len] = (frame, false);
            self.len += 1;
            return true;
        }
        if self.len == 0 {
            return false;
        }
        let (frame, seen_else) = &mut self.frames[self.len - 1];
        match event {
            Event::If(_) => unreachable!("handled above"),
            Event::Endif => self.len -= 1,
            Event::Elif(_) | Event::Else if *seen_else => return false,
            Event::Elif(condition) => {
                *frame = match *frame {
                    Frame::Active | Frame::Taken => Frame::Taken,
                    Frame::Pending if condition => Frame::Active,
                    other => other,
                };
            }
            Event::Else => {
                *seen_else = true;
                *frame = match *frame {
                    Frame::Active | Frame::Taken => Frame::Taken,
                    Frame::Pending => Frame::Active,
                    Frame::Ignored => Frame::Ignored,
                };
            }
        }
        true
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn skip_counter_matches_stack_model() {
    let mut skip = Skip::ACTIVE;
    let mut model = Model {
        frames: [(Frame::Active, false); DEPTH],
        len: 0,
    };
    let events: usize = kani::any_where(|&n| n <= DEPTH);
    for _ in 0..events {
        let event = any_event();
        kani::assume(model.apply(event));
        apply(&mut skip, event);
        assert_eq!(skip.is_active(), model.visible());
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn skip_counter_recovers_from_malformed_sequences() {
    const EVENTS: usize = 8;
    let mut skip = Skip::ACTIVE;
    let events: usize = kani::any_where(|&n| n <= EVENTS);
    for _ in 0..events {
        apply(&mut skip, any_event());
    }
    for _ in 0..=EVENTS {
        skip.on_endif();
    }
    assert!(skip.is_active());
}

#[kani::proof]
#[kani::unwind(10)]
fn pull_line_consumes_one_line() {
    let input: [u8; 8] = kani::any();
    let original = bytes(&input);
    let mut rest = original;
    match pull_line(&mut rest) {
        None => assert!(original.is_empty()),
        Some((line, consumed)) => {
            assert!((1..=original.len()).contains(&consumed));
            assert!(!line.contains(&b'\n'));
            assert!(line.len() <= consumed && consumed <= line.len() + 1);
            assert_eq!(rest, &original[consumed..]);
        }
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn elif_drain_stays_in_bounds() {
    let input: [u8; 8] = kani::any();
    let input = bytes(&input);
    if let Some((keyword, _)) = directive(input)
        && matches!(keyword, b"elif" | b"elifarch" | b"elifos")
    {
        let percent = input.len() - trim_start(input).len();
        assert_eq!(input[percent], b'%');
        assert!(percent + 3 <= input.len());
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn balance_counts_are_bounded() {
    let input: [u8; 6] = kani::any();
    let input = bytes(&input);
    let mut balance = Balance::default();
    balance.add(input);
    assert!(balance.braces + balance.parens + balance.brackets <= input.len());
}
