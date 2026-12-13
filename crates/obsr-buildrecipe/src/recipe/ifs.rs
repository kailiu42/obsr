//! Conditional branch state shared by the shell-style recipe parsers.

use super::RecipeError;

/// One entry in upstream's `@ifs`: only a count of one is visible.
pub(super) struct IfBranch(pub(super) u32);

impl IfBranch {
    pub(super) fn new(condition: bool) -> Self {
        Self(u32::from(condition))
    }

    pub(super) fn is_active(&self) -> bool {
        self.0 == 1
    }

    pub(super) fn elif(&mut self) -> bool {
        self.otherwise();
        self.is_active()
    }

    pub(super) fn otherwise(&mut self) {
        self.0 += 1;
    }
}

#[derive(Default)]
pub(super) struct IfStack {
    frames: Vec<IfBranch>,
    inactive: usize,
}

impl IfStack {
    pub(super) fn is_empty(&self) -> bool {
        self.frames.is_empty()
    }

    pub(super) fn is_active(&self) -> bool {
        self.inactive == 0
    }

    pub(super) fn push(&mut self, condition: bool) {
        self.frames.push(IfBranch::new(condition));
        self.inactive += usize::from(!condition);
    }

    /// A true result removes the old frame so the caller can push the new test result.
    pub(super) fn elif(&mut self) -> Result<bool, RecipeError> {
        let last = self
            .frames
            .last_mut()
            .ok_or(RecipeError::Malformed("elif without if"))?;
        let was_active = last.is_active();
        if last.elif() {
            // The frame was inactive before `elif` and is now removed.
            self.frames.pop();
            self.inactive -= 1;
            return Ok(true);
        }
        self.inactive += usize::from(was_active);
        Ok(false)
    }

    pub(super) fn otherwise(&mut self) {
        if let Some(last) = self.frames.last_mut() {
            let was_active = last.is_active();
            last.otherwise();
            self.inactive =
                self.inactive - usize::from(!was_active) + usize::from(!last.is_active());
        }
    }

    pub(super) fn pop(&mut self) {
        if let Some(last) = self.frames.pop() {
            self.inactive -= usize::from(!last.is_active());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[derive(Clone, Copy, Debug)]
    enum Event {
        If(bool),
        Elif(bool),
        Else,
        Fi,
    }

    #[derive(Clone, Copy)]
    struct ModelFrame {
        taken: bool,
        visible: bool,
    }

    proptest! {
        #[test]
        fn if_stack_matches_branch_history(
            events in prop::collection::vec(
                prop_oneof![
                    any::<bool>().prop_map(Event::If),
                    any::<bool>().prop_map(Event::Elif),
                    Just(Event::Else),
                    Just(Event::Fi),
                ],
                0..=64,
            ),
        ) {
            let mut stack = IfStack::default();
            let mut model: Vec<ModelFrame> = Vec::new();
            for &event in &events {
                match event {
                    Event::If(condition) => {
                        stack.push(condition);
                        model.push(ModelFrame { taken: condition, visible: condition });
                    }
                    Event::Elif(condition) => {
                        let actual = stack.elif();
                        if let Some(frame) = model.last_mut() {
                            prop_assert_eq!(actual.as_ref(), Ok(&!frame.taken), "events: {:?}", events);
                            if actual == Ok(true) {
                                stack.push(condition);
                            }
                            frame.visible = !frame.taken && condition;
                            frame.taken |= condition;
                        } else {
                            prop_assert_eq!(actual, Err(RecipeError::Malformed("elif without if")));
                        }
                    }
                    Event::Else => {
                        if !stack.is_empty() {
                            stack.otherwise();
                        }
                        if let Some(frame) = model.last_mut() {
                            frame.visible = !frame.taken;
                            frame.taken = true;
                        }
                    }
                    Event::Fi => {
                        if !stack.is_empty() {
                            stack.pop();
                        }
                        model.pop();
                    }
                }
                prop_assert_eq!(stack.is_empty(), model.is_empty(), "events: {:?}", events);
                prop_assert_eq!(
                    stack.is_active(),
                    model.iter().all(|frame| frame.visible),
                    "events: {:?}",
                    events,
                );
            }
        }
    }
}
