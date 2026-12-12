use bstr::BString;

use super::{MacroError, lua};
use crate::expr::{self, ExprError};

const LINE_STEPS: usize = 32 * 1024;
const LINE_BYTES: usize = 16 * expr::MAX_BYTES;
const DOCUMENT_STEPS: usize = 256 * 1024;
const DOCUMENT_BYTES: usize = 32 * expr::MAX_BYTES;
const STEPS_PER_INPUT_BYTE: usize = 8;
const BYTES_PER_INPUT_BYTE: usize = 512;
// Rawhide wine spends 923,494 steps and 38,791,715 bytes for 85,603
// input bytes. Round eight times each ratio up to a power of two.
const SPEC_STEPS_PER_INPUT_BYTE: usize = 128;
const SPEC_BYTES_PER_INPUT_BYTE: usize = 4096;

/// The shared allowance for macro expansion across the logical lines of one document.
#[derive(Debug)]
pub struct ExpansionBudget {
    pub(super) steps: usize,
    pub(super) bytes: usize,
    pub(super) lua_work: usize,
}

impl ExpansionBudget {
    /// Creates a budget scaled to the original document length, with a fixed Lua allowance.
    ///
    /// The document budget does not raise the limits for any individual line.
    #[must_use]
    pub fn for_document(input_len: usize) -> Self {
        Self::scaled(input_len, STEPS_PER_INPUT_BYTE, BYTES_PER_INPUT_BYTE)
    }

    pub(crate) fn for_spec(input_len: usize) -> Self {
        Self::scaled(
            input_len,
            SPEC_STEPS_PER_INPUT_BYTE,
            SPEC_BYTES_PER_INPUT_BYTE,
        )
    }

    fn scaled(input_len: usize, steps_per_byte: usize, bytes_per_byte: usize) -> Self {
        Self {
            steps: DOCUMENT_STEPS.saturating_add(input_len.saturating_mul(steps_per_byte)),
            bytes: DOCUMENT_BYTES.saturating_add(input_len.saturating_mul(bytes_per_byte)),
            lua_work: lua::WORK_BUDGET,
        }
    }

    pub(super) fn for_line() -> Self {
        Self {
            steps: LINE_STEPS,
            bytes: LINE_BYTES,
            lua_work: lua::WORK_BUDGET,
        }
    }

    pub(super) fn line_limits(&self) -> Self {
        let line = Self::for_line();
        Self {
            steps: self.steps.min(line.steps),
            bytes: self.bytes.min(line.bytes),
            lua_work: self.lua_work.min(line.lua_work),
        }
    }

    /// Charges the work a line spent: `limits` is what the line started with,
    /// `remaining` what it has left. Requires `remaining <= limits <= self`
    /// fieldwise, as when `limits` comes from [`Self::line_limits`].
    pub(super) fn settle(&mut self, limits: &Self, remaining: &Self) {
        self.steps -= limits.steps - remaining.steps;
        self.bytes -= limits.bytes - remaining.bytes;
        self.lua_work -= limits.lua_work - remaining.lua_work;
    }

    pub(crate) fn spec_usage(&self, input_len: usize) -> (usize, usize, usize) {
        let initial = Self::for_spec(input_len);
        (
            initial.steps - self.steps,
            initial.bytes - self.bytes,
            initial.lua_work - self.lua_work,
        )
    }

    pub(crate) fn charge_bytes(&mut self, bytes: usize) -> Result<(), MacroError> {
        charge_materialized_bytes(&mut self.bytes, bytes)
    }

    pub(crate) fn evaluate_condition(
        &mut self,
        input: &[u8],
    ) -> Result<(expr::Value, bool), ExprError> {
        expr::parse_prefix(input, Some(&mut ConditionContext(self)))
    }
}

pub(super) fn charge_materialized_bytes(
    remaining: &mut usize,
    bytes: usize,
) -> Result<(), MacroError> {
    // These bytes already exist, even when the caller has to discard them.
    let Some(after) = remaining.checked_sub(bytes) else {
        *remaining = 0;
        return Err(MacroError::ResourceLimit);
    };
    *remaining = after;
    Ok(())
}

struct ConditionContext<'a>(&'a mut ExpansionBudget);

impl expr::Context for ConditionContext<'_> {
    fn interpolate(&mut self, bytes: &[u8], _depth: usize) -> Result<BString, ExprError> {
        Ok(BString::from(bytes))
    }

    fn interpolation_enabled(&self) -> bool {
        false
    }

    fn lua(&mut self, name: &[u8], args: &[BString]) -> Result<BString, ExprError> {
        let result = lua::call(name, args, &mut self.0.lua_work)?;
        self.0
            .charge_bytes(result.len())
            .map_err(|_| ExprError::Limit)?;
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::ExpansionBudget;
    use crate::{
        expr::ExprError,
        macros::{MacroError, MacroTable},
    };

    #[test]
    fn document_allowances_saturate_for_large_input_lengths() {
        let budget = ExpansionBudget::for_document(usize::MAX);
        assert_eq!(budget.steps, usize::MAX);
        assert_eq!(budget.bytes, usize::MAX);
    }

    #[test]
    fn lua_overdraw_preserves_an_earlier_line_diagnostic_and_stops_later_lua() {
        let mut budget = ExpansionBudget {
            lua_work: 3,
            ..ExpansionBudget::for_document(0)
        };
        let mut macros = MacroTable::new();

        assert_eq!(
            macros.expand_line_with_budget(b"%{expr:1/0}%{rep x 3}", &mut budget),
            Err(MacroError::Expression(ExprError::DivideByZero))
        );
        assert_eq!(
            budget.evaluate_condition(br#"lua:string.len("")"#),
            Err(ExprError::Limit)
        );
        assert!(matches!(budget.evaluate_condition(b"1"), Ok((value, true)) if value.truthy()));
        assert_eq!(
            macros
                .expand_line_with_budget(b"%%", &mut budget)
                .expect("non-Lua expansion still works")
                .as_slice(),
            b"%"
        );
    }

    #[test]
    fn a_rejected_conditional_lua_intermediate_spends_the_remaining_bytes() {
        let mut budget = ExpansionBudget {
            bytes: 2,
            ..ExpansionBudget::for_document(0)
        };
        assert_eq!(
            budget.evaluate_condition(br#"lua:string.len(lua:string.rep("x", 3))"#),
            Err(ExprError::Limit)
        );
        assert_eq!(
            MacroTable::new().expand_line_with_budget(b"x", &mut budget),
            Err(MacroError::ResourceLimit)
        );
    }

    #[test]
    fn a_failed_line_still_spends_the_steps_and_bytes_already_used() {
        let mut budget = ExpansionBudget {
            steps: 1,
            bytes: 12,
            ..ExpansionBudget::for_document(0)
        };
        let mut macros = MacroTable::new();
        assert_eq!(
            macros.expand_line_with_budget(b"%%%%", &mut budget),
            Err(MacroError::ResourceLimit)
        );
        assert_eq!(
            macros.expand_line_with_budget(b"%%", &mut budget),
            Err(MacroError::ResourceLimit),
            "the failed line spent the last step"
        );
        assert_eq!(
            macros.expand_line_with_budget(b"xxxx", &mut budget),
            Err(MacroError::ResourceLimit),
            "the failed lines spent all but three bytes"
        );
        assert_eq!(
            macros
                .expand_line_with_budget(b"xxx", &mut budget)
                .expect("a literal fits in the remaining budget")
                .as_slice(),
            b"xxx"
        );
    }

    proptest::proptest! {
        /// M2: a shared document budget only shrinks, never underflows, pays
        /// for every output byte, and rejects lines it cannot afford.
        #[test]
        fn document_budget_is_charged_for_every_line(
            levels in 1_usize..14,
            uses in proptest::collection::vec(0_usize..14, 1..6),
            steps in 0_usize..400,
            bytes in 0_usize..40_000,
            lua_work in 0_usize..64,
        ) {
            let mut lines = vec!["%define e0 x".to_owned()];
            for level in 1..=levels {
                let previous = level - 1;
                lines.push(format!("%define e{level} %{{e{previous}}}%{{e{previous}}}"));
            }
            lines.extend(uses.iter().map(|&level| format!("use %{{e{}}}", level.min(levels))));
            lines.push(r#"%{lua:print(string.rep("y", 9))}"#.to_owned());

            let mut budget = ExpansionBudget { steps, bytes, lua_work };
            let mut macros = MacroTable::new();
            for line in &lines {
                let before = (budget.steps, budget.bytes, budget.lua_work);
                let result = macros.expand_line_with_budget(line.as_bytes(), &mut budget);
                proptest::prop_assert!(budget.steps <= before.0);
                proptest::prop_assert!(budget.bytes <= before.1);
                proptest::prop_assert!(budget.lua_work <= before.2);
                if before.1 < line.len() {
                    proptest::prop_assert!(result.is_err());
                }
                if let Ok(output) = result {
                    proptest::prop_assert!(output.len() <= before.1 - budget.bytes);
                }
            }
        }
    }
}
