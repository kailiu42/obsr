//! Well-formed conditional documents and the lines they should keep.

use proptest::prelude::*;

/// A block of marker lines and nested conditionals.
#[derive(Debug, Clone)]
pub enum Item {
    Line,
    If {
        branches: Vec<(bool, Vec<Item>)>,
        otherwise: Option<Vec<Item>>,
    },
}

pub fn block() -> impl Strategy<Value = Vec<Item>> {
    let leaf = prop::collection::vec(Just(Item::Line), 0..3);
    leaf.prop_recursive(4, 32, 4, |inner| {
        prop::collection::vec(
            prop_oneof![
                2 => Just(Item::Line),
                1 => (
                    prop::collection::vec((any::<bool>(), inner.clone()), 1..4),
                    prop::option::of(inner),
                )
                    .prop_map(|(branches, otherwise)| Item::If { branches, otherwise }),
            ],
            0..4,
        )
    })
}

/// Renders a block, numbering marker lines, and returns the markers a
/// reference stack model keeps.
pub fn render(block: &[Item]) -> (String, Vec<String>) {
    fn walk(
        block: &[Item],
        visible: bool,
        next: &mut usize,
        text: &mut String,
        kept: &mut Vec<String>,
    ) {
        for item in block {
            match item {
                Item::Line => {
                    let marker = format!("L{next}");
                    *next += 1;
                    text.push_str(&marker);
                    text.push('\n');
                    if visible {
                        kept.push(marker);
                    }
                }
                Item::If {
                    branches,
                    otherwise,
                } => {
                    let mut taken = false;
                    for (i, (condition, body)) in branches.iter().enumerate() {
                        let keyword = if i == 0 { "%if" } else { "%elif" };
                        text.push_str(&format!("{keyword} {}\n", u8::from(*condition)));
                        let shown = visible && !taken && *condition;
                        taken |= *condition;
                        walk(body, shown, next, text, kept);
                    }
                    if let Some(body) = otherwise {
                        text.push_str("%else\n");
                        walk(body, visible && !taken, next, text, kept);
                    }
                    text.push_str("%endif\n");
                }
            }
        }
    }
    let (mut text, mut kept, mut next) = (String::new(), Vec::new(), 0);
    walk(block, true, &mut next, &mut text, &mut kept);
    (text, kept)
}
