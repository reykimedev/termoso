//! What a dashboard shows, independent of where it came from.
//!
//! Cells arrive formatted (`"3/3"`, `"1.2 GiB"`, `"4d"`), with a sort key where ordering by the
//! text would be wrong, so every client draws them the same way without its own formatting code.

use serde::{Deserialize, Serialize};

/// One scale for every state on every client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ok,
    Unknown,
    Warning,
    Failing,
}

impl State {
    /// The worse of two states.
    pub fn worst(self, other: State) -> State {
        self.max(other)
    }
}

/// A whole dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dashboard {
    /// How it was read, shown under the title (`kubectl on k3s-1`, `API via NetBird "home"`).
    pub source: String,
    /// The worst state of the cards.
    pub state: State,
    pub cards: Vec<Card>,
    pub tables: Vec<Table>,
    /// Things that could not be read (no metrics server, a forbidden list); shown as hints.
    pub notes: Vec<String>,
}

/// A count with a state at the top of the dashboard.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Card {
    pub id: String,
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub state: State,
}

/// A list of things (nodes, pods, events).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Table {
    pub id: String,
    pub title: String,
    pub columns: Vec<Column>,
    pub rows: Vec<Row>,
    /// Column whose values the client offers as a filter (the namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Column {
    pub id: String,
    pub label: String,
    /// Right-aligned and sorted by [`Cell::sort`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub numeric: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    /// Stable across refreshes (`namespace/name`), so a client keeps the selection.
    pub id: String,
    pub state: State,
    /// One per column, in column order.
    pub cells: Vec<Cell>,
    /// Shown when the row is opened.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Detail>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Cell {
    pub text: String,
    /// Draws the cell as a state chip.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<State>,
    /// Sort key for numeric columns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sort: Option<f64>,
}

impl Cell {
    pub fn text(t: impl Into<String>) -> Self {
        Cell {
            text: t.into(),
            state: None,
            sort: None,
        }
    }

    pub fn state(t: impl Into<String>, s: State) -> Self {
        Cell {
            text: t.into(),
            state: Some(s),
            sort: None,
        }
    }

    pub fn num(t: impl Into<String>, sort: f64) -> Self {
        Cell {
            text: t.into(),
            state: None,
            sort: Some(sort),
        }
    }

    pub fn empty() -> Self {
        Cell::text("")
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detail {
    pub label: String,
    pub value: String,
}

impl Detail {
    pub fn new(label: impl Into<String>, value: impl Into<String>) -> Self {
        Detail {
            label: label.into(),
            value: value.into(),
        }
    }
}

pub(crate) fn col(id: &str, label: &str) -> Column {
    Column {
        id: id.into(),
        label: label.into(),
        numeric: false,
    }
}

pub(crate) fn num_col(id: &str, label: &str) -> Column {
    Column {
        id: id.into(),
        label: label.into(),
        numeric: true,
    }
}
