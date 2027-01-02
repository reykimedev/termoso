//! What a dashboard shows, independent of where it came from.
//!
//! Cells arrive formatted (`"3/3"`, `"1.2 GiB"`, `"4d"`), with a sort key where ordering by the
//! text would be wrong, so every client draws them the same way without its own formatting code.

use serde::{Deserialize, Serialize};

/// One scale for every state on every client.
#[derive(
    Debug, Default, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Ok,
    #[default]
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
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Dashboard {
    /// How it was read, shown under the title (`kubectl on k3s-1`, `API via NetBird "home"`).
    pub source: String,
    /// The worst state of the cards.
    pub state: State,
    pub cards: Vec<Card>,
    pub tables: Vec<Table>,
    /// Parts that could not be read and why (a forbidden list): what is shown is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Hints that need no action (no metrics-server).
    pub notes: Vec<String>,
}

/// A count with a state at the top of the dashboard.
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Card {
    pub id: String,
    pub label: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub state: State,
    /// Id of the table this card counts; a click on the card opens it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub table: Option<String>,
}

/// A list of things (nodes, pods, events).
#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Table {
    pub id: String,
    pub title: String,
    pub columns: Vec<Column>,
    pub rows: Vec<Row>,
    /// Column whose values the client offers as a filter (the namespace).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    /// Columns worth grouping the rows by. Empty = only [`Table::filter`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Column {
    pub id: String,
    pub label: String,
    /// Right-aligned and sorted by [`Cell::sort`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub numeric: bool,
}

#[derive(Debug, Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    /// Stable across refreshes (`namespace/name`), so a client keeps the selection.
    pub id: String,
    pub state: State,
    /// One per column, in column order.
    pub cells: Vec<Cell>,
    /// Shown when the row is opened.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Detail>,
    /// The object this row leads to, as `Kind/namespace/name` (`Kind/name` when cluster-wide).
    /// Clients open its page: the object's own row, and every table's rows [`Row::related`] to
    /// it. When `related` names it too, the row is only *about* the object (a problem, an event).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<String>,
    /// Objects this row belongs to: its namespace, node, workload, ...
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related: Vec<String>,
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
