import { useState } from "react";
import { Alert, Box, ButtonBase, Paper, Stack, Typography } from "@mui/material";
import type { DashCard, Dashboard } from "@/ipc/types";
import { ObjectPage } from "./ObjectPage";
import { StateDot, TableTabs, TableView } from "./TableView";

// Draws a labterm_dash::model::Dashboard. Cells arrive formatted; this only lays them out. Shared
// by every source (Kubernetes, Docker, plugins later) and by Labterm Web.

function CardTile({ card, onOpen }: { card: DashCard; onOpen?: () => void }) {
  const body = (
    <>
      <Stack direction="row" spacing={1} sx={{ alignItems: "center" }}>
        <StateDot state={card.state} />
        <Typography variant="caption" color="text.secondary" noWrap>
          {card.label}
        </Typography>
      </Stack>
      <Typography variant="h5" sx={{ mt: 0.5, fontVariantNumeric: "tabular-nums" }}>
        {card.value}
      </Typography>
      {card.detail && (
        <Typography variant="caption" color="text.secondary">
          {card.detail}
        </Typography>
      )}
    </>
  );
  return (
    <Paper variant="outlined" sx={{ minWidth: 130, flex: "1 1 130px", display: "flex" }}>
      {onOpen ? (
        <ButtonBase
          onClick={onOpen}
          sx={{
            p: 1.5,
            width: 1,
            display: "block",
            textAlign: "left",
            borderRadius: 1,
            "&:hover": { bgcolor: "action.hover" },
          }}
        >
          {body}
        </ButtonBase>
      ) : (
        <Box sx={{ p: 1.5 }}>{body}</Box>
      )}
    </Paper>
  );
}

/**
 * Cards, warnings and one table at a time. Opening a row's object shows its page instead
 * (`ObjectPage`); the overview stays mounted below it, so its filters survive the way back.
 */
export function DashboardView({
  dash,
  query,
  yamlOf,
}: {
  dash: Dashboard;
  query: string;
  /** Opens an object's YAML; null for a kind it can't be read for. */
  yamlOf?: (object: string) => (() => void) | null;
}) {
  const [tab, setTab] = useState(0);
  // A card opens its table with "Problems only" on; `visit` remounts the table for that.
  const [visit, setVisit] = useState({ n: 0, problems: false });
  const [path, setPath] = useState<string[]>([]);
  const index = Math.min(tab, dash.tables.length - 1);
  const table = dash.tables[index];
  const object = path[path.length - 1];
  const openCard = (card: DashCard) => {
    const i = dash.tables.findIndex((t) => t.id === card.table);
    if (i < 0) return;
    const bad = dash.tables[i]?.rows.some((r) => r.state === "failing" || r.state === "warning");
    setTab(i);
    setVisit((v) => ({
      n: v.n + 1,
      problems: !!bad && card.table !== "problems" && card.state !== "ok",
    }));
  };
  return (
    <>
      {object !== undefined && (
        <ObjectPage
          key={object}
          dash={dash}
          path={path}
          query={query}
          onPath={setPath}
          onYaml={yamlOf?.(object) ?? undefined}
        />
      )}
      <Stack
        spacing={2}
        className="labterm-selectable"
        sx={{ minWidth: 0, display: object === undefined ? undefined : "none" }}
      >
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 1.5 }}>
          {dash.cards.map((c) => (
            <CardTile
              key={c.id}
              card={c}
              onOpen={dash.tables.some((t) => t.id === c.table) ? () => openCard(c) : undefined}
            />
          ))}
        </Box>
        {(dash.warnings ?? []).map((w) => (
          <Alert key={w} severity="warning" variant="outlined" sx={{ py: 0 }}>
            {w}
          </Alert>
        ))}
        {dash.notes.map((n, i) => (
          <Alert key={i} severity="info" variant="outlined" sx={{ py: 0 }}>
            {n}
          </Alert>
        ))}
        <TableTabs
          tables={dash.tables}
          value={Math.max(index, 0)}
          onChange={(v) => {
            setTab(v);
            setVisit((x) => ({ n: x.n + 1, problems: false }));
          }}
          query={query}
        />
        {table && (
          <TableView
            key={`${table.id}:${visit.n}`}
            table={table}
            query={query}
            startWithProblems={visit.problems}
            onOpenObject={(o) => setPath([o])}
          />
        )}
      </Stack>
    </>
  );
}
