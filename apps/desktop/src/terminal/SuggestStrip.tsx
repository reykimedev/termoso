import { Box, Typography, alpha } from "@mui/material";
import type { Uuid } from "@/ipc/types";
import { useSettings } from "@/ipc/hooks";
import { iconFor } from "./AutocompletePopup";
import { acceptSuggest, useTerminal } from "./store";
import type { TerminalTheme } from "./themes";

const HEIGHT = 24;
/** Below this pane width the strip shows only the highlighted suggestion. */
const NARROW = 480;

/**
 * One line glued to the prompt: the highlighted suggestion, the next ones
 * dimmed and a count. Sits above the cursor row, or below it on the top row.
 */
export function SuggestStrip({ paneId, theme }: { paneId: Uuid; theme: TerminalTheme }) {
  const strip = (useSettings().data?.suggestStyle ?? "bar") === "strip";
  const sg = useTerminal((s) => (strip && s.suggest?.paneId === paneId ? s.suggest : null));
  if (!sg) return null;
  const item = sg.items[sg.selected];
  if (!item) return null;
  const fg = theme.foreground;
  const narrow = sg.paneWidth < NARROW;
  const top = sg.top >= HEIGHT + 4 ? sg.top - HEIGHT - 2 : sg.top + sg.cellHeight + 2;
  const next = sg.items
    .filter((_, i) => i !== sg.selected)
    .slice(0, 3)
    .map((i) => i.label)
    .join("   ");

  return (
    <Box
      role="status"
      onMouseDown={(e) => e.preventDefault()}
      onClick={() => acceptSuggest()}
      sx={{
        position: "absolute",
        top,
        left: 6,
        right: 6,
        height: HEIGHT,
        zIndex: 5,
        display: "flex",
        alignItems: "center",
        gap: 1.25,
        px: 1,
        borderRadius: 1,
        border: 1,
        borderColor: alpha(fg, 0.12),
        bgcolor: theme.background,
        boxShadow: `inset 0 0 0 100px ${alpha(fg, 0.05)}`,
        color: fg,
        cursor: "pointer",
        overflow: "hidden",
      }}
    >
      <Box sx={{ display: "flex", alignItems: "center", gap: 0.75, minWidth: 0, flexShrink: 1 }}>
        {iconFor(item)}
        <Typography
          component="span"
          noWrap
          sx={{ fontFamily: "monospace", fontSize: 12.5, color: "primary.main" }}
        >
          {item.label}
        </Typography>
        {item.desc && !narrow && (
          <Typography component="span" noWrap sx={{ fontSize: 11.5, color: alpha(fg, 0.55) }}>
            {item.desc}
          </Typography>
        )}
      </Box>
      <Typography
        component="span"
        noWrap
        sx={{ flex: 1, minWidth: 0, fontFamily: "monospace", fontSize: 12, color: alpha(fg, 0.45) }}
      >
        {narrow ? "" : next}
      </Typography>
      <Typography
        component="span"
        noWrap
        sx={{ fontSize: 11, color: alpha(fg, 0.55), flexShrink: 0 }}
      >
        {`${sg.selected + 1}/${sg.items.length} · Tab`}
      </Typography>
    </Box>
  );
}
