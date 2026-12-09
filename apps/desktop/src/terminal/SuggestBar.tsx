import { useEffect, useRef } from "react";
import { Box, Typography, alpha } from "@mui/material";
import type { Uuid } from "@/ipc/types";
import { tr } from "@/i18n";
import { iconFor } from "./AutocompletePopup";
import { acceptSuggest, selectSuggest, useTerminal } from "./store";
import { tabGoesToShell } from "./suggestKeys";
import type { TerminalTheme } from "./themes";

export const SUGGEST_BAR_HEIGHT = 32;
/** Below this pane width only the highlighted chip keeps its description. */
const NARROW = 560;

function Key({ children, theme }: { children: string; theme: TerminalTheme }) {
  return (
    <Box
      component="kbd"
      sx={{
        fontFamily: "inherit",
        fontSize: 10.5,
        lineHeight: "16px",
        px: 0.5,
        borderRadius: 0.75,
        border: 1,
        borderColor: alpha(theme.foreground, 0.18),
        color: alpha(theme.foreground, 0.7),
      }}
    >
      {children}
    </Box>
  );
}

/**
 * Suggestions as a row of chips under the terminal. The pane keeps this row
 * while suggestions are on, so the terminal does not resize as you type.
 */
export function SuggestBar({ paneId, theme }: { paneId: Uuid; theme: TerminalTheme }) {
  const sg = useTerminal((s) => (s.suggest?.paneId === paneId ? s.suggest : null));
  const rowRef = useRef<HTMLDivElement>(null);
  const fg = theme.foreground;

  useEffect(() => {
    if (!sg) return;
    const el = rowRef.current?.children[sg.selected];
    if (el instanceof HTMLElement) el.scrollIntoView({ block: "nearest", inline: "nearest" });
  }, [sg]);

  const narrow = (sg?.paneWidth ?? Infinity) < NARROW;

  return (
    <Box
      role="listbox"
      aria-label={tr("Suggestions")}
      aria-orientation="horizontal"
      onMouseDown={(e) => e.preventDefault()}
      sx={{
        height: SUGGEST_BAR_HEIGHT,
        flexShrink: 0,
        display: "flex",
        alignItems: "center",
        gap: 0.75,
        pl: 0.75,
        pr: 0.75,
        borderTop: 1,
        borderColor: alpha(fg, 0.1),
        bgcolor: alpha(fg, 0.035),
        color: fg,
        overflow: "hidden",
      }}
    >
      <Box
        ref={rowRef}
        sx={{
          flex: 1,
          minWidth: 0,
          display: "flex",
          alignItems: "center",
          gap: 0.5,
          overflowX: "auto",
          scrollbarWidth: "none",
          "&::-webkit-scrollbar": { display: "none" },
        }}
      >
        {sg?.items.map((item, i) => {
          const selected = i === sg.selected;
          return (
            <Box
              key={`${item.kind}:${item.label}`}
              role="option"
              aria-selected={selected}
              title={item.desc}
              onMouseEnter={() => selectSuggest(i)}
              onClick={() => acceptSuggest(i)}
              sx={{
                display: "flex",
                alignItems: "center",
                gap: 0.75,
                height: 24,
                px: 1,
                flexShrink: 0,
                borderRadius: 1,
                cursor: "pointer",
                border: 1,
                borderColor: selected ? (t) => alpha(t.palette.primary.main, 0.5) : "transparent",
                bgcolor: selected ? (t) => alpha(t.palette.primary.main, 0.16) : "transparent",
                "&:hover": { bgcolor: selected ? undefined : alpha(fg, 0.08) },
              }}
            >
              {!narrow && i < 9 && (
                <Typography
                  component="span"
                  sx={{ fontFamily: "monospace", fontSize: 10.5, color: alpha(fg, 0.5) }}
                >
                  {i + 1}
                </Typography>
              )}
              {iconFor(item)}
              <Typography
                component="span"
                noWrap
                sx={{ fontFamily: "monospace", fontSize: 12.5, maxWidth: 360 }}
              >
                {item.label}
              </Typography>
              {item.desc && (selected || !narrow) && (
                <Typography
                  component="span"
                  noWrap
                  sx={{ fontSize: 11.5, color: alpha(fg, 0.55), maxWidth: 200 }}
                >
                  {item.desc}
                </Typography>
              )}
            </Box>
          );
        })}
        {!sg && (
          <Typography noWrap sx={{ fontSize: 11.5, color: alpha(fg, 0.45), pl: 0.5 }}>
            {tr("Suggestions show here as you type")}
          </Typography>
        )}
      </Box>
      {sg && (
        <Box
          sx={{
            display: "flex",
            alignItems: "center",
            gap: 0.5,
            pl: 0.75,
            borderLeft: 1,
            borderColor: alpha(fg, 0.1),
            fontSize: 11,
            color: alpha(fg, 0.55),
            whiteSpace: "nowrap",
          }}
        >
          {/* Tab completes in the shell while a history line is highlighted. */}
          {!tabGoesToShell(sg.items[sg.selected]?.kind, sg.picked) && <Key theme={theme}>Tab</Key>}
          {!narrow && (
            <>
              <Key theme={theme}>Alt</Key>
              <Key theme={theme}>↑</Key>
              <Key theme={theme}>↓</Key>
            </>
          )}
        </Box>
      )}
    </Box>
  );
}
