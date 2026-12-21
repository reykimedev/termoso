import { useState } from "react";
import { Box } from "@mui/material";
import { IS_MAC, MAC_TRAFFIC_LIGHTS_WIDTH } from "@/lib/platform";
import { sizes } from "@/theme/theme";
import { useTerminal } from "@/terminal/store";
import { PaneTools, TerminalTopTab, WindowGrip } from "./TopBar";
import { WindowControls } from "./WindowControls";

/**
 * Title bar of a tab window ("Open in new window"): its terminal tabs, the pane
 * tools and the window buttons. Vaults, SFTP and new tabs stay in the main window.
 */
export function TabWindowBar() {
  const tabs = useTerminal((s) => s.tabs);
  const activeTabId = useTerminal((s) => s.activeTabId);
  const active = tabs.find((t) => t.id === activeTabId);
  const [dragging, setDragging] = useState<string | null>(null);
  return (
    <Box
      data-tauri-drag-region
      sx={{
        display: "flex",
        alignItems: "stretch",
        height: sizes.topbar,
        flexShrink: 0,
        bgcolor: "surface.lowest",
        borderBottom: 1,
        borderColor: "border.light",
        // Room for the native traffic lights, as in the main window.
        pl: IS_MAC ? `${MAC_TRAFFIC_LIGHTS_WIDTH}px` : 1,
        userSelect: "none",
      }}
    >
      <Box
        data-tauri-drag-region
        sx={{
          flex: 1,
          minWidth: 0,
          display: "flex",
          alignItems: "stretch",
          overflowX: "auto",
          "&::-webkit-scrollbar": { height: 0 },
        }}
      >
        {tabs.map((t) => (
          <TerminalTopTab
            key={t.id}
            tab={t}
            active={t.id === activeTabId}
            dragging={dragging}
            onDragState={setDragging}
            onGhost={() => undefined}
          />
        ))}
      </Box>
      <WindowGrip />
      {active && <PaneTools tab={active} />}
      {!IS_MAC && <WindowControls />}
    </Box>
  );
}
