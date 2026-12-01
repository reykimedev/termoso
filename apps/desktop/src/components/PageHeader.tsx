import { Box } from "@mui/material";
import type { ReactNode } from "react";
import { useScrollMemory } from "@/lib/scrollMemory";
import { Toolbar } from "./ui";

/** Page toolbar under the top bar: primary actions left, filters / view controls right. */
export function PageHeader({ actions, trailing }: { actions?: ReactNode; trailing?: ReactNode }) {
  return <Toolbar trailing={trailing}>{actions}</Toolbar>;
}

export function PageBody({
  children,
  padded = true,
  scrollKey,
}: {
  children: ReactNode;
  padded?: boolean;
  /** Keeps the scroll position under this key when the page closes and opens again. */
  scrollKey?: string;
}) {
  const scrollRef = useScrollMemory(scrollKey ?? "");
  return (
    <Box
      ref={scrollKey ? scrollRef : undefined}
      sx={{
        flex: 1,
        minHeight: 0,
        overflowY: "auto",
        px: padded ? 2 : 0,
        py: padded ? 2 : 0,
        display: "flex",
        flexDirection: "column",
        gap: 1.5,
      }}
    >
      {children}
    </Box>
  );
}

export function Page({ children }: { children: ReactNode }) {
  return (
    // minWidth 0 lets a page shrink with the window instead of growing past it.
    <Box sx={{ flex: 1, minHeight: 0, minWidth: 0, display: "flex", flexDirection: "column" }}>
      {children}
    </Box>
  );
}
