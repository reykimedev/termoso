import { useId, useState, type MouseEvent } from "react";
import { Box, IconButton, Popover, Tooltip, Typography } from "@mui/material";
import HelpOutlineRoundedIcon from "@mui/icons-material/HelpOutlineRounded";

import { HELP, type HelpTopic } from "@/help/topics";
import { tr } from "@/i18n";

/**
 * Small "?" next to a setting that opens a short explanation. A click
 * popover, not a hover tooltip, so it works with touch in Labterm Web and
 * the text can run to a few sentences.
 */
export function HelpTip({ topic }: { topic: HelpTopic }) {
  const [anchor, setAnchor] = useState<HTMLElement | null>(null);
  const id = useId();
  const help = HELP[topic];
  const title = tr(help.title);
  return (
    <>
      <Tooltip title={tr("What is this?")} enterDelay={500}>
        <IconButton
          size="small"
          aria-label={tr("Help: {title}", { title })}
          aria-describedby={anchor ? id : undefined}
          onClick={(e: MouseEvent<HTMLElement>) => {
            // Rows and labels are often clickable themselves.
            e.preventDefault();
            e.stopPropagation();
            setAnchor(e.currentTarget);
          }}
          sx={{ p: 0.25, ml: 0.25, color: "text.secondary", verticalAlign: "-3px" }}
        >
          <HelpOutlineRoundedIcon sx={{ fontSize: 16 }} />
        </IconButton>
      </Tooltip>
      <Popover
        id={id}
        open={anchor !== null}
        anchorEl={anchor}
        onClose={() => setAnchor(null)}
        onClick={(e) => e.stopPropagation()}
        anchorOrigin={{ vertical: "bottom", horizontal: "left" }}
        transformOrigin={{ vertical: "top", horizontal: "left" }}
        slotProps={{ paper: { sx: { maxWidth: 360, p: 2 } } }}
      >
        <Typography variant="subtitle2" sx={{ mb: 1 }}>
          {title}
        </Typography>
        <Box sx={{ display: "flex", flexDirection: "column", gap: 1 }}>
          {help.body.map((p) => (
            <Typography key={p} variant="body2" color="text.secondary">
              {tr(p)}
            </Typography>
          ))}
        </Box>
      </Popover>
    </>
  );
}
