import { useState } from "react";
import { Button, type ButtonProps } from "@mui/material";
import ContentCopyRoundedIcon from "@mui/icons-material/ContentCopyRounded";
import { tr } from "@/i18n";
import { copyToClipboard } from "@/lib/clipboard";

/** "Copy" for an error shown in a pane, so it can go into a bug report. */
export function CopyErrorButton({
  text,
  ...props
}: { text: string } & Omit<ButtonProps, "onClick" | "children">) {
  const [copied, setCopied] = useState(false);
  return (
    <Button
      size="small"
      startIcon={<ContentCopyRoundedIcon fontSize="small" />}
      {...props}
      onClick={() =>
        void copyToClipboard(text)
          .then(() => setCopied(true))
          // No clipboard: the message stays selectable.
          .catch(() => undefined)
      }
    >
      {copied ? tr("Copied") : tr("Copy")}
    </Button>
  );
}
