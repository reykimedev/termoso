import { useState } from "react";
import { Box, Chip, InputBase, Stack, TextField, Typography } from "@mui/material";
import AddRoundedIcon from "@mui/icons-material/AddRounded";
import CheckRoundedIcon from "@mui/icons-material/CheckRounded";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import { SectionCard } from "@/components/ui";
import { useSnackbar } from "@/components/Snackbar";
import { IconPicker } from "@/hosts/IconPicker";
import { TagChip } from "@/hosts/TagChip";
import { TagsPopover } from "@/hosts/TagsPopover";
import { useTags } from "@/ipc/hooks";
import * as ipc from "@/ipc/commands";
import {
  errorMessage,
  KEY_USES,
  type KeyCard,
  type KeyOrganizeForm,
  type TagInfo,
} from "@/ipc/types";
import { tr } from "@/i18n";
import { KeyTypeGlyph } from "./KeychainPanels";

/** Display name of a key use; custom uses show as typed. */
export function keyUseLabel(u: string): string {
  switch (u) {
    case "ssh":
      return tr("SSH login");
    case "git":
      return tr("Git hosting");
    case "sign":
      return tr("Signing");
    case "auto":
      return tr("Automation");
    default:
      return u;
  }
}

/** Accent of a use chip: built-in uses get their own colour, custom ones the neutral chip. */
export function keyUseColor(u: string): string | null {
  switch (u) {
    case "ssh":
      return "#f59a23";
    case "git":
      return "#5aa9ff";
    case "sign":
      return "#a97bf5";
    case "auto":
      return "#3ecf8e";
    default:
      return null;
  }
}

/** Small use chip for cards and rows. */
export function KeyUseChip({
  use,
  selected,
  onClick,
  onDelete,
}: {
  use: string;
  selected?: boolean;
  onClick?: () => void;
  onDelete?: () => void;
}) {
  const accent = keyUseColor(use);
  return (
    <Chip
      size="small"
      label={keyUseLabel(use)}
      variant={selected === false ? "outlined" : "filled"}
      icon={selected ? <CheckRoundedIcon /> : undefined}
      onClick={onClick}
      onDelete={onDelete}
      sx={{
        borderRadius: 1.5,
        ...(selected !== false && accent
          ? { bgcolor: `${accent}26`, color: accent, "& .MuiChip-icon": { color: accent } }
          : {}),
      }}
    />
  );
}

/** Use chips plus tag chips: the third line of a key card. */
export function KeyMeta({ card, tags }: { card: KeyCard; tags: ReadonlyMap<string, TagInfo> }) {
  const tagList = card.tagIds.flatMap((id) => {
    const t = tags.get(id);
    return t ? [t] : [];
  });
  return (
    <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.5, mt: 0.5 }}>
      {card.uses.map((u) => (
        <KeyUseChip key={u} use={u} />
      ))}
      {tagList.map((t) => (
        <TagChip key={t.id} label={`#${t.label}`} color={t.color} />
      ))}
    </Box>
  );
}

const formOf = (card: KeyCard): KeyOrganizeForm => ({
  uses: card.uses,
  tagIds: card.tagIds,
  color: card.color,
  icon: card.icon,
  notes: card.notes,
});

/**
 * The key panel's Organize section: what the key is for, its tags, colour and
 * icon, and notes. Every change saves at once.
 */
export function KeyOrganizeSection({ card, readOnly }: { card: KeyCard; readOnly: boolean }) {
  const qc = useQueryClient();
  const snackbar = useSnackbar();
  const tags = useTags(card.vaultId);
  const [tagAnchor, setTagAnchor] = useState<HTMLElement | null>(null);
  const [newUse, setNewUse] = useState("");
  const [notes, setNotes] = useState(card.notes);
  const save = useMutation({
    mutationFn: (form: KeyOrganizeForm) => ipc.keyOrganize(card.id, form),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ["sshKeys"] });
      void qc.invalidateQueries({ queryKey: ["tags"] });
    },
    onError: (e) => snackbar.error(errorMessage(e)),
  });
  const patch = (p: Partial<KeyOrganizeForm>) => {
    if (readOnly) return;
    save.mutate({ ...formOf(card), notes, ...p });
  };

  const builtIn = KEY_USES as readonly string[];
  const custom = card.uses.filter((u) => !builtIn.includes(u));
  const toggleUse = (u: string) => {
    const on = card.uses.includes(u);
    patch({ uses: on ? card.uses.filter((x) => x !== u) : [...card.uses, u] });
  };
  const addUse = () => {
    const u = newUse.trim();
    if (!u) return;
    setNewUse("");
    if (card.uses.some((x) => x.toLowerCase() === u.toLowerCase())) return;
    patch({ uses: [...card.uses, u] });
  };
  const tagById = new Map((tags.data ?? []).map((t) => [t.id, t]));

  return (
    <SectionCard title={tr("Organize")}>
      <Stack spacing={1}>
        <Typography variant="caption" color="text.secondary">
          {tr("Used for")}
        </Typography>
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.75, alignItems: "center" }}>
          {builtIn.map((u) => (
            <KeyUseChip
              key={u}
              use={u}
              selected={card.uses.includes(u)}
              onClick={readOnly ? undefined : () => toggleUse(u)}
            />
          ))}
          {custom.map((u) => (
            <KeyUseChip
              key={u}
              use={u}
              selected
              onDelete={readOnly ? undefined : () => toggleUse(u)}
            />
          ))}
          {!readOnly && (
            <InputBase
              value={newUse}
              onChange={(e) => setNewUse(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter") {
                  e.preventDefault();
                  addUse();
                }
              }}
              onBlur={addUse}
              placeholder={tr("+ Custom use")}
              inputProps={{ "aria-label": tr("Custom use"), maxLength: 32 }}
              sx={{
                fontSize: 13,
                width: 130,
                px: 1,
                borderRadius: 1.5,
                border: 1,
                borderColor: "divider",
              }}
            />
          )}
        </Box>
        <Typography variant="caption" color="text.secondary">
          {tr("A key without uses is offered for SSH login. Custom uses only filter and group.")}
        </Typography>
      </Stack>

      <Stack spacing={1}>
        <Typography variant="caption" color="text.secondary">
          {tr("Tags")}
        </Typography>
        <Box sx={{ display: "flex", flexWrap: "wrap", gap: 0.75, alignItems: "center" }}>
          {card.tagIds.map((id) => {
            const t = tagById.get(id);
            return t ? (
              <TagChip
                key={id}
                label={`#${t.label}`}
                color={t.color}
                onDelete={
                  readOnly
                    ? undefined
                    : () => patch({ tagIds: card.tagIds.filter((x) => x !== id) })
                }
              />
            ) : null;
          })}
          {!readOnly && (
            <Chip
              size="small"
              variant="outlined"
              icon={<AddRoundedIcon />}
              label={tr("Add tag")}
              onClick={(e) => setTagAnchor(e.currentTarget)}
            />
          )}
        </Box>
      </Stack>
      <TagsPopover
        anchor={tagAnchor}
        vaultId={card.vaultId}
        selected={new Set(card.tagIds)}
        allowCreate
        title={tr("Tags (shared with hosts)")}
        onToggle={(t, on) =>
          patch({ tagIds: on ? [...card.tagIds, t.id] : card.tagIds.filter((x) => x !== t.id) })
        }
        onCreated={(id) => patch({ tagIds: [...card.tagIds, id] })}
        onClose={() => setTagAnchor(null)}
      />

      <Box sx={{ display: "flex", gap: 1.5, alignItems: "center" }}>
        <IconPicker
          value={card.icon}
          onChange={(icon) => patch({ icon })}
          color={card.color}
          onColorChange={(color) => patch({ color })}
          disabled={readOnly}
          autoLabel={tr("Automatic (key type)")}
          fallback={<KeyTypeGlyph card={card} />}
        />
        <Typography variant="body2" color="text.secondary">
          {tr("Icon and colour of the key's tile")}
        </Typography>
      </Box>

      <TextField
        value={notes}
        onChange={(e) => setNotes(e.target.value)}
        onBlur={() => {
          if (notes !== card.notes) patch({ notes });
        }}
        multiline
        minRows={2}
        maxRows={6}
        placeholder={tr("Notes")}
        slotProps={{ htmlInput: { "aria-label": tr("Notes"), readOnly, maxLength: 4000 } }}
      />
    </SectionCard>
  );
}
