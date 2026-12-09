import {
  FormControlLabel,
  IconButton,
  MenuItem,
  Switch,
  TextField,
  Tooltip,
  Typography,
} from "@mui/material";
import CloseRoundedIcon from "@mui/icons-material/CloseRounded";
import { Field, SectionCard } from "@/components/ui";
import type { HostDocker } from "@/ipc/types";
import { tr } from "@/i18n";

const PROJECT = /^[a-z0-9_-]{1,128}$/;
const SOCKET = /^\/[A-Za-z0-9/._@-]{1,255}$/;

export function dockerSectionValid(d: HostDocker | null | undefined): boolean {
  if (!d) return true;
  const socket = d.socket?.trim() ?? "";
  const project = d.project?.trim() ?? "";
  return (
    (socket === "" || (SOCKET.test(socket) && !socket.split("/").includes(".."))) &&
    (project === "" || PROJECT.test(project))
  );
}

/**
 * A host's Docker section: a read-only dashboard of its containers and Compose stacks,
 * read over the SSH section's connection.
 */
export function DockerSectionCard({
  value,
  onChange,
  onRemove,
}: {
  value: HostDocker;
  onChange: (v: HostDocker) => void;
  onRemove: () => void;
}) {
  const cli = value.source === "cli";
  const socket = value.socket ?? "";
  const project = value.project ?? "";
  return (
    <SectionCard
      title={tr("Docker")}
      action={
        <Tooltip title={tr("Remove Docker")}>
          <IconButton size="small" aria-label={tr("Remove Docker")} onClick={onRemove}>
            <CloseRoundedIcon fontSize="small" />
          </IconButton>
        </Tooltip>
      }
    >
      <Typography variant="caption" color="text.secondary">
        {tr(
          "A read-only dashboard of this host's containers and Compose stacks, read over SSH. Open it from the host's menu.",
        )}
      </Typography>
      <Field label={tr("Read through")}>
        <TextField
          select
          value={cli ? "cli" : "api"}
          onChange={(e) => onChange({ ...value, source: e.target.value })}
          helperText={
            cli
              ? tr("Runs docker commands; the SSH user needs docker rights or passwordless sudo.")
              : tr(
                  "The Engine API over SSH to the socket; the SSH user must be allowed to open it (docker group).",
                )
          }
        >
          <MenuItem value="api">{tr("Engine API (socket)")}</MenuItem>
          <MenuItem value="cli">{tr("docker command")}</MenuItem>
        </TextField>
      </Field>
      {cli ? (
        <FormControlLabel
          control={
            <Switch
              checked={!!value.sudo}
              onChange={(e) => onChange({ ...value, sudo: e.target.checked })}
            />
          }
          label={tr("Run with sudo (passwordless only)")}
        />
      ) : (
        <Field label={tr("Socket")}>
          <TextField
            value={socket}
            placeholder="/var/run/docker.sock"
            onChange={(e) => onChange({ ...value, socket: e.target.value || null })}
            error={!dockerSectionValid({ socket })}
            helperText={tr("Rootless Docker: /run/user/<uid>/docker.sock")}
          />
        </Field>
      )}
      <Field label={tr("Compose project")}>
        <TextField
          value={project}
          placeholder={tr("All containers")}
          onChange={(e) => onChange({ ...value, project: e.target.value || null })}
          error={!dockerSectionValid({ project })}
          helperText={tr("Only show this Compose project's containers.")}
        />
      </Field>
    </SectionCard>
  );
}
