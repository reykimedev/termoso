# Cluster dashboards

A **cluster** is a vault item for a Kubernetes cluster. Opening it shows a
dashboard tab: cards for nodes, pods, workloads, warning events and (when
metrics-server runs) CPU and memory, then tables for nodes, workloads, pods
and events with a namespace filter, sorting and row details.

Status: step 1 of the plan in the design doc. The dashboard only reads. It
works on desktop, Android and iOS (both sources) and in Labterm Web (kubectl
source), with the resources browser and the monitoring tools below. Next
comes one Policies view (network policies and Kyverno policies and reports);
Docker, `kube login` (OIDC), watches and actions follow.

## Sources

A cluster is read one of two ways:

- **kubectl on an SSH host:** Labterm connects to one of the vault's SSH
  hosts and runs `kubectl get ... -o json` there (only `get`, never anything
  that changes the cluster). It uses that host's kubeconfig and, optionally,
  a context and a namespace list. Nothing about the cluster's sign-in is
  stored in Labterm. Works on every client that has SSH.
- **Kubernetes API:** Labterm talks to the API server itself, with a bearer
  token or a client certificate stored (encrypted) in the cluster item. It
  reaches the server like a host: directly, through the cluster's VPN network,
  or through an SSH host (`direct-tcpip`). Desktop, Android and iOS; Labterm
  Web shows "not in the browser yet".

Exec plugins in a kubeconfig (`kubelogin`, `aws eks get-token`, ...) are
never run. Import marks those contexts as unsupported; desktop support with
a per-device approval comes in a later step.

## Resources

The **Resources** switch next to **Overview** browses every kind the cluster
can list, custom resources (CRDs) included:

- **Kinds** come from API discovery (`/api/v1`, `/apis` and each group's
  preferred version) or `kubectl api-resources --verbs=list`. A group whose
  aggregated API is down is skipped, not an error. Common kinds come first,
  then the rest by API group.
- **Lists** use the columns kubectl shows: the API source asks for the
  server-side `Table` form (`as=Table`, `includeObject=Metadata`), the kubectl
  source runs `kubectl get -o wide` and splits its columns. A list stops at
  2000 objects and says so. Namespaced kinds get a namespace filter; the
  cluster's namespace list limits what is read. Quotas and limit ranges are
  ordinary kinds here.
- **YAML** of one object (`get`, never `edit`): `managedFields` and the
  last-applied annotation are left out, and a Secret's `data` and
  `stringData` values read `(hidden)` until **Show values**, which reads the
  object again. Copy puts the YAML on the clipboard (on Android, marked
  sensitive for revealed Secrets).

The browser reads only when asked (picking a kind, refresh, opening an
object); the overview's 5-second polling pauses while it is shown. Kind,
namespace and object names are checked before they reach the API path or
the kubectl command line, and are single-quoted for the shell.

## Monitoring: Alertmanager, VictoriaLogs, Grafana

A cluster tab shows **Alerts** and **Logs** next to Overview and Resources
when the cluster has them:

- **Alertmanager** (`/api/v2/alerts`): a card with the firing alerts by
  severity and a table (severity, alert, namespace, target, since, summary;
  description, runbook and labels in the row). Silenced and inhibited alerts
  are listed as such; always-on alerts (Watchdog, InfoInhibitor) are left
  out. Read every 30 seconds while the view is on screen. Nothing is
  silenced or changed from Labterm.
- **VictoriaLogs** (`/select/logsql/query`): a LogsQL query over the last
  5 minutes to 7 days, newest lines first, at most 500. Namespace, pod and
  container come from the usual Kubernetes log fields; every field is in the
  row. Runs when asked.
- **Grafana**: a button that opens a host's web link in the in-app browser
  (desktop and Android), with that link's reach and certificate pins. No
  panels are drawn in Labterm.

Alertmanager and VictoriaLogs are reached through the API server's **service
proxy** (`/api/v1/namespaces/<ns>/services/<name>:<port>/proxy/...`), so they
use the cluster's own sign-in, CA pin and way in; the sign-in needs the
`services/proxy` right on those Services. The kubectl source uses `kubectl
get --raw` on the same paths. Nothing about the tools needs its own
credential.

They are found by their usual Service names (`*alertmanager*` on 9093 or a
`web`/`http-web` port; `victoria-logs`, `vlsingle`, `vlselect` on 9428 or
9471) once per tab. The cluster editor's **Monitoring** section can name
them instead (`[https://]namespace/service:port[/path]`, like
`monitoring/alertmanager:9093`) or turn one off (`off`), and picks the web
link for Grafana. A tool outside the cluster, reached only by its own URL,
is not read yet.

## Trust

The API source never trusts on first use. The cluster's CA (PEM) must be
pinned before Labterm connects:

- from the kubeconfig on import (`certificate-authority-data`),
- with **Read CA over SSH** from a control-plane host (kubeadm
  `/etc/kubernetes/pki/ca.crt`, k3s and RKE2 `server-ca.crt`), desktop only,
- or pasted.

Only that CA is trusted for the connection, and the token or client
certificate is sent only after the TLS handshake checked it. A cluster
without a CA pin does not connect.

## Import

**Import kubeconfig** takes a pasted or chosen kubeconfig, lists its contexts
and creates one cluster per picked context with its server, CA, default
namespace and token or client certificate. The kubeconfig itself is not
stored.

## Polling

A dashboard tab reads every 5 seconds only while it is visible, and keeps
one connection per tab. It can be paused and refreshed by hand. Closing the
tab or locking the vault closes the connection.

## Code

- `crates/labterm-dash`: sans-IO model and parsers (kubectl output, API
  answers, a small HTTP/1.1 reader, kubeconfig). Builds for wasm32.
- `labterm-proto` `Cluster` entity (kind `cluster`), synced and in backups.
- `labterm_client::clusters`: list/save/delete/import; with feature
  `dashboards` the kubectl and API readers (TLS through tokio-rustls with a
  pinned root store).
- Desktop: `src-tauri/src/clusters.rs`, `src/dashboard/`.
- Resources: `labterm_dash::resources` (discovery, `Table` and kubectl text
  parsing, YAML with hidden Secret values), `labterm_client::clusters`
  `kinds_*`, `list_*`, `object_*`; desktop `cluster_kinds`, `cluster_list`,
  `cluster_object` and `src/dashboard/ResourcesView.tsx`.
- Monitoring: `labterm_dash::tools` (proxy paths, finding the Services,
  Alertmanager and VictoriaLogs answers, settings), `labterm_client::clusters`
  `tools_*`, `alerts_*`, `logs_*`; `Cluster.tools` in labterm-proto; desktop
  `cluster_tools`, `cluster_alerts`, `cluster_logs` and
  `src/dashboard/ToolViews.tsx`.
- Labterm Web: `labterm-web-wasm` `Sftp.kubeRead`, `kubeKinds`, `kubeList`,
  `kubeGet`, `kubeTools`, `kubeAlerts`, `kubeLogs`, `kubeconfigParse` and
  `clusterToolSpec`, overlay `backend/clusters.ts`.
- Android and iOS: `labterm-mobile` `clusters` (`ClusterView` keeps the SSH
  connection between reads; `kinds`, `list_objects`, `object_yaml` for the
  resources browser; `tools`, `alerts`, `logs` for monitoring), `ui/clusters/` (Android: Clusters tab on the
  Hosts screen) and `UI/Clusters/` (iOS: Clusters under Kubernetes on the
  vault's hosts page). "Read CA over SSH" is desktop only for now; paste the
  CA or import it with the kubeconfig.
