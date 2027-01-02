# Cluster dashboards

A **cluster** is a vault item for a Kubernetes cluster. Opening it shows a
dashboard tab: cards for [problems](#problems), nodes, pods, workloads,
warning events and (when metrics-server runs) CPU and memory, then tables for
problems, nodes, workloads, pods, namespaces, containers, jobs and cron jobs,
volume claims and warning events. A click on a card opens its table, and a
click on an object opens [its page](#object-pages).

Status: step 1 of the plan in the design doc. The dashboard only reads. It
works on desktop, Android and iOS (both sources) and in Labterm Web (kubectl
source), with the resources browser, the Policies view and the monitoring
tools below. The read-only [Docker dashboard](#docker) is step 2. `kube login`
(OIDC), watches and actions follow.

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

## Problems

The first table says what is wrong, one row per cause, in plain words with
what usually helps:

- **Pods** that keep crashing (with the exit code explained and the
  container's last message), ran out of memory, can't pull their image, miss a
  ConfigMap or Secret, can't be scheduled, were evicted, hang while starting or
  stopping, are not ready, or restarted in the last hour. Init containers
  count too. Pods of one workload with the same problem are one row.
- **Workloads** that can't create pods (a quota, a policy), whose rollout is
  stuck, or that have too few pods ready for no reason a pod shows.
- **Jobs** that failed, unless their cron job succeeded since.
- **Nodes** that are not ready, low on memory, disk or process ids, without
  network, or cordoned.
- **Volume claims** that are lost, or that a pod waits for.

Opening a row shows the affected pods and the latest warning events about them.
Anything younger than two minutes counts as settling, not as a problem. Failed
pods that Kubernetes keeps after their workload recovered are a warning
("Old failed pods").

When a list can't be read, the dashboard says which one, why, and what to do
about it, once per cause. Its card then shows `?` instead of a zero that looks
like good news. When nothing can be read (the sign-in expired, the API server is
down), there is one error instead of an empty dashboard, and the last successful
read stays below it.

## Object pages

Opening a workload, pod, node, namespace, job, cron job or volume claim shows
its page: its facts, its problems, links to what it belongs to, and every table
with only the rows that belong to it (a Deployment's pods, containers, volumes
and events; everything on a node). **YAML** reads the object as the resources
browser does. From there every other object opens the same way, and the path at
the top leads back; the overview keeps its filters.

The page uses the dashboard's last read, so it opens at once, updates with the
dashboard and adds no load on the API server. ReplicaSets are not read: a pod's
Deployment is found from its ReplicaSet's name. Reading jobs, cron jobs and
volume claims needs the right to list them, which the `view` ClusterRole has.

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

## Policies

The **Policies** view reads the cluster's NetworkPolicies, pods and
namespaces, and works out what the policies allow. It shows what the
policies say, not live traffic, and only plain `networking.k8s.io/v1`
(Cilium and Calico policies are not read yet).

- **Namespaces**: policies, pods, how many pods are limited for ingress and
  egress, default deny (a policy for all pods with no rules), and which
  namespaces can reach some pod there (`anywhere` when a pod is open or a
  rule has no `from`; `CIDR` for an `ipBlock`).
- **Network policies**: the pods each one selects and its ingress and egress
  rules; open a row for the rules in words with the pods they match now.
- **Pods**: for each running pod, ingress and egress (`open`, `deny all`, or
  the number of rules), the policies that select it, and on opening the
  sources and destinations with ports.

Namespace selectors need the namespaces' labels; when the sign-in may not
list namespaces, they only match by `kubernetes.io/metadata.name`.

When the cluster runs **Kyverno**, the view also shows a "Policy violations"
card and two tables: ClusterPolicies and Policies (`kyverno.io/v1`) with mode
(Enforce or Audit, per rule where set), background scan, ready, rules and
pass/fail/warn/error counts from the reports; and the results that did not
pass from PolicyReports and ClusterPolicyReports (`wgpolicyk8s.io/v1alpha2`),
failing first, with the rule's message. Labterm only reads what Kyverno
wrote; it never evaluates or applies a policy. Without Kyverno the view says
so.

The view reads once when opened and on Refresh (both sources).

### Explore reach

**Explore reach** on the Policies view answers "what can this reach?" for one
source, like NetBird's policy view. Pick the source:

- **Labels**: a label selector in kubectl `-l` syntax (`app=web`,
  `tier!=db`, `env in (prod,stage)`, `!canary`, `role`), optionally limited
  to one namespace. Suggestions list the labels pods carry.
- **Namespace**: every pod in it.
- **Pod**: one pod.

Then pick the direction: **What it can reach** (outgoing) or **Who can reach
it** (incoming). Traffic from A to B on a port counts as allowed only when
A's egress allows it and B's ingress allows it. A side with no policy of that
type selecting the pod is open. The ports shown are what both sides allow.
Named ports (`http`) stay named, since the target pod's container ports are
not read.

The result has these parts:

- **Reach**: the destinations (or peers) grouped by namespace and workload
  (`app.kubernetes.io/name`, `app`, `k8s-app` or `name` label, else the pod
  name), with pods, ports and the policies that allowed each side. A row is
  marked when only some source pods get through.
- **Blocked**: peers that a policy mentions but that do not get through,
  with the reason: blocked at egress, blocked at ingress, or no port both
  sides allow.
- **Outside the cluster**: `ipBlock` rules, and "anywhere" when the source's
  egress (or ingress) is not limited at all.

The explorer uses the last read of the Policies view, so it answers at once
and adds no load on the API server. It knows only plain NetworkPolicies:
Cilium, Calico or AdminNetworkPolicy rules, and the CNI itself, can still
block or allow more. A source matches at most 200 pods.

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

## Tables: filter, pages, copy

Every dashboard table (overview, resources, policies, alerts, logs, Docker)
works the same on every client:

- **Filter rows** with words that must all match: `web` (any cell),
  `ns:default` (one column, by its name or the start of it; `ns` is
  namespace), `-completed` (leave these out), `"two words"`, `ns:app|web`
  (one of several), `restarts:>5`, `age:<2h`, `memory:>500Mi` (number columns
  compared: `>`, `>=`, `<`, `<=`) and `state:failing` (or `ok`, `unknown`,
  `warning`). A plain word also finds rows by their details, like an image or an
  exit code. In the overview one filter applies to every table, and the tabs
  show how many rows match.
- **Group by** puts the rows under headers that fold (pods by namespace,
  workload, node or status; events by reason), groups with problems first. The
  desktop and Labterm Web remember the choice per table.
- **Problems only** keeps rows in warning or failing state. The table's own
  filter column (namespace, stack) takes several values at once.
- Long tables show **50 rows per page** (desktop and Labterm Web: 25 to 250,
  remembered per device).
- Text can be selected: cells and details on desktop and Labterm Web, details
  and YAML by long-press on Android and iOS. **Copy rows** copies the
  filtered rows as tab-separated text; **Copy row** copies one row with its
  details.

## Docker

A host with an SSH section can get an optional **Docker** section. Its host
menu then has **Docker dashboard**, which opens a read-only tab: cards for
running containers, unhealthy containers, healthy Compose stacks, images
(with disk use) and the engine version, then a containers table (filter by
stack) and a Compose stacks table. Nothing starts, stops or changes.

The section picks how Labterm reads Docker, always over the host's own SSH
connection (same keys, jump hosts and VPN networks):

- **Engine API** (default): Labterm opens an SSH `direct-streamlocal`
  channel to the socket (`/var/run/docker.sock` unless set) and sends plain
  `GET` requests: `/info`, `/containers/json?all=1`, `/system/df` and
  `/containers/{id}/stats?stream=false` for up to 60 running containers.
  The SSH user needs access to the socket (for example the `docker` group),
  and the server must allow stream-local forwarding
  (`AllowStreamLocalForwarding`, on by default).
- **docker CLI**: runs `docker info`, `ps`, `stats --no-stream` and
  `system df` with `--format '{{json .}}'`, optionally with `sudo -n` (needs
  a sudo rule without a password). Use it when stream-local forwarding is off.

**Compose project** limits the dashboard to one project (the
`com.docker.compose.project` label). Stacks are grouped from the Compose
labels; their path comes from `com.docker.compose.project.working_dir`.

The desktop tab reads every 15 seconds while visible; Android and iOS do the
same while the screen is in front. Labterm Web reads both sources too, over
its own SSH connection per tab.

## Labdex (Lab view)

The Items page's **Lab** chip lists saved **Labdex sources** (vault kind
`labdex`; they show at the vault's top level, as they have no group yet). Opening one shows a read-only tab with your whole lab from a
[Labdex](https://github.com/labdex-app/labdex) inventory: cards for hosts,
hosts that are down, checks that drifted and checks that failed, then a hosts
table (zone, site, status, up or down; filter by zone) and a drift table (each
Labdex check: in sync, drift, applied, failed or not checked, how many
changes, since when; filter by site). Problems sort first. Only an *active*
host that is down counts as failing.

A source holds the Labdex address (`https://labdex.example.com`, a path
prefix like `https://example.com/labdex` works too), a **read-only** Labdex
API token (`ldx_…`), an optional pinned CA and how to reach it (directly,
through an SSH host, or a VPN network), like a cluster's API server.

- **Read-only only.** Labterm reads `GET /api/auth/status`, then
  `/api/hosts?fields=name,zone,zone_long,site,status,function,live` and
  `/api/drift`. If the token's Labdex user is not read-only, the read stops
  after the first request and asks for a read-only token, so what Labterm
  stores can never change Labdex.
- **No addresses.** Hosts are asked for without their interfaces, so no host
  address reaches the tab or a log.
- **Trust.** With a pinned CA only that CA is trusted; without one, the
  shipped public roots (`webpki-roots`). The token is sent only after the
  TLS handshake checked the certificate.

The tab reads every 30 seconds while visible. Labdex runs its drift checks on
its own schedule; checks that only run by hand get a note that their result
may be old. On Android the Items screen has a **Lab** chip with the same list
and screen, read every 30 seconds while it is in front. Labterm Web does not
show the Lab chip yet (Labdex's API sends no CORS headers); iOS follows later.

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

## Groups

A cluster lives in a group like a host. Deleting a group moves its clusters up
a level, or deletes them with **Delete everything inside**. Duplicating a group
copies them, and moving or copying a group to another vault takes them along
(the SSH host they read through is relinked when it moves too, otherwise
unlinked). A cluster whose group no longer exists shows at the top level.

A cluster can't go into a restricted group yet: its token or key would stay
under the vault key, readable by every member. Saving one there, moving one
there, or restricting a group that holds one is refused.

## Polling

A dashboard tab reads every 5 seconds only while it is visible, and keeps
one connection per tab. It can be paused and refreshed by hand. Closing the
tab or locking the vault closes the connection.

## Code

- `crates/labterm-dash`: sans-IO model and parsers (kubectl output, API
  answers, a small HTTP/1.1 reader, kubeconfig). Builds for wasm32.
- `labterm_dash::problems` (what is wrong, with the hints),
  `labterm_dash::relations` (what belongs to what), `labterm_dash::views`
  (namespaces, containers, jobs, volumes) and `labterm_dash::explain` (hints for
  kubectl and API errors). In the model, `Row.object` names the object a row
  opens and `Row.related` the objects it belongs to; the clients build object
  pages from those two alone (desktop `ObjectPage.tsx`, Android
  `DashboardBody.kt`, iOS `DashboardContent.swift`).
- `labterm-proto` `Cluster` entity (kind `cluster`), synced and in backups.
- `labterm_client::clusters`: list/save/delete/import; with feature
  `dashboards` the kubectl and API readers (TLS through tokio-rustls with a
  pinned root store).
- Desktop: `src-tauri/src/clusters.rs`, `src/dashboard/`.
- Docker: `labterm_dash::docker` (API paths and answers, CLI script and
  parser, rendering), `Host.docker` (`HostDocker`) in labterm-proto,
  `labterm_client::docker` (`read` with feature `dashboards`),
  `SshClient::direct_streamlocal`; desktop `src-tauri/src/docker.rs` and
  `src/dashboard/DockerPane.tsx`; Labterm Web `Sftp.dockerRead` and overlay
  `backend/docker.ts`; mobile `labterm-mobile` `docker` (`DockerView`),
  Android `ui/clusters/DockerScreen.kt`, iOS `DockerDashboardView.swift`.
- Labdex: `labterm_dash::labdex` (requests, answers, rendering),
  `LabdexSource` in labterm-proto (kind `labdex`), `labterm_client::labdex`
  (list/save/delete; `read` with feature `dashboards`); desktop
  `src-tauri/src/labdex.rs` and `src/dashboard/Labdex*.tsx`; mobile
  `labterm-mobile` `labdex` (`LabdexView`), Android `ui/clusters/Labdex*.kt`.
- Resources: `labterm_dash::resources` (discovery, `Table` and kubectl text
  parsing, YAML with hidden Secret values), `labterm_client::clusters`
  `kinds_*`, `list_*`, `object_*`; desktop `cluster_kinds`, `cluster_list`,
  `cluster_object` and `src/dashboard/ResourcesView.tsx`.
- Monitoring: `labterm_dash::tools` (proxy paths, finding the Services,
  Alertmanager and VictoriaLogs answers, settings), `labterm_client::clusters`
  `tools_*`, `alerts_*`, `logs_*`; `Cluster.tools` in labterm-proto; desktop
  `cluster_tools`, `cluster_alerts`, `cluster_logs` and
  `src/dashboard/ToolViews.tsx`.
- Policies: `labterm_dash::policies` (network policy evaluation, Kyverno
  policies and reports), `labterm_client::clusters` `policies_*`; desktop
  `cluster_policies` and `PoliciesView` in `src/dashboard/ToolViews.tsx`.
- Labterm Web: `labterm-web-wasm` `Sftp.kubeRead`, `kubeKinds`, `kubeList`,
  `kubeGet`, `kubePolicies`, `kubeTools`, `kubeAlerts`, `kubeLogs`, `kubeconfigParse` and
  `clusterToolSpec`, overlay `backend/clusters.ts`.
- Android and iOS: `labterm-mobile` `clusters` (`ClusterView` keeps the SSH
  connection between reads; `kinds`, `list_objects`, `object_yaml` for the
  resources browser; `policies`; `tools`, `alerts`, `logs` for monitoring), `ui/clusters/` (Android: clusters in the
  Items list, next to hosts and web links) and `UI/Clusters/` (iOS: Clusters under Kubernetes on the
  vault's hosts page). "Read CA over SSH" is desktop only for now; paste the
  CA or import it with the kubeconfig.
