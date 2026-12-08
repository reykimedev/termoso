# Cluster dashboards

A **cluster** is a vault item for a Kubernetes cluster. Opening it shows a
dashboard tab: cards for nodes, pods, workloads, warning events and (when
metrics-server runs) CPU and memory, then tables for nodes, workloads, pods
and events with a namespace filter, sorting and row details.

Status: step 1 of the plan in the design doc. The dashboard only reads. It
works on desktop, Android and iOS (both sources) and in Labterm Web (kubectl
source). Next comes a browser for every resource kind (CRDs included), then
Alertmanager, VictoriaLogs and Grafana links, then a network policy viewer;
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
- Labterm Web: `labterm-web-wasm` `Sftp.kubeRead` and `kubeconfigParse`,
  overlay `backend/clusters.ts`.
- Android and iOS: `labterm-mobile` `clusters` (`ClusterView` keeps the SSH
  connection between reads), `ui/clusters/` (Android: Clusters tab on the
  Hosts screen) and `UI/Clusters/` (iOS: Clusters under Kubernetes on the
  vault's hosts page). "Read CA over SSH" is desktop only for now; paste the
  CA or import it with the kubeconfig.
