# Alert runbooks

Every security alert links here through its `runbook_url` annotation.

## falco-shell-in-container

**Alert:** `FalcoShellInSecureShopContainer` (critical)

A shell process started inside a SecureShop pod. The API images are
distroless and contain no shell, so the only shells possible are in
`postgres` (break-glass) or in a compromised image.

1. In Grafana, open *SecureShop / Security overview*, then the **Falco alerts** panel.
   Note `user`, `cmdline`, `parent`, `terminal` and the pod.
2. Check whether someone is doing approved break-glass work. A `kubectl exec`
   from an operator shows `parent=runc` or `containerd-shim` and a terminal.
   Kubernetes audit logs (if enabled) show who ran it.
3. If nobody claims it, treat the pod as compromised:
   - isolate it: `kubectl -n <ns> label pod <pod> quarantine=true` and apply a deny-all NetworkPolicy that selects it;
   - capture evidence: `kubectl -n <ns> logs <pod> --all-containers > pod.log`, and keep the Loki stream;
   - delete the pod. Argo CD recreates it from the signed image;
   - rotate the secrets the pod could read (Vault: `secureshop/<env>/db`, `.../payment`).
4. Record the incident and add a detection or prevention gap to the threat model.

## falco-critical-event

**Alert:** `FalcoCriticalEvent` (critical)

Another CRITICAL+ Falco rule matched: for example a read of a sensitive file,
or a container escape attempt. Follow the same steps as above. The
`rule` label tells you which Falco rule fired. Its description is in
`infra/terraform/cluster/values/falco.yaml` (custom rules) or the Falco default rule set.

## kyverno-admission-denied

**Alert:** `KyvernoAdmissionDenied` (warning)

Kyverno rejected a workload: it ran as root or privileged, used a `:latest`
tag, used an image from a foreign registry, or used an unsigned or
unpinned first-party image.

1. Find the request: `kubectl get events -A --field-selector reason=PolicyViolation`,
   or the Kyverno admission controller logs in Loki (`{namespace="kyverno"}`).
2. Expected sources: the `dast` CI job's smoke tests, `make demo-policies`, or a
   developer testing a manifest. Anything else is a misconfigured deploy or an
   attempt to bypass the supply chain.
3. Never "fix" a denial by weakening a policy in place. Fix the workload, or add a
   reviewed `PolicyException` in git.

## Other alerts

| Alert | First check |
| --- | --- |
| `SecureShopHighErrorRate` | Golden-signals row of the dashboard, then the app logs panel for the failing service |
| `SecureShopHighLatencyP95` | PostgreSQL health (`kubectl -n <ns> logs postgres-0`), CPU throttling |
| `SecureShopTargetDown` | `kubectl -n <ns> get pods`, readiness probe events |
| `SecureShopOrderRejectionSpike` / `SecureShopClientErrorSpike` | Possible scanning or enumeration: check source IPs in the frontend logs |
| `FalcoNotReporting` / `KyvernoAdmissionControllerDown` | The sensor or the admission controller is down. Restore it before anything else |
