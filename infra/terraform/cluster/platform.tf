# --- Policy engine -----------------------------------------------------------
resource "helm_release" "kyverno" {
  name             = "kyverno"
  repository       = "https://kyverno.github.io/kyverno/"
  chart            = "kyverno"
  version          = var.chart_versions.kyverno
  namespace        = "kyverno"
  create_namespace = true
  wait             = true
  timeout          = 600
  values           = [file("${path.module}/values/kyverno.yaml")]
  # ServiceMonitor CRDs come from kube-prometheus-stack
  depends_on = [helm_release.kube_prometheus_stack]
}

# --- Secrets -----------------------------------------------------------------
# Dev-mode Vault: in-memory and auto-unsealed. It is a LOCAL LAB ONLY. Production
# would use HA Raft storage, auto-unseal (cloud KMS) and TLS.
resource "helm_release" "vault" {
  name             = "vault"
  repository       = "https://helm.releases.hashicorp.com"
  chart            = "vault"
  version          = var.chart_versions.vault
  namespace        = "vault"
  create_namespace = true
  wait             = true
  timeout          = 600
  values           = [file("${path.module}/values/vault.yaml")]
  set_sensitive = [{
    name  = "server.dev.devRootToken"
    value = random_password.vault_dev_root_token.result
  }]
  depends_on = [kind_cluster.this]
}

# --- Observability -----------------------------------------------------------
resource "helm_release" "kube_prometheus_stack" {
  name             = "kube-prometheus-stack"
  repository       = "https://prometheus-community.github.io/helm-charts"
  chart            = "kube-prometheus-stack"
  version          = var.chart_versions.kube_prometheus_stack
  namespace        = "monitoring"
  create_namespace = true
  wait             = true
  timeout          = 900
  values           = [file("${path.module}/values/kube-prometheus-stack.yaml")]
  set_sensitive = [{
    name  = "grafana.adminPassword"
    value = random_password.grafana_admin.result
  }]
  depends_on = [kind_cluster.this]
}

resource "helm_release" "loki" {
  name       = "loki"
  repository = "https://grafana.github.io/helm-charts"
  chart      = "loki"
  version    = var.chart_versions.loki
  namespace  = "monitoring"
  wait       = true
  timeout    = 600
  values     = [file("${path.module}/values/loki.yaml")]
  depends_on = [helm_release.kube_prometheus_stack]
}

resource "helm_release" "alloy" {
  name       = "alloy"
  repository = "https://grafana.github.io/helm-charts"
  chart      = "alloy"
  version    = var.chart_versions.alloy
  namespace  = "monitoring"
  wait       = true
  values     = [file("${path.module}/values/alloy.yaml")]
  depends_on = [helm_release.loki]
}

# --- Runtime threat detection -------------------------------------------------
resource "helm_release" "falco" {
  count            = var.enable_falco ? 1 : 0
  name             = "falco"
  repository       = "https://falcosecurity.github.io/charts"
  chart            = "falco"
  version          = var.chart_versions.falco
  namespace        = "falco"
  create_namespace = true
  wait             = true
  timeout          = 600
  values           = [file("${path.module}/values/falco.yaml")]
  depends_on       = [helm_release.kube_prometheus_stack, helm_release.loki]
}

# --- GitOps ------------------------------------------------------------------
resource "helm_release" "argo_cd" {
  name             = "argo-cd"
  repository       = "https://argoproj.github.io/argo-helm"
  chart            = "argo-cd"
  version          = var.chart_versions.argo_cd
  namespace        = "argocd"
  create_namespace = true
  wait             = true
  timeout          = 600
  values           = [file("${path.module}/values/argo-cd.yaml")]
  depends_on       = [kind_cluster.this]
}

# Root "app of apps": Argo CD takes over everything under deploy/argocd/apps.
resource "helm_release" "argocd_root_app" {
  name       = "argocd-root-app"
  repository = "https://argoproj.github.io/argo-helm"
  chart      = "argocd-apps"
  version    = var.chart_versions.argocd_apps
  namespace  = "argocd"
  values = [yamlencode({
    applications = {
      secureshop-root = {
        namespace  = "argocd"
        project    = "default"
        finalizers = ["resources-finalizer.argocd.argoproj.io"]
        source = {
          repoURL        = var.git_repo_url
          targetRevision = "main"
          path           = "deploy/argocd/apps"
        }
        destination = {
          server    = "https://kubernetes.default.svc"
          namespace = "argocd"
        }
        syncPolicy = {
          automated = { prune = true, selfHeal = true }
        }
      }
    }
  })]
  depends_on = [
    helm_release.argo_cd,
    helm_release.kyverno,
    helm_release.vault,
    kubernetes_namespace_v1.app,
  ]
}
