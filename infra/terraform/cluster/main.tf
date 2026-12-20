# Local Kubernetes cluster (kind) + the security/observability platform.
# Everything app-level is then delivered by Argo CD from git (GitOps).

resource "kind_cluster" "this" {
  name           = var.cluster_name
  node_image     = var.node_image
  wait_for_ready = true

  kind_config {
    kind        = "Cluster"
    api_version = "kind.x-k8s.io/v1alpha4"

    node {
      role = "control-plane"

      # Local UIs, bound to 127.0.0.1 only.
      extra_port_mappings {
        container_port = 30443 # Argo CD
        host_port      = 8443
        listen_address = "127.0.0.1"
      }
      extra_port_mappings {
        container_port = 30300 # Grafana
        host_port      = 3000
        listen_address = "127.0.0.1"
      }
      extra_port_mappings {
        container_port = 30200 # Vault API (dev mode)
        host_port      = 8200
        listen_address = "127.0.0.1"
      }
    }

    node {
      role = "worker"
    }
  }
}

# Namespaces are created here (not by Argo CD) so their security labels exist
# before any workload: Pod Security "restricted" + the Kyverno policy scope.
resource "kubernetes_namespace_v1" "app" {
  for_each = toset(var.environments)

  metadata {
    name = "secureshop-${each.key}"
    labels = {
      "secureshop.io/policy"                       = "enforced"
      "secureshop.io/environment"                  = each.key
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "pod-security.kubernetes.io/warn"            = "restricted"
      "pod-security.kubernetes.io/audit"           = "restricted"
    }
  }
}

resource "random_password" "grafana_admin" {
  length  = 24
  special = false
}

resource "random_password" "vault_dev_root_token" {
  length  = 32
  special = false
}
