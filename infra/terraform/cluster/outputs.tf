output "kubeconfig_path" {
  description = "kubeconfig written by kind."
  value       = kind_cluster.this.kubeconfig_path
}

output "grafana_url" {
  value = "http://localhost:3000 (user: admin)"
}

output "grafana_admin_password" {
  value     = random_password.grafana_admin.result
  sensitive = true
}

output "argocd_url" {
  value = "https://localhost:8443 (user: admin, password: make argocd-password)"
}

output "vault_addr" {
  value = "http://127.0.0.1:8200"
}

output "vault_root_token" {
  description = "Dev-mode root token, consumed by ../vault. Local lab only."
  value       = random_password.vault_dev_root_token.result
  sensitive   = true
}
