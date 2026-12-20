output "roles" {
  description = "Vault roles the Helm chart's Vault Agent annotations use."
  value       = sort([for role in vault_kubernetes_auth_backend_role.service : role.role_name])
}
