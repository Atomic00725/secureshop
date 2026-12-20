variable "environments" {
  description = "Environments to provision secrets and roles for."
  type        = list(string)
  default     = ["staging", "production"]
}

variable "kv_mount" {
  description = "KV v2 mount holding SecureShop secrets."
  type        = string
  default     = "secureshop"
}

variable "kubernetes_host" {
  description = "API server URL as seen from the Vault pod."
  type        = string
  default     = "https://kubernetes.default.svc"
}
