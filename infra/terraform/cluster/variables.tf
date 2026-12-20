variable "cluster_name" {
  description = "Name of the local kind cluster."
  type        = string
  default     = "secureshop"
}

variable "node_image" {
  description = "kindest/node image, pinned by digest."
  type        = string
  default     = "kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5"
}

variable "git_repo_url" {
  description = "Git repository Argo CD syncs from (GitOps source of truth)."
  type        = string
  default     = "https://github.com/Atomic00725/secureshop.git"
}

variable "environments" {
  description = "Application environments; each gets a namespace and an Argo CD app."
  type        = list(string)
  default     = ["staging", "production"]
}

variable "chart_versions" {
  description = "Pinned Helm chart versions for the platform components."
  type        = map(string)
  default = {
    argo_cd               = "10.20.12"
    argocd_apps           = "2.0.10"
    kyverno               = "3.10.0"
    vault                 = "0.35.0"
    kube_prometheus_stack = "96.9.1"
    loki                  = "7.7.0"
    alloy                 = "1.17.0"
    falco                 = "9.2.2"
  }
}

variable "enable_falco" {
  description = "Falco needs eBPF support from the host kernel (Linux with BTF, or a recent Docker Desktop)."
  type        = bool
  default     = true
}
