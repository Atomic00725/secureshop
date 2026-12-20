# Vault configuration as code: KV v2 secrets, Kubernetes auth and one
# least-privilege role + policy per (environment, service).

locals {
  # Which secrets each service may read. orders is the only one that needs
  # the payment key; nobody can list or write.
  service_secrets = {
    products = ["db"]
    orders   = ["db", "payment"]
    postgres = ["db"]
  }

  bindings = {
    for pair in setproduct(var.environments, keys(local.service_secrets)) :
    "${pair[0]}-${pair[1]}" => { env = pair[0], service = pair[1] }
  }
}

resource "vault_mount" "kv" {
  path        = var.kv_mount
  type        = "kv"
  options     = { version = "2" }
  description = "SecureShop application secrets"
}

# Every request is audit-logged to stdout -> Alloy -> Loki.
resource "vault_audit" "stdout" {
  type = "file"
  options = {
    file_path = "stdout"
  }
}

# --- secrets (generated here, never typed by a human or committed) -----------
resource "random_password" "db" {
  for_each = toset(var.environments)
  length   = 32
  special  = false
}

resource "random_password" "payment_api_key" {
  for_each = toset(var.environments)
  length   = 40
  special  = false
}

resource "vault_kv_secret_v2" "db" {
  for_each  = toset(var.environments)
  mount     = vault_mount.kv.path
  name      = "${each.key}/db"
  data_json = jsonencode({ password = random_password.db[each.key].result })
}

resource "vault_kv_secret_v2" "payment" {
  for_each  = toset(var.environments)
  mount     = vault_mount.kv.path
  name      = "${each.key}/payment"
  data_json = jsonencode({ api_key = "ssp_${each.key}_${random_password.payment_api_key[each.key].result}" })
}

# --- Kubernetes auth -----------------------------------------------------------
resource "vault_auth_backend" "kubernetes" {
  type = "kubernetes"
}

resource "vault_kubernetes_auth_backend_config" "this" {
  backend         = vault_auth_backend.kubernetes.path
  kubernetes_host = var.kubernetes_host
}

resource "vault_policy" "service" {
  for_each = local.bindings
  name     = "secureshop-${each.key}"
  policy = join("\n", [
    for secret in local.service_secrets[each.value.service] : <<-EOT
      path "${vault_mount.kv.path}/data/${each.value.env}/${secret}" {
        capabilities = ["read"]
      }
    EOT
  ])
}

resource "vault_kubernetes_auth_backend_role" "service" {
  for_each                         = local.bindings
  backend                          = vault_auth_backend.kubernetes.path
  role_name                        = "secureshop-${each.key}"
  bound_service_account_names      = [each.value.service]
  bound_service_account_namespaces = ["secureshop-${each.value.env}"]
  token_policies                   = [vault_policy.service[each.key].name]
  token_ttl                        = 600
  token_max_ttl                    = 1200
}
