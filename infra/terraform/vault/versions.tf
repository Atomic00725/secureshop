terraform {
  required_version = ">= 1.9.0"

  required_providers {
    vault = {
      source  = "hashicorp/vault"
      version = "~> 5.14"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.9"
    }
  }
}

# Address/token come from the cluster module outputs (see Makefile):
#   VAULT_ADDR=http://127.0.0.1:8200 VAULT_TOKEN=$(terraform -chdir=../cluster output -raw vault_root_token)
provider "vault" {}
