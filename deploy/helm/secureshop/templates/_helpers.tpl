{{/* Common labels */}}
{{- define "secureshop.labels" -}}
app.kubernetes.io/part-of: secureshop
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/instance: {{ .Release.Name }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version | replace "+" "_" }}
{{- end -}}

{{- define "secureshop.selectorLabels" -}}
app.kubernetes.io/name: {{ .name }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
{{- end -}}

{{/* Image reference: repository@digest (preferred) or repository:tag */}}
{{- define "secureshop.image" -}}
{{- if .digest -}}
{{ .repository }}{{ if .tag }}:{{ .tag }}{{ end }}@{{ .digest }}
{{- else if .tag -}}
{{ .repository }}:{{ .tag }}
{{- else -}}
{{ fail (printf "image %s needs a digest (or tag)" .repository) }}
{{- end -}}
{{- end -}}

{{/* Pod-level security context; uid/gid passed in */}}
{{- define "secureshop.podSecurityContext" -}}
runAsNonRoot: true
runAsUser: {{ .uid }}
runAsGroup: {{ .uid }}
fsGroup: {{ .uid }}
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{/* Container-level security context shared by every workload */}}
{{- define "secureshop.containerSecurityContext" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
privileged: false
capabilities:
  drop: [ALL]
{{- end -}}

{{/*
Vault Agent Injector annotations. Renders each requested secret to
/vault/secrets/<file>. The agent runs as an init container only
(pre-populate-only) and authenticates with a short-lived projected service
account token, so the application container never receives a Kubernetes API
token. Args: root, role, secrets (list of dicts: file, path, key).
*/}}
{{- define "secureshop.vaultAnnotations" -}}
{{- $root := .root -}}
vault.hashicorp.com/agent-inject: "true"
vault.hashicorp.com/agent-pre-populate-only: "true"
vault.hashicorp.com/agent-init-first: "true"
vault.hashicorp.com/role: {{ printf "%s-%s" $root.Values.secrets.vault.rolePrefix .role | quote }}
vault.hashicorp.com/agent-service-account-token-volume-name: vault-token
vault.hashicorp.com/agent-requests-cpu: "20m"
vault.hashicorp.com/agent-requests-mem: "32Mi"
vault.hashicorp.com/agent-limits-cpu: "200m"
vault.hashicorp.com/agent-limits-mem: "64Mi"
{{- range .secrets }}
{{ printf "vault.hashicorp.com/agent-inject-secret-%s" .file }}: {{ printf "%s/%s" $root.Values.secrets.vault.kvPath .path | quote }}
{{ printf "vault.hashicorp.com/agent-inject-template-%s" .file }}: {{ printf "{{- with secret \"%s/%s\" -}}{{ .Data.data.%s }}{{- end -}}" $root.Values.secrets.vault.kvPath .path .key | quote }}
{{ printf "vault.hashicorp.com/agent-inject-perms-%s" .file }}: "0440"
{{- end }}
{{- end -}}

{{/* Volumes delivering secrets under /vault/secrets for the chosen provider */}}
{{- define "secureshop.secretVolumes" -}}
{{- if eq .root.Values.secrets.provider "vault" }}
- name: vault-token
  projected:
    sources:
      - serviceAccountToken:
          path: token
          expirationSeconds: 600
{{- else }}
- name: secrets
  secret:
    secretName: {{ .root.Values.secrets.existingSecret }}
    defaultMode: 0440
    items:
      {{- range .files }}
      - key: {{ . }}
        path: {{ . }}
      {{- end }}
{{- end }}
{{- end -}}

{{- define "secureshop.secretVolumeMounts" -}}
{{- if ne .Values.secrets.provider "vault" }}
- name: secrets
  mountPath: /vault/secrets
  readOnly: true
{{- end }}
{{- end -}}
