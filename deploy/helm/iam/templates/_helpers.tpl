{{/* 通用命名与标签 */}}
{{- define "iam.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "iam.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "iam.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "iam.labels" -}}
app.kubernetes.io/name: {{ include "iam.name" . }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}

{{- define "iam.selectorLabels" -}}
app.kubernetes.io/name: {{ include "iam.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "iam.componentSelectorLabels" -}}
app.kubernetes.io/name: {{ include "iam.name" .root }}
app.kubernetes.io/instance: {{ .root.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{- define "iam.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "iam.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{- define "iam.secretName" -}}
{{- if .Values.secrets.create -}}
{{- printf "%s-secret" (include "iam.fullname" .) -}}
{{- else -}}
{{- required "secrets.existingSecret is required when secrets.create=false" .Values.secrets.existingSecret -}}
{{- end -}}
{{- end -}}

{{/*
迁移 Job 运行在 pre-install/pre-upgrade 阶段，此时 release 自身的资源还没创建。
它只读一份由 hook 渲染的窄 Secret（仅 DB 凭据），不引用 chart 自建的完整 Secret；
secrets.create=false 时 existingSecret 由部署方预先创建，直接复用。
*/}}
{{- define "iam.migrationSecretName" -}}
{{- if .Values.secrets.create -}}
{{- printf "%s-migration-secret" (include "iam.fullname" .) -}}
{{- else -}}
{{- required "secrets.existingSecret is required when secrets.create=false" .Values.secrets.existingSecret -}}
{{- end -}}
{{- end -}}

{{/*
迁移 Job 不访问 Kubernetes API，不需要 RBAC。chart 自建的 ServiceAccount 在 hook
阶段尚不存在，因此默认落到命名空间自带的 default SA；serviceAccount.create=false
时该 SA 由部署方预先创建，可以安全引用。需要专有 SA 时用 migration.serviceAccountName 指定。
*/}}
{{- define "iam.migrationServiceAccountName" -}}
{{- if .Values.migration.serviceAccountName -}}
{{- .Values.migration.serviceAccountName -}}
{{- else if .Values.serviceAccount.create -}}
default
{{- else -}}
{{- include "iam.serviceAccountName" . -}}
{{- end -}}
{{- end -}}

{{- define "iam.grpcTLSSecretName" -}}
{{- if .Values.grpcTLS.existingSecret -}}
{{- .Values.grpcTLS.existingSecret -}}
{{- else -}}
{{- printf "%s-grpc-tls" (include "iam.fullname" .) -}}
{{- end -}}
{{- end -}}

{{/* auth/admin 的 gRPC TLS 证书卷；固定挂载到 /etc/iam/grpc-tls。 */}}
{{- define "iam.grpcTLSVolumeMount" -}}
{{- if .Values.grpcTLS.enabled }}
volumeMounts:
  - name: grpc-tls
    mountPath: /etc/iam/grpc-tls
    readOnly: true
{{- end }}
{{- end -}}

{{- define "iam.grpcTLSVolumes" -}}
{{- if .Values.grpcTLS.enabled }}
volumes:
  - name: grpc-tls
    secret:
      secretName: {{ include "iam.grpcTLSSecretName" . }}
      defaultMode: 0440
{{- end }}
{{- end -}}

{{/*
生产硬性校验：prod 必须启用 gRPC TLS、Ingress 必须配置 TLS、DB DSN 不得明文；
管理端 Ingress 只要开启就必须有来源白名单。在 configmap 渲染前执行，保证失败早于产物。
*/}}
{{- define "iam.validate" -}}
{{- if eq .Values.config.appEnv "prod" -}}
{{- if not .Values.grpcTLS.enabled -}}
{{- fail "grpcTLS.enabled must be true when config.appEnv is prod" -}}
{{- end -}}
{{- if and .Values.ingress.enabled (empty .Values.ingress.tls) -}}
{{- fail "ingress.tls must not be empty when config.appEnv is prod and ingress.enabled is true" -}}
{{- end -}}
{{- if contains "sslmode=disable" (.Values.secrets.dbDSN | default "") -}}
{{- fail "secrets.dbDSN must not use sslmode=disable when config.appEnv is prod" -}}
{{- end -}}
{{- end -}}
{{- $admin := .Values.ingress.admin | default dict -}}
{{- if and .Values.ingress.enabled $admin.enabled (empty $admin.allowedCIDRs) -}}
{{- fail "ingress.admin.allowedCIDRs must not be empty when ingress.admin.enabled is true" -}}
{{- end -}}
{{- end -}}

{{/* 从监听地址 host:port 解析端口，让 containerPort 跟随配置而不是硬编码。 */}}
{{- define "iam.listenPort" -}}
{{- $addr := .addr | default "" -}}
{{- $port := $addr -}}
{{- if contains ":" $addr -}}
{{- $port = last (splitList ":" $addr) -}}
{{- end -}}
{{- default (printf "%v" .default) $port -}}
{{- end -}}

{{/* 默认软反亲和：同组件副本尽量分散到不同节点；用户显式配置 affinity 时以用户为准。 */}}
{{- define "iam.antiAffinity" -}}
podAntiAffinity:
  preferredDuringSchedulingIgnoredDuringExecution:
    - weight: 100
      podAffinityTerm:
        labelSelector:
          matchLabels:
{{ include "iam.componentSelectorLabels" (dict "root" .root "component" .component) | indent 12 }}
        topologyKey: kubernetes.io/hostname
{{- end -}}

{{- define "iam.image" -}}
{{- $tag := default .Chart.AppVersion .image.tag -}}
{{- if .global.imageRegistry -}}
{{- printf "%s/%s:%s" .global.imageRegistry .image.repository $tag -}}
{{- else -}}
{{- printf "%s:%s" .image.repository $tag -}}
{{- end -}}
{{- end -}}

{{- define "iam.envFrom" -}}
envFrom:
  - configMapRef:
      name: {{ include "iam.fullname" . }}-config
  - secretRef:
      name: {{ include "iam.secretName" . }}
{{- end -}}

{{/* Go 服务（auth/admin/worker/migrate）没有写盘需求，统一非 root 身份。 */}}
{{- define "iam.podSecurityContext" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 10001
  fsGroup: 10001
{{- end -}}

{{/*
静态前端（pages/console）跑 nginx-unprivileged，镜像内 UID/GID 固定为 101。
必须以 101 运行并对齐 fsGroup，否则 emptyDir 运行时目录不可写，容器会在启动阶段失败。
*/}}
{{- define "iam.webPodSecurityContext" -}}
securityContext:
  runAsNonRoot: true
  runAsUser: 101
  runAsGroup: 101
  fsGroup: 101
{{- end -}}

{{- define "iam.containerSecurityContext" -}}
securityContext:
  allowPrivilegeEscalation: false
  readOnlyRootFilesystem: true
  capabilities:
    drop: ["ALL"]
{{- end -}}

{{/*
nginx-unprivileged 在只读根文件系统下仍要写三个目录：
/etc/nginx/conf.d（启动时渲染站点配置）、/usr/share/nginx/config（渲染 /config.json）、/tmp（pid 与临时缓冲）。
*/}}
{{- define "iam.webVolumeMounts" -}}
volumeMounts:
  - name: nginx-conf
    mountPath: /etc/nginx/conf.d
  - name: nginx-runtime-config
    mountPath: /usr/share/nginx/config
  - name: nginx-tmp
    mountPath: /tmp
{{- end -}}

{{- define "iam.webVolumes" -}}
volumes:
  - name: nginx-conf
    emptyDir:
      sizeLimit: 16Mi
  - name: nginx-runtime-config
    emptyDir:
      sizeLimit: 16Mi
  - name: nginx-tmp
    emptyDir:
      sizeLimit: 128Mi
{{- end -}}
