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
