# 마이크로서비스를 클러스터에 올리는 일을 코드로 선언한다 (deploy.py up 과 같은 결과).
#
#   cd network/k8s/microservices/terraform
#   terraform init && terraform apply         # 이미지는 먼저 build_images.sh 로 kind 에 넣어 둔다
#   terraform destroy
#
# 클러스터(kind-rtu + Calico) 자체는 이 코드의 범위 밖이다 - 이미 있는 것에 올린다.
# 서비스 · 정책 정의는 gen.py 가 만든 rtu.yaml / networkpolicy.yaml 을 그대로 쓴다 (원본이 하나, 도구가 둘이 되지 않게).
# 주의: 비밀(키 · 토큰 · 비밀번호)은 state 파일에 들어간다. state 는 레포에 올리지 않는다(.gitignore).

terraform {
  required_version = ">= 1.6"
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "~> 2.38" }
    kubectl    = { source = "gavinbunney/kubectl", version = "~> 1.14" }
    tls        = { source = "hashicorp/tls", version = "~> 4.0" }
    random     = { source = "hashicorp/random", version = "~> 3.6" }
  }
}

variable "kube_context" {
  type    = string
  default = "kind-rtu"
}

variable "kube_config_path" {
  type    = string
  default = "~/.kube/config"
}

variable "slack_webhook_url" {
  type      = string
  default   = ""
  sensitive = true
}

variable "cert_validity_hours" {
  description = "내부 인증서 수명. 짧게 두고 apply 를 다시 하면 갱신된다."
  type        = number
  default     = 720
}

provider "kubernetes" {
  config_path    = var.kube_config_path
  config_context = var.kube_context
}

provider "kubectl" {
  config_path      = var.kube_config_path
  config_context   = var.kube_context
  load_config_file = true
}

locals {
  ns = "rtu"
  # gen.py 의 SERVICES 와 같아야 한다 (서비스마다 인증서 1개). 어긋나면 파드가 시크릿을 못 찾아 시작하지 못하므로 바로 드러난다.
  services = ["gateway", "ingest", "operator", "report", "detection", "response", "alert", "redis", "postgres"]
  # gen.py 의 PG_SSL 과 같은 값 (Postgres 접속 시 서버 검증 + 클라이언트 인증서)
  pg_ssl = "sslmode=verify-full&sslrootcert=/tls/ca.crt&sslcert=/tls/tls.crt&sslkey=/tls/tls.key"
}

resource "kubernetes_namespace_v1" "rtu" {
  metadata {
    name   = local.ns
    labels = { "rtu/zone" = "services" }
  }
}

# ── 비밀: 무작위로 만들고 state 에만 둔다 ──
resource "random_password" "pg" {
  length  = 32
  special = false
}

resource "random_id" "device_token" { byte_length = 16 }
resource "random_id" "device_secret" { byte_length = 16 }
resource "random_id" "operator_token" { byte_length = 16 }
resource "random_id" "internal_token" { byte_length = 16 }

resource "kubernetes_secret_v1" "app" {
  metadata {
    name      = "rtu-secrets"
    namespace = kubernetes_namespace_v1.rtu.metadata[0].name
  }
  data = merge({
    DEVICES = jsonencode([{ device_id = "rtu-a1", site_id = "site-a", token = random_id.device_token.hex, secret = random_id.device_secret.hex }])
    OPERATORS = jsonencode([{ name = "운전원A", token = random_id.operator_token.hex, sites = ["site-a"] }])
    INTERNAL_TOKEN    = random_id.internal_token.hex
    POSTGRES_PASSWORD = random_password.pg.result
    DB_URL            = "postgresql://rtu:${random_password.pg.result}@postgres:5432/rtu?${local.pg_ssl}"
  }, var.slack_webhook_url == "" ? {} : { SLACK_WEBHOOK_URL = var.slack_webhook_url })
}

# ── 내부 CA 와 서비스별 인증서 (서버 · 클라이언트 겸용) ──
resource "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 3072
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem       = tls_private_key.ca.private_key_pem
  is_ca_certificate     = true
  validity_period_hours = var.cert_validity_hours
  allowed_uses          = ["cert_signing", "crl_signing"]
  subject { common_name = "rtu-internal-ca" }
}

resource "tls_private_key" "svc" {
  for_each  = toset(local.services)
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "svc" {
  for_each        = toset(local.services)
  private_key_pem = tls_private_key.svc[each.key].private_key_pem
  subject { common_name = each.key }
  dns_names = [each.key, "${each.key}.${local.ns}", "${each.key}.${local.ns}.svc", "${each.key}.${local.ns}.svc.cluster.local"]
}

resource "tls_locally_signed_cert" "svc" {
  for_each              = toset(local.services)
  cert_request_pem      = tls_cert_request.svc[each.key].cert_request_pem
  ca_private_key_pem    = tls_private_key.ca.private_key_pem
  ca_cert_pem           = tls_self_signed_cert.ca.cert_pem
  validity_period_hours = var.cert_validity_hours
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth", "client_auth"]
}

# 서비스마다 자기 인증서와 키만 든 시크릿 (다른 서비스의 키는 마운트되지 않는다). CA 개인키는 클러스터에 넣지 않는다.
resource "kubernetes_secret_v1" "tls" {
  for_each = toset(local.services)
  metadata {
    name      = "tls-${each.key}"
    namespace = kubernetes_namespace_v1.rtu.metadata[0].name
  }
  data = {
    "ca.crt"  = tls_self_signed_cert.ca.cert_pem
    "tls.crt" = tls_locally_signed_cert.svc[each.key].cert_pem
    "tls.key" = tls_private_key.svc[each.key].private_key_pem_pkcs8
  }
}

# ── 서비스 · 정책 (gen.py 가 만든 파일) ──
data "kubectl_file_documents" "rtu" {
  content = file("${path.module}/../rtu.yaml")
}

data "kubectl_file_documents" "netpol" {
  content = file("${path.module}/../networkpolicy.yaml")
}

resource "kubectl_manifest" "rtu" {
  # Namespace 는 위에서 따로 선언했으므로 제외
  for_each  = { for k, v in data.kubectl_file_documents.rtu.manifests : k => v if k != "/api/v1/namespaces/${local.ns}" }
  yaml_body = each.value
  depends_on = [kubernetes_secret_v1.app, kubernetes_secret_v1.tls]
}

resource "kubectl_manifest" "netpol" {
  for_each   = data.kubectl_file_documents.netpol.manifests
  yaml_body  = each.value
  depends_on = [kubectl_manifest.rtu]
}

output "namespace" {
  value = kubernetes_namespace_v1.rtu.metadata[0].name
}

output "resources" {
  value = { workloads_and_services = length(kubectl_manifest.rtu), network_policies = length(kubectl_manifest.netpol), tls_secrets = length(kubernetes_secret_v1.tls) }
}
