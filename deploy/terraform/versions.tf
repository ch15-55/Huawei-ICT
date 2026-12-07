terraform {
  required_version = ">= 1.5.0"

  required_providers {
    huaweicloud = {
      source  = "huaweicloud/huaweicloud"
      version = "~> 1.56"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.5"
    }
  }
}

# 凭证一律来自环境变量（禁止硬编码，符合赛题红线）：
#   export HW_ACCESS_KEY="<你的 AK>"
#   export HW_SECRET_KEY="<你的 SK>"
#   export HW_REGION_NAME="cn-north-4"   # 可选，与 var.region 一致即可
provider "huaweicloud" {
  region = var.region
}