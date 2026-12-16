variable "aws_region" {
  type    = string
  default = "ap-southeast-1"
}

variable "ubuntu_ami_id" {
  type        = string
  description = "Ubuntu Server 24.04 LTS AMI ID for target region"
}

variable "gateway_instance_type" {
  type    = string
  default = "t3.small"
}

variable "admin_ssh_cidr" {
  type        = string
  description = "Your restricted admin CIDR (e.g. x.x.x.x/32)"
}

variable "ssh_key_name" {
  type        = string
  description = "EC2 key pair name"
}

