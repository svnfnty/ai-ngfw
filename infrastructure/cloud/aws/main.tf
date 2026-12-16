terraform {
  required_version = ">= 1.6.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = var.aws_region
}

resource "aws_vpc" "lab" {
  cidr_block           = "10.50.0.0/16"
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = "ai-ngfw-cloud-vpc" }
}

resource "aws_internet_gateway" "igw" {
  vpc_id = aws_vpc.lab.id
  tags   = { Name = "ai-ngfw-igw" }
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = "10.50.10.0/24"
  map_public_ip_on_launch = true
  tags                    = { Name = "ai-ngfw-public-subnet" }
}

resource "aws_subnet" "private" {
  vpc_id     = aws_vpc.lab.id
  cidr_block = "10.50.20.0/24"
  tags       = { Name = "ai-ngfw-private-subnet" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.igw.id
  }
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "gateway_public" {
  name   = "ai-ngfw-gateway-public"
  vpc_id = aws_vpc.lab.id

  ingress {
    description = "Restricted SSH admin access"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_ssh_cidr]
  }

  ingress {
    description = "Authorized test app HTTP ingress"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "private_app" {
  name   = "ai-ngfw-private-app"
  vpc_id = aws_vpc.lab.id

  ingress {
    description = "Traffic forwarded via AI-NGFW private subnet"
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["10.50.0.0/16"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_network_interface" "gw_public" {
  subnet_id         = aws_subnet.public.id
  private_ips       = ["10.50.10.10"]
  security_groups   = [aws_security_group.gateway_public.id]
  source_dest_check = false
}

resource "aws_network_interface" "gw_private" {
  subnet_id         = aws_subnet.private.id
  private_ips       = ["10.50.20.10"]
  security_groups   = [aws_security_group.private_app.id]
  source_dest_check = false
}

resource "aws_instance" "gateway" {
  ami           = var.ubuntu_ami_id
  instance_type = var.gateway_instance_type
  key_name      = var.ssh_key_name

  network_interface {
    network_interface_id = aws_network_interface.gw_public.id
    device_index         = 0
  }

  network_interface {
    network_interface_id = aws_network_interface.gw_private.id
    device_index         = 1
  }

  tags = { Name = "ai-ngfw-cloud-gateway" }
}

resource "aws_route_table" "private" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block           = "0.0.0.0/0"
    network_interface_id = aws_network_interface.gw_private.id
  }
}

resource "aws_route_table_association" "private" {
  subnet_id      = aws_subnet.private.id
  route_table_id = aws_route_table.private.id
}

resource "aws_instance" "test_app" {
  ami                    = var.ubuntu_ami_id
  instance_type          = "t3.micro"
  subnet_id              = aws_subnet.private.id
  private_ip             = "10.50.20.50"
  vpc_security_group_ids = [aws_security_group.private_app.id]
  key_name               = var.ssh_key_name
  tags                   = { Name = "ai-ngfw-authorized-test-app" }
}

