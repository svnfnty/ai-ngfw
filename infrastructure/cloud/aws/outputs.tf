output "gateway_public_ip" {
  value = aws_instance.gateway.public_ip
}

output "gateway_private_ip" {
  value = "10.50.20.10"
}

output "test_app_private_ip" {
  value = aws_instance.test_app.private_ip
}

