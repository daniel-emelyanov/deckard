# Batch 3 - CloudFront (HTTPS entry point) -> internet-facing ALB (HTTP 80, CloudFront only)
# -> target group (HTTP 8000) -> the two instances.

locals {
  origin_header_name = "X-Deckard-Origin-Verify"
}

resource "aws_lb" "main" {
  name                       = "deckard-alb"
  internal                   = false
  load_balancer_type         = "application"
  security_groups            = [aws_security_group.alb.id]
  subnets                    = [for s in aws_subnet.public : s.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = false
}

resource "aws_lb_target_group" "app" {
  name                          = "deckard-target-group"
  vpc_id                        = aws_vpc.main.id
  target_type                   = "instance"
  protocol                      = "HTTP"
  port                          = 8000
  load_balancing_algorithm_type = "round_robin"
  deregistration_delay          = 30 # default 300 s; the app has no long requests

  health_check {
    protocol            = "HTTP"
    port                = "traffic-port"
    path                = "/health" # liveness only: independent of database and cache
    interval            = 15
    timeout             = 5
    healthy_threshold   = 2
    unhealthy_threshold = 2
    matcher             = "200"
  }

  stickiness {
    type    = "lb_cookie"
    enabled = false # sessions are signed cookies valid on both instances
  }
}

resource "aws_lb_target_group_attachment" "app" {
  for_each         = aws_instance.app
  target_group_arn = aws_lb_target_group.app.arn
  target_id        = each.value.id
  port             = 8000
}

# Default action 403: anything without CloudFront's secret header never reaches the app.
resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.main.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "fixed-response"
    fixed_response {
      content_type = "text/plain"
      message_body = "Forbidden"
      status_code  = "403"
    }
  }
}

resource "aws_lb_listener_rule" "from_cloudfront" {
  listener_arn = aws_lb_listener.http.arn
  priority     = 10

  condition {
    http_header {
      http_header_name = local.origin_header_name
      values           = [random_password.origin_header.result]
    }
  }

  action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.app.arn
  }
}

# ---------------------------------------------------------------- CloudFront

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

data "aws_cloudfront_origin_request_policy" "all_viewer_except_host" {
  name = "Managed-AllViewerExceptHostHeader" # forwards Authorization (add-on) and cookies (session)
}

resource "aws_cloudfront_distribution" "main" {
  enabled         = true
  comment         = "deckard"
  is_ipv6_enabled = true
  price_class     = "PriceClass_100" # cheapest edge set (North America + Europe)

  origin {
    origin_id   = "deckard-alb"
    domain_name = aws_lb.main.dns_name

    custom_origin_config {
      http_port              = 80
      https_port             = 443
      origin_protocol_policy = "http-only" # demo only: HTTPS ends at CloudFront
      origin_ssl_protocols   = ["TLSv1.2"]
      origin_read_timeout    = 30
    }

    custom_header {
      name  = local.origin_header_name
      value = random_password.origin_header.result
    }
  }

  default_cache_behavior {
    target_origin_id         = "deckard-alb"
    viewer_protocol_policy   = "redirect-to-https"
    allowed_methods          = ["GET", "HEAD", "OPTIONS", "PUT", "POST", "PATCH", "DELETE"]
    cached_methods           = ["GET", "HEAD"]
    cache_policy_id          = data.aws_cloudfront_cache_policy.disabled.id
    origin_request_policy_id = data.aws_cloudfront_origin_request_policy.all_viewer_except_host.id
    compress                 = false
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}
