# Batch 6 - observability: one log group, one SNS topic, ten alarms, one dashboard.
#
# Missing-data policy (docs/DECISIONS.md C14):
# - traffic metrics (5xx counts): no requests = no data = fine -> notBreaching
# - load-balancer health (healthy/unhealthy targets): ALB publishes these every minute, so a
#   gap means we cannot see health -> breaching (fail safe)
# - host telemetry (status checks, CPU, memory) and RDS storage: a gap usually means the
#   instance is stopped or the agent is down -> missing (INSUFFICIENT_DATA), which shows
#   "unknown" instead of claiming a failed status check for an instance we stopped on purpose.

resource "aws_cloudwatch_log_group" "app" {
  name              = "/deckard/application"
  retention_in_days = 7
}

resource "aws_sns_topic" "alerts" {
  name = "deckard-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email # must be confirmed from the inbox before alarms can notify
}

locals {
  alb_dims       = { LoadBalancer = aws_lb.main.arn_suffix }
  tg_dims        = { LoadBalancer = aws_lb.main.arn_suffix, TargetGroup = aws_lb_target_group.app.arn_suffix }
  expected_hosts = length(aws_instance.app)
  alarm_actions  = [aws_sns_topic.alerts.arn]
}

# 1. Unhealthy Target. A stopped instance becomes "unused" in the target group, not
# "unhealthy", so UnHealthyHostCount alone may stay 0 when an instance is stopped. The alarm
# therefore fires when either count shows a target that is not healthy:
# max(unhealthy, expected - healthy) >= 1 for one minute.
resource "aws_cloudwatch_metric_alarm" "unhealthy_target" {
  alarm_name          = "deckard-unhealthy-target"
  alarm_description   = "At least one registered target is not healthy for 1 minute"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  evaluation_periods  = 1
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions

  metric_query {
    id          = "not_healthy"
    expression  = "MAX([unhealthy, missing_healthy])"
    label       = "Targets not healthy"
    return_data = true
  }
  metric_query {
    id          = "missing_healthy"
    expression  = "${local.expected_hosts} - healthy"
    return_data = false
  }
  metric_query {
    id = "unhealthy"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "UnHealthyHostCount"
      dimensions  = local.tg_dims
      stat        = "Maximum"
      period      = 60
    }
  }
  metric_query {
    id = "healthy"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "HealthyHostCount"
      dimensions  = local.tg_dims
      stat        = "Minimum"
      period      = 60
    }
  }
}

# 2. No Healthy Targets
resource "aws_cloudwatch_metric_alarm" "no_healthy_targets" {
  alarm_name          = "deckard-no-healthy-targets"
  alarm_description   = "Zero healthy targets for 1 minute: the service is down"
  namespace           = "AWS/ApplicationELB"
  metric_name         = "HealthyHostCount"
  dimensions          = local.tg_dims
  statistic           = "Minimum"
  period              = 60
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 1
  treat_missing_data  = "breaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# 3-4. EC2 status check failed (per instance)
resource "aws_cloudwatch_metric_alarm" "status_check" {
  for_each            = aws_instance.app
  alarm_name          = "deckard-ec2-${each.key}-status-check-failed"
  alarm_description   = "EC2 system or instance status check failed on ${each.value.tags.Name}"
  namespace           = "AWS/EC2"
  metric_name         = "StatusCheckFailed"
  dimensions          = { InstanceId = each.value.id }
  statistic           = "Maximum"
  period              = 60
  evaluation_periods  = 2
  datapoints_to_alarm = 2
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 1
  treat_missing_data  = "missing"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# 5-6. EC2 high CPU: above 80 % for 10 minutes (basic monitoring = 5-minute points, 2 of 2)
resource "aws_cloudwatch_metric_alarm" "high_cpu" {
  for_each            = aws_instance.app
  alarm_name          = "deckard-ec2-${each.key}-high-cpu"
  alarm_description   = "CPU above 80% for 10 minutes on ${each.value.tags.Name}"
  namespace           = "AWS/EC2"
  metric_name         = "CPUUtilization"
  dimensions          = { InstanceId = each.value.id }
  statistic           = "Average"
  period              = 300
  evaluation_periods  = 2
  comparison_operator = "GreaterThanThreshold"
  threshold           = 80
  treat_missing_data  = "missing"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# 7-8. EC2 high memory: above 85 % for 5 minutes (CloudWatch agent, 60 s points, 5 of 5)
resource "aws_cloudwatch_metric_alarm" "high_memory" {
  for_each            = aws_instance.app
  alarm_name          = "deckard-ec2-${each.key}-high-memory"
  alarm_description   = "Memory above 85% for 5 minutes on ${each.value.tags.Name}"
  namespace           = "CWAgent"
  metric_name         = "mem_used_percent"
  dimensions          = { InstanceId = each.value.id }
  statistic           = "Average"
  period              = 60
  evaluation_periods  = 5
  comparison_operator = "GreaterThanThreshold"
  threshold           = 85
  treat_missing_data  = "missing"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# 9. ALB server errors: ALB-generated + target-generated 5xx >= 5 in one minute
resource "aws_cloudwatch_metric_alarm" "server_errors" {
  alarm_name          = "deckard-alb-5xx"
  alarm_description   = "At least 5 HTTP 5xx (ALB + target) in 1 minute"
  comparison_operator = "GreaterThanOrEqualToThreshold"
  threshold           = 5
  evaluation_periods  = 1
  treat_missing_data  = "notBreaching"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions

  metric_query {
    id          = "total_5xx"
    expression  = "FILL(elb_5xx, 0) + FILL(target_5xx, 0)"
    label       = "ALB + target 5xx"
    return_data = true
  }
  metric_query {
    id = "elb_5xx"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "HTTPCode_ELB_5XX_Count"
      dimensions  = local.alb_dims
      stat        = "Sum"
      period      = 60
    }
  }
  metric_query {
    id = "target_5xx"
    metric {
      namespace   = "AWS/ApplicationELB"
      metric_name = "HTTPCode_Target_5XX_Count"
      dimensions  = local.alb_dims
      stat        = "Sum"
      period      = 60
    }
  }
}

# 10. RDS low storage: less than 2 GiB free
resource "aws_cloudwatch_metric_alarm" "rds_low_storage" {
  alarm_name          = "deckard-rds-low-storage"
  alarm_description   = "RDS free storage below 2 GiB"
  namespace           = "AWS/RDS"
  metric_name         = "FreeStorageSpace"
  dimensions          = { DBInstanceIdentifier = aws_db_instance.main.identifier }
  statistic           = "Minimum"
  period              = 300
  evaluation_periods  = 1
  comparison_operator = "LessThanThreshold"
  threshold           = 2147483648
  treat_missing_data  = "missing"
  alarm_actions       = local.alarm_actions
  ok_actions          = local.alarm_actions
}

# ---------------------------------------------------------------- dashboard

locals {
  ids    = { for k, v in aws_instance.app : k => v.id }
  region = var.region
  tg     = ["TargetGroup", aws_lb_target_group.app.arn_suffix, "LoadBalancer", aws_lb.main.arn_suffix]
  lb     = ["LoadBalancer", aws_lb.main.arn_suffix]
  db     = ["DBInstanceIdentifier", aws_db_instance.main.identifier]
  cache  = ["clusterId", aws_elasticache_serverless_cache.main.name] # verify dimension after deploy
  cf     = ["DistributionId", aws_cloudfront_distribution.main.id, "Region", "Global"]
  all_alarm = concat(
    [aws_cloudwatch_metric_alarm.unhealthy_target.arn, aws_cloudwatch_metric_alarm.no_healthy_targets.arn,
    aws_cloudwatch_metric_alarm.server_errors.arn, aws_cloudwatch_metric_alarm.rds_low_storage.arn],
    [for a in aws_cloudwatch_metric_alarm.status_check : a.arn],
    [for a in aws_cloudwatch_metric_alarm.high_cpu : a.arn],
    [for a in aws_cloudwatch_metric_alarm.high_memory : a.arn],
  )

  per_instance = { for k, id in local.ids : k => ["InstanceId", id] }

  widget = {
    health = {
      title = "Healthy / unhealthy targets", region = local.region, view = "timeSeries", stat = "Minimum", period = 60
      metrics = [
        concat(["AWS/ApplicationELB", "HealthyHostCount"], local.tg),
        concat(["AWS/ApplicationELB", "UnHealthyHostCount"], local.tg, [{ stat = "Maximum" }]),
      ]
    }
    requests = {
      title = "ALB requests and responses", region = local.region, view = "timeSeries", stat = "Sum", period = 60
      metrics = [
        concat(["AWS/ApplicationELB", "RequestCount"], local.lb),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_2XX_Count"], local.lb),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_4XX_Count"], local.lb),
        concat(["AWS/ApplicationELB", "HTTPCode_Target_5XX_Count"], local.lb),
        concat(["AWS/ApplicationELB", "HTTPCode_ELB_5XX_Count"], local.lb),
        concat(["AWS/ApplicationELB", "TargetConnectionErrorCount"], local.lb),
      ]
    }
    latency = {
      title = "Target response time (s)", region = local.region, view = "timeSeries", period = 60
      metrics = [
        concat(["AWS/ApplicationELB", "TargetResponseTime"], local.lb, [{ stat = "Average" }]),
        concat(["AWS/ApplicationELB", "TargetResponseTime"], local.lb, [{ stat = "p95" }]),
      ]
    }
    cpu = {
      title   = "EC2 CPU %", region = local.region, view = "timeSeries", stat = "Average", period = 300
      metrics = [for k, d in local.per_instance : concat(["AWS/EC2", "CPUUtilization"], d, [{ label = "ec2-${k}" }])]
    }
    credits = {
      title   = "EC2 CPU credit balance", region = local.region, view = "timeSeries", stat = "Average", period = 300
      metrics = [for k, d in local.per_instance : concat(["AWS/EC2", "CPUCreditBalance"], d, [{ label = "ec2-${k}" }])]
    }
    memory = {
      title   = "EC2 memory used % (agent)", region = local.region, view = "timeSeries", stat = "Average", period = 60
      metrics = [for k, d in local.per_instance : concat(["CWAgent", "mem_used_percent"], d, [{ label = "ec2-${k}" }])]
    }
    disk = {
      title = "EC2 root disk used % (agent)", region = local.region, view = "timeSeries", stat = "Average", period = 60
      # The disk plugin adds path and fstype dimensions; AL2023's root file system is xfs.
      metrics = [for k, d in local.per_instance : concat(["CWAgent", "disk_used_percent"], d, ["path", "/", "fstype", "xfs", { label = "ec2-${k}" }])]
    }
    network = {
      title = "EC2 network bytes", region = local.region, view = "timeSeries", stat = "Sum", period = 300
      # concat, not flatten: flatten would also flatten each metric array into loose strings.
      metrics = concat(
        [for k, d in local.per_instance : concat(["AWS/EC2", "NetworkIn"], d, [{ label = "ec2-${k} in" }])],
        [for k, d in local.per_instance : concat(["AWS/EC2", "NetworkOut"], d, [{ label = "ec2-${k} out" }])],
      )
    }
    status = {
      title   = "EC2 status check failed", region = local.region, view = "timeSeries", stat = "Maximum", period = 60
      metrics = [for k, d in local.per_instance : concat(["AWS/EC2", "StatusCheckFailed"], d, [{ label = "ec2-${k}" }])]
    }
    rds = {
      title = "RDS CPU % and connections", region = local.region, view = "timeSeries", stat = "Average", period = 60
      metrics = [
        concat(["AWS/RDS", "CPUUtilization"], local.db),
        concat(["AWS/RDS", "DatabaseConnections"], local.db, [{ yAxis = "right" }]),
      ]
    }
    rds_space = {
      title = "RDS freeable memory and free storage (bytes)", region = local.region, view = "timeSeries", stat = "Minimum", period = 300
      metrics = [
        concat(["AWS/RDS", "FreeableMemory"], local.db),
        concat(["AWS/RDS", "FreeStorageSpace"], local.db, [{ yAxis = "right" }]),
      ]
    }
    rds_latency = {
      title = "RDS read / write latency (s)", region = local.region, view = "timeSeries", stat = "Average", period = 60
      metrics = [
        concat(["AWS/RDS", "ReadLatency"], local.db),
        concat(["AWS/RDS", "WriteLatency"], local.db),
      ]
    }
    cloudfront = {
      title = "CloudFront requests and bytes (us-east-1)", region = "us-east-1", view = "timeSeries", stat = "Sum", period = 300
      metrics = [
        concat(["AWS/CloudFront", "Requests"], local.cf),
        concat(["AWS/CloudFront", "BytesDownloaded"], local.cf, [{ yAxis = "right" }]),
      ]
    }
    cloudfront_errors = {
      title = "CloudFront error rates % (us-east-1)", region = "us-east-1", view = "timeSeries", stat = "Average", period = 300
      metrics = [
        concat(["AWS/CloudFront", "4xxErrorRate"], local.cf),
        concat(["AWS/CloudFront", "5xxErrorRate"], local.cf),
        concat(["AWS/CloudFront", "TotalErrorRate"], local.cf),
      ]
    }
    cache_hits = {
      title = "ElastiCache hits, misses, hit ratio %", region = local.region, view = "timeSeries", stat = "Sum", period = 60
      metrics = [
        concat(["AWS/ElastiCache", "CacheHits"], local.cache, [{ id = "hits" }]),
        concat(["AWS/ElastiCache", "CacheMisses"], local.cache, [{ id = "misses" }]),
        [{ expression = "IF((hits + misses) > 0, 100 * hits / (hits + misses))", label = "Hit ratio %", id = "ratio", yAxis = "right" }],
      ]
    }
    cache_usage = {
      title = "ElastiCache bytes, connections, ECPUs", region = local.region, view = "timeSeries", period = 60
      metrics = [
        concat(["AWS/ElastiCache", "BytesUsedForCache"], local.cache, [{ stat = "Maximum" }]),
        concat(["AWS/ElastiCache", "CurrConnections"], local.cache, [{ stat = "Maximum", yAxis = "right" }]),
        concat(["AWS/ElastiCache", "ElastiCacheProcessingUnits"], local.cache, [{ stat = "Sum", yAxis = "right" }]),
      ]
    }
  }

  layout = [
    ["health", "requests", "latency"],
    ["cpu", "memory", "disk"],
    ["network", "status", "credits"],
    ["rds", "rds_space", "rds_latency"],
    ["cloudfront", "cloudfront_errors", "cache_hits"],
    ["cache_usage"],
  ]
}

resource "aws_cloudwatch_dashboard" "main" {
  dashboard_name = "Deckard-Overview"
  dashboard_body = jsonencode({
    widgets = concat(
      [{
        type       = "alarm", x = 0, y = 0, width = 24, height = 3
        properties = { title = "Alarms", alarms = local.all_alarm }
      }],
      flatten([for row, names in local.layout : [
        for col, name in names : {
          type       = "metric", x = col * 8, y = 3 + row * 6, width = 8, height = 6
          properties = local.widget[name]
        }
      ]]),
      [{
        type = "log", x = 8, y = 3 + 5 * 6, width = 16, height = 6
        properties = {
          title  = "Recent application events (Logs Insights)"
          region = local.region
          view   = "table"
          query  = "SOURCE '${aws_cloudwatch_log_group.app.name}' | fields @timestamp, instance_id, level, event, scan_id, verdict, risk_score, cache, duration_ms, error_type | sort @timestamp desc | limit 50"
        }
      }],
    )
  })
}
