# SMN topics (full with attributes/tags and minimal without display_name),
# topic attributes resource, message template, and topics data source.

variable "smn_introduction" {
  type        = string
  default     = "Initial topic introduction"
  description = "Introduction of the main SMN topic; updated in run.sh."
}

variable "smn_env_tag" {
  type        = string
  default     = "dev"
  description = "Value of the env tag on the main SMN topic; updated in run.sh."
}

resource "huaweicloud_smn_topic" "main" {
  name                  = "tf-smn-main"
  display_name          = "TF Main Topic"
  introduction          = var.smn_introduction
  users_publish_allowed = "*"

  tags = {
    env  = var.smn_env_tag
    team = "platform"
  }
}

resource "huaweicloud_smn_topic" "minimal" {
  name = "tf-smn-minimal"
}

resource "huaweicloud_smn_topic_attributes" "minimal_policy" {
  topic_urn = huaweicloud_smn_topic.minimal.topic_urn
  name      = "access_policy"
  value = jsonencode({
    Version = "2016-09-07"
    Id      = "__default_policy_ID"
    Statement = [
      {
        Sid    = "__org_path_pub_0"
        Effect = "Allow"
        Principal = {
          OrgPath = ["o-example/r-example/ou-example"]
        }
        Action = [
          "SMN:Publish",
          "SMN:QueryTopicDetail",
        ]
        Resource = huaweicloud_smn_topic.minimal.topic_urn
      }
    ]
  })
}

resource "huaweicloud_smn_message_template" "alert" {
  name     = "tf-smn-alert"
  protocol = "default"
  content  = "Alert for {service}: {message}"
}

data "huaweicloud_smn_topics" "main" {
  name = huaweicloud_smn_topic.main.name

  depends_on = [huaweicloud_smn_topic.main]
}

output "smn" {
  value = {
    main_name          = huaweicloud_smn_topic.main.name
    main_display_name  = huaweicloud_smn_topic.main.display_name
    main_introduction  = huaweicloud_smn_topic.main.introduction
    main_tags          = huaweicloud_smn_topic.main.tags
    minimal_name       = huaweicloud_smn_topic.minimal.name
    template_protocol  = huaweicloud_smn_message_template.alert.protocol
    template_tag_names = huaweicloud_smn_message_template.alert.tag_names
    topics_count       = length(data.huaweicloud_smn_topics.main.topics)
    topics_match       = try(data.huaweicloud_smn_topics.main.topics[0].topic_urn == huaweicloud_smn_topic.main.topic_urn, false)
  }
}
