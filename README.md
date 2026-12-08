# AWS Cloud-Based Honeypot-as-a-Service (HaaS)

## Project Overview

A cloud-native cybersecurity monitoring platform that uses a Cowrie SSH honeypot to collect suspicious activity, transform raw logs into structured security telemetry, and make that information accessible through an interactive dashboard and AI-assisted analysis.

Developed collaboratively by **Cloudy Bunch** of the Per Scholas AWS training program (2026 RTT-31), the project explores how smaller organizations, security teams, researchers, and students can access honeypot-based threat analysis without building an enterprise monitoring platform from scratch.

The project is an educational proof of concept, not a production-ready managed security service.

## Key Features

- **Attack observation:** Cowrie emulates an SSH environment and records connection attempts, login activity, and commands.
- **Automated log processing:** AWS services support collection, transformation, and structured storage of event data.
- **Security monitoring:** CloudWatch supports operational visibility and alerting, as presented in the project demonstration.
- **Interactive dashboard:** Visualizes activity trends, source IP addresses, sessions, login attempts, and frequently observed commands.
- **AI-assisted analysis:** Amazon Bedrock and retrieval-augmented generation (RAG) allow users to ask natural-language questions about collected logs.
- **Infrastructure as code:** A CloudFormation template captures the core networking, compute, and access-control infrastructure for repeatable deployments.

## Architecture

![AWS honeypot architecture diagram](assets/architecture.png)

1. Cowrie records interactions with the decoy SSH environment on EC2.
2. Logs are uploaded to S3 and processed by Lambda for structured storage in DynamoDB.
3. The dashboard retrieves records and aggregates security events into charts and session views.
4. The chatbot retrieves relevant log context from a Bedrock knowledge base and sends it to a foundation model to produce a contextual answer.

## Technology Stack

| Technology | Purpose |
| --- | --- |
| Cowrie | SSH honeypot and interaction logging |
| Amazon EC2 | Honeypot compute environment |
| Amazon VPC | Network segmentation and connectivity |
| Amazon S3 | Log storage |
| AWS Lambda | Event processing |
| Amazon DynamoDB | Structured event storage |
| Amazon CloudWatch | Monitoring and alerting |
| AWS IAM | Roles and service permissions |
| Amazon Bedrock | Knowledge retrieval and AI-assisted responses |
| AWS CloudFormation | Infrastructure provisioning |
| Python, Flask, Boto3, pandas | Dashboard backend, AWS integration, and data analysis |
| HTML, CSS, JavaScript | Dashboard interface |

## Dashboard

The Flask application provides a central interface for exploring honeypot telemetry:

- Summary metrics for events, distinct source IPs, sessions, login attempts, and average duration.
- Time-series charts and rankings of commonly observed commands and source IPs.
- Time-range filters and manual data refresh.
- Session inspection and recent event records.
- A chatbot for querying relevant log information.

The backend normalizes timestamps and event fields, caches database reads, and handles empty datasets and retrieval errors. The chatbot is instructed to use retrieved log evidence and acknowledge insufficient context. Its responses should still be independently verified.

![Honeypot dashboard showing security telemetry](assets/dashboard.png)

## Repository Structure

```text
AWS-Honeypot/
├── Lambda functions/         # Lambda processing code
├── AWSCloudFormation.yaml    # Core AWS infrastructure template
├── dashboard.py              # Flask application and AWS integration
├── dashboard.html            # Dashboard interface and visualizations
├── .gitignore
└── README.md
```

## Deployment and Configuration

The repository contains infrastructure and application components, but it is not currently a complete standalone deployment package.

### Prerequisites

- An authorized AWS sandbox account and appropriate IAM permissions.
- Python 3 and the dashboard dependencies (flask, boto3, pandas).
- Existing S3 log bucket, DynamoDB log table, and Bedrock knowledge base.
- A compatible EC2 AMI containing Cowrie and the expected log-upload script.
- Region-specific configuration values and an approved administrative CIDR.

### Obtain the source

```bash
git clone https://github.com/aimatmia/AWS-Honeypot.git
cd AWS-Honeypot
```

### AWS infrastructure

Review AWSCloudFormation.yaml before creating a stack. Replace the project-specific defaults with values for your own AWS environment. The template defines the VPC, public subnet, routing, S3 gateway endpoint, security group, EC2 instance, and its IAM role and instance profile. The data-processing functions, existing storage resources, and Bedrock knowledge base require separate configuration.

### Dashboard configuration

Review the AWS region, DynamoDB table, knowledge base, and model configuration in dashboard.py. Install the Python dependencies in a virtual environment. Flask expects dashboard.html in its templates/ directory unless the application's template path is changed. Configure access using an appropriate AWS role or authorized credentials rather than embedding secrets in source code.

The original project documentation mentions Docker Compose, but a Compose file and Dockerfile are not present in the reviewed repository. A fully local, AWS-free setup is therefore not verified. End-to-end deployment has not been validated against the published files alone.

## Security Considerations

The system intentionally observes untrusted network activity. Operate only in an authorized, isolated environment. Do not use the honeypot as a production workload or expose the dashboard publicly without authentication and access controls.

The infrastructure includes restricted administrative access, resource-scoped IAM policies, encrypted EC2 storage, and required IMDSv2 tokens. Additional hardening is needed before production use, including outbound traffic restrictions, retention policies, and review of IAM permissions.

Captured credentials, IP addresses, and command logs may contain sensitive information. Restrict access, redact demonstration data before publishing, and never execute captured commands or treat log content as trusted instructions. Review cloud charges and remove unused resources after testing.

## Lessons Learned

- Plan log retention, storage growth, and resource cleanup early.
- Establish consistent IAM naming, access boundaries, and resource tagging.
- Account for differences between development and deployment environments.
- Maintain version control for Lambda functions and infrastructure changes.
- Test integrations across the entire pipeline, not just individual services.

## Future Enhancements

The team identified the following potential improvements during the presentation; these are roadmap items, not claims of implemented functionality:

- Additional deception protocols and more realistic environment simulation.
- Unified analytics through tools such as Kibana or Grafana.
- Threat intelligence feeds and geographic context for logs.
- Carefully governed defensive automation and organizational collaboration.

## Acknowledgments

Developed collaboratively by **Cloudy Bunch**, a six-member team, as a group capstone during the Per Scholas AWS training program (2026 RTT-31). All six team members are acknowledged for their contributions. GitHub’s contributor list reflects repository commit activity and does not represent the full project team.
