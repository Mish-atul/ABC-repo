# AWS demonstration deployment

**State: the template passes cfn-lint, and the same container and proxy setup was run locally. It has never been applied to an AWS account.** Deploying needs an accepted free demo, the account checks below and the project owner's approval.

## Design

CloudFront (HTTPS) → one `t3.micro` in `ap-south-1` → container with SQLite on an encrypted disk. Passwords are generated in Secrets Manager. There is no SSH; use Session Manager.

Deliberately absent: NAT gateway, load balancer, RDS, OpenSearch, GPU, Bedrock, domain registration, IAM users and access keys.

Template: [infra/aws/template.yaml](../infra/aws/template.yaml). It refuses any region except `ap-south-1`.

## Before anything is created

1. Sign in through the account's single sign-on portal, then run `aws sts get-caller-identity`. **Stop** unless the account and role are the assigned ones.
2. Confirm with the organisers that EC2, CloudFront, ECR, Secrets Manager, CloudWatch Logs and IAM role creation are allowed, and that `t3.micro` is on the instance list.
3. Read the remaining budget. Do not change budgets or alerts.
4. Agree an expiry date and a person who will delete the stack.

## Cost estimate

About 14 US dollars a month, or 0.47 a day. These are estimates from public trackers and older price lists; confirm them in the AWS calculator first.

| Item | Per month |
|---|---|
| t3.micro at about $0.0112 an hour | $8.2 |
| Public IPv4 address at about $0.005 an hour | $3.7 |
| 10 GB gp3 disk | $0.9 |
| Three secrets | $1.2 |
| Logs (7 days) and CloudFront at demo traffic | Near zero |

## Deploy

```bash
export AWS_PROFILE=team AWS_REGION=ap-south-1
ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
COMMIT=$(git rev-parse --short=12 HEAD)
REPO=$ACCOUNT.dkr.ecr.ap-south-1.amazonaws.com/kavachsetu

aws ecr create-repository --repository-name kavachsetu --image-scanning-configuration scanOnPush=true
aws ecr get-login-password | docker login --username AWS --password-stdin "${REPO%/*}"
docker build --platform linux/amd64 -t "$REPO:$COMMIT" . && docker push "$REPO:$COMMIT"
IMAGE=$(docker inspect --format '{{index .RepoDigests 0}}' "$REPO:$COMMIT")
PREFIX=$(aws ec2 describe-managed-prefix-lists --query 'PrefixLists[0].PrefixListId' --output text \
  --filters Name=prefix-list-name,Values=com.amazonaws.global.cloudfront.origin-facing)

# Creates a change set only. Read every resource in it before the next command.
aws cloudformation deploy --stack-name kavachsetu-demo --template-file infra/aws/template.yaml \
  --capabilities CAPABILITY_IAM --no-execute-changeset \
  --tags project=kavachsetu team=<team> owner=<role> environment=demo expiry=<YYYY-MM-DD> \
  --parameter-overrides ImageUri="$IMAGE" Release="$COMMIT" CloudFrontPrefixList="$PREFIX"
aws cloudformation execute-change-set --change-set-name <arn printed above>
```

Then run `scripts/hosted_check.py --url <Url output>` with the viewer password from Secrets Manager.

## Remove everything

```bash
aws cloudformation delete-stack --stack-name kavachsetu-demo
aws cloudformation wait stack-delete-complete --stack-name kavachsetu-demo
aws ecr delete-repository --repository-name kavachsetu --force
aws resourcegroupstaggingapi get-resources --tag-filters Key=project,Values=kavachsetu
```

The last command should list nothing. Check billing again the next day.

## Policy-scan results that were accepted

Checkov reports 18 passes and 7 failures. Four ask for customer-managed encryption keys and the rest for CloudFront access logs, a WAF and a newer TLS setting that needs a custom domain. Each costs money or a domain and protects data that is invented. Revisit all of them before any real data is considered.

CloudFront reaches the instance over plain HTTP inside AWS. Only CloudFront's addresses are allowed in, and the proxy also requires a secret header.
