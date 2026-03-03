# Cloud-Incident-Response-Playbook
This playbook is for defensive incident response purposes only. All techniques described are intended to help organizations detect, investigate, and respond to security incidents in their AWS environments.


**AWS Cloud Incident Response Playbook**

**Version:** 1.0  
**Last Updated:** 2025  
**Classification:** Confidential - Internal Use Only

---

## Table of Contents

1. [Cloud IR Overview](#1-cloud-ir-overview)
2. [If AWS Account Is Hacked (4 Phases)](#2-if-aws-account-is-hacked-4-phases)
3. [Log Analysis](#3-log-analysis)
4. [IAM Emergency Lockdown Checklist](#4-iam-emergency-lockdown-checklist)
5. [Digital Forensics Basics in Cloud](#5-digital-forensics-basics-in-cloud)
6. [Scenarios](#6-scenarios)
7. [Sample Incident Timeline](#7-sample-incident-timeline)
8. [Monitoring \& Prevention Strategy](#8-monitoring--prevention-strategy)

---

## 1. Cloud IR Overview

### How Cloud IR Differs from On-Premises

Cloud incident response fundamentally differs from traditional on-premises IR in several critical ways:

| Aspect | On-Premises IR | Cloud IR |
|--------|----------------|----------|
| **Visibility** | Full control over infrastructure | Limited visibility into hypervisor/host level |
| **Evidence Collection** | Can image physical disks | Must rely on cloud-native logging |
| **Containment** | Network isolation, power down | Region isolation, IAM policy changes |
| **Scope** | Single network boundary | Distributed across services and regions |
| **Multi-tenancy** | Not applicable | Potential noise from shared resources |
| **Recovery** | Restore from local backups | Leverage cloud snapshots and redundancy |

**Key Challenges in Cloud IR:**

- **Ephemeral Resources:** Containers, serverless functions, and auto-scaling instances may not persist evidence
- **Shared Responsibility:** Determining what AWS manages versus what the customer must investigate
- **API-Driven Environment:** Attackers can manipulate cloud resources through APIs just as defenders do
- **Global Access:** Cloud resources are accessible from anywhere, complicating geographic attribution

### Shared Responsibility Model

The AWS Shared Responsibility Model divides security obligations between AWS and the customer:

**AWS Responsibilities (Security OF the Cloud):**
- Physical infrastructure security
- Hypervisor and hardware maintenance
- Network infrastructure
- AWS service availability and core functionality

**Customer Responsibilities (Security IN the Cloud):**
- Identity and Access Management (IAM)
- Data protection and encryption
- Application security
- Network configuration
- Operating systems and runtime environments
- Compliance and governance

**For Incident Response, this means:**
- You are responsible for investigating IAM compromises
- You must configure and retain CloudTrail logs
- You control security groups, NACLs, and VPC configurations
- AWS will assist with infrastructure-level investigations but cannot access your data

---

## 2. If AWS Account Is Hacked (4 Phases)

### Phase 1: Containment

**Objective:** Limit the blast radius and prevent further damage

**Immediate Actions:**

1. **Enable CloudTrail if not already active**
   
```
bash
   aws cloudtrail create-trail --name incident-response --s3-bucket-name secure-trail-bucket --is-multi-region-trail
   
```

2. **Isolate compromised resources**
   - Detach compromised IAM roles from EC2 instances
   - Remove compromised users from groups
   - Revoke active sessions using `aws iam list-open-id-connect-providers` and credential rotation

3. **Block attacker IP addresses**
   
```
bash
   aws ec2 revoke-security-group-ingress --group-id sg-xxxxx --protocol all --port all --cidr <attacker-ip>/32
   
```

4. **Disable compromised credentials immediately**
   
```
bash
   # List and disable access keys
   aws iam list-access-keys --user-name <compromised-user>
   aws iam update-access-key --status Inactive --access-key-id <key-id> --user-name <compromised-user>
   
   # Deactivate MFA for compromised users
   aws iam deactivate-mfa-device --user-name <username> --serial-number <mfa-serial>
   
```

5. **Create emergency admin account** (use only if necessary)
   - Create new IAM user with admin privileges from AWS Console (not affected by compromised credentials)
   - Enable MFA for this account immediately

### Phase 2: Investigation

**Objective:** Understand the scope, timeline, and methodology of the compromise

**Investigation Steps:**

1. **Identify all affected resources**
   
```
bash
   # List all IAM users and their last activity
   aws iam list-users --query 'Users[].{Name:UserName, Arn:Arn, Created:CreateDate, PasswordLastUsed:PasswordLastUsed}'
   
   # Check for unauthorized resource creation
   aws cloudtrail lookup-events --lookup-attributes attribute-key=EventSource --attribute-value=iam.amazonaws.com
   
```

2. **Analyze CloudTrail for IOCs (Indicators of Compromise)**
   - Look for unusual API calls: `CreateUser`, `CreateAccessKey`, `PutUserPolicy`
   - Identify source IPs not matching normal patterns
   - Check for privilege escalation attempts

3. **Review GuardDuty findings**
   
```
bash
   aws guardduty list-findings --detector-id <detector-id> --finding-criteria '{"criterion":{"severity":{"eq":[7,8]}}}'
   
```

4. **Examine VPC Flow Logs**
   - Identify suspicious outbound connections
   - Look for data exfiltration patterns (large outbound transfers)
   - Check for command-and-control communications

5. **Assess data exposure**
   - Review S3 bucket access logs
   - Check for unauthorized database queries
   - Verify encryption key usage

### Phase 3: Recovery

**Objective:** Restore normal operations securely

**Recovery Steps:**

1. **Restore from known-good backups**
   
```
bash
   # List RDS snapshots
   aws rds describe-db-snapshots --db-instance-identifier <instance>
   
   # Restore EC2 from snapshot
   aws ec2 create-image --instance-id <instance-id> --name "Pre-compromise-image"
   
```

2. **Rotate all credentials**
   - Rotate all IAM access keys (even unaffected ones)
   - Reset passwords for all IAM users
   - Regenerate database credentials
   - Update secrets in AWS Secrets Manager

3. **Reconstruct infrastructure**
   - Deploy new instances with hardened AMIs
   - Recreate security groups with restrictive rules
   - Rebuild IAM policies from scratch

4. **Verify integrity**
   - Hash comparison for critical files
   - Review CloudTrail for any post-compromise activity
   - Confirm all attacker access is revoked

### Phase 4: Post-Incident Hardening

**Objective:** Prevent recurrence and improve defenses

**Hardening Actions:**

1. **Implement least privilege**
   
```
json
   {
     "Version": "2012-10-17",
     "Statement": [{
       "Effect": "Allow",
       "Action": ["s3:GetObject"],
       "Resource": "arn:aws:s3:::bucket-name/*",
       "Condition": {
         "IpAddress": {"aws:SourceIp": "10.0.0.0/8"}
       }
     }]
   }
   
```

2. **Enable MFA for all users**
   - Enforce MFA for IAM users via policy
   - Deploy hardware or virtual MFA devices

3. **Implement additional logging**
   - Enable CloudTrail Insights
   - Configure GuardDuty across all regions
   - Set up AWS Config rules

4. **Review and update security policies**
   - Remove excessive permissions
   - Implement service control policies (SCPs)
   - Enable AWS Organizations with security guards

---

## 3. Log Analysis

### CloudTrail

**Key Event Types to Monitor:**

| Category | Events | Risk |
|----------|--------|------|
| Privilege Escalation | `CreateUser`, `PutUserPolicy`, `AttachUserPolicy` | Attackers gaining elevated access |
| Persistence | `CreateAccessKey`, `CreateLoginProfile` | Maintaining long-term access |
| Defense Evasion | `DeleteTrail`, `StopLogging` | Disabling audit capabilities |
| Discovery | `Describe*`, `List*`, `Get*` | Reconnaissance activities |
| Exfiltration | `GetObject`, `CopyObject` | Data theft |

**CloudTrail Analysis Queries:**
```
bash
# Find failed login attempts
aws cloudtrail lookup-events --lookup-attributes attribute-key=EventName --attribute-value=ConsoleLogin --query 'Events[?ErrorCode!=null]'

# Find unusual source IPs
aws cloudtrail lookup-events --lookup-attributes attribute-key=EventSource --attribute-value=query 'Events[*].CloudTrailEventiam.amazonaws.com --' | jq '.userIdentity.arn, .sourceIPAddress'
```

### GuardDuty

**Critical Finding Types:**

| Finding | Severity | Action Required |
|---------|----------|-----------------|
| `UnauthorizedAccess:IAMUser/ConsoleLogin` | Medium | Verify legitimate access |
| `Exfiltration:S3Object/DataExfiltration` | High | Investigate immediately |
| `PenTest:IAMUser/KaliLinux` | High | Potential compromise |
| `CryptoMining:EC2` | Critical | Isolate instance immediately |
| `Stealth:IAMUser/LoggingConfigurationModified` | High | Possible evidence tampering |

```
bash
# Get all high-severity findings
aws guardduty list-findings --detector-id <id> --finding-criteria '{"criterion":{"severity":{"eq":[7,8]}}}'
```

### VPC Flow Logs

**Suspicious Patterns:**

1. **Unusual outbound traffic to port 4444/5555** - Common C2 beacon ports
2. **Large data transfers to unknown IPs** - Potential exfiltration
3. **Rapid connections to multiple IPs** - Port scanning
4. **Long-duration connections to external IPs** - Tunneling

**Analysis Commands:**
```
bash
# Analyze top talkers
aws ec2 describe-flow-logs --filter "Name=flow-log-status,Values=ACTIVE"

# Query CloudWatch Logs Insights
fields @timestamp, srcAddr, dstAddr, dstPort, bytes
| filter dstPort == 4444
| sort @timestamp desc
```

---

## 4. IAM Emergency Lockdown Checklist

When an AWS account is compromised, execute this checklist in order:

- [ ] **Step 1:** Create emergency break-glass account with Admin privileges (via AWS Console)
- [ ] **Step 2:** Enable MFA on break-glass account (hardware token preferred)
- [ ] **Step 3:** Rotate root account credentials and enable MFA
- [ ] **Step 4:** List all IAM users: `aws iam list-users`
- [ ] **Step 5:** Identify recently created users (potential backdoors)
- [ ] **Step 6:** Deactivate all access keys belonging to compromised users
- [ ] **Step 7:** Remove inline policies from compromised IAM entities
- [ ] **Step 8:** Detach all managed policies from compromised roles
- [ ] **Step 9:** Review and revoke active sessions: `aws iam list-global-endpoint-token-version`
- [ ] **Step 10:** Check for unauthorized role trust relationships
- [ ] **Step 11:** Review and restrict IAM password policy
- [ ] **Step 12:** Enable IAM Access Analyzer
- [ ] **Step 13:** Create SCP to restrict root account usage
- [ ] **Step 14:** Document all changes for post-incident review

---

## 5. Digital Forensics Basics in Cloud

### Evidence Collection Principles

1. **Order of Volatility:** Collect in order: RAM → Network → Disk → Remote Logs → Physical
2. **Chain of Custody:** Document every action with timestamps and responsible parties
3. **Integrity Verification:** Hash all evidence files immediately upon collection

### Cloud-Specific Forensics

**EC2 Forensics:**
```
bash
# Create forensic snapshot
aws ec2 create-snapshot --volume-id vol-xxxxx --description "Forensic snapshot - $(date)"

# Create forensic instance in isolated security group
aws ec2 run-instances --image-id ami-xxxxx --instance-type t3.medium --security-group-ids sg-forensic
```

**S3 Forensics:**
- Enable object versioning before any changes
- Copy objects to forensic bucket with legal hold
- Export access logs for timeline reconstruction

**CloudTrail Forensics:**
- Preserve all CloudTrail logs (including deleted ones if possible)
- Correlate events across time zones
- Build attacker's operational timeline

### RAM Acquisition

For compromised EC2 instances requiring memory analysis:
- Stop instance (preserves RAM)
- Attach EBS volume to forensic instance
- Use tools like `winpmem` (Windows) or `LiME` (Linux) for memory dump

---

## 6. Scenarios

### Scenario 1: S3 Data Leak

**Incident:** Security team discovers sensitive customer data publicly exposed in an S3 bucket

**Response Steps:**

1. **Immediate Containment**
   - Make bucket private immediately
   
```
bash
   aws s3api put-public-access-block --bucket <bucket-name> --public-access-block-configuration "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
   
```

2. **Investigation**
   - Review S3 access logs for unauthorized access
   - Identify what data was exposed
   - Determine exposure window

3. **Notification**
   - Trigger data breach notification procedures
   - Notify legal and compliance teams

4. **Remediation**
   - Implement bucket policies to prevent public access
   - Enable S3 Block Public Access at account level
   - Review and rotate any credentials that accessed the data

### Scenario 2: EC2 Compromise

**Incident:** GuardDuty alerts of cryptocurrency mining activity on an EC2 instance

**Response Steps:**

1. **Containment**
   - Isolate instance from network
   
```
bash
   aws ec2 modify-instance-attribute --instance-id i-xxxxx --groups sg-isolation
   
```
   - Do NOT terminate (evidence needed)

2. **Investigation**
   - Capture volatile data (network connections, processes)
   - Analyze associated security groups
   - Review CloudTrail for compromise vector

3. **Recovery**
   - Terminate compromised instance
   - Review AMIs for persistence mechanisms
   - Deploy from trusted AMI with enhanced security

4. **Hardening**
   - Implement Instance Metadata Service v2 (IMDSv2)
   - Review and restrict IAM role permissions
   - Enable detailed monitoring

### Scenario 3: Exposed Access Key

**Incident:** Developer accidentally commits AWS access key to public GitHub repository

**Response Steps:**

1. **Immediate Action (< 1 hour)**
   - Rotate the exposed credentials immediately
   
```
bash
   aws iam list-access-keys --user-name <username>
   aws iam create-access-key --user-name <username>
   # Delete old key after confirming new key works
   aws iam delete-access-key --access-key-id <old-key> --user-name <username>
   
```

2. **Investigation**
   - Review CloudTrail for unauthorized usage
   - Check for any resource creation by the exposed key
   - Assess financial impact

3. **Remediation**
   - Implement AWS Secrets Manager for credential storage
   - Enable IAM Access Analyzer
   - Review and reduce key permissions

---

## 7. Sample Incident Timeline

| Time (UTC) | Phase | Action | Owner |
|------------|-------|--------|-------|
| 08:00 | Detection | GuardDuty alerts: UnauthorizedAccess:IAMUser/ConsoleLogin | SOC Analyst |
| 08:05 | Containment | Activated incident response team | IR Lead |
| 08:10 | Containment | Created emergency admin account | IR Lead |
| 08:15 | Containment | Disabled compromised IAM user credentials | IAM Admin |
| 08:20 | Investigation | Initiated CloudTrail analysis | Forensic Analyst |
| 08:35 | Investigation | Identified 3 additional compromised IAM users | Forensic Analyst |
| 08:45 | Containment | Disabled all potentially compromised credentials | IAM Admin |
| 09:00 | Containment | Blocked attacker IP addresses at security groups | Network Admin |
| 09:30 | Investigation | Reviewed VPC Flow Logs for data exfiltration | Forensic Analyst |
| 10:00 | Recovery | Started credential rotation for all IAM users | IAM Admin |
| 11:00 | Recovery | Restored EC2 instances from known-good snapshots | Cloud Admin |
| 12:00 | Recovery | Completed credential rotation | IAM Admin |
| 13:00 | Hardening | Implemented MFA requirements | IAM Admin |
| 14:00 | Hardening | Deployed enhanced CloudTrail monitoring | SOC Lead |
| 15:00 | Post-Incident | Submitted incident report to management | IR Lead |

---

## 8. Monitoring & Prevention Strategy

### Continuous Monitoring

1. **CloudTrail Monitoring**
   - Enable CloudTrail Insights for anomaly detection
   - Create CloudWatch alarms for critical events:
     
```
json
     {
       "alarm-name": "IAM-Privilege-Escalation",
       "metric-name": "CreateUser",
       "namespace": "AWS/CloudTrail",
       "threshold": 1
     }
     
```

2. **GuardDuty**
   - Enable in all AWS regions
   - Configure automated responses via EventBridge

3. **AWS Config**
   - Enable for security-focused rules:
     - `iam-user-no-policies-check`
     - `restricted-common-ports`
     - `vpc-flow-logs-enabled`

4. **Security Hub**
   - Aggregate findings from all AWS security services
   - Implement automated response playbooks

### Prevention Controls

| Control | Implementation | Priority |
|---------|----------------|----------|
| MFA Enforcement | Enable at account and IAM level | Critical |
| Least Privilege | Regular access reviews | Critical |
| Password Policy | 14+ chars, complexity requirements | High |
| Security Groups | Restrictive inbound rules, no 0.0.0.0/0 | High |
| VPC Isolation | Private subnets for sensitive workloads | High |
| CloudTrail | Multi-region, centralized logging | Critical |
| AWS Organizations | Implement SCPs for security guardrails | Medium |

### Automated Response

```json
{
  "source": ["aws.guardduty"],
  "detail": {
    "type": ["CryptoMining:EC2"]
  },
  "action": "ec2:terminate-instance"
}
```

---

## Quick Reference: Critical Commands

```
bash
# Emergency credential rotation
aws iam list-users --query 'Users[].UserName' | jq -r '.[]' | xargs -I {} aws iam list-access-keys --user-name {} | jq -r '.AccessKeyMetadata[].AccessKeyId' | xargs -I {} aws iam update-access-key --status Inactive --access-key-id {} --user-name <user>

# Block IP at all security groups
for sg in $(aws ec2 describe-security-groups --query 'SecurityGroups[].GroupId' | jq -r '.[]'); do
  aws ec2 revoke-security-group-ingress --group-id $sg --protocol all --port all --cidr <attacker-ip>/32
done

# Get all CloudTrail events for compromised user
aws cloudtrail lookup-events --lookup-attributes attribute-key=UserName --attribute-value=<compromised-user>
```

---

**Document Version:** 1.0  
**Review Schedule:** Quarterly  
**Owner:** Cloud Security Team  
**Distribution:** Internal - IR Team Only


