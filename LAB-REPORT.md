# Lab Report: NovaCrest Risk Assessment (NIST SP 800-30)
Author: Makanaka "Kirk" Chimbama | Date: December 30, 2026

## Objective
Assess and score 16 risks for a fictional fintech, and demonstrate selected cloud weaknesses and fixes in Azure.

## Commands used
```bash
# Setup
RG="rg-novacrest-lab2"; LOC="eastus"
SA="stnovacrest$RANDOM$RANDOM"; KV="kv-nova-$RANDOM$RANDOM"
for ns in Microsoft.Storage Microsoft.Network Microsoft.KeyVault; do
  az provider register --namespace "$ns" --wait
done
az group create -n "$RG" -l "$LOC" --tags project=seclab2

# Deliberately weak lab resources
az storage account create -n "$SA" -g "$RG" -l "$LOC" --sku Standard_LRS --allow-blob-public-access true
az network nsg create -g "$RG" -n nsg-fileserver
az network nsg rule create -g "$RG" --nsg-name nsg-fileserver -n Allow-RDP-Any --priority 100 \
  --direction Inbound --access Allow --protocol Tcp --source-address-prefixes Internet --destination-port-ranges 3389
az keyvault create -n "$KV" -g "$RG" -l "$LOC" --retention-days 7

# Collect evidence
az storage account show -n "$SA" -g "$RG" --query "{publicBlobAllowed:allowBlobPublicAccess,minTLS:minimumTlsVersion,httpsOnly:enableHttpsTrafficOnly}" > evidence/storage-before.json
az network nsg rule list -g "$RG" --nsg-name nsg-fileserver -o table > evidence/nsg-before.txt
az keyvault show -n "$KV" --query "{purgeProtection:properties.enablePurgeProtection,rbac:properties.enableRbacAuthorization}" > evidence/keyvault.json
SCOPE=$(az group show -n "$RG" --query id -o tsv)
az role assignment list --scope "$SCOPE" --include-inherited -o table > evidence/roles.txt

# Remediate and verify
az storage account update -n "$SA" -g "$RG" --allow-blob-public-access false
az network nsg rule delete -g "$RG" --nsg-name nsg-fileserver -n Allow-RDP-Any
az storage account show -n "$SA" -g "$RG" --query allowBlobPublicAccess > evidence/storage-after.txt
az network nsg rule list -g "$RG" --nsg-name nsg-fileserver -o table > evidence/nsg-after.txt

# Clean up
az group delete -n "$RG" --yes --no-wait
```

## Scoring method
Risk score = Likelihood x Impact. Rating and totals were calculated with awk:
```bash
awk -F, 'BEGIN{OFS=","} NR==1{print $0,"Score","Rating"; next}
{s=$4*$5; r=(s>=20)?"Critical":(s>=15)?"High":(s>=10)?"Medium":(s>=5)?"Low":"Very Low"; print $0,s,r}' risks.csv > risk-register.csv
awk -F, 'NR>1{b+=$4*$5; a+=$8} END{printf "Before: %d After: %d Reduction: %.1f%%\n",b,a,(b-a)*100/b}' risks.csv
```
Result: 4 High, 11 Medium, 1 Low. Projected scores: 192 to 93 (51.6% reduction).

## Troubleshooting
| Problem | Cause | Fix |
|---|---|---|
| zip and evidence files not found | Wrong folder | cd ~/lab2 |
| gh commands failed | Not logged in | gh auth login |
| Placeholder commit email | Not replaced before commit | Set no-reply email, amend commit |

## Risk register
```csv
ID,Event,Vulns,L,I,Owner,Treatment,Residual,Days,Controls,Score,Rating
RISK-01,Phishing,VULN-01+02,4,3,CISO,Mitigate,6,60,Email filtering and phishing simulations,12,Medium
RISK-02,Ransomware,VULN-03+04,3,5,IT Director,Mitigate,8,90,Immutable backups + patching + EDR,15,High
RISK-03,Executive spear-phishing,VULN-01+02,3,5,CISO,Mitigate,7,60,DMARC and executive coaching,15,High
RISK-04,Insider exfiltration,VULN-05+06,2,5,CISO,Mitigate,5,120,DLP + UBA + access reviews,10,Medium
RISK-05,Misdirected PII email,VULN-01,4,3,Compliance Officer,Mitigate,6,60,Email encryption + DLP + training,12,Medium
RISK-06,Cloud misconfiguration,VULN-07,3,4,Cloud Architect,Mitigate,5,90,CSPM and compliance scanning,12,Medium
RISK-07,Credential stuffing,VULN-08,4,3,Security Engineer,Mitigate,5,30,MFA + lockout + CAPTCHA,12,Medium
RISK-08,DDoS,VULN-09,3,4,Network Manager,Transfer,6,60,DDoS service and cyber insurance,12,Medium
RISK-09,Database failure,VULN-03,2,5,DBA Lead,Mitigate,4,90,Clustering and failover testing,10,Medium
RISK-10,Flood,VULN-10,2,4,Facilities Manager,Accept,8,N/A,Annual review,8,Low
RISK-11,Lost laptop,VULN-11,3,4,IT Director,Mitigate,5,30,Disk encryption and remote wipe,12,Medium
RISK-12,SQL injection,VULN-12,3,5,App Security Lead,Mitigate,6,90,WAF + code review + pentest,15,High
RISK-13,Privilege abuse,VULN-05+13,2,5,IAM Manager,Mitigate,4,120,PAM and access reviews,10,Medium
RISK-14,Vendor breach,VULN-14,3,4,Vendor Manager,Transfer/Mitigate,6,90,Vendor assessments and contracts,12,Medium
RISK-15,Business email compromise,VULN-01+15,3,5,CFO,Mitigate,7,60,Callback verification and training,15,High
RISK-16,Ransomware + data loss,VULN-03+04+11,2,5,CISO,Mitigate,5,120,3-2-1 backups and DR testing,10,Medium
```

## Evidence

### evidence/keyvault.json
```
{
  "purgeProtection": null,
  "rbac": true
}

```

### evidence/nsg-after.txt
```


```

### evidence/nsg-before.txt
```
Name           ResourceGroup      Priority    SourcePortRanges    SourceAddressPrefixes    SourceASG    Access    Protocol    Direction    DestinationPortRanges    DestinationAddressPrefixes    DestinationASG
-------------  -----------------  ----------  ------------------  -----------------------  -----------  --------  ----------  -----------  -----------------------  ----------------------------  ----------------
Allow-RDP-Any  rg-novacrest-lab2  100         *                   Internet                 None         Allow     Tcp         Inbound      3389                     *                             None

```

### evidence/roles.txt
```
Principal                                                  Role                                                        Scope
---------------------------------------------------------  ----------------------------------------------------------  ---------------------------------------------------
REDACTED-EMAIL  Owner                                                       /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Agentless VM Scan                                  /subscriptions/REDACTED-ID
REDACTED-ID                       Defender CSPM Storage Scanner Operator                      /subscriptions/REDACTED-ID
REDACTED-ID                       Defender For Container Registries Operator                  /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Kubernetes API Access                              /subscriptions/REDACTED-ID
REDACTED-ID                       Defender API Security                                       /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Serverless Scanner                                 /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Sensitive Data Discovery                           /subscriptions/REDACTED-ID
REDACTED-ID                       Defender for Storage Scanner Operator                       /subscriptions/REDACTED-ID
REDACTED-ID                       EventGrid Contributor                                       /subscriptions/REDACTED-ID
REDACTED-ID                       Defender For Container Registries Operator                  /subscriptions/REDACTED-ID
REDACTED-ID                       Defender for Storage Data Scanner                           /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Kubernetes API Access                              /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Containers Sensor                                  /subscriptions/REDACTED-ID
REDACTED-ID                       Kubernetes Agent Subscription Level Operator                /subscriptions/REDACTED-ID
REDACTED-ID                       Managed Identity Federated Identity Credential Contributor  /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Registry Access                                    /subscriptions/REDACTED-ID
REDACTED-ID                       Storage Blob Data Reader                                    /subscriptions/REDACTED-ID
REDACTED-ID                       AI Model Scanner Operator                                   /subscriptions/REDACTED-ID
REDACTED-ID                       Virtual Machine Contributor                                 /subscriptions/REDACTED-ID
REDACTED-ID                       Managed Identity Operator                                   /subscriptions/REDACTED-ID
REDACTED-ID                       Log Analytics Contributor                                   /subscriptions/REDACTED-ID
REDACTED-ID                       Kubernetes Extension Contributor                            /subscriptions/REDACTED-ID
REDACTED-ID                       Azure Kubernetes Service Contributor Role                   /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Containers Sensor                                  /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Kubernetes Agent Operator                          /subscriptions/REDACTED-ID
REDACTED-ID                       Kubernetes Extension Contributor                            /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Containers Sensor                                  /subscriptions/REDACTED-ID
REDACTED-ID                       Azure Kubernetes Service Contributor Role                   /subscriptions/REDACTED-ID
REDACTED-ID                       Log Analytics Contributor                                   /subscriptions/REDACTED-ID
REDACTED-ID                       Log Analytics Contributor                                   /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Kubernetes Agent Operator                          /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Containers Sensor                                  /subscriptions/REDACTED-ID
REDACTED-ID                       Defender Kubernetes Agent Operator                          /subscriptions/REDACTED-ID
REDACTED-ID                       Kubernetes Extension Contributor                            /subscriptions/REDACTED-ID
REDACTED-ID                       Log Analytics Contributor                                   /subscriptions/REDACTED-ID
REDACTED-ID                       Azure Kubernetes Service Contributor Role                   /subscriptions/REDACTED-ID

```

### evidence/storage-after.txt
```
false

```

### evidence/storage-before.json
```
{
  "httpsOnly": true,
  "minTLS": "TLS1_0",
  "publicBlobAllowed": true
}

```

# Executive Summary: NovaCrest Risk Assessment
December 2026 | Fictional lab scenario | NIST SP 800-30

## Overview
16 risks assessed: 4 High, 11 Medium, 1 Low. No Critical risks.

## Priority risks (score 15)
| Risk | Action | Investment |
|---|---|---|
| Ransomware | EDR, immutable backups, patching | $285K |
| Executive spear-phishing | Executive training, email controls | $95K |
| SQL injection | WAF, penetration testing, secure code training | $175K |
| Business email compromise | Payment verification, finance training | $45K |

## Recommendation
Approve the $1.2M Year 1 program. If limited to $600K, fund the four High risks first and formally defer the rest.

## Expected outcome
With all controls, the total risk score is projected to fall from 192 to 93 (about 52%). Funding only the four High risks lowers it to 159 (about 17%).

## Next steps
1. Approve the budget and assign risk owners
2. Start procurement for High-risk controls
3. Review the risk register quarterly
