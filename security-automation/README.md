# 🛡️ Kubernetes Security Automation

Enterprise-grade automated security scanning and hardening for Kubernetes clusters.

## 🔒 Overview

This security automation suite provides comprehensive tools for scanning, hardening, and monitoring Kubernetes clusters. It includes automated deployment of security policies, continuous security assessment, and compliance validation.

## ✨ Features

### 🔍 **Security Scanner**
- **Comprehensive Scanning**: RBAC, Pod Security, Network Policies, Secrets, Admission Controllers
- **Compliance Validation**: CIS Kubernetes Benchmark, NSA/CISA Guidelines, NIST Framework
- **Risk Assessment**: Intelligent scoring and prioritization
- **Multi-Format Reports**: JSON, HTML, Markdown outputs
- **Continuous Monitoring**: Automated security assessment

### 🔧 **Hardening Automation**
- **Automated Deployment**: Pod Security Standards, RBAC, Network Policies
- **Policy as Code**: Reproducible security configurations
- **Admission Controllers**: OPA Gatekeeper integration
- **Runtime Security**: Falco deployment and configuration
- **Dry-Run Support**: Safe testing before applying changes

### 📊 **Monitoring & Reporting**
- **Security Dashboards**: Real-time security posture visualization
- **Compliance Reports**: Automated compliance framework assessment
- **Trend Analysis**: Security improvement tracking
- **Alert Integration**: Integration with monitoring systems

## 🚀 Quick Start

### Installation

1. **Clone and Setup**:
   ```bash
   cd k8s-security-hardening/security-automation
   python3 setup.py
   ```

2. **Configure kubectl**:
   ```bash
   export KUBECONFIG=/path/to/your/kubeconfig
   kubectl cluster-info  # Verify connectivity
   ```

### Basic Usage

```bash
# Run security scan
python3 k8s-security-scanner.py --output html --output-file security-report.html

# Run hardening (dry-run first)
python3 k8s-hardening-automation.py --dry-run --report-file hardening-plan.md

# Apply hardening
python3 k8s-hardening-automation.py --report-file hardening-results.md
```

## 📊 Security Scanner

### Features
- **RBAC Analysis**: Detect overly permissive roles and service accounts
- **Pod Security**: Validate Pod Security Standards compliance
- **Network Policies**: Check network segmentation and isolation
- **Secrets Security**: Identify potential secrets management issues
- **Admission Controllers**: Validate policy enforcement
- **Runtime Security**: Check for security monitoring deployment

### Usage Examples

```bash
# Comprehensive security scan
python3 k8s-security-scanner.py \
  --output json \
  --output-file cluster-security-assessment.json

# HTML report with charts
python3 k8s-security-scanner.py \
  --output html \
  --output-file security-dashboard.html

# Markdown report for documentation
python3 k8s-security-scanner.py \
  --output markdown \
  --output-file security-report.md

# Scan specific namespace
python3 k8s-security-scanner.py \
  --namespace production \
  --output json
```

### Sample Output

```
🛡️ Kubernetes Security Scanner
========================================

🔍 Gathering cluster information...
🔐 Analyzing RBAC configurations...
🛡️ Analyzing Pod Security configurations...
🌐 Analyzing network policies...
🔐 Analyzing secrets security...
🚪 Analyzing admission controllers...
🏃 Analyzing runtime security...

📊 Security Assessment Complete!
Overall Score: 78.5/100
Total Findings: 12
Critical: 1
High: 3
Medium: 5
Low: 3

📄 Report saved to: security-report.html
```

## 🔧 Hardening Automation

### Security Controls Deployed

1. **Pod Security Standards**
   - Restricted policies for production namespaces
   - Baseline policies for staging/development
   - Resource limits and security contexts

2. **RBAC Policies**
   - Principle of least privilege roles
   - Service account security
   - Namespace isolation

3. **Network Policies**
   - Default-deny all traffic
   - Selective allow rules
   - DNS resolution policies

4. **Admission Controllers**
   - OPA Gatekeeper constraints
   - Security context enforcement
   - Resource requirement validation

5. **Runtime Security**
   - Falco deployment
   - Custom detection rules
   - Security monitoring

### Usage Examples

```bash
# Plan hardening (dry-run)
python3 k8s-hardening-automation.py \
  --dry-run \
  --report-file hardening-plan.md

# Apply hardening with validation
python3 k8s-hardening-automation.py \
  --report-file hardening-results.md

# Custom kubeconfig
python3 k8s-hardening-automation.py \
  --kubeconfig /path/to/kubeconfig \
  --dry-run
```

### Sample Output

```
🛡️ Kubernetes Security Hardening Automation
==================================================

🔧 Executing: Pod Security Standards
   Description: Deploy Pod Security Standards with restricted policies
   Category: pod_security
   Priority: 1
   ✅ Applied pod-security-standards.yaml
   ✅ Applied security-constraints.yaml
   ✅ Task completed successfully: Pod Security Standards

🔧 Executing: RBAC Policies
   Description: Deploy role-based access control policies
   Category: rbac
   Priority: 1
   ✅ Applied developer-rbac.yaml
   ✅ Applied readonly-rbac.yaml
   ✅ Applied security-admin-rbac.yaml
   ✅ Task completed successfully: RBAC Policies

📊 Hardening Summary:
   Total Tasks: 5
   Successful: 5
   Failed: 0

🎉 All hardening tasks completed successfully!
```

## 📋 Configuration

### Scanner Configuration (`configs/scanner-config.yaml`)

```yaml
# Kubernetes Security Scanner Configuration
scan:
  namespaces:
    - production
    - staging
    - development
  exclude_namespaces:
    - kube-system
    - kube-public

  checks:
    rbac: true
    pod_security: true
    network_policies: true
    secrets: true
    admission_controllers: true
    runtime_security: true

severity:
  fail_on_critical: true
  fail_on_high: false

output:
  format: json
  include_remediation: true
  include_compliance: true

compliance:
  frameworks:
    - CIS
    - NSA
    - NIST
    - PSS
```

### Hardening Configuration (`configs/hardening-config.yaml`)

```yaml
# Kubernetes Security Hardening Configuration
tasks:
  pod_security_standards:
    enabled: true
    priority: 1
    namespaces:
      - production
      - staging
      - development

  rbac_policies:
    enabled: true
    priority: 1

  network_policies:
    enabled: true
    priority: 2

  admission_controllers:
    enabled: true
    priority: 3

  security_monitoring:
    enabled: true
    priority: 4

deployment:
  dry_run: false
  validate_after_apply: true
  backup_existing: true
```

## 🔍 Security Checks Performed

### RBAC Security
- ✅ Overly permissive ClusterRoles (wildcard permissions)
- ✅ Dangerous RBAC permissions (secrets access, pod/exec)
- ✅ Service account auto-mounting
- ✅ Principle of least privilege validation

### Pod Security
- ✅ Root user execution
- ✅ Privileged containers
- ✅ Dangerous capabilities
- ✅ Resource limits
- ✅ Host path mounts
- ✅ Security context validation

### Network Security
- ✅ Default-deny network policies
- ✅ Network segmentation
- ✅ Ingress/egress controls
- ✅ DNS resolution policies

### Secrets Security
- ✅ Secrets naming conventions
- ✅ Service account token usage
- ✅ Encryption at rest validation

### Admission Control
- ✅ Pod Security Standards enforcement
- ✅ OPA Gatekeeper deployment
- ✅ Policy constraint validation

### Runtime Security
- ✅ Falco deployment
- ✅ Security monitoring namespace
- ✅ Runtime threat detection

## 📊 Compliance Frameworks

### CIS Kubernetes Benchmark
- **Control 1.2**: API Server configuration
- **Control 3.1**: Authentication and authorization
- **Control 5.1**: RBAC and service accounts
- **Control 5.2**: Pod Security Standards
- **Control 5.3**: Network policies

### NSA/CISA Hardening Guide
- Pod security standards
- Network segmentation
- Authentication and authorization
- Audit logging
- Runtime security

### NIST Cybersecurity Framework
- **Identify**: Asset inventory and risk assessment
- **Protect**: Access controls and data security
- **Detect**: Security monitoring and alerting
- **Respond**: Incident response procedures
- **Recover**: Backup and recovery processes

## 🚀 CI/CD Integration

### GitHub Actions

```yaml
name: Kubernetes Security Scan

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]

jobs:
  security-scan:
    runs-on: ubuntu-latest
    steps:
    - uses: actions/checkout@v3

    - name: Setup kubectl
      uses: azure/setup-kubectl@v3

    - name: Run Security Scan
      run: |
        python3 k8s-security-scanner.py \
          --output json \
          --output-file security-results.json

    - name: Upload Security Report
      uses: actions/upload-artifact@v3
      with:
        name: security-report
        path: security-results.json
```

### GitLab CI

```yaml
k8s-security-scan:
  stage: security
  image: python:3.11
  script:
    - pip install -r requirements.txt
    - python3 k8s-security-scanner.py --output json --output-file security-results.json
  artifacts:
    reports:
      security_scan: security-results.json
  rules:
    - if: '$CI_PIPELINE_SOURCE == "merge_request_event"'
    - if: '$CI_COMMIT_BRANCH == "main"'
```

## 🔧 Troubleshooting

### Common Issues

1. **kubectl not configured**
   ```bash
   export KUBECONFIG=/path/to/your/kubeconfig
   kubectl cluster-info
   ```

2. **Insufficient permissions**
   ```bash
   kubectl auth can-i "*" "*" --all-namespaces
   ```

3. **Python dependencies missing**
   ```bash
   pip install -r requirements.txt
   ```

4. **Cluster connectivity issues**
   ```bash
   kubectl get nodes
   kubectl get namespaces
   ```

### Debug Mode

```bash
# Enable verbose output
python3 k8s-security-scanner.py --verbose

# Check specific namespace
python3 k8s-security-scanner.py --namespace problematic-namespace

# Dry-run hardening
python3 k8s-hardening-automation.py --dry-run
```

## 🧪 Testing

### Run Tests

```bash
# Simple tests (no external dependencies)
python3 test_k8s_security.py

# Full test suite (requires pytest)
pip install pytest pytest-asyncio
pytest test_k8s_security.py -v

# Specific test categories
pytest test_k8s_security.py::TestKubernetesSecurityScanner -v
```

### Test Coverage

- ✅ Scanner initialization and configuration
- ✅ Mock kubectl command execution
- ✅ Security check logic validation
- ✅ Report generation (JSON, HTML, Markdown)
- ✅ Hardening automation workflow
- ✅ Manifest generation and validation
- ✅ Error handling and edge cases

## 🤝 Contributing

1. Fork the repository
2. Create a feature branch: `git checkout -b feature-name`
3. Make changes and add tests
4. Run tests: `python3 test_k8s_security.py`
5. Commit changes: `git commit -am 'Add feature'`
6. Push to branch: `git push origin feature-name`
7. Submit pull request

## 📄 License

This project is part of the Kubernetes Security Hardening toolkit.

## 🔗 Related Tools

- [Main K8s Security Hardening](../)
- [RBAC Templates](../rbac-templates/)
- [Network Policies](../network-policies/)
- [Pod Security Standards](../pod-security-standards/)
- [Falco Rules](../falco-rules/)

## 📞 Support

For issues and questions:
1. Check the troubleshooting section
2. Review configuration examples
3. Run diagnostic tests: `python3 test_k8s_security.py`
4. Open an issue with scan logs and configuration

---

*"Automate security, eliminate human error"* 🔒