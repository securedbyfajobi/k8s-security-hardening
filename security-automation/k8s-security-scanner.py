#!/usr/bin/env python3
"""
Kubernetes Security Scanner
Automated security assessment and hardening validation for Kubernetes clusters
"""

import os
import sys
import json
import yaml
import asyncio
import subprocess
import tempfile
from datetime import datetime, timedelta
from pathlib import Path
from dataclasses import dataclass, asdict
from typing import List, Dict, Optional, Set, Any
import argparse
import re

@dataclass
class SecurityFinding:
    """Kubernetes security finding"""
    check_id: str
    title: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    category: str  # rbac, network, pod_security, runtime, compliance
    namespace: Optional[str]
    resource_type: str
    resource_name: str
    remediation: str
    compliance_frameworks: List[str]
    cve_ids: List[str] = None

@dataclass
class SecurityScore:
    """Security assessment score"""
    overall_score: float
    category_scores: Dict[str, float]
    total_findings: int
    critical_findings: int
    high_findings: int
    medium_findings: int
    low_findings: int
    recommendations: List[str]

class KubernetesSecurityScanner:
    """Comprehensive Kubernetes security scanner"""

    def __init__(self, kubeconfig_path: Optional[str] = None):
        self.kubeconfig_path = kubeconfig_path or os.getenv('KUBECONFIG', '~/.kube/config')
        self.findings = []
        self.namespaces = []
        self.cluster_info = {}

    async def run_kubectl(self, command: List[str]) -> Dict[str, Any]:
        """Execute kubectl command"""
        try:
            cmd = ['kubectl'] + command
            if self.kubeconfig_path:
                cmd.extend(['--kubeconfig', self.kubeconfig_path])

            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE
            )

            stdout, stderr = await process.communicate()

            return {
                'returncode': process.returncode,
                'stdout': stdout.decode('utf-8'),
                'stderr': stderr.decode('utf-8')
            }
        except Exception as e:
            return {
                'returncode': -1,
                'stdout': '',
                'stderr': str(e)
            }

    async def get_cluster_info(self) -> Dict[str, Any]:
        """Get basic cluster information"""
        print("🔍 Gathering cluster information...")

        # Get cluster version
        version_result = await self.run_kubectl(['version', '-o', 'json'])
        cluster_info = {}

        if version_result['returncode'] == 0:
            try:
                version_data = json.loads(version_result['stdout'])
                cluster_info['server_version'] = version_data.get('serverVersion', {})
                cluster_info['client_version'] = version_data.get('clientVersion', {})
            except json.JSONDecodeError:
                pass

        # Get nodes
        nodes_result = await self.run_kubectl(['get', 'nodes', '-o', 'json'])
        if nodes_result['returncode'] == 0:
            try:
                nodes_data = json.loads(nodes_result['stdout'])
                cluster_info['nodes'] = nodes_data.get('items', [])
                cluster_info['node_count'] = len(nodes_data.get('items', []))
            except json.JSONDecodeError:
                cluster_info['nodes'] = []

        # Get namespaces
        ns_result = await self.run_kubectl(['get', 'namespaces', '-o', 'json'])
        if ns_result['returncode'] == 0:
            try:
                ns_data = json.loads(ns_result['stdout'])
                self.namespaces = [item['metadata']['name'] for item in ns_data.get('items', [])]
                cluster_info['namespaces'] = self.namespaces
            except json.JSONDecodeError:
                self.namespaces = ['default']

        self.cluster_info = cluster_info
        return cluster_info

    async def check_rbac_security(self) -> List[SecurityFinding]:
        """Check RBAC security configurations"""
        print("🔐 Analyzing RBAC configurations...")
        findings = []

        # Check for overly permissive ClusterRoles
        cr_result = await self.run_kubectl(['get', 'clusterroles', '-o', 'json'])
        if cr_result['returncode'] == 0:
            try:
                cr_data = json.loads(cr_result['stdout'])
                for role in cr_data.get('items', []):
                    role_name = role['metadata']['name']
                    rules = role.get('rules', [])

                    # Check for wildcard permissions
                    for rule in rules:
                        resources = rule.get('resources', [])
                        verbs = rule.get('verbs', [])

                        if '*' in resources and '*' in verbs:
                            findings.append(SecurityFinding(
                                check_id="RBAC-001",
                                title="Overly permissive ClusterRole",
                                description=f"ClusterRole '{role_name}' has wildcard permissions (*) for both resources and verbs",
                                severity="CRITICAL",
                                category="rbac",
                                namespace=None,
                                resource_type="ClusterRole",
                                resource_name=role_name,
                                remediation="Restrict permissions to specific resources and verbs following principle of least privilege",
                                compliance_frameworks=["CIS", "NSA", "NIST"]
                            ))

                        # Check for dangerous permissions
                        dangerous_combos = [
                            ({'secrets'}, {'get', 'list', 'watch'}),
                            ({'pods/exec'}, {'create'}),
                            ({'nodes/proxy'}, {'get', 'create'}),
                            ({'*'}, {'*'})
                        ]

                        for dangerous_resources, dangerous_verbs in dangerous_combos:
                            if (dangerous_resources.issubset(set(resources)) or '*' in resources) and \
                               (dangerous_verbs.issubset(set(verbs)) or '*' in verbs):
                                findings.append(SecurityFinding(
                                    check_id="RBAC-002",
                                    title="Dangerous RBAC permission",
                                    description=f"ClusterRole '{role_name}' has dangerous permissions: {dangerous_resources} with {dangerous_verbs}",
                                    severity="HIGH",
                                    category="rbac",
                                    namespace=None,
                                    resource_type="ClusterRole",
                                    resource_name=role_name,
                                    remediation="Remove or restrict dangerous permissions",
                                    compliance_frameworks=["CIS", "NSA"]
                                ))

            except json.JSONDecodeError:
                pass

        # Check service account security
        for namespace in self.namespaces:
            sa_result = await self.run_kubectl(['get', 'serviceaccounts', '-n', namespace, '-o', 'json'])
            if sa_result['returncode'] == 0:
                try:
                    sa_data = json.loads(sa_result['stdout'])
                    for sa in sa_data.get('items', []):
                        sa_name = sa['metadata']['name']

                        # Check for automountServiceAccountToken = true
                        if sa.get('automountServiceAccountToken', True):
                            findings.append(SecurityFinding(
                                check_id="RBAC-003",
                                title="ServiceAccount auto-mounts API credentials",
                                description=f"ServiceAccount '{sa_name}' automatically mounts API credentials",
                                severity="MEDIUM",
                                category="rbac",
                                namespace=namespace,
                                resource_type="ServiceAccount",
                                resource_name=sa_name,
                                remediation="Set automountServiceAccountToken: false unless API access is required",
                                compliance_frameworks=["CIS"]
                            ))
                except json.JSONDecodeError:
                    pass

        return findings

    async def check_pod_security(self) -> List[SecurityFinding]:
        """Check Pod Security Standards compliance"""
        print("🛡️ Analyzing Pod Security configurations...")
        findings = []

        for namespace in self.namespaces:
            # Get pods in namespace
            pods_result = await self.run_kubectl(['get', 'pods', '-n', namespace, '-o', 'json'])
            if pods_result['returncode'] == 0:
                try:
                    pods_data = json.loads(pods_result['stdout'])
                    for pod in pods_data.get('items', []):
                        pod_name = pod['metadata']['name']
                        spec = pod.get('spec', {})

                        # Check security context
                        security_context = spec.get('securityContext', {})

                        # Check if running as root
                        if security_context.get('runAsUser') == 0:
                            findings.append(SecurityFinding(
                                check_id="PSS-001",
                                title="Pod running as root",
                                description=f"Pod '{pod_name}' is configured to run as root user (UID 0)",
                                severity="HIGH",
                                category="pod_security",
                                namespace=namespace,
                                resource_type="Pod",
                                resource_name=pod_name,
                                remediation="Configure runAsUser to non-root UID and runAsNonRoot: true",
                                compliance_frameworks=["CIS", "NSA", "PSS"]
                            ))

                        # Check for privileged containers
                        for container in spec.get('containers', []):
                            container_security = container.get('securityContext', {})
                            if container_security.get('privileged', False):
                                findings.append(SecurityFinding(
                                    check_id="PSS-002",
                                    title="Privileged container detected",
                                    description=f"Container '{container['name']}' in pod '{pod_name}' is running in privileged mode",
                                    severity="CRITICAL",
                                    category="pod_security",
                                    namespace=namespace,
                                    resource_type="Pod",
                                    resource_name=pod_name,
                                    remediation="Remove privileged: true from container security context",
                                    compliance_frameworks=["CIS", "NSA", "PSS"]
                                ))

                            # Check for dangerous capabilities
                            capabilities = container_security.get('capabilities', {})
                            dangerous_caps = {'SYS_ADMIN', 'NET_ADMIN', 'SYS_TIME', 'SYS_MODULE'}
                            added_caps = set(capabilities.get('add', []))

                            if dangerous_caps.intersection(added_caps):
                                findings.append(SecurityFinding(
                                    check_id="PSS-003",
                                    title="Dangerous capabilities granted",
                                    description=f"Container '{container['name']}' has dangerous capabilities: {dangerous_caps.intersection(added_caps)}",
                                    severity="HIGH",
                                    category="pod_security",
                                    namespace=namespace,
                                    resource_type="Pod",
                                    resource_name=pod_name,
                                    remediation="Remove dangerous capabilities and follow principle of least privilege",
                                    compliance_frameworks=["CIS", "NSA"]
                                ))

                            # Check resource limits
                            resources = container.get('resources', {})
                            if not resources.get('limits'):
                                findings.append(SecurityFinding(
                                    check_id="PSS-004",
                                    title="Missing resource limits",
                                    description=f"Container '{container['name']}' has no resource limits defined",
                                    severity="MEDIUM",
                                    category="pod_security",
                                    namespace=namespace,
                                    resource_type="Pod",
                                    resource_name=pod_name,
                                    remediation="Define CPU and memory limits to prevent resource exhaustion",
                                    compliance_frameworks=["CIS"]
                                ))

                            # Check for host path volumes
                            for volume in spec.get('volumes', []):
                                if volume.get('hostPath'):
                                    findings.append(SecurityFinding(
                                        check_id="PSS-005",
                                        title="Host path volume mount",
                                        description=f"Pod '{pod_name}' mounts host path: {volume['hostPath']['path']}",
                                        severity="HIGH",
                                        category="pod_security",
                                        namespace=namespace,
                                        resource_type="Pod",
                                        resource_name=pod_name,
                                        remediation="Avoid host path mounts or restrict to read-only if necessary",
                                        compliance_frameworks=["CIS", "NSA"]
                                    ))

                except json.JSONDecodeError:
                    pass

        return findings

    async def check_network_policies(self) -> List[SecurityFinding]:
        """Check network policy configurations"""
        print("🌐 Analyzing network policies...")
        findings = []

        # Check if NetworkPolicies exist
        for namespace in self.namespaces:
            if namespace in ['kube-system', 'kube-public', 'kube-node-lease']:
                continue

            np_result = await self.run_kubectl(['get', 'networkpolicies', '-n', namespace, '-o', 'json'])
            if np_result['returncode'] == 0:
                try:
                    np_data = json.loads(np_result['stdout'])
                    policies = np_data.get('items', [])

                    if not policies:
                        findings.append(SecurityFinding(
                            check_id="NP-001",
                            title="No network policies in namespace",
                            description=f"Namespace '{namespace}' has no network policies configured",
                            severity="HIGH",
                            category="network",
                            namespace=namespace,
                            resource_type="Namespace",
                            resource_name=namespace,
                            remediation="Implement default-deny network policies and specific allow rules",
                            compliance_frameworks=["CIS", "NSA"]
                        ))
                    else:
                        # Check for default deny policies
                        has_default_deny = False
                        for policy in policies:
                            policy_name = policy['metadata']['name']
                            spec = policy.get('spec', {})

                            # Check if it's a default deny policy
                            if (not spec.get('ingress') and not spec.get('egress')) or \
                               (spec.get('ingress') == [] and spec.get('egress') == []):
                                has_default_deny = True

                        if not has_default_deny:
                            findings.append(SecurityFinding(
                                check_id="NP-002",
                                title="Missing default-deny network policy",
                                description=f"Namespace '{namespace}' lacks a default-deny network policy",
                                severity="MEDIUM",
                                category="network",
                                namespace=namespace,
                                resource_type="Namespace",
                                resource_name=namespace,
                                remediation="Implement default-deny-all network policy as baseline security",
                                compliance_frameworks=["CIS", "NSA"]
                            ))

                except json.JSONDecodeError:
                    pass

        return findings

    async def check_secrets_security(self) -> List[SecurityFinding]:
        """Check secrets security"""
        print("🔐 Analyzing secrets security...")
        findings = []

        for namespace in self.namespaces:
            secrets_result = await self.run_kubectl(['get', 'secrets', '-n', namespace, '-o', 'json'])
            if secrets_result['returncode'] == 0:
                try:
                    secrets_data = json.loads(secrets_result['stdout'])
                    for secret in secrets_data.get('items', []):
                        secret_name = secret['metadata']['name']
                        secret_type = secret.get('type', '')

                        # Check for unencrypted secrets (this would require etcd access in real implementation)
                        # For now, we'll check for common misconfigurations

                        # Check for service account tokens that shouldn't be there
                        if secret_type == 'kubernetes.io/service-account-token':
                            # Check if secret is being used by non-service account pods
                            pods_result = await self.run_kubectl(['get', 'pods', '-n', namespace, '-o', 'json'])
                            if pods_result['returncode'] == 0:
                                pods_data = json.loads(pods_result['stdout'])
                                for pod in pods_data.get('items', []):
                                    # This is a simplified check - in practice would need more complex analysis
                                    pass

                        # Check for secrets with generic names that might contain sensitive data
                        suspicious_names = ['password', 'secret', 'key', 'token', 'credential']
                        if any(name in secret_name.lower() for name in suspicious_names):
                            findings.append(SecurityFinding(
                                check_id="SEC-001",
                                title="Potentially sensitive secret with obvious name",
                                description=f"Secret '{secret_name}' has a name that suggests it contains sensitive data",
                                severity="LOW",
                                category="secrets",
                                namespace=namespace,
                                resource_type="Secret",
                                resource_name=secret_name,
                                remediation="Use descriptive but non-obvious names for secrets and ensure they are properly encrypted",
                                compliance_frameworks=["CIS"]
                            ))

                except json.JSONDecodeError:
                    pass

        return findings

    async def check_admission_controllers(self) -> List[SecurityFinding]:
        """Check admission controller configurations"""
        print("🚪 Analyzing admission controllers...")
        findings = []

        # This would typically require access to kube-apiserver configuration
        # For now, we'll check for presence of common security admission controllers

        # Check if Pod Security Standards are enforced
        for namespace in self.namespaces:
            ns_result = await self.run_kubectl(['get', 'namespace', namespace, '-o', 'json'])
            if ns_result['returncode'] == 0:
                try:
                    ns_data = json.loads(ns_result['stdout'])
                    labels = ns_data.get('metadata', {}).get('labels', {})

                    # Check for Pod Security Standards labels
                    pss_labels = [
                        'pod-security.kubernetes.io/enforce',
                        'pod-security.kubernetes.io/audit',
                        'pod-security.kubernetes.io/warn'
                    ]

                    missing_pss = [label for label in pss_labels if label not in labels]
                    if missing_pss and namespace not in ['kube-system', 'kube-public', 'kube-node-lease']:
                        findings.append(SecurityFinding(
                            check_id="ADM-001",
                            title="Pod Security Standards not configured",
                            description=f"Namespace '{namespace}' is missing Pod Security Standards labels",
                            severity="MEDIUM",
                            category="admission",
                            namespace=namespace,
                            resource_type="Namespace",
                            resource_name=namespace,
                            remediation="Configure Pod Security Standards labels (enforce, audit, warn)",
                            compliance_frameworks=["CIS", "PSS"]
                        ))

                except json.JSONDecodeError:
                    pass

        return findings

    async def check_runtime_security(self) -> List[SecurityFinding]:
        """Check runtime security configurations"""
        print("🏃 Analyzing runtime security...")
        findings = []

        # Check for Falco deployment
        falco_result = await self.run_kubectl(['get', 'daemonset', '-n', 'falco', '-o', 'json'])
        if falco_result['returncode'] != 0:
            # Try default namespace
            falco_result = await self.run_kubectl(['get', 'daemonset', '-l', 'app=falco', '--all-namespaces', '-o', 'json'])

        if falco_result['returncode'] != 0:
            findings.append(SecurityFinding(
                check_id="RT-001",
                title="Runtime security monitoring not deployed",
                description="Falco or similar runtime security monitoring is not detected in the cluster",
                severity="HIGH",
                category="runtime",
                namespace=None,
                resource_type="Cluster",
                resource_name="cluster",
                remediation="Deploy Falco or similar runtime security monitoring solution",
                compliance_frameworks=["NSA", "NIST"]
            ))

        # Check for security monitoring namespace
        monitoring_namespaces = ['monitoring', 'security', 'falco', 'security-monitoring']
        has_monitoring = any(ns in self.namespaces for ns in monitoring_namespaces)

        if not has_monitoring:
            findings.append(SecurityFinding(
                check_id="RT-002",
                title="No dedicated security monitoring namespace",
                description="No dedicated namespace for security monitoring tools detected",
                severity="MEDIUM",
                category="runtime",
                namespace=None,
                resource_type="Cluster",
                resource_name="cluster",
                remediation="Create dedicated namespace for security monitoring tools",
                compliance_frameworks=["CIS"]
            ))

        return findings

    async def perform_full_scan(self) -> List[SecurityFinding]:
        """Perform comprehensive security scan"""
        print("🔍 Starting comprehensive Kubernetes security scan...")
        print("=" * 60)

        # Get cluster information
        await self.get_cluster_info()

        # Run all security checks
        check_functions = [
            self.check_rbac_security,
            self.check_pod_security,
            self.check_network_policies,
            self.check_secrets_security,
            self.check_admission_controllers,
            self.check_runtime_security
        ]

        all_findings = []
        for check_func in check_functions:
            try:
                findings = await check_func()
                all_findings.extend(findings)
            except Exception as e:
                print(f"❌ Error in {check_func.__name__}: {e}")

        self.findings = all_findings
        return all_findings

    def calculate_security_score(self) -> SecurityScore:
        """Calculate security score based on findings"""
        if not self.findings:
            return SecurityScore(
                overall_score=100.0,
                category_scores={},
                total_findings=0,
                critical_findings=0,
                high_findings=0,
                medium_findings=0,
                low_findings=0,
                recommendations=[]
            )

        # Count findings by severity
        severity_counts = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
        category_findings = {}

        for finding in self.findings:
            severity_counts[finding.severity] += 1
            if finding.category not in category_findings:
                category_findings[finding.category] = {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0, 'INFO': 0}
            category_findings[finding.category][finding.severity] += 1

        # Calculate scores
        total_possible = len(self.findings) * 10  # Assuming max 10 points per check
        penalty = (severity_counts['CRITICAL'] * 10 +
                  severity_counts['HIGH'] * 7 +
                  severity_counts['MEDIUM'] * 4 +
                  severity_counts['LOW'] * 1)

        overall_score = max(0, 100 - (penalty / max(1, len(self.findings)) * 10))

        # Calculate category scores
        category_scores = {}
        for category, counts in category_findings.items():
            category_penalty = (counts['CRITICAL'] * 10 + counts['HIGH'] * 7 +
                              counts['MEDIUM'] * 4 + counts['LOW'] * 1)
            category_total = sum(counts.values())
            category_scores[category] = max(0, 100 - (category_penalty / max(1, category_total) * 10))

        # Generate recommendations
        recommendations = []
        if severity_counts['CRITICAL'] > 0:
            recommendations.append(f"Immediately address {severity_counts['CRITICAL']} critical security issues")
        if severity_counts['HIGH'] > 0:
            recommendations.append(f"Schedule remediation for {severity_counts['HIGH']} high-severity issues")
        if severity_counts['MEDIUM'] > 0:
            recommendations.append(f"Plan fixes for {severity_counts['MEDIUM']} medium-severity issues")

        return SecurityScore(
            overall_score=overall_score,
            category_scores=category_scores,
            total_findings=len(self.findings),
            critical_findings=severity_counts['CRITICAL'],
            high_findings=severity_counts['HIGH'],
            medium_findings=severity_counts['MEDIUM'],
            low_findings=severity_counts['LOW'],
            recommendations=recommendations
        )

    def generate_report(self, output_format: str = 'json') -> str:
        """Generate security report"""
        security_score = self.calculate_security_score()

        if output_format == 'json':
            return self._generate_json_report(security_score)
        elif output_format == 'html':
            return self._generate_html_report(security_score)
        elif output_format == 'markdown':
            return self._generate_markdown_report(security_score)
        else:
            raise ValueError(f"Unsupported output format: {output_format}")

    def _generate_json_report(self, security_score: SecurityScore) -> str:
        """Generate JSON report"""
        report = {
            'scan_metadata': {
                'timestamp': datetime.utcnow().isoformat(),
                'cluster_info': self.cluster_info,
                'scanner_version': '1.0.0'
            },
            'security_score': asdict(security_score),
            'findings': [asdict(finding) for finding in self.findings],
            'summary': {
                'total_namespaces': len(self.namespaces),
                'scanned_categories': list(set(f.category for f in self.findings)),
                'compliance_frameworks': list(set(
                    framework for finding in self.findings
                    for framework in finding.compliance_frameworks
                ))
            }
        }
        return json.dumps(report, indent=2)

    def _generate_html_report(self, security_score: SecurityScore) -> str:
        """Generate HTML report"""
        findings_by_severity = {
            'CRITICAL': [f for f in self.findings if f.severity == 'CRITICAL'],
            'HIGH': [f for f in self.findings if f.severity == 'HIGH'],
            'MEDIUM': [f for f in self.findings if f.severity == 'MEDIUM'],
            'LOW': [f for f in self.findings if f.severity == 'LOW']
        }

        html = f"""
<!DOCTYPE html>
<html>
<head>
    <title>Kubernetes Security Assessment Report</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 20px; }}
        .header {{ background: #f4f4f4; padding: 20px; border-radius: 5px; }}
        .score-card {{ background: #e8f5e8; padding: 15px; margin: 20px 0; border-radius: 5px; }}
        .critical {{ color: #dc3545; }}
        .high {{ color: #fd7e14; }}
        .medium {{ color: #ffc107; }}
        .low {{ color: #28a745; }}
        .finding {{ border: 1px solid #ddd; margin: 10px 0; padding: 15px; border-radius: 5px; }}
        .finding h4 {{ margin-top: 0; }}
        table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px; text-align: left; }}
        th {{ background-color: #f2f2f2; }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ Kubernetes Security Assessment Report</h1>
        <p><strong>Scan Time:</strong> {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>
        <p><strong>Cluster:</strong> {self.cluster_info.get('server_version', {}).get('gitVersion', 'Unknown')}</p>
        <p><strong>Namespaces Scanned:</strong> {len(self.namespaces)}</p>
    </div>

    <div class="score-card">
        <h2>📊 Security Score: {security_score.overall_score:.1f}/100</h2>
        <p><strong>Total Findings:</strong> {security_score.total_findings}</p>
        <p><strong>Critical:</strong> <span class="critical">{security_score.critical_findings}</span></p>
        <p><strong>High:</strong> <span class="high">{security_score.high_findings}</span></p>
        <p><strong>Medium:</strong> <span class="medium">{security_score.medium_findings}</span></p>
        <p><strong>Low:</strong> <span class="low">{security_score.low_findings}</span></p>
    </div>

    <h2>🔍 Security Findings</h2>
"""

        for severity, findings in findings_by_severity.items():
            if findings:
                html += f"<h3 class='{severity.lower()}'>{severity} Severity ({len(findings)} findings)</h3>"
                for finding in findings:
                    html += f"""
    <div class="finding">
        <h4>{finding.title}</h4>
        <p><strong>Resource:</strong> {finding.resource_type}/{finding.resource_name}</p>
        <p><strong>Namespace:</strong> {finding.namespace or 'Cluster-wide'}</p>
        <p><strong>Description:</strong> {finding.description}</p>
        <p><strong>Remediation:</strong> {finding.remediation}</p>
        <p><strong>Compliance:</strong> {', '.join(finding.compliance_frameworks)}</p>
    </div>
"""

        html += """
</body>
</html>
"""
        return html

    def _generate_markdown_report(self, security_score: SecurityScore) -> str:
        """Generate Markdown report"""
        report = f"""# 🛡️ Kubernetes Security Assessment Report

**Scan Time:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
**Cluster Version:** {self.cluster_info.get('server_version', {}).get('gitVersion', 'Unknown')}
**Namespaces Scanned:** {len(self.namespaces)}

## 📊 Security Score: {security_score.overall_score:.1f}/100

| Severity | Count |
|----------|-------|
| 🔴 Critical | {security_score.critical_findings} |
| 🟠 High | {security_score.high_findings} |
| 🟡 Medium | {security_score.medium_findings} |
| 🟢 Low | {security_score.low_findings} |

## 📋 Recommendations

"""
        for rec in security_score.recommendations:
            report += f"- {rec}\n"

        report += "\n## 🔍 Detailed Findings\n\n"

        for finding in self.findings:
            severity_emoji = {
                'CRITICAL': '🔴',
                'HIGH': '🟠',
                'MEDIUM': '🟡',
                'LOW': '🟢'
            }.get(finding.severity, '⚪')

            report += f"""### {severity_emoji} {finding.title}

**Severity:** {finding.severity}
**Category:** {finding.category}
**Resource:** {finding.resource_type}/{finding.resource_name}
**Namespace:** {finding.namespace or 'Cluster-wide'}

**Description:** {finding.description}

**Remediation:** {finding.remediation}

**Compliance Frameworks:** {', '.join(finding.compliance_frameworks)}

---

"""

        return report

async def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='Kubernetes Security Scanner')
    parser.add_argument('--kubeconfig', help='Path to kubeconfig file')
    parser.add_argument('--output', choices=['json', 'html', 'markdown'], default='json', help='Output format')
    parser.add_argument('--output-file', help='Output file path')
    parser.add_argument('--namespace', help='Scan specific namespace only')

    args = parser.parse_args()

    scanner = KubernetesSecurityScanner(args.kubeconfig)

    print("🛡️ Kubernetes Security Scanner")
    print("=" * 40)

    # Perform scan
    findings = await scanner.perform_full_scan()

    # Calculate and display score
    security_score = scanner.calculate_security_score()

    print(f"\n📊 Security Assessment Complete!")
    print(f"Overall Score: {security_score.overall_score:.1f}/100")
    print(f"Total Findings: {security_score.total_findings}")
    print(f"Critical: {security_score.critical_findings}")
    print(f"High: {security_score.high_findings}")
    print(f"Medium: {security_score.medium_findings}")
    print(f"Low: {security_score.low_findings}")

    # Generate report
    report = scanner.generate_report(args.output)

    if args.output_file:
        with open(args.output_file, 'w') as f:
            f.write(report)
        print(f"\n📄 Report saved to: {args.output_file}")
    else:
        print(f"\n📄 {args.output.upper()} Report:")
        print(report)

    # Exit with appropriate code
    if security_score.critical_findings > 0:
        print("\n🚨 Critical security issues found!")
        sys.exit(1)
    elif security_score.high_findings > 0:
        print("\n⚠️ High-severity security issues found!")
        sys.exit(1)
    else:
        print("\n✅ No critical or high-severity issues found!")
        sys.exit(0)

if __name__ == "__main__":
    asyncio.run(main())