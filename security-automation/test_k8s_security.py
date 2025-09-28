#!/usr/bin/env python3
"""
Test suite for Kubernetes Security Automation Tools
Validates functionality without requiring live cluster access
"""

import os
import sys
import json
import asyncio
import tempfile
import pytest
from datetime import datetime
from pathlib import Path
from unittest.mock import Mock, patch, AsyncMock

# Add the current directory to Python path
sys.path.insert(0, str(Path(__file__).parent))

from k8s_security_scanner import (
    KubernetesSecurityScanner,
    SecurityFinding,
    SecurityScore
)

from k8s_hardening_automation import (
    KubernetesHardeningAutomation,
    HardeningTask
)

class TestKubernetesSecurityScanner:
    """Test suite for the security scanner"""

    @pytest.fixture
    def scanner(self):
        """Create a scanner instance for testing"""
        return KubernetesSecurityScanner()

    @pytest.fixture
    def mock_findings(self):
        """Mock security findings"""
        return [
            SecurityFinding(
                check_id="TEST-001",
                title="Test Critical Finding",
                description="This is a test critical security finding",
                severity="CRITICAL",
                category="rbac",
                namespace="production",
                resource_type="ClusterRole",
                resource_name="test-role",
                remediation="Fix this issue immediately",
                compliance_frameworks=["CIS", "NSA"]
            ),
            SecurityFinding(
                check_id="TEST-002",
                title="Test High Finding",
                description="This is a test high security finding",
                severity="HIGH",
                category="pod_security",
                namespace="production",
                resource_type="Pod",
                resource_name="test-pod",
                remediation="Schedule remediation soon",
                compliance_frameworks=["CIS"]
            )
        ]

    def test_scanner_initialization(self):
        """Test scanner initialization"""
        scanner = KubernetesSecurityScanner()
        assert scanner.kubeconfig_path is not None
        assert scanner.findings == []
        assert scanner.namespaces == []

    @pytest.mark.asyncio
    async def test_run_kubectl_mock(self):
        """Test kubectl command execution with mock"""
        scanner = KubernetesSecurityScanner()

        with patch('asyncio.create_subprocess_exec') as mock_subprocess:
            # Mock process
            mock_process = Mock()
            mock_process.returncode = 0
            mock_process.communicate.return_value = (b'{"test": "output"}', b'')
            mock_subprocess.return_value = mock_process

            result = await scanner.run_kubectl(['get', 'nodes'])

            assert result['returncode'] == 0
            assert result['stdout'] == '{"test": "output"}'
            assert result['stderr'] == ''

    @pytest.mark.asyncio
    async def test_get_cluster_info_mock(self):
        """Test cluster info gathering with mock"""
        scanner = KubernetesSecurityScanner()

        mock_responses = {
            'version': {
                'returncode': 0,
                'stdout': '{"serverVersion": {"gitVersion": "v1.28.0"}}',
                'stderr': ''
            },
            'nodes': {
                'returncode': 0,
                'stdout': '{"items": [{"metadata": {"name": "node1"}}]}',
                'stderr': ''
            },
            'namespaces': {
                'returncode': 0,
                'stdout': '{"items": [{"metadata": {"name": "default"}}, {"metadata": {"name": "kube-system"}}]}',
                'stderr': ''
            }
        }

        async def mock_run_kubectl(command):
            if 'version' in command:
                return mock_responses['version']
            elif 'nodes' in command:
                return mock_responses['nodes']
            elif 'namespaces' in command:
                return mock_responses['namespaces']
            else:
                return {'returncode': 0, 'stdout': '{}', 'stderr': ''}

        with patch.object(scanner, 'run_kubectl', side_effect=mock_run_kubectl):
            cluster_info = await scanner.get_cluster_info()

            assert 'server_version' in cluster_info
            assert cluster_info['node_count'] == 1
            assert 'default' in scanner.namespaces
            assert 'kube-system' in scanner.namespaces

    @pytest.mark.asyncio
    async def test_check_rbac_security_mock(self):
        """Test RBAC security checking with mock"""
        scanner = KubernetesSecurityScanner()
        scanner.namespaces = ['default', 'production']

        # Mock overly permissive ClusterRole
        mock_clusterroles = {
            'returncode': 0,
            'stdout': json.dumps({
                'items': [{
                    'metadata': {'name': 'dangerous-role'},
                    'rules': [{
                        'resources': ['*'],
                        'verbs': ['*']
                    }]
                }]
            }),
            'stderr': ''
        }

        # Mock ServiceAccounts
        mock_serviceaccounts = {
            'returncode': 0,
            'stdout': json.dumps({
                'items': [{
                    'metadata': {'name': 'test-sa'},
                    'automountServiceAccountToken': True
                }]
            }),
            'stderr': ''
        }

        async def mock_run_kubectl(command):
            if 'clusterroles' in command:
                return mock_clusterroles
            elif 'serviceaccounts' in command:
                return mock_serviceaccounts
            else:
                return {'returncode': 0, 'stdout': '{"items": []}', 'stderr': ''}

        with patch.object(scanner, 'run_kubectl', side_effect=mock_run_kubectl):
            findings = await scanner.check_rbac_security()

            # Should find overly permissive role and auto-mount SA token
            assert len(findings) >= 2
            critical_findings = [f for f in findings if f.severity == "CRITICAL"]
            assert len(critical_findings) >= 1

    @pytest.mark.asyncio
    async def test_check_pod_security_mock(self):
        """Test Pod Security checking with mock"""
        scanner = KubernetesSecurityScanner()
        scanner.namespaces = ['production']

        # Mock pods with security issues
        mock_pods = {
            'returncode': 0,
            'stdout': json.dumps({
                'items': [{
                    'metadata': {'name': 'unsafe-pod'},
                    'spec': {
                        'securityContext': {'runAsUser': 0},
                        'containers': [{
                            'name': 'unsafe-container',
                            'securityContext': {
                                'privileged': True,
                                'capabilities': {'add': ['SYS_ADMIN']}
                            }
                        }],
                        'volumes': [{
                            'name': 'host-vol',
                            'hostPath': {'path': '/host'}
                        }]
                    }
                }]
            }),
            'stderr': ''
        }

        with patch.object(scanner, 'run_kubectl', return_value=mock_pods):
            findings = await scanner.check_pod_security()

            # Should find multiple security issues
            assert len(findings) >= 3
            critical_findings = [f for f in findings if f.severity == "CRITICAL"]
            high_findings = [f for f in findings if f.severity == "HIGH"]
            assert len(critical_findings) + len(high_findings) >= 3

    def test_calculate_security_score(self, mock_findings):
        """Test security score calculation"""
        scanner = KubernetesSecurityScanner()
        scanner.findings = mock_findings

        score = scanner.calculate_security_score()

        assert isinstance(score, SecurityScore)
        assert score.total_findings == 2
        assert score.critical_findings == 1
        assert score.high_findings == 1
        assert score.overall_score < 100  # Should be penalized for findings
        assert len(score.recommendations) > 0

    def test_generate_json_report(self, mock_findings):
        """Test JSON report generation"""
        scanner = KubernetesSecurityScanner()
        scanner.findings = mock_findings
        scanner.cluster_info = {'server_version': {'gitVersion': 'v1.28.0'}}

        report = scanner.generate_report('json')
        report_data = json.loads(report)

        assert 'scan_metadata' in report_data
        assert 'security_score' in report_data
        assert 'findings' in report_data
        assert len(report_data['findings']) == 2

    def test_generate_html_report(self, mock_findings):
        """Test HTML report generation"""
        scanner = KubernetesSecurityScanner()
        scanner.findings = mock_findings
        scanner.cluster_info = {'server_version': {'gitVersion': 'v1.28.0'}}

        report = scanner.generate_report('html')

        assert 'Kubernetes Security Assessment Report' in report
        assert 'TEST-001' in report
        assert 'Critical' in report
        assert 'High' in report

class TestKubernetesHardeningAutomation:
    """Test suite for the hardening automation"""

    @pytest.fixture
    def automation(self):
        """Create automation instance for testing"""
        return KubernetesHardeningAutomation(dry_run=True)

    def test_automation_initialization(self):
        """Test automation initialization"""
        automation = KubernetesHardeningAutomation(dry_run=True)
        assert automation.dry_run is True
        assert automation.applied_tasks == []
        assert automation.failed_tasks == []

    def test_generate_pod_security_standards(self):
        """Test Pod Security Standards generation"""
        automation = KubernetesHardeningAutomation()
        manifests = automation.generate_pod_security_standards()

        assert 'pod-security-standards.yaml' in manifests
        assert 'security-constraints.yaml' in manifests

        pss_content = manifests['pod-security-standards.yaml']
        assert 'pod-security.kubernetes.io/enforce: restricted' in pss_content
        assert 'production' in pss_content

    def test_generate_network_policies(self):
        """Test network policies generation"""
        automation = KubernetesHardeningAutomation()
        manifests = automation.generate_network_policies()

        assert 'default-deny-all.yaml' in manifests
        assert 'allow-dns.yaml' in manifests
        assert 'frontend-backend.yaml' in manifests

        deny_content = manifests['default-deny-all.yaml']
        assert 'default-deny-all' in deny_content
        assert 'podSelector: {}' in deny_content

    def test_generate_rbac_policies(self):
        """Test RBAC policies generation"""
        automation = KubernetesHardeningAutomation()
        manifests = automation.generate_rbac_policies()

        assert 'developer-rbac.yaml' in manifests
        assert 'readonly-rbac.yaml' in manifests
        assert 'security-admin-rbac.yaml' in manifests

        developer_content = manifests['developer-rbac.yaml']
        assert 'automountServiceAccountToken: false' in developer_content

    def test_get_hardening_tasks(self):
        """Test hardening tasks generation"""
        automation = KubernetesHardeningAutomation()
        tasks = automation.get_hardening_tasks()

        assert len(tasks) >= 5
        assert all(isinstance(task, HardeningTask) for task in tasks)

        # Check that tasks are sorted by priority
        priorities = [task.priority for task in tasks]
        assert priorities == sorted(priorities)

        # Check that Pod Security Standards is highest priority
        pss_task = next(task for task in tasks if task.name == "Pod Security Standards")
        assert pss_task.priority == 1

    @pytest.mark.asyncio
    async def test_validate_prerequisites(self):
        """Test prerequisite validation"""
        automation = KubernetesHardeningAutomation()

        # Task with no prerequisites
        task_no_prereq = HardeningTask(
            name="Test Task",
            description="Test",
            category="test",
            priority=1,
            manifests=[],
            prerequisites=[],
            validation_command=""
        )

        result = await automation.validate_prerequisites(task_no_prereq)
        assert result is True

        # Task with unmet prerequisites
        task_with_prereq = HardeningTask(
            name="Test Task 2",
            description="Test",
            category="test",
            priority=2,
            manifests=[],
            prerequisites=["Missing Task"],
            validation_command=""
        )

        result = await automation.validate_prerequisites(task_with_prereq)
        assert result is False

    def test_generate_hardening_report(self):
        """Test hardening report generation"""
        automation = KubernetesHardeningAutomation()

        # Mock some applied and failed tasks
        applied_task = HardeningTask(
            name="Applied Task",
            description="This was applied",
            category="test",
            priority=1,
            manifests=[],
            prerequisites=[],
            validation_command=""
        )

        failed_task = HardeningTask(
            name="Failed Task",
            description="This failed",
            category="test",
            priority=2,
            manifests=[],
            prerequisites=[],
            validation_command=""
        )

        automation.applied_tasks = [applied_task]
        automation.failed_tasks = [failed_task]

        report = automation.generate_hardening_report()

        assert "Kubernetes Security Hardening Report" in report
        assert "Applied Task" in report
        assert "Failed Task" in report
        assert "Total Tasks: 2" in report
        assert "Successful: 1" in report
        assert "Failed: 1" in report

def test_configuration_files():
    """Test configuration file templates"""
    # This would test if the configuration files exist and have proper structure
    pass

def test_script_executability():
    """Test that scripts are executable"""
    # Check that main scripts exist and have proper permissions
    scanner_script = Path(__file__).parent / "k8s-security-scanner.py"
    automation_script = Path(__file__).parent / "k8s-hardening-automation.py"

    assert scanner_script.exists()
    assert automation_script.exists()

def run_simple_tests():
    """Run basic tests without pytest dependencies"""
    print("🧪 Kubernetes Security Automation - Simple Test Suite")
    print("=" * 60)

    # Test 1: Basic imports
    print("✅ Testing imports...")
    try:
        from k8s_security_scanner import KubernetesSecurityScanner, SecurityFinding
        from k8s_hardening_automation import KubernetesHardeningAutomation, HardeningTask
        print("   ✓ All imports successful")
    except Exception as e:
        print(f"   ❌ Import failed: {e}")
        return False

    # Test 2: Scanner initialization
    print("✅ Testing scanner initialization...")
    try:
        scanner = KubernetesSecurityScanner()
        assert scanner.findings == []
        print("   ✓ Scanner initialized successfully")
    except Exception as e:
        print(f"   ❌ Scanner initialization failed: {e}")
        return False

    # Test 3: Automation initialization
    print("✅ Testing automation initialization...")
    try:
        automation = KubernetesHardeningAutomation(dry_run=True)
        assert automation.dry_run is True
        print("   ✓ Automation initialized successfully")
    except Exception as e:
        print(f"   ❌ Automation initialization failed: {e}")
        return False

    # Test 4: Manifest generation
    print("✅ Testing manifest generation...")
    try:
        automation = KubernetesHardeningAutomation()
        pss_manifests = automation.generate_pod_security_standards()
        assert len(pss_manifests) >= 2

        network_manifests = automation.generate_network_policies()
        assert len(network_manifests) >= 3

        rbac_manifests = automation.generate_rbac_policies()
        assert len(rbac_manifests) >= 3

        print("   ✓ Manifest generation working")
    except Exception as e:
        print(f"   ❌ Manifest generation failed: {e}")
        return False

    # Test 5: Security score calculation
    print("✅ Testing security score calculation...")
    try:
        scanner = KubernetesSecurityScanner()

        # Create test findings
        test_findings = [
            SecurityFinding(
                check_id="TEST-001",
                title="Test Finding",
                description="Test description",
                severity="HIGH",
                category="rbac",
                namespace="default",
                resource_type="Pod",
                resource_name="test-pod",
                remediation="Fix this",
                compliance_frameworks=["CIS"]
            )
        ]

        scanner.findings = test_findings
        score = scanner.calculate_security_score()

        assert hasattr(score, 'overall_score')
        assert score.total_findings == 1
        assert score.high_findings == 1

        print(f"   ✓ Security score calculated: {score.overall_score}")
    except Exception as e:
        print(f"   ❌ Security score calculation failed: {e}")
        return False

    # Test 6: Report generation
    print("✅ Testing report generation...")
    try:
        scanner = KubernetesSecurityScanner()
        scanner.findings = []
        scanner.cluster_info = {}

        json_report = scanner.generate_report('json')
        assert 'scan_metadata' in json_report

        html_report = scanner.generate_report('html')
        assert 'Kubernetes Security Assessment Report' in html_report

        print("   ✓ Report generation working")
    except Exception as e:
        print(f"   ❌ Report generation failed: {e}")
        return False

    print("\n🎉 All simple tests passed!")
    print("\n📋 Next Steps:")
    print("1. Run setup script:")
    print("   python3 setup.py")
    print("2. Test with dry-run:")
    print("   python3 k8s-hardening-automation.py --dry-run")
    print("3. Run security scan:")
    print("   python3 k8s-security-scanner.py --output html")

    return True

if __name__ == "__main__":
    # Try to run pytest if available, otherwise run simple tests
    try:
        import pytest
        sys.exit(pytest.main([__file__]))
    except ImportError:
        success = run_simple_tests()
        sys.exit(0 if success else 1)