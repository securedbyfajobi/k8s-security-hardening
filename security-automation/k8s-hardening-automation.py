#!/usr/bin/env python3
"""
Kubernetes Security Hardening Automation
Automated deployment and configuration of security policies and controls
"""

import os
import sys
import json
import yaml
import asyncio
import subprocess
import tempfile
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass
from typing import List, Dict, Optional, Any
import argparse

@dataclass
class HardeningTask:
    """Security hardening task"""
    name: str
    description: str
    category: str
    priority: int  # 1=highest, 5=lowest
    manifests: List[str]
    prerequisites: List[str]
    validation_command: str

class KubernetesHardeningAutomation:
    """Automated Kubernetes security hardening"""

    def __init__(self, kubeconfig_path: Optional[str] = None, dry_run: bool = False):
        self.kubeconfig_path = kubeconfig_path or os.getenv('KUBECONFIG', '~/.kube/config')
        self.dry_run = dry_run
        self.applied_tasks = []
        self.failed_tasks = []

    async def run_kubectl(self, command: List[str]) -> Dict[str, Any]:
        """Execute kubectl command"""
        try:
            cmd = ['kubectl'] + command
            if self.kubeconfig_path:
                cmd.extend(['--kubeconfig', self.kubeconfig_path])

            if self.dry_run and 'apply' in command:
                cmd.append('--dry-run=client')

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

    def generate_pod_security_standards(self) -> Dict[str, str]:
        """Generate Pod Security Standards manifests"""

        # Restricted PSS for production namespaces
        restricted_pss = """
apiVersion: v1
kind: Namespace
metadata:
  name: production
  labels:
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/enforce-version: latest
---
apiVersion: v1
kind: Namespace
metadata:
  name: staging
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/audit: restricted
    pod-security.kubernetes.io/warn: restricted
---
apiVersion: v1
kind: Namespace
metadata:
  name: development
  labels:
    pod-security.kubernetes.io/enforce: baseline
    pod-security.kubernetes.io/audit: baseline
    pod-security.kubernetes.io/warn: baseline
"""

        # Security Context Constraints
        security_context_constraints = """
apiVersion: v1
kind: LimitRange
metadata:
  name: security-limits
  namespace: production
spec:
  limits:
  - default:
      cpu: "500m"
      memory: "512Mi"
    defaultRequest:
      cpu: "100m"
      memory: "128Mi"
    type: Container
  - max:
      cpu: "2"
      memory: "4Gi"
    type: Container
---
apiVersion: v1
kind: ResourceQuota
metadata:
  name: security-quota
  namespace: production
spec:
  hard:
    requests.cpu: "4"
    requests.memory: 8Gi
    limits.cpu: "8"
    limits.memory: 16Gi
    pods: "10"
    persistentvolumeclaims: "4"
"""

        return {
            'pod-security-standards.yaml': restricted_pss,
            'security-constraints.yaml': security_context_constraints
        }

    def generate_network_policies(self) -> Dict[str, str]:
        """Generate network policy manifests"""

        # Default deny all policy
        default_deny = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: staging
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: default-deny-all
  namespace: development
spec:
  podSelector: {}
  policyTypes:
  - Ingress
  - Egress
"""

        # Allow DNS resolution
        allow_dns = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: production
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          name: kube-system
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: staging
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          name: kube-system
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-dns
  namespace: development
spec:
  podSelector: {}
  policyTypes:
  - Egress
  egress:
  - to:
    - namespaceSelector:
        matchLabels:
          name: kube-system
    ports:
    - protocol: UDP
      port: 53
    - protocol: TCP
      port: 53
"""

        # Frontend to backend communication
        frontend_backend = """
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: frontend-to-backend
  namespace: production
spec:
  podSelector:
    matchLabels:
      app: backend
  policyTypes:
  - Ingress
  ingress:
  - from:
    - podSelector:
        matchLabels:
          app: frontend
    ports:
    - protocol: TCP
      port: 8080
"""

        return {
            'default-deny-all.yaml': default_deny,
            'allow-dns.yaml': allow_dns,
            'frontend-backend.yaml': frontend_backend
        }

    def generate_rbac_policies(self) -> Dict[str, str]:
        """Generate RBAC policy manifests"""

        # Developer role with limited permissions
        developer_rbac = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: development
  name: developer
rules:
- apiGroups: [""]
  resources: ["pods", "pods/log", "pods/status"]
  verbs: ["get", "list", "watch"]
- apiGroups: [""]
  resources: ["configmaps", "secrets"]
  verbs: ["get", "list"]
- apiGroups: ["apps"]
  resources: ["deployments", "replicasets"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
- apiGroups: [""]
  resources: ["services"]
  verbs: ["get", "list", "watch", "create", "update", "patch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: developer-binding
  namespace: development
subjects:
- kind: User
  name: developer
  apiGroup: rbac.authorization.k8s.io
- kind: ServiceAccount
  name: developer-sa
  namespace: development
roleRef:
  kind: Role
  name: developer
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: developer-sa
  namespace: development
automountServiceAccountToken: false
"""

        # Production read-only role
        readonly_rbac = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  namespace: production
  name: readonly
rules:
- apiGroups: [""]
  resources: ["pods", "pods/log", "pods/status", "services", "configmaps"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["apps"]
  resources: ["deployments", "replicasets", "daemonsets", "statefulsets"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["networking.k8s.io"]
  resources: ["networkpolicies"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: readonly-binding
  namespace: production
subjects:
- kind: User
  name: monitoring
  apiGroup: rbac.authorization.k8s.io
- kind: ServiceAccount
  name: monitoring-sa
  namespace: production
roleRef:
  kind: Role
  name: readonly
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: monitoring-sa
  namespace: production
automountServiceAccountToken: false
"""

        # Security admin cluster role
        security_admin = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: security-admin
rules:
- apiGroups: [""]
  resources: ["namespaces", "nodes"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["rbac.authorization.k8s.io"]
  resources: ["roles", "rolebindings", "clusterroles", "clusterrolebindings"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
- apiGroups: ["networking.k8s.io"]
  resources: ["networkpolicies"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
- apiGroups: ["policy"]
  resources: ["podsecuritypolicies"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
- apiGroups: ["security.openshift.io"]
  resources: ["securitycontextconstraints"]
  verbs: ["get", "list", "watch", "create", "update", "patch", "delete"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: security-admin-binding
subjects:
- kind: User
  name: security-admin
  apiGroup: rbac.authorization.k8s.io
- kind: ServiceAccount
  name: security-admin-sa
  namespace: kube-system
roleRef:
  kind: ClusterRole
  name: security-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: security-admin-sa
  namespace: kube-system
automountServiceAccountToken: false
"""

        return {
            'developer-rbac.yaml': developer_rbac,
            'readonly-rbac.yaml': readonly_rbac,
            'security-admin-rbac.yaml': security_admin
        }

    def generate_admission_controllers(self) -> Dict[str, str]:
        """Generate admission controller configurations"""

        # OPA Gatekeeper constraints
        gatekeeper_constraints = """
apiVersion: templates.gatekeeper.sh/v1beta1
kind: ConstraintTemplate
metadata:
  name: k8srequiredsecuritycontext
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredSecurityContext
      validation:
        openAPIV3Schema:
          type: object
          properties:
            runAsNonRoot:
              type: boolean
            readOnlyRootFilesystem:
              type: boolean
            allowPrivilegeEscalation:
              type: boolean
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredsecuritycontext

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.securityContext.runAsNonRoot
          msg := "Container must run as non-root user"
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          not container.securityContext.readOnlyRootFilesystem
          msg := "Container must have read-only root filesystem"
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          container.securityContext.allowPrivilegeEscalation != false
          msg := "Container must not allow privilege escalation"
        }
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredSecurityContext
metadata:
  name: must-have-security-context
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces: ["kube-system", "kube-public", "gatekeeper-system"]
  parameters:
    runAsNonRoot: true
    readOnlyRootFilesystem: true
    allowPrivilegeEscalation: false
"""

        # Resource limits constraint
        resource_limits = """
apiVersion: templates.gatekeeper.sh/v1beta1
kind: ConstraintTemplate
metadata:
  name: k8srequiredresources
spec:
  crd:
    spec:
      names:
        kind: K8sRequiredResources
      validation:
        openAPIV3Schema:
          type: object
          properties:
            limits:
              type: array
              items:
                type: string
            requests:
              type: array
              items:
                type: string
  targets:
    - target: admission.k8s.gatekeeper.sh
      rego: |
        package k8srequiredresources

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          required_requests := input.parameters.requests
          provided_requests := container.resources.requests
          missing_requests := required_requests[_]
          not provided_requests[missing_requests]
          msg := sprintf("Container is missing required resource request: %v", [missing_requests])
        }

        violation[{"msg": msg}] {
          container := input.review.object.spec.containers[_]
          required_limits := input.parameters.limits
          provided_limits := container.resources.limits
          missing_limits := required_limits[_]
          not provided_limits[missing_limits]
          msg := sprintf("Container is missing required resource limit: %v", [missing_limits])
        }
---
apiVersion: constraints.gatekeeper.sh/v1beta1
kind: K8sRequiredResources
metadata:
  name: must-have-resources
spec:
  match:
    kinds:
      - apiGroups: [""]
        kinds: ["Pod"]
    excludedNamespaces: ["kube-system", "kube-public", "gatekeeper-system"]
  parameters:
    limits: ["memory", "cpu"]
    requests: ["memory", "cpu"]
"""

        return {
            'gatekeeper-security-context.yaml': gatekeeper_constraints,
            'gatekeeper-resource-limits.yaml': resource_limits
        }

    def generate_monitoring_configs(self) -> Dict[str, str]:
        """Generate security monitoring configurations"""

        # Falco deployment
        falco_config = """
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: falco
  namespace: falco
  labels:
    app: falco
spec:
  selector:
    matchLabels:
      app: falco
  template:
    metadata:
      labels:
        app: falco
    spec:
      serviceAccountName: falco
      hostNetwork: true
      hostPID: true
      hostIPC: true
      containers:
      - name: falco
        image: falcosecurity/falco:0.35.1
        args:
          - /usr/bin/falco
          - --cri=/run/containerd/containerd.sock
          - --k8s-api=https://kubernetes.default.svc.cluster.local
          - --k8s-api-cert=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt
          - --k8s-api-token-file=/var/run/secrets/kubernetes.io/serviceaccount/token
        securityContext:
          privileged: true
        resources:
          limits:
            memory: 512Mi
            cpu: 200m
          requests:
            memory: 256Mi
            cpu: 100m
        volumeMounts:
        - mountPath: /host/var/run/docker.sock
          name: docker-socket
        - mountPath: /host/run/containerd/containerd.sock
          name: containerd-socket
        - mountPath: /host/dev
          name: dev-fs
        - mountPath: /host/proc
          name: proc-fs
          readOnly: true
        - mountPath: /host/boot
          name: boot-fs
          readOnly: true
        - mountPath: /host/lib/modules
          name: lib-modules
        - mountPath: /host/usr
          name: usr-fs
          readOnly: true
        - mountPath: /host/etc
          name: etc-fs
          readOnly: true
        env:
        - name: FALCO_K8S_NODE_NAME
          valueFrom:
            fieldRef:
              fieldPath: spec.nodeName
      volumes:
      - name: docker-socket
        hostPath:
          path: /var/run/docker.sock
      - name: containerd-socket
        hostPath:
          path: /run/containerd/containerd.sock
      - name: dev-fs
        hostPath:
          path: /dev
      - name: proc-fs
        hostPath:
          path: /proc
      - name: boot-fs
        hostPath:
          path: /boot
      - name: lib-modules
        hostPath:
          path: /lib/modules
      - name: usr-fs
        hostPath:
          path: /usr
      - name: etc-fs
        hostPath:
          path: /etc
      tolerations:
      - effect: NoSchedule
        key: node-role.kubernetes.io/master
      - effect: NoSchedule
        key: node-role.kubernetes.io/control-plane
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: falco
  namespace: falco
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: falco
rules:
- apiGroups: [""]
  resources: ["nodes", "namespaces", "pods", "replicationcontrollers", "services", "events"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["apps"]
  resources: ["daemonsets", "deployments", "replicasets", "statefulsets"]
  verbs: ["get", "list", "watch"]
- apiGroups: ["extensions"]
  resources: ["daemonsets", "deployments", "replicasets"]
  verbs: ["get", "list", "watch"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: falco
roleRef:
  apiGroup: rbac.authorization.k8s.io
  kind: ClusterRole
  name: falco
subjects:
- kind: ServiceAccount
  name: falco
  namespace: falco
---
apiVersion: v1
kind: Namespace
metadata:
  name: falco
  labels:
    pod-security.kubernetes.io/enforce: privileged
    pod-security.kubernetes.io/audit: privileged
    pod-security.kubernetes.io/warn: privileged
"""

        return {
            'falco-daemonset.yaml': falco_config
        }

    def get_hardening_tasks(self) -> List[HardeningTask]:
        """Get list of hardening tasks in priority order"""
        tasks = [
            HardeningTask(
                name="Pod Security Standards",
                description="Deploy Pod Security Standards with restricted policies",
                category="pod_security",
                priority=1,
                manifests=list(self.generate_pod_security_standards().keys()),
                prerequisites=[],
                validation_command="kubectl get namespace production -o jsonpath='{.metadata.labels}'"
            ),
            HardeningTask(
                name="RBAC Policies",
                description="Deploy role-based access control policies",
                category="rbac",
                priority=1,
                manifests=list(self.generate_rbac_policies().keys()),
                prerequisites=[],
                validation_command="kubectl get roles,rolebindings --all-namespaces"
            ),
            HardeningTask(
                name="Network Policies",
                description="Deploy network segmentation policies",
                category="network",
                priority=2,
                manifests=list(self.generate_network_policies().keys()),
                prerequisites=["Pod Security Standards"],
                validation_command="kubectl get networkpolicies --all-namespaces"
            ),
            HardeningTask(
                name="Admission Controllers",
                description="Deploy OPA Gatekeeper admission control policies",
                category="admission",
                priority=3,
                manifests=list(self.generate_admission_controllers().keys()),
                prerequisites=["RBAC Policies"],
                validation_command="kubectl get constrainttemplates,constraints"
            ),
            HardeningTask(
                name="Security Monitoring",
                description="Deploy Falco runtime security monitoring",
                category="monitoring",
                priority=4,
                manifests=list(self.generate_monitoring_configs().keys()),
                prerequisites=["Pod Security Standards", "RBAC Policies"],
                validation_command="kubectl get daemonset falco -n falco"
            )
        ]

        return sorted(tasks, key=lambda x: x.priority)

    async def validate_prerequisites(self, task: HardeningTask) -> bool:
        """Validate task prerequisites"""
        if not task.prerequisites:
            return True

        for prereq in task.prerequisites:
            if prereq not in [t.name for t in self.applied_tasks]:
                print(f"❌ Prerequisite '{prereq}' not met for task '{task.name}'")
                return False

        return True

    async def apply_manifests(self, manifests: Dict[str, str]) -> bool:
        """Apply Kubernetes manifests"""
        success = True

        for filename, content in manifests.items():
            try:
                # Create temporary file
                with tempfile.NamedTemporaryFile(mode='w', suffix='.yaml', delete=False) as f:
                    f.write(content)
                    temp_file = f.name

                # Apply manifest
                result = await self.run_kubectl(['apply', '-f', temp_file])

                if result['returncode'] == 0:
                    print(f"   ✅ Applied {filename}")
                else:
                    print(f"   ❌ Failed to apply {filename}: {result['stderr']}")
                    success = False

                # Clean up
                os.unlink(temp_file)

            except Exception as e:
                print(f"   ❌ Error applying {filename}: {e}")
                success = False

        return success

    async def validate_task(self, task: HardeningTask) -> bool:
        """Validate task deployment"""
        if not task.validation_command:
            return True

        # Extract kubectl command from validation command
        cmd_parts = task.validation_command.split()[1:]  # Remove 'kubectl'
        result = await self.run_kubectl(cmd_parts)

        return result['returncode'] == 0

    async def execute_hardening_task(self, task: HardeningTask) -> bool:
        """Execute a single hardening task"""
        print(f"\n🔧 Executing: {task.name}")
        print(f"   Description: {task.description}")
        print(f"   Category: {task.category}")
        print(f"   Priority: {task.priority}")

        # Check prerequisites
        if not await self.validate_prerequisites(task):
            return False

        # Generate manifests
        manifest_generators = {
            'pod_security': self.generate_pod_security_standards,
            'rbac': self.generate_rbac_policies,
            'network': self.generate_network_policies,
            'admission': self.generate_admission_controllers,
            'monitoring': self.generate_monitoring_configs
        }

        generator = manifest_generators.get(task.category)
        if not generator:
            print(f"   ❌ No manifest generator for category: {task.category}")
            return False

        manifests = generator()

        # Apply manifests
        if not await self.apply_manifests(manifests):
            return False

        # Validate deployment
        if not await self.validate_task(task):
            print(f"   ❌ Validation failed for task: {task.name}")
            return False

        print(f"   ✅ Task completed successfully: {task.name}")
        return True

    async def run_full_hardening(self) -> bool:
        """Run complete security hardening"""
        print("🛡️ Kubernetes Security Hardening Automation")
        print("=" * 50)

        if self.dry_run:
            print("🔍 DRY RUN MODE - No changes will be applied")

        tasks = self.get_hardening_tasks()
        success_count = 0

        for task in tasks:
            try:
                if await self.execute_hardening_task(task):
                    self.applied_tasks.append(task)
                    success_count += 1
                else:
                    self.failed_tasks.append(task)
            except Exception as e:
                print(f"   ❌ Unexpected error in task {task.name}: {e}")
                self.failed_tasks.append(task)

        print(f"\n📊 Hardening Summary:")
        print(f"   Total Tasks: {len(tasks)}")
        print(f"   Successful: {success_count}")
        print(f"   Failed: {len(self.failed_tasks)}")

        if self.failed_tasks:
            print(f"\n❌ Failed Tasks:")
            for task in self.failed_tasks:
                print(f"   - {task.name}")

        return len(self.failed_tasks) == 0

    def generate_hardening_report(self) -> str:
        """Generate hardening report"""
        report = f"""# Kubernetes Security Hardening Report

**Timestamp:** {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}
**Mode:** {'Dry Run' if self.dry_run else 'Live Deployment'}

## Summary

- **Total Tasks:** {len(self.applied_tasks) + len(self.failed_tasks)}
- **Successful:** {len(self.applied_tasks)}
- **Failed:** {len(self.failed_tasks)}

## Applied Security Controls

"""

        for task in self.applied_tasks:
            report += f"### ✅ {task.name}\n"
            report += f"- **Category:** {task.category}\n"
            report += f"- **Priority:** {task.priority}\n"
            report += f"- **Description:** {task.description}\n\n"

        if self.failed_tasks:
            report += "## Failed Tasks\n\n"
            for task in self.failed_tasks:
                report += f"### ❌ {task.name}\n"
                report += f"- **Category:** {task.category}\n"
                report += f"- **Description:** {task.description}\n\n"

        report += """
## Next Steps

1. **Verify Deployments:** Check that all applied configurations are working correctly
2. **Monitor Security:** Set up continuous monitoring for security events
3. **Regular Audits:** Schedule regular security assessments
4. **Update Policies:** Keep security policies updated with latest best practices
5. **Team Training:** Ensure team members understand the new security controls

## Validation Commands

```bash
# Check Pod Security Standards
kubectl get namespaces -o jsonpath='{range .items[*]}{.metadata.name}{": "}{.metadata.labels}{"\n"}{end}'

# Check Network Policies
kubectl get networkpolicies --all-namespaces

# Check RBAC
kubectl get roles,rolebindings,clusterroles,clusterrolebindings --all-namespaces

# Check Admission Controllers
kubectl get constrainttemplates,constraints

# Check Security Monitoring
kubectl get daemonset falco -n falco
kubectl logs daemonset/falco -n falco
```
"""

        return report

async def main():
    """Main function"""
    parser = argparse.ArgumentParser(description='Kubernetes Security Hardening Automation')
    parser.add_argument('--kubeconfig', help='Path to kubeconfig file')
    parser.add_argument('--dry-run', action='store_true', help='Run in dry-run mode')
    parser.add_argument('--report-file', help='Output file for hardening report')

    args = parser.parse_args()

    automation = KubernetesHardeningAutomation(args.kubeconfig, args.dry_run)

    # Run hardening
    success = await automation.run_full_hardening()

    # Generate report
    report = automation.generate_hardening_report()

    if args.report_file:
        with open(args.report_file, 'w') as f:
            f.write(report)
        print(f"\n📄 Hardening report saved to: {args.report_file}")
    else:
        print(f"\n📄 Hardening Report:")
        print(report)

    if success:
        print("\n🎉 All hardening tasks completed successfully!")
        sys.exit(0)
    else:
        print("\n⚠️ Some hardening tasks failed. Check the report for details.")
        sys.exit(1)

if __name__ == "__main__":
    asyncio.run(main())