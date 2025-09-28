#!/usr/bin/env python3
"""
Setup script for Kubernetes Security Automation Tools
Handles installation, configuration, and deployment
"""

import os
import sys
import subprocess
import shutil
from pathlib import Path

def check_python_version():
    """Check if Python version is compatible"""
    if sys.version_info < (3.8, 0):
        print("❌ Python 3.8 or higher is required")
        sys.exit(1)
    print(f"✅ Python {sys.version.split()[0]} detected")

def check_kubectl():
    """Check if kubectl is installed and configured"""
    print("🔍 Checking kubectl installation...")

    try:
        result = subprocess.run(['kubectl', 'version', '--client'],
                              capture_output=True, text=True)
        if result.returncode == 0:
            print("✅ kubectl is installed")

            # Check cluster connectivity
            cluster_result = subprocess.run(['kubectl', 'cluster-info'],
                                          capture_output=True, text=True)
            if cluster_result.returncode == 0:
                print("✅ kubectl can connect to cluster")
                return True
            else:
                print("⚠️ kubectl installed but cannot connect to cluster")
                print("   Make sure your kubeconfig is properly configured")
                return False
        else:
            print("❌ kubectl not found")
            return False
    except FileNotFoundError:
        print("❌ kubectl not found in PATH")
        return False

def check_helm():
    """Check if Helm is installed"""
    print("🔍 Checking Helm installation...")

    try:
        result = subprocess.run(['helm', 'version'],
                              capture_output=True, text=True)
        if result.returncode == 0:
            print("✅ Helm is installed")
            return True
        else:
            print("⚠️ Helm not found - some features may not work")
            return False
    except FileNotFoundError:
        print("⚠️ Helm not found - some features may not work")
        return False

def install_python_dependencies():
    """Install required Python dependencies"""
    print("📦 Installing Python dependencies...")

    requirements_file = Path(__file__).parent / "requirements.txt"
    if not requirements_file.exists():
        print("❌ requirements.txt not found")
        return False

    try:
        subprocess.run([
            sys.executable, "-m", "pip", "install", "-r", str(requirements_file)
        ], check=True, capture_output=True)
        print("✅ Python dependencies installed successfully")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ Failed to install Python dependencies: {e}")
        return False

def create_directories():
    """Create necessary directories"""
    directories = [
        "reports",
        "configs",
        "logs",
        "manifests"
    ]

    for directory in directories:
        dir_path = Path(__file__).parent / directory
        dir_path.mkdir(exist_ok=True)
        print(f"✅ Created directory: {directory}")

def validate_installation():
    """Validate the installation"""
    print("🧪 Validating installation...")

    # Test Python imports
    try:
        import yaml
        import kubernetes
        import asyncio
        print("   ✓ Python modules importable")
    except ImportError as e:
        print(f"   ❌ Import error: {e}")
        return False

    # Test scanner script
    scanner_script = Path(__file__).parent / "k8s-security-scanner.py"
    if scanner_script.exists():
        try:
            result = subprocess.run([
                sys.executable, str(scanner_script), "--help"
            ], capture_output=True, text=True)

            if result.returncode == 0:
                print("   ✓ Security scanner script working")
            else:
                print(f"   ❌ Security scanner script error: {result.stderr}")
                return False
        except Exception as e:
            print(f"   ❌ Error testing scanner: {e}")
            return False

    # Test hardening automation script
    hardening_script = Path(__file__).parent / "k8s-hardening-automation.py"
    if hardening_script.exists():
        try:
            result = subprocess.run([
                sys.executable, str(hardening_script), "--help"
            ], capture_output=True, text=True)

            if result.returncode == 0:
                print("   ✓ Hardening automation script working")
            else:
                print(f"   ❌ Hardening automation script error: {result.stderr}")
                return False
        except Exception as e:
            print(f"   ❌ Error testing hardening automation: {e}")
            return False

    return True

def create_sample_configs():
    """Create sample configuration files"""
    print("📝 Creating sample configuration files...")

    # Scanner configuration
    scanner_config = """# Kubernetes Security Scanner Configuration

# Scan settings
scan:
  namespaces:
    - production
    - staging
    - development
  exclude_namespaces:
    - kube-system
    - kube-public
    - kube-node-lease

  # Security checks to perform
  checks:
    rbac: true
    pod_security: true
    network_policies: true
    secrets: true
    admission_controllers: true
    runtime_security: true

# Severity thresholds
severity:
  fail_on_critical: true
  fail_on_high: false

# Output configuration
output:
  format: json  # json, html, markdown
  include_remediation: true
  include_compliance: true

# Compliance frameworks
compliance:
  frameworks:
    - CIS
    - NSA
    - NIST
    - PSS
"""

    config_dir = Path(__file__).parent / "configs"
    with open(config_dir / "scanner-config.yaml", 'w') as f:
        f.write(scanner_config)

    # Hardening configuration
    hardening_config = """# Kubernetes Security Hardening Configuration

# Hardening tasks to execute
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

# Deployment settings
deployment:
  dry_run: false
  validate_after_apply: true
  backup_existing: true
"""

    with open(config_dir / "hardening-config.yaml", 'w') as f:
        f.write(hardening_config)

    print("✅ Sample configuration files created")

def create_startup_scripts():
    """Create convenient startup scripts"""

    # Security scanner script
    scanner_script = """#!/bin/bash
# Kubernetes Security Scanner Startup Script

echo "🛡️ Kubernetes Security Scanner"
echo "=============================="

# Default options
KUBECONFIG=${KUBECONFIG:-~/.kube/config}
OUTPUT_FORMAT=${OUTPUT_FORMAT:-json}
OUTPUT_FILE=${OUTPUT_FILE:-k8s-security-report.json}

# Run the scanner
python3 k8s-security-scanner.py \\
    --kubeconfig "$KUBECONFIG" \\
    --output "$OUTPUT_FORMAT" \\
    --output-file "$OUTPUT_FILE" \\
    "$@"

echo "📄 Report saved to: $OUTPUT_FILE"
"""

    script_path = Path(__file__).parent / "scan-security.sh"
    with open(script_path, 'w') as f:
        f.write(scanner_script)
    os.chmod(script_path, 0o755)

    # Hardening automation script
    hardening_script = """#!/bin/bash
# Kubernetes Security Hardening Startup Script

echo "🔧 Kubernetes Security Hardening Automation"
echo "=========================================="

# Default options
KUBECONFIG=${KUBECONFIG:-~/.kube/config}
DRY_RUN=${DRY_RUN:-false}
REPORT_FILE=${REPORT_FILE:-k8s-hardening-report.md}

# Confirmation for non-dry-run
if [ "$DRY_RUN" != "true" ]; then
    echo "⚠️  This will apply security configurations to your cluster!"
    echo "   Cluster: $(kubectl config current-context)"
    read -p "   Continue? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        echo "Cancelled."
        exit 1
    fi
fi

# Build command
CMD="python3 k8s-hardening-automation.py --kubeconfig $KUBECONFIG --report-file $REPORT_FILE"

if [ "$DRY_RUN" = "true" ]; then
    CMD="$CMD --dry-run"
    echo "🔍 Running in DRY-RUN mode..."
fi

# Run the hardening automation
eval "$CMD" "$@"

echo "📄 Report saved to: $REPORT_FILE"
"""

    hardening_path = Path(__file__).parent / "harden-cluster.sh"
    with open(hardening_path, 'w') as f:
        f.write(hardening_script)
    os.chmod(hardening_path, 0o755)

    print("✅ Startup scripts created")

def main():
    """Main setup function"""
    print("🛡️ Kubernetes Security Automation Setup")
    print("=" * 45)

    # Step 1: Check Python version
    check_python_version()

    # Step 2: Check kubectl
    kubectl_available = check_kubectl()
    if not kubectl_available:
        print("⚠️ kubectl is required but not properly configured")
        print("   Some features may not work without cluster access")

    # Step 3: Check Helm
    check_helm()

    # Step 4: Create directories
    create_directories()

    # Step 5: Install Python dependencies
    if not install_python_dependencies():
        print("❌ Setup failed during dependency installation")
        sys.exit(1)

    # Step 6: Create sample configurations
    create_sample_configs()

    # Step 7: Create startup scripts
    create_startup_scripts()

    # Step 8: Validate installation
    if not validate_installation():
        print("❌ Installation validation failed")
        sys.exit(1)

    print("\n🎉 Setup completed successfully!")
    print("\n📋 Quick Start:")
    print("1. Configure your kubeconfig:")
    print("   export KUBECONFIG=/path/to/your/kubeconfig")

    print("\n2. Run security scan:")
    print("   ./scan-security.sh")
    print("   # or")
    print("   python3 k8s-security-scanner.py --output html --output-file report.html")

    print("\n3. Run security hardening (dry-run first):")
    print("   DRY_RUN=true ./harden-cluster.sh")
    print("   # then apply changes")
    print("   ./harden-cluster.sh")

    print("\n4. Check reports:")
    print("   ls -la reports/")

    print("\n📚 Documentation:")
    print("   - Scanner help: python3 k8s-security-scanner.py --help")
    print("   - Hardening help: python3 k8s-hardening-automation.py --help")
    print("   - Configuration: configs/")

    print("\n⚠️ Important:")
    print("   - Always test hardening in non-production first")
    print("   - Review generated configurations before applying")
    print("   - Keep backups of existing cluster configurations")

if __name__ == "__main__":
    main()