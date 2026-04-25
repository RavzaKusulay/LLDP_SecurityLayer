#!/bin/bash
# LLDP-Secure PoC - Quick Start
# Run this script to setup and test everything

set -e

echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║           LLDP-SECURE 1-WEEK PoC SETUP & TEST                   ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""

# Check Python
echo "[1/5] Checking Python..."
if ! command -v python3 &> /dev/null; then
    echo "✗ Python3 not found. Install: apt-get install python3"
    exit 1
fi
PYTHON=$(python3 --version)
echo "✓ $PYTHON"

# Check OpenSSL
echo ""
echo "[2/5] Checking OpenSSL..."
if ! command -v openssl &> /dev/null; then
    echo "✗ OpenSSL not found. Install: apt-get install openssl"
    exit 1
fi
echo "✓ OpenSSL found"

# Install dependencies
echo ""
echo "[3/5] Installing Python dependencies..."
pip install --upgrade pip > /dev/null 2>&1
pip install cryptography > /dev/null 2>&1
echo "✓ Dependencies installed"

# Generate PKI
echo ""
echo "[4/5] Generating PKI certificates..."
python3 setup_pki.py
echo "✓ PKI ready"

# Run tests
echo ""
echo "[5/5] Running test suite..."
echo ""
python3 test_lldp_secure.py

echo ""
echo "╔══════════════════════════════════════════════════════════════════╗"
echo "║                    SETUP COMPLETE ✓                             ║"
echo "╚══════════════════════════════════════════════════════════════════╝"
echo ""
echo "Files created:"
echo "  pki/ca/              - CA certificates"
echo "  pki/devices/         - Device certificates"
echo "  lldp_secure.py       - Core library"
echo "  test_lldp_secure.py  - Test suite"
echo ""
echo "To re-run tests:"
echo "  python3 test_lldp_secure.py"
echo ""
