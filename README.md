# PKI and TLS Inspection Lab

[![ci](https://github.com/hanksqt/PKI-and-TLS-Inspection/actions/workflows/ci.yml/badge.svg)](https://github.com/hanksqt/PKI-and-TLS-Inspection/actions/workflows/ci.yml)

An edge firewall that decrypts outbound TLS the way a Palo Alto does SSL Forward Proxy, two PKIs built from scratch, and a scanner for the certificates that would page you at 2 a.m.

This is a work in progress. I'm building it phase by phase from [PROJECT_SPEC.md](PROJECT_SPEC.md), and this README gets written properly once the lab runs.

## Run it

```
make preflight
make venv
make lint test
```
