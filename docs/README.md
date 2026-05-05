# XSense Documentation

Welcome to the XSense Threat Detection System documentation. This directory contains all essential guides for understanding, deploying, and operating the system.

## Quick Navigation

| Role | Start Here |
|------|-----------|
| **Operators** | [GETTING_STARTED.md](GETTING_STARTED.md) — How to run the system |
| **Developers** | [ARCHITECTURE.md](ARCHITECTURE.md) — How the system is built |
| **DevOps/SRE** | [DEPLOYMENT.md](DEPLOYMENT.md) — Production deployment guide |
| **API Consumers** | [API_REFERENCE.md](API_REFERENCE.md) — REST endpoints and payloads |

## What is XSense?

XSense is a high-accuracy threat detection system that scans URLs, emails, files, and QR codes for malicious intent. It combines machine learning models with heuristic rules and provides a web dashboard plus REST API for integration.

**Key metrics:**
- 99.99% model accuracy across 4 threat scanners
- Tier-based model fallback for reliability
- Production-ready Flask web interface
- ~51K training samples across 5 platforms

## Files in this directory

- **README.md** — This file (documentation overview)
- **GETTING_STARTED.md** — Setup, installation, and first run
- **ARCHITECTURE.md** — System design, components, and data flow
- **API_REFERENCE.md** — REST endpoint documentation and examples
- **DEPLOYMENT.md** — Production deployment and operational procedures

## Support

For issues, questions, or documentation gaps:
- Check the relevant guide file above.
- Open an issue in the repository.
- Review logs in `logs/` for runtime details.

---

*Last updated: January 13, 2026*
