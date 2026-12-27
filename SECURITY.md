# Security policy

This project is a sandbox wrapper, not a security audit of Blood Browser.
Its claims are limited to the boundaries described in README.md
("Threat model and non-goals").

If you find a way for sandboxed page content or the browser process to
escape those boundaries — read host files, reach localhost/LAN services,
contact non-allowlisted hosts, or obtain upstream proxy credentials —
please report it privately via GitHub Private Vulnerability Reporting:
open the repository's **Security** tab and choose **Report a
vulnerability**. Please do not open a public issue with exploit details
before a fix is available.

Prompt-injection content reaching the Markdown output is a known,
documented property (see README), not a vulnerability in this wrapper.
