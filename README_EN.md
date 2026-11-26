English | [简体中文](./README.md)

# aops-apollo

## Overview

CVE management service that monitors machine vulnerabilities and provides fix
capabilities. It is the vulnerability-management component of the A-Ops
micro-service architecture.

## Software Architecture

- `apollo/`: main service module
  - `handler/`: Flask-based RESTful APIs (CVE / Host / Repo / Task)
  - `database/`: MySQL (SQLAlchemy) and Elasticsearch data-access proxies
  - `cron/`: scheduled jobs (security-advisory download, scan, notification, data correction)
  - `function/`: shared utilities, LRU cache and custom exceptions
  - `conf/`: constants and default configuration
- `aops-apollo-tool/`: `updateinfo.xml` generation CLI tool (exposes the `gen-updateinfo` command)
- Depends on `aops-vulcanus` for the REST framework, logging, service registry
  and DB / Redis / ES proxies. Runtime requires MySQL, Elasticsearch, Redis and
  ZooKeeper; asynchronous jobs are executed via Celery.

See [`doc/design/aops-apollo特性设计文档.md`](doc/design/aops-apollo特性设计文档.md) for
the detailed design and [`doc/design/aops-apollo接口文档.yaml`](doc/design/aops-apollo接口文档.yaml)
for the interface specification.

## Installation

1. **RPM (recommended)**: drop `aops-apollo.repo` into `/etc/yum.repos.d/` and
   run `dnf install aops-apollo`. Install `aops-apollo-tool` optionally to get
   the `gen-updateinfo` command.
2. **Docker**: build the image from the repository-root `Dockerfile` via
   `docker build -t aops-apollo .`.
3. **From source**: install `aops-vulcanus` and the dependencies declared in
   `setup.py`, then run `python3 setup.py install`.

## Instructions

1. Edit `/etc/aops/conf.d/aops-apollo.yml` (default uwsgi port `11116`) and
   `/etc/aops/apollo.ini` with the MySQL / Elasticsearch / Redis / ZooKeeper
   connection info.
2. Initialize the schema by executing `database/aops-apollo.sql`.
3. Start and inspect the service via `systemctl start aops-apollo` /
   `systemctl status aops-apollo`; uwsgi logs are located at
   `/var/log/aops/uwsgi/apollo.log`.
4. Call the `/vulnerabilities/*` REST endpoints directly or through the A-Ops
   gateway; see `doc/design/aops-apollo接口文档.yaml` for details.

## Contribution

1. Fork this repository.
2. Create a Feat_*xxx* branch.
3. Commit code.
4. Create a pull request (PR).

## Notes

Use the file naming pattern `README_xx.md` to indicate a supported language (for example, `README_EN.md`).
