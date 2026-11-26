[English](./README_EN.md) | 简体中文

# aops-apollo

#### 介绍
CVE 漏洞管理服务,监控主机漏洞并提供修复能力。
Cve management service, monitor machine vulnerabilities and provide fix functions.

#### 软件架构

- `apollo/`:主服务模块
  - `handler/`:基于 Flask 的 RESTful 接口(CVE / Host / Repo / Task)
  - `database/`:MySQL(SQLAlchemy)与 Elasticsearch 数据访问代理
  - `cron/`:定时任务(安全公告下载、扫描、通知、数据校正)
  - `function/`:通用工具、LRU 缓存与自定义异常
  - `conf/`:常量与默认配置
- `aops-apollo-tool/`:`updateinfo.xml` 生成命令行工具(提供 `gen-updateinfo` 命令)
- 依赖 `aops-vulcanus` 提供的 REST 框架、日志、注册中心与 DB / Redis / ES 代理;
  运行时依赖 MySQL、Elasticsearch、Redis、ZooKeeper,异步任务通过 Celery 执行。

详细设计参见 [`doc/design/aops-apollo特性设计文档.md`](doc/design/aops-apollo特性设计文档.md),
接口定义参见 [`doc/design/aops-apollo接口文档.yaml`](doc/design/aops-apollo接口文档.yaml)。

#### 安装教程

1. **RPM 安装(推荐)**:将 `aops-apollo.repo` 放入 `/etc/yum.repos.d/`,
   执行 `dnf install aops-apollo`;可选安装 `aops-apollo-tool` 以获取 `gen-updateinfo` 命令。
2. **Docker 构建**:基于仓库根目录的 `Dockerfile` 执行 `docker build -t aops-apollo .`。
3. **源码安装**:先安装 `aops-vulcanus` 及 `setup.py` 声明的依赖,再执行 `python3 setup.py install`。

#### 使用说明

1. 编辑配置文件 `/etc/aops/conf.d/aops-apollo.yml`(uwsgi 端口默认 `11116`)与
   `/etc/aops/apollo.ini`,填入 MySQL / Elasticsearch / Redis / ZooKeeper 的连接信息。
2. 执行 `database/aops-apollo.sql` 初始化数据库表与存储过程。
3. 启动与查看服务:`systemctl start aops-apollo`、`systemctl status aops-apollo`,
   uwsgi 日志位于 `/var/log/aops/uwsgi/apollo.log`。
4. 通过 A-Ops 网关或直接调用 `/vulnerabilities/*` 系列 REST 接口,
   详见 `doc/design/aops-apollo接口文档.yaml`。

#### 参与贡献

1. Fork 本仓库
2. 新建 Feat_xxx 分支
3. 提交代码
4. 新建 Pull Request
