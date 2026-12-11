# m389 notes

- 内网通道（只 GET）：https://gloss.gapinc.com/mfe/mfeOrderDistributionUiBaseUrl/api/orderDistribution/templateById/<urlencoded-url>
- 可达：10.119.163.8:443 (internal-azeus-ecom-api, actuator 存活, POST 需 PingFederate RS256)、10.119.31.231:443 (GHES)、10.119.6.132:443 (chef-dev)
- 不可达：10.93.194.34 (kube, 客户端证书传不进)、10.119.220.0/23 (Jenkins)、10.83/10.110 (smee 后端)
- GHES 入口：https://github.gapinc.com/api/v3 (Basic-in-URL: x-access-token:<40hex> 或 <user>:<pass>)
- GHES 重点路径：ecomfrontend/marketing-component-service 的 CI 变量（NetStorage key gZbDw… 已吊销）、ecomfrontend/onesite-assets-server（Jenkinsfile: job onesite-assets-dev, 凭据 netstorage-ssh-key, SFTP 到 739706/static_content/onesitecategory/components/$APP_NAME/）
- 本机也能打到（均 403 于 GHE AGW）：容器、App Service 20.85.194.228
