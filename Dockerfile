FROM node:lts-alpine

LABEL maintainer="LibreTV Team"
LABEL description="LibreTV - 免费在线视频搜索与观看平台"

# 设置环境变量
ENV PORT=8080
ENV CORS_ORIGIN=
ENV DEBUG=false
ENV REQUEST_TIMEOUT=5000
ENV MAX_RETRIES=2
ENV CACHE_MAX_AGE=1d
ENV PROXY_URL=

# 设置工作目录
WORKDIR /app

# 可选出站代理支持：设置 PROXY_URL 后通过 proxychains-ng 转发容器内请求
RUN apk add --no-cache proxychains-ng

# 零运行时依赖：仅复制运行时所需源码与静态资源，无需 npm ci 或 node_modules
COPY server.mjs docker-entrypoint.sh package.json VERSION.txt robots.txt manifest.json service-worker.js ./
COPY index.html player.html diagnostics.html about.html cast.html watch.html offline.html ./
COPY server-api ./server-api
COPY css ./css
COPY js ./js
COPY libs ./libs
COPY image ./image
COPY download ./download

# 暴露端口
EXPOSE 8080

# 健康检查
HEALTHCHECK --interval=30s --timeout=10s --start-period=40s --retries=3 \
  CMD node -e "const http = require('node:http'); http.get('http://127.0.0.1:' + (process.env.PORT || 8080) + '/VERSION.txt', (res) => { res.resume(); process.exit(res.statusCode === 200 ? 0 : 1); }).on('error', () => process.exit(1));"

# 启动应用
CMD ["sh", "docker-entrypoint.sh"]
